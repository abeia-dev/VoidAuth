package dev.voidauth.bukkit;

import dev.voidauth.core.VoidAuthAccountStore;
import dev.voidauth.core.VoidAuthAntiAbuseConfig;
import dev.voidauth.core.VoidAuthAntiAbuseKey;
import dev.voidauth.core.VoidAuthAntiAbuseService;
import dev.voidauth.core.VoidAuthAntiAbuseStore;
import dev.voidauth.core.VoidAuthIpBlocklist;
import dev.voidauth.core.VoidAuthIpBlocklistLoader;
import dev.voidauth.core.VoidAuthMessageResolver;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.bukkit.Bukkit;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Wires the anti-abuse subsystem into the server.
 *
 * <p>The class owns the configuration snapshot, the counters, the blocklist downloader and the
 * listener that runs the checks. It is created from {@code onEnable} and closed from
 * {@code onDisable}; {@link #reload()} applies a new configuration without restarting the
 * server.</p>
 *
 * <p>Example of the wiring inside {@code VoidAuthBukkitPlugin}:</p>
 * <pre>{@code
 * antiAbuse = VoidAuthAntiAbuseBukkit.install(this, accounts);
 * // and in onDisable:
 * if (antiAbuse != null) antiAbuse.shutdown();
 * }</pre>
 */
public final class VoidAuthAntiAbuseBukkit implements AutoCloseable {
    private final JavaPlugin plugin;
    private final VoidAuthAccountStore accounts;
    private final byte[] key;
    private final VoidAuthAntiAbuseStore store;
    private final VoidAuthMessageResolver console;
    private final AtomicReference<VoidAuthAntiAbuseConfig> config = new AtomicReference<>();
    private final AtomicReference<VoidAuthAntiAbuseService> service = new AtomicReference<>();
    private final AtomicReference<VoidAuthIpBlocklistLoader> loader = new AtomicReference<>();
    private final VoidAuthAntiAbuseListener listener;
    private volatile java.util.function.Predicate<UUID> extraBypass;

    /** Installs the subsystem using a dedicated key file inside the plugin folder. */
    public static VoidAuthAntiAbuseBukkit install(JavaPlugin plugin, VoidAuthAccountStore accounts)
            throws IOException {
        return install(plugin, accounts, null, VoidAuthMessageResolver.englishOnly());
    }

    /**
     * Installs the subsystem.
     *
     * @param plugin the plugin instance, used for the events, the scheduler and the logger
     * @param accounts the account store, which also holds the database connection pool
     * @param serverKey optional 32 byte key; when null a key file is created and reused
     */
    public static VoidAuthAntiAbuseBukkit install(JavaPlugin plugin, VoidAuthAccountStore accounts,
            byte[] serverKey) throws IOException {
        return install(plugin, accounts, serverKey, VoidAuthMessageResolver.englishOnly());
    }

    /**
     * Installs the subsystem with translated console lines.
     *
     * @param console resolves the translated console lines; fail-safe, never null
     */
    public static VoidAuthAntiAbuseBukkit install(JavaPlugin plugin, VoidAuthAccountStore accounts,
            byte[] serverKey, VoidAuthMessageResolver console) throws IOException {
        VoidAuthAntiAbuseBukkit manager = new VoidAuthAntiAbuseBukkit(plugin, accounts, serverKey, console);
        manager.start();
        return manager;
    }

    private VoidAuthAntiAbuseBukkit(JavaPlugin plugin, VoidAuthAccountStore accounts, byte[] serverKey,
            VoidAuthMessageResolver console) throws IOException {
        this.plugin = plugin;
        this.accounts = accounts;
        this.console = java.util.Objects.requireNonNull(console, "console");
        Path dataFolder = plugin.getDataFolder().toPath();
        this.key = serverKey != null ? serverKey.clone() : VoidAuthAntiAbuseKey.loadOrCreate(dataFolder);
        try {
            this.store = new VoidAuthAntiAbuseStore(accounts.dataSource());
        } catch (java.sql.SQLException ex) {
            throw new IOException("Could not prepare the anti-abuse counters", ex);
        }
        this.listener = new VoidAuthAntiAbuseListener(plugin, accounts, service::get,
                () -> {
                    VoidAuthIpBlocklistLoader current = loader.get();
                    return current == null ? VoidAuthIpBlocklist.empty() : current.snapshot();
                },
                this::bypassed, console);
    }

    /** Loads the configuration, starts the blocklist download and registers the listener. */
    public void start() throws IOException {
        VoidAuthAntiAbuseConfig loaded = loadConfig();
        config.set(loaded);
        service.set(new VoidAuthAntiAbuseService(store, loaded, Clock.systemUTC(), key,
                System.getLogger("VoidAuth.AntiAbuse"), console));
        startLoader(loaded);
        Bukkit.getPluginManager().registerEvents(listener, plugin);
    }

    /**
     * Applies a new configuration without restarting the server.
     *
     * <p>The counters stay in the database and the blocklist is downloaded again in the
     * background; when the configuration file is invalid the current snapshot stays active.</p>
     */
    public void reload() throws IOException {
        VoidAuthAntiAbuseConfig loaded = loadConfig();
        config.set(loaded);
        service.set(new VoidAuthAntiAbuseService(store, loaded, Clock.systemUTC(), key,
                System.getLogger("VoidAuth.AntiAbuse"), console));
        startLoader(loaded);
        plugin.getLogger().info(console.resolve("console.antabuse.reloaded",
                java.util.Map.of("accounts", String.valueOf(loaded.accountsPerIp()),
                        "state", console.resolve(loaded.vpnEnabled()
                                ? "console.antabuse.state-on" : "console.antabuse.state-off",
                                loaded.vpnEnabled() ? "on" : "off")),
                "VoidAuth: anti-abuse configuration reloaded (accounts per address: {accounts},"
                        + " blocklist: {state})."));
    }

    /** The configuration snapshot currently in use. */
    public VoidAuthAntiAbuseConfig config() {
        return config.get();
    }

    /** The blocklist snapshot currently in use. */
    public VoidAuthIpBlocklist blocklist() {
        VoidAuthIpBlocklistLoader current = loader.get();
        return current == null ? VoidAuthIpBlocklist.empty() : current.snapshot();
    }

    @Override public void close() {
        shutdown();
    }

    /** Stops the background download and releases the listener. */
    public void shutdown() {
        VoidAuthIpBlocklistLoader current = loader.getAndSet(null);
        if (current != null) current.close();
        service.set(null);
    }

    private void startLoader(VoidAuthAntiAbuseConfig loaded) {
        VoidAuthIpBlocklistLoader previous = loader.getAndSet(null);
        if (previous != null) previous.close();
        if (!loaded.vpnEnabled()) {
            plugin.getLogger().info(console.resolve("console.blocklist.disabled",
                    "VoidAuth: the IP blocklist is disabled."));
            return;
        }
        List<String> sources = new ArrayList<>(loaded.vpnLists());
        if (!loaded.vpnLocalFile().isEmpty()) sources.add(loaded.vpnLocalFile());
        Duration refresh = Duration.ofMinutes(loaded.vpnRefreshMinutes());
        VoidAuthIpBlocklistLoader created = new VoidAuthIpBlocklistLoader(
                plugin.getDataFolder().toPath().resolve("blocklist-cache"),
                plugin.getDataFolder().toPath(),
                sources,
                refresh,
                refresh,
                Clock.systemUTC(),
                System.getLogger("VoidAuth.Blocklist"),
                console);
        loader.set(created);
        created.start();
    }

    private VoidAuthAntiAbuseConfig loadConfig() throws IOException {
        Path file = plugin.getDataFolder().toPath().resolve("config.yml");
        if (Files.notExists(file)) return VoidAuthAntiAbuseConfig.defaults();
        return VoidAuthAntiAbuseConfig.load(file);
    }

    /** Best effort check of the administrator bypass permission before the player joins. */
    private boolean bypassed(UUID uuid) {
        if (uuid == null) return false;
        try {
            if (Bukkit.getOfflinePlayer(uuid).isOp()) return true;
        } catch (Throwable error) {
            // The offline player could not be read: the check simply does not apply.
        }
        java.util.function.Predicate<UUID> extra = extraBypass;
        return extra != null && extra.test(uuid);
    }

    /**
     * Registers an extra bypass check, for example a permission plugin lookup.
     *
     * <p>Before the player joins there is no {@code Player} instance, so the permission of the
     * connecting account cannot be read from the Bukkit API. The server operators are always
     * allowed through and the owner of the plugin can plug a permission manager here.</p>
     */
    public void extraBypass(java.util.function.Predicate<UUID> bypass) {
        this.extraBypass = bypass;
    }
}
