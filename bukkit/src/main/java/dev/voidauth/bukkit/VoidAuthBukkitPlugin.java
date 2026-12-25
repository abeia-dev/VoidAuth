package dev.voidauth.bukkit;

import com.destroystokyo.paper.event.player.PlayerConnectionCloseEvent;
import com.github.retrooper.packetevents.event.PacketListenerAbstract;
import com.github.retrooper.packetevents.event.PacketListenerPriority;
import com.github.retrooper.packetevents.event.PacketReceiveEvent;
import com.github.retrooper.packetevents.PacketEvents;
import com.github.retrooper.packetevents.protocol.packettype.PacketType;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientChatCommand;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientChatCommandUnsigned;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientChatMessage;
import dev.voidauth.api.VoidAuthApi;
import dev.voidauth.api.VoidAuthEventBus;
import dev.voidauth.api.VoidAuthPreLoginEvent;
import dev.voidauth.api.VoidAuthPreRegisterEvent;
import dev.voidauth.bukkit.api.VoidAuthLoginEvent;
import dev.voidauth.bukkit.api.VoidAuthRegisterEvent;
import dev.voidauth.core.VoidAuthAccountExporter;
import dev.voidauth.core.VoidAuthAccountStore;
import dev.voidauth.core.VoidAuthAuthKindSwitchService;
import dev.voidauth.core.VoidAuthAuthService;
import dev.voidauth.core.VoidAuthAutoLoginService;
import dev.voidauth.core.VoidAuthCommandHelp;
import dev.voidauth.core.VoidAuthMojangDirectVerifier;
import dev.voidauth.core.VoidAuthProxyBridgeConfig;
import dev.voidauth.core.VoidAuthConfigMigrator;
import dev.voidauth.core.VoidAuthConnectionLimiter;
import dev.voidauth.core.VoidAuthIdentityMode;
import dev.voidauth.core.VoidAuthImpersonationSettings;
import dev.voidauth.core.VoidAuthImpersonationTargets;
import dev.voidauth.core.VoidAuthImpersonationTicket;
import dev.voidauth.core.VoidAuthLegacyImport;
import dev.voidauth.core.VoidAuthMessageResolver;
import dev.voidauth.core.VoidAuthMojangDirectVerifier;
import dev.voidauth.core.VoidAuthNameAdmission;
import dev.voidauth.core.VoidAuthOfflineAdmission;
import dev.voidauth.core.VoidAuthPasswordPolicy;
import dev.voidauth.core.VoidAuthPasswordStorage;
import dev.voidauth.core.VoidAuthPremiumAccountService;
import dev.voidauth.core.VoidAuthPremiumNameService;
import dev.voidauth.core.VoidAuthProfileVerifier;
import dev.voidauth.core.VoidAuthProviderVerifier;
import dev.voidauth.core.VoidAuthRateLimiter;
import dev.voidauth.core.VoidAuthRecoveryCrypto;
import dev.voidauth.core.VoidAuthRecoveryKey;
import dev.voidauth.core.VoidAuthRecoveryService;
import dev.voidauth.core.VoidAuthRecoveryCommand;
import dev.voidauth.core.VoidAuthLoginProtection;
import dev.voidauth.core.VoidAuthRuntimeConfig;
import dev.voidauth.core.VoidAuthSetupWizard;
import dev.voidauth.core.VoidAuthSessionStore;
import dev.voidauth.core.VoidAuthStorageConfig;
import io.github.retrooper.packetevents.factory.spigot.SpigotPacketEventsBuilder;
import io.papermc.paper.connection.PlayerConfigurationConnection;
import io.papermc.paper.event.connection.configuration.AsyncPlayerConnectionConfigureEvent;
import org.bukkit.event.player.AsyncPlayerChatEvent;
import io.papermc.paper.event.player.PlayerCustomClickEvent;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextDecoration;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import net.kyori.adventure.title.Title;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Mob;
import org.bukkit.entity.Player;
import org.bukkit.entity.Projectile;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.entity.EntityTargetLivingEntityEvent;
import org.bukkit.event.entity.PlayerDeathEvent;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.event.player.PlayerBucketEmptyEvent;
import org.bukkit.event.player.PlayerBucketFillEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEntityEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.NamespacedKey;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.plugin.RegisteredServiceProvider;
import org.bukkit.plugin.ServicePriority;
import org.bukkit.Registry;
import org.bukkit.Sound;
import org.jspecify.annotations.NonNull;

/** Bukkit adapter with explicit vanilla-online and verified offline-only modes. */
public final class VoidAuthBukkitPlugin extends JavaPlugin implements Listener {
    private VoidAuthIdentityMode identityMode = VoidAuthIdentityMode.ONLINE;
    private VoidAuthOfflineAdmission offlineAdmission;
    private VoidAuthProfileVerifier proxyVerifier;
    /** Provider-aware verifier (Mojang or Ely.by); null when it could not be built. */
    private VoidAuthProfileVerifier providerVerifier;
    private VoidAuthAccountStore accounts;
    private volatile VoidAuthAuthService auth;
    private volatile VoidAuthRecoveryService recovery;
    private volatile VoidAuthAuthKindSwitchService authKindSwitch;
    private VoidAuthAutoLoginService autoLogin;
    private VoidAuthSessionStore sessions;
    private VoidAuthRateLimiter limiter;
    private String storageMode = "unavailable";
    private int loginTimeoutSeconds = 45;
    private Sound successSound;
    private volatile VoidAuthMessages messages;
    /** Configurable title screens loaded from the {@code titles} section of config.yml. */
    private volatile TitleSettings titleSettings = TitleSettings.defaults();
    /** Server display name used by the built-in title fallbacks ({@code %server_name%}). */
    private volatile String serverName = "VoidAuth";
    private final @NonNull VoidAuthEventBus eventBus = new VoidAuthEventBus((type, failure) ->
            getLogger().warning("VoidAuth event listener failed for " + type.getSimpleName() + "."));
    private VoidAuthRuntimeConfig.Holder runtimeConfig;
    private final Set<UUID> activeOperations = ConcurrentHashMap.newKeySet();
    private final Semaphore passwordWorkers = new Semaphore(2);
    private final Map<UUID, UUID> connectionTokens = new ConcurrentHashMap<>();
    /** Admission of a verified original account; the identity kind tells which provider proved it. */
    private record PremiumTicket(UUID uuid, String name, String address, String identityKind,
            long expiresAt) { }
    private final Map<UUID, PremiumTicket> admittedPremium = new ConcurrentHashMap<>();
    private final Map<UUID, UUID> premiumSessions = new ConcurrentHashMap<>();
    /** Live Ely.by-verified sessions, so messages can name the proving provider. */
    private final Set<UUID> elybySessions = ConcurrentHashMap.newKeySet();
    /** Admins already guided into the setup wizard during this session. */
    private final Set<UUID> wizardOffered = ConcurrentHashMap.newKeySet();
    /**
     * Chat-login countdown displayed on the XP bar while authentication is pending: the bar
     * level counts the remaining seconds down and the bar fraction drains with them. The real
     * experience total is snapshotted and restored on authentication or disconnect, so the
     * countdown never eats earned XP.
     */
    private record LoginXpCountdown(long deadlineNanos, long totalNanos, int snapshotTotalExperience,
            int snapshotLevel, float snapshotProgress, int lastLevel, float lastProgress) {
        LoginXpCountdown(long deadlineNanos, long totalNanos, int snapshotTotalExperience,
                         int snapshotLevel, float snapshotProgress) {
            this(deadlineNanos, totalNanos, snapshotTotalExperience, snapshotLevel, snapshotProgress,
                    Integer.MIN_VALUE, Float.NaN);
        }

        LoginXpCountdown withDisplay(int level, float progress) {
            return new LoginXpCountdown(deadlineNanos, totalNanos, snapshotTotalExperience,
                    snapshotLevel, snapshotProgress, level, progress);
        }
    }
    private final Map<UUID, LoginXpCountdown> loginXpCountdowns = new ConcurrentHashMap<>();
    /** Flight permission snapshotted while a player is pending; restored on authentication. */
    private record FlightSnapshot(boolean allowFlight) { }
    private final Map<UUID, FlightSnapshot> flightSnapshots = new ConcurrentHashMap<>();
    /** Identity kind proved for each live premium session (Mojang or Ely.by). */
    private final Map<UUID, VoidAuthAccountStore.IdentityKind> premiumIdentityKinds =
            new ConcurrentHashMap<>();
    /** Account family of every live session, used by the welcome subtitle. */
    private final Map<UUID, AccountKind> accountKinds = new ConcurrentHashMap<>();
    private final VoidAuthPremiumLoginListener premiumLogin = new VoidAuthPremiumLoginListener();
    private ThreadPoolExecutor premiumWorkers;
    private VoidAuthConnectionLimiter connectionLimiter;
    private record PreJoinTicket(UUID accountUuid, String name, String address, boolean registration,
            long expiresAt) { }
    private static final class PreJoinAttempt {
        /** Paper configuration connection, held as Object so this class loads on Spigot too. */
        final Object connection;
        final UUID uuid;
        final UUID accountUuid;
        final String name;
        final String address;
        final boolean registered;
        final boolean original;
        /** Identity kind proved by the provider: Mojang, Ely.by or an offline name. */
        final VoidAuthAccountStore.IdentityKind identityKind;
        final boolean recoveryAvailable;
        final boolean canClose;
        volatile boolean recoveryMode;
        volatile boolean closed;
        final ArrayBlockingQueue<VoidAuthAuthService.Result> results = new ArrayBlockingQueue<>(1);
        final AtomicBoolean processing = new AtomicBoolean();

        PreJoinAttempt(Object connection, UUID uuid, UUID accountUuid, String name,
                String address, boolean registered, boolean original,
                VoidAuthAccountStore.IdentityKind identityKind, boolean recoveryAvailable, boolean canClose) {
            this.connection = connection;
            this.uuid = uuid;
            this.accountUuid = accountUuid;
            this.name = name;
            this.address = address;
            this.registered = registered;
            this.original = original;
            this.identityKind = identityKind;
            this.recoveryAvailable = recoveryAvailable;
            this.canClose = canClose;
        }
    }
    private final Map<UUID, PreJoinAttempt> preJoinAttempts = new ConcurrentHashMap<>();
    private final Map<UUID, PreJoinTicket> preJoinTickets = new ConcurrentHashMap<>();
    private final Set<UUID> forcedPreJoin = ConcurrentHashMap.newKeySet();
    private final Map<UUID, String> adminLoginChallenges = new ConcurrentHashMap<>();
    private final Set<UUID> primaryLoginVerified = ConcurrentHashMap.newKeySet();
    /** Impersonation settings (ticket TTL) loaded from the top-level {@code impersonacao} section. */
    private volatile VoidAuthImpersonationSettings impersonationSettings =
            VoidAuthImpersonationSettings.defaults();

    /** Per-player permission nodes that gate the offline security commands. */
    private static final String PERMISSION_LOGIN = "voidauth.use.login";
    private static final String PERMISSION_REGISTER = "voidauth.use.register";
    private static final String PERMISSION_CHANGE_PASSWORD = "voidauth.use.changepassword";
    private static final String PERMISSION_TWO_FACTOR = "voidauth.use.2fa";
    private static final String PERMISSION_LOGOUT = "voidauth.use.logout";

    private VoidAuthImpersonationTicket impersonationTickets;
    /** Background GitHub update checker; never part of the login flow. Null when it failed to start. */
    private VoidAuthBukkitUpdater updater;
    /** Experimental proxy bridge; absent unless explicitly configured. */
    private VoidAuthPaperProxyBridge proxyBridge;
    /** Initial setup wizard; null until configuration is complete. */
    private VoidAuthSetupWizard setupWizard;
    private boolean freshInstallAtStartup;
    private volatile boolean chatAuthentication;
    private VoidAuthViaClientProtocol viaClientProtocol;
    private VoidAuthWaitingWorldHandle waitingWorld;
    private final VoidAuthLoginProtection loginProtection = new VoidAuthLoginProtection();
    /** Handshake protocol versions per address, for the old-client chat fallback. */
    private VoidAuthClientVersionTracker clientVersions;
    /** Anti-abuse subsystem: per-address limits and the VPN blocklist. Null when it failed to start. */
    private VoidAuthAntiAbuseBukkit antiAbuse;
    private record ImpersonationAdmission(UUID playerUuid, UUID accountUuid, String name, String address,
            VoidAuthAccountStore.IdentityKind kind, String issuerName, long expiresAt) {
        boolean original() { return kind == VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM; }
        boolean matches(UUID uuid, String actualName, String actualAddress, long now) {
            return playerUuid.equals(uuid) && name.equalsIgnoreCase(actualName)
                    && address.equals(actualAddress) && expiresAt > now;
        }
    }
    private final Map<UUID, ImpersonationAdmission> impersonationAdmissions =
            new ConcurrentHashMap<>();
    private final Set<UUID> impersonating = ConcurrentHashMap.newKeySet();
    /** Impersonation sessions that entered an original account; they cannot use offline commands. */
    private final Set<UUID> originalImpersonating = ConcurrentHashMap.newKeySet();

    /** Title timings in ticks; a negative stay follows the configured login timeout. */
    private record TitleTimings(int fadeIn, int stay, int fadeOut) {
        int stayTicks(int timeoutSeconds) {
            return stay < 0 ? Math.max(1, timeoutSeconds * 20) : stay;
        }
    }

    /** Title screens shown before authentication and after a successful login or registration. */
    private record TitleSettings(boolean enabled, TitleTimings beforeAuth, TitleTimings afterAuth) {
        static TitleSettings defaults() {
            return new TitleSettings(true, new TitleTimings(10, -1, 10), new TitleTimings(10, 80, 10));
        }
    }

    /** Account families that receive their own subtitle on the welcome screen. */
    private enum AccountKind { ORIGINAL, PIRATE, BEDROCK, ELYBY }

    @Override public void onLoad() {
        VoidAuthLog4jFilter.install();
        PacketEvents.setAPI(SpigotPacketEventsBuilder.build(this));
        PacketEvents.getAPI().getSettings().checkForUpdates(false).debug(false);
        PacketEvents.getAPI().load();
        PacketEvents.getAPI().getEventManager().registerListener(premiumLogin);
        PacketEvents.getAPI().getEventManager().registerListener(new VoidAuthPasswordPacketListener());
        clientVersions = new VoidAuthClientVersionTracker();
        PacketEvents.getAPI().getEventManager().registerListener(clientVersions);
    }

    /** Plugin version across Paper (PluginMeta) and Spigot (description), reflectively. */
    private String pluginVersion() {
        try {
            Object meta = getClass().getMethod("getPluginMeta").invoke(this);
            return (String) meta.getClass().getMethod("getVersion").invoke(meta);
        } catch (ReflectiveOperationException ex) {
            return getDescription().getVersion();
        }
    }

    @Override public void onEnable() {
        if (getServer().getPluginManager().getPlugin("floodgate") != null) {
            getLogger().severe("This development build cannot accept Floodgate connections. Stopping the server to protect accounts.");
            getServer().shutdown();
            return;
        }
        try {
            // Migrates config.yml against the shipped template before anything reads it; fail-safe.
            VoidAuthConfigMigrator.migrate(getDataFolder().toPath(), pluginVersion(),
                    VoidAuthConfigMigrator.localizedTemplate(
                            getDataFolder().toPath().resolve("config.yml"), "/config-{lang}.yml", "/config.yml"),
                    System.getLogger("VoidAuth"));
            identityMode = VoidAuthIdentityMode.load(getDataFolder().toPath().resolve("config.yml"));
            VoidAuthPaperNetworkDetection.validate(identityMode);
            if (getServer().getOnlineMode() != (identityMode == VoidAuthIdentityMode.ONLINE))
                throw new IllegalArgumentException("Minecraft online-mode and VoidAuth identity-mode disagree");
            var storage = VoidAuthStorageConfig.load(getDataFolder().toPath());
            accounts = storage.open(getDataFolder().toPath(), System.getenv());
            runtimeConfig = new VoidAuthRuntimeConfig.Holder();
            var runtime = runtimeConfig.reload(getDataFolder().toPath().resolve("config.yml"));
            chatAuthentication = VoidAuthSetupWizard.usesChat(getDataFolder().toPath().resolve("config.yml"));
            // One provider-aware verifier for every external check: it asks Ely.by first when
            // the nickname is registered there and falls back to Mojang otherwise. With
            // elyby.habilitado=false it is exactly the plain Mojang verifier, so the default
            // behaviour does not change.
            VoidAuthProfileVerifier providerVerifier = identityMode == VoidAuthIdentityMode.PROXY
                    ? new VoidAuthMojangDirectVerifier(Clock.systemUTC())
                    : VoidAuthProviderVerifier.create(
                            Clock.systemUTC(), getDataFolder().toPath().resolve("config.yml"));
            this.providerVerifier = providerVerifier;
            if (identityMode == VoidAuthIdentityMode.PROXY || identityMode == VoidAuthIdentityMode.MIXED
                    || identityMode == VoidAuthIdentityMode.ONLINE_ONLY) {
                proxyVerifier = providerVerifier;
            }
            if (identityMode != VoidAuthIdentityMode.ONLINE)
                // Share the same verifier so the admission check reuses its cached profile
                // instead of issuing a second request for the same name to the same endpoint.
                offlineAdmission = new VoidAuthOfflineAdmission(accounts, providerVerifier);
            if (identityMode == VoidAuthIdentityMode.MIXED || identityMode == VoidAuthIdentityMode.ONLINE_ONLY) {
                premiumWorkers = new ThreadPoolExecutor(2, 2, 0,
                        TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(32),
                        task -> {
                            Thread thread = new Thread(task, "voidauth-premium");
                            thread.setDaemon(true);
                            return thread;
                        }, new ThreadPoolExecutor.AbortPolicy());
                premiumLogin.start(providerVerifier, premiumWorkers,
                        (name, address) -> impersonationTickets != null
                                && impersonationTickets.authorized(name, address));
            }
            connectionLimiter = runtime.newConnectionLimiter();
            loginTimeoutSeconds = runtime.loginTimeoutSeconds();
            successSound = resolveSuccessSoundOrDefault(runtime.successSound());
            storageMode = storage.mode().name();
            impersonationSettings = VoidAuthImpersonationSettings.load(
                    getDataFolder().toPath().resolve("config.yml"));
            impersonationTickets = new VoidAuthImpersonationTicket(Clock.systemUTC(),
                    impersonationSettings.ticketTtl());
            var policy = VoidAuthPasswordPolicy.load(getDataFolder().toPath().resolve("config.yml"));
            var passwordStorage = new VoidAuthPasswordStorage();
            auth = new VoidAuthAuthService(accounts, passwordStorage, Clock.systemUTC(), policy);
            sessions = new VoidAuthSessionStore(Clock.systemUTC(), Duration.ofMinutes(5));
            byte[] recoveryKey = VoidAuthRecoveryKey.loadOrCreate(getDataFolder().toPath(), System.getenv());
            recovery = new VoidAuthRecoveryService(accounts, sessions, passwordStorage, policy,
                    new VoidAuthRecoveryCrypto(recoveryKey, new SecureRandom()),
                    Clock.systemUTC(), new SecureRandom());
            authKindSwitch = new VoidAuthAuthKindSwitchService(accounts, passwordStorage, policy,
                    Clock.systemUTC());
            autoLogin = new VoidAuthAutoLoginService(accounts, sessions, Clock.systemUTC(), recoveryKey,
                    runtime.autoLoginOffline(), runtime.pirateSessions());
            Arrays.fill(recoveryKey, (byte) 0);
            startAntiAbuse();
            messages = VoidAuthMessages.load(this);
            premiumLogin.messages(messages);
            titleSettings = loadTitleSettings();
            serverName = loadServerName();
            limiter = runtime.newRateLimiter(Clock.systemUTC());
            setupWizard = VoidAuthSetupWizard.create(getDataFolder().toPath().resolve("config.yml"), DIALOG_API_AVAILABLE);
            if (setupWizard != null && !setupWizard.isFinished())
                getLogger().info(messages.getPlain("setup.first-start-notice"));
            freshInstallAtStartup = isFreshInstall();
            var bridgeConfig = VoidAuthProxyBridgeConfig.load(
                    getDataFolder().toPath().resolve("config.yml"), getDataFolder().toPath(), System.getenv());
            if (bridgeConfig.enabled()) {
                if (identityMode != VoidAuthIdentityMode.PROXY) {
                    throw new IllegalArgumentException("Proxy bridge requires PROXY identity mode");
                }
                byte[] secret = bridgeConfig.secret();
                try {
                    proxyBridge = new VoidAuthPaperProxyBridge(this, secret, bridgeConfig.loginServer(),
                            uuid -> sessions != null && sessions.isAuthenticated(uuid));
                } finally {
                    Arrays.fill(secret, (byte) 0);
                }
            }
            waitingWorld = VoidAuthWaitingWorlds.create(this, runtime.waitingWorld() && proxyBridge == null,
                    this::pending, () -> messageComponent(messages.get("auth-unavailable")));
            viaClientProtocol = VoidAuthViaClientProtocol.load(getServer().getPluginManager());
            startUpdateChecker();
            PacketEvents.getAPI().init();
            Bukkit.getPluginManager().registerEvents(new VoidAuthPendingGuardListener(this::pending), this);
            Bukkit.getPluginManager().registerEvents(
                    new VoidAuthEnrollmentChatGuard(() -> recovery, () -> messages), this);
            Bukkit.getPluginManager().registerEvents(this, this);
            if (DIALOG_API_AVAILABLE) {
                Bukkit.getPluginManager().registerEvents(new VoidAuthPaperConfigureListener(this), this);
                Bukkit.getPluginManager().registerEvents(new VoidAuthPaperClickListener(this), this);
                Bukkit.getPluginManager().registerEvents(new VoidAuthPaperCloseListener(this), this);
            }
            Bukkit.getServicesManager().register(VoidAuthApi.class, new VoidAuthApi(accounts, sessions),
                    this, ServicePriority.Normal);
            Bukkit.getServicesManager().register(VoidAuthEventBus.class, eventBus,
                    this, ServicePriority.Normal);
            Bukkit.getScheduler().runTaskTimer(this, () -> {
                limiter.cleanup();
                if (impersonationTickets != null) impersonationTickets.purgeExpired();
                long now = System.currentTimeMillis();
                impersonationAdmissions.entrySet().removeIf(entry -> entry.getValue().expiresAt() <= now);
                for (Player player : onlinePlayers()) {
                    if (sessions.isExpired(player.getUniqueId()))
                        player.kick(messageComponent(messages.get("session-expired", player.getName())));
                }
            }, 20L, 100L);
            Bukkit.getScheduler().runTaskTimer(this, this::tickLoginXpCountdowns, 10L, 10L);
        } catch (Exception ex) {
            // The cause is part of the answer: without it an operator can only guess which
            // configuration or storage problem stopped the server.
            getLogger().log(java.util.logging.Level.SEVERE,
                    "VoidAuth could not start; stopping the server to protect accounts.", ex);
            getServer().shutdown();
        }
    }

    /**
     * Resolver for the console and administrative lines, in the language configured in
     * {@code config.yml}. Falls back to the bundled English when the bundle is not loaded yet.
     */
    private VoidAuthMessageResolver consoleResolver() {
        VoidAuthMessages snapshot = messages;
        return snapshot == null ? VoidAuthMessageResolver.englishOnly() : snapshot.console();
    }

    /**
     * Starts the GitHub update checker in the background. Any failure is logged and swallowed:
     * updates must never prevent the plugin (and therefore authentication) from starting.
     */
    private void startUpdateChecker() {
        try {
            Path dataFolder = getDataFolder().toPath();
            Path pluginsFolder = dataFolder.getParent();
            updater = new VoidAuthBukkitUpdater(this, dataFolder, pluginsFolder, currentJarFile(),
                    pluginVersion(), consoleResolver());
            updater.start();
        } catch (Throwable t) {
            updater = null;
            getLogger().warning("VoidAuth update checker could not start (updates disabled, "
                    + "authentication unaffected): " + t);
        }
    }

    /**
     * Starts the anti-abuse subsystem (per-address account limits and the VPN/datacenter
     * blocklist). Any failure is logged and swallowed: the checks are fail-open and must never
     * prevent authentication from starting.
     */
    private void startAntiAbuse() {
        try {
            antiAbuse = VoidAuthAntiAbuseBukkit.install(this, accounts);
            antiAbuse.extraBypass(uuid -> {
                try {
                    // Pre-join there is no Player yet: the operator check inside the manager
                    // already covers admins; this only adds the permission for players that
                    // happen to be resolvable (permission managers may plug extraBypass too).
                    var online = Bukkit.getPlayer(uuid);
                    return online != null
                            && online.hasPermission(VoidAuthAntiAbuseListener.BYPASS_PERMISSION);
                } catch (Throwable t) {
                    // Best effort: without a permission manager only the operator check applies.
                    return false;
                }
            });
        } catch (Throwable t) {
            antiAbuse = null;
            getLogger().warning("VoidAuth anti-abuse could not start (checks disabled, "
                    + "authentication unaffected): " + t);
        }
    }

    /**
     * Synchronizes the stored name of a verified original (premium) account with the nickname
     * Mojang currently reports (config: authentication.rename-original-nick). Runs on the join
     * worker; any failure is logged in English and never blocks the login. Call only after a
     * cryptographic Mojang verification succeeded for this UUID: unverified, premium-pending and
     * offline (pirate) sessions are never renamed.
     */
    private void syncPremiumName(Player player, UUID premiumUuid) {
        if (!originalRenameEnabled()) return;
        String verifiedName = player.getName();
        try {
            var outcome = new VoidAuthPremiumNameService(accounts)
                    .sync(premiumUuid, verifiedName);
            switch (outcome.outcome()) {
                case RENAMED -> getLogger().info("VoidAuth: original account " + premiumUuid
                        + " renamed to " + verifiedName + " after Mojang verification.");
                case NAME_TAKEN -> getLogger().warning("VoidAuth: original account rename skipped for "
                        + premiumUuid + ": the name " + verifiedName
                        + " already belongs to another account. No account was modified.");
                default -> { return; }
            }
            boolean renamed = outcome.outcome()
                    == VoidAuthPremiumNameService.Outcome.RENAMED;
            UUID token = connectionTokens.get(player.getUniqueId());
            Bukkit.getScheduler().runTask(this, () -> {
                if (token == null || !token.equals(connectionTokens.get(player.getUniqueId())) || !player.isOnline()) return;
                try {
                    VoidAuthChat.send(player, messages.component(renamed ? "premium-name-updated" : "premium-name-conflict",
                            Map.of("old", outcome.previousName(), "new", outcome.requestedName())));
                } catch (RuntimeException ex) {
                    // The language bundle may not carry the rename keys yet; never block the join.
                }
            });
        } catch (Exception ex) {
            getLogger().warning("VoidAuth: original account rename could not be applied; the login continues.");
        }
    }

    /** Reads {@code authentication.rename-original-nick}; missing values keep the default (enabled). */
    private boolean originalRenameEnabled() {
        return VoidAuthPremiumNameService.renameEnabled(
                getDataFolder().toPath().resolve("config.yml"));
    }

    /** Best-effort path of the jar this plugin was loaded from; null when it cannot be determined. */
    private Path currentJarFile() {
        try {
            return Path.of(VoidAuthBukkitPlugin.class.getProtectionDomain().getCodeSource()
                    .getLocation().toURI());
        } catch (Exception ex) {
            return null;
        }
    }

    @Override public void onDisable() {
        if (proxyBridge != null) {
            proxyBridge.close();
            proxyBridge = null;
        }
        VoidAuthLog4jFilter.uninstall();
        if (updater != null) updater.shutdown();
        if (antiAbuse != null) antiAbuse.shutdown();
        premiumLogin.stop();
        proxyVerifier = null;
        providerVerifier = null;
        if (premiumWorkers != null) premiumWorkers.shutdownNow();
        admittedPremium.clear();
        premiumSessions.clear();
        premiumIdentityKinds.clear();
        accountKinds.clear();
        preJoinAttempts.clear();
        preJoinTickets.clear();
        forcedPreJoin.clear();
        adminLoginChallenges.clear();
        primaryLoginVerified.clear();
        impersonationAdmissions.clear();
        impersonating.clear();
        originalImpersonating.clear();
        if (impersonationTickets != null) impersonationTickets.clear();
        eventBus.clear();
        Bukkit.getServicesManager().unregisterAll(this);
        if (accounts != null) accounts.close();
        if (PacketEvents.getAPI() != null) PacketEvents.getAPI().terminate();
    }

    @Override public List<String> onTabComplete(@NonNull CommandSender sender,
            @NonNull Command command, @NonNull String alias, String @NonNull [] args) {
        if ((command.getName().equalsIgnoreCase("premium") || command.getName().equalsIgnoreCase("elyby"))
                && args.length == 1) {
            return args[0].toLowerCase(Locale.ROOT).startsWith("c")
                    ? List.of("cancel") : List.of();
        }
        if (command.getName().equalsIgnoreCase("2fa") && args.length == 1) {
            String prefix = args[0].toLowerCase(Locale.ROOT);
            return List.of("setup", "confirm", "cancel").stream()
                    .filter(option -> option.startsWith(prefix)).toList();
        }
        if (command.getName().equalsIgnoreCase("2fa") && args.length == 2
                && args[0].equalsIgnoreCase("cancel") && sender.hasPermission("voidauth.admin")) {
            String prefix = args[1].toLowerCase(Locale.ROOT);
            return matchingOptions(onlinePlayerNames(), prefix);
        }
        if (command.getName().equalsIgnoreCase("forcelogin") && sender.hasPermission("voidauth.impersonate")
                && args.length == 1) {
            String typePrefix = args[0].toLowerCase(Locale.ROOT);
            return List.of("pirata", "original", "bedrock").stream()
                    .filter(option -> option.startsWith(typePrefix)).toList();
        }
        if (!command.getName().equalsIgnoreCase("voidauth") || !sender.hasPermission("voidauth.admin"))
            return List.of();
        List<String> options = args.length == 1 ? List.of("status", "reload", "debug", "admin",
                        "verify", "forcelogin", "delete", "unregister", "dupeip", "register", "changepass",
                        "export", "import", "update", "help")
                : args.length == 2 && args[0].equalsIgnoreCase("setup") ? List.of("cancel", "choose")
                : args.length == 2 && args[0].equalsIgnoreCase("admin") ? List.of("info", "list")
                : args.length == 2 && args[0].equalsIgnoreCase("update")
                        ? List.of("status", "confirm", "download", "authorize", "revoke", "apply", "help")
                : args.length == 2 && args[0].equalsIgnoreCase("forcelogin")
                        ? List.of("pirata", "original", "bedrock")
                : args.length == 2 && args[0].equalsIgnoreCase("import")
                        ? List.of("voidauth", "nlogin", "openlogin", "authme", "fastlogin", "librelogin")
                : args.length == 3 && args[0].equalsIgnoreCase("admin")
                        && args[1].equalsIgnoreCase("info")
                         ? onlinePlayerNames()
                : List.of();
        String prefix = args.length == 0 ? "" : args[args.length - 1].toLowerCase(Locale.ROOT);
        return options.stream().filter(option -> option.startsWith(prefix)).toList();
    }

    private static Sound resolveSound(String name) throws ReflectiveOperationException {
        if ("NONE".equalsIgnoreCase(name)) return null;
        if (name == null || name.isBlank()) throw new IllegalArgumentException("Sound name is empty");
        NamespacedKey key = NamespacedKey.fromString(name.toLowerCase(Locale.ROOT));
        Sound sound = null;
        if (key != null) {
            try {
                sound = Registry.SOUND_EVENT.get(key);
            } catch (Throwable ignored) {
                // Spigot/CraftBukkit registries have no SOUND_EVENT field; enum lookup below.
            }
        }
        if (sound != null) return sound;
        try {
            return (Sound) Sound.class.getField(name.toUpperCase(Locale.ROOT)).get(null);
        } catch (NoSuchFieldException ex) {
            throw new IllegalArgumentException("Unknown authentication sound");
        }
    }

    /**
     * Resolves the success sound without ever blocking authentication: an unknown or mistyped
     * name (the shipped template once carried {@code ...levelupE}) logs a warning and falls back
     * to the default levelup sound instead of stopping the plugin.
     */
    private Sound resolveSuccessSoundOrDefault(String name) {
        try {
            return resolveSound(name);
        } catch (Exception ex) {
            getLogger().warning("Unknown success-sound '" + name + "'; using the default levelup sound.");
            try {
                return resolveSound("minecraft:entity.player.levelup");
            } catch (Exception ignored) {
                return null;
            }
        }
    }

    /**
     * Fires the pre-login event. An empty result means the login may proceed; a present
     * value means it was cancelled, possibly without a reason.
     */
    private Optional<String> preLoginCancellation(UUID uuid, String name) {
        var event = new VoidAuthPreLoginEvent(uuid, name);
        eventBus.dispatch(event);
        return event.isCancelled() ? Optional.of(event.getCancelReason().orElse("")) : Optional.empty();
    }

    /** Fires the pre-register event with the same cancellation contract as pre-login. */
    private Optional<String> preRegisterCancellation(UUID uuid, String name) {
        var event = new VoidAuthPreRegisterEvent(uuid, name);
        eventBus.dispatch(event);
        return event.isCancelled() ? Optional.of(event.getCancelReason().orElse("")) : Optional.empty();
    }

    private @NonNull String cancellationMessage(Optional<String> cancellation, String action) {
        return Objects.requireNonNull(cancellation.map(reason -> reason.trim()).filter(reason -> !reason.isEmpty())
                .map(reason -> messages.get("event-cancelled-reason").replace("{reason}", reason))
                .orElse(messages.get(action.equals("registration")
                        ? "event-registration-cancelled" : "event-login-cancelled")));
    }

    /** Translates an authentication failure result into a player-facing message. */
    private String authResultMessage(VoidAuthAuthService.Result result) {
        return messages.get("auth-result-" + result.name().toLowerCase(Locale.ROOT).replace('_', '-'));
    }

    private boolean pending(Player player) {
        return sessions == null || !sessions.isAuthenticated(player.getUniqueId());
    }

    private static boolean loginAdmin(Player player) {
        return player.isOp() || player.hasPermission("voidauth.admin");
    }

    private boolean requiresAdmin2fa(Player player) {
        return runtimeConfig.current().requireAdmin2fa() && loginAdmin(player);
    }

    /**
     * The Dialog API exists only on Paper 1.21.6+ (and forks carrying it). Servers
     * without it (older Paper, Spigot/CraftBukkit) always use chat login, and the
     * setup wizard never asks the chat-vs-form question there.
     */
    static final boolean DIALOG_API_AVAILABLE = hasClass("io.papermc.paper.dialog.Dialog");

    private static boolean hasClass(String name) {
        try {
            Class.forName(name);
            return true;
        } catch (ClassNotFoundException ex) {
            return false;
        }
    }

    /**
     * {@code PlayerConfigurationConnection.isConnected()} only exists on newer Paper
     * (26.x). On 1.21.x there is no liveness query, so the connection object itself
     * is treated as connected (a dead one fails later disconnect/dialog calls safely).
     */
    private static boolean configConnected(Object connectionObject) {
        try {
            return (Boolean) PlayerConfigurationConnection.class.getMethod("isConnected").invoke(connectionObject);
        } catch (ReflectiveOperationException ex) {
            return true;
        }
    }

    /** True when the client can render Paper dialogs (1.21.6+); unknown versions keep the form. */
    private boolean dialogSupported(Object connectionObject) {
        PlayerConfigurationConnection connection = (PlayerConfigurationConnection) connectionObject;
        if (!DIALOG_API_AVAILABLE) return false;
        Integer originalProtocol = viaClientProtocol == null ? null : viaClientProtocol.get(connection.getProfile().getId());
        return clientVersions == null || clientVersions.supportsDialogs(connection.getAddress(), originalProtocol);
    }

    /**
     * Starts the pre-configuration guidance automatically for a proven operator/admin while
     * setup is unfinished: no command is needed, and the wizard opens once per session.
     * An unverified offline nickname is never trusted with it.
     */
    private void offerSetupIfFreshInstall(Player player) {
        startGuidedSetup(player);
    }

    /**
     * Starts the first-run pre-configuration for a proven operator/admin. Returns true when
     * the wizard now owns the player (still held in the waiting world); the caller must not
     * teleport to gameplay until the wizard completes or is cancelled.
     */
    private boolean startGuidedSetup(Player player) {
        if (setupWizard == null || setupWizard.isFinished()) return false;
        if (!player.isOp() && !player.hasPermission("voidauth.admin")) return false;
        if (!wizardOffered.add(player.getUniqueId())) return false;
        VoidAuthSetupWizard.Step step;
        try {
            step = setupWizard.start(player.getUniqueId(), true);
        } catch (Exception ex) {
            getLogger().warning("Unable to save VoidAuth setup progress: " + ex.getClass().getSimpleName());
            return false;
        }
        if (step == null || step == VoidAuthSetupWizard.Step.COMPLETED) return false;
        clearWizardMobTargets(player);
        VoidAuthChat.send(player, messages.component("setup.admin-confirmed", player.getName()));
        VoidAuthSetupButtons.show(player, step, currentMessages(), DIALOG_API_AVAILABLE);
        return true;
    }

    /**
     * While the first-run wizard owns the player in chat, hostile mobs must not hunt them down
     * and gather around waiting for damage to be released afterwards: the configuring player
     * stays untargetable until the wizard finishes or is cancelled.
     */
    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true)
    public void onEntityTarget(EntityTargetLivingEntityEvent event) {
        if (event.getTarget() instanceof Player player && setupWizard != null
                && setupWizard.isActive(player.getUniqueId())) {
            event.setCancelled(true);
        }
    }

    /** Drops every nearby mob's current target on {@code player} when the wizard takes over. */
    private void clearWizardMobTargets(Player player) {
        for (var entity : player.getNearbyEntities(48, 48, 48)) {
            if (entity instanceof Mob mob && player.equals(mob.getTarget())) {
                mob.setTarget(null);
            }
        }
    }

    /** A fresh install has no registered accounts; existing installs are never re-offered. */
    private boolean isFreshInstall() {
        try {
            return accounts != null && accounts.list(0, 1).isEmpty();
        } catch (Exception ex) {
            return false;
        }
    }

    /**
     * Returns the permission node that gates an offline security command.
     *
     * @param command the normalized command name
     * @return the permission node, or {@code null} when the command is not gated
     */
    private static String commandPermission(String command) {
        if (command == null) return null;
        return switch (command) {
            case "login" -> PERMISSION_LOGIN;
            case "register" -> PERMISSION_REGISTER;
            case "changepassword" -> PERMISSION_CHANGE_PASSWORD;
            case "2fa", "recovery" -> PERMISSION_TWO_FACTOR;
            default -> null;
        };
    }

    /** Reports whether the sender may use an offline security command. */
    private static boolean hasCommandPermission(CommandSender sender, String command) {
        String permission = commandPermission(command);
        return permission == null || sender.hasPermission(permission);
    }

    /**
     * Reports whether the connection is an original (verified) session.
     *
     * <p>Online mode, verified premium sessions and administrative impersonation of an original
     * account all identify the player as the owner of the account, so the offline security
     * commands never apply to them.</p>
     */
    private boolean originalSession(UUID uuid) {
        if (uuid == null) return false;
        if (identityMode == VoidAuthIdentityMode.ONLINE) return true;
        if (premiumSessions.containsKey(uuid)) return true;
        return originalImpersonating.contains(uuid);
    }

    /**
     * Builds the response the server sends for a command the sender may not use.
     *
     * <p>The wording and the highlighting mirror the vanilla Brigadier answer for an unknown
     * command, so a denied permission is indistinguishable from a command that does not exist.
     * Only the command label is echoed, never the arguments, which may hold a password.</p>
     */
    private static Component unknownCommand(String commandLabel) {
        Component error = Component.translatable("command.unknown.command").color(NamedTextColor.RED);
        Component context = Component.text(commandLabel == null ? "" : commandLabel,
                        NamedTextColor.RED)
                .decorate(TextDecoration.UNDERLINED)
                .append(Component.translatable("command.context.here").color(NamedTextColor.RED)
                        .decorate(TextDecoration.ITALIC));
        return error.append(Component.newline()).append(context);
    }

    /** Reports whether the account owns an authenticator enrollment. */
    private boolean recoveryEnrolled(UUID accountUuid) {
        if (accountUuid == null || accounts == null) return false;
        try {
            return accounts.recovery(accountUuid).isPresent();
        } catch (Exception ex) {
            return false;
        }
    }

    /**
     * First-login anti-conflict check for login hooks that cannot throw checked
     * SQL exceptions from stream lambdas: true when [name] already belongs to an
     * account whose first form is foreign to [identityKind]. Storage errors fail
     * closed (true) so a foreign offline login never slips through on a hiccup.
     */
    private boolean hasForeignFirstForm(String name, String identityKind) {
        try {
            var owner = accounts.findByName(name);
            return owner.isPresent()
                    && accounts.hasForeignJavaForm(owner.get().uuid(), identityKind);
        } catch (Exception ex) {
            return true;
        }
    }

    @Override public boolean onCommand(@NonNull CommandSender sender,
            @NonNull Command command, @NonNull String label, String @NonNull [] args) {
        if (sender instanceof Player player && pending(player)) {
            VoidAuthChat.send(player, messages.component("command-login-required"));
            return true;
        }
        if (command.getName().equalsIgnoreCase("forcelogin")) {
            forceOrImpersonate(sender, args);
            return true;
        }
        if (command.getName().equalsIgnoreCase("premium")) {
            if (sender instanceof Player player) {
                if (impersonationBlocks(player)) {
                    VoidAuthChat.send(player, messages.component("impersonation-action-blocked"));
                    return true;
                }
                activatePremium(player, args);
            } else VoidAuthChat.send(sender, messages.component("command-requires-player"));
            return true;
        }
        if (command.getName().equalsIgnoreCase("authmode")) {
            if (sender instanceof Player player) {
                handleAuthMode(player, args.length == 0 ? "authmode"
                        : "authmode " + String.join(" ", args));
            } else VoidAuthChat.send(sender, messages.component("command-requires-player"));
            return true;
        }
        if (command.getName().equalsIgnoreCase("elyby")) {
            if (sender instanceof Player player) {
                if (impersonationBlocks(player)) {
                    VoidAuthChat.send(player, messages.component("impersonation-action-blocked"));
                    return true;
                }
                activateElyby(player, args);
            } else VoidAuthChat.send(sender, messages.component("command-requires-player"));
            return true;
        }
        if (command.getName().equalsIgnoreCase("logout")) {
            if (!sender.hasPermission(PERMISSION_LOGOUT)) {
                sender.sendMessage(unknownCommand(command.getName()));
                return true;
            }
            if (!(sender instanceof Player player)) VoidAuthChat.send(sender, messages.component("command-requires-player"));
            else if (args.length != 0) VoidAuthChat.send(player, messages.component("usage-logout"));
            else if (pending(player)) VoidAuthChat.send(player, messages.component("command-login-required"));
            else if (impersonationBlocks(player)) VoidAuthChat.send(player, messages.component("impersonation-action-blocked"));
            else {
                UUID uuid = player.getUniqueId();
                UUID accountUuid = sessions.accountUuid(uuid).orElse(null);
                UUID token = connectionTokens.get(uuid);
                Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                    boolean revoked = false;
                    try { if (accountUuid != null) accounts.revokeTrust(accountUuid); }
                    catch (Exception ex) { getLogger().warning("Could not revoke trusted login on logout."); }
                    if (accountUuid != null) {
                        try { revoked = accounts.trust(accountUuid).isEmpty(); }
                        catch (Exception ex) { revoked = false; }
                    }
                    boolean success = revoked;
                    Bukkit.getScheduler().runTask(this, () -> {
                        if (token == null || !token.equals(connectionTokens.get(uuid)) || !player.isOnline()) return;
            if (success) player.kick(messageComponent(messages.get("logout-session-ended")));
                        else VoidAuthChat.send(player, messages.component("logout-failed"));
                    });
                });
            }
            return true;
        }
        if (!command.getName().equalsIgnoreCase("voidauth")) {
            String securityCommand = passwordCommandName(command.getName());
            if (commandPermission(securityCommand) != null) {
                if (!hasCommandPermission(sender, securityCommand)) {
                    sender.sendMessage(unknownCommand(command.getName()));
                    return true;
                }
                if (sender instanceof Player player && originalSession(player.getUniqueId())) {
                    VoidAuthChat.send(player, messages.component("original-session-command-blocked"));
                    return true;
                }
            }
            VoidAuthChat.send(sender, messages.component("command-password-requires-player"));
            return true;
        }
        if (args.length > 0 && Set.of("verify", "forcelogin", "delete", "unregister",
                "dupeip", "register", "changepass", "export", "import").contains(args[0].toLowerCase(Locale.ROOT))) {
            handleAdminCommands(sender, args);
            return true;
        }
        if (!sender.hasPermission("voidauth.admin")) {
            // A bare /voidauth (or /voidauth help) lists what this player may use instead of a
            // bare denial; any other subcommand stays a plain permission refusal.
            if (args.length == 0 || args[0].equalsIgnoreCase("help"))
                new VoidAuthCommandHelp(consoleResolver()).player().forEach(sender::sendMessage);
            else VoidAuthChat.send(sender, messages.component("command-permission-denied"));
            return true;
        }
        if (args.length >= 1 && args[0].equalsIgnoreCase("update")) {
            if (!sender.hasPermission("voidauth.command.update")) {
                VoidAuthChat.send(sender, messages.component("command-permission-denied"));
                return true;
            }
            if (updater == null) {
                VoidAuthChat.send(sender, messages.component("command-update-unavailable"));
                return true;
            }
            updater.handleCommand(sender, args);
            return true;
        }
        if ((args.length == 2 || args.length == 3) && args[0].equalsIgnoreCase("admin")
                && args[1].equalsIgnoreCase("list")) {
            int page;
            try {
                page = args.length == 3 ? Integer.parseInt(args[2]) : 1;
                if (page < 1 || page > 1000000) throw new IllegalArgumentException();
            } catch (IllegalArgumentException ex) {
                VoidAuthChat.send(sender, messages.component("command-page-range"));
                return true;
            }
            RegisteredServiceProvider<?> registration =
                    Bukkit.getServicesManager().getRegistration(VoidAuthApi.class);
            if (registration == null || !(registration.getProvider() instanceof VoidAuthApi api)) {
                VoidAuthChat.send(sender, messages.component("auth-unavailable"));
                return true;
            }
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                List<String> output = new ArrayList<>();
                try {
                    var entries = api.listAccounts((page - 1) * 10, 11);
                    output.add(messages.get("command-admin-list-page", Map.of("page", String.valueOf(page))));
                    entries.stream().limit(10).forEach(entry -> output.add(entry.name() + " (" + entry.uuid() + ")"));
                    if (entries.isEmpty()) output.add(messages.get("command-admin-list-empty"));
                    if (entries.size() > 10) output.add(messages.get("command-admin-list-next",
                            Map.of("page", String.valueOf(page + 1))));
                } catch (Exception ex) {
                    output.clear();
                    output.add(messages.get("storage-unavailable"));
                }
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> {
                    if (sender.hasPermission("voidauth.admin")) output.forEach(sender::sendMessage);
                });
            });
            return true;
        }
        if (args.length == 3 && args[0].equalsIgnoreCase("admin") && args[1].equalsIgnoreCase("info")) {
            UUID directId = null;
            try {
                UUID parsed = UUID.fromString(args[2]);
                if (parsed.toString().equalsIgnoreCase(args[2])) directId = parsed;
            } catch (IllegalArgumentException ignored) {
                // Not a UUID: fall through to the nickname lookup below.
            }
            final UUID requestedId = directId;
            final String requestedName = requestedId == null ? args[2] : null;
            if (requestedName != null && !requestedName.matches("[A-Za-z0-9_]{3,16}")) {
                VoidAuthChat.send(sender, messages.component("command-enter-account"));
                return true;
            }
            if (accounts == null) { VoidAuthChat.send(sender, messages.component("storage-unavailable")); return true; }
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                List<String> lines = new ArrayList<>();
                try {
                    UUID lookupId = requestedId == null ? null
                            : sessions == null ? requestedId
                            : sessions.accountUuid(requestedId).orElse(requestedId);
                    var account = requestedId == null ? accounts.findByName(requestedName)
                            : accounts.find(lookupId);
                    if (account.isEmpty()) lines.add(messages.get("command-account-not-found"));
                    else {
                        var info = account.get();
                        lines.add(messages.get("command-account-summary", Map.of(
                                "name", info.name(), "uuid", String.valueOf(info.uuid()),
                                "created", String.valueOf(Instant.ofEpochMilli(info.createdAt())))));
                        lines.add(messages.get("command-account-password-line", Map.of(
                                "password", messages.get(info.passwordHash()
                                                .equals(VoidAuthAccountStore.UNREGISTERED_HASH)
                                        ? "command-password-not-registered" : "command-password-registered"),
                                "twoFactor", messages.get(recoveryEnrolled(info.uuid())
                                        ? "command-2fa-enabled" : "command-2fa-disabled"))));
                        int bound = 0;
                        for (var kind : VoidAuthAccountStore.IdentityKind.values()) {
                            var external = accounts.findIdentity(kind, info.uuid());
                            if (external.isPresent()) {
                                bound++;
                                lines.add(messages.get("command-account-identity-line", Map.of(
                                        "kind", String.valueOf(kind), "uuid", String.valueOf(external.get()))));
                            }
                        }
                        if (bound == 0) lines.add(messages.get("command-account-identities-none"));
                    }
                } catch (Exception ex) {
                    lines.clear();
                    lines.add(messages.get("storage-unavailable"));
                }
                List<String> output = List.copyOf(lines);
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> {
                    if (sender.hasPermission("voidauth.admin")) output.forEach(sender::sendMessage);
                });
            });
            return true;
        }
        if (args.length == 1 && args[0].equalsIgnoreCase("reload")) {
            try {
                // Relocalize the config comments (and pick up new keys) when the language
                // changed, so YAML/wizard edits follow immediately instead of only on restart.
                VoidAuthConfigMigrator.migrate(getDataFolder().toPath(), pluginVersion(),
                        VoidAuthConfigMigrator.localizedTemplate(
                                getDataFolder().toPath().resolve("config.yml"), "/config-{lang}.yml", "/config.yml"),
                        System.getLogger("VoidAuth"));
                var runtime = VoidAuthRuntimeConfig.load(getDataFolder().toPath().resolve("config.yml"));
                var policy = VoidAuthPasswordPolicy.load(
                        getDataFolder().toPath().resolve("config.yml"));
                var newMessages = VoidAuthMessages.load(this);
                boolean newChatAuthentication = VoidAuthSetupWizard.usesChat(
                        getDataFolder().toPath().resolve("config.yml"));
                var passwordStorage = new VoidAuthPasswordStorage();
                byte[] recoveryKey = VoidAuthRecoveryKey.loadOrCreate(getDataFolder().toPath(), System.getenv());
                var recoveryCrypto = new VoidAuthRecoveryCrypto(recoveryKey, new SecureRandom());
                Arrays.fill(recoveryKey, (byte) 0);
                auth = new VoidAuthAuthService(accounts, passwordStorage, Clock.systemUTC(), policy);
                authKindSwitch = new VoidAuthAuthKindSwitchService(accounts, passwordStorage, policy,
                        Clock.systemUTC());
                recovery.reconfigure(policy, recoveryCrypto);
                messages = newMessages;
                chatAuthentication = newChatAuthentication;
                premiumLogin.messages(newMessages);
                boolean enablingAdmin2fa = runtime.requireAdmin2fa() && !runtimeConfig.current().requireAdmin2fa();
                runtimeConfig.update(runtime);
                if (enablingAdmin2fa) {
                    for (Player player : onlinePlayers()) {
                        if (loginAdmin(player)) player.kick(messages.component("admin-2fa-reconnect"));
                    }
                }
                autoLogin.setAutoLoginOffline(runtime.autoLoginOffline());
                autoLogin.setPirateSessions(runtime.pirateSessions());
                loginTimeoutSeconds = runtime.loginTimeoutSeconds();
                successSound = resolveSuccessSoundOrDefault(runtime.successSound());
                limiter = runtime.newRateLimiter(Clock.systemUTC());
                impersonationSettings = VoidAuthImpersonationSettings.load(
                        getDataFolder().toPath().resolve("config.yml"));
                if (impersonationTickets != null) impersonationTickets.updateTtl(impersonationSettings.ticketTtl());
                titleSettings = loadTitleSettings();
                serverName = loadServerName();
                if (updater != null) updater.reload();
                if (antiAbuse != null) {
                    try {
                        antiAbuse.reload();
                    } catch (IOException ex) {
                        VoidAuthChat.send(sender, messages.component("command-reload-anti-abuse-failed"));
                    }
                }
                VoidAuthChat.send(sender, messages.component("command-reload-success"));
            } catch (Exception ex) {
                VoidAuthChat.send(sender, messages.component("command-reload-invalid"));
            }
            return true;
        }
        if (args.length == 1 && args[0].equalsIgnoreCase("debug")) {
            VoidAuthChat.send(sender, messages.component("command-pool-status",
                    Map.of("status", accounts == null
                            ? messages.get("command-state-unavailable") : String.valueOf(accounts.status()))));
            VoidAuthChat.send(sender, messages.component("command-rate-limit-status",
                    Map.of("status", limiter == null
                            ? messages.get("command-state-unavailable") : String.valueOf(limiter.status()))));
            VoidAuthChat.send(sender, messages.component("command-identity-status",
                    Map.of("identity", String.valueOf(identityMode),
                            "operations", String.valueOf(activeOperations.size()))));
            return true;
        }
        if (args.length > 0 && args[0].equalsIgnoreCase("setup")) {
            if (!(sender instanceof Player player)) {
                VoidAuthChat.send(sender, messages.component("command-setup-in-game-only"));
                return true;
            }
            if (!player.isOp() && !player.hasPermission("voidauth.admin")) {
                VoidAuthChat.send(player, messages.component("setup.admin-only"));
                return true;
            }
            if (pending(player) && !originalSession(player.getUniqueId())) {
                // The wizard is keyed by UUID and only starts for a proven identity: an
                // unauthenticated nickname in offline mode is never trusted with it.
                VoidAuthChat.send(player, messages.component("command-login-required"));
                return true;
            }
            if (args.length == 1) {
                VoidAuthSetupWizard.Step step;
                try {
                    step = setupWizard.start(player.getUniqueId(),
                            !pending(player) || originalSession(player.getUniqueId()));
                } catch (Exception ex) {
                    getLogger().warning("Unable to save VoidAuth setup progress: " + ex.getClass().getSimpleName());
                    VoidAuthChat.send(player, messages.component("storage-unavailable"));
                    return true;
                }
                if (step == null) {
                    // Identity could not be proven (e.g. unverified nickname in offline mode).
                    VoidAuthChat.send(player, messages.component("setup.identity-unproven"));
                    return true;
                }
                if (step == VoidAuthSetupWizard.Step.COMPLETED) {
                    VoidAuthChat.send(player, messages.component("setup.nothing-to-do"));
                    return true;
                }
                clearWizardMobTargets(player);
                VoidAuthSetupButtons.show(player, step, currentMessages(), DIALOG_API_AVAILABLE);
            } else if (args.length == 2 && args[1].equalsIgnoreCase("cancel")) {
                setupWizard.cancel(player.getUniqueId());
                wizardOffered.remove(player.getUniqueId());
                VoidAuthChat.send(player, messages.component("setup.cancelled"));
                if (!pending(player)) finishPlacement(player);
            } else if (args.length == 3 && args[1].equalsIgnoreCase("choose")) {
                advanceSetup(player, args[2], true);
            } else {
                VoidAuthChat.send(player, messages.component("setup.invalid-response"));
            }
            return true;
        }
        if (args.length == 1 && args[0].equalsIgnoreCase("help")) {
            new VoidAuthCommandHelp(consoleResolver()).paper().forEach(sender::sendMessage);
            return true;
        }
        if (args.length != 1 || !args[0].equalsIgnoreCase("status")) {
            // The old one-line usage only listed the names, so the owner had to guess what each
            // command did. Every command now gets its own line with a short description.
            new VoidAuthCommandHelp(consoleResolver()).paper().forEach(sender::sendMessage);
            return true;
        }
        var authenticatedPlayers = Bukkit.getOnlinePlayers().stream()
                .filter(player -> !pending(player)).toList();
        long authenticated = authenticatedPlayers.size();
            VoidAuthChat.send(sender, messages.component("command-version-status",
                Map.of("version", pluginVersion(), "state",
                        messages.get(accounts != null && sessions != null
                                ? "command-state-running" : "command-state-unavailable"))));
        VoidAuthChat.send(sender, messages.component("command-storage-status",
                Map.of("storage", storageMode, "authenticated", String.valueOf(authenticated),
                        "online", String.valueOf(Bukkit.getOnlinePlayers().size()))));
        if (!authenticatedPlayers.isEmpty()) {
            String names = authenticatedPlayers.stream().map(Player::getName).sorted()
                    .collect(java.util.stream.Collectors.joining(", "));
            VoidAuthChat.send(sender, messages.component("command-authenticated-list",
                    Map.of("names", names)));
        }
        return true;
    }

    private void handleAdminCommands(CommandSender sender, String[] args) {
        if (!sender.hasPermission("voidauth.admin")) {
            VoidAuthChat.send(sender, messages.component("command-permission-denied"));
            return;
        }
        if (args.length == 3 && args[0].equalsIgnoreCase("import")) {
            legacyImport(sender, args[1], args[2]);
            return;
        }
        if (args.length == 2 && (args[0].equalsIgnoreCase("export") || args[0].equalsIgnoreCase("import"))) {
            exportOrImportAccounts(sender, args[0].equalsIgnoreCase("export"), args[1]);
            return;
        }
        if (args.length >= 2 && args.length <= 3 && args[0].equalsIgnoreCase("forcelogin")) {
            forceOrImpersonate(sender, Arrays.copyOfRange(args, 1, args.length));
            return;
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("verify")) {
            if (accounts == null) { VoidAuthChat.send(sender, messages.component("storage-unavailable")); return; }
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                String response;
                try {
                    var account = accounts.findByName(args[1]);
                    response = account.map(value -> messages.get("command-account-summary", Map.of(
                                    "name", value.name(), "uuid", String.valueOf(value.uuid()),
                                    "created", String.valueOf(Instant.ofEpochMilli(value.createdAt())))))
                            .orElseGet(() -> messages.get("command-account-not-found"));
                } catch (Exception ex) { response = messages.get("storage-unavailable"); }
                String result = response;
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> {
                    if (sender.hasPermission("voidauth.admin")) sender.sendMessage(result);
                });
            });
            return;
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("delete")) {
            if (sender instanceof Player) {
                VoidAuthChat.send(sender, messages.component("command-delete-console-only"));
                return;
            }
            if (!sender.hasPermission("voidauth.command.delete")) {
                VoidAuthChat.send(sender, messages.component("command-permission-denied"));
                return;
            }
            if (accounts == null) { VoidAuthChat.send(sender, messages.component("storage-unavailable")); return; }
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                UUID deletedId = null;
                String message;
                try {
                    var account = accounts.findByName(args[1]);
                    if (account.isEmpty()) message = messages.get("command-account-not-found");
                    else if (accounts.delete(account.get().uuid(), account.get().passwordHash())) {
                        deletedId = account.get().uuid();
                        message = messages.get("command-account-deleted", Map.of("name", account.get().name()));
                    } else message = messages.get("command-account-changed");
                } catch (Exception ex) { message = messages.get("storage-unavailable"); }
                UUID removed = deletedId;
                String result = message;
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> {
                    if (removed != null) for (Player online : onlinePlayers()) {
                        if (sessions != null && sessions.accountUuid(online.getUniqueId())
                                .filter(removed::equals).isPresent())
                            online.kick(messageComponent(messages.get("kick-account-deleted")));
                    }
                    sender.sendMessage(result);
                    if (removed != null) getLogger().warning("Administrative account deletion by "
                            + sender.getName() + " for " + args[1] + " (" + removed + ").");
                });
            });
            return;
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("unregister")) {
            if (sender instanceof Player) {
                VoidAuthChat.send(sender, messages.component("command-unregister-console-only"));
                return;
            }
            if (!sender.hasPermission("voidauth.command.unregister")) {
                VoidAuthChat.send(sender, messages.component("command-permission-denied"));
                return;
            }
            if (accounts == null) { VoidAuthChat.send(sender, messages.component("storage-unavailable")); return; }
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                UUID resetId = null;
                String message;
                try {
                    var account = accounts.findByName(args[1]);
                    if (account.isEmpty()) message = messages.get("command-account-not-found");
                    else if (accounts.resetRegistration(account.get().uuid())) {
                        resetId = account.get().uuid();
                        message = messages.get("command-registration-reset", Map.of("name", account.get().name()));
                    } else message = messages.get("command-account-changed");
                } catch (Exception ex) { message = messages.get("storage-unavailable"); }
                UUID reset = resetId;
                String result = message;
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> {
                    if (reset != null) for (Player online : onlinePlayers()) {
                        if (sessions != null && sessions.accountUuid(online.getUniqueId())
                                .filter(reset::equals).isPresent())
                            online.kick(messageComponent(messages.get("kick-registration-reset")));
                    }
                    sender.sendMessage(result);
                    if (reset != null) getLogger().warning("Administrative registration reset by "
                            + sender.getName() + " for " + args[1] + " (" + reset + ").");
                });
            });
            return;
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("dupeip")) {
            if (!isIpLiteral(args[1])) {
                VoidAuthChat.send(sender, messages.component("command-enter-ip"));
                return;
            }
            if (!sender.hasPermission("voidauth.command.dupeip")) {
                VoidAuthChat.send(sender, messages.component("command-permission-denied"));
                return;
            }
            if (autoLogin == null) { VoidAuthChat.send(sender, messages.component("storage-unavailable")); return; }
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                String message;
                try {
                    var names = autoLogin.namesByIp(args[1]);
                    message = names.isEmpty() ? messages.get("command-dupeip-none")
                            : messages.get("command-dupeip-list", Map.of("names", String.join(", ", names)));
                } catch (IllegalArgumentException ex) { message = messages.get("command-enter-ip"); }
                catch (Exception ex) { message = messages.get("storage-unavailable"); }
                String result = message;
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> {
                    if (sender.hasPermission("voidauth.admin")
                            && sender.hasPermission("voidauth.command.dupeip")) sender.sendMessage(result);
                });
            });
            return;
        }
        if (args.length == 3 && args[0].equalsIgnoreCase("register")) {
            if (sender instanceof Player) {
                VoidAuthChat.send(sender, messages.component("command-register-console-only"));
                return;
            }
            if (!sender.hasPermission("voidauth.command.register")) {
                VoidAuthChat.send(sender, messages.component("command-permission-denied"));
                return;
            }
            if (accounts == null || auth == null) { VoidAuthChat.send(sender, messages.component("storage-unavailable")); return; }
            String accountName = args[1];
            if (!accountName.matches("[A-Za-z0-9_]{3,16}")) {
                VoidAuthChat.send(sender, messages.component("command-enter-valid-name"));
                return;
            }
            UUID offlineUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + accountName)
                    .getBytes(StandardCharsets.UTF_8));
            var cancellation = preRegisterCancellation(offlineUuid, accountName);
            if (cancellation.isPresent()) {
                sender.sendMessage(cancellationMessage(cancellation, "registration"));
                return;
            }
            char[] password = args[2].toCharArray();
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                String message;
                boolean created = false;
                try {
                    VoidAuthAuthService.Result outcome = auth.register(offlineUuid, accountName, password,
                            password, VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE);
                    created = outcome == VoidAuthAuthService.Result.SUCCESS;
                    message = switch (outcome) {
                        case SUCCESS -> messages.get("command-account-registered", Map.of("name", accountName));
                        case ALREADY_REGISTERED -> messages.get("command-account-already-registered");
                        case INVALID_NAME -> messages.get("command-enter-valid-name");
                        default -> messages.get("command-password-policy-rejected");
                    };
                } catch (Exception ex) { message = messages.get("storage-unavailable"); }
                finally { Arrays.fill(password, '\0'); }
                boolean registered = created;
                String result = message;
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> {
                    sender.sendMessage(result);
                    if (registered) getLogger().warning("Administrative account registration by "
                            + sender.getName() + " for " + accountName + " (" + offlineUuid + ").");
                });
            });
            return;
        }
        if (args.length == 3 && args[0].equalsIgnoreCase("changepass")) {
            if (!sender.hasPermission("voidauth.command.changepass")) {
                VoidAuthChat.send(sender, messages.component("command-permission-denied"));
                return;
            }
            if (accounts == null || auth == null) { VoidAuthChat.send(sender, messages.component("storage-unavailable")); return; }
            String accountName = args[1];
            char[] password = args[2].toCharArray();
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                String message;
                UUID changedId = null;
                String changedName = null;
                try {
                    var account = accounts.findByName(accountName);
                    if (account.isEmpty()) message = messages.get("command-account-not-found");
                    else {
                        var outcome = auth.adminSetPassword(account.get().uuid(), password);
                        changedName = account.get().name();
                        message = switch (outcome) {
                            case SUCCESS -> {
                                changedId = account.get().uuid();
                                yield messages.get("command-password-set", Map.of("name", account.get().name()));
                            }
                            case CONFLICT -> messages.get("command-account-changed");
                            case NOT_REGISTERED -> messages.get("command-account-not-found");
                            default -> messages.get("command-password-policy-rejected");
                        };
                    }
                } catch (Exception ex) { message = messages.get("storage-unavailable"); }
                finally { Arrays.fill(password, '\0'); }
                UUID changed = changedId;
                String target = changedName;
                String result = message;
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> {
                    sender.sendMessage(result);
                    if (changed != null) getLogger().warning("Administrative password change by "
                            + sender.getName() + " for " + target + " (" + changed + ").");
                });
            });
            return;
        }
        sendAdminUsageDetail(sender, args);
    }

    /** True for numeric IP literals (IPv4 dotted quad or IPv6); hostnames are rejected without DNS. */
    private static boolean isIpLiteral(String value) {
        if (value.contains(":")) {
            try {
                return java.net.InetAddress.getByName(value) != null;
            } catch (Exception ex) {
                return false;
            }
        }
        String[] parts = value.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return false;
            for (int i = 0; i < part.length(); i++)
                if (!Character.isDigit(part.charAt(i))) return false;
            if (Integer.parseInt(part) > 255) return false;
        }
        return true;
    }

    /**
     * Wrong or missing arguments for one administrative subcommand: instead of the old
     * one-line list of every command, show only that command's own help line (what it
     * does, its exact form and, in the text, constraints such as console-only).
     */
    private void sendAdminUsageDetail(CommandSender sender, String[] args) {
        VoidAuthChat.send(sender, messages.component("command-usage-heading"));
        String sub = args.length > 0 ? args[0].toLowerCase(Locale.ROOT) : "";
        String key = switch (sub) {
            case "verify" -> "console.help.verify";
            case "forcelogin" -> "console.help.forcelogin";
            case "delete" -> "console.help.delete";
            case "unregister" -> "console.help.unregister";
            case "dupeip" -> "console.help.dupeip";
            case "register" -> "console.help.register";
            case "changepass" -> "console.help.changepass";
            case "export" -> "console.help.export";
            case "import" -> "console.help.import";
            default -> null;
        };
        if (key != null) {
            sender.sendMessage(messages.get(key));
        } else {
            new VoidAuthCommandHelp(consoleResolver()).paper().forEach(sender::sendMessage);
        }
    }

    /**
     * Handles {@code /voidauth import <fonte> <arquivo>}: reads a foreign plugin's database
     * (placed in {@code plugins/VoidAuth/imports/}) and imports its accounts. The import never
     * overwrites an existing account and rolls back what it created when anything fails.
     */
    private void legacyImport(CommandSender sender, String sourceName, String fileName) {
        if (!sender.hasPermission("voidauth.command.import")) {
            VoidAuthChat.send(sender, messages.component("command-permission-denied"));
            return;
        }
        if (!fileName.matches("[A-Za-z0-9_.-]+\\.(db|sqlite|sqlite3|json)")) {
            VoidAuthChat.send(sender, messages.component("command-import-file-name"));
            return;
        }
        Path file = getDataFolder().toPath().resolve("imports").resolve(fileName).normalize();
        if (!file.getParent().equals(getDataFolder().toPath().resolve("imports").normalize())) {
            VoidAuthChat.send(sender, messages.component("command-import-invalid-path"));
            return;
        }
        VoidAuthLegacyImport.Source source;
        try {
            source = VoidAuthLegacyImport.Source.parse(sourceName);
        } catch (IllegalArgumentException ex) {
            VoidAuthChat.send(sender, messages.component("command-import-source-error",
                    Map.of("error", String.valueOf(ex.getMessage()))));
            return;
        }
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            try {
                Files.createDirectories(file.getParent());
                var result = new VoidAuthLegacyImport(accounts, new VoidAuthPasswordStorage())
                        .run(source, file);
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> sender.sendMessage(
                        messages.component("command-import-legacy-success",
                                Map.of("accounts", String.valueOf(result.accountsImported()),
                                        "source", sourceName.toLowerCase(Locale.ROOT),
                                        "skipped", String.valueOf(result.rowsSkipped()),
                                        "kept", String.valueOf(result.accountsKept())))));
                if (result.accountsKept() > 0) {
                    result.details().stream().skip(1).forEach(detail ->
                            getLogger().info("VoidAuth import kept the existing account: " + detail));
                }
            } catch (VoidAuthLegacyImport.ImportConflictException ex) {
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> sender.sendMessage(
                        messages.component("command-import-legacy-conflict",
                                Map.of("error", String.valueOf(ex.getMessage())))));
            } catch (VoidAuthLegacyImport.InvalidSourceException ex) {
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> sender.sendMessage(
                        messages.component("command-import-source-failed",
                                Map.of("source", sourceName, "error", String.valueOf(ex.getMessage())))));
            } catch (Exception ex) {
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> sender.sendMessage(
                        messages.component("command-import-failed-rollback")));
                getLogger().warning("VoidAuth import failed: " + ex);
            }
        });
    }

    private void exportOrImportAccounts(CommandSender sender, boolean export, String fileName) {
        if (!fileName.matches("[A-Za-z0-9_-]+\\.json")) {
            if (!export && fileName.contains(".")) {
                // Most common mistake: pasting a database file into the JSON importer.
                VoidAuthChat.send(sender, messages.component("command-import-looks-database", Map.of("file", fileName)));
                return;
            }
            VoidAuthChat.send(sender, messages.component("command-import-json-name"));
            return;
        }
        Path target = getDataFolder().toPath().resolve("exports").resolve(fileName).normalize();
        if (!target.getParent().equals(getDataFolder().toPath().resolve("exports").normalize())) {
            VoidAuthChat.send(sender, messages.component("command-export-invalid-path"));
            return;
        }
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            try {
                Files.createDirectories(target.getParent());
                if (export) {
                    new VoidAuthAccountExporter(Clock.systemUTC()).exportTo(target, accounts);
                    if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> sender.sendMessage(
                            messages.component("command-export-done", Map.of("file", fileName))));
                } else {
                    var result = new VoidAuthAccountExporter(Clock.systemUTC()).importFrom(target, accounts);
                    if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> sender.sendMessage(
                            messages.component("command-import-success", Map.of(
                                    "accounts", String.valueOf(result.accountsImported()),
                                    "identities", String.valueOf(result.identitiesImported()),
                                    "recoveries", String.valueOf(result.recoveriesImported()),
                                    "premium", String.valueOf(result.premiumAutoImported())))));
                }
            } catch (VoidAuthAccountExporter.ImportConflictException ex) {
                if (isEnabled()) Bukkit.getScheduler().runTask(this,
                        () -> VoidAuthChat.send(sender, messages.component("command-import-conflict")));
            } catch (VoidAuthAccountExporter.InvalidFormatException ex) {
                if (isEnabled()) Bukkit.getScheduler().runTask(this,
                        () -> VoidAuthChat.send(sender, messages.component("command-import-invalid")));
            } catch (java.nio.file.NoSuchFileException ex) {
                if (isEnabled()) Bukkit.getScheduler().runTask(this,
                        () -> VoidAuthChat.send(sender, messages.component("command-import-not-found")));
            } catch (Exception ex) {
                getLogger().warning("VoidAuth account snapshot operation failed: " + ex);
                if (isEnabled()) Bukkit.getScheduler().runTask(this,
                        () -> VoidAuthChat.send(sender, messages.component("command-snapshot-failed")));
            }
        });
    }

    private void forceLogin(CommandSender sender, String[] args) {
        if (!sender.hasPermission("voidauth.forcelogin")) {
            VoidAuthChat.send(sender, messages.component("command-permission-denied"));
            return;
        }
        if (args.length != 1) {
            VoidAuthChat.send(sender, messages.component("usage-forcelogin"));
            return;
        }
        Player player = Bukkit.getPlayerExact(args[0]);
        if (player == null || !player.isOnline()) {
            PreJoinAttempt attempt = null;
            for (PreJoinAttempt candidate : preJoinAttempts.values()) {
                if (candidate.name.equalsIgnoreCase(args[0])) { attempt = candidate; break; }
            }
            if (attempt == null) {
                VoidAuthChat.send(sender, messages.component("command-player-not-online"));
                return;
            }
            forceLoginPreJoin(sender, attempt);
            return;
        }
        UUID uuid = player.getUniqueId();
        UUID token = connectionTokens.get(uuid);
        UUID accountUuid = sessions == null ? null : sessions.accountUuid(uuid).orElse(null);
        if (token == null || accountUuid == null) {
            VoidAuthChat.send(sender, messages.component("command-account-loading"));
            return;
        }
        if (sessions.isAuthenticated(uuid)) {
            VoidAuthChat.send(sender, messages.component("command-already-authenticated"));
            return;
        }
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            boolean registered;
            try { registered = accounts.find(accountUuid)
                    .filter(account -> !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH))
                    .isPresent(); }
            catch (Exception ex) {
                if (isEnabled()) Bukkit.getScheduler().runTask(this,
                        () -> VoidAuthChat.send(sender, messages.component("storage-unavailable")));
                return;
            }
            if (!isEnabled()) return;
            Bukkit.getScheduler().runTask(this, () -> {
                if (!sender.hasPermission("voidauth.forcelogin")) return;
                if (!registered) {
                    VoidAuthChat.send(sender, messages.component("command-no-registered-account"));
                    return;
                }
                if (!token.equals(connectionTokens.get(uuid)) || !player.isOnline()
                        || !uuid.equals(player.getUniqueId())) {
                    VoidAuthChat.send(sender, messages.component("command-player-disconnected"));
                    return;
                }
                if (sessions.isAuthenticated(uuid)) {
                    VoidAuthChat.send(sender, messages.component("command-already-authenticated"));
                    return;
                }
                if (requiresAdmin2fa(player)) {
                    VoidAuthChat.send(sender, messages.component("admin-2fa-no-override"));
                    return;
                }
                String address = playerAddress(player);
                if (!sessions.authenticate(uuid, address)) {
                    VoidAuthChat.send(sender, messages.component("command-session-expired"));
                    return;
                }
                for (Player other : onlinePlayers()) {
                    other.showPlayer(this, player);
                    if (!pending(other)) player.showPlayer(this, other);
                }
                Bukkit.getPluginManager().callEvent(new VoidAuthLoginEvent(player));
                VoidAuthChat.send(player, messages.component("admin-authenticated-session"));
                showAfterAuthTitle(player, uuid);
                playSuccessSound(player);
                VoidAuthChat.send(sender, messages.component("admin-authenticated-player", player.getName()));
                getLogger().warning("Administrative force login by " + sender.getName() + " for "
                        + player.getName() + " (" + uuid + ").");
            });
        });
    }

    private void forceLoginPreJoin(CommandSender sender, PreJoinAttempt attempt) {
        if (!attempt.processing.compareAndSet(false, true)) {
            VoidAuthChat.send(sender, messages.component("command-auth-in-progress"));
            return;
        }
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            boolean registered;
            try {
                registered = accounts.find(attempt.accountUuid)
                        .filter(account -> !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH))
                        .isPresent();
            } catch (Exception ex) {
                if (isEnabled()) Bukkit.getScheduler().runTask(this, () -> {
                    VoidAuthChat.send(sender, messages.component("storage-unavailable"));
                    attempt.processing.set(false);
                });
                return;
            }
            if (!isEnabled()) { attempt.processing.set(false); return; }
            Bukkit.getScheduler().runTask(this, () -> {
                if (preJoinAttempts.get(attempt.uuid) != attempt
                        || !configConnected((PlayerConfigurationConnection) attempt.connection)) {
                    VoidAuthChat.send(sender, messages.component("command-player-disconnected"));
                    attempt.processing.set(false);
                    return;
                }
                if (!registered) {
                    VoidAuthChat.send(sender, messages.component("command-no-registered-account"));
                    attempt.processing.set(false);
                    return;
                }
                forcedPreJoin.add(attempt.uuid);
                attempt.results.offer(VoidAuthAuthService.Result.SUCCESS);
                VoidAuthChat.send(sender, messages.component("admin-authenticated-player", attempt.name));
                getLogger().warning("Administrative force login by " + sender.getName() + " for "
                        + attempt.name + " (" + attempt.accountUuid + ").");
            });
        });
    }

    private void forceOrImpersonate(CommandSender sender, String[] args) {
        // Typed variants: /forcelogin pirata|original|bedrock <nick> â€” explicit IdentityKind.
        if (args.length == 2) {
            var explicitKind = VoidAuthImpersonationTargets.parseKind(args[0]);
            if (explicitKind != null) {
                startImpersonation(sender, new String[] {args[1]}, explicitKind);
                return;
            }
        }
        if (args.length == 1) {
            Player online = Bukkit.getPlayerExact(args[0]);
            boolean pendingConfiguration = preJoinAttempts.values().stream()
                    .anyMatch(attempt -> attempt.name.equalsIgnoreCase(args[0]));
            if (online != null || pendingConfiguration) {
                forceLogin(sender, args);
                return;
            }
        }
        startImpersonation(sender, args, null);
    }

    private record ImpersonationTarget(UUID accountUuid, UUID playerUuid, String name,
            VoidAuthAccountStore.IdentityKind kind) { }

    private void startImpersonation(CommandSender sender, String[] args,
            VoidAuthAccountStore.IdentityKind explicitKind) {
        if (!sender.hasPermission("voidauth.impersonate")) {
            VoidAuthChat.send(sender, messages.component("command-permission-denied"));
            return;
        }
        if (args.length != 1 || !VoidAuthNameAdmission.isValidNickname(args[0])) {
            VoidAuthChat.send(sender, messages.component("forcelogin-usage"));
            return;
        }
        if (identityMode == VoidAuthIdentityMode.ONLINE) {
            VoidAuthChat.send(sender, messages.component("command-impersonation-mode"));
            return;
        }
        if (sender instanceof Player player && impersonationBlocks(player)) {
            VoidAuthChat.send(sender, messages.component("impersonation-action-blocked"));
            return;
        }
        if (accounts == null || impersonationTickets == null) {
            VoidAuthChat.send(sender, messages.component("storage-unavailable"));
            return;
        }
        String requested = args[0];
        if (targetOnline(requested, null)) {
            VoidAuthChat.send(sender, messages.component("command-target-online"));
            return;
        }
        // Player-issued tickets no longer bind the issuer's socket address: behind modern proxy
        // forwarding (and on IPv4/IPv6 hops) the address the login pipeline reports for the
        // rejoining admin differs from the in-game socket address, which is what made the ticket
        // redeem only from the console. The ticket stays single-use, nick-bound and short-lived.
        String issuerAddress = null;
        UUID issuerUuid = sender instanceof Player player ? player.getUniqueId() : null;
        String issuerName = sender.getName();
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            ImpersonationTarget target;
            String failure;
            try {
                var resolver = new VoidAuthImpersonationTargets(accounts, proxyVerifier);
                var resolved = resolver.resolve(requested, explicitKind);
                if (resolved == null || (accounts.find(resolved.accountUuid()).isEmpty()
                        && !resolved.original())) {
                    target = null;
                    failure = accounts.findByName(requested).isPresent()
                            ? messages.get("forcelogin-kind-unresolved")
                            : messages.get("command-account-not-found");
                } else {
                    var account = accounts.find(resolved.accountUuid());
                    boolean registered = account.isPresent()
                            && !account.get().passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH);
                    if (!registered && !resolved.original()) {
                        target = null;
                        failure = messages.get("impersonation-no-password");
                    } else {
                        target = new ImpersonationTarget(resolved.accountUuid(), resolved.playerUuid(),
                                resolved.name(), resolved.kind());
                        failure = null;
                    }
                }
            } catch (Exception ex) {
                target = null;
                failure = messages.get("storage-unavailable");
            }
            if (!isEnabled()) return;
            ImpersonationTarget resolved = target;
            String message = failure;
            Bukkit.getScheduler().runTask(this, () -> {
                if (!sender.hasPermission("voidauth.impersonate")) return;
                if (resolved == null) {
                    sender.sendMessage(message);
                    return;
                }
                if (targetOnline(resolved.name(), resolved.playerUuid())) {
                    VoidAuthChat.send(sender, messages.component("command-target-online"));
                    return;
                }
                var ticket = impersonationTickets.issue(resolved.accountUuid(), resolved.playerUuid(),
                        resolved.name(), resolved.kind(), issuerName, issuerUuid, issuerAddress);
                String issuedKey = switch (resolved.kind()) {
                    case JAVA_OFFLINE -> "impersonation-ticket-issued-pirata";
                    case JAVA_PREMIUM -> "impersonation-ticket-issued-original";
                    case BEDROCK -> "impersonation-ticket-issued-bedrock";
                    case ELYBY -> "impersonation-ticket-issued-elyby";
                };
                VoidAuthChat.send(sender, messages.component(issuedKey,
                        Map.of("player", resolved.name(),
                                "seconds", Long.toString(impersonationTickets.ttl().toSeconds()))));
                getLogger().warning("Administrative impersonation ticket issued by " + issuerName + " for "
                        + resolved.name() + " (" + resolved.accountUuid() + ", " + resolved.kind()
                        + "), expires at " + VoidAuthImpersonationTicket.formatUtc(ticket.expiresAt()) + ".");
            });
        });
    }

    private boolean targetOnline(String name, UUID playerUuid) {
        for (Player online : onlinePlayers()) {
            if (online.getName().equalsIgnoreCase(name)
                    || (playerUuid != null && online.getUniqueId().equals(playerUuid))) return true;
        }
        if (playerUuid != null && Bukkit.getPlayer(playerUuid) != null) return true;
        for (PreJoinAttempt attempt : preJoinAttempts.values()) {
            if (attempt.name.equalsIgnoreCase(name)
                    || (playerUuid != null && playerUuid.equals(attempt.uuid)))
                return true;
        }
        return false;
    }

    private static UUID offlineUuid(String name) {
        return UUID.nameUUIDFromBytes(("OfflinePlayer:" + name)
                .getBytes(StandardCharsets.UTF_8));
    }

    private static List<@NonNull Player> onlinePlayers() {
        List<@NonNull Player> players = new ArrayList<>();
        for (Player player : Bukkit.getOnlinePlayers()) {
            if (player != null) players.add(player);
        }
        return players;
    }

    private static List<String> onlinePlayerNames() {
        List<String> names = new ArrayList<>();
        for (Player player : onlinePlayers()) names.add(player.getName());
        return names;
    }

    private static List<String> matchingOptions(List<String> options, String prefix) {
        return options.stream().filter(option -> option.toLowerCase(Locale.ROOT).startsWith(prefix)).toList();
    }

    private static String playerAddress(Player player) {
        InetSocketAddress address = player.getAddress();
        return address == null || address.getAddress() == null ? "" : address.getAddress().getHostAddress();
    }

    private void playSuccessSound(Player player) {
        Sound sound = successSound;
        if (sound != null) player.playSound(player.getLocation(), sound, 0.5f, 1.15f);
    }

    private static @NonNull Component messageComponent(String message) {
        return LegacyComponentSerializer.legacySection().deserialize(Objects.requireNonNull(message));
    }

    @NonNull VoidAuthMessages currentMessages() {
        return Objects.requireNonNull(messages);
    }

    private static void rejectPreLogin(AsyncPlayerPreLoginEvent event, String message) {
        event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, messageComponent(message));
    }

    private static void replaceProfileId(AsyncPlayerPreLoginEvent event, UUID uuid) {
        var original = event.getPlayerProfile();
        var replacement = Bukkit.createProfileExact(uuid, original.getName());
        replacement.clearProperties();
        replacement.setProperties(original.getProperties());
        event.setPlayerProfile(replacement);
    }

    /** Maps the explicit impersonation kind to the session identity the entry must start. */
    private static VoidAuthSessionStore.Identity sessionIdentity(VoidAuthAccountStore.IdentityKind kind) {
        return switch (kind) {
            case JAVA_PREMIUM -> VoidAuthSessionStore.Identity.JAVA_PREMIUM;
            case JAVA_OFFLINE -> VoidAuthSessionStore.Identity.JAVA_OFFLINE;
            case BEDROCK -> VoidAuthSessionStore.Identity.BEDROCK;
            case ELYBY -> VoidAuthSessionStore.Identity.JAVA_PREMIUM;
        };
    }

    /**
     * The identity kind of a verified original account: Ely.by when the nickname belongs to an
     * Ely.by account, Mojang otherwise. The provider cache of the verifier knows which provider
     * answered for that nickname.
     */
    private String premiumIdentityKind(String name) {
        if (providerVerifier instanceof VoidAuthProviderVerifier verifier
                && verifier.providerOf(name) == VoidAuthProviderVerifier.Provider.ELYBY) {
            return VoidAuthAccountStore.KIND_ELYBY;
        }
        return VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name();
    }

    /** Maps a stored identity kind name to the enum; unknown names fall back to the offline kind. */
    private static VoidAuthAccountStore.IdentityKind identityKindOf(String kind) {
        if (kind == null) return VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
        try {
            return VoidAuthAccountStore.IdentityKind.valueOf(kind);
        } catch (IllegalArgumentException ex) {
            return VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
        }
    }

    /** The identity kind proved for this session; Mojang unless the session was proved by Ely.by. */
    private VoidAuthAccountStore.IdentityKind premiumIdentityKindOf(UUID uuid) {
        return premiumIdentityKinds.getOrDefault(uuid, VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM);
    }

    private boolean impersonationBlocks(Player player) {
        return player != null && impersonating.contains(player.getUniqueId());
    }

    private void activatePremium(Player player, String[] args) {
        if (args.length == 1 && args[0].equalsIgnoreCase("cancel")) {
            cancelPremium(player);
            return;
        }
        if (args.length != 0) { VoidAuthChat.send(player, messages.component("usage-premium")); return; }
        UUID uuid = player.getUniqueId();
        UUID token = connectionTokens.get(uuid);
        UUID premiumUuid = identityMode == VoidAuthIdentityMode.ONLINE ? uuid : premiumSessions.get(uuid);
        UUID accountUuid = sessions == null ? null : sessions.accountUuid(uuid).orElse(null);
        if (token == null || accountUuid == null || !sessions.isAuthenticated(uuid)) {
            VoidAuthChat.send(player, messages.component("command-login-required"));
            return;
        }
        if (!activeOperations.add(uuid)) {
            VoidAuthChat.send(player, messages.component("2fa-operation-busy"));
            return;
        }
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            int outcome;
            try {
                if (!token.equals(connectionTokens.get(uuid)) || !sessions.isAuthenticated(uuid)) {
                    activeOperations.remove(uuid);
                    return;
                }
                if (premiumUuid != null) {
                    // First-login anti-conflict: an account whose form is already
                    // fixed (pirata) may only migrate through the staged claim
                    // completed by a proved re-login; an unbound/linked account
                    // links immediately. The online session itself is the proof.
                    boolean foreignForm = accounts.hasForeignJavaForm(accountUuid,
                            VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name());
                    boolean linked = !foreignForm && accounts.bindVerifiedIdentity(accountUuid,
                            VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, premiumUuid);
                    if (linked) linked = accounts.enablePremiumAuto(accountUuid, premiumUuid);
                    if (linked) accounts.cancelPremiumClaim(accountUuid);
                    if (!linked && foreignForm)
                        outcome = accounts.stagePremiumClaim(accountUuid, premiumUuid, player.getName(),
                                System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(10)) ? 2 : 0;
                    else outcome = linked ? 1 : 0;
                } else {
                    String name = player.getName();
                    var profile = proxyVerifier.lookup(name);
                    if (profile.status() == VoidAuthProfileVerifier.Status.OFFLINE) outcome = 3;
                    else if (profile.status() != VoidAuthProfileVerifier.Status.PREMIUM
                            || profile.uuid() == null || profile.name() == null
                            || !profile.name().equalsIgnoreCase(name)) outcome = 0;
                    else outcome = accounts.stagePremiumClaim(accountUuid, profile.uuid(), name,
                            System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(10)) ? 2 : 0;
                }
            } catch (Exception ex) { outcome = 0; }
            int result = outcome;
            if (!isEnabled()) { activeOperations.remove(uuid); return; }
            Bukkit.getScheduler().runTask(this, () -> {
                try {
                    if (!token.equals(connectionTokens.get(uuid)) || !player.isOnline()) return;
                    player.sendMessage(switch (result) {
                        case 1 -> messages.get("premium-linked");
                        case 2 -> messages.get("premium-upgrade-requested");
                        case 3 -> messages.get("premium-no-original");
                        default -> messages.get("premium-link-failed");
                    });
                } finally { activeOperations.remove(uuid); }
            });
        });
    }

    private void cancelPremium(Player player) {
        UUID uuid = player.getUniqueId();
        UUID token = connectionTokens.get(uuid);
        UUID accountUuid = sessions == null ? null : sessions.accountUuid(uuid).orElse(null);
        if (token == null || accountUuid == null || !sessions.isAuthenticated(uuid)) {
            VoidAuthChat.send(player, messages.component("command-login-required"));
            return;
        }
        if (!activeOperations.add(uuid)) {
            VoidAuthChat.send(player, messages.component("2fa-operation-busy"));
            return;
        }
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            boolean cancelled;
            try { cancelled = accounts.cancelPremiumClaim(accountUuid); }
            catch (Exception ex) { cancelled = false; }
            boolean result = cancelled;
            if (!isEnabled()) { activeOperations.remove(uuid); return; }
            Bukkit.getScheduler().runTask(this, () -> {
                try {
                    if (!token.equals(connectionTokens.get(uuid)) || !player.isOnline()) return;
                    player.sendMessage(result ? messages.get("premium-cancel-success")
                            : messages.get("premium-cancel-none"));
                } finally { activeOperations.remove(uuid); }
            });
        });
    }

    /** Ely.by counterpart of {@link #activatePremium}: links this account to an Ely.by identity. */
    private void activateElyby(Player player, String[] args) {
        if (args.length == 1 && args[0].equalsIgnoreCase("cancel")) {
            cancelElyby(player);
            return;
        }
        if (args.length != 0) { VoidAuthChat.send(player, messages.component("usage-elyby")); return; }
        UUID uuid = player.getUniqueId();
        UUID token = connectionTokens.get(uuid);
        UUID accountUuid = sessions == null ? null : sessions.accountUuid(uuid).orElse(null);
        if (token == null || accountUuid == null || !sessions.isAuthenticated(uuid)) {
            VoidAuthChat.send(player, messages.component("command-login-required"));
            return;
        }
        if (!activeOperations.add(uuid)) {
            VoidAuthChat.send(player, messages.component("2fa-operation-busy"));
            return;
        }
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            int outcome;
            try {
                if (!token.equals(connectionTokens.get(uuid)) || !sessions.isAuthenticated(uuid)) {
                    activeOperations.remove(uuid);
                    return;
                }
                UUID elyUuid = premiumSessions.get(uuid);
                if (elybySessions.contains(uuid) && elyUuid != null) {
                    boolean foreignForm = accounts.hasForeignJavaForm(accountUuid,
                            VoidAuthAccountStore.KIND_ELYBY);
                    boolean linked = !foreignForm && accounts.bindVerifiedIdentity(accountUuid,
                            VoidAuthAccountStore.KIND_ELYBY, elyUuid);
                    if (linked) linked = accounts.enablePremiumAuto(accountUuid, elyUuid);
                    if (linked) accounts.cancelElyClaim(accountUuid);
                    if (!linked && foreignForm)
                        outcome = accounts.stageElyClaim(accountUuid, elyUuid, player.getName(),
                                System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(10)) ? 2 : 0;
                    else outcome = linked ? 1 : 0;
                } else {
                    var elyConfig = dev.voidauth.core.VoidAuthElyByConfig.load(
                            getDataFolder().toPath().resolve("config.yml"));
                    if (!elyConfig.enabled()) {
                        outcome = 4;
                    } else {
                        String name = player.getName();
                        var profile = new dev.voidauth.core.VoidAuthElyByVerifier(
                                elyConfig, Clock.systemUTC()).lookup(name);
                        if (profile.status() == VoidAuthProfileVerifier.Status.OFFLINE) outcome = 3;
                        else if (profile.status() != VoidAuthProfileVerifier.Status.PREMIUM
                                || profile.uuid() == null || profile.name() == null
                                || !profile.name().equalsIgnoreCase(name)) outcome = 0;
                        else outcome = accounts.stageElyClaim(accountUuid, profile.uuid(), name,
                                System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(10)) ? 2 : 0;
                    }
                }
            } catch (Exception ex) { outcome = 0; }
            int result = outcome;
            if (!isEnabled()) { activeOperations.remove(uuid); return; }
            Bukkit.getScheduler().runTask(this, () -> {
                try {
                    if (!token.equals(connectionTokens.get(uuid)) || !player.isOnline()) return;
                    player.sendMessage(switch (result) {
                        case 1 -> messages.get("elyby-linked");
                        case 2 -> messages.get("elyby-upgrade-requested");
                        case 3 -> messages.get("elyby-no-account");
                        case 4 -> messages.get("elyby-not-enabled");
                        default -> messages.get("elyby-link-failed");
                    });
                } finally { activeOperations.remove(uuid); }
            });
        });
    }

    private void cancelElyby(Player player) {
        UUID uuid = player.getUniqueId();
        UUID token = connectionTokens.get(uuid);
        UUID accountUuid = sessions == null ? null : sessions.accountUuid(uuid).orElse(null);
        if (token == null || accountUuid == null || !sessions.isAuthenticated(uuid)) {
            VoidAuthChat.send(player, messages.component("command-login-required"));
            return;
        }
        if (!activeOperations.add(uuid)) {
            VoidAuthChat.send(player, messages.component("2fa-operation-busy"));
            return;
        }
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            boolean cancelled;
            try { cancelled = accounts.cancelElyClaim(accountUuid); }
            catch (Exception ex) { cancelled = false; }
            boolean result = cancelled;
            if (!isEnabled()) { activeOperations.remove(uuid); return; }
            Bukkit.getScheduler().runTask(this, () -> {
                try {
                    if (!token.equals(connectionTokens.get(uuid)) || !player.isOnline()) return;
                    player.sendMessage(result ? messages.get("elyby-cancel-success")
                            : messages.get("elyby-cancel-none"));
                } finally { activeOperations.remove(uuid); }
            });
        });
    }

    /**
     * {@code /authmode} — changes the authentication form of the caller's own account.
     *
     * <p>Every direction is allowed (pirata, Mojang, Ely.by), but each one needs
     * proof of both sides: a live authenticated session for the current account
     * and, for verified targets, a verified target identity in this connection
     * or a staged claim completed by a proved re-login. Switching to pirata
     * additionally requires the current password (or sets a new one for
     * passwordless accounts). A successful switch kicks the player so the next
     * join uses the new form.</p>
     */
    private void handleAuthMode(Player player, String raw) {
        if (!player.isOnline() || authKindSwitch == null || sessions == null) return;
        if (!player.hasPermission("voidauth.use.authmode")) {
            player.sendMessage(unknownCommand("authmode"));
            return;
        }
        if (pending(player)) {
            VoidAuthChat.send(player, messages.component("command-login-required"));
            return;
        }
        if (impersonationBlocks(player)) {
            VoidAuthChat.send(player, messages.component("impersonation-action-blocked"));
            return;
        }
        String[] parts = raw.split(" ", -1);
        UUID uuid = player.getUniqueId();
        UUID token = connectionTokens.get(uuid);
        UUID accountUuid = sessions.accountUuid(uuid).orElse(null);
        if (token == null || accountUuid == null) {
            VoidAuthChat.send(player, messages.component("command-account-loading"));
            return;
        }
        if (!activeOperations.add(uuid)) {
            VoidAuthChat.send(player, messages.component("2fa-operation-busy"));
            return;
        }
        if (!passwordWorkers.tryAcquire()) {
            activeOperations.remove(uuid);
            VoidAuthChat.send(player, messages.component("2fa-authentication-busy"));
            return;
        }
        String name = player.getName();
        String address = playerAddress(player);
        VoidAuthAuthKindSwitchService service = authKindSwitch;
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            String replyKey = null;
            Map<String, String> replyValues = Map.of();
            String kickKey = null;
            try {
                if (!token.equals(connectionTokens.get(uuid)) || !sessions.isAuthenticated(uuid)) {
                    replyKey = "command-login-required";
                } else if (parts.length == 1) {
                    var current = service.currentKind(accountUuid);
                    boolean hasPassword = accounts.find(accountUuid)
                            .map(service::hasPassword).orElse(false);
                    Map<String, String> statusValues =
                            Map.of("mode", authModeName(current.orElse(null)));
                    String usageKind = hasPassword ? "authmode-usage-pirate-password"
                            : "authmode-usage-pirate-set";
                    Bukkit.getScheduler().runTask(this, () -> {
                        if (!token.equals(connectionTokens.get(uuid)) || !player.isOnline()) return;
                        VoidAuthChat.send(player, messages.component("authmode-status", statusValues));
                        VoidAuthChat.send(player, messages.component(usageKind));
                        VoidAuthChat.send(player, messages.component("authmode-usage-verified"));
                    });
                    replyKey = null;
                    kickKey = null;
                } else {
                    String targetWord = parts[1].toLowerCase(Locale.ROOT);
                    if (targetWord.equals("pirata") || targetWord.equals("pirate")
                            || targetWord.equals("offline")) {
                        var current = service.currentKind(accountUuid);
                        boolean hasPassword = accounts.find(accountUuid)
                                .map(service::hasPassword).orElse(false);
                        if (current.filter(k -> k == VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE)
                                .isPresent() && hasPassword) {
                            replyKey = "authmode-already";
                        } else if (hasPassword && parts.length != 3) {
                            replyKey = "authmode-usage-pirate-password";
                        } else if (!hasPassword && parts.length != 4) {
                            replyKey = "authmode-usage-pirate-set";
                        } else if (hasPassword && !limiter.retryAfter(name, address).isZero()) {
                            replyKey = "command-retry-in";
                            replyValues = Map.of("seconds", String.valueOf(Math.max(1,
                                    (limiter.retryAfter(name, address).toMillis() + 999) / 1000)));
                        } else {
                            char[] currentPassword = hasPassword ? parts[2].toCharArray() : null;
                            char[] newPassword = hasPassword ? null : parts[2].toCharArray();
                            char[] confirmation = hasPassword ? null : parts[3].toCharArray();
                            VoidAuthAuthKindSwitchService.Result result;
                            try {
                                result = service.switchToOffline(accountUuid,
                                        currentPassword, newPassword, confirmation);
                            } finally {
                                if (currentPassword != null) Arrays.fill(currentPassword, '\0');
                                if (newPassword != null) Arrays.fill(newPassword, '\0');
                                if (confirmation != null) Arrays.fill(confirmation, '\0');
                            }
                            switch (result) {
                                case SUCCESS -> {
                                    limiter.success(name, address);
                                    kickKey = "authmode-kick-switch";
                                    replyValues = Map.of("mode", "pirata");
                                }
                                case ALREADY -> replyKey = "authmode-already";
                                case WRONG_PASSWORD -> {
                                    limiter.failure(name, address);
                                    replyKey = "auth-result-invalid-password";
                                }
                                case INVALID_PASSWORD -> replyKey = "auth-result-invalid-password";
                                default -> replyKey = "authmode-failed";
                            }
                        }
                    } else if (targetWord.equals("mojang") || targetWord.equals("original")
                            || targetWord.equals("premium") || targetWord.equals("elyby")) {
                        boolean elyby = targetWord.equals("elyby");
                        var targetKind = elyby
                                ? VoidAuthAccountStore.IdentityKind.ELYBY
                                : VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM;
                        String modeName = elyby ? "Ely.by" : "Mojang";
                        if (parts.length != 2) {
                            replyKey = "authmode-usage-verified";
                        } else if (service.currentKind(accountUuid)
                                .filter(targetKind::equals).isPresent()) {
                            replyKey = "authmode-already";
                        } else {
                            UUID provenUuid = provenTargetUuid(player, uuid, elyby);
                            if (provenUuid != null) {
                                var result = service.switchToVerified(
                                        accountUuid, targetKind, provenUuid);
                                if (result == VoidAuthAuthKindSwitchService.Result.SUCCESS) {
                                    kickKey = "authmode-kick-switch";
                                    replyValues = Map.of("mode", modeName);
                                } else if (result == VoidAuthAuthKindSwitchService.Result.ALREADY) {
                                    replyKey = "authmode-already";
                                } else {
                                    replyKey = "authmode-failed";
                                }
                            } else if (elyby
                                    && !dev.voidauth.core.VoidAuthElyByConfig.load(
                                            getDataFolder().toPath().resolve("config.yml")).enabled()) {
                                replyKey = "authmode-elyby-not-enabled";
                            } else {
                                var profile = elyby
                                        ? new dev.voidauth.core.VoidAuthElyByVerifier(
                                                dev.voidauth.core.VoidAuthElyByConfig.load(
                                                        getDataFolder().toPath().resolve("config.yml")),
                                                Clock.systemUTC()).lookup(name)
                                        : proxyVerifier.lookup(name);
                                if (profile.status() != VoidAuthProfileVerifier.Status.PREMIUM
                                        || profile.uuid() == null || profile.name() == null
                                        || !profile.name().equalsIgnoreCase(name)) {
                                    replyKey = "authmode-no-verified-account";
                                    replyValues = Map.of("mode", modeName);
                                } else {
                                    var result = service.stageVerified(accountUuid, targetKind,
                                            profile.uuid(), service.stagedExpiry());
                                    if (result == VoidAuthAuthKindSwitchService.Result.SUCCESS) {
                                        kickKey = "authmode-kick-staged";
                                        replyValues = Map.of("mode", modeName);
                                    } else if (result == VoidAuthAuthKindSwitchService.Result.ALREADY) {
                                        replyKey = "authmode-already";
                                    } else {
                                        replyKey = "authmode-failed";
                                    }
                                }
                            }
                        }
                    } else {
                        replyKey = "authmode-usage-verified";
                    }
                }
            } catch (Exception ex) {
                replyKey = "authmode-failed";
                kickKey = null;
            } finally {
                passwordWorkers.release();
            }
            String reply = replyKey;
            Map<String, String> values = replyValues;
            String kick = kickKey;
            if (!isEnabled()) { activeOperations.remove(uuid); return; }
            Bukkit.getScheduler().runTask(this, () -> {
                try {
                    if (!token.equals(connectionTokens.get(uuid)) || !player.isOnline()) return;
                    if (kick != null) {
                        player.kick(messages.component(kick, values));
                    } else if (reply != null) {
                        VoidAuthChat.send(player, messages.component(reply, values));
                    }
                } finally {
                    activeOperations.remove(uuid);
                }
            });
        });
    }

    /** The external UUID proved for the target kind on this connection, or {@code null}. */
    private UUID provenTargetUuid(Player player, UUID uuid, boolean elyby) {
        if (identityMode == VoidAuthIdentityMode.ONLINE) {
            // The whole server login was Mojang-verified; Ely.by cannot be proved here.
            return elyby ? null : uuid;
        }
        UUID sessionUuid = premiumSessions.get(uuid);
        if (sessionUuid == null) return null;
        boolean elySession = elybySessions.contains(uuid);
        if (elyby) return elySession ? sessionUuid : null;
        return elySession ? null : sessionUuid;
    }

    private static String authModeName(VoidAuthAccountStore.IdentityKind kind) {
        if (kind == null) return "pirata";
        return switch (kind) {
            case JAVA_OFFLINE -> "pirata";
            case JAVA_PREMIUM -> "Mojang";
            case ELYBY -> "Ely.by";
            case BEDROCK -> "Bedrock";
        };
    }

    @EventHandler(priority = EventPriority.LOWEST) public void onPreLogin(AsyncPlayerPreLoginEvent event) {
        if (identityMode == VoidAuthIdentityMode.ONLINE || event.getLoginResult() != AsyncPlayerPreLoginEvent.Result.ALLOWED)
            return;
        try {
            if (!VoidAuthNameAdmission.isValidNickname(event.getName())) {
                rejectPreLogin(event, messages.get("kick-invalid-name"));
                return;
            }
            List<String> onlineNames = onlinePlayerNames();
            for (PreJoinAttempt attempt : preJoinAttempts.values()) onlineNames.add(attempt.name);
            var duplicate = VoidAuthNameAdmission.findOnlineDuplicate(event.getName(), onlineNames);
            if (duplicate.isPresent()) {
                rejectPreLogin(event, messages.get("kick-name-already-online", duplicate.get()));
                return;
            }
            if (impersonationTickets != null) {
                String connectionAddress = event.getAddress().getHostAddress();
                var redeemed = impersonationTickets.redeem(event.getName(), connectionAddress);
                if (redeemed.isPresent()) {
                    var ticket = redeemed.get();
                    replaceProfileId(event, ticket.playerUuid());
                    long admissionTtl = Math.max(60_000L,
                            TimeUnit.SECONDS.toMillis(loginTimeoutSeconds) + 30_000L);
                    impersonationAdmissions.put(ticket.playerUuid(), new ImpersonationAdmission(
                            ticket.playerUuid(), ticket.accountUuid(), ticket.name(), connectionAddress,
                            ticket.kind(), ticket.issuerName(),
                            System.currentTimeMillis() + admissionTtl));
                    getLogger().warning("Administrative impersonation entry for " + ticket.name()
                            + " (" + ticket.accountUuid() + ") authorized by " + ticket.issuerName()
                            + " from " + connectionAddress + "; original=" + ticket.original() + ".");
                    return;
                }
            }
            var mismatch = VoidAuthNameAdmission.resolveCaseMismatch(event.getName(), key -> {
                try { return accounts.findByName(key).map(account -> account.name()); }
                catch (Exception ex) { return Optional.empty(); }
            });
            if (mismatch.isPresent()) {
                rejectPreLogin(event, messages.get("kick-name-registered-as", mismatch.get()));
                return;
            }
            if (identityMode == VoidAuthIdentityMode.PROXY) {
                var profile = proxyVerifier.lookup(event.getName());
                if (profile == null || profile.status() == null) {
                    rejectPreLogin(event, messages.get("disconnect-verification-unavailable"));
                    return;
                }
                if (profile.status() == VoidAuthProfileVerifier.Status.PREMIUM) {
                    if (profile.uuid() == null || profile.name() == null
                            || !profile.name().equalsIgnoreCase(event.getName())
                            || !profile.uuid().equals(event.getUniqueId()))
                        rejectPreLogin(event, messages.get("kick-forwarded-premium-invalid"));
                    else admittedPremium.put(event.getUniqueId(), new PremiumTicket(profile.uuid(), event.getName(),
                            event.getAddress().getHostAddress(), premiumIdentityKind(event.getName()),
                            System.currentTimeMillis() + 120000));
                    return;
                }
                if (profile.status() != VoidAuthProfileVerifier.Status.OFFLINE
                        || !event.getUniqueId().equals(offlineUuid(event.getName()))) {
                    rejectPreLogin(event, messages.get("kick-forwarded-offline-invalid"));
                    return;
                }
            }
            if (identityMode == VoidAuthIdentityMode.MIXED || identityMode == VoidAuthIdentityMode.ONLINE_ONLY) {
                String address = event.getAddress().getHostAddress();
                var verified = premiumLogin.takeVerified(event.getName(), address);
                if (verified.isPresent()) {
                    var admission = verified.get();
                    // The proof may come from Mojang or from Ely.by; both are original accounts.
                    String verifiedKind = admission.identityKind();
                    if (!VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name().equals(verifiedKind)
                            && !VoidAuthAccountStore.KIND_ELYBY.equals(verifiedKind)) {
                        rejectPreLogin(event, messages.get("disconnect-verification-unavailable"));
                        return;
                    }
                    UUID verifiedUuid = admission.uuid();
                    // First-login anti-conflict: a proved identity can only take a
                    // nickname already established in its own form family (or one
                    // with no account). Holder links/switches are completed inside
                    // resolve() and re-checked there; this pre-login gate keeps a
                    // foreign proved login from even reaching the configure loop.
                    var nameOwner = accounts.findByName(event.getName());
                    var bound = accounts.resolveIdentity(verifiedKind, verifiedUuid);
                    if (nameOwner.isPresent()
                            && bound.filter(nameOwner.get().uuid()::equals).isEmpty()
                            && accounts.hasForeignJavaForm(nameOwner.get().uuid(), verifiedKind)) {
                        rejectPreLogin(event, messages.get("disconnect-name-reserved"));
                        return;
                    }
                    replaceProfileId(event, verifiedUuid);
                    admittedPremium.put(verifiedUuid, new PremiumTicket(verifiedUuid, event.getName(),
                            address, verifiedKind, System.currentTimeMillis() + 120000));
                    return;
                }
            }
            if (identityMode == VoidAuthIdentityMode.ONLINE_ONLY) {
                rejectPreLogin(event, messages.get("online-only-rejected"));
                return;
            }
            var decision = offlineAdmission.check(event.getName(), event.getUniqueId());
            if (decision != VoidAuthOfflineAdmission.Decision.ALLOW)
                rejectPreLogin(event, switch (decision) {
                    case PREMIUM_NAME -> messages.get("disconnect-premium-requires-online");
                    case NAME_RESERVED -> messages.get("disconnect-name-reserved");
                    default -> messages.get("kick-name-verification-unavailable");
                });
        } catch (Exception ex) {
            rejectPreLogin(event, messages.get("kick-name-verification-unavailable"));
        }
    }

    void onPaperConfigure(Object eventObject) {
        AsyncPlayerConnectionConfigureEvent event = (AsyncPlayerConnectionConfigureEvent) eventObject;
        PlayerConfigurationConnection connection = event.getConnection();
        UUID uuid = connection.getProfile().getId();
        String name = connection.getProfile().getName();
        if (uuid == null || name == null || !configConnected(connection) || !isEnabled()) return;
        String address = connection.getClientAddress().getAddress().getHostAddress();
        PreJoinAttempt attempt = null;
        try {
            ImpersonationAdmission impersonation = impersonationAdmissions.get(uuid);
            if (impersonation != null
                    && !impersonation.matches(uuid, name, address, System.currentTimeMillis())) {
                impersonationAdmissions.remove(uuid, impersonation);
                connection.disconnect(messageComponent(messages.get("disconnect-impersonation-expired")));
                return;
            }
            PremiumTicket premium = impersonation == null ? admittedPremium.get(uuid) : null;
            boolean original;
            VoidAuthAccountStore.IdentityKind identityKind;
            UUID accountUuid;
            boolean premiumAuto = false;
            boolean registered;
            if (impersonation != null) {
                original = impersonation.original();
                identityKind = impersonation.kind();
                accountUuid = impersonation.accountUuid();
                var account = accounts.find(accountUuid).orElse(null);
                registered = account != null
                        && !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH);
                if (!registered && !original) {
                    impersonationAdmissions.remove(uuid, impersonation);
                    connection.disconnect(messageComponent(messages.get("impersonation-no-password")));
                    return;
                }
                if (original) {
                    // The join hook authenticates this admission automatically without premium proof.
                    return;
                }
                sessions.begin(uuid, accountUuid, address, sessionIdentity(impersonation.kind()));
            } else {
                original = identityMode == VoidAuthIdentityMode.ONLINE || premium != null;
                identityKind = premium != null ? identityKindOf(premium.identityKind())
                        : original ? VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM
                                : VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
                if (original) {
                    var resolved = new VoidAuthPremiumAccountService(accounts, Clock.systemUTC())
                            .resolve(premium == null ? uuid : premium.uuid(), name,
                                    premium == null ? VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name()
                                            : premium.identityKind());
                    accountUuid = resolved.accountUuid();
                    premiumAuto = resolved.automatic();
                } else {
                    // First-login anti-conflict: an offline login under a nickname
                    // first established by a verified account is refused here too,
                    // even when pre-login already admitted the connection.
                    var offlineOwner = accounts.findByName(name);
                    if (offlineOwner.isPresent()
                            && accounts.hasForeignJavaForm(offlineOwner.get().uuid(),
                                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE.name())) {
                        connection.disconnect(messageComponent(messages.get("disconnect-name-reserved")));
                        return;
                    }
                    accountUuid = accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, uuid)
                            .orElse(uuid);
                }
                if (premiumAuto) return;
                if (!original) {
                    sessions.begin(uuid, accountUuid, address, VoidAuthSessionStore.Identity.JAVA_OFFLINE);
                    if (autoLogin.eligible(uuid, address)) return;
                }
                registered = accounts.find(accountUuid)
                        .filter(account -> !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH))
                        .isPresent();
            }
            // Chat mode (the template default) never shows the dialog. Form mode shows
            // it first when the client can render dialogs (1.21.6+); its "Close menu"
            // button switches to chat for this connection only. Old clients that cannot
            // render dialogs authenticate through chat commands.
            boolean chatForConnection = chatAuthentication || !dialogSupported(connection);
            if (chatForConnection && impersonation == null && !original) return;
            boolean canClose = impersonation == null && !original;
            attempt = new PreJoinAttempt(connection, uuid, accountUuid, name, address, registered, original,
                    identityKind, registered && !original && recoveryEnrolled(accountUuid), canClose);
            if (preJoinTickets.containsKey(uuid) || preJoinAttempts.putIfAbsent(uuid, attempt) != null) {
                connection.disconnect(messageComponent(messages.get("disconnect-login-in-progress")));
                return;
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(loginTimeoutSeconds);
            while (configConnected(connection) && isEnabled() && System.nanoTime() < deadline) {
                Duration cooldown = limiter.retryAfter(name, address);
                if (!cooldown.isZero()) {
                    // Rate-limited: show the reason and wait out the cooldown inside the
                    // login deadline instead of disconnecting, so a single typo (the
                    // default maximum-failures is 1) does not end the connection. A
                    // submit arriving during the wait is handled like a normal result.
                    long waitMillis = Math.min(cooldown.toMillis(),
                            TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()));
                    if (waitMillis <= 0) break;
                    connection.getAudience().showDialog(VoidAuthPreJoinDialog.error(
                            registered, attempt.recoveryAvailable, attempt.canClose,
                            messages.get("disconnect-rate-limited"), currentMessages()));
                    VoidAuthAuthService.Result early =
                            attempt.results.poll(waitMillis, TimeUnit.MILLISECONDS);
                    if (attempt.closed) return;
                    if (early == VoidAuthAuthService.Result.UNAVAILABLE) {
                        connection.disconnect(messageComponent(messages.get("auth-unavailable")));
                        return;
                    }
                    if (early == VoidAuthAuthService.Result.SUCCESS) {
                        limiter.success(name, address);
                        preJoinTickets.put(uuid, new PreJoinTicket(accountUuid, name, address, !registered,
                                System.currentTimeMillis() + 120000));
                        connection.getAudience().closeDialog();
                        return;
                    }
                    if (early != null)
                        connection.getAudience().sendMessage(messageComponent(authResultMessage(early)));
                    continue;
                }
                connection.getAudience().showDialog(VoidAuthPreJoinDialog.create(
                        registered, attempt.recoveryAvailable, attempt.canClose, currentMessages()));
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) break;
                VoidAuthAuthService.Result result = attempt.results.poll(remaining, TimeUnit.NANOSECONDS);
                if (attempt.closed) {
                    return;
                }
                if (result == null) break;
                if (result == VoidAuthAuthService.Result.UNAVAILABLE) {
                    connection.disconnect(messageComponent(messages.get("auth-unavailable")));
                    return;
                }
                if (result == VoidAuthAuthService.Result.SUCCESS) {
                    limiter.success(name, address);
                    preJoinTickets.put(uuid, new PreJoinTicket(accountUuid, name, address, !registered,
                            System.currentTimeMillis() + 120000));
                    connection.getAudience().closeDialog();
                    return;
                }
                connection.getAudience().sendMessage(messageComponent(authResultMessage(result)));
            }
            if (configConnected(connection))
                connection.disconnect(messageComponent(messages.get("login-timeout")));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            if (configConnected(connection))
                connection.disconnect(messageComponent(messages.get("disconnect-login-interrupted")));
        } catch (VoidAuthAccountStore.FirstFormConflictException ex) {
            if (configConnected(connection))
                connection.disconnect(messageComponent(messages.get("disconnect-name-reserved")));
        } catch (Exception ex) {
            if (configConnected(connection))
                connection.disconnect(messageComponent(messages.get("auth-unavailable")));
        } finally {
            if (attempt != null) preJoinAttempts.remove(uuid, attempt);
        }
    }

    void onPaperClick(Object eventObject) {
        PlayerCustomClickEvent event = (PlayerCustomClickEvent) eventObject;
        if (!(event.getCommonConnection() instanceof PlayerConfigurationConnection connection)) return;
        UUID uuid = connection.getProfile().getId();
        PreJoinAttempt attempt = preJoinAttempts.get(uuid);
        if (attempt == null || attempt.connection != connection || !configConnected(connection) || !isEnabled()) return;
        if (attempt.closed) return;
        if (event.getIdentifier().equals(VoidAuthPreJoinDialog.CLOSE)) {
            if (attempt.canClose) {
                attempt.closed = true;
                attempt.processing.set(false);
                connection.getAudience().closeDialog();
                connection.getAudience().sendMessage(messageComponent(messages.get("chat-auth-hint")));
                attempt.results.offer(VoidAuthAuthService.Result.UNAVAILABLE);
            }
            return;
        }
        if (event.getIdentifier().equals(VoidAuthPreJoinDialog.DISCONNECT)) {
            connection.disconnect(messageComponent(messages.get("disconnect-closed")));
            return;
        }
        if (event.getIdentifier().equals(VoidAuthPreJoinDialog.RECOVERY)
                && attempt.registered && !attempt.original && attempt.recoveryAvailable) {
            attempt.recoveryMode = true;
            connection.getAudience().showDialog(VoidAuthPreJoinDialog.recovery(null, currentMessages()));
            return;
        }
        if (event.getIdentifier().equals(VoidAuthPreJoinDialog.BACK)) {
            attempt.recoveryMode = false;
            connection.getAudience().showDialog(VoidAuthPreJoinDialog.create(
                    attempt.registered, attempt.recoveryAvailable, attempt.canClose, currentMessages()));
            return;
        }
        if (event.getIdentifier().equals(VoidAuthPreJoinDialog.RECOVERY_SUBMIT)) {
            handlePreJoinRecovery(connection, attempt, event);
            return;
        }
        var response = event.getDialogResponseView();
        if (response == null || attempt.recoveryMode) return;
        boolean login = event.getIdentifier().equals(VoidAuthPreJoinDialog.SUBMIT_LOGIN);
        boolean register = event.getIdentifier().equals(VoidAuthPreJoinDialog.SUBMIT_REGISTER);
        if (!(login && attempt.registered) && !(register && !attempt.registered)) return;
        if (!attempt.processing.compareAndSet(false, true)) return;
        var cancellation = register ? preRegisterCancellation(attempt.accountUuid, attempt.name)
                : preLoginCancellation(attempt.accountUuid, attempt.name);
        if (cancellation.isPresent()) {
            attempt.processing.set(false);
            connection.getAudience().showDialog(VoidAuthPreJoinDialog.error(attempt.registered,
                    attempt.recoveryAvailable, attempt.canClose,
                    cancellationMessage(cancellation, register ? "registration" : "login"),
                    currentMessages()));
            return;
        }
        String rawPassword = response.getText(VoidAuthPreJoinDialog.PASSWORD);
        String rawConfirmation = register
                ? response.getText(VoidAuthPreJoinDialog.CONFIRMATION) : null;
        if (rawPassword == null || rawPassword.isBlank()
                || (register && (rawConfirmation == null || rawConfirmation.isBlank()))) {
            attempt.processing.set(false);
            connection.getAudience().showDialog(VoidAuthPreJoinDialog.error(attempt.registered,
                    attempt.recoveryAvailable, attempt.canClose,
                    messages.get(register ? "dialog-confirmation-required" : "dialog-password-required"),
                    currentMessages()));
            return;
        }
        if (!limiter.retryAfter(attempt.name, attempt.address).isZero()) {
            // Still cooling down from earlier failures: show the reason and wait for the
            // dialog loop's cooldown handling instead of verifying right away.
            attempt.processing.set(false);
            connection.getAudience().showDialog(VoidAuthPreJoinDialog.error(attempt.registered,
                    attempt.recoveryAvailable, attempt.canClose,
                    messages.get("disconnect-rate-limited"), currentMessages()));
            return;
        }
        if (rawPassword.length() > 128 || (rawConfirmation != null && rawConfirmation.length() > 128)) {
            limiter.failure(attempt.name, attempt.address);
            attempt.results.offer(VoidAuthAuthService.Result.UNAVAILABLE);
            attempt.processing.set(false);
            return;
        }
        char[] password = rawPassword.toCharArray();
        char[] confirmation = rawConfirmation == null ? null : rawConfirmation.toCharArray();
        if (!passwordWorkers.tryAcquire()) {
            Arrays.fill(password, '\0');
            if (confirmation != null) Arrays.fill(confirmation, '\0');
            attempt.results.offer(VoidAuthAuthService.Result.UNAVAILABLE);
            attempt.processing.set(false);
            return;
        }
        try {
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            VoidAuthAuthService.Result result;
            try {
                result = register
                        ? auth.register(attempt.accountUuid, attempt.name, password, confirmation,
                                attempt.identityKind)
                        : auth.login(attempt.accountUuid, password);
            } catch (Exception ex) {
                result = VoidAuthAuthService.Result.UNAVAILABLE;
            } finally {
                Arrays.fill(password, '\0');
                if (confirmation != null) Arrays.fill(confirmation, '\0');
                passwordWorkers.release();
            }
            if (result == VoidAuthAuthService.Result.INVALID_PASSWORD)
                limiter.failure(attempt.name, attempt.address);
            attempt.results.offer(result);
            attempt.processing.set(false);
            });
        } catch (IllegalStateException ex) {
            Arrays.fill(password, '\0');
            if (confirmation != null) Arrays.fill(confirmation, '\0');
            passwordWorkers.release();
            attempt.processing.set(false);
        }
    }

    private void handlePreJoinRecovery(Object connectionObject, PreJoinAttempt attempt, Object eventObject) {
        PlayerConfigurationConnection connection = (PlayerConfigurationConnection) connectionObject;
        PlayerCustomClickEvent event = (PlayerCustomClickEvent) eventObject;
        var response = event.getDialogResponseView();
        if (!attempt.recoveryMode || attempt.original || !attempt.registered || !attempt.recoveryAvailable
                || response == null || !attempt.processing.compareAndSet(false, true)) return;
        String rawCode = response.getText(VoidAuthPreJoinDialog.CODE);
        String rawPassword = response.getText(VoidAuthPreJoinDialog.NEW_PASSWORD);
        String rawConfirmation = response.getText(VoidAuthPreJoinDialog.CONFIRMATION);
        if (rawCode == null || rawCode.isBlank() || rawPassword == null || rawPassword.isBlank()
                || rawConfirmation == null || rawConfirmation.isBlank()) {
            attempt.processing.set(false);
            connection.getAudience().showDialog(VoidAuthPreJoinDialog.recovery(
                    messages.get("dialog-recovery-required"), currentMessages()));
            return;
        }
        char[] code = rawCode.toCharArray();
        char[] password = rawPassword.toCharArray();
        char[] confirmation = rawConfirmation.toCharArray();
        if (!passwordWorkers.tryAcquire()) {
            Arrays.fill(code, '\0');
            Arrays.fill(password, '\0');
            Arrays.fill(confirmation, '\0');
            attempt.processing.set(false);
            connection.getAudience().showDialog(VoidAuthPreJoinDialog.recovery(
                    messages.get("dialog-recovery-failed"), currentMessages()));
            return;
        }
        try {
            Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                VoidAuthRecoveryService.Result result;
                try {
                    result = recovery.recover(((PlayerConfigurationConnection) connectionObject).getProfile().getId(),
                            code, password, confirmation, attempt.address);
                } catch (Exception ex) {
                    result = null;
                } finally {
                    Arrays.fill(code, '\0');
                    Arrays.fill(password, '\0');
                    Arrays.fill(confirmation, '\0');
                    passwordWorkers.release();
                }
                VoidAuthRecoveryService.Result outcome = result;
                if (!isEnabled()) { attempt.processing.set(false); return; }
                Bukkit.getScheduler().runTask(this, () -> {
                    if (!configConnected(connectionObject)) { attempt.processing.set(false); return; }
                    attempt.recoveryMode = outcome != VoidAuthRecoveryService.Result.SUCCESS;
                    if (outcome == VoidAuthRecoveryService.Result.SUCCESS)
                        ((PlayerConfigurationConnection) connectionObject).getAudience().showDialog(
                                VoidAuthPreJoinDialog.success(messages.get("dialog-recovery-success"), currentMessages()));
                    else ((PlayerConfigurationConnection) connectionObject).getAudience().showDialog(
                            VoidAuthPreJoinDialog.recovery(messages.get("dialog-recovery-failed"), currentMessages()));
                    attempt.processing.set(false);
                });
            });
        } catch (IllegalStateException ex) {
            Arrays.fill(code, '\0');
            Arrays.fill(password, '\0');
            Arrays.fill(confirmation, '\0');
            passwordWorkers.release();
            attempt.processing.set(false);
        }
    }

    void onPaperConnectionClose(Object eventObject) {
        UUID uuid = ((PlayerConnectionCloseEvent) eventObject).getPlayerUniqueId();
        preJoinTickets.remove(uuid);
        forcedPreJoin.remove(uuid);
        accountKinds.remove(uuid);
        impersonationAdmissions.remove(uuid);
        impersonating.remove(uuid);
        PreJoinAttempt attempt = preJoinAttempts.remove(uuid);
        if (attempt != null) attempt.results.offer(VoidAuthAuthService.Result.UNAVAILABLE);
        if (Bukkit.getPlayer(uuid) == null && sessions != null) sessions.disconnect(uuid);
    }

    @EventHandler public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        PreJoinTicket preJoin = preJoinTickets.remove(uuid);
        PremiumTicket premium = admittedPremium.remove(uuid);
        ImpersonationAdmission impersonation = impersonationAdmissions.remove(uuid);
        UUID connectionToken = UUID.randomUUID();
        connectionTokens.put(uuid, connectionToken);
        if (sessions == null) { player.kick(messageComponent(messages.get("auth-unavailable"))); return; }
        // Pending players are frozen in place; the flight grant keeps the vanilla fly check
        // from disconnecting them while they hover unauthenticated.
        freezeFlight(player);
        String address = playerAddress(player);
        if (impersonation != null) {
            if (!impersonation.matches(uuid, player.getName(), address, System.currentTimeMillis())) {
                player.kick(messageComponent(messages.get("disconnect-impersonation-expired")));
                return;
            }
            if (premium != null) {
                player.kick(messageComponent(messages.get("kick-conflicting-auth-state")));
                return;
            }
        }
        if (premium != null && (premium.expiresAt() <= System.currentTimeMillis()
                || !premium.name().equalsIgnoreCase(player.getName()) || !premium.address().equals(address))) {
            player.kick(messageComponent(messages.get("kick-premium-verification-expired")));
            return;
        }
        if (premium != null) {
            premiumSessions.put(uuid, premium.uuid());
            if (VoidAuthAccountStore.KIND_ELYBY.equals(premium.identityKind())) elybySessions.add(uuid);
            premiumIdentityKinds.put(uuid, identityKindOf(premium.identityKind()));
        }
        if (!connectionLimiter.acquire(connectionTokens.get(uuid), address)) {
            player.kick(messageComponent(messages.get("disconnect-too-many-connections")));
            return;
        }
        for (Player other : onlinePlayers()) {
            if (!other.equals(player)) {
                other.hidePlayer(this, player);
                if (pending(other)) player.hidePlayer(this, other);
            }
        }
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            UUID accountUuid;
            boolean premiumAuto;
            boolean registered;
            boolean adminEnrolled;
            // First-login anti-conflict denial is a hard disconnect with its own
            // message, not the generic storage-unavailable kick below.
            boolean firstFormConflict = false;
            try {
                if (impersonation != null) {
                    accountUuid = impersonation.accountUuid();
                    premiumAuto = false;
                    registered = accounts.find(accountUuid)
                            .filter(account -> !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH))
                            .isPresent();
                } else if (identityMode == VoidAuthIdentityMode.ONLINE || premium != null) {
                    var resolvedPremium = new VoidAuthPremiumAccountService(accounts, Clock.systemUTC())
                            .resolve(premium == null ? uuid : premium.uuid(), player.getName(),
                                    premium == null ? VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name()
                                            : premium.identityKind());
                    // The Mojang proof above succeeded for this UUID: sync the stored account
                    // name with the verified nickname. Failures never block the login.
                    syncPremiumName(player, premium == null ? uuid : premium.uuid());
                    accountUuid = resolvedPremium.accountUuid();
                    premiumAuto = resolvedPremium.automatic();
                    registered = accounts.find(accountUuid)
                            .filter(account -> !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH))
                            .isPresent();
                } else {
                    // First-login anti-conflict: an offline join under a nickname
                    // first established by a verified account never lands on it.
                    var joinOwner = accounts.findByName(player.getName());
                    if (joinOwner.isPresent()
                            && accounts.hasForeignJavaForm(joinOwner.get().uuid(),
                                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE.name()))
                        throw new VoidAuthAccountStore.FirstFormConflictException(
                                "Nickname already belongs to a first-form account");
                    accountUuid = accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, uuid)
                            .orElse(uuid);
                    premiumAuto = false;
                    registered = accounts.find(accountUuid)
                            .filter(account -> !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH))
                            .isPresent();
                }
                adminEnrolled = runtimeConfig.current().requireAdmin2fa() && recovery.hasAdminEnrollment(accountUuid);
            } catch (VoidAuthAccountStore.FirstFormConflictException ex) {
                firstFormConflict = true;
                accountUuid = null;
                premiumAuto = false;
                registered = false;
                adminEnrolled = false;
            } catch (Exception ex) {
                accountUuid = null;
                premiumAuto = false;
                registered = false;
                adminEnrolled = false;
            }
            UUID resolved = accountUuid;
            boolean automaticPremium = premiumAuto;
            boolean hasAccount = registered;
            boolean hasAdminFactor = adminEnrolled;
            boolean conflict = firstFormConflict;
            if (!isEnabled()) return;
            Bukkit.getScheduler().runTask(this, () -> {
                if (!connectionToken.equals(connectionTokens.get(uuid)) || !player.isOnline()) return;
                if (conflict) {
                    player.kick(messageComponent(messages.get("disconnect-name-reserved")));
                    return;
                }
                if (resolved == null) {
                    player.kick(messageComponent(messages.get("storage-unavailable")));
                    return;
                }
                if (requiresAdmin2fa(player) && !hasAdminFactor) {
                    player.kick(messages.component("admin-2fa-not-enrolled"));
                    return;
                }
                VoidAuthSessionStore.Identity identity = impersonation != null
                        ? sessionIdentity(impersonation.kind())
                        : (identityMode == VoidAuthIdentityMode.ONLINE || premium != null
                                ? VoidAuthSessionStore.Identity.JAVA_PREMIUM
                                : VoidAuthSessionStore.Identity.JAVA_OFFLINE);
                sessions.begin(uuid, resolved, address, identity);
                accountKinds.put(uuid, accountKind(identity));
                if (impersonation != null) {
                    if (requiresAdmin2fa(player)) {
                        player.kick(messages.component("admin-2fa-no-override"));
                        return;
                    }
                    if (!impersonation.original() && !hasAccount) {
                        player.kick(messageComponent(messages.get("impersonation-no-password")));
                        return;
                    }
                    if (impersonation.original()) {
                        if (preJoin != null) {
                            player.kick(messageComponent(messages.get("kick-conflicting-auth-state")));
                            return;
                        }
                        impersonating.add(uuid);
                        originalImpersonating.add(uuid);
                        if (!sessions.authenticate(uuid, address)) {
                            impersonating.remove(uuid);
                            originalImpersonating.remove(uuid);
                            player.kick(messageComponent(messages.get("disconnect-auth-session-expired")));
                            return;
                        }
                        if (!finishPlacement(player)) return;
                        for (Player other : onlinePlayers()) {
                            other.showPlayer(this, player);
                            if (!pending(other)) player.showPlayer(this, other);
                        }
                        Bukkit.getPluginManager().callEvent(new VoidAuthLoginEvent(player));
                        VoidAuthChat.send(player, messages.component("impersonation-session-started"));
                        showAfterAuthTitle(player, uuid);
                        playSuccessSound(player);
                        getLogger().warning("Administrative impersonation entry by "
                                + impersonation.issuerName() + " as " + player.getName() + " (" + uuid
                                + ") for account " + resolved + ".");
                        return;
                    }
                    if (preJoin == null) {
                        player.kick(messageComponent(messages.get("kick-impersonation-not-completed")));
                        return;
                    }
                }
                if (preJoin != null) {
                    boolean forced = forcedPreJoin.remove(uuid);
                    if (!preJoin.accountUuid().equals(resolved)
                            || !preJoin.name().equalsIgnoreCase(player.getName())
                            || !preJoin.address().equals(address)
                            || preJoin.expiresAt() <= System.currentTimeMillis()) {
                        player.kick(messageComponent(messages.get("disconnect-prejoin-expired")));
                        return;
                    }
                    if (impersonation != null) impersonating.add(uuid);
                    if (forced) {
                        if (requiresAdmin2fa(player)) {
                            player.kick(messages.component("admin-2fa-no-override"));
                            return;
                        }
                        if (!sessions.authenticate(uuid, address)) {
                            player.kick(messageComponent(messages.get("disconnect-auth-session-expired")));
                            return;
                        }
                        boolean guidedSetup = impersonation == null && startGuidedSetup(player);
                        if (!guidedSetup && !finishPlacement(player)) return;
                        for (Player other : onlinePlayers()) {
                            other.showPlayer(this, player);
                            if (!pending(other)) player.showPlayer(this, other);
                        }
                        Bukkit.getPluginManager().callEvent(new VoidAuthLoginEvent(player));
                        VoidAuthChat.send(player, messages.component("admin-authenticated-session"));
                        showAfterAuthTitle(player, uuid);
                        return;
                    }
                    complete(player, uuid, connectionToken, player.getName(), address,
                            preJoin.registration() ? "register" : "login", VoidAuthAuthService.Result.SUCCESS);
                    return;
                }
                if (automaticPremium) {
                    complete(player, uuid, connectionToken, player.getName(), address, "premium-auto",
                            VoidAuthAuthService.Result.SUCCESS);
                    return;
                }
                String command = hasAccount ? "login" : "register";
                VoidAuthChat.send(player, messages.component("account-" + command + "-prompt", player.getName()));
                showBeforeAuthTitle(player, command);
                beginLoginXpCountdown(player);
                if (requiresAdmin2fa(player)) return;
                Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
                    boolean eligible;
                    try { eligible = autoLogin.eligible(uuid, address); }
                    catch (Exception ex) { eligible = false; }
                    if (eligible && isEnabled()) Bukkit.getScheduler().runTask(this, () -> {
                        if (connectionToken.equals(connectionTokens.get(uuid)) && player.isOnline() && pending(player))
                            complete(player, uuid, connectionToken, player.getName(), address, "auto",
                                    VoidAuthAuthService.Result.SUCCESS);
                    });
                });
            });
        });
        Bukkit.getScheduler().runTaskLater(this, () -> {
            if (connectionToken.equals(connectionTokens.get(player.getUniqueId()))
                    && player.isOnline() && pending(player))
                player.kick(messageComponent(messages.get("login-timeout", player.getName())));
        }, 20L * loginTimeoutSeconds);
    }

    @EventHandler public void onQuit(PlayerQuitEvent event) {
        // Restore the real XP before the player data is saved, so a disconnect during the
        // chat-login countdown can never persist the fake countdown level.
        restoreLoginXp(event.getPlayer());
        // Never persist the pending flight grant into the player data.
        restoreFlight(event.getPlayer());
        // An unconfirmed 2FA enrollment must never outlive its session: drop the QR map.
        VoidAuthQrMap.discardEnrollment(this, event.getPlayer(), recovery);
        premiumSessions.remove(event.getPlayer().getUniqueId());
        elybySessions.remove(event.getPlayer().getUniqueId());
        wizardOffered.remove(event.getPlayer().getUniqueId());
        premiumIdentityKinds.remove(event.getPlayer().getUniqueId());
        accountKinds.remove(event.getPlayer().getUniqueId());
        admittedPremium.remove(event.getPlayer().getUniqueId());
        impersonationAdmissions.remove(event.getPlayer().getUniqueId());
        impersonating.remove(event.getPlayer().getUniqueId());
        originalImpersonating.remove(event.getPlayer().getUniqueId());
        adminLoginChallenges.remove(event.getPlayer().getUniqueId());
        primaryLoginVerified.remove(event.getPlayer().getUniqueId());
        UUID token = connectionTokens.remove(event.getPlayer().getUniqueId());
        loginProtection.clear(event.getPlayer().getUniqueId());
        if (token != null && connectionLimiter != null) connectionLimiter.release(token);
        if (sessions != null) sessions.disconnect(event.getPlayer().getUniqueId());
    }

    /** Arms the XP-bar countdown for a player who still has to authenticate in chat. */
    private void beginLoginXpCountdown(Player player) {
        long total = TimeUnit.SECONDS.toNanos(loginTimeoutSeconds);
        loginXpCountdowns.put(player.getUniqueId(), new LoginXpCountdown(
                System.nanoTime() + total, total, player.getTotalExperience(),
                player.getLevel(), player.getExp()));
    }

    /**
     * Restores the snapshotted real experience and drops the countdown, if any. Level and
     * progress are set explicitly (in addition to the total) because changing only the total
     * does not update the rendered bar or push a sync packet to the client.
     */
    private void restoreLoginXp(Player player) {
        LoginXpCountdown countdown = loginXpCountdowns.remove(player.getUniqueId());
        if (countdown != null) {
            player.setTotalExperience(countdown.snapshotTotalExperience());
            player.setLevel(countdown.snapshotLevel());
            player.setExp(countdown.snapshotProgress());
        }
    }

    /**
     * Movement of a pending player is cancelled, so the vanilla server sees them hovering
     * airborne without flight permission and disconnects them ("Flying is not enabled on
     * this server") a few seconds after joining. Granting flight while pending suppresses
     * that check (movement stays cancelled regardless); the original grant is snapshotted
     * and restored on authentication or disconnect.
     */
    private void freezeFlight(Player player) {
        UUID uuid = player.getUniqueId();
        if (flightSnapshots.containsKey(uuid)) return;
        boolean allowed = player.getAllowFlight();
        flightSnapshots.put(uuid, new FlightSnapshot(allowed));
        if (!allowed) player.setAllowFlight(true);
    }

    private void restoreFlight(Player player) {
        FlightSnapshot snapshot = flightSnapshots.remove(player.getUniqueId());
        if (snapshot != null) player.setAllowFlight(snapshot.allowFlight());
    }

    /**
     * Drains the XP bar of every pending chat login: the level shows the seconds left and the
     * bar fraction follows continuously, so the remaining time always reads at a glance.
     */
    private void tickLoginXpCountdowns() {
        for (Map.Entry<UUID, LoginXpCountdown> entry : loginXpCountdowns.entrySet()) {
            Player player = Bukkit.getPlayer(entry.getKey());
            if (player == null) {
                loginXpCountdowns.remove(entry.getKey());
                continue;
            }
            if (!pending(player)) {
                restoreLoginXp(player);
                continue;
            }
            LoginXpCountdown countdown = entry.getValue();
            long remaining = countdown.deadlineNanos() - System.nanoTime();
            if (remaining <= 0) {
                if (countdown.lastLevel() != 0 || countdown.lastProgress() != 0f) {
                    player.setLevel(0);
                    player.setExp(0f);
                    loginXpCountdowns.put(entry.getKey(), countdown.withDisplay(0, 0f));
                }
                continue;
            }
            long seconds = (remaining + 999_999_999L) / 1_000_000_000L;
            int level = (int) Math.min(Integer.MAX_VALUE, seconds);
            float progress = (float) remaining / (float) countdown.totalNanos();
            // setLevel/setExp broadcast packets; skip unchanged values (the bar only
            // needs an update when the displayed second or fraction actually moved).
            if (level != countdown.lastLevel()) player.setLevel(level);
            if (Float.compare(progress, countdown.lastProgress()) != 0) player.setExp(progress);
            if (level != countdown.lastLevel() || Float.compare(progress, countdown.lastProgress()) != 0)
                loginXpCountdowns.put(entry.getKey(), countdown.withDisplay(level, progress));
        }
        // Lazily arm the countdown and the pending flight grant for pending players reached
        // without the prompt block; authenticated players get their flight grant back (the
        // setup wizard keeps the freeze while it owns the player).
        for (Player player : onlinePlayers()) {
            if (pending(player)) {
                if (!loginXpCountdowns.containsKey(player.getUniqueId())) {
                    beginLoginXpCountdown(player);
                }
                freezeFlight(player);
            } else if (setupWizard == null || !setupWizard.isActive(player.getUniqueId())) {
                restoreFlight(player);
            }
        }
    }

    @EventHandler(ignoreCancelled = true) public void onMove(PlayerMoveEvent event) {
        boolean frozen = pending(event.getPlayer())
                || (setupWizard != null && setupWizard.isActive(event.getPlayer().getUniqueId()));
        if (frozen && event.getTo() != null
                && (event.getFrom().getX() != event.getTo().getX()
                    || event.getFrom().getY() != event.getTo().getY()
                    || event.getFrom().getZ() != event.getTo().getZ())) event.setCancelled(true);
    }
    @EventHandler(ignoreCancelled = true) public void onBreak(BlockBreakEvent event) { if (pending(event.getPlayer())) event.setCancelled(true); }
    @EventHandler(ignoreCancelled = true) public void onPlace(BlockPlaceEvent event) { if (pending(event.getPlayer())) event.setCancelled(true); }
    @EventHandler(ignoreCancelled = true) public void onInteract(PlayerInteractEvent event) { if (pending(event.getPlayer())) event.setCancelled(true); }
    @EventHandler(ignoreCancelled = true) public void onInventory(InventoryClickEvent event) {
        if (event.getWhoClicked() instanceof Player player && pending(player)) event.setCancelled(true);
    }
    @EventHandler(ignoreCancelled = true) public void onDrop(PlayerDropItemEvent event) {
        if (VoidAuthQrMap.isProtectedEnrollment(this, event.getPlayer().getUniqueId(),
                event.getItemDrop().getItemStack())) {
            event.setCancelled(true);
            VoidAuthChat.send(event.getPlayer(), messages.component("qr-map-protected"));
            return;
        }
        if (pending(event.getPlayer())) event.setCancelled(true);
    }
    @EventHandler public void onDeath(PlayerDeathEvent event) {
        if (VoidAuthQrMap.removeFrom(this, event.getDrops()) > 0)
            VoidAuthChat.send(event.getPlayer(), messages.component("qr-map-protected"));
    }
    @EventHandler(ignoreCancelled = true) public void onInventoryDrag(InventoryDragEvent event) {
        if (event.getWhoClicked() instanceof Player player && pending(player)) event.setCancelled(true);
    }
    @EventHandler(ignoreCancelled = true) public void onEntityInteract(PlayerInteractEntityEvent event) {
        if (pending(event.getPlayer())) event.setCancelled(true);
    }
    @EventHandler(ignoreCancelled = true) public void onBucketFill(PlayerBucketFillEvent event) {
        if (pending(event.getPlayer())) event.setCancelled(true);
    }
    @EventHandler(ignoreCancelled = true) public void onBucketEmpty(PlayerBucketEmptyEvent event) {
        if (pending(event.getPlayer())) event.setCancelled(true);
    }
    @EventHandler(ignoreCancelled = true) public void onPickup(EntityPickupItemEvent event) {
        if (event.getEntity() instanceof Player player && pending(player)) event.setCancelled(true);
    }
    @EventHandler(ignoreCancelled = true) public void onDamage(EntityDamageEvent event) {
        if (event.getEntity() instanceof Player player
                && (pending(player) || loginProtection.isProtected(player.getUniqueId())
                || (setupWizard != null && setupWizard.isActive(player.getUniqueId())))) event.setCancelled(true);
    }
    @EventHandler(ignoreCancelled = true) public void onAttack(EntityDamageByEntityEvent event) {
        if (event.getDamager() instanceof Player player && pending(player)) event.setCancelled(true);
        if (event.getDamager() instanceof Projectile projectile
                && projectile.getShooter() instanceof Player shooter && pending(shooter)) event.setCancelled(true);
    }
    @EventHandler(priority = EventPriority.LOWEST, ignoreCancelled = true) public void onChat(AsyncPlayerChatEvent event) {
        Player player = event.getPlayer();
        if (setupWizard != null && setupWizard.isActive(player.getUniqueId())
                && !pending(player) && (player.isOp() || player.hasPermission("voidauth.admin"))) {
            event.setCancelled(true);
            UUID uuid = player.getUniqueId();
            UUID token = connectionTokens.get(uuid);
            String response = event.getMessage();
            Bukkit.getScheduler().runTask(this, () -> {
                if (token != null && token.equals(connectionTokens.get(uuid)) && player.isOnline())
                    advanceSetup(player, response, false);
            });
            return;
        }
        if (pending(event.getPlayer())) event.setCancelled(true);
    }

    private void advanceSetup(Player player, String response, boolean fromButton) {
        UUID uuid = player.getUniqueId();
        if (pending(player) || (!player.isOp() && !player.hasPermission("voidauth.admin"))) {
            return;
        }
        // Buttons from earlier steps stay clickable in the chat history. Re-clicking one must
        // never answer the current step: at the free-text name step in particular, a stale
        // "start" button would otherwise be saved as the server name. Typed chat still counts.
        if (fromButton && setupWizard != null
                && setupWizard.stepOf(uuid) == VoidAuthSetupWizard.Step.SERVER_NAME) {
            return;
        }
        VoidAuthSetupWizard.Step next;
        try {
            next = setupWizard.advance(uuid, response);
        } catch (Exception ex) {
            getLogger().warning("Unable to save the VoidAuth setup configuration: " + ex.getClass().getSimpleName());
            VoidAuthChat.send(player, messages.component("storage-unavailable"));
            return;
        }
        if (next == null) {
            VoidAuthChat.send(player, messages.component("setup.invalid-response"));
            return;
        }
        VoidAuthSetupButtons.show(player, next, currentMessages(), DIALOG_API_AVAILABLE);
        if (next == VoidAuthSetupWizard.Step.COMPLETED) {
            // Apply the just-saved pre-configuration through the same console reload
            // an operator would run, then release the player to gameplay.
            if (!Bukkit.dispatchCommand(Bukkit.getConsoleSender(), "voidauth reload")) {
                chatAuthentication = VoidAuthSetupWizard.usesChat(getDataFolder().toPath().resolve("config.yml"));
                try {
                    serverName = loadServerName();
                    messages = VoidAuthMessages.load(this);
                } catch (Exception ex) {
                    getLogger().warning("Could not apply the new setup values to messages: "
                            + ex.getClass().getSimpleName());
                }
            }
            setupWizard.cancel(uuid);
            wizardOffered.remove(uuid);
            if (player.isOnline() && !pending(player)) finishPlacement(player);
        }
    }
    private final class VoidAuthPasswordPacketListener extends PacketListenerAbstract {
        private VoidAuthPasswordPacketListener() { super(PacketListenerPriority.LOWEST); }
        @Override public void onPacketReceive(PacketReceiveEvent event) {
            String raw;
            if (event.getPacketType() == PacketType.Play.Client.CHAT_COMMAND) {
                raw = new WrapperPlayClientChatCommand(event).getCommand();
            } else if (event.getPacketType() == PacketType.Play.Client.CHAT_COMMAND_UNSIGNED) {
                raw = new WrapperPlayClientChatCommandUnsigned(event).getCommand();
            } else if (event.getPacketType() == PacketType.Play.Client.CHAT_MESSAGE) {
                String message = new WrapperPlayClientChatMessage(event).getMessage();
                if (!message.startsWith("/")) {
                    if (!(event.getPlayer() instanceof Player player) || pending(player)) event.setCancelled(true);
                    return;
                }
                raw = message.substring(1);
            } else return;
            if (raw == null || raw.length() > 512) { event.setCancelled(true); return; }
            String command = passwordCommandName(raw.split(" ", 2)[0]);
            if (command.equals("register") || command.equals("login") || command.equals("changepassword")
                     || command.equals("2fa") || command.equals("recovery")
                     || command.equals("authmode")) {
                event.setCancelled(true);
                if (event.getPlayer() instanceof Player player)
                    Bukkit.getScheduler().runTask(VoidAuthBukkitPlugin.this, () -> {
                        if (command.equals("authmode")) { handleAuthMode(player, raw); return; }
                        if (command.equals("2fa")) {
                            String[] parts = raw.split(" ", -1);
                            if (processAdmin2fa(player, parts)) return;
                        }
                        if (!allowSecurityCommand(player, command)) return;
                        if (command.equals("2fa") || command.equals("recovery")) processRecovery(player, command, raw);
                        else process(player, raw);
                    });
            } else if (!(event.getPlayer() instanceof Player player) || pending(player)) event.setCancelled(true);
        }
    }

    /**
     * Applies the per-player permission and the original-account restriction to a security command.
     *
     * <p>Both refusals are answered here, before the command is processed, so a denied permission
     * or an original account never reaches the authentication services.</p>
     *
     * @return {@code true} when the command may be processed
     */
    private boolean allowSecurityCommand(Player player, String command) {
        if (!hasCommandPermission(player, command)) {
            player.sendMessage(unknownCommand(command));
            return false;
        }
        if (originalSession(player.getUniqueId())) {
            VoidAuthChat.send(player, messages.component("original-session-command-blocked"));
            return false;
        }
        return true;
    }

    private void processRecovery(Player player, String label, String raw) {
        if (!player.isOnline() || recovery == null) return;
        String[] parts = raw.split(" ", -1);
        processRecovery(player, parts, VoidAuthRecoveryCommand.action(label, parts), false,
                VoidAuthRecoveryCommand.usageKey(label, parts));
    }

    private boolean processAdmin2fa(Player player, String[] parts) {
        if (parts.length < 2) return false;
        String action = parts[1].toLowerCase(Locale.ROOT);
        if (!action.equals("admin-setup") && !action.equals("admin-confirm") && !action.equals("login")) return false;
        if (!player.isOnline() || recovery == null) return true;
        if (action.equals("login")) {
            if (parts.length != 3 || parts[2].isBlank())
                VoidAuthChat.send(player, messages.component("admin-2fa-challenge"));
            else verifyAdmin2fa(player, parts[2]);
        } else if (pending(player) || !loginAdmin(player) || !primaryLoginVerified.contains(player.getUniqueId())) {
            VoidAuthChat.send(player, messages.component("admin-2fa-enrollment-auth"));
        } else {
            var enrollment = action.equals("admin-setup") && parts.length == 2
                    ? VoidAuthRecoveryCommand.Action.SETUP
                    : action.equals("admin-confirm") && parts.length == 3 && !parts[2].isBlank()
                            ? VoidAuthRecoveryCommand.Action.CONFIRM : null;
            processRecovery(player, parts, enrollment, true, "admin-2fa-enrollment-usage");
        }
        return true;
    }

    private void verifyAdmin2fa(Player player, String input) {
        UUID uuid = player.getUniqueId();
        UUID token = connectionTokens.get(uuid);
        String firstFactor = adminLoginChallenges.get(uuid);
        UUID accountUuid = sessions.accountUuid(uuid).orElse(null);
        if (!pending(player) || token == null || firstFactor == null || accountUuid == null) {
            VoidAuthChat.send(player, messages.component("admin-2fa-no-challenge"));
            return;
        }
        if (!activeOperations.add(uuid)) {
            VoidAuthChat.send(player, messages.component("2fa-operation-busy"));
            return;
        }
        if (!passwordWorkers.tryAcquire()) {
            activeOperations.remove(uuid);
            VoidAuthChat.send(player, messages.component("2fa-authentication-busy"));
            return;
        }
        String address = playerAddress(player);
        char[] code = input.toCharArray();
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            VoidAuthRecoveryService.Result outcome;
            try {
                outcome = recovery.verifyAdminLogin(accountUuid, code, address);
            } catch (Exception ex) {
                outcome = null;
            } finally {
                Arrays.fill(code, '\0');
                passwordWorkers.release();
            }
            var result = outcome;
            if (!isEnabled()) { activeOperations.remove(uuid); return; }
            Bukkit.getScheduler().runTask(this, () -> {
                try {
                    if (!token.equals(connectionTokens.get(uuid)) || !player.isOnline() || !pending(player)
                            || !firstFactor.equals(adminLoginChallenges.get(uuid))) return;
                    if (result == VoidAuthRecoveryService.Result.SUCCESS) {
                        adminLoginChallenges.remove(uuid);
                        finishLogin(player, uuid, player.getName(), address, firstFactor, false);
                    } else if (result == VoidAuthRecoveryService.Result.NO_PENDING_SETUP) {
                        player.kick(messages.component("admin-2fa-not-enrolled"));
                    } else {
                        VoidAuthChat.send(player, messages.component(result == null
                                ? "storage-unavailable" : "admin-2fa-invalid"));
                    }
                } finally {
                    activeOperations.remove(uuid);
                }
            });
        });
    }

    private void processRecovery(Player player, String[] parts, VoidAuthRecoveryCommand.Action action,
            boolean adminEnrollment, String usageKey) {
        if (impersonationBlocks(player)) {
            VoidAuthChat.send(player, messages.component("impersonation-action-blocked"));
            return;
        }
        if (action == null) {
            VoidAuthChat.send(player, messages.component(usageKey));
            return;
        }
        if (action == VoidAuthRecoveryCommand.Action.CANCEL) {
            // A pure cleanup: no worker thread, no database, and no login requirement,
            // so a stuck QR map can always be released.
            processEnrollmentCancel(player, parts.length == 3 ? parts[2] : null);
            return;
        }
        boolean recovering = action == VoidAuthRecoveryCommand.Action.RECOVER;
        if (recovering != pending(player)) {
            VoidAuthChat.send(player, messages.component(recovering
                    ? "2fa-recovery-logged-out" : "2fa-login-required"));
            return;
        }
        if (action == VoidAuthRecoveryCommand.Action.SETUP && !player.getInventory().getItemInMainHand().getType().isAir()) {
            VoidAuthChat.send(player, messages.component("2fa-map-hand-not-empty"));
            return;
        }
        UUID uuid = player.getUniqueId();
        UUID token = connectionTokens.get(uuid);
        if (sessions.accountUuid(uuid).isEmpty()) {
            VoidAuthChat.send(player, messages.component("2fa-account-loading"));
            return;
        }
        if (token == null || !activeOperations.add(uuid)) {
            VoidAuthChat.send(player, messages.component("2fa-operation-busy"));
            return;
        }
        if (!passwordWorkers.tryAcquire()) {
            activeOperations.remove(uuid);
            VoidAuthChat.send(player, messages.component("2fa-authentication-busy"));
            return;
        }
        int firstArgument = recovering ? 1 : 2;
        char[][] secrets = new char[parts.length - firstArgument][];
        for (int i = firstArgument; i < parts.length; i++) secrets[i - firstArgument] = parts[i].toCharArray();
        String address = playerAddress(player);
        VoidAuthRecoveryService service = recovery;
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            Object outcome = null;
            try {
                outcome = switch (action) {
                    case SETUP -> (adminEnrollment ? service.beginAdminEnrollment(uuid, serverName)
                            : service.beginEnrollment(uuid, serverName)).orElse(null);
                    case CONFIRM -> adminEnrollment ? service.confirmAdminEnrollment(uuid, secrets[0], address)
                            : service.confirmEnrollment(uuid, secrets[0], address);
                    case RECOVER -> service.recover(uuid, secrets[0], secrets[1], secrets[2], address);
                    case CANCEL -> null;
                };
            } catch (Exception ignored) {
                // Do not expose recovery secrets or database errors in chat or logs.
            } finally {
                for (char[] secret : secrets) Arrays.fill(secret, '\0');
                passwordWorkers.release();
            }
            Object result = outcome;
            if (!isEnabled()) { activeOperations.remove(uuid); return; }
            Bukkit.getScheduler().runTask(this, () -> {
                try {
                    if (!token.equals(connectionTokens.get(uuid)) || !player.isOnline()) {
                        if (result instanceof VoidAuthRecoveryService.Enrollment) service.cancelEnrollment(uuid);
                        return;
                    }
                    if (result instanceof VoidAuthRecoveryService.Enrollment enrollment) {
                        for (String warning : enrollment.uriWarnings()) getLogger().warning(warning);
                        int mapId = VoidAuthQrMap.give(this, player, enrollment.uri(), messages);
                        if (mapId < 0) {
                            service.cancelEnrollment(uuid);
                            VoidAuthChat.send(player, messages.component("2fa-map-hand-not-empty"));
                            return;
                        }
                        if (!adminEnrollment) {
                            VoidAuthChat.send(player, messages.component("2fa-setup-secret", Map.of("secret", enrollment.secret())));
                            VoidAuthChat.send(player, messages.component("2fa-setup-uri", Map.of("uri", enrollment.uri())));
                        }
                        VoidAuthChat.send(player, messages.component("2fa-setup-map"));
                        VoidAuthChat.send(player, messages.component(adminEnrollment
                                ? "admin-2fa-enrollment-confirm" : "2fa-setup-confirm"));
                        getLogger().info("Issued authenticator QR map " + mapId + " to " + player.getName() + ".");
                    } else if (result == VoidAuthRecoveryService.Result.SUCCESS) {
                        if (action == VoidAuthRecoveryCommand.Action.CONFIRM) {
                            int removed = VoidAuthQrMap.remove(this, player);
                            getLogger().info("Removed " + removed + " authenticator QR map(s) for "
                                    + player.getName() + " after confirmation.");
                        }
                        VoidAuthChat.send(player, messages.component(recovering
                                ? "2fa-password-reset" : adminEnrollment ? "admin-2fa-enrolled" : "2fa-enabled"));
                    } else {
                        VoidAuthChat.send(player, messages.component("2fa-failed"));
                    }
                } finally {
                    activeOperations.remove(uuid);
                }
            });
        });
    }

    /**
     * Cancels a pending 2FA enrollment and removes its QR map.
     *
     * <p>{@code /2fa cancel} aborts the sender's own setup; with {@code /2fa cancel <nick>}
     * a sender with {@code voidauth.admin} may abort the setup of another online player.
     * Nothing is registered and stacks that are not VoidAuth QR maps are never touched.</p>
     */
    private void processEnrollmentCancel(Player player, String targetName) {
        if (targetName == null) {
            VoidAuthRecoveryService.Result result =
                    VoidAuthQrMap.cancelEnrollment(this, player, recovery);
            if (result == VoidAuthRecoveryService.Result.SUCCESS)
                VoidAuthChat.send(player, messages.component("2fa-cancelled"));
            else if (result == VoidAuthRecoveryService.Result.BUSY)
                VoidAuthChat.send(player, messages.component("2fa-operation-busy"));
            else VoidAuthChat.send(player, messages.component("2fa-cancel-nothing"));
            return;
        }
        if (!player.hasPermission("voidauth.admin")) {
            player.sendMessage(unknownCommand("2fa"));
            return;
        }
        Player target = Bukkit.getPlayerExact(targetName);
        if (target == null) {
            VoidAuthChat.send(player, messages.component("command-player-not-online"));
            return;
        }
        VoidAuthRecoveryService.Result result =
                VoidAuthQrMap.cancelEnrollment(this, target, recovery);
        if (result == VoidAuthRecoveryService.Result.SUCCESS) {
            VoidAuthChat.send(target, messages.component("2fa-cancelled"));
            VoidAuthChat.send(player, messages.component("2fa-cancelled-other", target.getName()));
            getLogger().info(player.getName() + " cancelled the 2FA enrollment of " + target.getName() + ".");
        } else if (result == VoidAuthRecoveryService.Result.BUSY) {
            VoidAuthChat.send(player, messages.component("2fa-operation-busy"));
        } else {
            VoidAuthChat.send(player, messages.component("2fa-cancel-other-nothing", target.getName()));
        }
    }

    private void process(Player player, String raw) {
        if (!player.isOnline()) return;
        String[] parts = raw.split(" ");
        String command = passwordCommandName(parts[0]);
        if (!allowSecurityCommand(player, command)) return;
        if (adminLoginChallenges.containsKey(player.getUniqueId())) {
            VoidAuthChat.send(player, messages.component("admin-2fa-challenge"));
            return;
        }
        if (command.equals("changepassword") && impersonationBlocks(player)) {
            VoidAuthChat.send(player, messages.component("impersonation-action-blocked"));
            return;
        }
        boolean requiresAuth = command.equals("changepassword");
        if (requiresAuth && pending(player)) { VoidAuthChat.send(player, messages.component("command-login-required")); return; }
        if (!requiresAuth && !pending(player)) { VoidAuthChat.send(player, messages.component("player-already-authenticated")); return; }
        int expected = command.equals("login") ? 2 : command.equals("changepassword") ? 4 : 3;
        if (parts.length != expected) {
            String usageKey = switch (command) {
                case "login" -> "usage-login";
                case "register" -> "usage-register";
                case "changepassword" -> "usage-changepass";
                default -> "command-invalid-args";
            };
            VoidAuthChat.send(player, messages.component(usageKey));
            return;
        }
        UUID uuid = player.getUniqueId();
        UUID connectionToken = connectionTokens.get(uuid);
        if (connectionToken == null) return;
        UUID accountUuid = sessions.accountUuid(uuid).orElse(null);
        if (accountUuid == null) {
            VoidAuthChat.send(player, messages.component("2fa-account-loading"));
            return;
        }
        String name = player.getName();
        String address = playerAddress(player);
        boolean verifiesPassword = command.equals("login") || requiresAuth;
        Duration retryAfter = limiter.retryAfter(name, address);
        if (verifiesPassword && !retryAfter.isZero()) {
            VoidAuthChat.send(player, messages.component("command-retry-in",
                    Map.of("seconds", String.valueOf(Math.max(1, (retryAfter.toMillis() + 999) / 1000)))));
            return;
        }
        if (command.equals("login") || command.equals("register")) {
            boolean login = command.equals("login");
            var cancellation = login ? preLoginCancellation(accountUuid, name)
                    : preRegisterCancellation(accountUuid, name);
            if (cancellation.isPresent()) {
                player.sendMessage(cancellationMessage(cancellation, login ? "login" : "registration"));
                return;
            }
        }
        if (!activeOperations.add(uuid)) {
            VoidAuthChat.send(player, messages.component("password-operation-busy"));
            return;
        }
        if (!passwordWorkers.tryAcquire()) {
            activeOperations.remove(uuid);
            VoidAuthChat.send(player, messages.component("2fa-authentication-busy"));
            return;
        }
        char[][] secrets = new char[parts.length - 1][];
        for (int i = 1; i < parts.length; i++) secrets[i - 1] = parts[i].toCharArray();
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            VoidAuthAuthService.Result result;
            try {
                result = switch (command) {
                    case "register" -> auth.register(accountUuid, name, secrets[0], secrets[1],
                            identityMode == VoidAuthIdentityMode.ONLINE || premiumSessions.containsKey(uuid)
                                    ? premiumIdentityKindOf(uuid)
                                    : VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE);
                    case "login" -> auth.login(accountUuid, secrets[0]);
                    case "changepassword" -> auth.changePassword(accountUuid, secrets[0], secrets[1], secrets[2]);
                    default -> VoidAuthAuthService.Result.INVALID_PASSWORD;
                };
            } catch (Exception ex) {
                result = null;
            } finally {
                for (char[] secret : secrets) Arrays.fill(secret, '\0');
                passwordWorkers.release();
            }
            VoidAuthAuthService.Result outcome = result;
            if (!isEnabled()) { activeOperations.remove(uuid); return; }
            Bukkit.getScheduler().runTask(this, () -> {
                try {
                    complete(player, uuid, connectionToken, name, address, command, outcome);
                } finally {
                    activeOperations.remove(uuid);
                }
            });
        });
    }

    private void complete(Player player, UUID uuid, UUID connectionToken, String name, String address, String command,
            VoidAuthAuthService.Result result) {
        boolean impersonationSession = impersonating.contains(uuid);
        boolean verifiesPassword = command.equals("login") || command.equals("changepassword");
        if (verifiesPassword && result == VoidAuthAuthService.Result.INVALID_PASSWORD) limiter.failure(name, address);
        if (verifiesPassword && result == VoidAuthAuthService.Result.SUCCESS) limiter.success(name, address);
        if (!connectionToken.equals(connectionTokens.get(uuid)) || !player.isOnline()
                || !player.getUniqueId().equals(uuid)) return;
        if (result == null) { VoidAuthChat.send(player, messages.component("storage-unavailable")); return; }
        if (result == VoidAuthAuthService.Result.SUCCESS) {
            if (command.equals("register") || command.equals("login") || command.equals("auto")
                    || command.equals("premium-auto")) {
                if (requiresAdmin2fa(player)) {
                    if (!command.equals("auto") && !impersonationSession) {
                        adminLoginChallenges.put(uuid, command);
                        if (!loginXpCountdowns.containsKey(uuid)) beginLoginXpCountdown(player);
                        VoidAuthChat.send(player, messages.component("admin-2fa-challenge"));
                    }
                    return;
                }
                finishLogin(player, uuid, name, address, command, impersonationSession);
            } else VoidAuthChat.send(player, messages.component("password-changed", player.getName()));
        } else {
            player.sendMessage(authResultMessage(result));
        }
    }

    private void finishLogin(Player player, UUID uuid, String name, String address, String command,
            boolean impersonationSession) {
        if (!sessions.authenticate(uuid, address)) {
            player.kick(messageComponent(messages.get("disconnect-session-expired")));
            return;
        }
        if (!command.equals("auto") && !impersonationSession) primaryLoginVerified.add(uuid);
        restoreLoginXp(player);
        boolean guidedSetup = !impersonationSession && startGuidedSetup(player);
        if (!guidedSetup && !finishPlacement(player)) return;
        var loginProof = impersonationSession ? null : autoLogin.capture(uuid, address).orElse(null);
        limiter.success(name, address);
        for (Player other : onlinePlayers()) {
            other.showPlayer(this, player);
            if (!pending(other)) player.showPlayer(this, other);
        }
        if (command.equals("register")) {
            Bukkit.getPluginManager().callEvent(new VoidAuthRegisterEvent(player));
        }
        Bukkit.getPluginManager().callEvent(new VoidAuthLoginEvent(player));
        player.sendMessage(impersonationSession
                ? messages.get("impersonation-authenticated")
                : command.equals("auto") ? messages.get("login-automatic-ip")
                : command.equals("premium-auto") ? messages.get(elybySessions.contains(uuid) ? "elyby-verified" : "premium-verified")
                : messages.get("authenticated", player.getName()));
        showAfterAuthTitle(player, uuid);
        playSuccessSound(player);
        if (loginProof != null) Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            try {
                autoLogin.recordLoginIp(loginProof);
                if (!command.equals("auto") && !command.equals("premium-auto"))
                    autoLogin.remember(loginProof);
            } catch (Exception ex) {
                getLogger().warning("Could not save login metadata.");
            }
        });
    }

    private boolean finishPlacement(Player player) {
        if (waitingWorld != null && !waitingWorld.release(player)) {
            sessions.disconnect(player.getUniqueId());
            player.kick(messageComponent(messages.get("auth-unavailable")));
            return false;
        }
        restoreFlight(player);
        loginProtection.start(player.getUniqueId(), runtimeConfig.current().invulnerabilitySeconds());
        return true;
    }

    /** Title shown while the player still has to log in or to register an account. */
    private void showBeforeAuthTitle(Player player, String command) {
        TitleSettings settings = titleSettings;
        if (!settings.enabled()) return;
        boolean registering = command.equals("register");
        String title = translateOrNull(registering ? "title-before-register" : "title-before-login", player.getName());
        String subtitle = translateOrNull(registering ? "subtitle-before-register" : "subtitle-before-login",
                player.getName());
        if (subtitle == null) subtitle = translateOrNull("account-" + command + "-subtitle", player.getName());
        showAuthTitle(player, titleComponent(title, "title-welcome"),
                titleComponent(subtitle, registering ? "subtitle-before-register" : "subtitle-before-login"),
                settings.beforeAuth());
    }

    /** Welcome title shown after a successful login, registration or administrative session. */
    private void showAfterAuthTitle(Player player, UUID uuid) {
        TitleSettings settings = titleSettings;
        if (!settings.enabled()) return;
        String title = translateOrNull("title-after-auth", player.getName());
        String subtitleKey = switch (accountKind(uuid)) {
            case ORIGINAL -> "account-original-subtitle";
            case ELYBY -> "account-elyby-subtitle";
            case PIRATE -> "account-pirate-subtitle";
            case BEDROCK -> "account-bedrock-subtitle";
        };
        String subtitle = translateOrNull(subtitleKey, player.getName());
        showAuthTitle(player, titleComponent(title, "title-welcome"), titleComponent(subtitle, subtitleKey),
                settings.afterAuth());
    }

    private void showAuthTitle(Player player, @NonNull Component title, @NonNull Component subtitle,
            TitleTimings timings) {
        var times = Title.Times.times(ticksDuration(timings.fadeIn()),
                ticksDuration(timings.stayTicks(loginTimeoutSeconds)), ticksDuration(timings.fadeOut()));
        VoidAuthChat.title(player, Title.title(title, subtitle, times));
    }

    private static @NonNull Duration ticksDuration(int ticks) {
        return Objects.requireNonNull(Duration.ofMillis(ticks * 50L));
    }

    /** Account family of the live session; falls back to the identity mode when it is unknown. */
    private AccountKind accountKind(UUID uuid) {
        if (elybySessions.contains(uuid)) return AccountKind.ELYBY;
        AccountKind kind = accountKinds.get(uuid);
        if (kind != null) return kind;
        if (premiumSessions.containsKey(uuid)) return AccountKind.ORIGINAL;
        return identityMode == VoidAuthIdentityMode.ONLINE ? AccountKind.ORIGINAL : AccountKind.PIRATE;
    }

    private static AccountKind accountKind(VoidAuthSessionStore.Identity identity) {
        return switch (identity) {
            case JAVA_PREMIUM -> AccountKind.ORIGINAL;
            case JAVA_OFFLINE -> AccountKind.PIRATE;
            case BEDROCK -> AccountKind.BEDROCK;
        };
    }

    /** Returns the translated text of a key, or null while the language bundle does not define it. */
    private String translateOrNull(String key, String playerName) {
        VoidAuthMessages snapshot = messages;
        if (snapshot == null) return null;
        try {
            return snapshot.get(key, playerName);
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /** Uses the built-in title when the active language bundle does not define it. */
    private @NonNull Component titleComponent(String translated, String fallbackKey) {
        if (translated != null) return messageComponent(translated);
        boolean portuguese = portugueseLanguage();
        String text = switch (fallbackKey) {
            case "title-welcome" -> portuguese ? "&6Bem-vindo ao %server_name%" : "&6Welcome to %server_name%";
            case "account-original-subtitle" -> portuguese ? "&aConta original detectada" : "&aOriginal account detected";
            case "account-pirate-subtitle" -> portuguese ? "&6Conta pirata autenticada" : "&6Pirate account authenticated";
            case "account-bedrock-subtitle" -> portuguese ? "&bConta bedrock detectada" : "&bBedrock account detected";
            case "subtitle-before-login" -> portuguese ? "&fUse /login <senha>" : "&fUse /login <password>";
            case "subtitle-before-register" -> portuguese ? "&fUse /register <senha> <senha>"
                    : "&fUse /register <password> <password>";
            default -> "";
        };
        return LegacyComponentSerializer.legacyAmpersand()
                .deserialize(Objects.requireNonNull(text.replace("%server_name%", serverName)));
    }

    private boolean portugueseLanguage() {
        VoidAuthMessages snapshot = messages;
        return snapshot != null && "pt-BR".equalsIgnoreCase(snapshot.language());
    }

    /** Loads the optional {@code titles} section of config.yml; missing values keep the defaults. */
    private TitleSettings loadTitleSettings() {
        TitleSettings defaults = TitleSettings.defaults();
        YamlConfiguration yaml = loadYamlConfiguration();
        if (yaml == null) return defaults;
        boolean enabled = yaml.getBoolean("titles.enabled", defaults.enabled());
        return new TitleSettings(enabled,
                readTimings(yaml, "titles.before-auth", defaults.beforeAuth()),
                readTimings(yaml, "titles.after-auth", defaults.afterAuth()));
    }

    private TitleTimings readTimings(YamlConfiguration yaml, String path, TitleTimings fallback) {
        if (!yaml.isConfigurationSection(path)) return fallback;
        int fadeIn = Math.max(0, yaml.getInt(path + ".fade-in", fallback.fadeIn()));
        int stay = yaml.isSet(path + ".stay") ? yaml.getInt(path + ".stay", fallback.stay()) : fallback.stay();
        int fadeOut = Math.max(0, yaml.getInt(path + ".fade-out", fallback.fadeOut()));
        return new TitleTimings(fadeIn, stay, fadeOut);
    }

    /** Reads {@code server-name} so the built-in title fallbacks can resolve {@code %server_name%}. */
    private String loadServerName() {
        YamlConfiguration yaml = loadYamlConfiguration();
        String configured = yaml == null ? null : yaml.getString("server-name", null);
        return configured == null || configured.isBlank() ? "VoidAuth" : configured.trim();
    }

    private YamlConfiguration loadYamlConfiguration() {
        Path config = getDataFolder().toPath().resolve("config.yml");
        if (!Files.isRegularFile(config)) return null;
        try {
            return YamlConfiguration.loadConfiguration(config.toFile());
        } catch (RuntimeException ex) {
            getLogger().warning("Could not read config.yml for the title settings: " + ex.getMessage());
            return null;
        }
    }

    private static String passwordCommandName(String label) {
        String normalized = label.toLowerCase(Locale.ROOT);
        normalized = normalized.startsWith("voidauth:") ? normalized.substring("voidauth:".length()) : normalized;
        return switch (normalized) {
            case "log", "entrar", "l" -> "login";
            case "reg", "registrar" -> "register";
            case "changepass", "mudarsenha" -> "changepassword";
            default -> normalized;
        };
    }
}
