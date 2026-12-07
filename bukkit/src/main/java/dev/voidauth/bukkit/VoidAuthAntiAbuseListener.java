package dev.voidauth.bukkit;

import dev.voidauth.bukkit.api.VoidAuthRegisterEvent;
import dev.voidauth.core.VoidAuthAccountStore;
import dev.voidauth.core.VoidAuthAntiAbuseService;
import dev.voidauth.core.VoidAuthIpBlocklist;
import dev.voidauth.core.VoidAuthMessageResolver;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.function.Supplier;
import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Runs the anti-abuse checks before the player joins and counts the accounts created by each
 * address.
 *
 * <p>The listener only observes the game: it never edits the authentication flow. Every check is
 * fail-open, so a problem in the anti-abuse subsystem lets the connection through instead of
 * locking the server out.</p>
 *
 * <p>The messages are plain text because the translation files are not part of this change; they
 * can be replaced by translated keys later.</p>
 */
public final class VoidAuthAntiAbuseListener implements Listener {
    /** Permission that lets an administrator skip the anti-abuse checks. */
    public static final String BYPASS_PERMISSION = "voidauth.admin.bypass";

    static final String VPN_MESSAGE = "Conexão recusada: este endereço pertence a uma VPN ou a um datacenter.";
    static final String ACCOUNT_LIMIT_MESSAGE =
            "Conexão recusada: o limite de contas por endereço foi atingido.";
    static final String BURST_MESSAGE =
            "Conexão recusada: novas contas demais foram criadas a partir deste endereço.";

    private final JavaPlugin plugin;
    private final VoidAuthAccountStore accounts;
    private final Supplier<VoidAuthAntiAbuseService> service;
    private final Supplier<VoidAuthIpBlocklist> blocklist;
    private final Predicate<UUID> bypass;
    private final VoidAuthMessageResolver console;

    public VoidAuthAntiAbuseListener(JavaPlugin plugin, VoidAuthAccountStore accounts,
            Supplier<VoidAuthAntiAbuseService> service, Supplier<VoidAuthIpBlocklist> blocklist,
            Predicate<UUID> bypass) {
        this(plugin, accounts, service, blocklist, bypass, VoidAuthMessageResolver.englishOnly());
    }

    /** @param console resolves the translated console warning lines; fail-safe, never null */
    public VoidAuthAntiAbuseListener(JavaPlugin plugin, VoidAuthAccountStore accounts,
            Supplier<VoidAuthAntiAbuseService> service, Supplier<VoidAuthIpBlocklist> blocklist,
            Predicate<UUID> bypass, VoidAuthMessageResolver console) {
        this.plugin = Objects.requireNonNull(plugin, "plugin");
        this.accounts = Objects.requireNonNull(accounts, "accounts");
        this.service = Objects.requireNonNull(service, "service");
        this.blocklist = Objects.requireNonNull(blocklist, "blocklist");
        this.bypass = bypass == null ? uuid -> false : bypass;
        this.console = Objects.requireNonNull(console, "console");
    }

    /**
     * Checks the connection before the player joins.
     *
     * <p>Priority is {@link EventPriority#LOWEST}, the same level used by the authentication
     * plugin, so the checks run before any account work happens.</p>
     */
    @EventHandler(priority = EventPriority.LOWEST)
    public void onPreLogin(AsyncPlayerPreLoginEvent event) {
        if (event.getLoginResult() != AsyncPlayerPreLoginEvent.Result.ALLOWED) return;
        if (event.getAddress() == null) return;
        String address = event.getAddress().getHostAddress();
        if (address == null || address.isBlank()) return;
        if (bypass.test(event.getUniqueId())) return;
        try {
            VoidAuthIpBlocklist lists = blocklist.get();
            if (lists != null && lists.blocks(address)) {
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, Component.text(VPN_MESSAGE));
                return;
            }
            VoidAuthAntiAbuseService antiAbuse = service.get();
            if (antiAbuse == null) return;
            String name = event.getName();
            boolean existingAccount = name != null && accounts.findByName(name).isPresent();
            boolean premiumOrOriginal = isPremiumOrOriginal(event.getUniqueId(), name);
            var decision = antiAbuse.evaluate(address, existingAccount, premiumOrOriginal);
            if (decision.blocked()) {
                event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, Component.text(
                        "account-limit".equals(decision.reason()) ? ACCOUNT_LIMIT_MESSAGE : BURST_MESSAGE));
            } else if (decision.warned()) {
                plugin.getLogger().warning(console.resolve("console.antabuse.warn-connection",
                        java.util.Map.of("reason", decision.reason()),
                        "%server_name%: anti-abuse warning ({reason}) for a connection from a known address."));
            }
        } catch (Throwable error) {
            // Fail-open: an anti-abuse problem must never stop a player from joining.
            plugin.getLogger().warning(console.resolve("console.antabuse.check-failed",
                    java.util.Map.of("error", String.valueOf(error)),
                    "%server_name%: anti-abuse check failed, the connection is allowed: {error}"));
        }
    }

    /** Counts the account that was just created for the address of the player. */
    @EventHandler
    public void onRegister(VoidAuthRegisterEvent event) {
        Player player = event.getPlayer();
        if (player == null) return;
        var socket = player.getAddress();
        if (socket == null || socket.getAddress() == null) return;
        String address = socket.getAddress().getHostAddress();
        if (address == null || address.isBlank()) return;
        UUID account = event.getAccountUuid();
        VoidAuthAntiAbuseService antiAbuse = service.get();
        if (antiAbuse == null) return;
        try {
            Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> antiAbuse.registerAccount(address, account));
        } catch (Throwable error) {
            // The scheduler refuses tasks while the plugin is shutting down: count it inline.
            antiAbuse.registerAccount(address, account);
        }
    }

    /**
     * True when the account behind the connection belongs to a premium/original player.
     *
     * <p>Those accounts are exempt from the anti-abuse account limit: the platform created them,
     * they never belong to an address that farms accounts.</p>
     */
    private boolean isPremiumOrOriginal(UUID playerUuid, String name) {
        try {
            UUID account = accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, playerUuid)
                    .orElse(null);
            if (account == null && name != null) {
                UUID offline = UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8));
                account = accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, offline)
                        .orElse(offline);
            }
            return account != null && accounts.isPremiumOrOriginal(account);
        } catch (Throwable error) {
            return false;
        }
    }
}
