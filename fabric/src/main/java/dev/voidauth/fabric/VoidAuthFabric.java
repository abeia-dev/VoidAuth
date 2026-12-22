package dev.voidauth.fabric;

import dev.voidauth.api.VoidAuthApi;
import dev.voidauth.api.VoidAuthEventBus;
import dev.voidauth.api.VoidAuthPreLoginEvent;
import dev.voidauth.api.VoidAuthPreRegisterEvent;
import dev.voidauth.core.VoidAuthAccountExporter;
import dev.voidauth.core.VoidAuthAccountStore;
import dev.voidauth.core.VoidAuthAuthService;
import dev.voidauth.core.VoidAuthAutoLoginService;
import dev.voidauth.core.VoidAuthCommandLabel;
import dev.voidauth.core.VoidAuthConfigMigrator;
import dev.voidauth.core.VoidAuthConnectionLimiter;
import dev.voidauth.core.VoidAuthI18n;
import dev.voidauth.core.VoidAuthIdentityMode;
import dev.voidauth.core.VoidAuthLegacyImport;
import dev.voidauth.core.VoidAuthNetworkConfigurationException;
import dev.voidauth.core.VoidAuthNetworkPolicy;
import dev.voidauth.core.VoidAuthSetupWizard;
import dev.voidauth.core.VoidAuthMessageResolver;
import dev.voidauth.core.VoidAuthOfflineAdmission;
import dev.voidauth.core.VoidAuthPasswordPolicy;
import dev.voidauth.core.VoidAuthPasswordStorage;
import dev.voidauth.core.VoidAuthPremiumAccountService;
import dev.voidauth.core.VoidAuthPremiumNameService;
import dev.voidauth.core.VoidAuthProfileVerifier;
import dev.voidauth.core.VoidAuthMojangDirectVerifier;
import dev.voidauth.core.VoidAuthRateLimiter;
import dev.voidauth.core.VoidAuthRecoveryCrypto;
import dev.voidauth.core.VoidAuthRecoveryKey;
import dev.voidauth.core.VoidAuthRecoveryService;
import dev.voidauth.core.VoidAuthRecoveryCommand;
import dev.voidauth.core.VoidAuthLoginProtection;
import dev.voidauth.core.VoidAuthRuntimeConfig;
import dev.voidauth.core.VoidAuthSessionStore;
import dev.voidauth.core.VoidAuthStorageConfig;
import dev.voidauth.fabric.mixin.VoidAuthLoginProfileAccessor;
import dev.voidauth.fabric.mixin.VoidAuthConfigurationAccessor;
import dev.voidauth.fabric.mixin.VoidAuthCommonConnectionAccessor;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.net.InetSocketAddress;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import com.mojang.brigadier.arguments.StringArgumentType;
import net.minecraft.network.chat.Component;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.ServerGamePacketListenerImpl;
import net.minecraft.server.network.ServerConfigurationPacketListenerImpl;
import net.minecraft.server.network.ServerCommonPacketListenerImpl;
import net.minecraft.server.network.ConfigurationTask;
import net.minecraft.network.protocol.Packet;
import net.minecraft.network.protocol.common.ServerboundCustomClickActionPacket;
import net.minecraft.nbt.CompoundTag;
import net.fabricmc.fabric.api.networking.v1.FabricServerConfigurationPacketListenerImpl;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationNetworking;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerTickEvents;
import net.fabricmc.fabric.api.networking.v1.ServerPlayConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerLoginConnectionEvents;
import net.fabricmc.loader.api.FabricLoader;
import org.jspecify.annotations.NonNull;

/** Server lifecycle foundation. Not registered as a loadable mod until login protection is ready. */
public final class VoidAuthFabric implements ModInitializer {
    private static volatile VoidAuthFabric instance;
    private VoidAuthAccountStore accounts;
    private volatile VoidAuthAuthService authentication;
    private volatile VoidAuthRecoveryService recovery;
    private volatile VoidAuthI18n messages;
    /** Automatic rename of original (premium) account names, read once from config.yml. */
    private volatile boolean renameOriginalNick = true;
    private VoidAuthAutoLoginService autoLogin;
    private volatile VoidAuthSessionStore sessions;
    private volatile VoidAuthApi api;
    private volatile MinecraftServer server;
    private VoidAuthIdentityMode identityMode = VoidAuthIdentityMode.ONLINE;
    /** Chat login mode from authentication.auth-method; the pre-join form is skipped when true. */
    private volatile boolean chatAuthentication;
    private VoidAuthOfflineAdmission offlineAdmission;
    private VoidAuthProfileVerifier mixedVerifier;
    private final Set<UUID> verifiedMixed = ConcurrentHashMap.newKeySet();
    private final Set<UUID> mixedPremiumSessions = ConcurrentHashMap.newKeySet();
    private VoidAuthRateLimiter limiter;
    private VoidAuthRuntimeConfig.Holder runtimeConfig;
    private final VoidAuthLoginProtection loginProtection = new VoidAuthLoginProtection();
    private VoidAuthFabricUpdater updater;
    private VoidAuthConnectionLimiter connectionLimiter;
    private final java.util.Map<UUID, UUID> connectionTokens = new ConcurrentHashMap<>();
    private final java.util.Map<UUID, ServerGamePacketListenerImpl> connections = new ConcurrentHashMap<>();
    /** Flight permission snapshotted while a player is unauthenticated; restored after login. */
    private record FlightSnapshot(boolean mayFly) { }
    private final java.util.Map<UUID, FlightSnapshot> flightSnapshots = new ConcurrentHashMap<>();
    private final Set<UUID> busy = ConcurrentHashMap.newKeySet();
    /** Resolves translated console lines; English-only until the language bundle is loaded. */
    private volatile VoidAuthMessageResolver console = VoidAuthMessageResolver.englishOnly();
    private final VoidAuthEventBus eventBus = new VoidAuthEventBus((type, failure) ->
            System.getLogger("VoidAuth").log(System.Logger.Level.WARNING, console.resolve(
                    "console.event-listener-failed",
                    java.util.Map.of("type", type.getSimpleName()),
                    "VoidAuth event listener failed for {type}."), failure));
    private ThreadPoolExecutor passwordWorkers;
    private int ticks;
    /** Administrative snapshots only accept plain file names inside the exports directory. */
    private static final Pattern EXPORT_FILE_NAME = Pattern.compile("[A-Za-z0-9_-]+\\.json");
    private static final Pattern LEGACY_FILE_NAME = Pattern.compile("[A-Za-z0-9_.-]+\\.(db|sqlite|sqlite3|json)");
    private static final int ACCOUNT_PAGE_SIZE = 100;
    private record PreJoinTicket(UUID accountUuid, String name, String address, boolean registration,
            boolean automatic, long expiresAt) { }
    private final java.util.Map<UUID, PreJoinTicket> preJoinTickets = new ConcurrentHashMap<>();
    private final Set<UUID> forcedPreJoin = ConcurrentHashMap.newKeySet();
    private final java.util.Map<UUID, PreJoinAttempt> preJoinAttempts = new ConcurrentHashMap<>();
    private final class PreJoinAttempt implements ConfigurationTask {
        private static final ConfigurationTask.@NonNull Type TYPE = new ConfigurationTask.Type("voidauth:prejoin");
        final ServerConfigurationPacketListenerImpl handler;
        final UUID uuid;
        final String name;
        final String address;
        final AtomicBoolean processing = new AtomicBoolean();
        volatile UUID accountUuid;
        volatile boolean registered;
        volatile boolean original;
        volatile boolean recoveryMode;
        volatile boolean finished;
        long deadline;

        PreJoinAttempt(ServerConfigurationPacketListenerImpl handler, UUID uuid, String name, String address) {
            this.handler = handler;
            this.uuid = uuid;
            this.name = name;
            this.address = address;
        }

        @Override public ConfigurationTask.@NonNull Type type() { return TYPE; }

        // Mojang's mappings annotate ConfigurationTask.start's parameter as @NonNull
        // (JSpecify), so the override must repeat the annotation; dropping it makes ECJ
        // report a missing non-null annotation instead.
        @Override public void start(@NonNull Consumer<Packet<?>> sender) {
            deadline = System.currentTimeMillis() + runtimeConfig.current().loginTimeoutSeconds() * 1000L;
            startPreJoin(this);
        }

        @Override public boolean tick() {
            if (finished) {
                preJoinAttempts.remove(uuid, this);
                return true;
            }
            if (System.currentTimeMillis() >= deadline) handler.disconnect(Component.literal(messages.get("disconnect-login-timeout")));
            return false;
        }
    }

    @Override public void onInitialize() {
        instance = this;
        net.fabricmc.fabric.api.entity.event.v1.ServerLivingEntityEvents.ALLOW_DAMAGE.register((entity, source, amount) ->
                !(entity instanceof net.minecraft.server.level.ServerPlayer player)
                        || !loginProtection.isProtected(player.getUUID()));
        VoidAuthFabricChatGuard.register(() -> recovery, () -> messages);
        net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback.EVENT.register((dispatcher, registry, environment) -> {
            // Client command tree entries; packets are intercepted before the dispatcher sees the password.
            dispatcher.register(net.minecraft.commands.Commands.literal("login")
                    .then(net.minecraft.commands.Commands.argument("password", greedyString())
                            .executes(context -> 0)));
            dispatcher.register(net.minecraft.commands.Commands.literal("register")
                    .then(net.minecraft.commands.Commands.argument("passwords", greedyString())
                            .executes(context -> 0)));
            dispatcher.register(net.minecraft.commands.Commands.literal("changepassword")
                    .then(net.minecraft.commands.Commands.argument("passwords", greedyString())
                            .executes(context -> 0)));
            dispatcher.register(net.minecraft.commands.Commands.literal("2fa")
                    .then(net.minecraft.commands.Commands.argument("action", greedyString())
                            .executes(context -> 0)));
            dispatcher.register(net.minecraft.commands.Commands.literal("recovery")
                    .then(net.minecraft.commands.Commands.argument("credentials", greedyString())
                            .executes(context -> 0)));
            dispatcher.register(net.minecraft.commands.Commands.literal("premium")
                    .executes(context -> activatePremium(context.getSource()))
                    .then(net.minecraft.commands.Commands.literal("cancel")
                            .executes(context -> cancelPremium(context.getSource()))));
            dispatcher.register(net.minecraft.commands.Commands.literal("forcelogin")
                    .requires(net.minecraft.commands.Commands.hasPermission(
                            net.minecraft.commands.CommandPermissionLevels.LEVEL_ADMINS))
                    .then(net.minecraft.commands.Commands.argument("player", word())
                            .executes(context -> forceLogin(context.getSource(),
                                    StringArgumentType.getString(context, "player"))))
                    // Typed variants are Paper-only (ticket impersonation); explain instead of
                    // failing with a raw brigadier "unknown argument" error.
                    .then(typedForceloginBranch("pirata"))
                    .then(typedForceloginBranch("original"))
                    .then(typedForceloginBranch("bedrock")));
            dispatcher.register(net.minecraft.commands.Commands.literal("voidauth")
                    .requires(net.minecraft.commands.Commands.hasPermission(
                            net.minecraft.commands.CommandPermissionLevels.LEVEL_OWNERS))
                    .then(net.minecraft.commands.Commands.literal("status").executes(context -> {
                        if (!consoleOnly(context.getSource())) return 0;
                        String status = accounts == null ? "unavailable" : accounts.status().toString();
                        context.getSource().sendSuccess(() -> net.minecraft.network.chat.Component.literal(
                            Objects.requireNonNull(messages.get("command-status").replace("{status}", status))), false);
                        return accounts == null ? 0 : 1;
                    }))
                    .then(net.minecraft.commands.Commands.literal("export")
                          .then(net.minecraft.commands.Commands.argument("file", word())
                                    .executes(context -> exportAccounts(context.getSource(),
                                            StringArgumentType.getString(context, "file")))))
                    .then(net.minecraft.commands.Commands.literal("import")
                          .then(net.minecraft.commands.Commands.argument("file", word())
                                    .executes(context -> importAccounts(context.getSource(),
                                            StringArgumentType.getString(context, "file"))))
                          .then(net.minecraft.commands.Commands.argument("source", word())
                                    .then(net.minecraft.commands.Commands.argument("file", word())
                                              .executes(context -> legacyImportAccounts(context.getSource(),
                                                      StringArgumentType.getString(context, "source"),
                                                      StringArgumentType.getString(context, "file"))))))
                    // The detailed help: one line per command, translated in the configured language.
                    .then(net.minecraft.commands.Commands.literal("help")
                          .executes(context -> {
                              if (!consoleOnly(context.getSource())) return 0;
                              new dev.voidauth.core.VoidAuthCommandHelp(console).fabric().forEach(line ->
                                      context.getSource().sendSuccess(
                                              () -> Component.literal(Objects.requireNonNull(line)), false));
                              return 1;
                          }))
                    // The update command: one option per action, the owner command is the authorization.
                    .then(net.minecraft.commands.Commands.literal("update")
                          .executes(context -> runUpdate(context.getSource(), "status"))
                          .then(net.minecraft.commands.Commands.argument("option",
                                          greedyString())
                                    .suggests(net.minecraft.commands.suggestions.SuggestLiteralString.suggestLiteral(
                                            VoidAuthFabricUpdater.updateOptions().toArray(new String[0])))
                                    .executes(context -> runUpdate(context.getSource(),
                                            StringArgumentType.getString(context, "option"))))));
        });
        ServerLifecycleEvents.SERVER_STARTING.register(server -> {
            Path folder = FabricLoader.getInstance().getConfigDir().resolve("voidauth");
            try {
                // Migrates config.yml against the shipped template before anything reads it; fail-safe.
                VoidAuthConfigMigrator.migrate(folder,
                        FabricLoader.getInstance().getModContainer("voidauth")
                                .map(c -> c.getMetadata().getVersion().getFriendlyString()).orElse("0.0.0"),
                        VoidAuthConfigMigrator.localizedTemplate(folder.resolve("config.yml"),
                                "/config-{lang}.yml", "/config.yml"),
                        System.getLogger("VoidAuth"));
                identityMode = VoidAuthIdentityMode.load(folder.resolve("config.yml"));
                VoidAuthNetworkPolicy.validateFabric(identityMode,
                        FabricLoader.getInstance().isModLoaded("fabricproxy-lite"));
                if (identityMode == VoidAuthIdentityMode.PROXY) {
                    try {
                        requireFabricProxy();
                    } catch (ReflectiveOperationException | RuntimeException ex) {
                        throw new VoidAuthNetworkConfigurationException(
                                "Fabric NETWORK mode requires FabricProxy-Lite with a nonempty secret "
                                        + "and hackEarlySend=false. Check its configuration and restart.");
                    }
                }
                if (server.usesAuthentication() != (identityMode == VoidAuthIdentityMode.ONLINE))
                    throw new IllegalArgumentException("Minecraft online-mode and VoidAuth identity-mode disagree");
                var config = VoidAuthStorageConfig.load(folder);
                accounts = config.open(folder, System.getenv());
                // Vanilla Fabric session verification still uses Mojang; do not classify
                // Ely.by profiles until their session proof is supported end to end.
                VoidAuthProfileVerifier providerVerifier = new VoidAuthMojangDirectVerifier(Clock.systemUTC());
                if (identityMode != VoidAuthIdentityMode.ONLINE)
                    offlineAdmission = new VoidAuthOfflineAdmission(accounts, providerVerifier);
                if (identityMode == VoidAuthIdentityMode.MIXED || identityMode == VoidAuthIdentityMode.PROXY
                        || identityMode == VoidAuthIdentityMode.ONLINE_ONLY)
                    mixedVerifier = providerVerifier;
                sessions = new VoidAuthSessionStore(Clock.systemUTC(), Duration.ofMinutes(5));
                runtimeConfig = new VoidAuthRuntimeConfig.Holder();
                var runtime = runtimeConfig.reload(folder.resolve("config.yml"));
                chatAuthentication = VoidAuthSetupWizard.usesChat(folder.resolve("config.yml"));
                try {
                    updater = VoidAuthFabricUpdater.start(folder,
                            FabricLoader.getInstance().getGameDir().resolve("mods"),
                            FabricLoader.getInstance().getModContainer("voidauth")
                                    .map(c -> c.getMetadata().getVersion().getFriendlyString()).orElse("0.0.0"),
                            System.getLogger("VoidAuth"), console);
                } catch (Throwable t) {
                    System.getLogger("VoidAuth").log(System.Logger.Level.WARNING, console.resolve(
                            "console.update.checker-start-failed-fabric",
                            "VoidAuth update checker failed to start (auth unaffected)"), t);
                }
                connectionLimiter = runtime.newConnectionLimiter();
                var policy = VoidAuthPasswordPolicy.load(folder.resolve("config.yml"));
                var passwords = new VoidAuthPasswordStorage();
                authentication = new VoidAuthAuthService(accounts, passwords, Clock.systemUTC(), policy);
                byte[] recoveryKey = VoidAuthRecoveryKey.loadOrCreate(folder, System.getenv());
                recovery = new VoidAuthRecoveryService(accounts, sessions, passwords, policy,
                        new VoidAuthRecoveryCrypto(recoveryKey, new java.security.SecureRandom()),
                        Clock.systemUTC(), new java.security.SecureRandom());
                autoLogin = new VoidAuthAutoLoginService(accounts, sessions, Clock.systemUTC(), recoveryKey,
                        runtime.autoLoginOffline(), runtime.pirateSessions());
                Arrays.fill(recoveryKey, (byte) 0);
                messages = VoidAuthI18n.load(folder);
                console = VoidAuthMessageResolver.from(messages);
                renameOriginalNick = VoidAuthPremiumNameService.renameEnabled(folder.resolve("config.yml"));
                api = new VoidAuthApi(accounts, sessions);
                limiter = runtime.newRateLimiter(Clock.systemUTC());
                passwordWorkers = new ThreadPoolExecutor(2, 2, 0, TimeUnit.MILLISECONDS,
                        new LinkedBlockingQueue<>(32), task -> {
                            Thread thread = new Thread(task, "voidauth-password");
                            thread.setDaemon(true);
                            return thread;
                        }, new ThreadPoolExecutor.AbortPolicy());
                this.server = server;
            } catch (VoidAuthNetworkConfigurationException ex) {
                close();
                throw new IllegalStateException(ex.getMessage(), ex);
            } catch (Exception ex) {
                close();
                throw new IllegalStateException("VoidAuth storage could not start");
            }
        });
        ServerLifecycleEvents.SERVER_STARTED.register(server -> {
            if (server.usesAuthentication() != (identityMode == VoidAuthIdentityMode.ONLINE))
                throw new IllegalStateException("Minecraft online-mode and VoidAuth identity-mode disagree");
        });
        ServerLoginConnectionEvents.QUERY_START.register((handler, currentServer, sender, sync) -> {
            if (identityMode == VoidAuthIdentityMode.ONLINE || identityMode == VoidAuthIdentityMode.PROXY) return;
            var profile = ((VoidAuthLoginProfileAccessor) handler).voidauth$getAuthenticatedProfile();
            if (profile == null || profile.id() == null || profile.name() == null || offlineAdmission == null) {
                handler.disconnect(Component.literal(messages.get("disconnect-verification-unavailable")));
                return;
            }
            if (identityMode == VoidAuthIdentityMode.MIXED || identityMode == VoidAuthIdentityMode.ONLINE_ONLY) {
                UUID expected = ((VoidAuthMixedLoginState) handler).voidauth$getExpectedPremiumUuid();
                if (expected != null) {
                    if (!expected.equals(profile.id()))
                        handler.disconnect(Component.literal(messages.get("disconnect-original-verification-failed")));
                    else verifiedMixed.add(profile.id());
                    return;
                }
            }
            try {
                var check = CompletableFuture.supplyAsync(() -> {
                    try { return offlineAdmission.check(profile.name(), profile.id()); }
                    catch (Exception ex) { return VoidAuthOfflineAdmission.Decision.UNAVAILABLE; }
                }, passwordWorkers).thenAcceptAsync(decision -> {
                    if (decision != VoidAuthOfflineAdmission.Decision.ALLOW)
                        handler.disconnect(Component.literal(switch (decision) {
                            case PREMIUM_NAME -> messages.get("disconnect-premium-requires-online");
                            case NAME_RESERVED -> messages.get("disconnect-name-reserved");
                            default -> messages.get("disconnect-verification-unavailable");
                        }));
                }, currentServer);
                sync.waitFor(Objects.requireNonNull(check));
            } catch (java.util.concurrent.RejectedExecutionException ex) {
                handler.disconnect(Component.literal(messages.get("authentication-busy")));
            }
        });
        ServerLoginConnectionEvents.DISCONNECT.register((handler, currentServer) -> {
            var profile = ((VoidAuthLoginProfileAccessor) handler).voidauth$getAuthenticatedProfile();
            if (profile != null && profile.id() != null) verifiedMixed.remove(profile.id());
        });
        ServerConfigurationConnectionEvents.CONFIGURE.register((handler, currentServer) -> {
            if (this.server == null || ServerConfigurationNetworking.isReconfiguring(handler)) return;
            var profile = ((VoidAuthConfigurationAccessor) handler).voidauth$getGameProfile();
            if (profile == null || profile.id() == null || profile.name() == null) {
                handler.disconnect(Component.literal(messages.get("disconnect-identity-unavailable")));
                return;
            }
            var attempt = new PreJoinAttempt(handler, profile.id(), profile.name(), clientAddress(handler));
            if (preJoinTickets.containsKey(attempt.uuid)
                    || preJoinAttempts.putIfAbsent(attempt.uuid, attempt) != null) {
                handler.disconnect(Component.literal(messages.get("disconnect-login-in-progress")));
                return;
            }
            ((FabricServerConfigurationPacketListenerImpl) handler).addTask(attempt);
        });
        ServerConfigurationConnectionEvents.DISCONNECT.register((handler, currentServer) -> {
            var profile = ((VoidAuthConfigurationAccessor) handler).voidauth$getGameProfile();
            if (profile == null || profile.id() == null) return;
            preJoinTickets.remove(profile.id());
            preJoinAttempts.remove(profile.id());
            forcedPreJoin.remove(profile.id());
            if (sessions != null) sessions.disconnect(profile.id());
        });
        ServerPlayConnectionEvents.JOIN.register((handler, sender, server) -> {
            if (sessions == null || server.usesAuthentication() != (identityMode == VoidAuthIdentityMode.ONLINE)) {
                handler.disconnect(net.minecraft.network.chat.Component.literal(messages.get("disconnect-auth-unavailable")));
                return;
            }
            connections.put(handler.player.getUUID(), handler);
            UUID uuid = handler.player.getUUID();
            PreJoinTicket preJoin = preJoinTickets.remove(uuid);
            boolean mixedPremium = (identityMode == VoidAuthIdentityMode.MIXED
                    || identityMode == VoidAuthIdentityMode.PROXY
                    || identityMode == VoidAuthIdentityMode.ONLINE_ONLY) && verifiedMixed.remove(uuid);
            if (identityMode == VoidAuthIdentityMode.ONLINE_ONLY && !mixedPremium) {
                handler.disconnect(Component.literal(messages.get("online-only-rejected")));
                return;
            }
            if (mixedPremium) mixedPremiumSessions.add(uuid);
            String address = clientAddress(handler);
            UUID connectionToken = UUID.randomUUID();
            connectionTokens.put(uuid, connectionToken);
            if (!connectionLimiter.acquire(connectionToken, address)) {
                handler.disconnect(Component.literal(messages.get("disconnect-too-many-connections")));
                return;
            }
            try {
                passwordWorkers.execute(() -> {
                    UUID accountUuid;
                    boolean premiumAuto;
                    boolean registered;
                    // First-login anti-conflict denial gets its own kick message.
                    boolean firstFormConflict = false;
                    try {
                        if (identityMode == VoidAuthIdentityMode.ONLINE || mixedPremium) {
                            var resolvedPremium = new VoidAuthPremiumAccountService(accounts, Clock.systemUTC())
                                    .resolve(uuid, handler.player.getGameProfile().name());
                            // The Mojang proof above succeeded for this UUID: sync the stored
                            // account name with the verified nickname. Failures never block the login.
                            syncPremiumName(uuid, handler.player.getGameProfile().name());
                            accountUuid = resolvedPremium.accountUuid();
                            premiumAuto = resolvedPremium.automatic();
                        } else {
                            var joinOwner = accounts.findByName(handler.player.getGameProfile().name());
                            if (joinOwner.isPresent()
                                    && accounts.hasForeignJavaForm(joinOwner.get().uuid(),
                                            VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE.name()))
                                throw new VoidAuthAccountStore.FirstFormConflictException(
                                        "Nickname already belongs to a first-form account");
                            accountUuid = accounts.resolveIdentity(
                                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE, uuid).orElse(uuid);
                            premiumAuto = false;
                        }
                        registered = accounts.find(accountUuid)
                                .filter(account -> !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH))
                                .isPresent();
                    } catch (VoidAuthAccountStore.FirstFormConflictException ex) {
                        firstFormConflict = true;
                        accountUuid = null;
                        premiumAuto = false;
                        registered = false;
                    } catch (Exception ex) {
                        accountUuid = null;
                        premiumAuto = false;
                        registered = false;
                    }
                    UUID resolved = accountUuid;
                    boolean automaticPremium = premiumAuto;
                    boolean hasAccount = registered;
                    boolean conflict = firstFormConflict;
                    server.execute(() -> {
                        if (connections.get(uuid) != handler || sessions == null) return;
                        if (conflict) {
                            handler.disconnect(Component.literal(messages.get("disconnect-name-reserved")));
                            return;
                        }
                        if (resolved == null) {
                            handler.disconnect(Component.literal(messages.get("storage-unavailable")));
                            return;
                        }
                        sessions.begin(uuid, resolved, address, identityMode == VoidAuthIdentityMode.ONLINE || mixedPremium
                                ? VoidAuthSessionStore.Identity.JAVA_PREMIUM
                                : VoidAuthSessionStore.Identity.JAVA_OFFLINE);
                        if (preJoin != null) {
                            boolean forced = forcedPreJoin.remove(uuid);
                            if (!preJoin.accountUuid().equals(resolved)
                                    || !preJoin.name().equalsIgnoreCase(handler.player.getGameProfile().name())
                                    || !preJoin.address().equals(address)
                                    || preJoin.expiresAt() <= System.currentTimeMillis()) {
                                handler.disconnect(Component.literal(messages.get("disconnect-prejoin-expired")));
                                return;
                            }
                            if (!authenticate(uuid, address)) {
                                handler.disconnect(Component.literal(messages.get("disconnect-auth-session-expired")));
                                return;
                            }
                            if (forced) {
                                handler.player.sendSystemMessage(Component.literal(
                                        messages.get("admin-authenticated-session")));
                                return;
                            }
                            handler.player.sendSystemMessage(Component.literal(preJoin.automatic()
                                    ? messages.get("login-automatic-ip") : messages.get("authenticated")));
                            recordLoginIpAsync(uuid, address);
                            if (!preJoin.automatic()) {
                                var proof = autoLogin.capture(uuid, address).orElse(null);
                                try {
                                    passwordWorkers.execute(() -> {
                                        try { autoLogin.remember(proof); }
                                        catch (Exception ignored) { }
                                    });
                                } catch (java.util.concurrent.RejectedExecutionException ignored) { }
                            }
                            return;
                        }
                        if (automaticPremium) {
                            if (authenticate(uuid, address)) {
                                handler.player.sendSystemMessage(Component.literal(
                                        messages.get("premium-verified")));
                                recordLoginIpAsync(uuid, address);
                            }
                            return;
                        }
                        handler.player.sendSystemMessage(Component.literal(hasAccount
                                ? messages.get("account-login-prompt")
                                : messages.get("account-register-prompt")));
                        try {
                            passwordWorkers.execute(() -> {
                                boolean eligible;
                                try { eligible = autoLogin.eligible(uuid, address); }
                                catch (Exception ex) { eligible = false; }
                                if (eligible) server.execute(() -> {
                                    if (connections.get(uuid) == handler && sessions != null
                                            && !sessions.isAuthenticated(uuid)
                                            && authenticate(uuid, address)) {
                                        handler.player.sendSystemMessage(Component.literal(messages.get("login-automatic-ip")));
                                        recordLoginIpAsync(uuid, address);
                                    }
                                });
                            });
                        } catch (java.util.concurrent.RejectedExecutionException ignored) { }
                    });
                });
            } catch (java.util.concurrent.RejectedExecutionException ignored) {
                handler.disconnect(Component.literal(messages.get("disconnect-auth-busy")));
                return;
            }
        });
        ServerPlayConnectionEvents.DISCONNECT.register((handler, server) -> {
            // Never persist the pending flight grant into the player data.
            restoreFlight(handler.player);
            loginProtection.clear(handler.player.getUUID());
            // An unconfirmed 2FA enrollment must never outlive its session: drop the QR map.
            VoidAuthFabricQrMap.discardEnrollment(handler.player, recovery);
            UUID token = connectionTokens.remove(handler.player.getUUID());
            if (token != null && connectionLimiter != null) connectionLimiter.release(token);
            mixedPremiumSessions.remove(handler.player.getUUID());
            if (connections.remove(handler.player.getUUID(), handler) && sessions != null)
                sessions.disconnect(handler.player.getUUID());
        });
        ServerTickEvents.END_SERVER_TICK.register(server -> {
            if (sessions == null || ++ticks % 20 != 0) return;
            limiter.cleanup();
            for (var player : server.getPlayerList().getPlayers()) {
                if (sessions.isExpired(player.getUUID())) player.connection.disconnect(
                        net.minecraft.network.chat.Component.literal(messages.get("session-expired-kick")));
                // Unauthenticated players are frozen airborne; keep the vanilla fly check
                // from disconnecting them, and hand the grant back after authentication.
                if (sessions.isAuthenticated(player.getUUID())) restoreFlight(player);
                else freezeFlight(player);
            }
        });
        ServerLifecycleEvents.SERVER_STOPPED.register(server -> close());
    }

    /**
     * Play packets of unauthenticated players are cancelled, so the vanilla server would see
     * them hovering airborne without flight permission and disconnect them ("Flying is not
     * enabled on this server"). Granting flight while pending suppresses that check (packets
     * stay cancelled regardless); the original grant is snapshotted and restored once the
     * session authenticates or the player disconnects.
     */
    private void freezeFlight(net.minecraft.server.level.ServerPlayer player) {
        UUID uuid = player.getUUID();
        if (flightSnapshots.containsKey(uuid)) return;
        boolean mayFly = player.getAbilities().mayfly;
        flightSnapshots.put(uuid, new FlightSnapshot(mayFly));
        if (!mayFly) {
            player.getAbilities().mayfly = true;
            player.onUpdateAbilities();
        }
    }

    private void restoreFlight(net.minecraft.server.level.ServerPlayer player) {
        FlightSnapshot snapshot = flightSnapshots.remove(player.getUUID());
        if (snapshot != null && !snapshot.mayFly()) {
            player.getAbilities().mayfly = false;
            player.onUpdateAbilities();
        }
    }

    public VoidAuthApi getApi() {
        if (api == null) throw new IllegalStateException("VoidAuth server is not running");
        return api;
    }

    /** Event bus for integrations that want to observe or cancel pre-login/pre-register attempts. */
    public VoidAuthEventBus getEventBus() {
        return eventBus;
    }

    /**
     * Resolves a bundled message key for mixins that cannot access the i18n instance directly.
     * Never throws: when the messages are not loaded yet (or the key is unknown) the key itself
     * is returned so authentication logic is never affected by a translation problem.
     */
    public static @NonNull String voidauth$translate(@NonNull String key) {
        VoidAuthFabric current = instance;
        if (current == null) return key;
        VoidAuthI18n i18n = current.messages;
        if (i18n == null) return key;
        try {
            return i18n.get(key);
        } catch (RuntimeException ex) {
            return key;
        }
    }

    private static com.mojang.brigadier.arguments.@NonNull ArgumentType<String> greedyString() {
        // Minecraft 26.4 argument types must be SerializableArgument wrappers; the Mojang
        // StringArgument factories return those (raw Brigadier types are rejected).
        return Objects.requireNonNull(net.minecraft.commands.arguments.StringArgument.greedyString());
    }

    private static com.mojang.brigadier.arguments.@NonNull ArgumentType<String> word() {
        return Objects.requireNonNull(net.minecraft.commands.arguments.StringArgument.word());
    }

    /**
     * The {@code /voidauth} tree is console-only. Minecraft 26.4 requires serializable
     * permission checks, so the literal only filters visibility by level; the exact
     * console-only rule is enforced here in every handler.
     */
    private boolean consoleOnly(net.minecraft.commands.CommandSourceStack source) {
        if (source.getEntity() != null) {
            source.sendFailure(Component.literal(messages.get("command-permission-denied")));
            return false;
        }
        return true;
    }

    private @NonNull VoidAuthI18n currentMessages() {
        return Objects.requireNonNull(messages);
    }

    private void startPreJoin(PreJoinAttempt attempt) {
        try {
            passwordWorkers.execute(() -> {
                UUID resolved;
                boolean original = identityMode == VoidAuthIdentityMode.ONLINE
                        || verifiedMixed.contains(attempt.uuid);
                boolean automaticPremium = false;
                boolean automaticOffline = false;
                boolean registered = false;
                try {
                    if (original) {
                        var account = new VoidAuthPremiumAccountService(accounts, Clock.systemUTC())
                                .resolve(attempt.uuid, attempt.name);
                        resolved = account.accountUuid();
                        automaticPremium = account.automatic();
                    } else {
                        var preJoinOwner = accounts.findByName(attempt.name);
                        if (preJoinOwner.isPresent()
                                && accounts.hasForeignJavaForm(preJoinOwner.get().uuid(),
                                        VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE.name()))
                            throw new VoidAuthAccountStore.FirstFormConflictException(
                                    "Nickname already belongs to a first-form account");
                        resolved = accounts.resolveIdentity(VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE,
                                attempt.uuid).orElse(attempt.uuid);
                        sessions.begin(attempt.uuid, resolved, attempt.address,
                                VoidAuthSessionStore.Identity.JAVA_OFFLINE);
                        automaticOffline = autoLogin.eligible(attempt.uuid, attempt.address);
                    }
                    if (!automaticPremium && !automaticOffline)
                        registered = accounts.find(resolved)
                                .filter(account -> !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH))
                                .isPresent();
                } catch (VoidAuthAccountStore.FirstFormConflictException ex) {
                    attempt.handler.disconnect(Component.literal(messages.get("disconnect-name-reserved")));
                    return;
                } catch (Exception ex) {
                    attempt.handler.disconnect(Component.literal(messages.get("storage-unavailable")));
                    return;
                }
                UUID accountUuid = resolved;
                boolean isOriginal = original;
                boolean hasAccount = registered;
                boolean automatic = automaticPremium || automaticOffline;
                boolean offlineGrant = automaticOffline;
                server.execute(() -> {
                    if (preJoinAttempts.get(attempt.uuid) != attempt || !attempt.handler.isAcceptingMessages()) return;
                    attempt.accountUuid = accountUuid;
                    attempt.original = isOriginal;
                    attempt.registered = hasAccount;
                    if (automatic) {
                        if (offlineGrant)
                            preJoinTickets.put(attempt.uuid, new PreJoinTicket(accountUuid, attempt.name,
                                    attempt.address, false, true, System.currentTimeMillis() + 120000));
                        attempt.finished = true;
                    } else if (chatAuthentication && !isOriginal) {
                        // Chat mode: skip the form for this connection only; the play-phase guard
                        // lets the player use /login or /register in chat. Reconnecting shows the
                        // form again when the configured mode is form. Closing never authenticates.
                        attempt.finished = true;
                    } else attempt.handler.send(VoidAuthFabricPreJoinDialog.packet(
                            hasAccount, !isOriginal && hasAccount, currentMessages()));
                });
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            attempt.handler.disconnect(Component.literal(messages.get("authentication-busy")));
        }
    }

    public static boolean interceptPreJoinClick(ServerCommonPacketListenerImpl listener,
            ServerboundCustomClickActionPacket packet) {
        if (!(listener instanceof ServerConfigurationPacketListenerImpl handler)
                || (!packet.id().equals(VoidAuthFabricPreJoinDialog.LOGIN)
                        && !packet.id().equals(VoidAuthFabricPreJoinDialog.REGISTER)
                        && !packet.id().equals(VoidAuthFabricPreJoinDialog.RECOVERY)
                        && !packet.id().equals(VoidAuthFabricPreJoinDialog.RECOVERY_SUBMIT)
                        && !packet.id().equals(VoidAuthFabricPreJoinDialog.BACK)
                        && !packet.id().equals(VoidAuthFabricPreJoinDialog.CLOSE_MENU)
                        && !packet.id().equals(VoidAuthFabricPreJoinDialog.DISCONNECT))) return false;
        VoidAuthFabric current = instance;
        if (current != null) current.handlePreJoinClick(handler, packet);
        return true;
    }

    private void handlePreJoinClick(ServerConfigurationPacketListenerImpl handler,
            ServerboundCustomClickActionPacket packet) {
        var profile = ((VoidAuthConfigurationAccessor) handler).voidauth$getGameProfile();
        if (profile == null || profile.id() == null) return;
        PreJoinAttempt attempt = preJoinAttempts.get(profile.id());
        if (attempt == null || attempt.handler != handler || attempt.accountUuid == null || attempt.finished
                || !handler.isAcceptingMessages()) return;
        if (packet.id().equals(VoidAuthFabricPreJoinDialog.CLOSE_MENU)) {
            // Close the form and continue in chat on this connection only; the join-phase
            // prompt tells the player to use /login or /register. Never authenticates.
            if (!attempt.original) attempt.finished = true;
            return;
        }
        if (packet.id().equals(VoidAuthFabricPreJoinDialog.DISCONNECT)) {
            handler.disconnect(Component.literal(messages.get("disconnect-closed")));
            return;
        }
        if (packet.id().equals(VoidAuthFabricPreJoinDialog.RECOVERY)
                && attempt.registered && !attempt.original) {
            attempt.recoveryMode = true;
            handler.send(VoidAuthFabricPreJoinDialog.recovery(null, currentMessages()));
            return;
        }
        if (packet.id().equals(VoidAuthFabricPreJoinDialog.BACK)) {
            attempt.recoveryMode = false;
            handler.send(VoidAuthFabricPreJoinDialog.packet(
                    attempt.registered, !attempt.original && attempt.registered, currentMessages()));
            return;
        }
        if (packet.id().equals(VoidAuthFabricPreJoinDialog.RECOVERY_SUBMIT)) {
            handlePreJoinRecovery(handler, attempt, packet);
            return;
        }
        if (attempt.recoveryMode) return;
        if (!limiter.retryAfter(attempt.name, attempt.address).isZero()) {
            handler.disconnect(Component.literal(messages.get("disconnect-too-many-attempts")));
            return;
        }
        boolean register = packet.id().equals(VoidAuthFabricPreJoinDialog.REGISTER);
        if (register == attempt.registered || !attempt.processing.compareAndSet(false, true)) return;
        var cancellation = register ? preRegisterCancellation(attempt.accountUuid, attempt.name)
                : preLoginCancellation(attempt.accountUuid, attempt.name);
        if (cancellation.isPresent()) {
            attempt.processing.set(false);
            server.execute(() -> {
                if (preJoinAttempts.get(attempt.uuid) == attempt && handler.isAcceptingMessages())
                    handler.send(VoidAuthFabricPreJoinDialog.error(attempt.registered,
                            cancellationMessage(cancellation,
                                    register ? "event-registration-cancelled" : "event-login-cancelled"),
                            currentMessages()));
            });
            return;
        }
        if (packet.payload().orElse(null) instanceof CompoundTag tag) {
            String rawPassword = tag.getString(VoidAuthFabricPreJoinDialog.PASSWORD).orElse(null);
            String rawConfirmation = register
                    ? tag.getString(VoidAuthFabricPreJoinDialog.CONFIRMATION).orElse(null) : null;
            if (rawPassword != null && rawPassword.length() <= 128
                    && (!register || rawConfirmation != null && rawConfirmation.length() <= 128)) {
            if (rawPassword.isBlank() || (rawConfirmation != null && rawConfirmation.isBlank())) {
                    attempt.processing.set(false);
                    server.execute(() -> {
                        if (preJoinAttempts.get(attempt.uuid) == attempt && handler.isAcceptingMessages())
                            handler.send(VoidAuthFabricPreJoinDialog.error(attempt.registered,
                                    messages.get(register ? "dialog-confirmation-required" : "dialog-password-required"),
                                    currentMessages()));
                    });
                    return;
                }
                char[] password = rawPassword.toCharArray();
            char[] confirmation = rawConfirmation == null ? null : rawConfirmation.toCharArray();
                try {
                    passwordWorkers.execute(() -> {
                        VoidAuthAuthService.Result result;
                        try {
                            result = register ? authentication.register(attempt.accountUuid, attempt.name,
                                    password, confirmation, attempt.original
                                            ? VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM
                                            : VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE)
                                    : authentication.login(attempt.accountUuid, password);
                        } catch (Exception ex) {
                            result = null;
                        } finally {
                            Arrays.fill(password, '\0');
                            if (confirmation != null) Arrays.fill(confirmation, '\0');
                        }
                        VoidAuthAuthService.Result outcome = result;
                        server.execute(() -> finishPreJoinClick(attempt, outcome));
                    });
                    return;
                } catch (java.util.concurrent.RejectedExecutionException ex) {
                    Arrays.fill(password, '\0');
                    if (confirmation != null) Arrays.fill(confirmation, '\0');
                    attempt.processing.set(false);
                    handler.disconnect(Component.literal(messages.get("authentication-busy")));
                    return;
                }
            }
        }
        limiter.failure(attempt.name, attempt.address);
        attempt.processing.set(false);
        server.execute(() -> {
            if (preJoinAttempts.get(attempt.uuid) != attempt) return;
            if (!limiter.retryAfter(attempt.name, attempt.address).isZero())
                handler.disconnect(Component.literal(messages.get("disconnect-too-many-attempts")));
            else handler.send(VoidAuthFabricPreJoinDialog.packet(
                    attempt.registered, !attempt.original && attempt.registered, currentMessages()));
        });
    }

    private void handlePreJoinRecovery(ServerConfigurationPacketListenerImpl handler, PreJoinAttempt attempt,
            ServerboundCustomClickActionPacket packet) {
        if (!attempt.recoveryMode || attempt.original || !attempt.registered
                || !(packet.payload().orElse(null) instanceof CompoundTag tag)) return;
        if (!attempt.processing.compareAndSet(false, true)) return;
        String rawCode = tag.getString(VoidAuthFabricPreJoinDialog.CODE).orElse(null);
        String rawPassword = tag.getString(VoidAuthFabricPreJoinDialog.NEW_PASSWORD).orElse(null);
        String rawConfirmation = tag.getString(VoidAuthFabricPreJoinDialog.CONFIRMATION).orElse(null);
        if (rawCode == null || rawCode.isBlank() || rawPassword == null || rawPassword.isBlank()
                || rawConfirmation == null || rawConfirmation.isBlank()) {
            attempt.processing.set(false);
            handler.send(VoidAuthFabricPreJoinDialog.recovery(
                    messages.get("dialog-recovery-required"), currentMessages()));
            return;
        }
        char[] code = rawCode.toCharArray();
        char[] password = rawPassword.toCharArray();
        char[] confirmation = rawConfirmation.toCharArray();
        try {
            passwordWorkers.execute(() -> {
                VoidAuthRecoveryService.Result result;
                try {
                    result = recovery.recover(attempt.uuid, code, password, confirmation, attempt.address);
                } catch (Exception ex) {
                    result = null;
                } finally {
                    Arrays.fill(code, '\0');
                    Arrays.fill(password, '\0');
                    Arrays.fill(confirmation, '\0');
                }
                VoidAuthRecoveryService.Result outcome = result;
                MinecraftServer currentServer = server;
                if (currentServer != null) currentServer.execute(() -> {
                    if (preJoinAttempts.get(attempt.uuid) != attempt || !handler.isAcceptingMessages()) {
                        attempt.processing.set(false);
                        return;
                    }
                    attempt.recoveryMode = outcome != VoidAuthRecoveryService.Result.SUCCESS;
                    if (outcome == VoidAuthRecoveryService.Result.SUCCESS)
                        handler.send(VoidAuthFabricPreJoinDialog.success(
                                messages.get("dialog-recovery-success"), currentMessages()));
                    else handler.send(VoidAuthFabricPreJoinDialog.recovery(
                            messages.get("dialog-recovery-failed"), currentMessages()));
                    attempt.processing.set(false);
                });
                else attempt.processing.set(false);
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            Arrays.fill(code, '\0');
            Arrays.fill(password, '\0');
            Arrays.fill(confirmation, '\0');
            attempt.processing.set(false);
            handler.send(VoidAuthFabricPreJoinDialog.recovery(
                    messages.get("dialog-recovery-failed"), currentMessages()));
        }
    }

    private void finishPreJoinClick(PreJoinAttempt attempt, VoidAuthAuthService.Result result) {
        try {
            if (preJoinAttempts.get(attempt.uuid) != attempt || !attempt.handler.isAcceptingMessages()) return;
            if (result == VoidAuthAuthService.Result.SUCCESS) {
                limiter.success(attempt.name, attempt.address);
                preJoinTickets.put(attempt.uuid, new PreJoinTicket(attempt.accountUuid, attempt.name,
                        attempt.address, !attempt.registered, false, System.currentTimeMillis() + 120000));
                attempt.handler.send(net.minecraft.network.protocol.common.ClientboundClearDialogPacket.INSTANCE);
                attempt.finished = true;
            } else {
                if (result == VoidAuthAuthService.Result.INVALID_PASSWORD)
                    limiter.failure(attempt.name, attempt.address);
                if (result == null || !limiter.retryAfter(attempt.name, attempt.address).isZero())
                    attempt.handler.disconnect(Component.literal(messages.get("disconnect-auth-limited")));
                else attempt.handler.send(VoidAuthFabricPreJoinDialog.packet(
                        attempt.registered, !attempt.original && attempt.registered, currentMessages()));
            }
        } finally {
            attempt.processing.set(false);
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

    private @NonNull String cancellationMessage(Optional<String> cancellation, String actionKey) {
        String reason = cancellation.map(value -> value.trim()).orElse("");
        return reason.isEmpty() ? messages.get(actionKey) : messages.serverName() + " » " + reason;
    }

    private void recordLoginIpAsync(UUID uuid, String address) {
        if (passwordWorkers == null || autoLogin == null) return;
        var proof = autoLogin.capture(uuid, address).orElse(null);
        if (proof == null) return;
        try {
            passwordWorkers.execute(() -> {
                try { autoLogin.recordLoginIp(proof); }
                catch (Exception ignored) { }
            });
        } catch (java.util.concurrent.RejectedExecutionException ignored) { }
    }

    /**
     * Synchronizes the stored name of a verified original (premium) account with the nickname
     * Mojang currently reports ({@code authentication.rename-original-nick}). Runs on the login
     * worker; any failure is logged in English and never blocks the login. Call only after a
     * cryptographic Mojang verification succeeded for this UUID: unverified, premium-pending and
     * offline (pirate) sessions are never renamed.
     */
    private void syncPremiumName(UUID premiumUuid, String verifiedName) {
        if (!renameOriginalNick) return;
        try {
            var outcome = new VoidAuthPremiumNameService(accounts).sync(premiumUuid, verifiedName);
            switch (outcome.outcome()) {
                case RENAMED -> System.getLogger("VoidAuth").log(System.Logger.Level.INFO, console.resolve(
                        "console.rename.renamed",
                        java.util.Map.of("uuid", premiumUuid.toString(), "name", verifiedName),
                        "%server_name%: original account {uuid} renamed to {name} after Mojang verification."));
                case NAME_TAKEN -> System.getLogger("VoidAuth").log(System.Logger.Level.WARNING, console.resolve(
                        "console.rename.name-taken",
                        java.util.Map.of("uuid", premiumUuid.toString(), "name", verifiedName),
                        "%server_name%: original account rename skipped for {uuid}: the name {name} already belongs"
                                + " to another account. No account was modified."));
                default -> { }
            }
        } catch (RuntimeException ex) {
            System.getLogger("VoidAuth").log(System.Logger.Level.WARNING, console.resolve(
                    "console.rename.failed",
                    "%server_name%: original account rename could not be applied; the login continues."), ex);
        }
    }

    public static boolean mixedLoginEnabled() {
        VoidAuthFabric current = instance;
        return current != null && (current.identityMode == VoidAuthIdentityMode.MIXED
                || current.identityMode == VoidAuthIdentityMode.ONLINE_ONLY)
                && current.mixedVerifier != null && current.server != null;
    }

    private static void requireFabricProxy() throws ReflectiveOperationException {
        if (!FabricLoader.getInstance().isModLoaded("fabricproxy-lite"))
            throw new IllegalArgumentException("Fabric PROXY mode requires FabricProxy-Lite");
        Class<?> plugin = Class.forName("one.oktw.FabricProxyLite");
        Object config = plugin.getField("config").get(null);
        if (config == null || Boolean.TRUE.equals(config.getClass().getMethod("getHackEarlySend").invoke(config)))
            throw new IllegalArgumentException("FabricProxy-Lite must disable hackEarlySend");
        if (((String) config.getClass().getMethod("getSecret").invoke(config)).isBlank())
            throw new IllegalArgumentException("FabricProxy-Lite forwarding secret is empty");
    }

    public static boolean proxyLoginEnabled() {
        VoidAuthFabric current = instance;
        return current != null && current.identityMode == VoidAuthIdentityMode.PROXY
                && current.mixedVerifier != null && current.server != null;
    }

    public static CompletableFuture<Boolean> verifyProxyProfile(String name, UUID uuid) {
        VoidAuthFabric current = instance;
        if (!proxyLoginEnabled() || name == null || uuid == null || current.passwordWorkers == null)
            return CompletableFuture.completedFuture(false);
        try {
            return CompletableFuture.supplyAsync(() -> {
                try {
                    var profile = current.mixedVerifier.lookup(name);
                    if (profile == null || profile.status() == null) return false;
                    if (profile.status() == VoidAuthProfileVerifier.Status.PREMIUM) {
                        if (!uuid.equals(profile.uuid()) || !name.equalsIgnoreCase(profile.name())) return false;
                        current.verifiedMixed.add(uuid);
                        return true;
                    }
                    if (profile.status() != VoidAuthProfileVerifier.Status.OFFLINE) return false;
                    UUID offlineUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + name)
                            .getBytes(StandardCharsets.UTF_8));
                    if (!offlineUuid.equals(uuid)) return false;
                    var existing = current.accounts.findByName(name);
                    return existing.isEmpty() || existing.get().name().equals(name)
                            && existing.get().uuid().equals(uuid);
                } catch (Exception ex) { return false; }
            }, current.passwordWorkers);
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            return CompletableFuture.completedFuture(false);
        }
    }

    public static void classifyMixedLogin(String name,
            java.util.function.Consumer<VoidAuthProfileVerifier.Result> result) {
        VoidAuthFabric current = instance;
        if (current == null || current.server == null || current.passwordWorkers == null) {
            result.accept(null);
            return;
        }
        MinecraftServer target = current.server;
        try {
            current.passwordWorkers.execute(() -> {
                VoidAuthProfileVerifier.Result decision;
                try { decision = current.mixedVerifier.lookup(name); }
                catch (Exception ex) { decision = null; }
                VoidAuthProfileVerifier.Result checked = decision;
                target.execute(() -> result.accept(checked));
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            target.execute(() -> result.accept(null));
        }
    }

    private int cancelPremium(net.minecraft.commands.CommandSourceStack source) {
        var player = source.getPlayer();
        if (player == null || sessions == null || accounts == null || passwordWorkers == null) {
            source.sendFailure(Component.literal(messages.get("command-requires-player")));
            return 0;
        }
        UUID uuid = player.getUUID();
        UUID accountUuid = sessions.accountUuid(uuid).orElse(null);
        if (accountUuid == null || !sessions.isAuthenticated(uuid)) {
            source.sendFailure(Component.literal(messages.get("command-login-required")));
            return 0;
        }
        if (!busy.add(uuid)) {
            source.sendFailure(Component.literal(messages.get("2fa-operation-busy")));
            return 0;
        }
        var handler = connections.get(uuid);
        try {
            passwordWorkers.execute(() -> {
                boolean cancelled;
                try { cancelled = accounts.cancelPremiumClaim(accountUuid); }
                catch (Exception ex) { cancelled = false; }
                boolean result = cancelled;
                MinecraftServer currentServer = server;
                if (currentServer == null) { busy.remove(uuid); return; }
                currentServer.execute(() -> {
                    try {
                        if (connections.get(uuid) != handler) return;
                        if (result) source.sendSuccess(() -> Component.literal(
                                messages.get("premium-cancel-success")), false);
                        else source.sendFailure(Component.literal(
                                messages.get("premium-cancel-none")));
                    } finally { busy.remove(uuid); }
                });
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            busy.remove(uuid);
            source.sendFailure(Component.literal(messages.get("authentication-busy")));
            return 0;
        }
        return 1;
    }

    private int activatePremium(net.minecraft.commands.CommandSourceStack source) {
        var player = source.getPlayer();
        if (player == null || sessions == null || accounts == null || passwordWorkers == null) {
            source.sendFailure(Component.literal(messages.get("command-requires-player")));
            return 0;
        }
        UUID uuid = player.getUUID();
        UUID accountUuid = sessions.accountUuid(uuid).orElse(null);
        if (accountUuid == null || !sessions.isAuthenticated(uuid)) {
            source.sendFailure(Component.literal(messages.get("command-login-required")));
            return 0;
        }
        boolean verifiedOriginal = identityMode == VoidAuthIdentityMode.ONLINE
                || mixedPremiumSessions.contains(uuid);
        if (!busy.add(uuid)) {
            source.sendFailure(Component.literal(messages.get("2fa-operation-busy")));
            return 0;
        }
        var handler = connections.get(uuid);
        try {
            passwordWorkers.execute(() -> {
                int outcome;
                try {
                    if (connections.get(uuid) != handler || !sessions.isAuthenticated(uuid)) {
                        busy.remove(uuid);
                        return;
                    }
                    if (verifiedOriginal) {
                        // First-login anti-conflict: a form-fixed pirata account
                        // migrates only through the staged claim (proved re-login).
                        boolean foreignForm = accounts.hasForeignJavaForm(accountUuid,
                                VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name());
                        boolean linked = !foreignForm && accounts.bindVerifiedIdentity(accountUuid,
                                VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM, uuid);
                        if (linked) linked = accounts.enablePremiumAuto(accountUuid, uuid);
                        if (linked) accounts.cancelPremiumClaim(accountUuid);
                        if (!linked && foreignForm)
                            outcome = accounts.stagePremiumClaim(accountUuid, uuid,
                                    player.getGameProfile().name(),
                                    System.currentTimeMillis() + 600_000L) ? 2 : 0;
                        else outcome = linked ? 1 : 0;
                    } else {
                        String name = player.getGameProfile().name();
                        var profile = mixedVerifier.lookup(name);
                        if (profile.status() == VoidAuthProfileVerifier.Status.OFFLINE) outcome = 3;
                        else if (profile.status() != VoidAuthProfileVerifier.Status.PREMIUM
                                || profile.uuid() == null || profile.name() == null
                                || !profile.name().equalsIgnoreCase(name)) outcome = 0;
                        else outcome = accounts.stagePremiumClaim(accountUuid, profile.uuid(), name,
                                System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(10)) ? 2 : 0;
                    }
                } catch (Exception ex) { outcome = 0; }
                int result = outcome;
                MinecraftServer currentServer = server;
                if (currentServer == null) { busy.remove(uuid); return; }
                currentServer.execute(() -> {
                    try {
                        if (connections.get(uuid) != handler || !sessions.isAuthenticated(uuid)) return;
                        if (result == 1) source.sendSuccess(() -> Component.literal(
                                messages.get("premium-linked")), false);
                        else if (result == 2) source.sendSuccess(() -> Component.literal(
                                messages.get("premium-upgrade-requested")), false);
                        else if (result == 3) source.sendFailure(Component.literal(
                                messages.get("premium-no-original")));
                        else source.sendFailure(Component.literal(messages.get("premium-link-failed")));
                    } finally { busy.remove(uuid); }
                });
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            busy.remove(uuid);
            source.sendFailure(Component.literal(messages.get("authentication-busy")));
            return 0;
        }
        return 1;
    }

    /** Branch of {@code /forcelogin <tipo> <nick>} that rejects Paper-only typed variants. */
    private com.mojang.brigadier.builder.LiteralArgumentBuilder<net.minecraft.commands.CommandSourceStack>
            typedForceloginBranch(String kind) {
        return net.minecraft.commands.Commands.literal(Objects.requireNonNull(kind))
                .then(net.minecraft.commands.Commands.argument("player", word())
                        .executes(context -> {
                            context.getSource().sendFailure(Component.literal(
                                    messages.get("forcelogin-typed-unsupported")));
                            return 0;
                        }));
    }

    private int forceLogin(net.minecraft.commands.CommandSourceStack source, String name) {
        MinecraftServer currentServer = server;
        if (currentServer == null || sessions == null || accounts == null || passwordWorkers == null) {
            source.sendFailure(Component.literal(messages.get("auth-unavailable")));
            return 0;
        }
        var player = currentServer.getPlayerList().getPlayerByName(Objects.requireNonNull(name));
        if (player == null) {
            PreJoinAttempt attempt = null;
            for (PreJoinAttempt candidate : preJoinAttempts.values()) {
                if (candidate.name.equalsIgnoreCase(name)) { attempt = candidate; break; }
            }
            if (attempt == null) {
                source.sendFailure(Component.literal(messages.get("command-player-not-online")));
                return 0;
            }
            return forceLoginPreJoin(source, attempt);
        }
        UUID uuid = player.getUUID();
        UUID accountUuid = sessions.accountUuid(uuid).orElse(null);
        var handler = connections.get(uuid);
        if (accountUuid == null || handler == null || handler != player.connection) {
            source.sendFailure(Component.literal(messages.get("command-account-loading")));
            return 0;
        }
        if (sessions.isAuthenticated(uuid)) {
            source.sendFailure(Component.literal(messages.get("command-already-authenticated")));
            return 0;
        }
        try {
            passwordWorkers.execute(() -> {
                boolean registered;
                try { registered = accounts.find(accountUuid)
                        .filter(account -> !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH))
                        .isPresent(); }
                catch (Exception ex) {
                    currentServer.execute(() -> source.sendFailure(Component.literal(
                            messages.get("storage-unavailable"))));
                    return;
                }
                currentServer.execute(() -> {
                    if (server != currentServer || sessions == null) return;
                    if (source.getEntity() != null && !source.permissions().hasPermission(
                            net.minecraft.server.permissions.Permissions.COMMANDS_ADMIN)) return;
                    if (!registered) {
                        source.sendFailure(Component.literal(messages.get("command-no-registered-account")));
                        return;
                    }
                    if (connections.get(uuid) != handler || currentServer.getPlayerList().getPlayer(uuid) != player) {
                        source.sendFailure(Component.literal(messages.get("command-player-disconnected")));
                        return;
                    }
                    if (sessions.isAuthenticated(uuid)) {
                        source.sendFailure(Component.literal(messages.get("command-already-authenticated")));
                        return;
                    }
                    if (!authenticate(uuid, clientAddress(handler))) {
                        source.sendFailure(Component.literal(messages.get("command-session-expired")));
                        return;
                    }
                    player.sendSystemMessage(Component.literal(messages.get("admin-authenticated-session")));
                    source.sendSuccess(() -> Component.literal(messages.get(
                            "admin-authenticated-player", player.getName().getString())), false);
                    System.getLogger("VoidAuth").log(System.Logger.Level.WARNING, console.resolve(
                            "console.admin.forcelogin",
                            Map.<String, String>of("admin", source.getTextName(),
                                    "player", player.getName().getString(), "uuid", uuid.toString()),
                            "Administrative force login by {admin} for {player} ({uuid})."));
                });
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            source.sendFailure(Component.literal(messages.get("authentication-busy")));
            return 0;
        }
        return 1;
    }

    private int forceLoginPreJoin(net.minecraft.commands.CommandSourceStack source, PreJoinAttempt attempt) {
        if (!attempt.processing.compareAndSet(false, true)) {
            source.sendFailure(Component.literal(messages.get("command-auth-in-progress")));
            return 0;
        }
        MinecraftServer currentServer = server;
        try {
            passwordWorkers.execute(() -> {
                boolean registered;
                try {
                    registered = accounts.find(attempt.accountUuid)
                            .filter(account -> !account.passwordHash().equals(VoidAuthAccountStore.UNREGISTERED_HASH))
                            .isPresent();
                } catch (Exception ex) {
                    currentServer.execute(() -> {
                        source.sendFailure(Component.literal(messages.get("storage-unavailable")));
                        attempt.processing.set(false);
                    });
                    return;
                }
                currentServer.execute(() -> {
                    if (preJoinAttempts.get(attempt.uuid) != attempt || !attempt.handler.isAcceptingMessages()) {
                        source.sendFailure(Component.literal(messages.get("command-player-disconnected")));
                        attempt.processing.set(false);
                        return;
                    }
                    if (!registered) {
                        source.sendFailure(Component.literal(messages.get("command-no-registered-account")));
                        attempt.processing.set(false);
                        return;
                    }
                    forcedPreJoin.add(attempt.uuid);
                    preJoinTickets.put(attempt.uuid, new PreJoinTicket(attempt.accountUuid, attempt.name,
                            attempt.address, false, false, System.currentTimeMillis() + 120000));
                    attempt.handler.send(net.minecraft.network.protocol.common.ClientboundClearDialogPacket.INSTANCE);
                    attempt.finished = true;
                    source.sendSuccess(() -> Component.literal(messages.get(
                            "admin-authenticated-player", attempt.name)), false);
                    System.getLogger("VoidAuth").log(System.Logger.Level.WARNING, console.resolve(
                            "console.admin.forcelogin",
                            Map.<String, String>of("admin", source.getTextName(),
                                    "player", attempt.name, "uuid", String.valueOf(attempt.accountUuid)),
                            "Administrative force login by {admin} for {player} ({uuid})."));
                });
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            attempt.processing.set(false);
            source.sendFailure(Component.literal(messages.get("authentication-busy")));
            return 0;
        }
        return 1;
    }

    /** Writes an account snapshot into the administrative exports directory. */
    private int exportAccounts(net.minecraft.commands.CommandSourceStack source, String fileName) {
        if (!consoleOnly(source)) return 0;
        MinecraftServer currentServer = server;
        if (currentServer == null || accounts == null || passwordWorkers == null) {
            source.sendFailure(Component.literal(messages.get("auth-unavailable")));
            return 0;
        }
        if (!EXPORT_FILE_NAME.matcher(fileName).matches()) {
            source.sendFailure(Component.literal(
                    messages.get("command-invalid-file-name")));
            return 0;
        }
        Path directory = FabricLoader.getInstance().getConfigDir().resolve("voidauth")
                .resolve("exports").normalize();
        Path file = directory.resolve(fileName).normalize();
        if (!directory.equals(file.getParent())) {
            source.sendFailure(Component.literal(
                    messages.get("command-invalid-file-name")));
            return 0;
        }
        VoidAuthAccountStore store = accounts;
        try {
            passwordWorkers.execute(() -> {
                int exported;
                try {
                    Files.createDirectories(directory);
                    new VoidAuthAccountExporter(Clock.systemUTC()).exportTo(file, store);
                    exported = countAccounts(store);
                } catch (Exception ex) {
                    currentServer.execute(() -> source.sendFailure(Component.literal(
                            messages.get("command-export-failed"))));
                    return;
                }
                int total = exported;
                currentServer.execute(() -> source.sendSuccess(() -> Component.literal(
                        messages.get("command-export-success",
                                Map.of("count", String.valueOf(total), "file", fileName))), false));
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            source.sendFailure(Component.literal(messages.get("authentication-busy")));
            return 0;
        }
        return 1;
    }

    /**
     * Runs one {@code /voidauth update} option off the server thread and answers the source on
     * the server thread. An unknown option is refused with the list of the valid ones instead of
     * silently repeating the status.
     */
    private int runUpdate(net.minecraft.commands.CommandSourceStack source, String option) {
        if (!consoleOnly(source)) return 0;
        MinecraftServer currentServer = server;
        VoidAuthFabricUpdater currentUpdater = updater;
        if (currentServer == null || currentUpdater == null) {
            source.sendFailure(Component.literal(messages.get("command-update-unavailable")));
            return 0;
        }
        String normalized = option == null ? "" : option.trim().split("\\s+")[0];
        currentUpdater.runUpdateAsync(normalized).whenComplete((result, failure) -> {
            if (failure != null) {
                currentServer.execute(() -> source.sendFailure(Component.literal(
                        messages.get("command-update-failed", Map.of("error", String.valueOf(failure))))));
                return;
            }
            currentServer.execute(() -> result.lines().forEach(line ->
                    source.sendSuccess(() -> Component.literal(line), false)));
        });
        return 1;
    }

    /** Applies an account snapshot from the administrative exports directory. */
    private int importAccounts(net.minecraft.commands.CommandSourceStack source, String fileName) {
        if (!consoleOnly(source)) return 0;
        MinecraftServer currentServer = server;
        if (currentServer == null || accounts == null || passwordWorkers == null) {
            source.sendFailure(Component.literal(messages.get("auth-unavailable")));
            return 0;
        }
        if (!EXPORT_FILE_NAME.matcher(fileName).matches()) {
            source.sendFailure(Component.literal(
                    messages.get("command-invalid-file-name")));
            return 0;
        }
        Path directory = FabricLoader.getInstance().getConfigDir().resolve("voidauth")
                .resolve("exports").normalize();
        Path file = directory.resolve(fileName).normalize();
        if (!directory.equals(file.getParent())) {
            source.sendFailure(Component.literal(
                    messages.get("command-invalid-file-name")));
            return 0;
        }
        VoidAuthAccountStore store = accounts;
        try {
            passwordWorkers.execute(() -> {
                VoidAuthAccountExporter.ImportResult result;
                try {
                    Files.createDirectories(directory);
                    result = new VoidAuthAccountExporter(Clock.systemUTC()).importFrom(file, store);
                } catch (VoidAuthAccountExporter.ImportConflictException ex) {
                    currentServer.execute(() -> source.sendFailure(Component.literal(
                            messages.get("command-import-conflict"))));
                    return;
                } catch (VoidAuthAccountExporter.InvalidFormatException ex) {
                    currentServer.execute(() -> source.sendFailure(Component.literal(
                            messages.get("command-import-invalid"))));
                    return;
                } catch (NoSuchFileException ex) {
                    currentServer.execute(() -> source.sendFailure(Component.literal(
                            messages.get("command-import-not-found"))));
                    return;
                } catch (Exception ex) {
                    currentServer.execute(() -> source.sendFailure(Component.literal(
                            messages.get("command-import-failed"))));
                    return;
                }
                VoidAuthAccountExporter.ImportResult outcome = result;
                currentServer.execute(() -> source.sendSuccess(() -> Component.literal(
                        messages.get("command-import-success", Map.of(
                                "accounts", String.valueOf(outcome.accountsImported()),
                                "identities", String.valueOf(outcome.identitiesImported()),
                                "recoveries", String.valueOf(outcome.recoveriesImported()),
                                "premium", String.valueOf(outcome.premiumAutoImported())))), false));
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            source.sendFailure(Component.literal(messages.get("authentication-busy")));
            return 0;
        }
        return 1;
    }

    /**
     * Applies a legacy plugin database (AuthMe/nLogin/OpenLogin/FastLogin/LibreLogin) from the
     * administrative imports directory. Mirrors the Paper handler: existing accounts are never
     * overwritten and a failed import rolls back what it created.
     */
    private int legacyImportAccounts(net.minecraft.commands.CommandSourceStack source,
            String sourceName, String fileName) {
        if (!consoleOnly(source)) return 0;
        MinecraftServer currentServer = server;
        if (currentServer == null || accounts == null || passwordWorkers == null) {
            source.sendFailure(Component.literal(messages.get("auth-unavailable")));
            return 0;
        }
        if (!LEGACY_FILE_NAME.matcher(fileName).matches()) {
            source.sendFailure(Component.literal(messages.get("command-import-file-name")));
            return 0;
        }
        Path directory = FabricLoader.getInstance().getConfigDir().resolve("voidauth")
                .resolve("imports").normalize();
        Path file = directory.resolve(fileName).normalize();
        if (!directory.equals(file.getParent())) {
            source.sendFailure(Component.literal(messages.get("command-import-invalid-path")));
            return 0;
        }
        VoidAuthLegacyImport.Source legacySource;
        try {
            legacySource = VoidAuthLegacyImport.Source.parse(sourceName);
        } catch (IllegalArgumentException ex) {
            source.sendFailure(Component.literal(messages.get("command-import-source-error",
                    Map.of("error", String.valueOf(ex.getMessage())))));
            return 0;
        }
        VoidAuthAccountStore store = accounts;
        try {
            passwordWorkers.execute(() -> {
                VoidAuthLegacyImport.Result result;
                try {
                    Files.createDirectories(directory);
                    result = new VoidAuthLegacyImport(store, new VoidAuthPasswordStorage())
                            .run(legacySource, file);
                } catch (VoidAuthLegacyImport.ImportConflictException ex) {
                    currentServer.execute(() -> source.sendFailure(Component.literal(
                            messages.get("command-import-legacy-conflict",
                                    Map.of("error", String.valueOf(ex.getMessage()))))));
                    return;
                } catch (VoidAuthLegacyImport.InvalidSourceException ex) {
                    currentServer.execute(() -> source.sendFailure(Component.literal(
                            messages.get("command-import-source-failed",
                                    Map.of("source", sourceName,
                                            "error", String.valueOf(ex.getMessage()))))));
                    return;
                } catch (Exception ex) {
                    currentServer.execute(() -> source.sendFailure(Component.literal(
                            messages.get("command-import-failed-rollback"))));
                    return;
                }
                VoidAuthLegacyImport.Result outcome = result;
                currentServer.execute(() -> source.sendSuccess(() -> Component.literal(
                        messages.get("command-import-legacy-success", Map.of(
                                "accounts", String.valueOf(outcome.accountsImported()),
                                "source", sourceName.toLowerCase(java.util.Locale.ROOT),
                                "skipped", String.valueOf(outcome.rowsSkipped()),
                                "kept", String.valueOf(outcome.accountsKept())))), false));
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            source.sendFailure(Component.literal(messages.get("authentication-busy")));
            return 0;
        }
        return 1;
    }

    /** Counts the stored accounts without exposing any account material. */
    private static int countAccounts(VoidAuthAccountStore store) throws java.sql.SQLException {
        int total = 0;
        int offset = 0;
        while (true) {
            var page = store.list(offset, ACCOUNT_PAGE_SIZE);
            total += page.size();
            if (page.size() < ACCOUNT_PAGE_SIZE) break;
            offset += ACCOUNT_PAGE_SIZE;
        }
        return total;
    }

    public static boolean isAuthenticated(java.util.UUID playerId) {
        VoidAuthFabric current = instance;
        return current != null && current.api != null && current.api.isAuthenticated(playerId);
    }

    private boolean authenticate(UUID uuid, String address) {
        if (!sessions.authenticate(uuid, address)) return false;
        loginProtection.start(uuid, runtimeConfig.current().invulnerabilitySeconds());
        return true;
    }

    /** Called before vanilla parses or logs a password-bearing command packet. */
    public static boolean interceptCommand(ServerGamePacketListenerImpl handler, String raw) {
        VoidAuthFabric current = instance;
        if (raw == null || raw.length() > 512) return true;
        String label = VoidAuthCommandLabel.normalize(raw);
        if (label.equals("login") || label.equals("register")
                || label.equals("changepassword")
                || label.equals("2fa") || label.equals("recovery")) {
            if (current != null && current.server != null)
                current.server.execute(() -> {
                    if (label.equals("2fa") || label.equals("recovery")) current.processRecovery(handler, label, raw);
                    else current.processPassword(handler, raw);
                });
            return true;
        }
        return current == null || !isAuthenticated(handler.player.getUUID());
    }

    private void processRecovery(ServerGamePacketListenerImpl handler, String label, String raw) {
        UUID uuid = handler.player.getUUID();
        if (connections.get(uuid) != handler || recovery == null || sessions == null) return;
        if (sessions.accountUuid(uuid).isEmpty()) {
            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-account-loading")));
            return;
        }
        String[] parts = raw.split(" ", -1);
        var action = VoidAuthRecoveryCommand.action(label, parts);
        if (action == null) {
            handler.player.sendSystemMessage(Component.literal(messages.get(VoidAuthRecoveryCommand.usageKey(label, parts))));
            return;
        }
        if (action == VoidAuthRecoveryCommand.Action.CANCEL) {
            // A pure cleanup: no worker thread, no database, and no login requirement,
            // so a stuck QR map can always be released.
            processEnrollmentCancel(handler, parts.length == 3 ? parts[2] : null);
            return;
        }
        boolean recovering = action == VoidAuthRecoveryCommand.Action.RECOVER;
        if (recovering == sessions.isAuthenticated(uuid)) {
            handler.player.sendSystemMessage(Component.literal(messages.get(recovering
                    ? "2fa-recovery-logged-out" : "2fa-login-required")));
            return;
        }
        if (action == VoidAuthRecoveryCommand.Action.SETUP && !handler.player.getMainHandItem().isEmpty()) {
            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-map-hand-not-empty")));
            return;
        }
        if (!busy.add(uuid)) {
            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-operation-busy")));
            return;
        }
        int firstArgument = recovering ? 1 : 2;
        char[][] secrets = new char[parts.length - firstArgument][];
        for (int i = firstArgument; i < parts.length; i++) secrets[i - firstArgument] = parts[i].toCharArray();
        String address = clientAddress(handler);
        VoidAuthRecoveryService service = recovery;
        try {
            passwordWorkers.execute(() -> {
                Object outcome = null;
                try {
                    outcome = switch (action) {
                        case SETUP -> service.beginEnrollment(uuid, messages.serverName()).orElse(null);
                        case CONFIRM -> service.confirmEnrollment(uuid, secrets[0], address);
                        case RECOVER -> service.recover(uuid, secrets[0], secrets[1], secrets[2], address);
                        case CANCEL -> null;
                    };
                } catch (Exception ignored) {
                    // Never show a recovery secret or database error to other players.
                } finally {
                    for (char[] secret : secrets) Arrays.fill(secret, '\0');
                }
                Object result = outcome;
                MinecraftServer currentServer = server;
                if (currentServer != null) currentServer.execute(() -> {
                    try {
                        if (connections.get(uuid) != handler) return;
                        if (result instanceof VoidAuthRecoveryService.Enrollment enrollment) {
                            for (String warning : enrollment.uriWarnings()) {
                                System.getLogger("VoidAuth").log(System.Logger.Level.WARNING, warning);
                            }
                            int mapId = VoidAuthFabricQrMap.give(handler.player, enrollment.uri(), messages, server);
                            if (mapId < 0) {
                                handler.player.sendSystemMessage(Component.literal(messages.get("2fa-map-hand-not-empty")));
                                return;
                            }
                            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-setup-secret",
                                    Map.of("secret", enrollment.secret()))));
                            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-setup-uri",
                                    Map.of("uri", enrollment.uri()))));
                            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-setup-map")));
                            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-setup-confirm")));
                            System.getLogger("VoidAuth").log(System.Logger.Level.INFO, console.resolve(
                                    "console.qrmap.issued",
                                    java.util.Map.of("map", String.valueOf(mapId),
                                            "player", handler.player.getGameProfile().name()),
                                    "Issued authenticator QR map {map} to {player}."));
                        } else if (result == VoidAuthRecoveryService.Result.SUCCESS) {
                            if (action == VoidAuthRecoveryCommand.Action.CONFIRM) {
                                int removed = VoidAuthFabricQrMap.remove(handler.player);
                                System.getLogger("VoidAuth").log(System.Logger.Level.INFO, console.resolve(
                                        "console.qrmap.removed-confirmed",
                                        java.util.Map.of("count", String.valueOf(removed),
                                                "player", handler.player.getGameProfile().name()),
                                        "Removed {count} authenticator QR map(s) for {player} after confirmation"));
                            }
                            handler.player.sendSystemMessage(Component.literal(messages.get(recovering
                                    ? "2fa-password-reset" : "2fa-enabled")));
                        } else handler.player.sendSystemMessage(Component.literal(messages.get("2fa-failed")));
                    } finally {
                        busy.remove(uuid);
                    }
                });
                else busy.remove(uuid);
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            for (char[] secret : secrets) Arrays.fill(secret, '\0');
            busy.remove(uuid);
            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-authentication-busy")));
        }
    }

    /**
     * Cancels a pending 2FA enrollment and removes its QR map.
     *
     * <p>{@code /2fa cancel} aborts the sender's own setup; with {@code /2fa cancel <nick>}
     * an operator may abort the setup of another online player. Nothing is registered and
     * stacks that are not VoidAuth QR maps are never touched.</p>
     */
    private void processEnrollmentCancel(ServerGamePacketListenerImpl handler, String targetName) {
        net.minecraft.server.level.ServerPlayer requester = handler.player;
        if (targetName == null) {
            VoidAuthRecoveryService.Result result =
                    VoidAuthFabricQrMap.cancelEnrollment(requester, recovery);
            if (result == VoidAuthRecoveryService.Result.SUCCESS)
                requester.sendSystemMessage(Component.literal(messages.get("2fa-cancelled")));
            else if (result == VoidAuthRecoveryService.Result.BUSY)
                requester.sendSystemMessage(Component.literal(messages.get("2fa-operation-busy")));
            else requester.sendSystemMessage(Component.literal(messages.get("2fa-cancel-nothing")));
            return;
        }
        if (!requester.createCommandSourceStack().permissions().hasPermission(
                net.minecraft.server.permissions.Permissions.COMMANDS_ADMIN)) {
            requester.sendSystemMessage(Component.literal(messages.get("usage-2fa")));
            return;
        }
        net.minecraft.server.level.ServerPlayer target =
                server == null ? null : server.getPlayerList().getPlayerByName(targetName);
        if (target == null) {
            requester.sendSystemMessage(Component.literal(messages.get("command-player-not-online")));
            return;
        }
        VoidAuthRecoveryService.Result result =
                VoidAuthFabricQrMap.cancelEnrollment(target, recovery);
        if (result == VoidAuthRecoveryService.Result.SUCCESS) {
            target.sendSystemMessage(Component.literal(messages.get("2fa-cancelled")));
            requester.sendSystemMessage(Component.literal(messages.get("2fa-cancelled-other",
                    target.getGameProfile().name())));
            System.getLogger("VoidAuth").log(System.Logger.Level.INFO, console.resolve(
                    "console.qrmap.cancelled-other",
                    java.util.Map.of("admin", requester.getGameProfile().name(),
                            "target", target.getGameProfile().name()),
                    "{admin} cancelled the 2FA enrollment of {target}."));
        } else if (result == VoidAuthRecoveryService.Result.BUSY) {
            requester.sendSystemMessage(Component.literal(messages.get("2fa-operation-busy")));
        } else {
            requester.sendSystemMessage(Component.literal(messages.get("2fa-cancel-other-nothing",
                    target.getGameProfile().name())));
        }
    }

    private void processPassword(ServerGamePacketListenerImpl handler, String raw) {
        UUID uuid = handler.player.getUUID();
        if (connections.get(uuid) != handler || sessions == null || authentication == null) return;
        UUID accountUuid = sessions.accountUuid(uuid).orElse(null);
        if (accountUuid == null) {
            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-account-loading")));
            return;
        }
        String[] parts = raw.split(" ", -1);
        String command = parts[0].toLowerCase(Locale.ROOT);
        if (command.startsWith("voidauth:")) command = command.substring("voidauth:".length());
        boolean requiresAuth = command.equals("changepassword");
        if (requiresAuth != sessions.isAuthenticated(uuid)) {
            handler.player.sendSystemMessage(Component.literal(requiresAuth
                    ? messages.get("login-required") : messages.get("already-authenticated")));
            return;
        }
        int expected = command.equals("login") ? 2 : command.equals("changepassword") ? 4 : 3;
        if (parts.length != expected) {
            handler.player.sendSystemMessage(Component.literal(messages.get("invalid-command-arguments")));
            return;
        }
        String name = handler.player.getGameProfile().name();
        if (command.equals("login") || command.equals("register")) {
            boolean login = command.equals("login");
            var cancellation = login ? preLoginCancellation(accountUuid, name)
                    : preRegisterCancellation(accountUuid, name);
            if (cancellation.isPresent()) {
                handler.player.sendSystemMessage(Component.literal(
                        cancellationMessage(cancellation,
                                login ? "event-login-cancelled" : "event-registration-cancelled")));
                return;
            }
        }
        if (!busy.add(uuid)) {
            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-operation-busy")));
            return;
        }
        char[][] secrets = new char[parts.length - 1][];
        for (int i = 1; i < parts.length; i++) secrets[i - 1] = parts[i].toCharArray();
        String address = clientAddress(handler);
        boolean verifiesPassword = !command.equals("register");
        if (verifiesPassword && !limiter.retryAfter(name, address).isZero()) {
            for (char[] secret : secrets) Arrays.fill(secret, '\0');
            busy.remove(uuid);
            handler.player.sendSystemMessage(Component.literal(messages.get("rate-limited")));
            return;
        }
        VoidAuthAuthService service = authentication;
        String action = command;
        try {
            passwordWorkers.execute(() -> {
                VoidAuthAuthService.Result result = null;
                try {
                    result = switch (action) {
                        case "login" -> service.login(accountUuid, secrets[0]);
                        case "register" -> service.register(accountUuid, name, secrets[0], secrets[1],
                                identityMode == VoidAuthIdentityMode.ONLINE || mixedPremiumSessions.contains(uuid)
                                        ? VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM
                                        : VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE);
                        case "changepassword" -> service.changePassword(accountUuid, secrets[0], secrets[1], secrets[2]);
                        default -> VoidAuthAuthService.Result.INVALID_PASSWORD;
                    };
                } catch (Exception ignored) {
                    // Never include a password or database exception in player-visible output.
                } finally {
                    for (char[] secret : secrets) Arrays.fill(secret, '\0');
                }
                VoidAuthAuthService.Result outcome = result;
                MinecraftServer currentServer = server;
                if (currentServer != null) currentServer.execute(() -> {
                    try {
                        if (connections.get(uuid) != handler || sessions == null) return;
                        if (verifiesPassword) {
                            if (outcome == VoidAuthAuthService.Result.INVALID_PASSWORD) limiter.failure(name, address);
                            if (outcome == VoidAuthAuthService.Result.SUCCESS) limiter.success(name, address);
                        }
                        if (outcome == VoidAuthAuthService.Result.SUCCESS) {
                            if (action.equals("changepassword")) {
                                handler.player.sendSystemMessage(Component.literal(messages.get("password-changed")));
                            } else if (authenticate(uuid, address)) {
                                handler.player.sendSystemMessage(Component.literal(messages.get("authenticated")));
                                recordLoginIpAsync(uuid, address);
                                var proof = autoLogin.capture(uuid, address).orElse(null);
                                try {
                                    passwordWorkers.execute(() -> {
                                        try { autoLogin.remember(proof); }
                                        catch (Exception ignored) { }
                                    });
                                } catch (java.util.concurrent.RejectedExecutionException ignored) { }
                            }
                            else handler.disconnect(Component.literal(messages.get("session-expired-kick")));
                        } else handler.player.sendSystemMessage(Component.literal(outcome == null
                                ? messages.get("auth-storage-unavailable") : messages.get("auth-failed",
                                Map.of("reason", outcome.name().toLowerCase(Locale.ROOT).replace('_', ' ')))));
                    } finally {
                        busy.remove(uuid);
                    }
                });
                else busy.remove(uuid);
            });
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            for (char[] secret : secrets) Arrays.fill(secret, '\0');
            busy.remove(uuid);
            handler.player.sendSystemMessage(Component.literal(messages.get("2fa-authentication-busy")));
        }
    }

    private static String clientAddress(ServerCommonPacketListenerImpl handler) {
        var remote = ((VoidAuthCommonConnectionAccessor) handler).voidauth$getConnection().getRemoteAddress();
        if (remote instanceof InetSocketAddress socket && socket.getAddress() != null)
            return socket.getAddress().getHostAddress();
        return remote.toString();
    }

    private void close() {
        server = null;
        eventBus.clear();
        if (updater != null) {
            try { updater.close(); } catch (Exception ignored) { }
            updater = null;
        }
        if (passwordWorkers != null) {
            passwordWorkers.shutdownNow();
            passwordWorkers = null;
        }
        connections.clear();
        preJoinAttempts.clear();
        preJoinTickets.clear();
        forcedPreJoin.clear();
        verifiedMixed.clear();
        mixedPremiumSessions.clear();
        busy.clear();
        api = null;
        authentication = null;
        recovery = null;
        autoLogin = null;
        sessions = null;
        limiter = null;
        connectionLimiter = null;
        connectionTokens.clear();
        offlineAdmission = null;
        mixedVerifier = null;
        ticks = 0;
        if (accounts != null) {
            accounts.close();
            accounts = null;
        }
    }
}
