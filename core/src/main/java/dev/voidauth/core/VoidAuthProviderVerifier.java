package dev.voidauth.core;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Routes premium verification to Mojang or Ely.by per nickname.
 *
 * <p>Primary mechanism: the provider is decided by the profile lookup itself. When Ely.by is
 * enabled, a nickname is first looked up on Ely.by; only a 200 answer there marks the name as
 * Ely.by-registered ({@link Provider#ELYBY}) and only then is the session proof asked from
 * Ely.by. A 204/404 from Ely.by (negative-cached for 30 seconds) means the name is not an
 * Ely.by account and Ely.by is never called again for it: the lookup and the proof fall through
 * to Mojang. When Ely.by is disabled the factory returns the plain Mojang verifier, so the
 * Mojang path is byte-for-byte unchanged.</p>
 *
 * <p>Fail-safe parity with the Mojang-only verifier: if Ely.by cannot answer (timeout, 5xx,
 * circuit open) and Mojang does not report the name as premium, the lookup fails closed with
 * {@link Status#UNAVAILABLE} instead of silently treating the name as a plain offline name —
 * the same "verification temporarily unavailable" behavior the premium path has today. If
 * Ely.by is unavailable during {@code hasJoined}, the proof falls back to Mojang, which still
 * requires a valid signed session; a pirate has no session at either provider and is rejected.</p>
 */
public final class VoidAuthProviderVerifier implements VoidAuthProfileVerifier {
    public enum Provider { MOJANG, ELYBY }

    private static final long PROVIDER_CACHE_MILLIS = Duration.ofMinutes(5).toMillis();
    private final VoidAuthProfileVerifier mojang;
    private final VoidAuthProfileVerifier elyBy;
    private final Clock clock;
    private final Map<String, CachedProvider> providers = new ConcurrentHashMap<>();

    public VoidAuthProviderVerifier(VoidAuthProfileVerifier mojang, VoidAuthProfileVerifier elyBy, Clock clock) {
        this.mojang = Objects.requireNonNull(mojang, "mojang");
        this.elyBy = Objects.requireNonNull(elyBy, "elyBy");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Builds the verifier for a config file: the plain Mojang verifier when {@code elyby} is
     * disabled or invalid, otherwise the provider-aware composite.
     */
    public static VoidAuthProfileVerifier create(Clock clock, Path configFile) {
        VoidAuthElyByConfig config = VoidAuthElyByConfig.load(configFile);
        VoidAuthProfileVerifier mojang = new VoidAuthMojangDirectVerifier(clock);
        if (!config.enabled()) return mojang;
        return new VoidAuthProviderVerifier(mojang, new VoidAuthElyByVerifier(config, clock), clock);
    }

    @Override public Result lookup(String name) {
        Result ely = elyBy.lookup(name);
        if (ely != null && ely.status() == Status.PREMIUM) {
            remember(name, Provider.ELYBY);
            return ely;
        }
        Result mojangResult = mojang.lookup(name);
        if (mojangResult != null && mojangResult.status() == Status.PREMIUM) {
            remember(name, Provider.MOJANG);
            return mojangResult;
        }
        if (ely != null && ely.status() == Status.OFFLINE) return mojangResult;
        // Ely.by could not answer and Mojang does not know this premium name: fail closed,
        // exactly like the Mojang-only verifier when its own API is unavailable.
        if (mojangResult != null && mojangResult.status() == Status.OFFLINE)
            return new Result(Status.UNAVAILABLE, null, null);
        return mojangResult;
    }

    @Override public Result hasJoined(String name, UUID expectedUuid, String serverIdHash) {
        if (providerOf(name) == Provider.ELYBY) {
            Result result = elyBy.hasJoined(name, expectedUuid, serverIdHash);
            if (result != null && result.status() == Status.UNAVAILABLE)
                // Availability fail-safe: Mojang may still hold a valid signed session for this
                // name; a pirate has none at either provider and stays rejected.
                return mojang.hasJoined(name, expectedUuid, serverIdHash);
            return result;
        }
        // Never call Ely.by for names that are not Ely.by-registered.
        return mojang.hasJoined(name, expectedUuid, serverIdHash);
    }

    /** The provider that produced the last premium lookup for this name (MOJANG when unknown). */
    public Provider providerOf(String name) {
        if (name == null) return Provider.MOJANG;
        CachedProvider cached = providers.get(name.toLowerCase(Locale.ROOT));
        return cached != null && cached.expiresAt > clock.millis() ? cached.provider : Provider.MOJANG;
    }

    /** The account-store identity kind to bind after a successful proof for this name. */
    public String identityKindOf(String name) {
        return providerOf(name) == Provider.ELYBY
                ? VoidAuthAccountStore.KIND_ELYBY
                : VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name();
    }

    private void remember(String name, Provider provider) {
        if (name == null) return;
        providers.put(name.toLowerCase(Locale.ROOT),
                new CachedProvider(provider, clock.millis() + PROVIDER_CACHE_MILLIS));
    }

    private record CachedProvider(Provider provider, long expiresAt) { }
}
