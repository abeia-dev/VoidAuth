package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import dev.voidauth.core.VoidAuthProfileVerifier.Result;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Routing and fail-safe tests for the Mojang/Ely.by composite verifier. */
final class VoidAuthProviderVerifierTest {
    @TempDir Path directory;

    private static final UUID ELY_UUID = UUID.fromString("ffc8fdc9-5824-509e-8a57-c99b940fb996");
    private static final UUID MOJANG_UUID = UUID.fromString("069a79f4-44e9-4726-a5be-fca90e38aaf5");

    /** Scriptable stub verifier that counts calls, standing in for one provider. */
    private static final class Stub implements VoidAuthProfileVerifier {
        final AtomicInteger lookups = new AtomicInteger();
        final AtomicInteger joins = new AtomicInteger();
        volatile Result lookupResult;
        volatile Result joinResult;
        Stub(Result lookupResult, Result joinResult) {
            this.lookupResult = lookupResult;
            this.joinResult = joinResult;
        }
        @Override public Result lookup(String name) { lookups.incrementAndGet(); return lookupResult; }
        @Override public Result hasJoined(String name, UUID expectedUuid, String serverIdHash) {
            joins.incrementAndGet();
            return joinResult;
        }
    }

    private static Result status(VoidAuthProfileVerifier.Status status, UUID uuid, String name) {
        return new Result(status, uuid, name);
    }

    private static VoidAuthProviderVerifier composite(Stub mojang, Stub ely) {
        return new VoidAuthProviderVerifier(mojang, ely, Clock.systemUTC());
    }

    @Test void disabledElybyReturnsThePlainMojangVerifier() throws Exception {
        Path config = directory.resolve("config.yml");
        Files.writeString(config, "language: en\n", StandardCharsets.UTF_8);
        var created = VoidAuthProviderVerifier.create(Clock.systemUTC(), config);
        assertInstanceOf(VoidAuthMojangDirectVerifier.class, created);
        assertFalse(created instanceof VoidAuthProviderVerifier);
        Files.writeString(config, "elyby:\n  habilitado: false\n", StandardCharsets.UTF_8);
        assertInstanceOf(VoidAuthMojangDirectVerifier.class, VoidAuthProviderVerifier.create(Clock.systemUTC(), config));
        // Insecure base URL (plain http on a public host) disables Ely.by instead of calling it.
        Files.writeString(config, "elyby:\n  habilitado: true\n  url-base: http://evil.example.com\n",
                StandardCharsets.UTF_8);
        assertInstanceOf(VoidAuthMojangDirectVerifier.class, VoidAuthProviderVerifier.create(Clock.systemUTC(), config));
    }

    @Test void elyPremiumNameIsProvenOnlyAgainstElyBy() {
        var mojang = new Stub(status(VoidAuthProfileVerifier.Status.OFFLINE, null, null),
                status(VoidAuthProfileVerifier.Status.VERIFIED, MOJANG_UUID, "ElyNick"));
        var ely = new Stub(status(VoidAuthProfileVerifier.Status.PREMIUM, ELY_UUID, "ElyNick"),
                status(VoidAuthProfileVerifier.Status.VERIFIED, ELY_UUID, "ElyNick"));
        var composite = composite(mojang, ely);

        var lookup = composite.lookup("ElyNick");
        assertEquals(VoidAuthProfileVerifier.Status.PREMIUM, lookup.status());
        assertEquals(ELY_UUID, lookup.uuid());
        assertEquals(VoidAuthProviderVerifier.Provider.ELYBY, composite.providerOf("ElyNick"));
        assertEquals(VoidAuthAccountStore.KIND_ELYBY, composite.identityKindOf("ElyNick"));

        var proof = composite.hasJoined("ElyNick", ELY_UUID, "abc123");
        assertEquals(VoidAuthProfileVerifier.Status.VERIFIED, proof.status());
        assertEquals(1, ely.joins.get());
        assertEquals(0, mojang.joins.get()); // never call Mojang's session server for an Ely.by name
    }

    @Test void piratePickingAnElyNameFailsTheProof() {
        var mojang = new Stub(status(VoidAuthProfileVerifier.Status.OFFLINE, null, null),
                status(VoidAuthProfileVerifier.Status.INVALID, null, null));
        var ely = new Stub(status(VoidAuthProfileVerifier.Status.PREMIUM, ELY_UUID, "ElyNick"),
                status(VoidAuthProfileVerifier.Status.INVALID, null, null)); // 204: no Ely.by session
        var composite = composite(mojang, ely);
        composite.lookup("ElyNick");
        var proof = composite.hasJoined("ElyNick", ELY_UUID, "abc123");
        assertEquals(VoidAuthProfileVerifier.Status.INVALID, proof.status());
        assertEquals(1, ely.joins.get());
        assertEquals(0, mojang.joins.get());
    }

    @Test void nonElyNameFallsThroughToMojangAndNeverTouchesElySessionServer() {
        var mojang = new Stub(status(VoidAuthProfileVerifier.Status.PREMIUM, MOJANG_UUID, "Notch"),
                status(VoidAuthProfileVerifier.Status.VERIFIED, MOJANG_UUID, "Notch"));
        var ely = new Stub(status(VoidAuthProfileVerifier.Status.OFFLINE, null, "Notch"),
                status(VoidAuthProfileVerifier.Status.VERIFIED, ELY_UUID, "Notch"));
        var composite = composite(mojang, ely);
        var lookup = composite.lookup("Notch");
        assertEquals(MOJANG_UUID, lookup.uuid());
        assertEquals(VoidAuthProviderVerifier.Provider.MOJANG, composite.providerOf("Notch"));
        assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name(), composite.identityKindOf("Notch"));
        composite.hasJoined("Notch", MOJANG_UUID, "abc123");
        assertEquals(1, mojang.joins.get());
        assertEquals(0, ely.joins.get()); // never call Ely.by for a non-Ely.by-registered nick
    }

    @Test void plainOfflineNameKeepsThePasswordFlow() {
        var mojang = new Stub(status(VoidAuthProfileVerifier.Status.OFFLINE, null, "Pirate"),
                status(VoidAuthProfileVerifier.Status.INVALID, null, null));
        var ely = new Stub(status(VoidAuthProfileVerifier.Status.OFFLINE, null, "Pirate"),
                status(VoidAuthProfileVerifier.Status.INVALID, null, null));
        var composite = composite(mojang, ely);
        assertEquals(VoidAuthProfileVerifier.Status.OFFLINE, composite.lookup("Pirate").status());
        // Unknown provider defaults to Mojang for the proof.
        composite.hasJoined("Pirate", UUID.randomUUID(), "abc123");
        assertEquals(1, mojang.joins.get());
        assertEquals(0, ely.joins.get());
    }

    @Test void elyOutageFailsClosedUnlessMojangKnowsTheName() {
        var offlineMojang = new Stub(status(VoidAuthProfileVerifier.Status.OFFLINE, null, null),
                status(VoidAuthProfileVerifier.Status.INVALID, null, null));
        var downEly = new Stub(status(VoidAuthProfileVerifier.Status.UNAVAILABLE, null, null),
                status(VoidAuthProfileVerifier.Status.UNAVAILABLE, null, null));
        var composite = composite(offlineMojang, downEly);
        // Ely.by down + name not a Mojang premium name: fail closed like the Mojang-only verifier.
        assertEquals(VoidAuthProfileVerifier.Status.UNAVAILABLE, composite.lookup("SomeNick").status());

        var premiumMojang = new Stub(status(VoidAuthProfileVerifier.Status.PREMIUM, MOJANG_UUID, "Notch"),
                status(VoidAuthProfileVerifier.Status.VERIFIED, MOJANG_UUID, "Notch"));
        var composite2 = composite(premiumMojang, downEly);
        // Ely.by down but the name is Mojang-premium: the Mojang flow is unaffected.
        var lookup = composite2.lookup("Notch");
        assertEquals(VoidAuthProfileVerifier.Status.PREMIUM, lookup.status());
        assertEquals(MOJANG_UUID, lookup.uuid());
        assertEquals(VoidAuthProfileVerifier.Status.VERIFIED,
                composite2.hasJoined("Notch", MOJANG_UUID, "abc123").status());
        assertEquals(0, downEly.joins.get());

        var downMojang = new Stub(status(VoidAuthProfileVerifier.Status.UNAVAILABLE, null, null),
                status(VoidAuthProfileVerifier.Status.UNAVAILABLE, null, null));
        var offlineEly = new Stub(status(VoidAuthProfileVerifier.Status.OFFLINE, null, null), null);
        assertEquals(VoidAuthProfileVerifier.Status.UNAVAILABLE,
                composite(downMojang, offlineEly).lookup("SomeNick").status());
    }

    @Test void elyOutageDuringProofFallsBackToMojangButStillRequiresProof() {
        var mojang = new Stub(status(VoidAuthProfileVerifier.Status.PREMIUM, MOJANG_UUID, "Dual"),
                status(VoidAuthProfileVerifier.Status.VERIFIED, MOJANG_UUID, "Dual"));
        var ely = new Stub(status(VoidAuthProfileVerifier.Status.PREMIUM, ELY_UUID, "Dual"),
                status(VoidAuthProfileVerifier.Status.UNAVAILABLE, null, null));
        var composite = composite(mojang, ely);
        composite.lookup("Dual"); // Ely.by answered premium first
        assertEquals(VoidAuthProfileVerifier.Status.VERIFIED,
                composite.hasJoined("Dual", ELY_UUID, "abc123").status());
        assertEquals(1, ely.joins.get());
        assertEquals(1, mojang.joins.get()); // availability fail-safe used Mojang, proof still required
    }

    @Test void mojangSessionWinsWhenTheNameAlsoExistsOnElyBy() {
        // Same nickname registered at BOTH providers. Lookup hits Ely.by first, but the
        // client presented a Mojang session: Ely.by hasJoined rejects it, and the proof
        // must fall through to Mojang instead of condemning the player as "Ely.by".
        var mojang = new Stub(status(VoidAuthProfileVerifier.Status.PREMIUM, MOJANG_UUID, "Dual"),
                status(VoidAuthProfileVerifier.Status.VERIFIED, MOJANG_UUID, "Dual"));
        var ely = new Stub(status(VoidAuthProfileVerifier.Status.PREMIUM, ELY_UUID, "Dual"),
                status(VoidAuthProfileVerifier.Status.INVALID, null, null)); // no Ely.by session
        var composite = composite(mojang, ely);
        assertEquals(ELY_UUID, composite.lookup("Dual").uuid()); // Ely.by answers lookup first
        var proof = composite.hasJoined("Dual", ELY_UUID, "abc123");
        assertEquals(VoidAuthProfileVerifier.Status.VERIFIED, proof.status());
        assertEquals(MOJANG_UUID, proof.uuid());
        assertEquals(1, ely.joins.get());
        assertEquals(1, mojang.joins.get());
        // The binding identity follows the provider that actually proved the session.
        assertEquals(VoidAuthProviderVerifier.Provider.MOJANG, composite.providerOf("Dual"));
        assertEquals(VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name(), composite.identityKindOf("Dual"));
    }
}
