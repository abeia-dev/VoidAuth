package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Mock-HTTP tests for the Ely.by session-proof verifier (loopback stub of authserver.ely.by). */
final class VoidAuthElyByVerifierTest {
    private static final String ELY_ID = "ffc8fdc95824509e8a57c99b940fb996";
    private static final String ELY_UUID = "ffc8fdc9-5824-509e-8a57-c99b940fb996";
    private static final String ELY_PROFILE = "{\"id\":\"" + ELY_ID + "\",\"name\":\"ElyPlayer\"}";

    private HttpServer server;
    private String base;
    private final AtomicInteger profileHits = new AtomicInteger();
    private final AtomicInteger sessionHits = new AtomicInteger();
    private final ConcurrentHashMap<String, String> lastSessionQuery = new ConcurrentHashMap<>();

    @BeforeEach void startStub() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/api/users/profiles/minecraft/", ex -> {
            profileHits.incrementAndGet();
            String name = ex.getRequestURI().getPath()
                    .substring("/api/users/profiles/minecraft/".length());
            switch (name) {
                case "ElyPlayer" -> respond(ex, 200, ELY_PROFILE);
                case "Ghost" -> respond(ex, 204, "");
                case "Missing404" -> respond(ex, 404, "{\"error\":\"Not Found\"}");
                case "Broken" -> respond(ex, 500, "{}");
                case "Slow" -> {
                    try { Thread.sleep(1500); } catch (InterruptedException ignored) { }
                    respond(ex, 200, ELY_PROFILE);
                }
                default -> respond(ex, 204, "");
            }
        });
        server.createContext("/session/hasJoined", ex -> {
            sessionHits.incrementAndGet();
            lastSessionQuery.put("query", ex.getRequestURI().getRawQuery());
            String query = ex.getRequestURI().getRawQuery();
            String username = query == null || !query.contains("username=") ? ""
                    : query.replaceAll(".*username=([^&]*).*", "$1");
            if ("Boom".equals(username)) respond(ex, 500, "{}");
            else if ("Tokenless".equals(username)) respond(ex, 401,
                    "{\"error\":\"ForbiddenOperationException\",\"errorMessage\":\"Invalid token.\"}");
            else if ("Forbidden".equals(username)) respond(ex, 403,
                    "{\"error\":\"ForbiddenOperationException\",\"errorMessage\":\"Invalid token.\"}");
            else if ("ElyPlayer".equals(username) && query != null && query.contains("serverId="))
                respond(ex, 200, ELY_PROFILE);
            else respond(ex, 204, "");
        });
        server.start();
        base = "http://localhost:" + server.getAddress().getPort();
    }

    @AfterEach void stopStub() {
        if (server != null) server.stop(0);
    }

    private VoidAuthElyByVerifier verifier() {
        return verifier(Duration.ofSeconds(5));
    }

    private VoidAuthElyByVerifier verifier(Duration requestTimeout) {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
                .followRedirects(HttpClient.Redirect.NEVER).build();
        return new VoidAuthElyByVerifier(client, URI.create(base + "/api/users/profiles/minecraft/"),
                URI.create(base + "/session/hasJoined"), requestTimeout, Clock.systemUTC());
    }

    private static void respond(HttpExchange ex, int status, String body) throws java.io.IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, status == 204 ? -1 : bytes.length);
        if (status != 204) {
            try (var out = ex.getResponseBody()) { out.write(bytes); }
        }
        ex.close();
    }

    @Test void lookupReturnsPremiumUuidFromElyBy() {
        var result = verifier().lookup("ElyPlayer");
        assertEquals(VoidAuthProfileVerifier.Status.PREMIUM, result.status());
        assertEquals(ELY_UUID, result.uuid().toString());
        assertEquals("ElyPlayer", result.name());
    }

    @Test void lookupTreats204And404AsOffline() {
        var v = verifier();
        assertEquals(VoidAuthProfileVerifier.Status.OFFLINE, v.lookup("Ghost").status());
        assertEquals(VoidAuthProfileVerifier.Status.OFFLINE, v.lookup("Missing404").status());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID, v.lookup("bad name!").status());
    }

    @Test void lookupCachesResults() {
        var v = verifier();
        assertEquals(VoidAuthProfileVerifier.Status.PREMIUM, v.lookup("ElyPlayer").status());
        assertEquals(VoidAuthProfileVerifier.Status.PREMIUM, v.lookup("elyplayer").status());
        assertEquals(1, profileHits.get());
        assertEquals(VoidAuthProfileVerifier.Status.OFFLINE, v.lookup("Ghost").status());
        assertEquals(VoidAuthProfileVerifier.Status.OFFLINE, v.lookup("Ghost").status());
        assertEquals(2, profileHits.get());
    }

    @Test void serverErrorsAreUnavailableAndOpenTheCircuitBreaker() {
        var v = verifier();
        assertEquals(VoidAuthProfileVerifier.Status.UNAVAILABLE, v.lookup("Broken").status());
        assertEquals(VoidAuthProfileVerifier.Status.UNAVAILABLE, v.lookup("Broken").status());
        assertEquals(VoidAuthProfileVerifier.Status.UNAVAILABLE, v.lookup("Broken").status());
        int hitsAfterThreeFailures = profileHits.get();
        // Circuit is open: no further HTTP call is made, the answer stays UNAVAILABLE (fail closed).
        assertEquals(VoidAuthProfileVerifier.Status.UNAVAILABLE, v.lookup("ElyPlayer").status());
        assertEquals(hitsAfterThreeFailures, profileHits.get());
    }

    @Test void requestTimeoutIsFailClosed() {
        var v = verifier(Duration.ofMillis(200));
        assertEquals(VoidAuthProfileVerifier.Status.UNAVAILABLE, v.lookup("Slow").status());
    }

    @Test void hasJoinedVerifiesTheSessionProofAgainstTheExpectedUuid() {
        var v = verifier();
        UUID expected = UUID.fromString(ELY_UUID);
        var ok = v.hasJoined("ElyPlayer", expected, "-1b988b0a2e5112da1d9a92c57184716e20b82820");
        assertEquals(VoidAuthProfileVerifier.Status.VERIFIED, ok.status());
        assertEquals(expected, ok.uuid());
        assertTrue(lastSessionQuery.get("query").contains("serverId=-1b988b0a2e5112da1d9a92c57184716e20b82820"));
        // A proof for a different UUID (pirate replaying someone else's hash) is rejected.
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                v.hasJoined("ElyPlayer", UUID.randomUUID(), "abc123").status());
        // No session at Ely.by (offline client never called /session/join): 204 -> INVALID.
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                v.hasJoined("Pirate", expected, "abc123").status());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID, v.hasJoined("ElyPlayer", null, "abc123").status());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID, v.hasJoined("ElyPlayer", expected, "not-a-hash!").status());
    }

    @Test void hasJoinedServerErrorIsUnavailableNotVerified() {
        var v = verifier();
        // A 5xx from the session server must never become a proof: fail closed as UNAVAILABLE.
        assertEquals(VoidAuthProfileVerifier.Status.UNAVAILABLE,
                v.hasJoined("Boom", UUID.fromString(ELY_UUID), "deadbeef").status());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                v.hasJoined("Nobody", UUID.randomUUID(), "deadbeef").status());
    }

    /**
     * Ely.by answers 401 with {@code ForbiddenOperationException "Invalid token."} when the caller
     * has no live session for that server id. That is a definitive negative (the same meaning as
     * the 204 of the Yggdrasil specification), not a provider failure: counting it as a failure
     * opened the circuit breaker after three rejected logins and took every player offline.
     */
    @Test void hasJoinedInvalidTokenIsRejectedButDoesNotOpenTheCircuitBreaker() {
        var v = verifier();
        UUID expected = UUID.fromString(ELY_UUID);
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                v.hasJoined("Tokenless", expected, "deadbeef").status());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                v.hasJoined("Forbidden", expected, "deadbeef").status());
        // The provider is still reachable: a real Ely.by account still proves its session.
        assertEquals(VoidAuthProfileVerifier.Status.VERIFIED,
                v.hasJoined("ElyPlayer", expected, "-1b988b0a2e5112da1d9a92c57184716e20b82820").status());
        // And the profile lookup was not poisoned either.
        assertEquals(VoidAuthProfileVerifier.Status.PREMIUM, v.lookup("ElyPlayer").status());
    }

    @Test void parsesOnlyExpectedProfile() {
        var v = verifier();
        var accepted = v.parseProfile(ELY_PROFILE, "elyplayer", VoidAuthProfileVerifier.Status.PREMIUM);
        assertEquals(VoidAuthProfileVerifier.Status.PREMIUM, accepted.status());
        assertEquals(ELY_UUID, accepted.uuid().toString());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                v.parseProfile(ELY_PROFILE, "Other", VoidAuthProfileVerifier.Status.PREMIUM).status());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                v.parseProfile("{\"id\":\"bad\",\"name\":\"ElyPlayer\"}", "ElyPlayer",
                        VoidAuthProfileVerifier.Status.PREMIUM).status());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                v.parseProfile("not json", "ElyPlayer", VoidAuthProfileVerifier.Status.VERIFIED).status());
    }
}
