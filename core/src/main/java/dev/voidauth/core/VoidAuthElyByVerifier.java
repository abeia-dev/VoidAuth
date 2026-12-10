package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Verifies Ely.by accounts through Ely.by's own Mojang-compatible endpoints
 * ({@code GET /api/users/profiles/minecraft/{name}} and
 * {@code GET /session/hasJoined?username=...&serverId=...} on the configured base).
 *
 * <p>The wire contract mirrors the Mojang verifier exactly: 204/404 means "no such account /
 * no session", 200 carries {@code {"id": "<32 hex>", "name": "..."}}, and the {@code serverId}
 * hash is the standard signed SHA-1 of server id + shared secret + public key, so clients using
 * authlib-injector or the Ely.by launcher answer the same encryption challenge. Ely.by UUIDs are
 * Ely.by's own (not Mojang's, not offline-derived); they are only ever taken from the API
 * response and compared against the UUID returned by the session proof, never derived locally.</p>
 *
 * <p>Fail-safe semantics are identical to {@link VoidAuthMojangDirectVerifier}: results are
 * cached (premium 5 minutes, offline 30 seconds), three consecutive failures open a 30 second
 * circuit breaker, every request has a connect and a request timeout, response bodies are
 * capped, and any transport or parse problem becomes {@link Status#UNAVAILABLE} so the caller
 * fails closed instead of silently admitting anyone. Call on an async worker.</p>
 */
public final class VoidAuthElyByVerifier implements VoidAuthProfileVerifier {
    private static final long CACHE_MILLIS = Duration.ofMinutes(5).toMillis();
    private final HttpClient client;
    private final Clock clock;
    private final URI profileBase;
    private final URI sessionEndpoint;
    private final Duration requestTimeout;
    private final ObjectMapper json = new ObjectMapper();
    private final Map<String, Cached> cache = new ConcurrentHashMap<>();
    private int consecutiveFailures;
    private long circuitUntil;

    public VoidAuthElyByVerifier(VoidAuthElyByConfig config, Clock clock) {
        this(HttpClient.newBuilder().connectTimeout(config.connectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER).build(),
                config.profileBase(), config.sessionEndpoint(), config.requestTimeout(), clock);
    }

    VoidAuthElyByVerifier(HttpClient client, URI profileBase, URI sessionEndpoint,
            Duration requestTimeout, Clock clock) {
        this.client = client;
        this.profileBase = profileBase;
        this.sessionEndpoint = sessionEndpoint;
        this.requestTimeout = requestTimeout;
        this.clock = clock;
    }

    @Override public Result lookup(String name) {
        if (!validName(name)) return new Result(Status.INVALID, null, null);
        String key = name.toLowerCase(Locale.ROOT);
        Cached previous = cache.get(key);
        if (previous != null && previous.expiresAt > clock.millis()) return previous.result;
        if (circuitOpen()) return unavailable();
        URI uri = profileBase.resolve(URLEncoder.encode(name, StandardCharsets.UTF_8));
        try {
            HttpResponse<String> response = send(uri);
            Result result;
            if (response.statusCode() == 204 || response.statusCode() == 404) {
                result = new Result(Status.OFFLINE, null, name);
            } else if (response.statusCode() == 200) {
                result = parseProfile(response.body(), name, Status.PREMIUM);
            } else {
                markFailure();
                return unavailable();
            }
            if (result.status() == Status.INVALID) {
                markFailure();
                return unavailable();
            }
            markSuccess();
            long ttl = result.status() == Status.OFFLINE ? Duration.ofSeconds(30).toMillis() : CACHE_MILLIS;
            cache.put(key, new Cached(result, clock.millis() + ttl));
            return result;
        } catch (IOException ex) {
            markFailure();
            return unavailable();
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return unavailable();
        }
    }

    @Override public Result hasJoined(String name, UUID expectedUuid, String serverIdHash) {
        if (!validName(name) || expectedUuid == null || serverIdHash == null
                || !serverIdHash.matches("-?[0-9a-f]{1,40}")) return new Result(Status.INVALID, null, null);
        if (circuitOpen()) return unavailable();
        URI uri = URI.create(sessionEndpoint + "?username=" + URLEncoder.encode(name, StandardCharsets.UTF_8)
                + "&serverId=" + URLEncoder.encode(serverIdHash, StandardCharsets.UTF_8));
        try {
            HttpResponse<String> response = send(uri);
            if (response.statusCode() == 204 || response.statusCode() == 404) {
                markSuccess();
                return new Result(Status.INVALID, null, null);
            }
            // Ely.by answers 401 with {"error":"ForbiddenOperationException","errorMessage":"Invalid token."}
            // when the caller has no live session for this server id (the client never called
            // /session/join, the session expired, or the profile does not match the token). That is a
            // definitive negative, exactly like the 204 of the Yggdrasil specification: it must not
            // count as a provider failure, otherwise three rejected logins would open the circuit
            // breaker and take every player offline.
            if (response.statusCode() == 401 || response.statusCode() == 403) {
                markSuccess();
                return new Result(Status.INVALID, null, null);
            }
            if (response.statusCode() != 200) {
                markFailure();
                return unavailable();
            }
            Result profile = parseProfile(response.body(), name, Status.VERIFIED);
            if (profile.status() == Status.INVALID) {
                markFailure();
                return unavailable();
            }
            markSuccess();
            return expectedUuid.equals(profile.uuid()) ? profile : new Result(Status.INVALID, null, null);
        } catch (IOException ex) {
            markFailure();
            return unavailable();
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return unavailable();
        }
    }

    private HttpResponse<String> send(URI uri) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(uri).timeout(requestTimeout)
                .header("Accept", "application/json").GET().build();
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (response.body() != null && response.body().length() > 8192) throw new IOException("Oversized profile response");
        return response;
    }

    Result parseProfile(String body, String expectedName, Status successStatus) {
        try {
            JsonNode root = json.readTree(body);
            if (root == null || !root.isObject()) return new Result(Status.INVALID, null, null);
            String id = root.path("id").asText("");
            String name = root.path("name").asText("");
            if (!id.matches("[0-9a-fA-F]{32}") || !validName(name)
                    || !name.equalsIgnoreCase(expectedName)) return new Result(Status.INVALID, null, null);
            UUID uuid = UUID.fromString(id.replaceFirst(
                    "(?i)([0-9a-f]{8})([0-9a-f]{4})([0-9a-f]{4})([0-9a-f]{4})([0-9a-f]{12})",
                    "$1-$2-$3-$4-$5"));
            return new Result(successStatus, uuid, name);
        } catch (IOException | IllegalArgumentException ex) {
            return new Result(Status.INVALID, null, null);
        }
    }

    private static boolean validName(String name) { return name != null && name.matches("[A-Za-z0-9_]{3,16}"); }
    private static Result unavailable() { return new Result(Status.UNAVAILABLE, null, null); }
    private synchronized boolean circuitOpen() { return clock.millis() < circuitUntil; }
    private synchronized void markSuccess() { consecutiveFailures = 0; circuitUntil = 0; }
    private synchronized void markFailure() {
        if (++consecutiveFailures >= 3) circuitUntil = clock.millis() + Duration.ofSeconds(30).toMillis();
    }
    private record Cached(Result result, long expiresAt) { }
}
