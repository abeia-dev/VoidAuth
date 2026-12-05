package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.voidauth.core.VoidAuthUpdateChecker.CheckResult;
import dev.voidauth.core.VoidAuthUpdateChecker.DownloadException;
import dev.voidauth.core.VoidAuthUpdateChecker.Module;
import dev.voidauth.core.VoidAuthUpdateChecker.UpdateInfo;
import dev.voidauth.core.VoidAuthUpdateChecker.UpdateStatus;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthUpdateCheckerTest {
    @TempDir Path directory;

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final byte[] JAR_BYTES = "fake-voidauth-jar-bytes-0123456789".getBytes(StandardCharsets.UTF_8);

    private HttpServer server;
    private final AtomicInteger apiHits = new AtomicInteger();
    private String base;
    private String jarSha;

    @BeforeEach void startServer() throws Exception {
        jarSha = sha256Hex(JAR_BYTES);
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.createContext("/api/releases/latest", ex -> {
            apiHits.incrementAndGet();
            respond(ex, 200, releaseJson("v0.1.2", asset("VoidAuth-0.1.2.jar", "/download/bukkit"),
                    asset("VoidAuthFabric-0.1.2.jar", "/download/fabric"),
                    asset("VoidAuthVelocity-0.1.2.jar", "/download/velocity"),
                    asset("release-notes.txt", "/download/notes")),
                    "application/json");
        });
        server.createContext("/api/up-to-date", ex -> {
            apiHits.incrementAndGet();
            respond(ex, 200, releaseJson("v0.1.1", asset("VoidAuth-0.1.1.jar", "/download/old")),
                    "application/json");
        });
        server.createContext("/api/older", ex -> {
            apiHits.incrementAndGet();
            respond(ex, 200, releaseJson("v0.1.0", asset("VoidAuth-0.1.0.jar", "/download/older")),
                    "application/json");
        });
        server.createContext("/api/invalid", ex -> {
            apiHits.incrementAndGet();
            respond(ex, 200, "this is not json", "application/json");
        });
        server.createContext("/api/rate-limited", ex -> {
            apiHits.incrementAndGet();
            respond(ex, 403, "{\"message\":\"API rate limit exceeded\"}", "application/json");
        });
        server.createContext("/api/too-many", ex -> {
            apiHits.incrementAndGet();
            respond(ex, 429, "{}", "application/json");
        });
        server.createContext("/api/no-bukkit-asset", ex -> {
            apiHits.incrementAndGet();
            respond(ex, 200, releaseJson("v0.2.0", asset("VoidAuthFabric-0.2.0.jar", "/download/fabric")),
                    "application/json");
        });
        server.createContext("/api/slow", ex -> {
            apiHits.incrementAndGet();
            try { Thread.sleep(3000); } catch (InterruptedException ignored) { }
            respond(ex, 200, "{}", "application/json");
        });
        server.createContext("/download/bukkit", ex -> respond(ex, 200, JAR_BYTES, "application/octet-stream"));
        server.createContext("/download/fabric", ex -> respond(ex, 200, JAR_BYTES, "application/octet-stream"));
        server.createContext("/download/velocity", ex -> respond(ex, 200, JAR_BYTES, "application/octet-stream"));
        server.createContext("/download/notes", ex -> respond(ex, 200, "notes".getBytes(StandardCharsets.UTF_8), "text/plain"));
        server.createContext("/redirect/bukkit", ex -> {
            ex.getResponseHeaders().add("Location", base + "/download/bukkit");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/redirect/evil", ex -> {
            ex.getResponseHeaders().add("Location", "https://evil.example.com/steal.jar");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.start();
        base = "http://localhost:" + server.getAddress().getPort();
    }

    @AfterEach void stopServer() {
        if (server != null) server.stop(0);
    }

    private VoidAuthUpdateChecker checker(String apiPath) {
        // 1s request timeout: generous for a localhost stub even on a loaded machine, yet still
        // below the 3s sleep of the /api/slow endpoint used by timeoutIsFailSafe().
        return new VoidAuthUpdateChecker(base + apiPath, Duration.ofSeconds(2),
                Duration.ofSeconds(1), Duration.ofHours(1), System.getLogger("test"),
                Clock.systemUTC(), url -> {
                    try {
                        String host = java.net.URI.create(url).getHost();
                        return "localhost".equals(host) || "127.0.0.1".equals(host);
                    } catch (Exception ex) {
                        return false;
                    }
                });
    }

    private static void respond(HttpExchange ex, int code, String body, String contentType) throws IOException {
        respond(ex, code, body.getBytes(StandardCharsets.UTF_8), contentType);
    }

    private static void respond(HttpExchange ex, int code, byte[] body, String contentType) throws IOException {
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.sendResponseHeaders(code, body.length);
        try (var out = ex.getResponseBody()) {
            out.write(body);
        }
    }

    private String asset(String name, String path) {
        ObjectNode asset = JSON.createObjectNode();
        asset.put("name", name);
        asset.put("browser_download_url", base + path);
        asset.put("size", JAR_BYTES.length);
        asset.put("digest", "sha256:" + jarSha);
        return asset.toString();
    }

    private String releaseJson(String tag, String... assetsJson) throws IOException {
        ObjectNode root = JSON.createObjectNode();
        root.put("tag_name", tag);
        root.put("html_url", "https://github.com/abeia-dev/VoidAuth/releases/tag/" + tag);
        ArrayNode array = root.putArray("assets");
        for (String asset : assetsJson) array.add(JSON.readTree(asset));
        return root.toString();
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    // ---- check classification ----

    @Test void updateAvailableWithCorrectAsset() {
        CheckResult result = checker("/api/releases/latest").checkNow("0.1.1", Module.BUKKIT);
        assertEquals(UpdateStatus.UPDATE_AVAILABLE, result.status());
        assertTrue(result.updateAvailable());
        UpdateInfo info = result.info();
        assertEquals("0.1.2", info.version());
        assertEquals("VoidAuth-0.1.2.jar", info.assetName());
        assertEquals("https://github.com/abeia-dev/VoidAuth/releases/tag/v0.1.2", info.releaseUrl());
        assertEquals(base + "/download/bukkit", info.downloadUrl());
        assertEquals(JAR_BYTES.length, info.size());
        assertEquals(jarSha, info.sha256());
    }

    @Test void selectsAssetPerModuleAndIgnoresOthers() {
        var checker = checker("/api/releases/latest");
        assertEquals("VoidAuthFabric-0.1.2.jar",
                checker.checkNow("0.1.1", Module.FABRIC).info().assetName());
        assertEquals("VoidAuthVelocity-0.1.2.jar",
                checker.checkNow("0.1.1", Module.VELOCITY).info().assetName());
        assertEquals("VoidAuth-0.1.2.jar",
                checker.checkNow("0.1.1", Module.BUKKIT).info().assetName());
    }

    @Test void alreadyUpToDate() {
        var checker = checker("/api/up-to-date");
        assertEquals(UpdateStatus.UP_TO_DATE, checker.checkNow("0.1.1", Module.BUKKIT).status());
        assertEquals(UpdateStatus.UP_TO_DATE, checker("/api/older").checkNow("0.1.1", Module.BUKKIT).status());
    }

    @Test void invalidJsonIsFailSafe() {
        CheckResult result = checker("/api/invalid").checkNow("0.1.1", Module.BUKKIT);
        assertEquals(UpdateStatus.CHECK_FAILED, result.status());
        assertFalse(result.updateAvailable());
        assertNotNull(result.detail());
    }

    @Test void rateLimit403IsTreatedAsNoCheckNow() {
        CheckResult result = checker("/api/rate-limited").checkNow("0.1.1", Module.BUKKIT);
        assertEquals(UpdateStatus.CHECK_FAILED, result.status());
        assertTrue(result.detail().toLowerCase().contains("rate limit"));
    }

    @Test void rateLimit429IsTreatedAsNoCheckNow() {
        CheckResult result = checker("/api/too-many").checkNow("0.1.1", Module.BUKKIT);
        assertEquals(UpdateStatus.CHECK_FAILED, result.status());
        assertTrue(result.detail().toLowerCase().contains("rate limit"));
    }

    @Test void networkErrorIsFailSafe() {
        var checker = new VoidAuthUpdateChecker("http://localhost:1/never", Duration.ofMillis(300),
                Duration.ofMillis(300), Duration.ofHours(1), System.getLogger("test"),
                Clock.systemUTC(), url -> true);
        CheckResult result = checker.checkNow("0.1.1", Module.BUKKIT);
        assertEquals(UpdateStatus.CHECK_FAILED, result.status());
        assertFalse(result.updateAvailable());
    }

    @Test void timeoutIsFailSafe() {
        CheckResult result = checker("/api/slow").checkNow("0.1.1", Module.BUKKIT);
        assertEquals(UpdateStatus.CHECK_FAILED, result.status());
    }

    @Test void missingModuleAssetIsFailSafe() {
        CheckResult result = checker("/api/no-bukkit-asset").checkNow("0.1.1", Module.BUKKIT);
        assertEquals(UpdateStatus.CHECK_FAILED, result.status());
        assertTrue(result.detail().contains("VoidAuth-0.2.0.jar"));
    }

    @Test void cacheTtlAvoidsRepeatedApiCalls() {
        var checker = checker("/api/releases/latest");
        checker.check("0.1.1", Module.BUKKIT);
        checker.check("0.1.1", Module.BUKKIT);
        assertEquals(1, apiHits.get());
        checker.checkNow("0.1.1", Module.BUKKIT); // force bypasses the cache
        assertEquals(2, apiHits.get());
    }

    // ---- download + verification ----

    private UpdateInfo bukkitInfo(String downloadPath) {
        CheckResult result = checker("/api/releases/latest").checkNow("0.1.1", Module.BUKKIT);
        if (result.info() == null) {
            throw new AssertionError("checkNow failed: status=" + result.status()
                    + " detail=" + result.detail());
        }
        UpdateInfo info = result.info();
        return new UpdateInfo(info.version(), info.releaseUrl(), info.assetName(),
                base + downloadPath, info.size(), info.sha256());
    }

    @Test void downloadVerifiesSha256AndSize() throws Exception {
        var checker = checker("/api/releases/latest");
        Path target = checker.download(bukkitInfo("/download/bukkit"), directory);
        assertEquals(directory.resolve("VoidAuth-0.1.2.jar"), target);
        assertArrayEquals(JAR_BYTES, Files.readAllBytes(target));
        assertFalse(Files.exists(directory.resolve("VoidAuth-0.1.2.jar.part")));
    }

    @Test void downloadFollowsRedirectToAllowedHost() throws Exception {
        var checker = checker("/api/releases/latest");
        Path target = checker.download(bukkitInfo("/redirect/bukkit"), directory);
        assertArrayEquals(JAR_BYTES, Files.readAllBytes(target));
    }

    @Test void digestMismatchIsRefused() throws Exception {
        var checker = checker("/api/releases/latest");
        UpdateInfo info = bukkitInfo("/download/bukkit");
        String wrongSha = sha256Hex("tampered".getBytes(StandardCharsets.UTF_8));
        UpdateInfo tampered = new UpdateInfo(info.version(), info.releaseUrl(), info.assetName(),
                info.downloadUrl(), info.size(), wrongSha);
        assertThrows(DownloadException.class, () -> checker.download(tampered, directory));
        assertFalse(Files.exists(directory.resolve("VoidAuth-0.1.2.jar")));
        assertFalse(Files.exists(directory.resolve("VoidAuth-0.1.2.jar.part")));
    }

    @Test void sizeMismatchIsRefused() throws Exception {
        var checker = checker("/api/releases/latest");
        UpdateInfo info = bukkitInfo("/download/bukkit");
        UpdateInfo wrongSize = new UpdateInfo(info.version(), info.releaseUrl(), info.assetName(),
                info.downloadUrl(), info.size() + 7, info.sha256());
        assertThrows(DownloadException.class, () -> checker.download(wrongSize, directory));
        assertFalse(Files.exists(directory.resolve("VoidAuth-0.1.2.jar")));
    }

    @Test void missingDigestIsRefused() throws Exception {
        var checker = checker("/api/releases/latest");
        UpdateInfo info = bukkitInfo("/download/bukkit");
        UpdateInfo noDigest = new UpdateInfo(info.version(), info.releaseUrl(), info.assetName(),
                info.downloadUrl(), info.size(), null);
        assertThrows(DownloadException.class, () -> checker.download(noDigest, directory));
        assertFalse(Files.exists(directory.resolve("VoidAuth-0.1.2.jar")));
    }

    @Test void redirectToDisallowedHostIsRefused() throws Exception {
        var checker = checker("/api/releases/latest");
        assertThrows(DownloadException.class, () -> checker.download(bukkitInfo("/redirect/evil"), directory));
        assertFalse(Files.exists(directory.resolve("VoidAuth-0.1.2.jar")));
        assertFalse(Files.exists(directory.resolve("VoidAuth-0.1.2.jar.part")));
    }

    @Test void existingFileIsNeverOverwritten() throws Exception {
        var checker = checker("/api/releases/latest");
        Path existing = directory.resolve("VoidAuth-0.1.2.jar");
        Files.writeString(existing, "keep-me");
        assertThrows(DownloadException.class, () -> checker.download(bukkitInfo("/download/bukkit"), directory));
        assertEquals("keep-me", Files.readString(existing));
    }

    // ---- URL policy ----

    @Test void productionUrlPolicyOnlyTrustsGithubOverHttps() {
        assertTrue(VoidAuthUpdateChecker.isAllowedUrl(
                "https://api.github.com/repos/abeia-dev/VoidAuth/releases/latest"));
        assertTrue(VoidAuthUpdateChecker.isAllowedUrl("https://github.com/abeia-dev/VoidAuth/releases/download/v0.1.2/VoidAuth-0.1.2.jar"));
        assertTrue(VoidAuthUpdateChecker.isAllowedUrl("https://objects.githubusercontent.com/x/y"));
        assertTrue(VoidAuthUpdateChecker.isAllowedUrl("https://release-assets.githubusercontent.com/x/y"));
        assertFalse(VoidAuthUpdateChecker.isAllowedUrl("http://api.github.com/repos/x"));
        assertFalse(VoidAuthUpdateChecker.isAllowedUrl("https://evil.example.com/api"));
        assertFalse(VoidAuthUpdateChecker.isAllowedUrl("https://api.github.com.evil.com/"));
        assertFalse(VoidAuthUpdateChecker.isAllowedUrl("not a url"));
    }

    @Test void disallowedApiHostIsFailSafe() {
        var checker = new VoidAuthUpdateChecker("https://evil.example.com/latest",
                Duration.ofSeconds(1), Duration.ofSeconds(1), Duration.ofHours(1),
                System.getLogger("test"), Clock.systemUTC(), VoidAuthUpdateChecker::isAllowedUrl);
        CheckResult result = checker.checkNow("0.1.1", Module.BUKKIT);
        assertEquals(UpdateStatus.CHECK_FAILED, result.status());
        assertTrue(result.detail().contains("not allowed"));
    }
}
