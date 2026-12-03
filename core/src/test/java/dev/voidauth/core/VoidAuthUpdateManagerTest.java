package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.voidauth.core.VoidAuthUpdateChecker.CheckResult;
import dev.voidauth.core.VoidAuthUpdateChecker.Module;
import dev.voidauth.core.VoidAuthUpdateChecker.UpdateStatus;
import dev.voidauth.core.VoidAuthUpdateManager.CommandResult;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.ResourceBundle;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Command-state and authorization-policy tests for {@link VoidAuthUpdateManager}. */
final class VoidAuthUpdateManagerTest {
    @TempDir Path directory;

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final byte[] JAR_BYTES = "manager-fake-jar".getBytes(StandardCharsets.UTF_8);
    private static final Clock FIXED = Clock.systemUTC();

    private HttpServer server;
    private String base;
    private String jarSha;
    private Path dataFolder;
    private Path targetFolder;
    private Path currentJar;
    private RecordingLogger logger;
    private VoidAuthUpdateConfig.Holder configHolder;

    /** Minimal System.Logger that records messages for assertions. */
    private static final class RecordingLogger implements System.Logger {
        final List<String> messages = new CopyOnWriteArrayList<>();
        @Override public String getName() { return "test"; }
        @Override public boolean isLoggable(Level level) { return true; }
        @Override public void log(Level level, ResourceBundle bundle, String msg, Throwable thrown) {
            messages.add(level.getName() + ": " + msg);
        }
        @Override public void log(Level level, ResourceBundle bundle, String format, Object... params) {
            messages.add(level.getName() + ": " + format);
        }
        boolean has(String fragment) {
            return messages.stream().anyMatch(m -> m.contains(fragment));
        }
    }

    @BeforeEach void setUp() throws Exception {
        jarSha = sha256Hex(JAR_BYTES);
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.createContext("/api/latest", ex -> respond(ex, 200, releaseJson("v0.1.2",
                asset("VoidAuth-0.1.2.jar", "/download/bukkit"),
                asset("VoidAuthFabric-0.1.2.jar", "/download/bukkit")), "application/json"));
        server.createContext("/api/current", ex -> respond(ex, 200, releaseJson("v0.1.1",
                asset("VoidAuth-0.1.1.jar", "/download/old")), "application/json"));
        server.createContext("/download/bukkit", ex -> respond(ex, 200, JAR_BYTES, "application/octet-stream"));
        server.start();
        base = "http://localhost:" + server.getAddress().getPort();
        dataFolder = directory.resolve("data");
        targetFolder = directory.resolve("plugins");
        Files.createDirectories(dataFolder);
        Files.createDirectories(targetFolder);
        currentJar = targetFolder.resolve("VoidAuth-0.1.1.jar");
        Files.writeString(currentJar, "running-jar");
        logger = new RecordingLogger();
        configHolder = new VoidAuthUpdateConfig.Holder();
    }

    @AfterEach void tearDown() {
        if (server != null) server.stop(0);
    }

    private VoidAuthUpdateManager manager(String apiPath, Module module, Path current) {
        var checker = new VoidAuthUpdateChecker(base + apiPath, Duration.ofSeconds(2),
                Duration.ofSeconds(2), Duration.ofHours(1), logger, Clock.systemUTC(), url -> {
                    try {
                        String host = java.net.URI.create(url).getHost();
                        return "localhost".equals(host) || "127.0.0.1".equals(host);
                    } catch (Exception ex) {
                        return false;
                    }
                });
        return new VoidAuthUpdateManager(checker, configHolder, dataFolder, targetFolder, current,
                module, "0.1.1", logger, FIXED);
    }

    private static void respond(HttpExchange ex, int code, String body, String contentType) throws IOException {
        respond(ex, code, body.getBytes(StandardCharsets.UTF_8), contentType);
    }

    private static void respond(HttpExchange ex, int code, byte[] body, String contentType) throws IOException {
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.sendResponseHeaders(code, body.length);
        try (var out = ex.getResponseBody()) { out.write(body); }
    }

    private String asset(String name, String path) throws IOException {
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
        for (String a : assetsJson) array.add(JSON.readTree(a));
        return root.toString();
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    // ---- status command ----

    @Test void statusReportsInstalledAndAvailableVersions() {
        CommandResult result = manager("/api/latest", Module.BUKKIT, currentJar).status();
        assertTrue(result.success());
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("Installed version: 0.1.1")));
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("0.1.2")
                && l.contains("https://github.com/abeia-dev/VoidAuth/releases/tag/v0.1.2")));
    }

    @Test void statusReportsUpToDate() {
        CommandResult result = manager("/api/current", Module.BUKKIT, currentJar).status();
        assertTrue(result.success());
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("up to date")));
    }

    // ---- download command ----

    @Test void downloadStoresVerifiedJarNextToCurrentOne() {
        CommandResult result = manager("/api/latest", Module.BUKKIT, currentJar).download();
        assertTrue(result.success());
        Path jar = targetFolder.resolve("VoidAuth-0.1.2.jar");
        assertTrue(Files.isRegularFile(jar));
        assertEquals("running-jar", new String(read(currentJar), StandardCharsets.UTF_8)); // jar in use untouched
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("sha256 verified")));
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("Restart the server")));
    }

    @Test void downloadRefusesWhenUpToDate() {
        CommandResult result = manager("/api/current", Module.BUKKIT, currentJar).download();
        assertFalse(result.success());
        // the running jar keeps its original content and no partial file is left behind
        assertEquals("running-jar", new String(read(currentJar), StandardCharsets.UTF_8));
        assertFalse(Files.exists(targetFolder.resolve("VoidAuth-0.1.1.jar.part")));
    }

    // ---- authorize / revoke ----

    @Test void authorizePersistsGrantForAvailableVersion() {
        CommandResult result = manager("/api/latest", Module.BUKKIT, currentJar).authorize();
        assertTrue(result.success());
        var grant = VoidAuthUpdateAuthorization.load(dataFolder);
        assertTrue(grant.isPresent());
        assertEquals("0.1.2", grant.get().targetVersion());
        assertTrue(result.lines().stream().anyMatch(l -> l.contains(VoidAuthUpdateAuthorization.FILE_NAME)));
    }

    @Test void authorizeWithoutUpdateDoesNothing() {
        CommandResult result = manager("/api/current", Module.BUKKIT, currentJar).authorize();
        assertFalse(result.success());
        assertTrue(VoidAuthUpdateAuthorization.load(dataFolder).isEmpty());
    }

    @Test void revokeRemovesGrant() {
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.authorize().success());
        CommandResult result = manager.revoke();
        assertTrue(result.success());
        assertTrue(VoidAuthUpdateAuthorization.load(dataFolder).isEmpty());
    }

    // ---- apply command ----

    @Test void applyRequiresAuthorization() {
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.download().success());
        CommandResult result = manager.apply();
        assertFalse(result.success());
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("authorize")));
        assertFalse(Files.exists(targetFolder.resolve("update"))); // nothing staged
    }

    @Test void applyRequiresDownloadedJar() {
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.authorize().success());
        CommandResult result = manager.apply();
        assertFalse(result.success());
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("download")));
    }

    @Test void applyStagesIntoUpdateFolderAndKeepsRunningJar() {
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.authorize().success());
        assertTrue(manager.download().success());
        CommandResult result = manager.apply();
        assertTrue(result.success());
        Path staged = targetFolder.resolve("update").resolve("VoidAuth-0.1.1.jar");
        assertTrue(Files.isRegularFile(staged));
        assertArrayEquals(JAR_BYTES, read(staged));
        assertEquals("running-jar", new String(read(currentJar), StandardCharsets.UTF_8));
        assertFalse(Files.exists(targetFolder.resolve("VoidAuth-0.1.2.jar")));
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("Restart the server")));
    }

    @Test void applyTwiceReportsAlreadyStaged() throws Exception {
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.authorize().success());
        assertTrue(manager.download().success());
        assertTrue(manager.apply().success());
        Files.writeString(targetFolder.resolve("VoidAuth-0.1.2.jar"), new String(JAR_BYTES, StandardCharsets.UTF_8));
        CommandResult second = manager.apply();
        assertFalse(second.success());
        assertTrue(second.lines().stream().anyMatch(l -> l.contains("already staged")));
    }

    @Test void applyWithoutCurrentJarReturnsManualInstructions() {
        var manager = manager("/api/latest", Module.FABRIC, null);
        assertTrue(manager.authorize().success());
        assertTrue(manager.download().success());
        CommandResult result = manager.apply();
        assertTrue(result.success());
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("Stop the server")
                && l.contains("VoidAuthFabric-0.1.1.jar")));
    }

    // ---- periodic behaviour (console notice + authorization policy) ----

    @Test void periodicCheckAlwaysNoticesButDoesNotDownloadWithoutAuthorization() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.BAIXAR, 360));
        manager("/api/latest", Module.BUKKIT, currentJar).runPeriodicCheck();
        assertTrue(logger.has("Update available: 0.1.2"));
        assertTrue(logger.has("not authorized"));
        assertFalse(Files.exists(targetFolder.resolve("VoidAuth-0.1.2.jar")));
        assertFalse(Files.exists(targetFolder.resolve("update")));
    }

    @Test void periodicCheckDownloadsAndStagesOnlyWhenAuthorized() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.BAIXAR, 360));
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.authorize().success());
        manager.runPeriodicCheck();
        assertTrue(logger.has("Update available: 0.1.2"));
        Path staged = targetFolder.resolve("update").resolve("VoidAuth-0.1.1.jar");
        assertTrue(Files.isRegularFile(staged));
        assertTrue(logger.has("restart the server to apply"));
        assertEquals("running-jar", new String(read(currentJar), StandardCharsets.UTF_8));
    }

    @Test void periodicCheckInAvisarModeOnlyNotices() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.AVISAR, 360));
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.authorize().success()); // even authorized, AVISAR never downloads
        manager.runPeriodicCheck();
        assertTrue(logger.has("Update available: 0.1.2"));
        assertFalse(Files.exists(targetFolder.resolve("VoidAuth-0.1.2.jar")));
    }

    @Test void disabledConfigSkipsEverything() {
        configHolder.update(new VoidAuthUpdateConfig(false, VoidAuthUpdateConfig.Mode.BAIXAR, 360));
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        CheckResult result = manager.check(false);
        assertEquals(UpdateStatus.CHECK_FAILED, result.status());
        assertTrue(result.detail().contains("disabled"));
        manager.runPeriodicCheck();
        assertTrue(logger.has("Update check skipped"));
        assertFalse(logger.has("Update available"));
    }

    private static byte[] read(Path path) {
        try {
            return Files.readAllBytes(path);
        } catch (IOException ex) {
            throw new AssertionError(ex);
        }
    }
}
