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
        server.createContext("/api/badsha", ex -> respond(ex, 200, releaseJson("v0.1.2",
                badAsset("VoidAuth-0.1.2.jar", "/download/badsha")), "application/json"));
        server.createContext("/api/nodigest", ex -> respond(ex, 200, releaseJson("v0.1.2",
                assetWithDigest("VoidAuth-0.1.2.jar", "/download/bukkit", "missing")), "application/json"));
        server.createContext("/download/bukkit", ex -> respond(ex, 200, JAR_BYTES, "application/octet-stream"));
        server.createContext("/download/badsha", ex -> respond(ex, 200, JAR_BYTES, "application/octet-stream"));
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
        return manager(apiPath, module, current, VoidAuthMessageResolver.englishOnly());
    }

    private VoidAuthUpdateManager manager(String apiPath, Module module, Path current,
            VoidAuthMessageResolver console) {
        var checker = new VoidAuthUpdateChecker(base + apiPath, Duration.ofSeconds(2),
                Duration.ofSeconds(2), Duration.ofHours(1), logger, Clock.systemUTC(), url -> {
                    try {
                        String host = java.net.URI.create(url).getHost();
                        return "localhost".equals(host) || "127.0.0.1".equals(host);
                    } catch (Exception ex) {
                        return false;
                    }
                }, console);
        return new VoidAuthUpdateManager(checker, configHolder, dataFolder, targetFolder, current,
                module, "0.1.1", logger, FIXED, console);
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
        return assetWithDigest(name, path, jarSha);
    }

    private String badAsset(String name, String path) throws IOException {
        return assetWithDigest(name, path,
                sha256Hex("not-the-jar".getBytes(StandardCharsets.UTF_8)));
    }

    private String assetWithDigest(String name, String path, String digest) throws IOException {
        ObjectNode asset = JSON.createObjectNode();
        asset.put("name", name);
        asset.put("browser_download_url", base + path);
        asset.put("size", JAR_BYTES.length);
        asset.put("digest", "sha256:" + digest);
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

    private static String sha256Hex(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception ex) {
            throw new AssertionError(ex);
        }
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

    // ---- ATUALIZAR mode: always download/stage, no authorization, consume-once restart signal ----

    @Test void periodicCheckAtualizarStagesWithoutAnyAuthorization() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.ATUALIZAR, 360));
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(VoidAuthUpdateAuthorization.load(dataFolder).isEmpty()); // no update-authorized.txt
        manager.runPeriodicCheck();
        assertTrue(logger.has("Update available: 0.1.2"));
        assertFalse(logger.has("not authorized"));
        Path staged = targetFolder.resolve("update").resolve("VoidAuth-0.1.1.jar");
        assertTrue(Files.isRegularFile(staged));
        assertArrayEquals(JAR_BYTES, read(staged));
        assertFalse(Files.exists(targetFolder.resolve("VoidAuth-0.1.2.jar"))); // sidecar consumed by staging
        assertEquals("running-jar", new String(read(currentJar), StandardCharsets.UTF_8)); // jar in use untouched
        assertTrue(logger.has("restart the server to apply"));
        var signal = manager.consumeStagedUpdate();
        assertTrue(signal.isPresent());
        assertEquals("0.1.2", signal.get().version());
        assertTrue(manager.consumeStagedUpdate().isEmpty()); // consume-once
    }

    @Test void periodicCheckAtualizarStagesEvenAfterAuthorizationRevoked() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.ATUALIZAR, 360));
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.authorize().success());
        assertTrue(manager.revoke().success());
        assertTrue(VoidAuthUpdateAuthorization.load(dataFolder).isEmpty()); // revoked
        manager.runPeriodicCheck();
        assertTrue(Files.isRegularFile(targetFolder.resolve("update").resolve("VoidAuth-0.1.1.jar")));
        assertTrue(manager.consumeStagedUpdate().isPresent());
        assertEquals("running-jar", new String(read(currentJar), StandardCharsets.UTF_8));
    }

    @Test void periodicCheckAtualizarKeepsRestartPendingWhenAlreadyStaged() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.ATUALIZAR, 360));
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        manager.runPeriodicCheck();
        assertTrue(manager.consumeStagedUpdate().isPresent());
        manager.runPeriodicCheck(); // second check: already staged, the restart is still pending
        assertTrue(logger.has("already staged"));
        assertTrue(manager.consumeStagedUpdate().isPresent());
        assertEquals("running-jar", new String(read(currentJar), StandardCharsets.UTF_8));
    }

    @Test void periodicCheckAtualizarFailureNeverStagesNorSignals() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.ATUALIZAR, 360));
        var manager = manager("/api/badsha", Module.BUKKIT, currentJar); // sha256 mismatch
        manager.runPeriodicCheck();
        assertTrue(logger.has("Update available: 0.1.2"));
        assertTrue(logger.has("Automatic update download failed"));
        assertFalse(Files.exists(targetFolder.resolve("update")));
        assertFalse(Files.exists(targetFolder.resolve("VoidAuth-0.1.2.jar")));
        assertFalse(Files.exists(targetFolder.resolve("VoidAuth-0.1.2.jar.part")));
        assertTrue(manager.consumeStagedUpdate().isEmpty()); // fail-safe: no restart signal
        assertEquals("running-jar", new String(read(currentJar), StandardCharsets.UTF_8));
    }

    @Test void periodicCheckRejectsAnAlteredDownloadedJar() throws Exception {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.ATUALIZAR, 360));
        Path jar = targetFolder.resolve("VoidAuth-0.1.2.jar");
        Files.write(jar, new byte[JAR_BYTES.length]);
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        manager.runPeriodicCheck();
        assertTrue(manager.consumeStagedUpdate().isEmpty());
        assertFalse(Files.exists(VoidAuthUpdateApplier.stageTarget(currentJar)));
        assertTrue(Files.exists(jar));
        assertTrue(logger.has("Automatic update download failed"));
    }

    @Test void periodicCheckRejectsAnAlteredPreviouslyStagedJar() throws Exception {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.ATUALIZAR, 360));
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        manager.runPeriodicCheck();
        Path staged = VoidAuthUpdateApplier.stageTarget(currentJar);
        assertTrue(Files.isRegularFile(staged));
        Files.write(staged, new byte[JAR_BYTES.length]);
        manager.runPeriodicCheck();
        assertTrue(manager.consumeStagedUpdate().isEmpty());
        assertTrue(Files.exists(staged));
        assertEquals("running-jar", new String(read(currentJar), StandardCharsets.UTF_8));
    }

    @Test void applyRejectsAnAlteredDownloadedJar() throws Exception {
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.authorize().success());
        assertTrue(manager.download().success());
        Path jar = targetFolder.resolve("VoidAuth-0.1.2.jar");
        Files.write(jar, new byte[JAR_BYTES.length]);
        assertFalse(manager.apply().success());
        assertFalse(Files.exists(VoidAuthUpdateApplier.stageTarget(currentJar)));
        assertTrue(Files.exists(jar));
    }

    @Test void periodicCheckRejectsExistingJarWithoutReleaseDigest() throws Exception {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.ATUALIZAR, 360));
        Path jar = targetFolder.resolve("VoidAuth-0.1.2.jar");
        Files.write(jar, JAR_BYTES);
        var manager = manager("/api/nodigest", Module.BUKKIT, currentJar);
        manager.runPeriodicCheck();
        assertTrue(manager.consumeStagedUpdate().isEmpty());
        assertFalse(Files.exists(VoidAuthUpdateApplier.stageTarget(currentJar)));
        assertTrue(Files.exists(jar));
    }

    @Test void periodicCheckAtualizarWithoutCurrentJarOnlyDownloads() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.ATUALIZAR, 360));
        var manager = manager("/api/latest", Module.FABRIC, null); // no running-jar path: no staging
        manager.runPeriodicCheck();
        assertTrue(Files.isRegularFile(targetFolder.resolve("VoidAuthFabric-0.1.2.jar")));
        assertTrue(logger.has("Jar downloaded to"));
        assertTrue(manager.consumeStagedUpdate().isEmpty()); // nothing staged -> no restart signal
    }

    @Test void periodicCheckBaixarStagesWhenAuthorizedButNeverSignalsRestart() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.BAIXAR, 360));
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.authorize().success());
        manager.runPeriodicCheck();
        assertTrue(Files.isRegularFile(targetFolder.resolve("update").resolve("VoidAuth-0.1.1.jar")));
        assertTrue(manager.consumeStagedUpdate().isEmpty()); // BAIXAR never auto-restarts
    }

    @Test void periodicCheckInAtualizarModeStagesWithoutAnyAuthorization() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.ATUALIZAR, 360));
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        manager.runPeriodicCheck(); // no /voidauth update authorize at all
        assertTrue(logger.has("Update available: 0.1.2"));
        assertFalse(logger.has("not authorized"));
        Path staged = targetFolder.resolve("update").resolve("VoidAuth-0.1.1.jar");
        assertTrue(Files.isRegularFile(staged));
        assertArrayEquals(JAR_BYTES, read(staged));
        // the jar in use is never touched; the swap happens on the next start
        assertEquals("running-jar", new String(read(currentJar), StandardCharsets.UTF_8));
        // the staged release is exposed exactly once so the platform can restart itself
        var pending = manager.consumeStagedUpdate();
        assertTrue(pending.isPresent());
        assertEquals("0.1.2", pending.get().version());
        assertTrue(manager.consumeStagedUpdate().isEmpty());
    }

    @Test void periodicCheckInBaixarModeNeverHandsUpdateToAutoRestart() {
        configHolder.update(new VoidAuthUpdateConfig(true, VoidAuthUpdateConfig.Mode.BAIXAR, 360));
        var manager = manager("/api/latest", Module.BUKKIT, currentJar);
        assertTrue(manager.authorize().success());
        manager.runPeriodicCheck();
        assertTrue(Files.isRegularFile(targetFolder.resolve("update").resolve("VoidAuth-0.1.1.jar")));
        // only ATUALIZAR drives the automatic restart; BAIXAR waits for the owner
        assertTrue(manager.consumeStagedUpdate().isEmpty());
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

    // ---- i18n plumbing: console lines and command results go through the resolver ----

    @Test void consoleLinesAndCommandResultsGoThroughTheResolver() {
        VoidAuthMessageResolver resolver = (key, placeholders, fallback) -> key + placeholders;
        var manager = manager("/api/current", Module.BUKKIT, currentJar, resolver);
        CommandResult result = manager.status();
        assertTrue(result.success());
        assertTrue(result.lines().stream().anyMatch(l -> l.startsWith("console.update.status-installed")));
        assertTrue(result.lines().stream().anyMatch(l -> l.startsWith("console.update.status-up-to-date")));
        manager.runPeriodicCheck();
        assertTrue(logger.has("console.update.up-to-date"));
    }

    @Test void disabledCheckDetailGoesThroughTheResolver() {
        configHolder.update(new VoidAuthUpdateConfig(false, VoidAuthUpdateConfig.Mode.BAIXAR, 360));
        VoidAuthMessageResolver resolver = (key, placeholders, fallback) -> key;
        var manager = manager("/api/latest", Module.BUKKIT, currentJar, resolver);
        CheckResult result = manager.check(false);
        assertEquals("console.update.disabled-detail", result.detail());
    }

    @Test void fallbackResolverKeepsTheEnglishTextWhenNoBundleProvidesTheKey() {
        // englishOnly() formats the supplied English fallback for the console.* keys (the bundles
        // receive them in a separate change), so the default output stays exactly as before.
        var manager = manager("/api/current", Module.BUKKIT, currentJar);
        CommandResult result = manager.status();
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("Installed version: 0.1.1")));
        assertTrue(result.lines().stream().anyMatch(l -> l.contains("VoidAuth is up to date.")));
    }

    private static byte[] read(Path path) {
        try {
            return Files.readAllBytes(path);
        } catch (IOException ex) {
            throw new AssertionError(ex);
        }
    }
}
