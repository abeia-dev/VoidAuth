package dev.voidauth.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Checks GitHub releases of {@code abeia-dev/VoidAuth} for a newer version and downloads the
 * matching asset with SHA-256 verification.
 *
 * <p>Everything is fail-safe: any network, API, parse or verification error becomes a
 * {@link UpdateStatus#CHECK_FAILED} result (or a {@link DownloadException}) and is meant to be
 * logged, never to interrupt authentication. Only HTTPS URLs on {@code api.github.com},
 * {@code github.com} and {@code *.githubusercontent.com} are trusted (see
 * {@link #isAllowedUrl(String)}); redirects are followed manually so every hop is validated.
 * Results are cached in memory for a TTL so the API is not spammed; the cache does not survive
 * a restart, so every server start performs a fresh check.</p>
 */
public final class VoidAuthUpdateChecker {

    public static final String DEFAULT_API_URL =
            "https://api.github.com/repos/abeia-dev/VoidAuth/releases/latest";
    public static final String USER_AGENT =
            "VoidAuth-UpdateChecker (+https://github.com/abeia-dev/VoidAuth)";
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(15);
    public static final Duration DEFAULT_CACHE_TTL = Duration.ofHours(1);
    /** Failed checks are retried sooner than successful ones. */
    public static final Duration FAILURE_CACHE_TTL = Duration.ofMinutes(5);
    private static final int MAX_REDIRECTS = 5;
    private static final Pattern SHA256_HEX = Pattern.compile("[0-9a-fA-F]{64}");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Platform module; decides which release asset is the right one. */
    public enum Module {
        BUKKIT, FABRIC, VELOCITY;

        /** Exact asset file name for a release version, e.g. {@code VoidAuth-0.1.2.jar}. */
        public String assetName(String version) {
            String v = VoidAuthVersion.parse(version).normalized();
            return switch (this) {
                case BUKKIT -> "VoidAuth-" + v + ".jar";
                case FABRIC -> "VoidAuthFabric-" + v + ".jar";
                case VELOCITY -> "VoidAuthVelocity-" + v + ".jar";
            };
        }
    }

    /** Outcome of a release check. */
    public enum UpdateStatus { UP_TO_DATE, UPDATE_AVAILABLE, CHECK_FAILED }

    /** Immutable description of an available update and its asset. */
    public record UpdateInfo(String version, String releaseUrl, String assetName,
            String downloadUrl, long size, String sha256) {
        public UpdateInfo {
            Objects.requireNonNull(version, "version");
            Objects.requireNonNull(assetName, "assetName");
            Objects.requireNonNull(downloadUrl, "downloadUrl");
        }
    }

    /** Result of a check; {@link #info()} is only present for {@link UpdateStatus#UPDATE_AVAILABLE}. */
    public record CheckResult(UpdateStatus status, UpdateInfo info, String detail) {
        public CheckResult {
            Objects.requireNonNull(status, "status");
        }

        public static CheckResult upToDate(String currentVersion) {
            return new CheckResult(UpdateStatus.UP_TO_DATE, null,
                    "already running " + currentVersion);
        }

        public static CheckResult available(UpdateInfo info) {
            return new CheckResult(UpdateStatus.UPDATE_AVAILABLE, info, "update available");
        }

        public static CheckResult failed(String detail) {
            return new CheckResult(UpdateStatus.CHECK_FAILED, null, detail);
        }

        public boolean updateAvailable() {
            return status == UpdateStatus.UPDATE_AVAILABLE;
        }
    }

    /** Thrown when a download must be refused (bad host, HTTP error, size or SHA-256 mismatch). */
    public static final class DownloadException extends Exception {
        public DownloadException(String message) {
            super(message);
        }
    }

    private final String apiUrl;
    private final Duration requestTimeout;
    private final Duration cacheTtl;
    private final System.Logger logger;
    private final Clock clock;
    private final Predicate<String> allowedUrls;
    private final VoidAuthMessageResolver console;
    private final HttpClient client;
    private final Object cacheLock = new Object();
    private String cacheKey;
    private CheckResult cached;
    private Instant cachedAt;
    private Duration cachedTtl;

    /** Production checker against the real GitHub API with default timeouts and cache. */
    public static VoidAuthUpdateChecker createDefault() {
        return new VoidAuthUpdateChecker(DEFAULT_API_URL, DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_REQUEST_TIMEOUT, DEFAULT_CACHE_TTL, System.getLogger("VoidAuth"),
                Clock.systemUTC(), VoidAuthUpdateChecker::isAllowedUrl);
    }

    public VoidAuthUpdateChecker(String apiUrl) {
        this(apiUrl, DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, DEFAULT_CACHE_TTL);
    }

    public VoidAuthUpdateChecker(String apiUrl, Duration connectTimeout, Duration requestTimeout,
            Duration cacheTtl) {
        this(apiUrl, connectTimeout, requestTimeout, cacheTtl, System.getLogger("VoidAuth"),
                Clock.systemUTC(), VoidAuthUpdateChecker::isAllowedUrl);
    }

    public VoidAuthUpdateChecker(String apiUrl, Duration connectTimeout, Duration requestTimeout,
            Duration cacheTtl, System.Logger logger, Clock clock, Predicate<String> allowedUrls) {
        this(apiUrl, connectTimeout, requestTimeout, cacheTtl, logger, clock, allowedUrls,
                VoidAuthMessageResolver.englishOnly());
    }

    /** @param console resolves the translated console lines; fail-safe, never null */
    public VoidAuthUpdateChecker(String apiUrl, Duration connectTimeout, Duration requestTimeout,
            Duration cacheTtl, System.Logger logger, Clock clock, Predicate<String> allowedUrls,
            VoidAuthMessageResolver console) {
        this.apiUrl = Objects.requireNonNull(apiUrl, "apiUrl");
        this.requestTimeout = Objects.requireNonNull(requestTimeout, "requestTimeout");
        this.cacheTtl = Objects.requireNonNull(cacheTtl, "cacheTtl");
        this.logger = Objects.requireNonNull(logger, "logger");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.allowedUrls = Objects.requireNonNull(allowedUrls, "allowedUrls");
        this.console = Objects.requireNonNull(console, "console");
        this.client = HttpClient.newBuilder()
                .connectTimeout(Objects.requireNonNull(connectTimeout, "connectTimeout"))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /**
     * Production URL policy: HTTPS only, and only GitHub hosts
     * ({@code api.github.com}, {@code github.com}, {@code *.githubusercontent.com}, which covers
     * the {@code objects.} and {@code release-assets.} download hosts).
     */
    public static boolean isAllowedUrl(String url) {
        try {
            URI uri = URI.create(url);
            if (!"https".equalsIgnoreCase(uri.getScheme())) return false;
            String host = uri.getHost();
            if (host == null) return false;
            host = host.toLowerCase(Locale.ROOT);
            return host.equals("api.github.com") || host.equals("github.com")
                    || host.equals("githubusercontent.com") || host.endsWith(".githubusercontent.com");
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    /** Cache-aware check: returns the cached result while it is fresh. */
    public CheckResult check(String currentVersion, Module module) {
        String key = module + ":" + currentVersion;
        synchronized (cacheLock) {
            if (cached != null && cachedAt != null && key.equals(cacheKey)
                    && Duration.between(cachedAt, clock.instant()).compareTo(cachedTtl) < 0) {
                return cached;
            }
        }
        return checkNow(currentVersion, module);
    }

    /** Forces a fresh request to the API and refreshes the cache. */
    public CheckResult checkNow(String currentVersion, Module module) {
        CheckResult result = doCheck(currentVersion, module);
        synchronized (cacheLock) {
            cacheKey = module + ":" + currentVersion;
            cached = result;
            cachedAt = clock.instant();
            cachedTtl = result.status == UpdateStatus.CHECK_FAILED ? FAILURE_CACHE_TTL : cacheTtl;
        }
        return result;
    }

    private CheckResult doCheck(String currentVersion, Module module) {
        try {
            if (!allowedUrls.test(apiUrl)) {
                return CheckResult.failed("update API URL host is not allowed");
            }
            HttpRequest request = newRequest(apiUrl)
                    .GET()
                    .header("User-Agent", USER_AGENT)
                    .header("Accept", "application/vnd.github+json")
                    .header("Cache-Control", "no-cache")
                    .timeout(requestTimeout)
                    .build();
            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            int code = response.statusCode();
            if (code == 403 || code == 429) {
                return CheckResult.failed("GitHub API rate limit reached (HTTP " + code
                        + "); skipping update check for now");
            }
            if (code == 404) {
                return CheckResult.failed("no release published yet (HTTP 404)");
            }
            if (code != 200) {
                return CheckResult.failed("unexpected HTTP " + code + " from the releases API");
            }
            return parseRelease(response.body(), currentVersion, module);
        } catch (Exception ex) {
            // Fail-safe: never propagate; the server keeps running the current version.
            return CheckResult.failed("update check failed: " + ex.getClass().getSimpleName()
                    + (ex.getMessage() == null ? "" : ": " + ex.getMessage()));
        }
    }

    /** Parses the {@code /releases/latest} JSON and picks the asset for the module. */
    CheckResult parseRelease(String json, String currentVersion, Module module) {
        try {
            JsonNode root = MAPPER.readTree(json);
            JsonNode tag = root.path("tag_name");
            if (!tag.isTextual() || tag.asText().isBlank()) {
                return CheckResult.failed("release JSON has no tag_name");
            }
            String version = VoidAuthVersion.parse(tag.asText()).normalized();
            JsonNode htmlUrl = root.path("html_url");
            String releaseUrl = htmlUrl.isTextual() && !htmlUrl.asText().isBlank()
                    ? htmlUrl.asText()
                    : "https://github.com/abeia-dev/VoidAuth/releases/tag/" + tag.asText().trim();
            if (VoidAuthVersion.compare(version, currentVersion) <= 0) {
                return CheckResult.upToDate(currentVersion);
            }
            String expected = module.assetName(version);
            JsonNode assets = root.path("assets");
            if (!assets.isArray()) {
                return CheckResult.failed("release JSON has no assets array");
            }
            for (JsonNode asset : assets) {
                JsonNode name = asset.path("name");
                if (!name.isTextual() || !name.asText().equals(expected)) continue; // ignore other assets
                JsonNode url = asset.path("browser_download_url");
                if (!url.isTextual() || url.asText().isBlank()) {
                    return CheckResult.failed("asset " + expected + " has no download URL");
                }
                String downloadUrl = url.asText();
                if (!allowedUrls.test(downloadUrl)) {
                    return CheckResult.failed("asset " + expected + " points to a disallowed host");
                }
                long size = asset.path("size").isNumber() ? asset.path("size").asLong() : 0L;
                String sha256 = parseDigest(asset.path("digest").asText(null));
                return CheckResult.available(new UpdateInfo(version, releaseUrl, expected,
                        downloadUrl, size, sha256));
            }
            return CheckResult.failed("release " + version + " has no asset named " + expected
                    + " for module " + module);
        } catch (Exception ex) {
            return CheckResult.failed("could not parse release JSON: " + ex.getMessage());
        }
    }

    private static String parseDigest(String digest) {
        if (digest == null) return null;
        String value = digest.trim();
        if (value.startsWith("sha256:")) value = value.substring("sha256:".length());
        value = value.toLowerCase(Locale.ROOT);
        return SHA256_HEX.matcher(value).matches() ? value : null;
    }

    /**
     * Downloads {@code info}'s asset into {@code targetDir} and verifies size and SHA-256 before
     * accepting it. The body is streamed to {@code <assetName>.part} and only renamed to the final
     * name after both checks pass; a mismatch deletes the partial file and throws
     * {@link DownloadException}. An existing final file is never overwritten.
     *
     * @return the final, verified jar path
     */
    public Path download(UpdateInfo info, Path targetDir) throws DownloadException, IOException {
        Objects.requireNonNull(info, "info");
        Objects.requireNonNull(targetDir, "targetDir");
        if (info.sha256() == null || info.sha256().isBlank()) {
            throw new DownloadException("asset " + info.assetName()
                    + " has no sha256 digest in the release metadata; refusing to download");
        }
        if (!allowedUrls.test(info.downloadUrl())) {
            throw new DownloadException("download URL host is not allowed: " + info.downloadUrl());
        }
        Files.createDirectories(targetDir);
        Path target = targetDir.resolve(info.assetName());
        Path part = targetDir.resolve(info.assetName() + ".part");
        if (Files.exists(target)) {
            throw new DownloadException("already downloaded: " + target);
        }
        try {
            String url = info.downloadUrl();
            HttpResponse<InputStream> response = null;
            for (int redirect = 0; redirect <= MAX_REDIRECTS; redirect++) {
                if (!allowedUrls.test(url)) {
                    throw new DownloadException("redirect to a disallowed URL: " + url);
                }
                HttpRequest request = newRequest(url)
                        .GET()
                        .header("User-Agent", USER_AGENT)
                        .timeout(requestTimeout)
                        .build();
                response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
                int code = response.statusCode();
                if (code >= 300 && code < 400) {
                    String location = response.headers().firstValue("Location").orElse(null);
                    response.body().close();
                    if (location == null) throw new DownloadException("redirect without Location header");
                    url = URI.create(url).resolve(location).toString();
                    continue;
                }
                break;
            }
            if (response == null) throw new DownloadException("download did not return a response");
            int code = response.statusCode();
            if (code != 200) {
                response.body().close();
                throw new DownloadException("download failed with HTTP " + code);
            }
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            long total = 0;
            try (InputStream in = response.body();
                    OutputStream out = Files.newOutputStream(part)) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    digest.update(buffer, 0, read);
                    out.write(buffer, 0, read);
                    total += read;
                }
            }
            if (info.size() > 0 && total != info.size()) {
                Files.deleteIfExists(part);
                throw new DownloadException("size mismatch for " + info.assetName()
                        + ": expected " + info.size() + " bytes, got " + total);
            }
            String actual = hex(digest.digest());
            if (!actual.equalsIgnoreCase(info.sha256())) {
                Files.deleteIfExists(part);
                throw new DownloadException("sha256 mismatch for " + info.assetName()
                        + ": expected " + info.sha256() + ", got " + actual);
            }
            try {
                Files.move(part, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (java.nio.file.AtomicMoveNotSupportedException ex) {
                Files.move(part, target);
            }
            logger.log(System.Logger.Level.INFO, console.resolve("console.update.asset-verified",
                    java.util.Map.of("sha256", actual, "path", target.toString()),
                    "VoidAuth update asset verified (sha256 {sha256}): {path}"));
            return target;
        } catch (DownloadException ex) {
            Files.deleteIfExists(part);
            throw ex;
        } catch (Exception ex) {
            Files.deleteIfExists(part);
            throw new IOException("download of " + info.assetName() + " failed: " + ex, ex);
        }
    }

    private HttpRequest.Builder newRequest(String url) {
        return HttpRequest.newBuilder(URI.create(url));
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(Character.forDigit((b >> 4) & 0xF, 16))
                .append(Character.forDigit(b & 0xF, 16));
        return sb.toString();
    }
}
