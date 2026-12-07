package dev.voidauth.core;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Downloads and keeps the public VPN/datacenter lists used by {@link VoidAuthIpBlocklist}.
 *
 * <p>The lists are public text files hosted on GitHub. They are downloaded in the background with
 * {@link HttpClient}, cached on disk and reused while the cache is fresh, so a restart does not
 * depend on the network.</p>
 *
 * <p>Safety rules:</p>
 * <ul>
 *   <li>only {@code https://} addresses are downloaded, plain {@code http://} is refused;</li>
 *   <li>the response must be text and may not exceed 20 MB;</li>
 *   <li>every failure is fail-open: the source is skipped, a warning is logged and no address is
 *       blocked because of it. An empty result leaves the server without any block, never with a
 *       broken login.</li>
 * </ul>
 */
public final class VoidAuthIpBlocklistLoader implements AutoCloseable {
    /** Maximum size accepted for a single list. */
    public static final int MAX_LIST_BYTES = 20 * 1024 * 1024;
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(20);
    public static final Duration DEFAULT_CACHE_TTL = Duration.ofHours(6);

    /** Content of a downloaded list. */
    public record Fetched(byte[] body, String contentType) {
        public Fetched {
            body = body == null ? new byte[0] : body.clone();
        }

        @Override public byte[] body() {
            return body.clone();
        }
    }

    /** Fetches a remote list; replaceable so the behaviour can be tested without a network. */
    public interface RemoteFetcher {
        Fetched fetch(URI uri) throws IOException;
    }

    private final Path cacheDirectory;
    private final Path baseDirectory;
    private final List<String> sources;
    private final Duration refreshInterval;
    private final Duration cacheTtl;
    private final Clock clock;
    private final System.Logger logger;
    private final VoidAuthMessageResolver console;
    private final RemoteFetcher fetcher;
    private final AtomicReference<VoidAuthIpBlocklist> snapshot =
            new AtomicReference<>(VoidAuthIpBlocklist.empty());
    private final AtomicReference<ScheduledExecutorService> scheduler = new AtomicReference<>();
    private final AtomicBoolean started = new AtomicBoolean();

    public VoidAuthIpBlocklistLoader(Path cacheDirectory, Path baseDirectory, List<String> sources,
            Duration refreshInterval, Duration cacheTtl, Clock clock, System.Logger logger) {
        this(cacheDirectory, baseDirectory, sources, refreshInterval, cacheTtl, clock, logger,
                defaultFetcher(DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT));
    }

    public VoidAuthIpBlocklistLoader(Path cacheDirectory, Path baseDirectory, List<String> sources,
            Duration refreshInterval, Duration cacheTtl, Clock clock, System.Logger logger,
            RemoteFetcher fetcher) {
        this(cacheDirectory, baseDirectory, sources, refreshInterval, cacheTtl, clock, logger, fetcher,
                VoidAuthMessageResolver.englishOnly());
    }

    /** @param console resolves the translated console lines; fail-safe, never null */
    public VoidAuthIpBlocklistLoader(Path cacheDirectory, Path baseDirectory, List<String> sources,
            Duration refreshInterval, Duration cacheTtl, Clock clock, System.Logger logger,
            VoidAuthMessageResolver console) {
        this(cacheDirectory, baseDirectory, sources, refreshInterval, cacheTtl, clock, logger,
                defaultFetcher(DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT), console);
    }

    /** @param console resolves the translated console lines; fail-safe, never null */
    public VoidAuthIpBlocklistLoader(Path cacheDirectory, Path baseDirectory, List<String> sources,
            Duration refreshInterval, Duration cacheTtl, Clock clock, System.Logger logger,
            RemoteFetcher fetcher, VoidAuthMessageResolver console) {
        this.cacheDirectory = Objects.requireNonNull(cacheDirectory, "cacheDirectory");
        this.baseDirectory = Objects.requireNonNull(baseDirectory, "baseDirectory");
        this.sources = List.copyOf(Objects.requireNonNull(sources, "sources"));
        this.refreshInterval = Objects.requireNonNull(refreshInterval, "refreshInterval");
        this.cacheTtl = Objects.requireNonNull(cacheTtl, "cacheTtl");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.logger = Objects.requireNonNull(logger, "logger");
        this.fetcher = Objects.requireNonNull(fetcher, "fetcher");
        this.console = Objects.requireNonNull(console, "console");
    }

    /** The list snapshot currently in use. */
    public VoidAuthIpBlocklist snapshot() {
        return snapshot.get();
    }

    /** Starts the background refresh. The first download happens a few seconds after the call. */
    public void start() {
        ScheduledExecutorService executor = scheduler.updateAndGet(current -> {
            if (current != null) return current;
            return Executors.newSingleThreadScheduledExecutor(runnable -> {
                Thread thread = new Thread(runnable, "voidauth-blocklist");
                thread.setDaemon(true);
                return thread;
            });
        });
        if (executor == null || !started.compareAndSet(false, true)) return;
        executor.scheduleWithFixedDelay(this::refreshSafely, 5L, Math.max(60L, refreshInterval.toSeconds()),
                TimeUnit.SECONDS);
    }

    /** Refreshes every source now, replacing the snapshot. */
    public void refreshSafely() {
        try {
            refreshNow();
        } catch (Throwable error) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.blocklist.refresh-failed",
                    java.util.Map.of("error", String.valueOf(error)),
                    "%server_name%: the IP blocklist could not be refreshed, no address is blocked because of"
                            + " it: {error}"));
        }
    }

    /**
     * Refreshes every source now.
     *
     * <p>Sources that fail are skipped; when no source could be read the snapshot becomes empty so
     * the server keeps accepting every connection.</p>
     */
    public void refreshNow() {
        List<VoidAuthIpBlocklist.Network> networks = new ArrayList<>();
        int loaded = 0;
        for (String source : sources) {
            try {
                List<VoidAuthIpBlocklist.Network> parsed = load(source);
                if (parsed.isEmpty()) {
                    logger.log(System.Logger.Level.WARNING, console.resolve("console.blocklist.source-empty",
                            java.util.Map.of("source", source),
                            "%server_name%: the blocklist source holds no valid address: {source}"));
                    continue;
                }
                networks.addAll(parsed);
                loaded++;
            } catch (Exception ex) {
                logger.log(System.Logger.Level.WARNING, console.resolve("console.blocklist.source-skipped",
                        java.util.Map.of("source", source, "error", String.valueOf(ex.getMessage())),
                        "%server_name%: the blocklist source was skipped ({source}): {error}"));
            }
        }
        if (networks.isEmpty()) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.blocklist.none-loaded",
                    "%server_name%: no IP blocklist could be loaded, every address is allowed (fail-open)."));
        } else {
            logger.log(System.Logger.Level.INFO, console.resolve("console.blocklist.loaded",
                    java.util.Map.of("count", String.valueOf(networks.size()),
                            "sources", String.valueOf(loaded)),
                    "%server_name%: IP blocklist loaded with {count} networks from {sources} source(s)."));
        }
        snapshot.set(VoidAuthIpBlocklist.of(networks));
    }

    private List<VoidAuthIpBlocklist.Network> load(String source) throws IOException {
        String value = source == null ? "" : source.trim();
        if (value.isEmpty()) return List.of();
        String lower = value.toLowerCase(Locale.ROOT);
        if (lower.startsWith("https://")) return loadRemote(value);
        if (lower.startsWith("http://")) {
            throw new IOException("only HTTPS addresses are accepted");
        }
        return loadLocal(value);
    }

    private List<VoidAuthIpBlocklist.Network> loadRemote(String source) throws IOException {
        URI uri;
        try {
            uri = new URI(source);
        } catch (URISyntaxException ex) {
            throw new IOException("invalid address", ex);
        }
        Path cache = cacheFile(source, ".txt");
        Path stamp = cacheFile(source, ".stamp");
        if (cache != null && Files.isRegularFile(cache) && isFresh(stamp)) {
            return VoidAuthIpBlocklist.parse(Files.readString(cache, StandardCharsets.UTF_8));
        }
        Fetched fetched = fetcher.fetch(uri);
        byte[] body = fetched.body();
        if (body.length > MAX_LIST_BYTES) throw new IOException("the list is larger than 20 MB");
        String contentType = fetched.contentType();
        if (contentType != null && !contentType.isBlank()) {
            String normalized = contentType.toLowerCase(Locale.ROOT);
            if (!normalized.startsWith("text/")) {
                throw new IOException("unexpected content type: " + contentType);
            }
        }
        String content = new String(body, StandardCharsets.UTF_8);
        List<VoidAuthIpBlocklist.Network> parsed = VoidAuthIpBlocklist.parse(content);
        if (parsed.isEmpty()) throw new IOException("the list holds no valid network");
        if (cache != null) {
            writeCache(cache, content);
            writeCache(stamp, Long.toString(clock.millis()));
        }
        return parsed;
    }

    private List<VoidAuthIpBlocklist.Network> loadLocal(String source) throws IOException {
        Path path = resolveLocal(source);
        if (!Files.isRegularFile(path)) throw new IOException("file not found: " + path);
        if (Files.size(path) > MAX_LIST_BYTES) throw new IOException("the file is larger than 20 MB");
        return VoidAuthIpBlocklist.parse(Files.readString(path, StandardCharsets.UTF_8));
    }

    private Path resolveLocal(String source) {
        if (source.toLowerCase(Locale.ROOT).startsWith("file://")) {
            try {
                return Path.of(new URI(source));
            } catch (URISyntaxException | IllegalArgumentException ex) {
                return baseDirectory.resolve(source.substring("file://".length()));
            }
        }
        Path path = Path.of(source);
        return path.isAbsolute() ? path : baseDirectory.resolve(path);
    }

    private boolean isFresh(Path stamp) {
        if (stamp == null || !Files.isRegularFile(stamp)) return false;
        try {
            long cachedAt = Long.parseLong(Files.readString(stamp, StandardCharsets.UTF_8).trim());
            return clock.millis() - cachedAt < cacheTtl.toMillis();
        } catch (IOException | NumberFormatException ex) {
            return false;
        }
    }

    private Path cacheFile(String source, String suffix) {
        try {
            Files.createDirectories(cacheDirectory);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(source.getBytes(StandardCharsets.UTF_8));
            return cacheDirectory.resolve(HexFormat.of().formatHex(hash) + suffix);
        } catch (IOException | NoSuchAlgorithmException ex) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.blocklist.cache-dir-unusable",
                    java.util.Map.of("error", String.valueOf(ex.getMessage())),
                    "%server_name%: the blocklist cache folder is not usable, the lists are downloaded every"
                            + " time: {error}"));
            return null;
        }
    }

    private void writeCache(Path file, String content) {
        try {
            Path temporary = file.resolveSibling(file.getFileName() + ".tmp");
            Files.writeString(temporary, content, StandardCharsets.UTF_8);
            try {
                Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException ex) {
                Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException ex) {
            logger.log(System.Logger.Level.WARNING, console.resolve("console.blocklist.cache-write-failed",
                    java.util.Map.of("error", String.valueOf(ex.getMessage())),
                    "%server_name%: the blocklist cache could not be written: {error}"));
        }
    }

    @Override public void close() {
        ScheduledExecutorService executor = scheduler.getAndSet(null);
        if (executor != null) executor.shutdownNow();
        started.set(false);
    }

    /** The default fetcher, which refuses oversized answers. */
    public static RemoteFetcher defaultFetcher(Duration connectTimeout, Duration requestTimeout) {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(connectTimeout)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        return uri -> {
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(requestTimeout)
                    .header("User-Agent", "VoidAuth-Blocklist")
                    .header("Accept", "text/plain, text/csv;q=0.9, */*;q=0.1")
                    .GET()
                    .build();
            HttpResponse<InputStream> response;
            try {
                response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new IOException("the download was interrupted", ex);
            }
            try (InputStream body = response.body()) {
                byte[] content = readLimited(body);
                if (response.statusCode() / 100 != 2) {
                    throw new IOException("the server answered HTTP " + response.statusCode());
                }
                String contentType = response.headers().firstValue("content-type").orElse(null);
                return new Fetched(content, contentType);
            }
        };
    }

    private static byte[] readLimited(InputStream stream) throws IOException {
        byte[] buffer = new byte[8192];
        java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
        int read;
        while ((read = stream.read(buffer)) >= 0) {
            output.write(buffer, 0, read);
            if (output.size() > MAX_LIST_BYTES) throw new IOException("the list is larger than 20 MB");
        }
        return output.toByteArray();
    }
}
