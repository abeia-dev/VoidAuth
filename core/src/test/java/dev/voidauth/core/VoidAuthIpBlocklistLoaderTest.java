package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthIpBlocklistLoaderTest {
    @TempDir Path directory;

    /** Clock that can be moved forward by the test. */
    private static final class MovableClock extends Clock {
        private Instant instant = Instant.parse("2026-01-01T00:00:00Z");

        void advance(Duration duration) { instant = instant.plus(duration); }

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return instant; }
    }

    private VoidAuthIpBlocklistLoader loader(List<String> sources, MovableClock clock, Path cache,
            VoidAuthIpBlocklistLoader.RemoteFetcher fetcher) {
        return new VoidAuthIpBlocklistLoader(cache, directory, sources, Duration.ofMinutes(30),
                Duration.ofHours(6), clock, System.getLogger("VoidAuth.Blocklist.Test"), fetcher);
    }

    /** Minimal recording logger. */
    private static final class RecordingLogger implements System.Logger {
        final java.util.List<String> messages = new java.util.concurrent.CopyOnWriteArrayList<>();
        @Override public String getName() { return "test"; }
        @Override public boolean isLoggable(Level level) { return true; }
        @Override public void log(Level level, java.util.ResourceBundle bundle, String msg, Throwable thrown) {
            messages.add(level.getName() + ": " + msg);
        }
        @Override public void log(Level level, java.util.ResourceBundle bundle, String format, Object... params) {
            messages.add(level.getName() + ": " + format);
        }
    }

    @Test void loadsAListAndBlocksTheAddress() {
        MovableClock clock = new MovableClock();
        AtomicInteger calls = new AtomicInteger();
        var loader = loader(List.of("https://example.invalid/list.txt"), clock, directory.resolve("cache"),
                uri -> {
                    calls.incrementAndGet();
                    return new VoidAuthIpBlocklistLoader.Fetched("45.33.32.0/24\n".getBytes(),
                            "text/plain; charset=utf-8");
                });
        loader.refreshNow();
        assertEquals(1, calls.get());
        assertTrue(loader.snapshot().blocks("45.33.32.9"));
        assertFalse(loader.snapshot().blocks("45.33.40.9"));
    }

    @Test void rejectsANonTextAnswerAndKeepsTheServerOpen() {
        MovableClock clock = new MovableClock();
        var loader = loader(List.of("https://example.invalid/list.txt"), clock, directory.resolve("cache"),
                uri -> new VoidAuthIpBlocklistLoader.Fetched("<html>404</html>".getBytes(), "text/html"));
        loader.refreshNow();
        assertTrue(loader.snapshot().isEmpty());
        assertFalse(loader.snapshot().blocks("45.33.32.9"));
    }

    @Test void refusesPlainHttp() {
        MovableClock clock = new MovableClock();
        AtomicInteger calls = new AtomicInteger();
        var loader = loader(List.of("http://example.invalid/list.txt"), clock, directory.resolve("cache"),
                uri -> {
                    calls.incrementAndGet();
                    return new VoidAuthIpBlocklistLoader.Fetched("45.33.32.0/24".getBytes(), "text/plain");
                });
        loader.refreshNow();
        assertEquals(0, calls.get());
        assertTrue(loader.snapshot().isEmpty());
    }

    @Test void usesTheDiskCacheWhileItIsFresh() {
        MovableClock clock = new MovableClock();
        AtomicInteger calls = new AtomicInteger();
        Path cache = directory.resolve("cache");
        var loader = loader(List.of("https://example.invalid/list.txt"), clock, cache, uri -> {
            calls.incrementAndGet();
            return new VoidAuthIpBlocklistLoader.Fetched("45.33.32.0/24".getBytes(), "text/plain");
        });
        loader.refreshNow();
        loader.refreshNow();
        assertEquals(1, calls.get());
        assertTrue(loader.snapshot().blocks("45.33.32.9"));

        clock.advance(Duration.ofHours(7));
        loader.refreshNow();
        assertEquals(2, calls.get());
        assertTrue(loader.snapshot().blocks("45.33.32.9"));
    }

    @Test void readsALocalFile() throws Exception {
        MovableClock clock = new MovableClock();
        Path list = directory.resolve("local.txt");
        Files.writeString(list, "45.33.32.0/24\n");
        var loader = loader(List.of(list.toString()), clock, directory.resolve("cache"),
                uri -> { throw new IOException("the network must not be used"); });
        loader.refreshNow();
        assertTrue(loader.snapshot().blocks("45.33.32.9"));
    }

    @Test void aMissingLocalFileDoesNotBreakTheLoader() {
        MovableClock clock = new MovableClock();
        var loader = loader(List.of(directory.resolve("missing.txt").toString()), clock,
                directory.resolve("cache"), uri -> { throw new IOException("the network must not be used"); });
        loader.refreshNow();
        assertTrue(loader.snapshot().isEmpty());
    }

    @Test void aFailingDownloadLeavesTheListEmpty() {
        MovableClock clock = new MovableClock();
        var loader = loader(List.of("https://example.invalid/list.txt"), clock, directory.resolve("cache"),
                uri -> { throw new IOException("network down"); });
        loader.refreshNow();
        assertTrue(loader.snapshot().isEmpty());
        assertFalse(loader.snapshot().blocks("45.33.32.9"));
    }

    @Test void consoleLinesGoThroughTheResolver() throws Exception {
        MovableClock clock = new MovableClock();
        Path list = directory.resolve("local.txt");
        Files.writeString(list, "45.33.32.0/24\n10.0.0.0/8\n");
        RecordingLogger logger = new RecordingLogger();
        VoidAuthMessageResolver resolver = (key, placeholders, fallback) -> key + placeholders;
        try (var loader = new VoidAuthIpBlocklistLoader(directory.resolve("cache"), directory,
                List.of(list.toString()), Duration.ofMinutes(30), Duration.ofHours(6), clock, logger,
                uri -> { throw new IOException("the network must not be used"); }, resolver)) {
            loader.refreshNow();
            assertTrue(loader.snapshot().blocks("45.33.32.9"));
        }
        assertTrue(logger.messages.stream().anyMatch(m -> m.startsWith("INFO: console.blocklist.loaded")
                && m.contains("count=2") && m.contains("sources=1")));
    }

    @Test void fallbackResolverKeepsTheEnglishLoadedLine() throws Exception {
        MovableClock clock = new MovableClock();
        Path list = directory.resolve("local.txt");
        Files.writeString(list, "45.33.32.0/24\n");
        RecordingLogger logger = new RecordingLogger();
        try (var loader = new VoidAuthIpBlocklistLoader(directory.resolve("cache"), directory,
                List.of(list.toString()), Duration.ofMinutes(30), Duration.ofHours(6), clock, logger,
                uri -> { throw new IOException("the network must not be used"); },
                VoidAuthMessageResolver.englishOnly())) {
            loader.refreshNow();
        }
        assertTrue(logger.messages.stream().anyMatch(m -> m.contains(
                "VoidAuth » IP blocklist loaded with 1 networks from 1 source(s).")));
    }
}
