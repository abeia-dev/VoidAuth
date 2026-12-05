package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class VoidAuthAntiAbuseServiceTest {
    @TempDir Path directory;

    /** Clock that can be moved forward by the test. */
    private static final class MovableClock extends Clock {
        private Instant instant = Instant.parse("2026-01-01T00:00:00Z");

        void advanceSeconds(long seconds) { instant = instant.plusSeconds(seconds); }

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return instant; }
    }

    private static VoidAuthAntiAbuseConfig config(int accountsPerIp, VoidAuthAntiAbuseConfig.Policy policy,
            int burstAccounts) {
        return new VoidAuthAntiAbuseConfig(accountsPerIp, policy, false, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR,
                java.util.List.of(), "", 360, burstAccounts, 60, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR);
    }

    private static VoidAuthAntiAbuseService service(VoidAuthAntiAbuseStore store,
            VoidAuthAntiAbuseConfig config, Clock clock) {
        return new VoidAuthAntiAbuseService(store, config, clock, new byte[32]);
    }

    @Test void blocksWhenTheAddressReachedTheAccountLimit() throws Exception {
        MovableClock clock = new MovableClock();
        try (var store = VoidAuthAntiAbuseStore.sqlite(directory.resolve("anti.db"), 1)) {
            var service = service(store, config(5, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, 0), clock);
            for (int index = 0; index < 5; index++) {
                assertTrue(service.registerAccount("203.0.113.10", UUID.randomUUID()));
            }
            var blocked = service.evaluate("203.0.113.10", false, false);
            assertTrue(blocked.blocked());
            assertEquals("account-limit", blocked.reason());
            assertEquals(5, blocked.accountCount());
        }
    }

    @Test void allowsAPlayerThatAlreadyOwnsAnAccount() throws Exception {
        MovableClock clock = new MovableClock();
        try (var store = VoidAuthAntiAbuseStore.sqlite(directory.resolve("anti.db"), 1)) {
            var service = service(store, config(2, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, 0), clock);
            service.registerAccount("203.0.113.11", UUID.randomUUID());
            service.registerAccount("203.0.113.11", UUID.randomUUID());
            assertFalse(service.evaluate("203.0.113.11", true, false).blocked());
        }
    }

    @Test void premiumAndOriginalAccountsAreExempt() throws Exception {
        MovableClock clock = new MovableClock();
        try (var store = VoidAuthAntiAbuseStore.sqlite(directory.resolve("anti.db"), 1)) {
            var service = service(store, config(1, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, 0), clock);
            service.registerAccount("203.0.113.12", UUID.randomUUID());
            var decision = service.evaluate("203.0.113.12", false, true);
            assertFalse(decision.blocked());
            assertEquals("premium-or-original", decision.reason());
        }
    }

    @Test void zeroDisablesTheAccountLimit() throws Exception {
        MovableClock clock = new MovableClock();
        try (var store = VoidAuthAntiAbuseStore.sqlite(directory.resolve("anti.db"), 1)) {
            var service = service(store, config(0, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, 0), clock);
            for (int index = 0; index < 10; index++) {
                service.registerAccount("203.0.113.13", UUID.randomUUID());
            }
            assertFalse(service.evaluate("203.0.113.13", false, false).blocked());
        }
    }

    @Test void warnOnlyPolicyNeverBlocks() throws Exception {
        MovableClock clock = new MovableClock();
        try (var store = VoidAuthAntiAbuseStore.sqlite(directory.resolve("anti.db"), 1)) {
            var service = service(store, config(1, VoidAuthAntiAbuseConfig.Policy.SOMENTE_AVISO, 0), clock);
            service.registerAccount("203.0.113.14", UUID.randomUUID());
            var decision = service.evaluate("203.0.113.14", false, false);
            assertTrue(decision.warned());
            assertFalse(decision.blocked());
        }
    }

    @Test void detectsABurstOfNewAccounts() throws Exception {
        MovableClock clock = new MovableClock();
        try (var store = VoidAuthAntiAbuseStore.sqlite(directory.resolve("anti.db"), 1)) {
            var service = service(store, config(0, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, 3), clock);
            service.registerAccount("203.0.113.15", UUID.randomUUID());
            service.registerAccount("203.0.113.15", UUID.randomUUID());
            assertFalse(service.evaluate("203.0.113.15", false, false).blocked());
            service.registerAccount("203.0.113.15", UUID.randomUUID());
            var decision = service.evaluate("203.0.113.15", false, false);
            assertTrue(decision.blocked());
            assertEquals("burst", decision.reason());
            assertEquals(3, decision.burstCount());
        }
    }

    @Test void theBurstEndsWithTheWindow() throws Exception {
        MovableClock clock = new MovableClock();
        try (var store = VoidAuthAntiAbuseStore.sqlite(directory.resolve("anti.db"), 1)) {
            var service = service(store, config(0, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, 3), clock);
            for (int index = 0; index < 3; index++) {
                service.registerAccount("203.0.113.16", UUID.randomUUID());
            }
            assertTrue(service.evaluate("203.0.113.16", false, false).blocked());
            clock.advanceSeconds(120);
            assertFalse(service.evaluate("203.0.113.16", false, false).blocked());
        }
    }

    @Test void storesOnlyTheKeyedTag() throws Exception {
        MovableClock clock = new MovableClock();
        Path database = directory.resolve("anti.db");
        try (var store = VoidAuthAntiAbuseStore.sqlite(database, 1)) {
            var service = service(store, config(5, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, 0), clock);
            String tag = service.tag("203.0.113.17");
            assertTrue(tag.matches("[0-9a-f]{64}"));
            assertFalse(tag.contains("203.0.113.17"));
            assertEquals(tag, service.tag("203.0.113.17"));
            assertNotEquals(tag, service.tag("203.0.113.18"));
            service.registerAccount("203.0.113.17", UUID.randomUUID());
            assertEquals(1, store.countAccounts(tag));
        }
        String content = Files.readString(database, StandardCharsets.ISO_8859_1);
        assertFalse(content.contains("203.0.113.17"));
    }

    @Test void keepsTheCountersWhenTheStoreIsReopened() throws Exception {
        MovableClock clock = new MovableClock();
        Path database = directory.resolve("anti.db");
        UUID account = UUID.randomUUID();
        try (var store = VoidAuthAntiAbuseStore.sqlite(database, 1)) {
            var service = service(store, config(5, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, 0), clock);
            service.registerAccount("203.0.113.19", account);
        }
        try (var store = VoidAuthAntiAbuseStore.sqlite(database, 1)) {
            var service = service(store, config(5, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, 0), clock);
            assertEquals(1, service.accountCount("203.0.113.19"));
            assertFalse(service.registerAccount("203.0.113.19", account));
        }
    }

    @Test void failsOpenWhenTheStoreIsUnavailable() throws Exception {
        MovableClock clock = new MovableClock();
        DataSource broken = new BrokenDataSource();
        var store = new VoidAuthAntiAbuseStore(broken);
        var service = service(store, config(1, VoidAuthAntiAbuseConfig.Policy.BLOQUEAR, 0), clock);
        var decision = service.evaluate("203.0.113.20", false, false);
        assertFalse(decision.blocked());
        assertEquals("unavailable", decision.reason());
        assertFalse(service.registerAccount("203.0.113.20", UUID.randomUUID()));
    }

    /** Returns a working connection once, so the schema can be created, and fails afterwards. */
    private static final class BrokenDataSource implements DataSource {
        private final AtomicInteger calls = new AtomicInteger();

        @Override public Connection getConnection() throws SQLException {
            if (calls.incrementAndGet() == 1) {
                var config = new com.zaxxer.hikari.HikariConfig();
                config.setJdbcUrl("jdbc:sqlite::memory:");
                config.setMaximumPoolSize(1);
                return new com.zaxxer.hikari.HikariDataSource(config).getConnection();
            }
            throw new SQLException("simulated storage failure");
        }

        @Override public Connection getConnection(String username, String password) throws SQLException {
            return getConnection();
        }

        @Override public java.io.PrintWriter getLogWriter() { return null; }
        @Override public void setLogWriter(java.io.PrintWriter out) { }
        @Override public void setLoginTimeout(int seconds) { }
        @Override public int getLoginTimeout() { return 0; }
        @Override public java.util.logging.Logger getParentLogger() { return java.util.logging.Logger.getGlobal(); }
        @Override public <T> T unwrap(Class<T> iface) throws SQLException { throw new SQLException("not supported"); }
        @Override public boolean isWrapperFor(Class<?> iface) { return false; }
    }
}
