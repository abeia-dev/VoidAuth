/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

final class VoidAuthAccessLockTest {
    @Test void startsOpenAndAllowsEverything() {
        var lock = new VoidAuthAccessLock();
        assertEquals(VoidAuthAccessLock.Mode.OPEN, lock.mode());
        assertFalse(lock.isLocked());
        assertTrue(lock.registrationAllowed(false));
        assertTrue(lock.registrationAllowed(true));
        assertTrue(lock.loginAllowed(false, false));
        assertTrue(lock.loginAllowed(true, false));
        assertTrue(lock.loginAllowed(false, true));
        assertEquals("", lock.blockedMessage());
        assertEquals("", lock.accessMessage(false));
        assertEquals("", lock.accessMessage(true));
    }

    @Test void registrationLockedBlocksNewAccountsAndKeepsExistingOnes() {
        var lock = new VoidAuthAccessLock();
        lock.setMode(VoidAuthAccessLock.Mode.REGISTRATION_LOCKED);
        assertTrue(lock.isLocked());

        assertFalse(lock.registrationAllowed(false));
        assertTrue(lock.registrationAllowed(true));

        assertFalse(lock.loginAllowed(false, false));
        assertTrue(lock.loginAllowed(true, false));
        assertTrue(lock.loginAllowed(false, true));
        assertTrue(lock.loginAllowed(true, true));

        assertEquals(VoidAuthAccessLock.REGISTRATION_LOCKED_MESSAGE, lock.blockedMessage());
        assertEquals(VoidAuthAccessLock.REGISTRATION_LOCKED_MESSAGE, lock.accessMessage(false));
        assertEquals("", lock.accessMessage(true));
    }

    @Test void fullyLockedBlocksRegistrationAndLoginWithoutBypass() {
        var lock = new VoidAuthAccessLock();
        lock.setMode(VoidAuthAccessLock.Mode.FULLY_LOCKED);

        assertFalse(lock.registrationAllowed(false));
        assertFalse(lock.registrationAllowed(true));
        assertFalse(lock.loginAllowed(false, false));
        assertFalse(lock.loginAllowed(true, false));

        assertEquals(VoidAuthAccessLock.FULLY_LOCKED_MESSAGE, lock.blockedMessage());
        assertEquals(VoidAuthAccessLock.BYPASS_REQUIRED_MESSAGE, lock.accessMessage(false));
        assertTrue(lock.accessMessage(true).isEmpty());
    }

    @Test void fullyLockedAdmitsOnlyTheAdministrativeBypass() {
        var lock = new VoidAuthAccessLock();
        lock.setMode(VoidAuthAccessLock.Mode.FULLY_LOCKED);

        assertTrue(lock.registrationAllowed(false, true));
        assertTrue(lock.registrationAllowed(true, true));
        assertTrue(lock.loginAllowed(false, true));
        assertTrue(lock.loginAllowed(true, true));
    }

    @Test void bypassPermissionNodeIsTheDocumentedOne() {
        assertEquals("voidauth.lock.bypass", VoidAuthAccessLock.BYPASS_PERMISSION);
        assertTrue(VoidAuthAccessLock.BYPASS_REQUIRED_MESSAGE.contains(
                VoidAuthAccessLock.BYPASS_PERMISSION));
    }

    @Test void blockedMessagesAreClearAndDistinct() {
        assertNotEquals(VoidAuthAccessLock.REGISTRATION_LOCKED_MESSAGE,
                VoidAuthAccessLock.FULLY_LOCKED_MESSAGE);
        assertNotEquals(VoidAuthAccessLock.FULLY_LOCKED_MESSAGE,
                VoidAuthAccessLock.BYPASS_REQUIRED_MESSAGE);
        for (var message : new String[] {VoidAuthAccessLock.REGISTRATION_LOCKED_MESSAGE,
                VoidAuthAccessLock.FULLY_LOCKED_MESSAGE, VoidAuthAccessLock.BYPASS_REQUIRED_MESSAGE}) {
            assertFalse(message.isBlank());
            assertTrue(message.startsWith("VoidAuth:"));
        }
    }

    @Test void togglingCyclesThroughEveryMode() {
        var lock = new VoidAuthAccessLock();
        assertEquals(VoidAuthAccessLock.Mode.REGISTRATION_LOCKED, lock.toggleMode());
        assertEquals(VoidAuthAccessLock.Mode.REGISTRATION_LOCKED, lock.mode());
        assertEquals(VoidAuthAccessLock.Mode.FULLY_LOCKED, lock.toggleMode());
        assertEquals(VoidAuthAccessLock.Mode.FULLY_LOCKED, lock.mode());
        assertEquals(VoidAuthAccessLock.Mode.OPEN, lock.toggleMode());
        assertEquals(VoidAuthAccessLock.Mode.OPEN, lock.mode());
        assertFalse(lock.isLocked());
    }

    @Test void modeChangesTakeEffectImmediately() {
        var lock = new VoidAuthAccessLock();
        assertTrue(lock.registrationAllowed(false));
        assertTrue(lock.loginAllowed(false, false));

        lock.setMode(VoidAuthAccessLock.Mode.FULLY_LOCKED);
        assertFalse(lock.registrationAllowed(false));
        assertFalse(lock.loginAllowed(false, false));

        lock.setMode(VoidAuthAccessLock.Mode.REGISTRATION_LOCKED);
        assertFalse(lock.registrationAllowed(false));
        assertTrue(lock.registrationAllowed(true));
        assertTrue(lock.loginAllowed(true, false));

        lock.setMode(VoidAuthAccessLock.Mode.OPEN);
        assertTrue(lock.registrationAllowed(false));
        assertTrue(lock.loginAllowed(false, false));
    }

    @Test void modeParsingAcceptsConsoleArguments() {
        assertEquals(VoidAuthAccessLock.Mode.OPEN, VoidAuthAccessLock.parseMode("open"));
        assertEquals(VoidAuthAccessLock.Mode.OPEN, VoidAuthAccessLock.parseMode("OPEN"));
        assertEquals(VoidAuthAccessLock.Mode.REGISTRATION_LOCKED,
                VoidAuthAccessLock.parseMode("registration-locked"));
        assertEquals(VoidAuthAccessLock.Mode.REGISTRATION_LOCKED,
                VoidAuthAccessLock.parseMode("registration_locked"));
        assertEquals(VoidAuthAccessLock.Mode.FULLY_LOCKED, VoidAuthAccessLock.parseMode("FULLY LOCKED"));
        assertEquals(VoidAuthAccessLock.Mode.FULLY_LOCKED, VoidAuthAccessLock.parseMode("locked"));
        assertThrows(IllegalArgumentException.class, () -> VoidAuthAccessLock.parseMode("nope"));
        assertThrows(IllegalArgumentException.class, () -> VoidAuthAccessLock.parseMode(null));
        assertThrows(IllegalArgumentException.class, () -> VoidAuthAccessLock.parseMode(""));
    }

    @Test void rejectsANullMode() {
        var lock = new VoidAuthAccessLock();
        assertThrows(NullPointerException.class, () -> lock.setMode(null));
        assertEquals(VoidAuthAccessLock.Mode.OPEN, lock.mode());
    }

    @Test void concurrentTogglesKeepTheModeReadable() throws Exception {
        var lock = new VoidAuthAccessLock();
        var workers = 8;
        var rounds = 500;
        var executor = Executors.newFixedThreadPool(workers);
        var start = new CountDownLatch(1);
        var done = new CountDownLatch(workers);
        var failures = new AtomicInteger();
        try {
            for (int worker = 0; worker < workers; worker++) {
                executor.execute(() -> {
                    try {
                        start.await();
                        for (int round = 0; round < rounds; round++) {
                            lock.toggleMode();
                            lock.mode();
                            lock.isLocked();
                            lock.registrationAllowed(round % 2 == 0);
                            lock.loginAllowed(round % 2 == 0, false);
                            lock.blockedMessage();
                        }
                    } catch (Throwable error) {
                        failures.incrementAndGet();
                    } finally {
                        done.countDown();
                    }
                });
            }
            start.countDown();
            assertTrue(done.await(30, TimeUnit.SECONDS));
        } finally {
            executor.shutdownNow();
        }
        assertEquals(0, failures.get());
        assertNotNull(lock.mode());
    }
}
