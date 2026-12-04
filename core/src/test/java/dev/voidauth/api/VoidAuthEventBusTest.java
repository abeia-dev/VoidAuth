/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.api;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

final class VoidAuthEventBusTest {
    @Test void dispatchReachesMatchingListenerAndReturnsSameEvent() {
        var bus = new VoidAuthEventBus();
        var seen = new ArrayList<VoidAuthPreLoginEvent>();
        try (var ignored = bus.register(VoidAuthPreLoginEvent.class, seen::add)) {
            var event = new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player");
            assertSame(event, bus.dispatch(event));
            assertEquals(List.of(event), seen);
        }
    }

    @Test void listenersAreScopedToTheirEventType() {
        var bus = new VoidAuthEventBus();
        var logins = new AtomicInteger();
        var registrations = new AtomicInteger();
        bus.register(VoidAuthPreLoginEvent.class, event -> logins.incrementAndGet());
        bus.register(VoidAuthPreRegisterEvent.class, event -> registrations.incrementAndGet());
        bus.dispatch(new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player"));
        assertEquals(1, logins.get());
        assertEquals(0, registrations.get());
        bus.dispatch(new VoidAuthPreRegisterEvent(UUID.randomUUID(), "Player"));
        assertEquals(1, logins.get());
        assertEquals(1, registrations.get());
    }

    @Test void listenersRunInRegistrationOrder() {
        var bus = new VoidAuthEventBus();
        var order = new ArrayList<String>();
        bus.register(VoidAuthPreLoginEvent.class, event -> order.add("first"));
        bus.register(VoidAuthPreLoginEvent.class, event -> order.add("second"));
        bus.dispatch(new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player"));
        assertEquals(List.of("first", "second"), order);
    }

    @Test void cancelAndReasonAreVisibleAfterDispatch() {
        var bus = new VoidAuthEventBus();
        bus.register(VoidAuthPreLoginEvent.class, event -> event.cancel("maintenance"));
        var event = bus.dispatch(new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player"));
        assertTrue(event.isCancelled());
        assertEquals("maintenance", event.getCancelReason().orElseThrow());
    }

    @Test void closingRegistrationStopsDeliveryWithoutAffectingOthers() {
        var bus = new VoidAuthEventBus();
        var first = new AtomicInteger();
        var second = new AtomicInteger();
        var registration = bus.register(VoidAuthPreLoginEvent.class, event -> first.incrementAndGet());
        bus.register(VoidAuthPreLoginEvent.class, event -> second.incrementAndGet());
        bus.dispatch(new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player"));
        registration.close();
        bus.dispatch(new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player"));
        assertEquals(1, first.get());
        assertEquals(2, second.get());
        assertFalse(bus.hasListeners(VoidAuthPreRegisterEvent.class));
        assertTrue(bus.hasListeners(VoidAuthPreLoginEvent.class));
    }

    @Test void closingRegistrationTwiceIsHarmless() {
        var bus = new VoidAuthEventBus();
        var calls = new AtomicInteger();
        var registration = bus.register(VoidAuthPreLoginEvent.class, event -> calls.incrementAndGet());
        registration.close();
        registration.close();
        bus.dispatch(new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player"));
        assertEquals(0, calls.get());
    }

    @Test void clearRemovesEveryListenerAndOldRegistrationsStayClosed() {
        var bus = new VoidAuthEventBus();
        var calls = new AtomicInteger();
        var registration = bus.register(VoidAuthPreLoginEvent.class, event -> calls.incrementAndGet());
        bus.register(VoidAuthPreRegisterEvent.class, event -> calls.incrementAndGet());
        bus.clear();
        assertFalse(bus.hasListeners(VoidAuthPreLoginEvent.class));
        assertFalse(bus.hasListeners(VoidAuthPreRegisterEvent.class));
        bus.dispatch(new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player"));
        bus.dispatch(new VoidAuthPreRegisterEvent(UUID.randomUUID(), "Player"));
        assertEquals(0, calls.get());
        assertDoesNotThrow(registration::close);
    }

    @Test void failingListenerIsIsolatedAndReported() {
        var bus = new VoidAuthEventBus((type, failure) -> {
        });
        var calls = new AtomicInteger();
        bus.register(VoidAuthPreLoginEvent.class, event -> {
            throw new IllegalStateException("listener failed");
        });
        bus.register(VoidAuthPreLoginEvent.class, event -> calls.incrementAndGet());
        assertDoesNotThrow(() -> bus.dispatch(new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player")));
        assertEquals(1, calls.get());
    }

    @Test void failureIsReportedWithEventTypeOnly() {
        var type = new ArrayList<Class<?>>();
        var bus = new VoidAuthEventBus((eventType, failure) -> type.add(eventType));
        bus.register(VoidAuthPreRegisterEvent.class, event -> {
            throw new IllegalArgumentException("listener failed");
        });
        bus.dispatch(new VoidAuthPreRegisterEvent(UUID.randomUUID(), "Player"));
        assertEquals(List.of(VoidAuthPreRegisterEvent.class), type);
    }

    @Test void dispatchingWithoutListenersLeavesEventUnchanged() {
        var bus = new VoidAuthEventBus();
        var event = new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player");
        assertSame(event, bus.dispatch(event));
        assertFalse(event.isCancelled());
        assertTrue(event.getCancelReason().isEmpty());
    }

    @Test void nullArgumentsAreRejected() {
        var bus = new VoidAuthEventBus();
        assertThrows(NullPointerException.class, () -> bus.register(null, event -> {
        }));
        assertThrows(NullPointerException.class, () -> bus.register(VoidAuthPreLoginEvent.class, null));
        assertThrows(NullPointerException.class, () -> bus.dispatch(null));
        assertThrows(NullPointerException.class, () -> bus.hasListeners(null));
    }
}
