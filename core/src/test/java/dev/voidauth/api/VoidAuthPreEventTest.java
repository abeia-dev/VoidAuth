/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.api;

import static org.junit.jupiter.api.Assertions.*;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.UUID;
import org.junit.jupiter.api.Test;

final class VoidAuthPreEventTest {
    @Test void preLoginConstructionExposesIdentityAndStartsUncancelled() {
        UUID uuid = UUID.randomUUID();
        var event = new VoidAuthPreLoginEvent(uuid, "Player");
        assertEquals(uuid, event.getUuid());
        assertEquals("Player", event.getName());
        assertFalse(event.isCancelled());
        assertTrue(event.getCancelReason().isEmpty());
    }

    @Test void preRegisterConstructionExposesIdentityAndStartsUncancelled() {
        UUID uuid = UUID.randomUUID();
        var event = new VoidAuthPreRegisterEvent(uuid, "Player");
        assertEquals(uuid, event.getUuid());
        assertEquals("Player", event.getName());
        assertFalse(event.isCancelled());
        assertTrue(event.getCancelReason().isEmpty());
    }

    @Test void preLoginCancelWithoutReason() {
        var event = new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player");
        event.cancel();
        assertTrue(event.isCancelled());
        assertTrue(event.getCancelReason().isEmpty());
    }

    @Test void preRegisterCancelWithReason() {
        var event = new VoidAuthPreRegisterEvent(UUID.randomUUID(), "Player");
        event.cancel("registration disabled");
        assertTrue(event.isCancelled());
        assertEquals("registration disabled", event.getCancelReason().orElseThrow());
    }

    @Test void cancelWithNullReasonIsAllowed() {
        var event = new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player");
        event.cancel(null);
        assertTrue(event.isCancelled());
        assertTrue(event.getCancelReason().isEmpty());
    }

    @Test void setCancelledFalseUncancelsAndClearsReason() {
        var login = new VoidAuthPreLoginEvent(UUID.randomUUID(), "Player");
        login.cancel("blocked");
        login.setCancelled(false);
        assertFalse(login.isCancelled());
        assertTrue(login.getCancelReason().isEmpty());

        var register = new VoidAuthPreRegisterEvent(UUID.randomUUID(), "Player");
        register.cancel("blocked");
        register.setCancelled(false);
        assertFalse(register.isCancelled());
        assertTrue(register.getCancelReason().isEmpty());
    }

    @Test void nullIdentityRejected() {
        assertThrows(NullPointerException.class, () -> new VoidAuthPreLoginEvent(null, "Player"));
        assertThrows(NullPointerException.class, () -> new VoidAuthPreLoginEvent(UUID.randomUUID(), null));
        assertThrows(NullPointerException.class, () -> new VoidAuthPreRegisterEvent(null, "Player"));
        assertThrows(NullPointerException.class, () -> new VoidAuthPreRegisterEvent(UUID.randomUUID(), null));
    }

    @Test void blankNameRejected() {
        assertThrows(IllegalArgumentException.class, () -> new VoidAuthPreLoginEvent(UUID.randomUUID(), ""));
        assertThrows(IllegalArgumentException.class, () -> new VoidAuthPreLoginEvent(UUID.randomUUID(), "   "));
        assertThrows(IllegalArgumentException.class, () -> new VoidAuthPreRegisterEvent(UUID.randomUUID(), ""));
        assertThrows(IllegalArgumentException.class, () -> new VoidAuthPreRegisterEvent(UUID.randomUUID(), "   "));
    }

    @Test void identityFieldsAreFinal() throws Exception {
        for (Class<?> type : new Class<?>[] { VoidAuthPreLoginEvent.class, VoidAuthPreRegisterEvent.class }) {
            Field uuid = type.getDeclaredField("uuid");
            Field name = type.getDeclaredField("name");
            assertTrue(Modifier.isFinal(uuid.getModifiers()), type.getSimpleName() + ".uuid must be final");
            assertTrue(Modifier.isFinal(name.getModifiers()), type.getSimpleName() + ".name must be final");
        }
    }

    @Test void eventsExposeNoPasswordApi() {
        for (Class<?> type : new Class<?>[] { VoidAuthPreLoginEvent.class, VoidAuthPreRegisterEvent.class }) {
            for (var method : type.getDeclaredMethods()) {
                assertFalse(method.getName().toLowerCase().contains("password"),
                        type.getSimpleName() + "." + method.getName() + " must not expose password material");
            }
            for (var field : type.getDeclaredFields()) {
                assertFalse(field.getName().toLowerCase().contains("password"),
                        type.getSimpleName() + "." + field.getName() + " must not hold password material");
                assertNotEquals(char[].class, field.getType(),
                        type.getSimpleName() + "." + field.getName() + " must not hold a char[] secret");
            }
        }
    }
}
