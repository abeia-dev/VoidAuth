/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.api;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

/**
 * Thread-safe event bus for platform-independent VoidAuth events.
 *
 * <p>Listeners are registered per exact event type. Dispatching an event only invokes
 * listeners for that type, and a failing listener never prevents the remaining listeners
 * or the authentication operation from completing. Registering a listener returns a
 * {@link Registration} that must be closed when the listener is no longer needed; platform
 * adapters also call {@link #clear()} on shutdown so listeners cannot outlive their owner.
 */
public final class VoidAuthEventBus {
    /** Removes a listener when closed. Closing more than once is harmless. */
    public interface Registration extends AutoCloseable {
        @Override void close();
    }

    private final Map<Class<?>, CopyOnWriteArrayList<Consumer<?>>> listeners = new ConcurrentHashMap<>();
    private final BiConsumer<Class<?>, Throwable> errorHandler;

    /** Creates a bus that silently isolates listener failures. */
    public VoidAuthEventBus() {
        this(null);
    }

    /**
     * Creates a bus that reports listener failures to {@code errorHandler} without aborting
     * dispatch. The handler receives only the event type and the failure, never event data.
     */
    public VoidAuthEventBus(BiConsumer<Class<?>, Throwable> errorHandler) {
        this.errorHandler = errorHandler;
    }

    /**
     * Registers a listener for exactly {@code type}. The listener runs on the thread that
     * dispatches the event, in registration order.
     */
    public <T> Registration register(Class<T> type, Consumer<? super T> listener) {
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(listener, "listener");
        CopyOnWriteArrayList<Consumer<?>> registered = listeners.computeIfAbsent(type,
                ignored -> new CopyOnWriteArrayList<>());
        registered.add(listener);
        return () -> remove(registered, listener);
    }

    /** Dispatches {@code event} to its registered listeners and returns the same instance. */
    public <T> T dispatch(T event) {
        Objects.requireNonNull(event, "event");
        CopyOnWriteArrayList<Consumer<?>> registered = listeners.get(event.getClass());
        if (registered == null || registered.isEmpty()) return event;
        for (Consumer<?> listener : registered) {
            try {
                @SuppressWarnings("unchecked")
                Consumer<Object> typed = (Consumer<Object>) listener;
                typed.accept(event);
            } catch (Throwable failure) {
                if (failure instanceof VirtualMachineError fatal) throw fatal;
                if (errorHandler != null) errorHandler.accept(event.getClass(), failure);
            }
        }
        return event;
    }

    /** Returns whether at least one listener is currently registered for {@code type}. */
    public boolean hasListeners(Class<?> type) {
        Objects.requireNonNull(type, "type");
        CopyOnWriteArrayList<Consumer<?>> registered = listeners.get(type);
        return registered != null && !registered.isEmpty();
    }

    /** Removes every listener. Platform adapters call this during disable/shutdown. */
    public void clear() {
        for (CopyOnWriteArrayList<Consumer<?>> registered : listeners.values()) registered.clear();
        listeners.clear();
    }

    private static void remove(CopyOnWriteArrayList<Consumer<?>> registered, Consumer<?> listener) {
        for (int index = 0; index < registered.size(); index++) {
            if (registered.get(index) == listener) {
                registered.remove(index);
                return;
            }
        }
    }
}
