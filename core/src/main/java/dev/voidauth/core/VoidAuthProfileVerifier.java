/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.util.UUID;

public interface VoidAuthProfileVerifier {
    enum Status { PREMIUM, OFFLINE, VERIFIED, INVALID, UNAVAILABLE }
    record Result(Status status, UUID uuid, String name) { }

    Result lookup(String name);
    Result hasJoined(String name, UUID expectedUuid, String serverIdHash);
}
