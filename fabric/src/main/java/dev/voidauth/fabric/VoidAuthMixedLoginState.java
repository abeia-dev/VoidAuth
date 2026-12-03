/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.fabric;

import java.util.UUID;

public interface VoidAuthMixedLoginState {
    UUID voidauth$getExpectedPremiumUuid();
}
