/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.time.Clock;
import org.junit.jupiter.api.Test;

final class VoidAuthMojangDirectVerifierTest {
    private final VoidAuthMojangDirectVerifier verifier = new VoidAuthMojangDirectVerifier(Clock.systemUTC());

    @Test void parsesOnlyExpectedProfile() {
        String profile = "{\"id\":\"069a79f444e94726a5befca90e38aaf5\",\"name\":\"Notch\"}";
        var accepted = verifier.parseProfile(profile, "notch", VoidAuthProfileVerifier.Status.PREMIUM);
        assertEquals(VoidAuthProfileVerifier.Status.PREMIUM, accepted.status());
        assertEquals("069a79f4-44e9-4726-a5be-fca90e38aaf5", accepted.uuid().toString());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                verifier.parseProfile(profile, "Other", VoidAuthProfileVerifier.Status.PREMIUM).status());
        assertEquals(VoidAuthProfileVerifier.Status.INVALID,
                verifier.parseProfile("{\"id\":\"bad\",\"name\":\"Notch\"}", "Notch", VoidAuthProfileVerifier.Status.PREMIUM).status());
    }
}
