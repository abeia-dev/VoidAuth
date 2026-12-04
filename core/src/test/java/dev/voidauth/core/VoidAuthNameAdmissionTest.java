/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

final class VoidAuthNameAdmissionTest {
    @Test void rejectsInvalidNicknames() {
        assertFalse(VoidAuthNameAdmission.isValidNickname(null));
        assertFalse(VoidAuthNameAdmission.isValidNickname(""));
        assertFalse(VoidAuthNameAdmission.isValidNickname("ab"));
        assertFalse(VoidAuthNameAdmission.isValidNickname("SeventeenCharsXYZ"));
        assertFalse(VoidAuthNameAdmission.isValidNickname("Bad Name"));
        assertFalse(VoidAuthNameAdmission.isValidNickname("bad-name"));
        assertFalse(VoidAuthNameAdmission.isValidNickname("name!"));
        assertTrue(VoidAuthNameAdmission.isValidNickname("abc"));
        assertTrue(VoidAuthNameAdmission.isValidNickname("Player_1"));
        assertTrue(VoidAuthNameAdmission.isValidNickname("SixteenCharsName"));
    }

    @Test void detectsDuplicateOnlineConnectionIgnoringCase() {
        List<String> online = List.of("Notch", "Player_1");
        assertTrue(VoidAuthNameAdmission.isDuplicateOnline("notch", online));
        assertTrue(VoidAuthNameAdmission.isDuplicateOnline("PLAYER_1", online));
        assertEquals(Optional.of("Notch"), VoidAuthNameAdmission.findOnlineDuplicate("NOTCH", online));
        assertFalse(VoidAuthNameAdmission.isDuplicateOnline("FreshPlayer", online));
        assertFalse(VoidAuthNameAdmission.isDuplicateOnline(null, online));
        assertFalse(VoidAuthNameAdmission.isDuplicateOnline("Notch", List.of()));
    }

    @Test void resolvesCaseMismatchToTheRealRegisteredName() {
        List<String> registered = List.of("MixedCase", "OtherName");
        assertEquals(Optional.of("MixedCase"),
                VoidAuthNameAdmission.resolveCaseMismatch("mixedcase", registered));
        assertEquals(Optional.of("MixedCase"),
                VoidAuthNameAdmission.resolveCaseMismatch("MIXEDCASE", registered));
        assertEquals(Optional.of("MixedCase"),
                VoidAuthNameAdmission.resolveCaseMismatch("mixedcase", key -> switch (key) {
                    case "mixedcase" -> Optional.of("MixedCase");
                    default -> Optional.empty();
                }));
        assertEquals(Optional.empty(),
                VoidAuthNameAdmission.resolveCaseMismatch("MixedCase", key -> switch (key) {
                    case "mixedcase" -> Optional.of("MixedCase");
                    default -> Optional.empty();
                }));
    }

    @Test void acceptsCorrectNameWithoutCollision() {
        List<String> online = List.of("Notch");
        List<String> registered = List.of("MixedCase");
        assertTrue(VoidAuthNameAdmission.isValidNickname("MixedCase"));
        assertFalse(VoidAuthNameAdmission.isDuplicateOnline("MixedCase", online));
        assertEquals(Optional.empty(), VoidAuthNameAdmission.resolveCaseMismatch("MixedCase", registered));
        assertEquals(Optional.empty(), VoidAuthNameAdmission.resolveCaseMismatch("mixedcase",
                key -> Optional.empty()));
        assertEquals(Optional.empty(), VoidAuthNameAdmission.resolveCaseMismatch("TotallyOther",
                registered));
    }
}
