package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;

final class VoidAuthVersionTest {

    @Test void stripsLeadingV() {
        assertEquals("0.1.2", VoidAuthVersion.parse("v0.1.2").normalized());
        assertEquals("0.1.2", VoidAuthVersion.parse("V0.1.2").normalized());
        assertEquals("0.1.2", VoidAuthVersion.parse(" 0.1.2 ").normalized());
        assertEquals(0, VoidAuthVersion.compare("v0.1.1", "0.1.1"));
    }

    @Test void comparesDotSegmentsNumerically() {
        assertTrue(VoidAuthVersion.compare("0.1.2", "0.1.1") > 0);
        assertTrue(VoidAuthVersion.compare("0.10.0", "0.9.9") > 0);
        assertTrue(VoidAuthVersion.compare("1.0.0", "0.9.9") > 0);
        assertTrue(VoidAuthVersion.compare("0.1.1", "0.1.2") < 0);
        assertEquals(0, VoidAuthVersion.compare("0.1.1", "0.1.1"));
    }

    @Test void missingTrailingSegmentsCountAsZero() {
        assertEquals(0, VoidAuthVersion.compare("0.1", "0.1.0"));
        assertTrue(VoidAuthVersion.compare("0.1.1", "0.1") > 0);
    }

    @Test void preReleaseIsOlderThanRelease() {
        assertTrue(VoidAuthVersion.compare("0.1.0-beta", "0.1.0") < 0);
        assertTrue(VoidAuthVersion.compare("0.1.0", "0.1.0-beta") > 0);
        assertTrue(VoidAuthVersion.compare("0.1.0-beta.2", "0.1.0-beta.1") > 0);
    }

    @Test void rejectsBlankVersions() {
        assertThrows(IllegalArgumentException.class, () -> VoidAuthVersion.parse("   "));
        assertThrows(NullPointerException.class, () -> VoidAuthVersion.parse(null));
    }
}
