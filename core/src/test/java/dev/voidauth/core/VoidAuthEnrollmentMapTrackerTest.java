package dev.voidauth.core;

import static org.junit.jupiter.api.Assertions.*;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** The tracker decides when an issued QR map is protected; the adapters only follow it. */
final class VoidAuthEnrollmentMapTrackerTest {
    @Test void issuedMapIsProtectedUntilTheEnrollmentEnds() {
        var tracker = new VoidAuthEnrollmentMapTracker();
        UUID holder = UUID.randomUUID();
        assertFalse(tracker.isProtected(holder));
        tracker.issued(holder);
        assertTrue(tracker.isProtected(holder));
        assertTrue(tracker.end(holder));
        assertFalse(tracker.isProtected(holder));
    }

    @Test void dropIsAllowedAgainAfterTheEnrollmentEnds() {
        var tracker = new VoidAuthEnrollmentMapTracker();
        UUID holder = UUID.randomUUID();
        tracker.issued(holder);
        assertTrue(tracker.isProtected(holder));
        tracker.end(holder);
        // After the cancel the same holder may drop the map like any other item.
        assertFalse(tracker.isProtected(holder));
        assertFalse(tracker.end(holder));
    }

    @Test void otherPlayersAndTheirItemsAreNeverAffected() {
        var tracker = new VoidAuthEnrollmentMapTracker();
        UUID holder = UUID.randomUUID();
        UUID other = UUID.randomUUID();
        tracker.issued(holder);
        assertTrue(tracker.isProtected(holder));
        assertFalse(tracker.isProtected(other));
        tracker.end(other);
        assertTrue(tracker.isProtected(holder));
    }

    @Test void unknownAndNullIdsAreNeverProtected() {
        var tracker = new VoidAuthEnrollmentMapTracker();
        assertFalse(tracker.isProtected(UUID.randomUUID()));
        assertFalse(tracker.isProtected(null));
        tracker.issued(null);
        assertTrue(tracker.end(null) == false);
        assertFalse(tracker.isProtected(null));
    }
}
