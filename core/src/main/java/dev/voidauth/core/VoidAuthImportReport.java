package dev.voidauth.core;

import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Outcome of a dry-run or import. Contains counts and per-row reasons only: account names for
 * conflict details (needed by the administrator) and quarantine reason codes — never password
 * material, hashes, salts, tokens or source credentials.
 */
public record VoidAuthImportReport(
        String runId,
        String profileId,
        int profileVersion,
        String protocol,
        String sourceLabel,
        boolean dryRun,
        boolean atomic,
        int rowsRead,
        int accountsReady,
        int accountsImported,
        int conflictsSkipped,
        int quarantined,
        Map<String, Integer> quarantineReasons,
        List<String> conflictDetails,
        long durationMillis) {

    public VoidAuthImportReport {
        quarantineReasons = quarantineReasons == null ? Map.of() : new TreeMap<>(quarantineReasons);
        conflictDetails = conflictDetails == null ? List.of() : List.copyOf(conflictDetails);
    }

    /** Human-readable, redacted summary safe for logs. */
    public String toRedactedString() {
        StringBuilder sb = new StringBuilder();
        sb.append("import run=").append(runId)
                .append(" profile=").append(profileId).append(':').append(profileVersion)
                .append(" protocol=").append(protocol)
                .append(" source=").append(sourceLabel)
                .append(dryRun ? " DRY-RUN" : " APPLY")
                .append(atomic ? " atomic" : " NON-ATOMIC")
                .append(" rows=").append(rowsRead)
                .append(" ready=").append(accountsReady)
                .append(" imported=").append(accountsImported)
                .append(" conflicts=").append(conflictsSkipped)
                .append(" quarantined=").append(quarantined)
                .append(" (").append(quarantineReasons).append(')')
                .append(" ms=").append(durationMillis);
        for (String detail : conflictDetails) {
            sb.append(System.lineSeparator()).append("  conflict: ").append(detail);
        }
        return sb.toString();
    }
}
