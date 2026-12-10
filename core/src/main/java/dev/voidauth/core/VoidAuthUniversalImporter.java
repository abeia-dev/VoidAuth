package dev.voidauth.core;

import java.sql.SQLException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Universal, profile-driven account importer.
 *
 * <p>Pipeline: connect read-only → stream rows with a hard cap → normalize each row through the
 * {@link VoidAuthImportProfile} (name, typed identities, timestamp) → interpret the credential
 * strictly (recognized hashes are persisted tagged; unknown values are quarantined, never turned
 * into passwords; plaintext only when the profile explicitly opts in and is hashed immediately;
 * missing credentials only become "unregistered" when the profile allows it) → preflight against
 * the target and the source itself (existing accounts are never overwritten) → apply.</p>
 *
 * <p>{@link #apply} writes the whole batch in a single transaction through
 * {@link VoidAuthAccountStore#insertAll(List)}: all rows commit or none do.
 * {@link #applyNonAtomic} is the explicit fallback (per-row writes with compensating rollback) and
 * is reported as non-atomic. {@link #dryRun} performs the full pipeline without any write.</p>
 */
public final class VoidAuthUniversalImporter {

    private static final Pattern NAME_PATTERN = Pattern.compile("[A-Za-z0-9_]{3,16}");
    private static final int MAX_HASH_CHARS = 256;

    private final VoidAuthAccountStore target;
    private final VoidAuthPasswordStorage passwords;
    private final Clock clock;
    private final VoidAuthCredentialVerifier verifier;

    public VoidAuthUniversalImporter(VoidAuthAccountStore target, VoidAuthPasswordStorage passwords, Clock clock) {
        this(target, passwords, clock, VoidAuthCredentialVerifiers.standard());
    }

    public VoidAuthUniversalImporter(VoidAuthAccountStore target, VoidAuthPasswordStorage passwords, Clock clock,
                                     VoidAuthCredentialVerifier verifier) {
        this.target = Objects.requireNonNull(target, "target");
        this.passwords = Objects.requireNonNull(passwords, "passwords");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.verifier = Objects.requireNonNull(verifier, "verifier");
    }

    /** Full pipeline without any write: counts, conflicts and quarantine reasons. */
    public VoidAuthImportReport dryRun(VoidAuthSourceConnector connector, VoidAuthImportProfile profile)
            throws VoidAuthImportSourceException, SQLException {
        long start = System.nanoTime();
        Plan plan = plan(connector, profile);
        return report(connector, profile, plan, true, true, 0, start);
    }

    /** Atomic apply: one transaction for the whole batch; nothing is written on any failure. */
    public VoidAuthImportReport apply(VoidAuthSourceConnector connector, VoidAuthImportProfile profile)
            throws VoidAuthImportSourceException, SQLException {
        long start = System.nanoTime();
        Plan plan = plan(connector, profile);
        int imported = 0;
        if (!plan.ready().isEmpty()) {
            List<VoidAuthAccountStore.BulkAccount> batch = new ArrayList<>(plan.ready().size());
            for (VoidAuthNormalizedAccount account : plan.ready()) {
                batch.add(new VoidAuthAccountStore.BulkAccount(
                        new VoidAuthAccount(account.internalUuid(), account.name(), storedHash(account),
                                account.createdAt()),
                        account.identities()));
            }
            imported = target.insertAll(batch);
        }
        return report(connector, profile, plan, false, true, imported, start);
    }

    /**
     * Explicit non-atomic fallback: per-row writes with compensating rollback. The report is marked
     * {@code atomic=false}; an interruption can leave a partial result, so prefer {@link #apply}.
     */
    public VoidAuthImportReport applyNonAtomic(VoidAuthSourceConnector connector, VoidAuthImportProfile profile)
            throws VoidAuthImportSourceException, SQLException {
        long start = System.nanoTime();
        Plan plan = plan(connector, profile);
        List<Inserted> inserted = new ArrayList<>();
        try {
            for (VoidAuthNormalizedAccount account : plan.ready()) {
                String stored = storedHash(account);
                boolean created = false;
                for (VoidAuthAccountStore.IdentityBinding binding : account.identities()) {
                    created = target.insert(new VoidAuthAccount(account.internalUuid(), account.name(), stored,
                            account.createdAt()), binding.kind(), binding.externalUuid());
                    if (created) break;
                }
                if (created) inserted.add(new Inserted(account.internalUuid(), stored));
            }
        } catch (SQLException | RuntimeException ex) {
            for (int i = inserted.size() - 1; i >= 0; i--) {
                try {
                    target.delete(inserted.get(i).uuid(), inserted.get(i).storedHash());
                } catch (SQLException | RuntimeException ignored) {
                    // keep the original failure; compensation errors must not expose material
                }
            }
            throw ex;
        }
        return report(connector, profile, plan, false, false, inserted.size(), start);
    }

    // ------------------------------------------------------------------ pipeline

    private record Plan(int rowsRead, List<VoidAuthNormalizedAccount> ready, int quarantined,
                        Map<String, Integer> quarantineReasons, int conflicts, List<String> conflictDetails) { }

    private record Inserted(UUID uuid, String storedHash) { }

    private Plan plan(VoidAuthSourceConnector connector, VoidAuthImportProfile profile)
            throws VoidAuthImportSourceException, SQLException {
        Objects.requireNonNull(connector, "connector");
        Objects.requireNonNull(profile, "profile");
        // Resolve the configured table case-insensitively and select only the profile columns
        // that actually exist in it (candidate lists are in priority order).
        VoidAuthSourceConnector.DiscoveredTable table = null;
        for (VoidAuthSourceConnector.DiscoveredTable candidate : connector.discover()) {
            if (candidate.name().equalsIgnoreCase(profile.table())) {
                table = candidate;
                break;
            }
        }
        if (table == null) {
            throw new VoidAuthImportSourceException("No table '" + profile.table() + "' in source (profile "
                    + profile.id() + ")");
        }
        Set<String> existing = new HashSet<>(table.columns());
        List<String> columns = new ArrayList<>();
        for (String wanted : neededColumns(profile)) {
            if (existing.contains(wanted)) columns.add(wanted);
        }
        boolean hasNameColumn = profile.nameColumns().stream()
                .anyMatch(c -> existing.contains(c.toLowerCase(Locale.ROOT)));
        if (!hasNameColumn) {
            throw new VoidAuthImportSourceException("Table " + table.name() + " has no name column (profile "
                    + profile.id() + " looked for " + profile.nameColumns() + ")");
        }
        PlanBuilder builder = new PlanBuilder(profile);
        connector.read(table.name(), columns, profile.maxRows(), builder::row);
        return builder.finish();
    }

    private static List<String> neededColumns(VoidAuthImportProfile profile) {
        Set<String> columns = new LinkedHashSet<>();
        addAll(columns, profile.nameColumns());
        addAll(columns, profile.credentialColumns());
        if (profile.saltColumn() != null) columns.add(profile.saltColumn().toLowerCase(Locale.ROOT));
        if (profile.algorithmColumn() != null) columns.add(profile.algorithmColumn().toLowerCase(Locale.ROOT));
        addAll(columns, profile.uuidColumns());
        addAll(columns, profile.premiumUuidColumns());
        if (profile.bedrockUuidColumn() != null) columns.add(profile.bedrockUuidColumn().toLowerCase(Locale.ROOT));
        if (profile.premiumFlagColumn() != null) columns.add(profile.premiumFlagColumn().toLowerCase(Locale.ROOT));
        addAll(columns, profile.createdColumns());
        return List.copyOf(columns);
    }

    private static void addAll(Set<String> into, List<String> columns) {
        for (String column : columns) into.add(column.toLowerCase(Locale.ROOT));
    }

    private final class PlanBuilder {
        private final VoidAuthImportProfile profile;
        private int rowsRead;
        private int conflicts;
        private final List<VoidAuthNormalizedAccount> ready = new ArrayList<>();
        private final Map<String, Integer> quarantineReasons = new HashMap<>();
        private final List<String> details = new ArrayList<>();
        private final Set<UUID> seenUuids = new HashSet<>();
        private final Set<String> seenNames = new HashSet<>();
        private final Set<String> seenIdentities = new HashSet<>();

        PlanBuilder(VoidAuthImportProfile profile) {
            this.profile = profile;
        }

        void row(Map<String, Object> row) throws VoidAuthImportSourceException {
            rowsRead++;
            try {
                Normalization result = normalize(row, profile);
                if (result.account() == null) {
                    quarantine(result.reason(), result.name());
                    return;
                }
                VoidAuthNormalizedAccount account = result.account();
                String dupe = duplicateInSource(account);
                if (dupe != null) {
                    quarantine("DUPLICATE_IN_SOURCE", sanitize(account.name()) + ": " + dupe);
                    return;
                }
                String conflict = targetConflict(account);
                if (conflict != null) {
                    conflicts++;
                    details.add(sanitize(account.name()) + ": " + conflict);
                    return;
                }
                ready.add(account);
            } catch (SQLException ex) {
                throw new VoidAuthImportSourceException("Preflight failed: " + ex.getMessage(), ex);
            }
        }

        Plan finish() {
            int quarantined = quarantineReasons.values().stream().mapToInt(value -> value).sum();
            return new Plan(rowsRead, ready, quarantined, quarantineReasons, conflicts, details);
        }

        private void quarantine(String reason, String detail) {
            quarantineReasons.merge(reason, 1, (left, right) -> left + right);
            details.add("quarantined " + detail);
        }

        private String duplicateInSource(VoidAuthNormalizedAccount account) {
            if (!seenUuids.add(account.internalUuid())) return "duplicate account UUID in source";
            if (!seenNames.add(account.name().toLowerCase(Locale.ROOT))) return "duplicate account name in source";
            for (VoidAuthAccountStore.IdentityBinding binding : account.identities()) {
                if (!seenIdentities.add(binding.kind() + ":" + binding.externalUuid())) {
                    return "duplicate identity " + binding.kind() + " in source";
                }
            }
            return null;
        }

        private String targetConflict(VoidAuthNormalizedAccount account) throws SQLException {
            if (target.find(account.internalUuid()).isPresent()) return "account UUID already exists in the target";
            if (target.findByName(account.name()).isPresent()) return "account name already exists in the target";
            for (VoidAuthAccountStore.IdentityBinding binding : account.identities()) {
                if (target.resolveIdentity(binding.kind(), binding.externalUuid()).isPresent()) {
                    return "identity " + binding.kind() + " already linked in the target";
                }
            }
            return null;
        }
    }

    // ------------------------------------------------------------------ normalization

    private record Normalization(VoidAuthNormalizedAccount account, String reason, String name) {
        static Normalization quarantined(String reason, String name) {
            return new Normalization(null, reason, name);
        }
    }

    private Normalization normalize(Map<String, Object> row, VoidAuthImportProfile profile) {
        String name = firstText(row, profile.nameColumns());
        if (name == null || !NAME_PATTERN.matcher(name).matches()) {
            return Normalization.quarantined("INVALID_NAME", sanitize(name));
        }

        VoidAuthNormalizedAccount.CredentialOutcome credential = credential(row, profile, name);
        if (credential instanceof VoidAuthNormalizedAccount.CredentialOutcome.Quarantined q) {
            return Normalization.quarantined(q.reason(), sanitize(name));
        }

        // identities: a premium flag/Mojang UUID marks a Mojang-verified identity (migration
        // metadata only); Bedrock UUIDs are kept as their own typed identity; otherwise the
        // offline UUID derived from the name is bound. A premium flag column that is absent from
        // the table does not veto a premium UUID column.
        UUID premiumUuid = firstUuid(row, profile.premiumUuidColumns());
        UUID sourceUuid = firstUuid(row, profile.uuidColumns());
        UUID bedrockUuid = profile.bedrockUuidColumn() == null ? null : parseUuid(text(row, profile.bedrockUuidColumn()));
        boolean flagPresent = profile.premiumFlagColumn() != null
                && row.containsKey(profile.premiumFlagColumn().toLowerCase(Locale.ROOT));
        boolean flagOn = truthy(text(row, profile.premiumFlagColumn()));

        List<VoidAuthAccountStore.IdentityBinding> identities = new ArrayList<>(2);
        UUID internalUuid;
        if (premiumUuid != null && (!flagPresent || flagOn)) {
            identities.add(new VoidAuthAccountStore.IdentityBinding(
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name(), premiumUuid));
            internalUuid = premiumUuid;
        } else if (flagPresent && flagOn) {
            if (sourceUuid == null) return Normalization.quarantined("PREMIUM_FLAG_WITHOUT_UUID", sanitize(name));
            identities.add(new VoidAuthAccountStore.IdentityBinding(
                    VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM.name(), sourceUuid));
            internalUuid = sourceUuid;
        } else {
            internalUuid = sourceUuid != null ? sourceUuid : VoidAuthLegacyImport.offlineUuid(name);
            identities.add(new VoidAuthAccountStore.IdentityBinding(
                    VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE.name(),
                    VoidAuthLegacyImport.offlineUuid(name)));
        }
        if (bedrockUuid != null) {
            identities.add(new VoidAuthAccountStore.IdentityBinding(
                    VoidAuthAccountStore.IdentityKind.BEDROCK.name(), bedrockUuid));
        }

        long createdAt = createdAt(row, profile);
        return new Normalization(new VoidAuthNormalizedAccount(name, internalUuid, identities, credential, createdAt),
                null, sanitize(name));
    }

    private VoidAuthNormalizedAccount.CredentialOutcome credential(Map<String, Object> row,
                                                                  VoidAuthImportProfile profile, String name) {
        String raw = firstText(row, profile.credentialColumns());
        String algorithmRaw = text(row, profile.algorithmColumn());
        String salt = text(row, profile.saltColumn());

        if (raw == null) {
            // Missing credential: only an explicit profile opt-in may leave the account
            // unregistered; otherwise the row is quarantined instead of becoming registrable.
            return profile.unregisteredAllowed()
                    ? new VoidAuthNormalizedAccount.CredentialOutcome.Unregistered()
                    : new VoidAuthNormalizedAccount.CredentialOutcome.Quarantined("MISSING_CREDENTIAL");
        }

        VoidAuthHashFormat.Detection detected = VoidAuthHashFormat.detect(raw);

        if (algorithmRaw != null) {
            VoidAuthHashFormat mapped = mapAlgorithm(algorithmRaw, profile);
            if (mapped == null) {
                return new VoidAuthNormalizedAccount.CredentialOutcome.Quarantined(
                        "UNKNOWN_ALGORITHM:" + sanitize(algorithmRaw));
            }
            if (mapped == VoidAuthHashFormat.UNKNOWN) {
                return new VoidAuthNormalizedAccount.CredentialOutcome.Quarantined(
                        "UNSUPPORTED_ALGORITHM:" + sanitize(algorithmRaw));
            }
            if (detected.isRecognizedHash() && !compatible(mapped, detected.format())) {
                return new VoidAuthNormalizedAccount.CredentialOutcome.Quarantined("ALGORITHM_MISMATCH");
            }
            if (!detected.isRecognizedHash()) {
                // The algorithm column declares the format; the payload is the raw hash body.
                if (mapped == VoidAuthHashFormat.BCRYPT && !raw.startsWith("$2")) {
                    return new VoidAuthNormalizedAccount.CredentialOutcome.Quarantined("ALGORITHM_MISMATCH");
                }
                detected = new VoidAuthHashFormat.Detection(mapped, raw, salt,
                        VoidAuthHashFormat.Confidence.EXACT, List.of());
            }
        }

        if (salt != null && (detected.format() == VoidAuthHashFormat.SHA256
                || detected.format() == VoidAuthHashFormat.SHA512
                || detected.format() == VoidAuthHashFormat.MD5)) {
            // A separate salt with an unsalted digest format is ambiguous; never guess.
            return new VoidAuthNormalizedAccount.CredentialOutcome.Quarantined("AMBIGUOUS_SALT");
        }

        if (!detected.isRecognizedHash()) {
            // Unknown value: quarantine by default. Plaintext is accepted only when the profile
            // explicitly opts in (sources documented to store plaintext), and is hashed at once.
            if (profile.plaintextAllowed()) {
                char[] plain = raw.toCharArray();
                try {
                    String hashed = passwords.hash(plain);
                    // self-check: the fresh hash must verify immediately, otherwise storage is broken
                    if (!verifier.verify(plain, VoidAuthHashFormat.detect(hashed))) {
                        return new VoidAuthNormalizedAccount.CredentialOutcome.Quarantined(
                                "STORAGE_SELF_CHECK_FAILED");
                    }
                    return new VoidAuthNormalizedAccount.CredentialOutcome.Ready(hashed);
                } finally {
                    Arrays.fill(plain, '\0');
                }
            }
            return new VoidAuthNormalizedAccount.CredentialOutcome.Quarantined("UNKNOWN_CREDENTIAL_FORMAT");
        }

        VoidAuthHashFormat format = detected.format();
        if (!format.verifiable()) {
            return new VoidAuthNormalizedAccount.CredentialOutcome.Quarantined("UNSUPPORTED_VARIANT:" + format.name());
        }

        String stored = storageValue(detected);
        if (stored.length() > MAX_HASH_CHARS) {
            return new VoidAuthNormalizedAccount.CredentialOutcome.Quarantined("HASH_TOO_LONG");
        }
        return new VoidAuthNormalizedAccount.CredentialOutcome.Ready(stored);
    }

    private static boolean compatible(VoidAuthHashFormat declared, VoidAuthHashFormat detected) {
        if (declared == detected) return true;
        // bcrypt variants share the $2... marker family
        return declared == VoidAuthHashFormat.BCRYPT && detected == VoidAuthHashFormat.BCRYPT_X;
    }

    private VoidAuthHashFormat mapAlgorithm(String raw, VoidAuthImportProfile profile) {
        String trimmed = raw.trim();
        VoidAuthHashFormat byName = profile.algorithmNames().get(trimmed);
        if (byName != null) return byName;
        VoidAuthHashFormat byNameIgnoreCase = profile.algorithmNames().get(trimmed.toLowerCase(Locale.ROOT));
        if (byNameIgnoreCase != null) return byNameIgnoreCase;
        try {
            return profile.algorithmIds().get(Integer.parseInt(trimmed));
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    /** Persisted form of a detected credential: raw Argon2id, {@code {TAG}payload} otherwise. */
    private static String storageValue(VoidAuthHashFormat.Detection detected) {
        String tag = detected.format().storageTag();
        return tag == null ? detected.payload() : "{" + tag + "}" + detected.payload();
    }

    private long createdAt(Map<String, Object> row, VoidAuthImportProfile profile) {
        for (String column : profile.createdColumns()) {
            Object value = row.get(column.toLowerCase(Locale.ROOT));
            if (value != null) return VoidAuthLegacyImport.normalizeTimestamp(value, clock);
        }
        return clock.millis();
    }

    // ------------------------------------------------------------------ row helpers

    private static String storedHash(VoidAuthNormalizedAccount account) {
        // if/instanceof instead of a pattern switch: core compiles with -source 17.
        VoidAuthNormalizedAccount.CredentialOutcome outcome = account.credential();
        if (outcome instanceof VoidAuthNormalizedAccount.CredentialOutcome.Ready ready) {
            return ready.storedHash();
        }
        if (outcome instanceof VoidAuthNormalizedAccount.CredentialOutcome.Unregistered) {
            return VoidAuthAccountStore.UNREGISTERED_HASH;
        }
        if (outcome instanceof VoidAuthNormalizedAccount.CredentialOutcome.Quarantined quarantined) {
            throw new IllegalStateException("quarantined row reached apply: " + quarantined.reason());
        }
        throw new IllegalStateException("unknown credential outcome: " + outcome);
    }

    private static String firstText(Map<String, Object> row, List<String> columns) {
        for (String column : columns) {
            String value = text(row, column);
            if (value != null) return value;
        }
        return null;
    }

    private static UUID firstUuid(Map<String, Object> row, List<String> columns) {
        for (String column : columns) {
            UUID uuid = parseUuid(text(row, column));
            if (uuid != null) return uuid;
        }
        return null;
    }

    private static UUID parseUuid(String value) {
        return VoidAuthLegacyImport.parseUuid(value);
    }

    private static String text(Map<String, Object> row, String column) {
        if (column == null) return null;
        Object value = row.get(column.toLowerCase(Locale.ROOT));
        if (value == null) return null;
        if (value instanceof byte[] bytes) return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
        String text = value.toString();
        return text.isBlank() ? null : text;
    }

    private static boolean truthy(String value) {
        if (value == null) return false;
        String lower = value.toLowerCase(Locale.ROOT);
        return lower.equals("1") || lower.equals("true") || lower.equals("yes") || lower.equals("on");
    }

    /** Report-safe rendering of a source-provided name (printable chars only, length capped). */
    private static String sanitize(String name) {
        if (name == null) return "<null>";
        StringBuilder sb = new StringBuilder(Math.min(name.length(), 32));
        for (int i = 0; i < name.length() && i < 32; i++) {
            char c = name.charAt(i);
            sb.append(c >= 0x20 && c < 0x7F ? c : '?');
        }
        return sb.toString();
    }

    private VoidAuthImportReport report(VoidAuthSourceConnector connector, VoidAuthImportProfile profile,
                                        Plan plan, boolean dryRun, boolean atomic, int imported, long startNanos) {
        String sourceLabel = connector instanceof VoidAuthSqliteConnector sqlite
                ? sqlite.sourceLabel() : connector.protocol();
        return new VoidAuthImportReport(
                UUID.randomUUID().toString(),
                profile.id(), profile.version(),
                connector.protocol(), sourceLabel,
                dryRun, atomic,
                plan.rowsRead(), plan.ready().size(), imported,
                plan.conflicts(), plan.quarantined(),
                plan.quarantineReasons(), plan.conflictDetails(),
                (System.nanoTime() - startNanos) / 1_000_000);
    }
}
