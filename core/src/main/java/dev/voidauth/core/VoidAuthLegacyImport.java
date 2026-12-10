package dev.voidauth.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Clock;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Imports accounts from other authentication plugins into a VoidAuth account store:
 * {@code voidauth} (its own JSON snapshot), {@code nlogin}, {@code openlogin}, {@code authme},
 * {@code fastlogin} and {@code librelogin}.
 *
 * <p>Every source value is normalized through {@link VoidAuthLegacyHash}: known legacy hashes are
 * stored tagged so they verify once and are then upgraded to Argon2id, and plaintext passwords are
 * hashed at import time and never persisted. The import never overwrites an existing account: an
 * account that VoidAuth already knows keeps its own credential and its row is skipped, while the
 * remaining rows are still imported. Accounts registered before the import and accounts brought in
 * by the import therefore work side by side. A failure while applying removes only the accounts
 * this import created.</p>
 */
public final class VoidAuthLegacyImport {

    /** Supported import sources for {@code /voidauth import <fonte> <arquivo>}. */
    public enum Source {
        VOIDAUTH, NLOGIN, OPENLOGIN, AUTHME, FASTLOGIN, LIBRELOGIN;

        public static Source parse(String value) {
            if (value == null) throw new IllegalArgumentException("Missing import source");
            return switch (value.trim().toLowerCase(Locale.ROOT)) {
                case "voidauth" -> VOIDAUTH;
                case "nlogin" -> NLOGIN;
                case "openlogin" -> OPENLOGIN;
                case "authme" -> AUTHME;
                case "fastlogin" -> FASTLOGIN;
                case "librelogin" -> LIBRELOGIN;
                default -> throw new IllegalArgumentException("Unknown import source '" + value
                        + "'; expected voidauth, nlogin, openlogin, authme, fastlogin or librelogin");
            };
        }
    }

    /** One account row read from a foreign source, before normalization. */
    public record Row(UUID uuid, String name, String password, long createdAt, UUID premiumUuid) { }

    /**
     * Outcome of an import run.
     *
     * @param accountsImported accounts created by this run
     * @param rowsSkipped source rows that were not imported (invalid names, duplicates in the
     *        source and accounts that the target already had)
     * @param accountsKept source rows skipped because the target already had that account; those
     *        accounts kept their own credential and were not replaced
     * @param details the source name followed by one line per skipped row
     */
    public record Result(int accountsImported, int rowsSkipped, int accountsKept, List<String> details) {
        public Result {
            details = details == null ? List.of() : List.copyOf(details);
        }
    }

    /** The target already contains one of the source accounts, or the source itself is inconsistent. */
    public static final class ImportConflictException extends Exception {
        public ImportConflictException(String message) {
            super(message);
        }
    }

    /** The file is not a readable database/snapshot for the requested source. */
    public static final class InvalidSourceException extends Exception {
        public InvalidSourceException(String message) {
            super(message);
        }

        public InvalidSourceException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private static final int MAX_ROWS = 100_000;
    private static final DateTimeFormatter[] DATE_TIME_FORMATS = {
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"),
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss"),
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS"),
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS")};

    private final VoidAuthAccountStore target;
    private final VoidAuthPasswordStorage passwords;
    private final Clock clock;

    public VoidAuthLegacyImport(VoidAuthAccountStore target, VoidAuthPasswordStorage passwords) {
        this(target, passwords, Clock.systemUTC());
    }

    public VoidAuthLegacyImport(VoidAuthAccountStore target, VoidAuthPasswordStorage passwords, Clock clock) {
        this.target = Objects.requireNonNull(target, "target");
        this.passwords = Objects.requireNonNull(passwords, "passwords");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Reads {@code file} as the given source and imports its accounts into the target store.
     *
     * <p>For {@link Source#VOIDAUTH} the file is a VoidAuth JSON snapshot and the import is delegated
     * to {@link VoidAuthAccountExporter}, which applies the same never-overwrite and rollback
     * guarantees. For every other source the file is a SQLite database following the plugin's public
     * schema.</p>
     */
    public Result run(Source source, Path file) throws IOException, SQLException,
            InvalidSourceException, ImportConflictException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(file, "file");
        if (source == Source.VOIDAUTH) {
            try {
                VoidAuthAccountExporter.ImportResult imported =
                        new VoidAuthAccountExporter(clock).importFrom(file, target);
                return new Result(imported.accountsImported(), 0, 0,
                        List.of("voidauth snapshot: " + imported.identitiesImported() + " identities, "
                                + imported.recoveriesImported() + " recovery records"));
            } catch (VoidAuthAccountExporter.ImportConflictException ex) {
                throw new ImportConflictException(ex.getMessage());
            } catch (VoidAuthAccountExporter.InvalidFormatException ex) {
                throw new InvalidSourceException(ex.getMessage(), ex);
            }
        }
        List<Row> rows = VoidAuthSqliteImportReader.forSource(source).read(file);
        return apply(source, rows);
    }

    /**
     * Normalizes, preflights and applies already-read rows. Exposed separately so tests and callers
     * with in-memory rows share the exact collision and rollback path.
     *
     * <p>Rows that collide with an account the target already has are skipped and reported: the
     * existing account keeps its own credential and the other rows are still imported. Rows that
     * collide with each other inside the source are skipped as well, keeping the first one.</p>
     */
    public Result apply(Source source, List<Row> rawRows) throws SQLException, ImportConflictException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(rawRows, "rawRows");
        if (rawRows.size() > MAX_ROWS) throw new ImportConflictException("Source contains too many rows");
        List<String> conflicts = new ArrayList<>();
        List<Row> rows = new ArrayList<>(rawRows.size());
        int skipped = 0;
        int kept = 0;
        Set<UUID> uuids = new HashSet<>();
        Set<String> names = new HashSet<>();
        Set<String> identities = new HashSet<>();
        for (Row raw : rawRows) {
            Row normalized = normalize(source, raw);
            if (normalized == null) {
                skipped++;
                continue;
            }
            // An account that VoidAuth already knows keeps its own credential. The import never
            // replaces it, so the row is skipped and the remaining rows are still imported.
            String conflict = targetConflict(normalized);
            if (conflict != null) {
                skipped++;
                kept++;
                conflicts.add(normalized.name() + ": " + conflict);
                continue;
            }
            if (!uuids.add(normalized.uuid())) {
                skipped++;
                conflicts.add(normalized.name() + ": duplicate account UUID in source");
                continue;
            }
            if (!names.add(normalized.name().toLowerCase(Locale.ROOT))) {
                skipped++;
                conflicts.add(normalized.name() + ": duplicate account name in source");
                continue;
            }
            if (!identities.add(identityKey(normalized))) {
                skipped++;
                conflicts.add(normalized.name() + ": duplicate identity in source");
                continue;
            }
            String password = normalized.password();
            boolean hasCredential = password != null && !password.isBlank();
            if (hasCredential
                    && VoidAuthLegacyHash.detect(password) == VoidAuthLegacyHash.Scheme.PLAINTEXT) {
                if (source == Source.NLOGIN) {
                    // nLogin stores password hashes. Do not reinterpret an unknown hash as a
                    // literal password: abort before any write.
                    throw new ImportConflictException("Unsupported nLogin password format for '"
                            + normalized.name() + "'; no accounts were imported");
                }
                // Never reinterpret an unknown hash as a literal password in any other source:
                // that would silently create an unintended credential in the target.
                skipped++;
                conflicts.add(normalized.name() + ": unsupported password format; row quarantined");
                continue;
            }
            if (!hasCredential && source != Source.FASTLOGIN) {
                // A missing credential must not become a registrable account unless the source
                // is known to have no password column at all (FastLogin).
                skipped++;
                conflicts.add(normalized.name() + ": missing password; row quarantined");
                continue;
            }
            rows.add(normalized);
        }
        List<Inserted> inserted = new ArrayList<>(rows.size());
        try {
            for (Row row : rows) {
                String stored = storageFor(row.password());
                UUID external = externalUuid(row);
                boolean created = target.insert(new VoidAuthAccount(row.uuid(), row.name(), stored,
                        row.createdAt()), kindOf(row), external);
                if (!created) {
                    // The target changed between the check and the write; keep that account and
                    // continue with the remaining rows.
                    skipped++;
                    kept++;
                    conflicts.add(row.name() + ": account, name or identity already exists in the target");
                    continue;
                }
                inserted.add(new Inserted(row.uuid(), stored));
            }
        } catch (SQLException | RuntimeException ex) {
            rollback(inserted);
            throw ex;
        }
        List<String> details = new ArrayList<>();
        details.add(source.name().toLowerCase(Locale.ROOT));
        details.addAll(conflicts);
        return new Result(inserted.size(), skipped, kept, details);
    }

    /** Reports why the row cannot be imported because the target already knows that account. */
    private String targetConflict(Row row) throws SQLException {
        if (target.find(row.uuid()).isPresent()) {
            return "account UUID already exists in the target";
        }
        if (target.findByName(row.name()).isPresent()) {
            return "account name already exists in the target";
        }
        if (target.resolveIdentity(kindOf(row), externalUuid(row)).isPresent()) {
            return "identity already linked in the target";
        }
        return null;
    }

    /** Identity kind of a source row: premium rows were verified with Mojang by the source plugin. */
    private static VoidAuthAccountStore.IdentityKind kindOf(Row row) {
        return row.premiumUuid() != null
                ? VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM
                : VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
    }

    /** External identity of a source row. */
    private static UUID externalUuid(Row row) {
        return row.premiumUuid() != null ? row.premiumUuid() : offlineUuid(row.name());
    }

    /** Key that detects two source rows pointing at the same identity. */
    private static String identityKey(Row row) {
        return kindOf(row).name() + ":" + externalUuid(row);
    }

    /** Resolves the account UUID, premium identity and creation time for one source row. */
    private Row normalize(Source source, Row raw) {
        if (raw == null || raw.name() == null || !raw.name().matches("[A-Za-z0-9_]{3,16}")) return null;
        String name = raw.name();
        UUID offline = offlineUuid(name);
        // A premium UUID means the source plugin itself verified the account with Mojang; the account
        // is keyed by that UUID. Otherwise the account keeps the source UUID or the offline UUID.
        UUID uuid = raw.premiumUuid() != null ? raw.premiumUuid()
                : (raw.uuid() != null ? raw.uuid() : offline);
        UUID premium = raw.premiumUuid();
        long createdAt = raw.createdAt() > 0 ? raw.createdAt() : clock.millis();
        return new Row(uuid, name, raw.password(), createdAt, premium);
    }

    private String storageFor(String password) {
        String stored = VoidAuthLegacyHash.forStorage(password, passwords);
        return stored != null ? stored : VoidAuthAccountStore.UNREGISTERED_HASH;
    }

    /** Removes only the accounts this import created, in reverse order. */
    private void rollback(List<Inserted> inserted) {
        for (int index = inserted.size() - 1; index >= 0; index--) {
            Inserted entry = inserted.get(index);
            try {
                target.delete(entry.uuid(), entry.storedHash());
            } catch (SQLException | RuntimeException ignored) {
                // Keep the original failure; a cleanup problem must not expose account material.
            }
        }
    }

    /** Offline-mode UUID of a player name, matching the platform's offline UUID derivation. */
    public static UUID offlineUuid(String name) {
        return UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8));
    }

    /** Epoch milliseconds for a source timestamp that may be seconds, milliseconds or a datetime string. */
    public static long normalizeTimestamp(Object raw, Clock clock) {
        if (raw == null) return clock.millis();
        if (raw instanceof Number number) {
            long value = number.longValue();
            return value < 100_000_000_000L ? Math.max(value, 0) * 1000 : value;
        }
        String text = raw.toString().trim();
        if (text.isEmpty()) return clock.millis();
        if (text.matches("\\d+")) {
            long value = Long.parseLong(text);
            return value < 100_000_000_000L ? value * 1000 : value;
        }
        for (DateTimeFormatter format : DATE_TIME_FORMATS) {
            try {
                return LocalDateTime.parse(text, format).toInstant(ZoneOffset.UTC).toEpochMilli();
            } catch (RuntimeException ignored) {
                // try the next format
            }
        }
        try {
            return LocalDate.parse(text, DateTimeFormatter.ISO_LOCAL_DATE)
                    .atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli();
        } catch (RuntimeException ignored) {
            return clock.millis();
        }
    }

    /** Parses a canonical or compact UUID string, returning {@code null} for anything else. */
    public static UUID parseUuid(String value) {
        if (value == null) return null;
        String normalized = value.trim();
        if (normalized.matches("[0-9a-fA-F]{32}")) {
            normalized = normalized.substring(0, 8) + "-" + normalized.substring(8, 12)
                    + "-" + normalized.substring(12, 16) + "-" + normalized.substring(16, 20)
                    + "-" + normalized.substring(20);
        }
        try {
            UUID uuid = UUID.fromString(normalized);
            return uuid.toString().equalsIgnoreCase(normalized) ? uuid : null;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private record Inserted(UUID uuid, String storedHash) { }
}
