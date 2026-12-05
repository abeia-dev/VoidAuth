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
 * hashed at import time and never persisted. The import never overwrites an existing account: all
 * UUID, name and identity collisions (against the target and inside the source itself) are detected
 * before the first write, and a failure while applying removes only the accounts this import
 * created.</p>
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

    /** Outcome of an import run. */
    public record Result(int accountsImported, int rowsSkipped, List<String> details) {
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
                return new Result(imported.accountsImported(), 0,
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
     */
    public Result apply(Source source, List<Row> rawRows) throws SQLException, ImportConflictException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(rawRows, "rawRows");
        if (rawRows.size() > MAX_ROWS) throw new ImportConflictException("Source contains too many rows");
        List<Row> rows = new ArrayList<>(rawRows.size());
        int skipped = 0;
        for (Row raw : rawRows) {
            Row normalized = normalize(source, raw);
            if (normalized == null) {
                skipped++;
                continue;
            }
            rows.add(normalized);
        }
        preflight(source, rows);
        List<Inserted> inserted = new ArrayList<>(rows.size());
        try {
            for (Row row : rows) {
                String stored = storageFor(row.password());
                VoidAuthAccountStore.IdentityKind kind = row.premiumUuid() != null
                        ? VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM
                        : VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
                UUID external = row.premiumUuid() != null ? row.premiumUuid() : row.uuid();
                boolean created = target.insert(new VoidAuthAccount(row.uuid(), row.name(), stored,
                        row.createdAt()), kind, external);
                if (!created) {
                    throw new ImportConflictException("Account, name or identity of '" + row.name()
                            + "' already exists in the target");
                }
                inserted.add(new Inserted(row.uuid(), stored));
            }
        } catch (SQLException | RuntimeException | ImportConflictException ex) {
            rollback(inserted);
            throw ex;
        }
        return new Result(inserted.size(), skipped, List.of(source.name().toLowerCase(Locale.ROOT)));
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

    /** Checks every row against the target and against the other rows before any write happens. */
    private void preflight(Source source, List<Row> rows) throws SQLException, ImportConflictException {
        Set<UUID> uuids = new HashSet<>();
        Set<String> names = new HashSet<>();
        Set<String> identities = new HashSet<>();
        for (Row row : rows) {
            if (!uuids.add(row.uuid())) {
                throw new ImportConflictException("Duplicate account UUID in source: " + row.uuid());
            }
            if (!names.add(row.name().toLowerCase(Locale.ROOT))) {
                throw new ImportConflictException("Duplicate account name in source: " + row.name());
            }
            VoidAuthAccountStore.IdentityKind kind = row.premiumUuid() != null
                    ? VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM
                    : VoidAuthAccountStore.IdentityKind.JAVA_OFFLINE;
            UUID external = row.premiumUuid() != null ? row.premiumUuid() : row.uuid();
            if (!identities.add(kind.name() + ":" + external)) {
                throw new ImportConflictException("Duplicate identity in source: " + kind + " " + external);
            }
            if (target.find(row.uuid()).isPresent()) {
                throw new ImportConflictException("Account UUID already exists in the target: " + row.uuid());
            }
            if (target.findByName(row.name()).isPresent()) {
                throw new ImportConflictException("Account name already exists in the target: " + row.name());
            }
            if (target.resolveIdentity(kind, external).isPresent()) {
                throw new ImportConflictException("Identity already linked in the target: " + kind + " " + external);
            }
        }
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

    /** Parses a canonical UUID string, returning {@code null} for anything else. */
    public static UUID parseUuid(String value) {
        if (value == null) return null;
        try {
            UUID uuid = UUID.fromString(value.trim());
            return uuid.toString().equalsIgnoreCase(value.trim()) ? uuid : null;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private record Inserted(UUID uuid, String storedHash) { }
}
