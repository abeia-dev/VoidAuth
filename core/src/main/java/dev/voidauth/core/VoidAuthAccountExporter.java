package dev.voidauth.core;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.EnumSet;
import org.jspecify.annotations.NonNull;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.sql.DataSource;

/**
 * Exports and imports portable VoidAuth account snapshots.
 *
 * <p>The snapshot contains stable account UUIDs, Argon2id PHC hashes, verified identities, the automatic
 * premium-login opt-in and AES-GCM encrypted TOTP recovery records. It never contains plaintext passwords,
 * raw addresses or trust material. Recovery ciphertext remains bound to the source server's recovery key;
 * keep that key with the snapshot when moving recovery enrollments to another server. Import never overwrites
 * an existing account: every collision is detected before writing, and a failure while applying a snapshot
 * removes the accounts created by that import.</p>
 */
public final class VoidAuthAccountExporter {
    /** Identifies a VoidAuth account snapshot. */
    public static final String FORMAT = "voidauth-accounts";
    /** Current snapshot schema. Unknown versions are rejected instead of guessed. */
    public static final int VERSION = 1;
    /** Upper bound that keeps a malformed or hostile document from exhausting memory. */
    public static final int MAX_ACCOUNTS = 100_000;

    private static final int PAGE_SIZE = 100;
    private static final int RECOVERY_CIPHER_BYTES = 48;
    private static final Pattern ACCOUNT_NAME = Pattern.compile("[A-Za-z0-9_]{3,16}");
    private static final Pattern ARGON2ID_HASH = Pattern.compile(
            "\\$argon2id\\$v=19\\$m=(\\d{1,6}),t=(\\d{1,2}),p=(\\d{1,2})"
            + "\\$[A-Za-z0-9+/]{22}\\$[A-Za-z0-9+/]{43}");
    private static final ObjectMapper JSON = new ObjectMapper();

    private final Clock clock;

    public VoidAuthAccountExporter() {
        this(Clock.systemUTC());
    }

    public VoidAuthAccountExporter(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** Serializes every account from {@code source} as a versioned JSON document. */
    public String exportToJson(VoidAuthAccountStore source) throws SQLException, IOException {
        Objects.requireNonNull(source, "source");
        Snapshot snapshot = snapshot(source);

        ObjectNode root = JSON.createObjectNode();
        root.put("format", FORMAT);
        root.put("version", VERSION);
        root.put("exportedAt", clock.millis());
        ArrayNode accounts = root.putArray("accounts");

        List<UUID> ordered = new ArrayList<>(snapshot.accounts().keySet());
        ordered.sort(Comparator.naturalOrder());
        for (UUID uuid : ordered) {
            AccountRow account = snapshot.accounts().get(uuid);
            if (account.name() == null || !ACCOUNT_NAME.matcher(account.name()).matches())
                throw new IOException("Refusing to export an account with an invalid name");
            if (!validPasswordHash(account.passwordHash()))
                throw new IOException("Refusing to export an account without an Argon2id password hash");
            if (account.createdAt() < 0)
                throw new IOException("Refusing to export an account with an invalid creation time");
            ObjectNode entry = accounts.addObject();
            entry.put("uuid", account.uuid().toString());
            entry.put("name", account.name());
            entry.put("passwordHash", account.passwordHash());
            entry.put("createdAt", account.createdAt());

            ArrayNode identities = entry.putArray("identities");
            List<IdentityRow> verified = new ArrayList<>(
                    snapshot.identities().getOrDefault(uuid, List.of()));
            verified.sort(Comparator.comparing((IdentityRow row) -> row.kind().name())
                    .thenComparing(row -> row.externalUuid().toString()));
            for (IdentityRow identity : verified) {
                ObjectNode node = identities.addObject();
                node.put("kind", identity.kind().name());
                node.put("externalUuid", identity.externalUuid().toString());
            }

            entry.put("premiumAuto", snapshot.premiumAuto().contains(uuid));
            RecoveryRow recovery = snapshot.recovery().get(uuid);
            if (recovery != null) {
                ObjectNode node = entry.putObject("recovery");
                node.put("secretCipher", Base64.getEncoder().encodeToString(recovery.secretCipher()));
                node.put("lastCounter", recovery.lastCounter());
            }
        }
        return JSON.writerWithDefaultPrettyPrinter().writeValueAsString(root);
    }

    /** Alias for {@link #exportToJson(VoidAuthAccountStore)}. */
    public String export(VoidAuthAccountStore source) throws SQLException, IOException {
        return exportToJson(source);
    }

    /** Writes a snapshot to disk. The resulting file must be protected like a password database. */
    public void exportTo(Path file, VoidAuthAccountStore source) throws SQLException, IOException {
        Objects.requireNonNull(file, "file");
        Files.writeString(file, exportToJson(source), StandardCharsets.UTF_8);
    }

    /**
     * Imports a snapshot into {@code target}.
     *
     * <p>All UUID, name and identity collisions are checked before the first write. If applying an account
     * fails after earlier accounts were created, those newly created accounts are deleted again; existing
     * target data is never modified.</p>
     */
    public ImportResult importFromJson(String json, VoidAuthAccountStore target)
            throws SQLException, IOException, InvalidFormatException, ImportConflictException {
        Objects.requireNonNull(target, "target");
        ParsedExport parsed = parse(json);
        preflight(parsed, target);
        return apply(parsed, target);
    }

    /** Alias for {@link #importFromJson(String, VoidAuthAccountStore)}. */
    public ImportResult importInto(String json, VoidAuthAccountStore target)
            throws SQLException, IOException, InvalidFormatException, ImportConflictException {
        return importFromJson(json, target);
    }

    /** Reads a snapshot from disk and imports it. */
    public ImportResult importFrom(Path file, VoidAuthAccountStore target)
            throws SQLException, IOException, InvalidFormatException, ImportConflictException {
        Objects.requireNonNull(file, "file");
        return importFromJson(Files.readString(file, StandardCharsets.UTF_8), target);
    }

    /** Exports {@code source} and applies the result to {@code target} in one step. */
    public ImportResult migrate(VoidAuthAccountStore source, VoidAuthAccountStore target)
            throws SQLException, IOException, InvalidFormatException, ImportConflictException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(target, "target");
        return importFromJson(exportToJson(source), target);
    }

    public record ImportResult(int accountsImported, int identitiesImported,
            int recoveriesImported, int premiumAutoImported) { }

    /** The snapshot is not a VoidAuth export or has an invalid shape. */
    public static final class InvalidFormatException extends Exception {
        public InvalidFormatException(String message) {
            super(message);
        }
    }

    /** The target already contains an account, name or identity from the snapshot. */
    public static final class ImportConflictException extends Exception {
        public ImportConflictException(String message) {
            super(message);
        }
    }

    private record AccountRow(UUID uuid, String name, String passwordHash, long createdAt) { }

    private record IdentityRow(VoidAuthAccountStore.IdentityKind kind, UUID externalUuid) { }

    private record RecoveryRow(byte[] secretCipher, long lastCounter) { }

    private record Snapshot(Map<UUID, AccountRow> accounts, Map<UUID, List<IdentityRow>> identities,
            Set<UUID> premiumAuto, Map<UUID, RecoveryRow> recovery) { }

    private record Identity(VoidAuthAccountStore.IdentityKind kind, UUID externalUuid) { }

    private record Recovery(byte[] secretCipher, long lastCounter) { }

    private record ExportedAccount(UUID uuid, String name, String passwordHash, long createdAt,
            List<Identity> identities, boolean premiumAuto, Recovery recovery) { }

    private record ParsedExport(List<ExportedAccount> accounts) { }

    private Snapshot snapshot(VoidAuthAccountStore source) throws SQLException {
        Connection connection = snapshotConnection(source);
        if (connection == null) return probeSnapshot(source);
        try (connection) {
            return readSnapshot(connection);
        }
    }

    /**
     * The account store intentionally exposes only point lookups for identities, so the snapshot uses a
     * connection borrowed from its own pool when possible. If that is unavailable the public API fallback
     * still exports accounts, recoveries and every identity that can be resolved from a stable UUID.
     */
    private static Connection snapshotConnection(VoidAuthAccountStore source) throws SQLException {
        try {
            Field pool = VoidAuthAccountStore.class.getDeclaredField("pool");
            pool.setAccessible(true);
            Object value = pool.get(source);
            if (value instanceof DataSource dataSource) return dataSource.getConnection();
        } catch (ReflectiveOperationException | RuntimeException ex) {
            // Fall through to the public API without logging store internals.
        }
        return null;
    }

    private static Snapshot readSnapshot(Connection connection) throws SQLException {
        Map<UUID, AccountRow> accounts = new LinkedHashMap<>();
        try (PreparedStatement query = connection.prepareStatement(
                "SELECT uuid, name, password_hash, created_at FROM accounts ORDER BY uuid");
                ResultSet rows = query.executeQuery()) {
            while (rows.next()) {
                UUID uuid = storedUuid(rows.getString(1));
                if (uuid == null) throw new SQLException("Invalid account UUID in store");
                accounts.put(uuid, new AccountRow(uuid, rows.getString(2),
                        rows.getString(3), rows.getLong(4)));
            }
        }

        Map<UUID, List<IdentityRow>> identities = new HashMap<>();
        try (PreparedStatement query = connection.prepareStatement(
                "SELECT kind, external_uuid, account_uuid FROM account_identities "
                + "ORDER BY account_uuid, kind, external_uuid");
                ResultSet rows = query.executeQuery()) {
            while (rows.next()) {
                UUID accountUuid = storedUuid(rows.getString(3));
                if (accountUuid == null || !accounts.containsKey(accountUuid)) continue;
                VoidAuthAccountStore.IdentityKind kind;
                try {
                    kind = VoidAuthAccountStore.IdentityKind.valueOf(rows.getString(1));
                } catch (IllegalArgumentException | NullPointerException ex) {
                    throw new SQLException("Invalid identity kind in store");
                }
                UUID externalUuid = storedUuid(rows.getString(2));
                if (externalUuid == null) throw new SQLException("Invalid identity UUID in store");
                identities.computeIfAbsent(accountUuid, ignored -> new ArrayList<>())
                        .add(new IdentityRow(kind, externalUuid));
            }
        }

        Set<UUID> premiumAuto = new HashSet<>();
        try (PreparedStatement query = connection.prepareStatement(
                "SELECT account_uuid FROM premium_auto_accounts");
                ResultSet rows = query.executeQuery()) {
            while (rows.next()) {
                UUID accountUuid = storedUuid(rows.getString(1));
                if (accountUuid != null && accounts.containsKey(accountUuid)) premiumAuto.add(accountUuid);
            }
        }

        Map<UUID, RecoveryRow> recovery = new HashMap<>();
        try (PreparedStatement query = connection.prepareStatement(
                "SELECT uuid, secret_cipher, last_counter FROM recovery_totp");
                ResultSet rows = query.executeQuery()) {
            while (rows.next()) {
                UUID accountUuid = storedUuid(rows.getString(1));
                if (accountUuid == null || !accounts.containsKey(accountUuid)) continue;
                byte[] cipher = rows.getBytes(2);
                long counter = rows.getLong(3);
                if (cipher == null || cipher.length != RECOVERY_CIPHER_BYTES || counter < 0)
                    throw new SQLException("Invalid recovery record in store");
                recovery.put(accountUuid, new RecoveryRow(cipher, counter));
            }
        }
        return new Snapshot(accounts, identities, premiumAuto, recovery);
    }

    private static Snapshot probeSnapshot(VoidAuthAccountStore source) throws SQLException {
        Map<UUID, AccountRow> accounts = new LinkedHashMap<>();
        int offset = 0;
        while (true) {
            List<dev.voidauth.api.VoidAuthApi.VoidAuthAccountInfo> page = source.list(offset, PAGE_SIZE);
            for (var info : page) {
                VoidAuthAccount account = source.find(info.uuid())
                        .orElseThrow(() -> new SQLException("Account disappeared during export"));
                accounts.put(account.uuid(), new AccountRow(account.uuid(), account.name(),
                        account.passwordHash(), account.createdAt()));
            }
            if (page.size() < PAGE_SIZE) break;
            offset += PAGE_SIZE;
            if (offset > MAX_ACCOUNTS) throw new SQLException("Too many accounts to export");
        }

        Map<UUID, List<IdentityRow>> identities = new HashMap<>();
        for (AccountRow account : accounts.values()) {
            List<IdentityRow> found = new ArrayList<>();
            Set<UUID> candidates = new LinkedHashSet<>();
            candidates.add(account.uuid());
            candidates.add(offlineUuid(account.name()));
            for (VoidAuthAccountStore.IdentityKind kind : VoidAuthAccountStore.IdentityKind.values()) {
                for (UUID candidate : candidates) {
                    if (source.resolveIdentity(kind, candidate).filter(account.uuid()::equals).isPresent()) {
                        found.add(new IdentityRow(kind, candidate));
                        break;
                    }
                }
            }
            if (!found.isEmpty()) identities.put(account.uuid(), found);
        }

        Set<UUID> premiumAuto = new HashSet<>();
        Map<UUID, RecoveryRow> recovery = new HashMap<>();
        for (UUID uuid : accounts.keySet()) {
            if (source.premiumAutoEnabled(uuid)) {
                boolean premiumIdentity = identities.getOrDefault(uuid, List.of()).stream()
                        .anyMatch(identity -> identity.kind() == VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM);
                if (!premiumIdentity)
                    throw new SQLException("Premium automatic login has no resolvable premium identity");
                premiumAuto.add(uuid);
            }
            source.recovery(uuid).ifPresent(record ->
                    recovery.put(uuid, new RecoveryRow(record.secretCipher(), record.lastCounter())));
        }
        return new Snapshot(accounts, identities, premiumAuto, recovery);
    }

    private static UUID offlineUuid(String name) {
        return UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8));
    }

    private static ParsedExport parse(String json) throws IOException, InvalidFormatException {
        if (json == null || json.isBlank()) throw new InvalidFormatException("Snapshot is empty");
        JsonNode root;
        try {
            root = JSON.readTree(json);
        } catch (JsonProcessingException ex) {
            throw new InvalidFormatException("Snapshot is not valid JSON");
        }
        if (root == null || !root.isObject())
            throw new InvalidFormatException("Snapshot root must be an object");

        JsonNode format = root.get("format");
        if (format == null || !format.isTextual() || !FORMAT.equals(format.textValue()))
            throw new InvalidFormatException("Unsupported snapshot format");
        JsonNode version = root.get("version");
        if (version == null || !version.isIntegralNumber() || !version.canConvertToInt())
            throw new InvalidFormatException("Missing snapshot version");
        if (version.intValue() != VERSION)
            throw new InvalidFormatException("Unsupported snapshot version");

        JsonNode accountNodes = root.get("accounts");
        if (accountNodes == null || !accountNodes.isArray())
            throw new InvalidFormatException("Missing accounts list");
        if (accountNodes.size() > MAX_ACCOUNTS)
            throw new InvalidFormatException("Snapshot contains too many accounts");

        List<ExportedAccount> accounts = new ArrayList<>(accountNodes.size());
        Set<UUID> uuids = new HashSet<>();
        Set<String> names = new HashSet<>();
        Set<String> identityKeys = new HashSet<>();
        for (JsonNode node : accountNodes) {
            if (!node.isObject()) throw new InvalidFormatException("Account entry must be an object");
            UUID uuid = uuid(node.get("uuid"), "account UUID");
            String name = text(node.get("name"), "account name");
            if (!ACCOUNT_NAME.matcher(name).matches())
                throw new InvalidFormatException("Invalid account name");
            String passwordHash = text(node.get("passwordHash"), "password hash");
            if (!validPasswordHash(passwordHash))
                throw new InvalidFormatException("Invalid Argon2id password hash");
            long createdAt = nonNegativeLong(node.get("createdAt"), "account creation time");

            if (!uuids.add(uuid)) throw new InvalidFormatException("Duplicate account UUID");
            if (!names.add(name.toLowerCase(Locale.ROOT)))
                throw new InvalidFormatException("Duplicate account name");

            List<Identity> identities = new ArrayList<>();
            JsonNode identityNodes = node.get("identities");
            if (identityNodes != null && !identityNodes.isNull()) {
                if (!identityNodes.isArray())
                    throw new InvalidFormatException("Identities must be a list");
                var kinds = EnumSet.noneOf(VoidAuthAccountStore.IdentityKind.class);
                for (JsonNode identityNode : identityNodes) {
                    if (!identityNode.isObject())
                        throw new InvalidFormatException("Identity entry must be an object");
                    VoidAuthAccountStore.IdentityKind kind = identityKind(identityNode.get("kind"));
                    UUID externalUuid = uuid(identityNode.get("externalUuid"), "identity UUID");
                    if (!kinds.add(kind))
                        throw new InvalidFormatException("Duplicate identity kind");
                    if (!identityKeys.add(kind.name() + ":" + externalUuid))
                        throw new InvalidFormatException("Duplicate verified identity");
                    identities.add(new Identity(kind, externalUuid));
                }
            }

            boolean premiumAuto = false;
            JsonNode autoNode = node.get("premiumAuto");
            if (autoNode != null && !autoNode.isNull()) {
                if (!autoNode.isBoolean())
                    throw new InvalidFormatException("Premium auto flag must be boolean");
                premiumAuto = autoNode.booleanValue();
            }
            if (premiumAuto && identities.stream()
                    .noneMatch(identity -> identity.kind() == VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM))
                throw new InvalidFormatException("Premium auto requires a verified premium identity");

            Recovery recovery = null;
            JsonNode recoveryNode = node.get("recovery");
            if (recoveryNode != null && !recoveryNode.isNull()) {
                if (!recoveryNode.isObject())
                    throw new InvalidFormatException("Recovery record must be an object");
                String encoded = text(recoveryNode.get("secretCipher"), "recovery ciphertext");
                byte[] cipher;
                try {
                    cipher = Base64.getDecoder().decode(encoded);
                } catch (IllegalArgumentException ex) {
                    throw new InvalidFormatException("Invalid recovery ciphertext");
                }
                if (cipher.length != RECOVERY_CIPHER_BYTES)
                    throw new InvalidFormatException("Invalid recovery ciphertext");
                long counter = nonNegativeLong(recoveryNode.get("lastCounter"), "recovery counter");
                recovery = new Recovery(cipher, counter);
            }

            accounts.add(new ExportedAccount(uuid, name, passwordHash, createdAt,
                    List.copyOf(identities), premiumAuto, recovery));
        }
        return new ParsedExport(List.copyOf(accounts));
    }

    private static void preflight(ParsedExport parsed, VoidAuthAccountStore target) throws SQLException,
            ImportConflictException {
        for (ExportedAccount account : parsed.accounts()) {
            if (target.find(account.uuid()).isPresent())
                throw new ImportConflictException("Account UUID already exists in the target");
            if (target.findByName(account.name()).isPresent())
                throw new ImportConflictException("Account name already exists in the target");
            for (Identity identity : account.identities()) {
                if (target.resolveIdentity(identity.kind(), identity.externalUuid()).isPresent())
                    throw new ImportConflictException("Verified identity is already linked in the target");
            }
        }
    }

    private static ImportResult apply(ParsedExport parsed, VoidAuthAccountStore target)
            throws SQLException, ImportConflictException {
        List<ExportedAccount> inserted = new ArrayList<>();
        int identitiesImported = 0;
        int recoveriesImported = 0;
        int premiumAutoImported = 0;
        try {
            for (ExportedAccount exported : parsed.accounts()) {
                VoidAuthAccount account = new VoidAuthAccount(exported.uuid(), exported.name(),
                        exported.passwordHash(), exported.createdAt());
                List<Identity> identities = exported.identities();
                boolean created;
                if (identities.isEmpty()) {
                    created = target.insert(account);
                } else {
                    Identity first = identities.get(0);
                    created = target.insert(account, first.kind(), first.externalUuid());
                }
                if (!created)
                    throw new ImportConflictException("Account or identity already exists in the target");
                inserted.add(exported);
                for (int index = 1; index < identities.size(); index++) {
                    Identity identity = identities.get(index);
                    // Imports restore a snapshot verbatim, so they bind every
                    // exported identity directly (the first-login guard protects
                    // live logins, not restores). A real collision still fails.
                    if (!target.bindRestoredIdentity(account.uuid(), identity.kind(),
                            identity.externalUuid()))
                        throw new ImportConflictException("Verified identity is already linked in the target");
                }
                identitiesImported += identities.size();

                if (exported.recovery() != null) {
                    Recovery recovery = exported.recovery();
                    if (!target.saveRecovery(account.uuid(), recovery.secretCipher(),
                            recovery.lastCounter()))
                        throw new ImportConflictException("Recovery record could not be stored");
                    recoveriesImported++;
                }

                if (exported.premiumAuto()) {
                    UUID premiumUuid = exported.identities().stream()
                            .filter(identity -> identity.kind()
                                    == VoidAuthAccountStore.IdentityKind.JAVA_PREMIUM)
                            .findFirst().orElseThrow()
                            .externalUuid();
                    if (!target.enablePremiumAuto(account.uuid(), premiumUuid))
                        throw new ImportConflictException("Premium automatic login could not be enabled");
                    premiumAutoImported++;
                }
            }
            return new ImportResult(parsed.accounts().size(), identitiesImported,
                    recoveriesImported, premiumAutoImported);
        } catch (SQLException | ImportConflictException ex) {
            rollback(target, inserted);
            throw ex;
        } catch (RuntimeException ex) {
            rollback(target, inserted);
            throw ex;
        }
    }

    private static void rollback(VoidAuthAccountStore target, List<ExportedAccount> inserted) {
        for (int index = inserted.size() - 1; index >= 0; index--) {
            ExportedAccount account = inserted.get(index);
            try {
                target.delete(account.uuid(), account.passwordHash());
            } catch (SQLException | RuntimeException ignored) {
                // Keep the original failure; a cleanup problem must not expose account material.
            }
        }
    }

    private static String text(JsonNode node, String field) throws InvalidFormatException {
        if (node == null || !node.isTextual() || node.textValue().isEmpty())
            throw new InvalidFormatException("Missing or invalid " + field);
        return node.textValue();
    }

    private static UUID uuid(JsonNode node, String field) throws InvalidFormatException {
        String value = text(node, field);
        try {
            UUID uuid = UUID.fromString(value);
            if (!uuid.toString().equals(value))
                throw new InvalidFormatException("Invalid " + field);
            return uuid;
        } catch (IllegalArgumentException ex) {
            throw new InvalidFormatException("Invalid " + field);
        }
    }

    private static VoidAuthAccountStore.@NonNull IdentityKind identityKind(JsonNode node)
            throws InvalidFormatException {
        String value = text(node, "identity kind");
        try {
            return VoidAuthAccountStore.IdentityKind.valueOf(value);
        } catch (IllegalArgumentException ex) {
            throw new InvalidFormatException("Invalid identity kind");
        }
    }

    private static long nonNegativeLong(JsonNode node, String field)
            throws InvalidFormatException {
        if (node == null || !node.isIntegralNumber() || !node.canConvertToLong())
            throw new InvalidFormatException("Missing or invalid " + field);
        long value = node.longValue();
        if (value < 0) throw new InvalidFormatException("Invalid " + field);
        return value;
    }

    private static boolean validPasswordHash(String value) {
        if (value == null) return false;
        if (VoidAuthAccountStore.UNREGISTERED_HASH.equals(value) || "!mojang-verified-only".equals(value)) return true;
        Matcher matcher = ARGON2ID_HASH.matcher(value);
        if (!matcher.matches()) return false;
        try {
            int memory = Integer.parseInt(matcher.group(1));
            int iterations = Integer.parseInt(matcher.group(2));
            int parallelism = Integer.parseInt(matcher.group(3));
            return memory >= 8192 && memory <= 262144
                    && iterations >= 1 && iterations <= 10
                    && parallelism >= 1 && parallelism <= 8;
        } catch (NumberFormatException ex) {
            return false;
        }
    }

    private static UUID storedUuid(String value) {
        if (value == null) return null;
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }
}
