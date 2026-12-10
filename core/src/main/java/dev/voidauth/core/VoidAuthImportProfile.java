package dev.voidauth.core;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * A versioned, data-only mapping from a foreign account table/collection to VoidAuth accounts.
 *
 * <p>Profiles are identified by {@code id} + {@code version} and are safe to share: they contain
 * only table/column names, format mappings and policy flags — never passwords, peppers, tokens,
 * DSNs with credentials, scripts or arbitrary SQL. Identifiers are validated against a strict
 * pattern and are always quoted by the connectors, so a profile cannot inject SQL.</p>
 *
 * <p>Column lists are in priority order: the first column present in the source is used.</p>
 */
public record VoidAuthImportProfile(
        String id,
        int version,
        String table,
        List<String> nameColumns,
        List<String> credentialColumns,
        String saltColumn,
        String algorithmColumn,
        Map<String, VoidAuthHashFormat> algorithmNames,
        Map<Integer, VoidAuthHashFormat> algorithmIds,
        List<String> uuidColumns,
        List<String> premiumUuidColumns,
        String bedrockUuidColumn,
        String premiumFlagColumn,
        List<String> createdColumns,
        boolean plaintextAllowed,
        boolean unregisteredAllowed,
        int maxRows) {

    /** SQL identifier: letters, digits, underscore; must not start with a digit. Max 64 chars. */
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,63}");

    public static final int DEFAULT_MAX_ROWS = 100_000;
    public static final int ABSOLUTE_MAX_ROWS = 1_000_000;

    public VoidAuthImportProfile {
        Objects.requireNonNull(id, "id");
        if (id.isBlank() || id.length() > 64 || !IDENTIFIER.matcher(id).matches()) {
            throw new IllegalArgumentException("Invalid profile id: " + id);
        }
        if (version < 1) throw new IllegalArgumentException("Invalid profile version: " + version);
        validateIdentifier(table, "table");
        nameColumns = requireColumns(nameColumns, "name");
        credentialColumns = copyColumns(credentialColumns, "credential");
        if (saltColumn != null) validateIdentifier(saltColumn, "salt column");
        if (algorithmColumn != null) validateIdentifier(algorithmColumn, "algorithm column");
        algorithmNames = algorithmNames == null ? Map.of() : Map.copyOf(algorithmNames);
        algorithmIds = algorithmIds == null ? Map.of() : Map.copyOf(algorithmIds);
        if (algorithmNames.size() > 64 || algorithmIds.size() > 64) {
            throw new IllegalArgumentException("Profile " + id + " has too many algorithm mappings");
        }
        for (var entry : algorithmNames.entrySet()) {
            if (entry.getKey() == null || entry.getKey().isBlank() || entry.getValue() == null) {
                throw new IllegalArgumentException("Invalid algorithm name mapping in profile " + id);
            }
        }
        uuidColumns = copyColumns(uuidColumns, "uuid");
        premiumUuidColumns = copyColumns(premiumUuidColumns, "premium uuid");
        if (bedrockUuidColumn != null) validateIdentifier(bedrockUuidColumn, "bedrock uuid column");
        if (premiumFlagColumn != null) validateIdentifier(premiumFlagColumn, "premium flag column");
        createdColumns = copyColumns(createdColumns, "created");
        if (maxRows < 1 || maxRows > ABSOLUTE_MAX_ROWS) {
            throw new IllegalArgumentException("Invalid maxRows: " + maxRows);
        }
    }

    /** Copy with a different table name (for sources whose table is configurable). */
    public VoidAuthImportProfile withTable(String newTable) {
        return new VoidAuthImportProfile(id, version, newTable, nameColumns, credentialColumns,
                saltColumn, algorithmColumn, algorithmNames, algorithmIds, uuidColumns, premiumUuidColumns,
                bedrockUuidColumn, premiumFlagColumn, createdColumns, plaintextAllowed, unregisteredAllowed,
                maxRows);
    }

    private static List<String> requireColumns(List<String> columns, String what) {
        List<String> copy = copyColumns(columns, what);
        if (copy.isEmpty()) throw new IllegalArgumentException("Profile needs at least one " + what + " column");
        return copy;
    }

    private static List<String> copyColumns(List<String> columns, String what) {
        if (columns == null) return List.of();
        List<String> copy = List.copyOf(columns);
        for (String column : copy) validateIdentifier(column, what + " column");
        return copy;
    }

    private static void validateIdentifier(String value, String what) {
        if (value == null || !IDENTIFIER.matcher(value).matches()) {
            throw new IllegalArgumentException("Invalid " + what + ": " + value);
        }
    }
}
