package dev.voidauth.core;

import java.util.List;
import java.util.Map;

/**
 * A read-only connection to a foreign account source (SQLite file, remote SQL database, document
 * store, file export...). Connectors are organized by protocol, never by cloud vendor, and must:
 *
 * <ul>
 *   <li>open with least privilege and read-only access wherever the protocol supports it;</li>
 *   <li>never write to, copy over, or lock the source mutably (SQLite sources are opened with
 *       {@code mode=ro}; a live WAL database must be read through a consistent snapshot, not by
 *       copying the bare {@code .db} file);</li>
 *   <li>stream rows with a hard cap instead of loading the whole source into memory;</li>
 *   <li>quote every identifier and never execute SQL built from profile data beyond validated,
 *       quoted identifiers.</li>
 * </ul>
 *
 * <p>Row values are exposed by lower-cased column name. Values may be {@code String}, {@code Number},
 * {@code byte[]} or {@code null}; normalization happens in {@link VoidAuthUniversalImporter}.</p>
 */
public interface VoidAuthSourceConnector extends AutoCloseable {

    /** Protocol label, for example {@code sqlite}, {@code mysql}, {@code postgresql}. */
    String protocol();

    /** Lists the account tables/collections visible through this connection. */
    List<DiscoveredTable> discover() throws VoidAuthImportSourceException;

    /**
     * Streams up to {@code maxRows} rows of {@code table}, delivering each to {@code consumer}.
     * Only the columns requested (already validated identifiers) are selected.
     *
     * @throws VoidAuthImportSourceException when the table is missing, the cap is exceeded, or
     *         the read fails
     */
    void read(String table, List<String> columns, int maxRows, RowConsumer consumer)
            throws VoidAuthImportSourceException;

    @Override
    void close();

    /** A table/collection with its column names (lower-cased). */
    record DiscoveredTable(String name, List<String> columns) {
        public DiscoveredTable {
            columns = columns == null ? List.of() : List.copyOf(columns);
        }
    }

    @FunctionalInterface
    interface RowConsumer {
        /** Called once per row; keys are lower-cased column names. Must not retain credentials. */
        void row(Map<String, Object> values) throws VoidAuthImportSourceException;
    }
}
