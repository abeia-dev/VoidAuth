package dev.voidauth.core;

import java.io.IOException;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.List;

/**
 * Reads account rows from a foreign plugin's storage file. Implementations follow the plugin's
 * public database schema only; no proprietary plugin code is reused.
 */
public interface VoidAuthImportReader {

    /** Reads every account row from {@code file}. */
    List<VoidAuthLegacyImport.Row> read(Path file)
            throws IOException, SQLException, VoidAuthLegacyImport.InvalidSourceException;
}
