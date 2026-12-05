package dev.voidauth.core;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.SecureRandom;
import java.util.Set;

/**
 * Keeps the key used to derive the anti-abuse address tags.
 *
 * <p>The key stays outside the account database, exactly like the recovery key, and is created
 * once with 32 random bytes. Because the tags are derived from it, the counters survive a server
 * restart: changing the file resets every counter, so it must be kept.</p>
 */
public final class VoidAuthAntiAbuseKey {
    private static final String FILE_NAME = "anti-abuse.key";

    private VoidAuthAntiAbuseKey() { }

    /**
     * Reads the key from the given folder, creating it when it is missing.
     *
     * @param folder folder that holds the key file
     * @return the 32 byte key
     */
    public static byte[] loadOrCreate(Path folder) throws IOException {
        Files.createDirectories(folder);
        Path file = folder.resolve(FILE_NAME);
        if (Files.notExists(file)) {
            byte[] generated = new byte[32];
            new SecureRandom().nextBytes(generated);
            try {
                Files.write(file, generated, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                    Files.setPosixFilePermissions(file,
                            Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
                }
            } catch (FileAlreadyExistsException ignored) {
                // Another process created the key first; read that exact key below.
            }
        }
        byte[] stored = Files.readAllBytes(file);
        if (stored.length != 32) throw new IOException("Invalid anti-abuse key file");
        return stored;
    }
}
