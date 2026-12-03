/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.nio.file.attribute.PosixFilePermission;

/** Keeps the recovery encryption key outside the account database. */
public final class VoidAuthRecoveryKey {
    private VoidAuthRecoveryKey() { }

    public static byte[] loadOrCreate(Path folder, Map<String, String> environment) throws IOException {
        String configured = environment.get("VOIDAUTH_RECOVERY_KEY");
        if (configured != null) {
            try {
                byte[] key = Base64.getDecoder().decode(configured);
                if (key.length != 32) throw new IOException("Invalid recovery key length");
                return key;
            } catch (IllegalArgumentException ex) {
                throw new IOException("Invalid recovery key encoding", ex);
            }
        }
        Files.createDirectories(folder);
        Path file = folder.resolve("recovery.key");
        if (Files.notExists(file)) {
            byte[] generated = new byte[32];
            new SecureRandom().nextBytes(generated);
            try {
                Files.write(file, generated, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                if (file.getFileSystem().supportedFileAttributeViews().contains("posix"))
                    Files.setPosixFilePermissions(file, Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
            } catch (FileAlreadyExistsException ignored) {
                // Another process created the key first; read that exact key below.
            }
        }
        byte[] stored = Files.readAllBytes(file);
        if (stored.length != 32) throw new IOException("Invalid recovery key file");
        return stored;
    }
}
