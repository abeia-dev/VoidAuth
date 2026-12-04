/*
 * VoidAuth — autenticação de jogadores Java offline e verificados
 * Copyright (C) 2026 abeia-dev
 * SPDX-License-Identifier: GPL-3.0-only
 */

package dev.voidauth.core;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/** Encodes Argon2id hashes with their parameters so future settings can trigger rehashing. */
public final class VoidAuthPasswordStorage {
    private static final int SALT_BYTES = 16;
    private static final int HASH_BYTES = 32;
    private static final int MAX_PASSWORD_CHARS = 1024;
    private final SecureRandom random = new SecureRandom();
    private final int memoryKiB;
    private final int iterations;
    private final int parallelism;

    public VoidAuthPasswordStorage() { this(19456, 2, 1); }

    public VoidAuthPasswordStorage(int memoryKiB, int iterations, int parallelism) {
        if (memoryKiB < 8192 || memoryKiB > 262144 || iterations < 1 || iterations > 10
                || parallelism < 1 || parallelism > 8) {
            throw new IllegalArgumentException("Argon2 settings are outside supported limits");
        }
        this.memoryKiB = memoryKiB;
        this.iterations = iterations;
        this.parallelism = parallelism;
    }

    public String hash(char[] password) {
        validate(password);
        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        byte[] result = derive(password, salt, memoryKiB, iterations, parallelism);
        return "$argon2id$v=19$m=" + memoryKiB + ",t=" + iterations + ",p=" + parallelism
                + "$" + Base64.getEncoder().withoutPadding().encodeToString(salt)
                + "$" + Base64.getEncoder().withoutPadding().encodeToString(result);
    }

    public boolean verify(char[] password, String encoded) {
        if (password == null || password.length == 0 || password.length > MAX_PASSWORD_CHARS) return false;
        try {
            Parsed parsed = parse(encoded);
            byte[] actual = derive(password, parsed.salt, parsed.memoryKiB, parsed.iterations, parsed.parallelism);
            int mismatch = 0;
            for (int i = 0; i < HASH_BYTES; i++) mismatch |= actual[i] ^ parsed.hash[i];
            return mismatch == 0;
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    public boolean needsRehash(String encoded) {
        try {
            Parsed parsed = parse(encoded);
            return parsed.memoryKiB != memoryKiB || parsed.iterations != iterations
                    || parsed.parallelism != parallelism;
        } catch (IllegalArgumentException ex) {
            return true;
        }
    }

    private static byte[] derive(char[] password, byte[] salt, int memory, int passes, int lanes) {
        java.nio.ByteBuffer buffer = StandardCharsets.UTF_8.encode(java.nio.CharBuffer.wrap(password));
        byte[] passwordBytes = new byte[buffer.remaining()];
        buffer.get(passwordBytes);
        try {
            Argon2Parameters parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                    .withMemoryAsKB(memory).withIterations(passes).withParallelism(lanes)
                    .withSalt(salt).build();
            byte[] output = new byte[HASH_BYTES];
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(parameters);
            generator.generateBytes(passwordBytes, output);
            return output;
        } finally {
            java.util.Arrays.fill(passwordBytes, (byte) 0);
            java.util.Arrays.fill(buffer.array(), (byte) 0);
        }
    }

    private static void validate(char[] password) {
        if (password == null || password.length == 0 || password.length > MAX_PASSWORD_CHARS) {
            throw new IllegalArgumentException("Invalid password length");
        }
    }

    private static Parsed parse(String encoded) {
        if (encoded == null || encoded.length() > 256) throw new IllegalArgumentException("Invalid hash");
        String[] parts = encoded.split("\\$", -1);
        if (parts.length != 6 || !parts[0].isEmpty() || !parts[1].equals("argon2id")
                || !parts[2].equals("v=19")) throw new IllegalArgumentException("Invalid hash");
        String[] settings = parts[3].split(",", -1);
        if (settings.length != 3 || !settings[0].startsWith("m=") || !settings[1].startsWith("t=")
                || !settings[2].startsWith("p=")) throw new IllegalArgumentException("Invalid hash");
        int memory = Integer.parseInt(settings[0].substring(2));
        int passes = Integer.parseInt(settings[1].substring(2));
        int lanes = Integer.parseInt(settings[2].substring(2));
        new VoidAuthPasswordStorage(memory, passes, lanes);
        byte[] salt = Base64.getDecoder().decode(parts[4]);
        byte[] hash = Base64.getDecoder().decode(parts[5]);
        if (salt.length != SALT_BYTES || hash.length != HASH_BYTES) throw new IllegalArgumentException("Invalid hash");
        return new Parsed(memory, passes, lanes, salt, hash);
    }

    private record Parsed(int memoryKiB, int iterations, int parallelism, byte[] salt, byte[] hash) { }
}
