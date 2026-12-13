package dev.voidauth.core;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Encrypts TOTP secrets with a server-owned key and binds ciphertext to an account UUID. */
public final class VoidAuthRecoveryCrypto {
    private final byte[] key;
    private final SecureRandom random;

    public VoidAuthRecoveryCrypto(byte[] key, SecureRandom random) {
        if (key == null || key.length != 32 || random == null) throw new IllegalArgumentException("Invalid recovery key");
        this.key = key.clone();
        this.random = random;
    }

    public byte[] encrypt(UUID uuid, byte[] secret) throws GeneralSecurityException {
        return encrypt(uuid, secret, false);
    }

    byte[] encrypt(UUID uuid, byte[] secret, boolean adminLogin) throws GeneralSecurityException {
        if (uuid == null || secret == null || secret.length != 20) throw new IllegalArgumentException("Invalid recovery secret");
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(uuidBytes(uuid));
        if (adminLogin) cipher.updateAAD(new byte[] {1});
        byte[] ciphertext = cipher.doFinal(secret);
        ByteBuffer output = ByteBuffer.allocate(nonce.length + ciphertext.length);
        return output.put(nonce).put(ciphertext).array();
    }

    public byte[] decrypt(UUID uuid, byte[] stored) throws GeneralSecurityException {
        return decrypt(uuid, stored, false);
    }

    byte[] decrypt(UUID uuid, byte[] stored, boolean adminLogin) throws GeneralSecurityException {
        if (uuid == null || stored == null || stored.length != 48)
            throw new GeneralSecurityException("Invalid recovery ciphertext");
        byte[] nonce = java.util.Arrays.copyOfRange(stored, 0, 12);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(uuidBytes(uuid));
        if (adminLogin) cipher.updateAAD(new byte[] {1});
        return cipher.doFinal(stored, 12, stored.length - 12);
    }

    private static byte[] uuidBytes(UUID uuid) {
        return ByteBuffer.allocate(16).putLong(uuid.getMostSignificantBits())
                .putLong(uuid.getLeastSignificantBits()).array();
    }
}
