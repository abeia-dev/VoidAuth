package dev.voidauth.core;

import java.util.List;
import java.util.UUID;

/**
 * One source row normalized into a VoidAuth account. The internal UUID is kept distinct from the
 * typed external identities: a source-declared premium/Bedrock UUID is migration metadata, not
 * proof of the current connection.
 */
public record VoidAuthNormalizedAccount(
        String name,
        UUID internalUuid,
        List<VoidAuthAccountStore.IdentityBinding> identities,
        CredentialOutcome credential,
        long createdAt) {

    public VoidAuthNormalizedAccount {
        identities = identities == null ? List.of() : List.copyOf(identities);
    }

    /** What to do with the row's credential. Never holds plaintext: it is hashed immediately. */
    // No "permits" clause: all subtypes are nested here, so the compiler infers them
    // (an explicit list would resolve the names against VoidAuthNormalizedAccount and fail).
    public sealed interface CredentialOutcome {

        /** A persistable stored hash (tagged legacy format or Argon2id). */
        record Ready(String storedHash) implements CredentialOutcome { }

        /** No credential in the source and the profile explicitly allows it (e.g. FastLogin). */
        record Unregistered() implements CredentialOutcome { }

        /** The row must not be imported; {@code reason} never contains credential material. */
        record Quarantined(String reason) implements CredentialOutcome { }
    }
}
