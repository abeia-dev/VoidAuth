package dev.voidauth.core;

/**
 * Verifies a candidate password against a detected legacy credential. Implementations must fail
 * closed: any malformed input, unsupported variant or exceeded cost limit returns {@code false}
 * instead of throwing or consuming unbounded CPU/memory.
 */
public interface VoidAuthCredentialVerifier {

    /** True when this verifier can verify the given format with its exact semantics. */
    boolean supports(VoidAuthHashFormat format);

    /**
     * Verifies {@code password} against a detection produced by
     * {@link VoidAuthHashFormat#detect(String)} (or assembled from an algorithm/salt column).
     *
     * @return true only on a positive, constant-time match
     */
    boolean verify(char[] password, VoidAuthHashFormat.Detection detection);
}
