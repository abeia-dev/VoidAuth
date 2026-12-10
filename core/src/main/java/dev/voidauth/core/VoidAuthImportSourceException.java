package dev.voidauth.core;

/** The source could not be opened, discovered or read. Never carries credential material. */
public final class VoidAuthImportSourceException extends Exception {

    public VoidAuthImportSourceException(String message) {
        super(message);
    }

    public VoidAuthImportSourceException(String message, Throwable cause) {
        super(message, cause);
    }
}
