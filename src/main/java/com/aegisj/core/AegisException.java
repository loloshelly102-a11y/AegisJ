package com.aegisj.core;

/** Checked failure raised by any pipeline stage. */
public class AegisException extends Exception {
    public AegisException(String message) {
        super(message);
    }

    public AegisException(String message, Throwable cause) {
        super(message, cause);
    }
}
