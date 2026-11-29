package com.guardianeye.metadata;

/** Thrown when the selected file is not an image format GuardianEye can process. */
public class UnsupportedImageException extends Exception {
    private static final long serialVersionUID = 1L;

    public UnsupportedImageException(String message) {
        super(message);
    }
}
