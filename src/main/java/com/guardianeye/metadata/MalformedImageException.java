package com.guardianeye.metadata;

/** Thrown when an image file is damaged or does not follow its format's structure. */
public class MalformedImageException extends Exception {
    private static final long serialVersionUID = 1L;

    public MalformedImageException(String message) {
        super(message);
    }
}
