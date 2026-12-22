package com.easyinject;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.jar.JarFile;

/**
 * Checks a downloaded JAR before it replaces a working one. Java does not always report a connection that
 * closed early: the stream can end as if the file were complete.
 */
final class DownloadCheck {
    private DownloadCheck() {
    }

    /** Sizes that are zero or negative are unknown and not checked. */
    static void requireSize(long actual, long expected) throws IOException {
        if (expected > 0 && actual != expected) {
            throw new IOException("The download is incomplete (" + actual + " of " + expected + " bytes). Please try again.");
        }
    }

    /** The digest is GitHub's "sha256:<hex>" value, or null for releases that have none. */
    static void requireValidJar(File file, long expectedSize, String digest) throws IOException {
        requireSize(file.length(), expectedSize);
        if (digest != null && digest.startsWith("sha256:") && !digest.equalsIgnoreCase("sha256:" + sha256(file))) {
            throw new IOException("The downloaded file does not match the release. Please try again.");
        }
        try (JarFile jar = new JarFile(file)) {
            if (jar.getManifest() == null) {
                throw new IOException("no manifest");
            }
        } catch (IOException e) {
            throw new IOException("The downloaded file is not a valid JAR (" + e.getMessage() + ").", e);
        }
    }

    private static String sha256(File file) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        try (InputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[64 * 1024];
            int n;
            while ((n = in.read(buffer)) >= 0) {
                digest.update(buffer, 0, n);
            }
        }
        StringBuilder hex = new StringBuilder();
        for (byte b : digest.digest()) {
            hex.append(String.format("%02x", b & 0xff));
        }
        return hex.toString();
    }
}
