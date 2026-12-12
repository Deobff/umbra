package io.umbra.core.util;

public final class BuildRoot {

    public static final String LABEL = "umbra.flow.mask.v1";

    public static final int BYTES = 32;

    private BuildRoot() {
    }

    public static byte[] derive(long seed) {
        return derive(seed, LABEL);
    }

    public static byte[] derive(long seed, String label) {
        if (label == null) {
            label = LABEL;
        }
        byte[] labelBytes = label.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] material = new byte[labelBytes.length + 8];
        System.arraycopy(labelBytes, 0, material, 0, labelBytes.length);
        for (int i = 0; i < 8; i++) {
            material[labelBytes.length + i] = (byte) (seed >>> (i * 8));
        }
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(material);
        } catch (java.security.NoSuchAlgorithmException missing) {
            throw new IllegalStateException("SHA-256 unavailable", missing);
        }
    }
}
