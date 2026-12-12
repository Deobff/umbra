package io.umbra.core.pass.impl.numberhash;

public final class Hashes {

    public static final String DOMAIN_FULL = "full int domain (bijective)";

    private Hashes() {
    }

    public static int skidStrict(int value) {
        return value ^ (value >>> 16);
    }

    public static int skidDonorEmitted(int value) {
        return value ^ (value >>> 29);
    }

    public static int intellijStrict(int value) {
        return value ^ (value >>> 16);
    }

    public static int bitwiseStrict(int value) {
        return ((value & (7 << 29)) >> 29) | (value << 3);
    }

    public static int rotateLeft3(int value) {
        return Integer.rotateLeft(value, 3);
    }

    public static int legacyStrict(int value) {
        if (value == 0) {
            return 0;
        }
        return (((value * 31) >>> 4) % value) ^ (value >>> 16);
    }

    public static int[] findCollision(int[] inputs, int[] hashes) {
        java.util.HashMap<Integer, Integer> seen = new java.util.HashMap<Integer, Integer>();
        for (int i = 0; i < inputs.length; i++) {
            Integer previous = seen.put(Integer.valueOf(hashes[i]), Integer.valueOf(inputs[i]));
            if (previous != null && previous.intValue() != inputs[i]) {
                return new int[] { previous.intValue(), inputs[i] };
            }
        }
        return null;
    }
}
