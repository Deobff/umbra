package io.umbra.core.jni;

import java.util.Random;

public final class NativePe {

    private static final String ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    private NativePe() {
    }

    public static byte[] harden(byte[] image, long seed, String target) {
        if (image == null || image.length < 0x80 || target == null || target.indexOf("windows") < 0) {
            return image;
        }
        int pe = readInt(image, 0x3C);
        if (pe <= 0 || pe + 24 > image.length || readInt(image, pe) != 0x00004550) {
            return image;
        }
        int coff = pe + 4;
        int sections = readShort(image, coff + 2);
        int optionalSize = readShort(image, coff + 16);
        int optional = coff + 20;
        if (optional + optionalSize > image.length || sections <= 0 || sections > 96) {
            return image;
        }
        int magic = readShort(image, optional);
        if (magic != 0x10B && magic != 0x20B) {
            return image;
        }
        Random random = new Random(seed ^ ((long) target.hashCode() << 32));
        int table = optional + optionalSize;
        for (int i = 0; i < sections; i++) {
            int entry = table + i * 40;
            if (entry + 40 > image.length) {
                break;
            }
            for (int j = 0; j < 8; j++) {
                image[entry + j] = 0;
            }
            for (int j = 0; j < 8; j++) {
                image[entry + j] = (byte) ALPHABET.charAt(random.nextInt(ALPHABET.length()));
            }
        }
        int characteristics = optional + 70;
        if (characteristics + 2 <= image.length) {
            int flags = readShort(image, characteristics);
            flags |= 0x0020;
            flags |= 0x0040;
            flags |= 0x0100;
            image[characteristics] = (byte) (flags & 0xFF);
            image[characteristics + 1] = (byte) ((flags >>> 8) & 0xFF);
        }
        int directories = optional + (magic == 0x20B ? 112 : 96);
        int debug = directories + 6 * 8;
        if (debug + 8 <= image.length) {
            for (int i = 0; i < 8; i++) {
                image[debug + i] = 0;
            }
        }
        for (int i = 0; i < 4; i++) {
            image[coff + 4 + i] = 0;
        }
        return image;
    }

    private static int readShort(byte[] data, int offset) {
        if (offset < 0 || offset + 2 > data.length) {
            return 0;
        }
        return (data[offset] & 0xFF) | ((data[offset + 1] & 0xFF) << 8);
    }

    private static int readInt(byte[] data, int offset) {
        if (offset < 0 || offset + 4 > data.length) {
            return 0;
        }
        return (data[offset] & 0xFF) | ((data[offset + 1] & 0xFF) << 8)
                | ((data[offset + 2] & 0xFF) << 16) | ((data[offset + 3] & 0xFF) << 24);
    }
}
