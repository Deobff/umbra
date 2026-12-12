package io.umbra.ump;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.SecureRandom;

public final class UmpNativePacker {

    private static final byte[] KEY = new byte[] {
            (byte)0x91,(byte)0x3a,(byte)0x5c,(byte)0x27,(byte)0x88,(byte)0x11,(byte)0xde,(byte)0x42,
            (byte)0x6f,(byte)0x03,(byte)0xa7,(byte)0x55,(byte)0x19,(byte)0xc4,(byte)0x7e,(byte)0x21,
            (byte)0x0b,(byte)0xf3,(byte)0x64,(byte)0x98,(byte)0x2d,(byte)0x5a,(byte)0xb1,(byte)0x47,
            (byte)0xce,(byte)0x30,(byte)0x76,(byte)0x0f,(byte)0x9d,(byte)0x82,(byte)0x6b,(byte)0xe5
    };

    private UmpNativePacker() {
    }

    public static void main(String[] args) {
        if (args.length != 4) {
            System.err.println("usage: UmpNativePacker <stub.exe> <native-image.exe> <pguard.dll> <output.exe>");
            System.exit(2);
        }
        try {
            byte[] stub = Files.readAllBytes(Paths.get(args[0]));
            byte[] image = Files.readAllBytes(Paths.get(args[1]));
            byte[] dll = Files.readAllBytes(Paths.get(args[2]));
            byte[] nonce = new byte[12];
            new SecureRandom().nextBytes(nonce);
            byte[] encryptedImage = crypt(image, nonce);
            byte[] dllNonce = nonce.clone();
            dllNonce[0] ^= (byte)0xFF;
            byte[] encryptedDll = crypt(dll, dllNonce);
            ByteBuffer output = ByteBuffer.allocate(stub.length + encryptedImage.length
                    + encryptedDll.length + 40).order(ByteOrder.LITTLE_ENDIAN);
            output.put(stub);
            long imageOffset = stub.length;
            output.put(encryptedImage);
            long dllOffset = imageOffset + encryptedImage.length;
            output.put(encryptedDll);
            output.putLong(imageOffset);
            output.putInt(encryptedImage.length);
            output.putLong(dllOffset);
            output.putInt(encryptedDll.length);
            output.put(nonce);
            output.put((byte)'U').put((byte)'M').put((byte)'P').put((byte)'P');
            Files.write(Paths.get(args[3]), output.array());
            System.out.println("ump-pack: wrote " + args[3] + " (" + output.capacity() + " bytes)");
        } catch (Exception error) {
            System.err.println("ump-pack: " + error.getMessage());
            System.exit(1);
        }
    }

    private static byte[] crypt(byte[] input, byte[] nonce) {
        byte[] out = new byte[input.length];
        int[] state = new int[16];
        int[] x = new int[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) {
            state[4 + i] = (KEY[i * 4] & 0xFF) | ((KEY[i * 4 + 1] & 0xFF) << 8)
                    | ((KEY[i * 4 + 2] & 0xFF) << 16) | ((KEY[i * 4 + 3] & 0xFF) << 24);
        }
        for (int i = 0; i < 3; i++) {
            state[13 + i] = (nonce[i * 4] & 0xFF) | ((nonce[i * 4 + 1] & 0xFF) << 8)
                    | ((nonce[i * 4 + 2] & 0xFF) << 16) | ((nonce[i * 4 + 3] & 0xFF) << 24);
        }
        for (int offset = 0, counter = 0; offset < input.length; offset += 64, counter++) {
            state[12] = counter;
            System.arraycopy(state, 0, x, 0, 16);
            for (int i = 0; i < 10; i++) {
                qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15);
                qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) {
                int value = x[i] + state[i];
                int base = offset + i * 4;
                for (int j = 0; j < 4 && base + j < input.length; j++) {
                    out[base + j] = (byte)(input[base + j] ^ ((value >>> (j * 8)) & 0xFF));
                }
            }
        }
        return out;
    }

    private static void qr(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] ^= s[a]; s[d] = Integer.rotateLeft(s[d], 16);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = Integer.rotateLeft(s[b], 12);
        s[a] += s[b]; s[d] ^= s[a]; s[d] = Integer.rotateLeft(s[d], 8);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = Integer.rotateLeft(s[b], 7);
    }
}
