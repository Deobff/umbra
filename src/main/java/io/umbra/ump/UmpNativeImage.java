package io.umbra.ump;

import io.umbra.core.jni.NativePe;

import java.nio.file.Files;
import java.nio.file.Paths;

public final class UmpNativeImage {

    private UmpNativeImage() {
    }

    public static void main(String[] args) {
        if (args.length < 2 || args.length > 3) {
            System.err.println("usage: UmpNativeImage <input.exe> <output.exe> [seed]");
            System.exit(2);
        }
        try {
            byte[] image = Files.readAllBytes(Paths.get(args[0]));
            long seed = args.length == 3 ? Long.parseLong(args[2]) : System.nanoTime();
            byte[] hardened = NativePe.harden(image, seed, "windows-native-image");
            Files.write(Paths.get(args[1]), hardened);
            System.out.println("ump-native: wrote " + args[1] + " (" + hardened.length + " bytes)");
        } catch (Exception error) {
            System.err.println("ump-native: " + error.getMessage());
            System.exit(1);
        }
    }
}
