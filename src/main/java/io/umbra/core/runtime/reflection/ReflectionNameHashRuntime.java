package io.umbra.core.runtime.reflection;

import java.nio.charset.StandardCharsets;
import java.util.Base64;






public final class ReflectionNameHashRuntime {

    private static final String TABLE = "@@TABLE@@";

    private static volatile int[] ids;
    private static volatile String[] names;

    private ReflectionNameHashRuntime() {
    }

    public static String name(int hash) {
        decode();
        int[] localIds = ids;
        String[] localNames = names;
        for (int i = 0; i < localIds.length; i++) {
            if (localIds[i] == hash) return localNames[i];
        }
        return null;
    }

    private static synchronized void decode() {
        if (ids != null) return;
        try {
            byte[] raw = Base64.getDecoder().decode(TABLE);
            String[] lines = new String(raw, StandardCharsets.ISO_8859_1).split("\n");
            int key = Integer.parseInt(lines[0]);
            int count = Math.max(0, lines.length - 1);
            int[] localIds = new int[count];
            String[] localNames = new String[count];
            for (int i = 1; i < lines.length; i++) {
                int split = lines[i].indexOf(':');
                if (split <= 0) continue;
                localIds[i - 1] = Integer.parseInt(lines[i].substring(0, split));
                byte[] encoded = lines[i].substring(split + 1).getBytes(StandardCharsets.ISO_8859_1);
                byte[] plain = new byte[encoded.length];
                for (int j = 0; j < encoded.length; j++) {
                    plain[j] = (byte) (encoded[j] ^ (key >>> (8 * (j & 3))));
                }
                localNames[i - 1] = new String(plain, StandardCharsets.UTF_8);
            }
            ids = localIds;
            names = localNames;
        } catch (RuntimeException failure) {
            ids = new int[0];
            names = new String[0];
        }
    }
}
