package io.umbra.core.runtime.integrity;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;

public final class ClassHashRuntime {

    private static volatile boolean failed;
    private static volatile int methodCalls;

    private ClassHashRuntime() {
    }

    public static int[] expected(byte[] bytes, int key1, int key2) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            byte[] key = new byte[12];
            putInt(key, 0, key1);
            putInt(key, 4, key2);
            putInt(key, 8, bytes.length);
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return split(mac.doFinal(bytes));
        } catch (Exception failure) {
            return null;
        }
    }

    public static boolean check(Class<?> type, int id, int[] expected, int key1, int key2) {
        if (type == null || expected == null || id < 0 || (id + 1) * 4 > expected.length) {
            return false;
        }
        try {
            byte[] bytes = readClass(type);
            if (bytes == null) return false;
            int[] actual = expected(bytes, key1, key2);
            if (actual == null) return false;
            for (int i = 0; i < 4; i++) {
                if (actual[i] != expected[id * 4 + i]) {
                    failed = true;
                    return false;
                }
            }
            return true;
        } catch (Throwable failure) {
            failed = true;
            return false;
        }
    }

    public static int methodCount(byte[] data) {
        try {
            int[] p = {0};
            String[] cp = header(data, p);
            skipAccess(data, p);
            skipMembers(data, p);
            return u2(data, p);
        } catch (RuntimeException failure) {
            return -1;
        }
    }

    public static int[] methodHashes(byte[] data, int key1, int key2) {
        try {
            int[] p = {0};
            String[] cp = header(data, p);
            skipAccess(data, p);
            skipMembers(data, p);
            int count = u2(data, p);
            int[] hashes = new int[count * 4];
            for (int m = 0; m < count; m++) {
                u2(data, p);
                u2(data, p);
                u2(data, p);
                int attributes = u2(data, p);
                byte[] code = null;
                for (int a = 0; a < attributes; a++) {
                    String name = utf8(cp, u2(data, p));
                    int length = u4(data, p);
                    int end = p[0] + length;
                    if ("Code".equals(name)) {
                        u2(data, p);
                        u2(data, p);
                        code = read(data, p, u4(data, p));
                    }
                    p[0] = end;
                }
                int[] digest = expected(code == null ? new byte[0] : code, key1, key2);
                if (digest != null) System.arraycopy(digest, 0, hashes, m * 4, 4);
            }
            return hashes;
        } catch (RuntimeException failure) {
            return null;
        }
    }

    public static int methodIndex(byte[] data, String name, String desc) {
        try {
            int[] p = {0};
            String[] cp = header(data, p);
            skipAccess(data, p);
            skipMembers(data, p);
            int count = u2(data, p);
            for (int m = 0; m < count; m++) {
                u2(data, p);
                int nameIndex = u2(data, p);
                int descIndex = u2(data, p);
                int attributes = u2(data, p);
                if (name.equals(utf8(cp, nameIndex)) && desc.equals(utf8(cp, descIndex))) return m;
                for (int a = 0; a < attributes; a++) {
                    skip(data, p, 2);
                    skip(data, p, u4(data, p));
                }
            }
        } catch (RuntimeException ignored) {
        }
        return -1;
    }

    public static boolean checkMethod(Class<?> type, int classId, int methodIndex, int methodId,
                                     int[] hashes, int[] indexes, boolean[] critical, int sample, int key1, int key2) {
        if (type == null || hashes == null || indexes == null || methodId < 0
                || (methodId + 1) * 4 > hashes.length) {
            return false;
        }
        boolean always = critical != null && methodId < critical.length && critical[methodId];
        if (!always && sample > 1) {
            int calls = ++methodCalls;
            if ((calls & (sample - 1)) != 0) return true;
        }
        try {
            byte[] bytes = readClass(type);
            if (bytes == null) return false;
            int[] actual = methodHashes(bytes, key1, key2);
            int index = methodId < indexes.length ? indexes[methodId] : -1;
            if (actual == null || index < 0 || (index + 1) * 4 > actual.length) return false;
            for (int i = 0; i < 4; i++) {
                if (actual[index * 4 + i] != hashes[methodId * 4 + i]) return false;
            }
            return true;
        } catch (Throwable failure) {
            return false;
        }
    }

    public static void poison() {
        failed = true;
        long until = System.nanoTime() + 800000L;
        int junk = 0x51;
        while (System.nanoTime() < until) {
            junk = (junk ^ (junk << 5)) + (junk >>> 3);
            Thread.yield();
        }
        System.out.println("protected");
    }

    private static String[] header(byte[] data, int[] p) {
        if (u4(data, p) != 0xCAFEBABE) throw new RuntimeException("bad class magic");
        u2(data, p);
        u2(data, p);
        int count = u2(data, p);
        String[] cp = new String[count];
        for (int i = 1; i < count; i++) {
            int tag = u1(data, p);
            switch (tag) {
                case 1:
                    int length = u2(data, p);
                    cp[i] = new String(data, p[0], length, java.nio.charset.StandardCharsets.UTF_8);
                    p[0] += length;
                    break;
                case 3: case 4: skip(data, p, 4); break;
                case 5: case 6: skip(data, p, 8); i++; break;
                case 7: case 8: case 16: skip(data, p, 2); break;
                case 9: case 10: case 11: case 12: case 18: skip(data, p, 4); break;
                case 15: skip(data, p, 3); break;
                case 17: case 19: case 20: skip(data, p, 2); break;
                default: throw new RuntimeException("bad cp tag " + tag);
            }
        }
        return cp;
    }

    private static void skipAccess(byte[] data, int[] p) {
        u2(data, p);
        u2(data, p);
        u2(data, p);
        int interfaces = u2(data, p);
        skip(data, p, interfaces * 2);
    }

    private static void skipMembers(byte[] data, int[] p) {
        int count = u2(data, p);
        for (int i = 0; i < count; i++) {
            skip(data, p, 6);
            int attributes = u2(data, p);
            for (int a = 0; a < attributes; a++) {
                skip(data, p, 2);
                skip(data, p, u4(data, p));
            }
        }
    }

    private static byte[] readClass(Class<?> type) throws Exception {
        String path = "/" + type.getName().replace('.', '/') + ".class";
        InputStream stream = type.getResourceAsStream(path);
        if (stream == null) return null;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        while ((read = stream.read(buffer)) >= 0) out.write(buffer, 0, read);
        stream.close();
        return out.toByteArray();
    }

    private static String utf8(String[] cp, int index) {
        return index >= 0 && index < cp.length ? cp[index] : null;
    }

    private static int u1(byte[] d, int[] p) { return d[p[0]++] & 0xFF; }

    private static int u2(byte[] d, int[] p) { return (u1(d, p) << 8) | u1(d, p); }

    private static int u4(byte[] d, int[] p) { return (u2(d, p) << 16) | u2(d, p); }

    private static void skip(byte[] d, int[] p, int count) { p[0] += count; }

    private static byte[] read(byte[] d, int[] p, int count) {
        byte[] value = new byte[count];
        System.arraycopy(d, p[0], value, 0, count);
        p[0] += count;
        return value;
    }

    private static int[] split(byte[] digest) {
        return new int[] { readInt(digest, 0), readInt(digest, 4), readInt(digest, 8), readInt(digest, 12) };
    }

    private static void putInt(byte[] bytes, int offset, int value) {
        bytes[offset] = (byte) (value >>> 24);
        bytes[offset + 1] = (byte) (value >>> 16);
        bytes[offset + 2] = (byte) (value >>> 8);
        bytes[offset + 3] = (byte) value;
    }

    private static int readInt(byte[] bytes, int offset) {
        return (bytes[offset] & 0xFF) << 24 | (bytes[offset + 1] & 0xFF) << 16
                | (bytes[offset + 2] & 0xFF) << 8 | (bytes[offset + 3] & 0xFF);
    }
}
