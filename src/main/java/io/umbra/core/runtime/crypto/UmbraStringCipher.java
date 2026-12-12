package io.umbra.core.runtime.crypto;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.ConcurrentHashMap;

public final class UmbraStringCipher {

    public static final int XOR = 0;
    public static final int CHACHA20 = 1;
    public static final int AES_CTR = 2;
    public static final int RC4 = 3;
    public static final int SPECK = 4;

    public static final int PAYLOAD_VERSION = 4;

    public static final int PAYLOAD_SALT_BYTES = 8;

    private static final String FLAGS_SPEC = "@@FLAGS@@";

    private static final int FLAGS = parseFlags(FLAGS_SPEC);
    private static final boolean WIPE = (FLAGS & 1) != 0;
    private static final boolean HIDE_TRACE = (FLAGS & 2) != 0;
    private static final boolean CACHE_ENABLED = (FLAGS & 4) != 0;

    private static final ConcurrentHashMap<String, String> CACHE =
            CACHE_ENABLED ? new ConcurrentHashMap<String, String>() : null;

    private static int lastEngine = -1;

    private UmbraStringCipher() {
    }

    public static String d(String[] parts, String classKey, int siteId, int engine) {
        return decrypt(parts, classKey, 0L, siteId, true, false, engine);
    }

    public static String e(String[] parts, String classKey, int siteId, int engine) {
        return decrypt(parts, classKey, 0L, siteId, true, CACHE_ENABLED, engine);
    }

    public static String d(String[] parts, long siteSeed, int siteId, int engine) {
        return decrypt(parts, null, siteSeed, siteId, false, false, engine);
    }

    public static String e(String[] parts, long siteSeed, int siteId, int engine) {
        return decrypt(parts, null, siteSeed, siteId, false, CACHE_ENABLED, engine);
    }

    public static String d(String[] parts, String classKey, int siteId, int engineA, int engineB,
                           int selector) {
        return decryptDual(parts, classKey, 0L, siteId, true, false, engineA, engineB, selector);
    }

    public static String e(String[] parts, String classKey, int siteId, int engineA, int engineB,
                           int selector) {
        return decryptDual(parts, classKey, 0L, siteId, true, CACHE_ENABLED, engineA, engineB,
                selector);
    }

    public static String d(String[] parts, long siteSeed, int siteId, int engineA, int engineB,
                           int selector) {
        return decryptDual(parts, null, siteSeed, siteId, false, false, engineA, engineB, selector);
    }

    public static String e(String[] parts, long siteSeed, int siteId, int engineA, int engineB,
                           int selector) {
        return decryptDual(parts, null, siteSeed, siteId, false, CACHE_ENABLED, engineA, engineB,
                selector);
    }

    public static int lastEngine() {
        return lastEngine;
    }

    public static int dualSiteId(int siteId, int half) {
        return half == 0 ? siteId : siteId ^ 0x7F4A7C15;
    }

    public static String decode(String packed, String classKeyBase64, long siteSeed, int siteId) {
        String[] parts = split(packed);
        return decrypt(parts, classKeyBase64, siteSeed, siteId,
                classKeyBase64 != null && classKeyBase64.length() > 0, false, -1);
    }

    public static byte[] classKeyV2(long salt, long buildSeed, String className) {
        return UmbraCrypto.sha256(UmbraCrypto.concat(
                UmbraCrypto.domain(UmbraCrypto.K9),
                UmbraCrypto.le64(salt), UmbraCrypto.le64(buildSeed),
                UmbraCrypto.utf8(className)));
    }

    public static long siteSeedV2(long salt, long buildSeed, String className, int siteId) {
        byte[] digest = UmbraCrypto.sha256(UmbraCrypto.concat(
                UmbraCrypto.domain(UmbraCrypto.K10),
                UmbraCrypto.le64(salt), UmbraCrypto.le64(buildSeed),
                UmbraCrypto.utf8(className), UmbraCrypto.le32(siteId)));
        return readLongLE(digest, 0);
    }

    public static byte[] siteKeyV2(long salt, long siteSeed, int siteId) {
        return UmbraCrypto.sha256(UmbraCrypto.concat(
                UmbraCrypto.domain(UmbraCrypto.K11),
                UmbraCrypto.le64(salt), UmbraCrypto.le64(siteSeed), UmbraCrypto.le32(siteId)));
    }

    public static byte[] siteNonceV2(long salt, long siteSeed, int siteId) {
        return UmbraCrypto.first(UmbraCrypto.sha256(UmbraCrypto.concat(
                UmbraCrypto.domain(UmbraCrypto.K12),
                UmbraCrypto.le64(salt), UmbraCrypto.le64(siteSeed), UmbraCrypto.le32(siteId))),
                12);
    }

    public static byte[] classNonceV2(long salt, byte[] classKey, int siteId) {
        return UmbraCrypto.first(UmbraCrypto.sha256(UmbraCrypto.concat(
                UmbraCrypto.domain(UmbraCrypto.K13),
                UmbraCrypto.le64(salt), classKey, UmbraCrypto.le32(siteId))), 12);
    }

    public static byte[] siteKeyV4(byte[] root, long siteSeed, int siteId, byte[] payloadSalt) {
        return UmbraCrypto.sha256(rooted(root, UmbraCrypto.K11,
                UmbraCrypto.le64(siteSeed), UmbraCrypto.le32(siteId), payloadSalt));
    }

    public static byte[] siteNonceV4(byte[] root, long siteSeed, int siteId, byte[] payloadSalt) {
        return UmbraCrypto.first(UmbraCrypto.sha256(rooted(root, UmbraCrypto.K12,
                UmbraCrypto.le64(siteSeed), UmbraCrypto.le32(siteId), payloadSalt)), 12);
    }

    public static byte[] classNonceV4(byte[] root, byte[] classKey, int siteId,
                                      byte[] payloadSalt) {
        return UmbraCrypto.first(UmbraCrypto.sha256(rooted(root, UmbraCrypto.K13,
                classKey, UmbraCrypto.le32(siteId), payloadSalt)), 12);
    }

    public static long payloadStreamSeed(long siteSeed, byte[] payloadSalt) {
        return siteSeed ^ readLongLE(payloadSalt, 0);
    }

    private static byte[] rooted(byte[] root, int domain, byte[]... parts) {
        byte[] tagBytes = UmbraCrypto.domain(domain);
        if (root == null) {
            byte[][] all = new byte[parts.length + 1][];
            all[0] = tagBytes;
            System.arraycopy(parts, 0, all, 1, parts.length);
            return UmbraCrypto.concat(all);
        }
        byte[][] all = new byte[parts.length + 2][];
        all[0] = tagBytes;
        all[1] = root;
        System.arraycopy(parts, 0, all, 2, parts.length);
        return UmbraCrypto.concat(all);
    }

    private static byte[] resolveRoot() {
        byte[] published = UmbraCrypto.keyRoot();
        if (published != null) {
            return published;
        }
        try {
            String self = UmbraStringCipher.class.getName();
            int dot = self.lastIndexOf('.');
            if (dot <= 0) {
                return null;
            }
            String prefix = self.substring(0, dot + 1);
            java.io.File archive = selfArchive();
            if (archive == null) {
                return null;
            }
            java.util.jar.JarFile jar = new java.util.jar.JarFile(archive);
            try {
                java.util.Enumeration<java.util.jar.JarEntry> entries = jar.entries();
                while (entries.hasMoreElements()) {
                    String name = entries.nextElement().getName();
                    if (!name.startsWith(prefix) || !name.endsWith(".class")) {
                        continue;
                    }
                    String binary = name.substring(0, name.length() - 6).replace('/', '.');
                    if (binary.equals(self)) {
                        continue;
                    }
                    try {
                        Class<?> type = Class.forName(binary, true,
                                UmbraStringCipher.class.getClassLoader());
                        java.lang.reflect.Method entry =
                                type.getDeclaredMethod("rootOrNull");
                        Object value = entry.invoke(null);
                        if (value instanceof byte[]) {
                            byte[] root = (byte[]) value;
                            if (root.length == 32) {
                                UmbraCrypto.installKeyRoot(root);
                                return root;
                            }
                        }
                    } catch (Throwable notTheMask) {

                    }
                }
            } finally {
                jar.close();
            }
        } catch (Throwable unavailable) {
            return null;
        }
        return null;
    }

    private static java.io.File selfArchive() {
        try {
            java.security.CodeSource source =
                    UmbraStringCipher.class.getProtectionDomain().getCodeSource();
            if (source == null || source.getLocation() == null) {
                return null;
            }
            java.io.File file = new java.io.File(source.getLocation().toURI());
            return file.isFile() ? file : null;
        } catch (Throwable unavailable) {
            return null;
        }
    }

    public static byte[] classKeyV4(byte[] root, long salt, long buildSeed, String className) {
        return UmbraCrypto.sha256(rooted(root, UmbraCrypto.K9,
                UmbraCrypto.le64(salt), UmbraCrypto.le64(buildSeed), UmbraCrypto.utf8(className)));
    }

    public static long deriveArtifactSalt(long buildSeed) {
        byte[] digest = UmbraCrypto.sha256(UmbraCrypto.concat(
                UmbraCrypto.domain(UmbraCrypto.K14),
                UmbraCrypto.le64(buildSeed)));
        long salt = readLongLE(digest, 0);
        return salt == 0L ? 0x5A17C0DEL : salt;
    }

    public static long hashSaltText(String text) {
        byte[] digest = UmbraCrypto.sha256(UmbraCrypto.concat(
                UmbraCrypto.domain(UmbraCrypto.K15), UmbraCrypto.utf8(text)));
        long salt = readLongLE(digest, 0);
        return salt == 0L ? 0x5A17C0DEL : salt;
    }

    private static String decrypt(String[] parts, String classKeyBase64, long siteSeed, int siteId,
                                  boolean perClass, boolean cached, int engine) {
        return decryptRange(parts, 0, parts.length, classKeyBase64, siteSeed, siteId, perClass,
                cached, engine);
    }

    private static String decryptDual(String[] parts, String classKeyBase64, long siteSeed,
                                      int siteId, boolean perClass, boolean cached, int engineA,
                                      int engineB, int selector) {
        int half = dualHalf(parts);
        boolean second = (selector & 1) != 0;
        int engine = second ? engineB : engineA;

        return decryptRange(parts, second ? half : 0, second ? parts.length : half, classKeyBase64,
                siteSeed, siteId, perClass, cached, engine);
    }

    private static int dualHalf(String[] parts) {
        if (parts == null || parts.length < 2 || (parts.length & 1) != 0) {
            throw new IllegalArgumentException();
        }
        return parts.length >>> 1;
    }

    private static String decryptRange(String[] parts, int from, int to, String classKeyBase64,
                                       long siteSeed, int siteId, boolean perClass, boolean cached,
                                       int engine) {
        try {
            cached = cached && CACHE != null;
            String cacheKey = cached ? cacheKey(parts, classKeyBase64, siteSeed, siteId, engine) : null;
            if (cacheKey != null) {
                String hit = CACHE.get(cacheKey);
                if (hit != null) {
                    lastEngine = engine;
                    return hit;
                }
            }
            byte[] packed = join(parts, from, to);
            if (packed.length <= PAYLOAD_SALT_BYTES) {
                Arrays.fill(packed, (byte) 0);
                throw new IllegalArgumentException();
            }
            byte[] payloadSalt = Arrays.copyOfRange(packed, 0, PAYLOAD_SALT_BYTES);
            byte[] ciphertext = Arrays.copyOfRange(packed, PAYLOAD_SALT_BYTES, packed.length);
            Arrays.fill(packed, (byte) 0);
            if (engine < 0) {

                engine = payloadSalt[0] & 7;
            }
            byte[] root = UmbraCrypto.keyRoot();
            byte[] classKey = null;
            byte[] key = null;
            byte[] nonce = null;
            boolean temporaryKey = false;
            try {
                if (perClass) {
                    classKey = UmbraCrypto.base64Decode(classKeyBase64);
                    key = classKey;
                    nonce = classNonceV4(root, classKey, siteId, payloadSalt);
                } else {
                    key = siteKeyV4(root, siteSeed, siteId, payloadSalt);
                    nonce = siteNonceV4(root, siteSeed, siteId, payloadSalt);
                    temporaryKey = true;
                }

                long streamSeed = payloadStreamSeed(siteSeed, payloadSalt);
                byte[] plain = transform(engine, ciphertext, key, nonce, streamSeed);
                String value = internUtf8(plain);
                Arrays.fill(plain, (byte) 0);
                lastEngine = engine;
                if (cacheKey != null) {
                    CACHE.putIfAbsent(cacheKey, value);
                }
                return value;
            } finally {
                UmbraCrypto.wipe(payloadSalt);
                UmbraCrypto.wipe(ciphertext);
                UmbraCrypto.wipe(classKey);
                UmbraCrypto.wipe(root);
                if (temporaryKey) {
                    UmbraCrypto.wipe(key);
                }
                UmbraCrypto.wipe(nonce);
            }
        } catch (RuntimeException failure) {
            if (HIDE_TRACE) {
                throw sanitized(failure);
            }
            throw failure;
        }
    }

    private static String internUtf8(byte[] plain) {
        if (!WIPE) {
            return UmbraCrypto.fromUtf8(plain);
        }
        CharBuffer decoded = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(plain));
        char[] chars = new char[decoded.remaining()];
        decoded.get(chars);
        try {
            return new String(chars);
        } finally {
            Arrays.fill(chars, '\0');
        }
    }

    private static IllegalStateException sanitized(RuntimeException failure) {
        IllegalStateException sanitized = new IllegalStateException("");
        sanitized.setStackTrace(new StackTraceElement[0]);
        return sanitized;
    }

    private static String cacheKey(String[] parts, String classKeyBase64, long siteSeed,
                                   int siteId, int engine) {
        StringBuilder builder = new StringBuilder();
        builder.append(engine).append(':').append(siteId).append('/').append(siteSeed).append('/');
        if (classKeyBase64 != null) {
            builder.append(classKeyBase64);
        }
        builder.append('|');
        for (int i = 0; i < parts.length; i++) {
            builder.append(parts[i]).append('\u0000');
        }
        return builder.toString();
    }

    private static byte[] join(String[] parts, int from, int to) {
        int length = 0;
        for (int i = from; i < to; i++) {
            length += ((parts[i].length() * 3) >>> 2) + 2;
        }
        byte[] out = new byte[length];
        int offset = 0;
        for (int i = from; i < to; i++) {
            byte[] decoded = UmbraCrypto.base64Decode(parts[i]);
            System.arraycopy(decoded, 0, out, offset, decoded.length);
            offset += decoded.length;
        }
        if (offset == out.length) {
            return out;
        }
        byte[] exact = new byte[offset];
        System.arraycopy(out, 0, exact, 0, offset);
        Arrays.fill(out, (byte) 0);
        return exact;
    }

    private static String[] split(String packed) {
        int count = 1;
        for (int i = 0; i < packed.length(); i++) {
            if (packed.charAt(i) == '|') {
                count++;
            }
        }
        String[] parts = new String[count];
        int index = 0;
        int start = 0;
        while (index < count - 1) {
            int separator = packed.indexOf('|', start);
            parts[index++] = packed.substring(start, separator);
            start = separator + 1;
        }
        parts[index] = packed.substring(start);
        return parts;
    }

    public static byte[] transform(int engine, byte[] data, byte[] key, byte[] nonce, long seed) {
        switch (engine) {
            case XOR:
                return UmbraCrypto.xorStream(data, seed);
            case AES_CTR:
                return UmbraCrypto.aesCtr(key, UmbraCrypto.aesIv(key, nonce), data);
            case RC4:
                return rc4(UmbraCrypto.sha256(UmbraCrypto.concat(
                        UmbraCrypto.domain(UmbraCrypto.K16), key, nonce)), data);
            case SPECK:
                return speckCtr(UmbraCrypto.first(UmbraCrypto.sha256(UmbraCrypto.concat(
                        UmbraCrypto.domain(UmbraCrypto.K17), key, nonce)), 16), nonce, data);
            default:
                return UmbraCrypto.chacha20(key, nonce, 1, data);
        }
    }

    public static String engineId(int engine) {
        switch (engine) {
            case XOR: return "xor";
            case AES_CTR: return "aes-ctr";
            case RC4: return "rc4";
            case SPECK: return "speck";
            default: return "chacha20";
        }
    }

    private static byte[] rc4(byte[] key, byte[] data) {
        int[] state = new int[256];
        byte[] out = data.clone();
        try {
            for (int i = 0; i < 256; i++) {
                state[i] = i;
            }
            int j = 0;
            for (int i = 0; i < 256; i++) {
                j = (j + state[i] + (key[i % key.length] & 0xFF)) & 0xFF;
                int swap = state[i];
                state[i] = state[j];
                state[j] = swap;
            }
            int i = 0;
            j = 0;
            for (int offset = 0; offset < out.length; offset++) {
                i = (i + 1) & 0xFF;
                j = (j + state[i]) & 0xFF;
                int swap = state[i];
                state[i] = state[j];
                state[j] = swap;
                out[offset] ^= (byte) state[(state[i] + state[j]) & 0xFF];
            }
            return out;
        } finally {
            Arrays.fill(state, 0);
            Arrays.fill(key, (byte) 0);
        }
    }

    private static final int SPECK_ROUNDS = 27;

    private static byte[] speckCtr(byte[] key16, byte[] nonce, byte[] data) {
        byte[] out = data.clone();
        int[] roundKeys = new int[SPECK_ROUNDS];
        int[] schedule = new int[4];
        try {
            for (int i = 0; i < 4; i++) {
                schedule[i] = readIntLE(key16, i * 4);
            }
            speckSchedule(schedule, roundKeys);
            int baseX = readIntLE(nonce, 0);
            int baseY = readIntLE(nonce, 4);
            int blockIndex = 0;
            for (int offset = 0; offset < out.length; offset += 8) {
                int x = baseX + blockIndex;
                int y = baseY ^ blockIndex;
                for (int round = 0; round < SPECK_ROUNDS; round++) {
                    x = Integer.rotateRight(x, 8) + y ^ roundKeys[round];
                    y = Integer.rotateLeft(y, 3) ^ x;
                }
                int length = Math.min(8, out.length - offset);
                for (int i = 0; i < length; i++) {
                    int word = i < 4 ? x >>> (8 * i) : y >>> (8 * (i - 4));
                    out[offset + i] ^= (byte) word;
                }
                blockIndex++;
            }
            return out;
        } finally {
            Arrays.fill(roundKeys, 0);
            Arrays.fill(schedule, 0);
            Arrays.fill(key16, (byte) 0);
        }
    }

    private static void speckSchedule(int[] key, int[] roundKeys) {
        int[] l = new int[SPECK_ROUNDS + 2];
        roundKeys[0] = key[0];
        l[0] = key[1];
        l[1] = key[2];
        l[2] = key[3];
        try {
            for (int i = 0; i < SPECK_ROUNDS - 1; i++) {
                int nextL = (Integer.rotateRight(l[i], 8) + roundKeys[i]) ^ i;
                roundKeys[i + 1] = Integer.rotateLeft(roundKeys[i], 3) ^ nextL;
                l[i + 3] = nextL;
            }
        } finally {
            Arrays.fill(l, 0);
        }
    }

    private static int parseFlags(String value) {
        if (value == null) {
            return 0;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    private static long readLongLE(byte[] data, int offset) {
        long value = 0L;
        for (int i = 0; i < 8; i++) {
            value |= (data[offset + i] & 0xFFL) << (8 * i);
        }
        return value;
    }

    private static int readIntLE(byte[] data, int offset) {
        return (data[offset] & 0xFF)
                | ((data[offset + 1] & 0xFF) << 8)
                | ((data[offset + 2] & 0xFF) << 16)
                | ((data[offset + 3] & 0xFF) << 24);
    }
}
