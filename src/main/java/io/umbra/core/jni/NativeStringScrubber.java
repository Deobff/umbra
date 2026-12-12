package io.umbra.core.jni;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

public final class NativeStringScrubber {

    private NativeStringScrubber() {
    }

    public static String scrub(String source, long seed) {
        if (source == null || source.isEmpty()) {
            return source;
        }
        String text = stripComments(source);
        Random random = new Random(seed ^ 0x243F6A8885A308D3L);
        Map<String, Integer> index = new LinkedHashMap<String, Integer>();
        List<byte[]> values = new ArrayList<byte[]>();
        StringBuilder out = new StringBuilder(text.length() + 4096);
        int depth = 0;
        int i = 0;
        int lineStart = 0;
        while (i < text.length()) {
            char c = text.charAt(i);
            if (c == '\n') {
                out.append(c);
                i++;
                lineStart = out.length();
                continue;
            }
            boolean preprocessor = isPreprocessor(text, lineStart);
            if (c == '{') {
                depth++;
                out.append(c);
                i++;
                continue;
            }
            if (c == '}') {
                depth--;
                out.append(c);
                i++;
                continue;
            }
            if (c == '"' && !preprocessor && depth > 0 && !escaped(text, i)) {
                int end = i + 1;
                StringBuilder raw = new StringBuilder();
                while (end < text.length()) {
                    char value = text.charAt(end);
                    if (value == '\\' && end + 1 < text.length()) {
                        raw.append(value).append(text.charAt(end + 1));
                        end += 2;
                        continue;
                    }
                    if (value == '"') {
                        break;
                    }
                    raw.append(value);
                    end++;
                }
                if (end < text.length()) {
                    byte[] decoded = decode(raw.toString());
                    String key = java.util.Arrays.toString(decoded);
                    Integer slot = index.get(key);
                    if (slot == null) {
                        slot = Integer.valueOf(values.size());
                        index.put(key, slot);
                        values.add(decoded);
                    }
                    out.append("ump_s(").append(slot.intValue()).append(')');
                    i = end + 1;
                    continue;
                }
            }
            out.append(c);
            i++;
        }
        if (values.isEmpty()) {
            return out.toString();
        }
        int maxLength = 16;
        for (byte[] value : values) {
            maxLength = Math.max(maxLength, value.length);
        }
        byte[] master = new byte[32];
        random.nextBytes(master);
        byte[][] nonces = new byte[values.size()][12];
        byte[][] cipher = new byte[values.size()][];
        for (int n = 0; n < values.size(); n++) {
            random.nextBytes(nonces[n]);
            cipher[n] = chacha20(master, nonces[n], values.get(n));
        }
        StringBuilder table = new StringBuilder();
        table.append("\nstatic const char* ump_s(int index);\n");
        table.append("static const unsigned char ump_s_key[32] = {");
        for (int n = 0; n < master.length; n++) {
            if (n > 0) {
                table.append(',');
            }
            table.append(master[n] & 0xFF);
        }
        table.append("};\n");
        table.append("static const unsigned char ump_s_nonce[").append(values.size()).append("][12] = {\n");
        for (int n = 0; n < values.size(); n++) {
            table.append('{');
            for (int j = 0; j < 12; j++) {
                if (j > 0) {
                    table.append(',');
                }
                table.append(nonces[n][j] & 0xFF);
            }
            table.append("},\n");
        }
        table.append("};\n");
        table.append("static const unsigned short ump_s_len[").append(values.size()).append("] = {");
        for (int n = 0; n < values.size(); n++) {
            if (n > 0) {
                table.append(',');
            }
            table.append(values.get(n).length);
        }
        table.append("};\n");
        table.append("static const unsigned char ump_s_data[").append(values.size()).append("][")
                .append(maxLength).append("] = {\n");
        for (int n = 0; n < values.size(); n++) {
            table.append('{');
            for (int j = 0; j < cipher[n].length; j++) {
                if (j > 0) {
                    table.append(',');
                }
                table.append(cipher[n][j] & 0xFF);
            }
            table.append("},\n");
        }
        table.append("};\n");
        table.append("static char ump_s_buf[").append(values.size()).append("][").append(maxLength + 1).append("];\n");
        table.append("static unsigned int ump_s_rotl(unsigned int x, int n) { return (x << n) | (x >> (32 - n)); }\n");
        table.append("static void ump_s_qr(unsigned int* s, int a, int b, int c, int d) {\n");
        table.append("    s[a] += s[b]; s[d] ^= s[a]; s[d] = ump_s_rotl(s[d], 16);\n");
        table.append("    s[c] += s[d]; s[b] ^= s[c]; s[b] = ump_s_rotl(s[b], 12);\n");
        table.append("    s[a] += s[b]; s[d] ^= s[a]; s[d] = ump_s_rotl(s[d], 8);\n");
        table.append("    s[c] += s[d]; s[b] ^= s[c]; s[b] = ump_s_rotl(s[b], 7);\n");
        table.append("}\n");
        table.append("static void ump_s_block(const unsigned char* nonce, unsigned int counter, unsigned char* out) {\n");
        table.append("    unsigned int s[16]; unsigned int x[16]; int i;\n");
        table.append("    s[0] = 0x61707865u; s[1] = 0x3320646eu; s[2] = 0x79622d32u; s[3] = 0x6b206574u;\n");
        table.append("    for (i = 0; i < 8; i++) s[4 + i] = (unsigned int)ump_s_key[i * 4] | ((unsigned int)ump_s_key[i * 4 + 1] << 8) | ((unsigned int)ump_s_key[i * 4 + 2] << 16) | ((unsigned int)ump_s_key[i * 4 + 3] << 24);\n");
        table.append("    s[12] = counter;\n");
        table.append("    for (i = 0; i < 3; i++) s[13 + i] = (unsigned int)nonce[i * 4] | ((unsigned int)nonce[i * 4 + 1] << 8) | ((unsigned int)nonce[i * 4 + 2] << 16) | ((unsigned int)nonce[i * 4 + 3] << 24);\n");
        table.append("    for (i = 0; i < 16; i++) x[i] = s[i];\n");
        table.append("    for (i = 0; i < 10; i++) { ump_s_qr(x, 0, 4, 8, 12); ump_s_qr(x, 1, 5, 9, 13); ump_s_qr(x, 2, 6, 10, 14); ump_s_qr(x, 3, 7, 11, 15); ump_s_qr(x, 0, 5, 10, 15); ump_s_qr(x, 1, 6, 11, 12); ump_s_qr(x, 2, 7, 8, 13); ump_s_qr(x, 3, 4, 9, 14); }\n");
        table.append("    for (i = 0; i < 16; i++) { unsigned int v = x[i] + s[i]; out[i * 4] = (unsigned char)(v & 255u); out[i * 4 + 1] = (unsigned char)((v >> 8) & 255u); out[i * 4 + 2] = (unsigned char)((v >> 16) & 255u); out[i * 4 + 3] = (unsigned char)((v >> 24) & 255u); }\n");
        table.append("}\n");
        table.append("static const char* ump_s(int index) {\n");
        table.append("    unsigned char stream[64]; int offset = 0; unsigned int counter = 1u; unsigned short length = ump_s_len[index];\n");
        table.append("    while (offset < length) { int i; ump_s_block(ump_s_nonce[index], counter, stream); for (i = 0; i < 64 && offset + i < length; i++) ump_s_buf[index][offset + i] = (char)(ump_s_data[index][offset + i] ^ stream[i]); offset += 64; counter++; }\n");
        table.append("    ump_s_buf[index][length] = 0;\n");
        table.append("    return ump_s_buf[index];\n");
        table.append("}\n");
        return "static const char* ump_s(int index);\n" + out.toString() + table.toString();
    }

    private static byte[] chacha20(byte[] key, byte[] nonce, byte[] plain) {
        byte[] out = new byte[plain.length];
        int[] state = new int[16];
        int[] x = new int[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) {
            state[4 + i] = (key[i * 4] & 0xFF) | ((key[i * 4 + 1] & 0xFF) << 8)
                    | ((key[i * 4 + 2] & 0xFF) << 16) | ((key[i * 4 + 3] & 0xFF) << 24);
        }
        for (int i = 0; i < 3; i++) {
            state[13 + i] = (nonce[i * 4] & 0xFF) | ((nonce[i * 4 + 1] & 0xFF) << 8)
                    | ((nonce[i * 4 + 2] & 0xFF) << 16) | ((nonce[i * 4 + 3] & 0xFF) << 24);
        }
        int counter = 1;
        for (int offset = 0; offset < plain.length; offset += 64) {
            state[12] = counter;
            System.arraycopy(state, 0, x, 0, 16);
            for (int i = 0; i < 10; i++) {
                qr(x, 0, 4, 8, 12);
                qr(x, 1, 5, 9, 13);
                qr(x, 2, 6, 10, 14);
                qr(x, 3, 7, 11, 15);
                qr(x, 0, 5, 10, 15);
                qr(x, 1, 6, 11, 12);
                qr(x, 2, 7, 8, 13);
                qr(x, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) {
                int value = x[i] + state[i];
                int base = offset + i * 4;
                for (int j = 0; j < 4 && base + j < plain.length; j++) {
                    out[base + j] = (byte) (plain[base + j] ^ ((value >>> (j * 8)) & 0xFF));
                }
            }
            counter++;
        }
        return out;
    }

    private static void qr(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] ^= s[a]; s[d] = Integer.rotateLeft(s[d], 16);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = Integer.rotateLeft(s[b], 12);
        s[a] += s[b]; s[d] ^= s[a]; s[d] = Integer.rotateLeft(s[d], 8);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = Integer.rotateLeft(s[b], 7);
    }

    private static boolean isPreprocessor(String text, int lineStart) {
        int cursor = lineStart;
        while (cursor < text.length() && (text.charAt(cursor) == ' ' || text.charAt(cursor) == '\t')) {
            cursor++;
        }
        return cursor < text.length() && text.charAt(cursor) == '#';
    }

    private static boolean escaped(String text, int index) {
        int backslashes = 0;
        for (int i = index - 1; i >= 0 && text.charAt(i) == '\\'; i--) {
            backslashes++;
        }
        return (backslashes & 1) == 1;
    }

    private static byte[] decode(String raw) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c != '\\' || i + 1 >= raw.length()) {
                byte[] bytes = String.valueOf(c).getBytes(java.nio.charset.StandardCharsets.UTF_8);
                out.write(bytes, 0, bytes.length);
                continue;
            }
            char next = raw.charAt(++i);
            if (next == 'n') out.write('\n');
            else if (next == 'r') out.write('\r');
            else if (next == 't') out.write('\t');
            else if (next == '0') out.write(0);
            else if (next == 'x' && i + 2 < raw.length()) {
                try { out.write(Integer.parseInt(raw.substring(i + 1, i + 3), 16)); i += 2; }
                catch (NumberFormatException error) { out.write('x'); }
            } else out.write(next);
        }
        return out.toByteArray();
    }

    private static String stripComments(String source) {
        StringBuilder out = new StringBuilder(source.length());
        int i = 0;
        boolean string = false;
        while (i < source.length()) {
            char c = source.charAt(i);
            if (string) {
                out.append(c);
                if (c == '\\' && i + 1 < source.length()) out.append(source.charAt(++i));
                else if (c == '"') string = false;
                i++;
                continue;
            }
            if (c == '"') { string = true; out.append(c); i++; continue; }
            if (c == '/' && i + 1 < source.length() && source.charAt(i + 1) == '/') {
                while (i < source.length() && source.charAt(i) != '\n') i++;
                continue;
            }
            if (c == '/' && i + 1 < source.length() && source.charAt(i + 1) == '*') {
                i += 2;
                while (i + 1 < source.length() && !(source.charAt(i) == '*' && source.charAt(i + 1) == '/')) {
                    if (source.charAt(i) == '\n') out.append('\n');
                    i++;
                }
                i += 2;
                continue;
            }
            out.append(c);
            i++;
        }
        return out.toString();
    }

    public static String stripTraceCalls(String source) {
        StringBuilder out = new StringBuilder(source.length());
        String[] lines = source.split("\\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String trimmed = lines[i].trim();
            if (trimmed.startsWith("umbra_trace(") && trimmed.endsWith(";")) continue;
            out.append(lines[i]);
            if (i + 1 < lines.length) out.append('\n');
        }
        return out.toString();
    }
}
