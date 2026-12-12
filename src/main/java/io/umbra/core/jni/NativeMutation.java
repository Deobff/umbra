package io.umbra.core.jni;

import java.util.Random;

public final class NativeMutation {

    private NativeMutation() {
    }
    private static int count(String line, char value) {
        int total = 0;
        for (int i = 0; i < line.length(); i++) {
            if (line.charAt(i) == value) {
                total++;
            }
        }
        return total;
    }

    private static boolean safeStatement(String line) {
        String text = line.trim();
        if (text.isEmpty() || text.startsWith("#") || text.endsWith("{")) {
            return false;
        }
        if (text.endsWith(";") && !text.startsWith("case ") && !text.startsWith("default:")) {
            return true;
        }
        return false;
    }

    private static void appendJunk(StringBuilder out, Random random) {
        int constant = random.nextInt();
        out.append("    if (umbra_mut(0x").append(Integer.toHexString(constant)).append("u) == 0xDEADBEEFu) {\n");
        out.append("        volatile unsigned int umbra_dead = 0x").append(Integer.toHexString(random.nextInt())).append("u;\n");
        out.append("        umbra_dead += umbra_mut(umbra_dead);\n");
        out.append("    }\n");
    }



    public static String mutate(String source, long seed) {
        if (source == null || source.isEmpty()) {
            return source;
        }
        Random random = new Random(seed ^ 0x9E3779B97F4A7C15L);
        StringBuilder out = new StringBuilder(source.length() + 1024);
        out.append("#if defined(__GNUC__)\n");
        out.append("__attribute__((noinline))\n");
        out.append("#endif\n");
        out.append("static unsigned int umbra_mut(unsigned int value) {\n");
        out.append("    return (value * 2654435761u) ^ 0x9E3779B9u;\n");
        out.append("}\n\n");
        int cursor = 0;
        int depth = 0;
        int functionBase = -1;
        boolean inFunction = false;
        while (true) {
            int start = source.indexOf("\n", cursor);
            if (start < 0) {
                out.append(source, cursor, source.length());
                break;
            }
            int lineStart = start + 1;
            int lineEnd = source.indexOf("\n", lineStart);
            if (lineEnd < 0) {
                out.append(source, cursor, source.length());
                break;
            }
            String line = source.substring(lineStart, lineEnd);
            boolean functionStart = (line.startsWith("static ") || line.startsWith("JNIEXPORT "))
                    && line.indexOf('(') > 0 && line.indexOf('{') > line.indexOf(')')
                    && line.trim().endsWith("{") && line.indexOf('{') == line.lastIndexOf('{');
            out.append(source, cursor, lineEnd + 1);
            int opens = count(line, '{');
            int closes = count(line, '}');
            if (functionStart) {
                int constant = random.nextInt();
                out.append("    umbra_mut(0x").append(Integer.toHexString(constant)).append("u);\n");
                out.append("    if (umbra_mut(0x").append(Integer.toHexString(constant ^ 0x5A5A5A5A))
                        .append("u) == 0xDEADBEEFu) {\n");
                out.append("        volatile unsigned int umbra_dead = 0x").append(Integer.toHexString(random.nextInt()))
                        .append("u;\n");
                out.append("        umbra_dead += umbra_mut(umbra_dead);\n");
                out.append("    }\n");
            }
            cursor = lineEnd + 1;
        }
        out.append("\nstatic unsigned int umbra_mut_tail(unsigned int value) {\n");
        out.append("    unsigned int mixed = umbra_mut(value);\n");
        out.append("    mixed ^= mixed >> 13;\n");
        out.append("    return mixed;\n");
        out.append("}\n");
        return out.toString();
    }
}
