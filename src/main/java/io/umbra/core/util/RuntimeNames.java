package io.umbra.core.util;

import io.umbra.core.config.UmbraConfig;
import io.umbra.core.model.ClassPool;
import io.umbra.core.util.UnicodeAlphabets;

import java.util.Locale;
import java.util.Random;

public final class RuntimeNames {

    public static final String DEFAULT = "umbra/runtime";

    private static final String OPTION = "runtime.package";

    static final String FLAT_DEFAULT_PREFIX = "UMBRA_ON_TOP_";

    private static volatile String base = DEFAULT;
    private static volatile String flatPrefix = FLAT_DEFAULT_PREFIX;
    private static volatile boolean chinese;

    private RuntimeNames() {
    }

    public static String base() {
        return base;
    }

    public static String path(String suffix) {
        String trimmed = suffix == null ? "" : suffix;
        if (trimmed.isEmpty()) {
            return base;
        }
        if (base.isEmpty()) {

            return flatPrefix + trimmed.replace("/", "");
        }
        return trimmed.startsWith("/") ? base + trimmed : base + "/" + trimmed;
    }

    public static String prefix() {
        return base.isEmpty() ? flatPrefix : base + "/";
    }

    public static boolean isRuntime(String internalName) {
        if (internalName == null) {
            return false;
        }
        if (base.isEmpty()) {
            return internalName.startsWith(flatPrefix);
        }
        return internalName.startsWith(base + "/");
    }

    public static void reset() {
        base = DEFAULT;
        flatPrefix = FLAT_DEFAULT_PREFIX;
        chinese = false;
    }

    public static void configure(UmbraConfig config, ClassPool pool) {
        String configured = config.option(OPTION, "auto");
        chinese = "true".equalsIgnoreCase(
                String.valueOf(config.option("renamer.chinese", "false")).trim());
        Random random = new Random(config.seed() ^ 0x5DEECE66DL);
        flatPrefix = chinese ? chinesePrefix(random) : FLAT_DEFAULT_PREFIX;
        String name = configured == null ? "auto" : configured.trim();
        if ("flat".equalsIgnoreCase(name)) {
            base = "";
            return;
        }
        if (!name.isEmpty() && !"auto".equalsIgnoreCase(name)) {
            base = name.replace('.', '/');
            return;
        }
        for (int attempt = 0; attempt < 128; attempt++) {
            String candidate = segment(random, chinese);
            if (random.nextInt(3) == 0) {
                candidate = candidate + "/" + segment(random, chinese);
            }
            if (!collides(pool, candidate)) {
                base = candidate;
                return;
            }
        }
        base = DEFAULT;
    }

    private static boolean collides(ClassPool pool, String candidate) {
        for (String existing : pool.classes().keySet()) {
            if (existing.startsWith(candidate + "/") || existing.equals(candidate)) {
                return true;
            }
        }
        return false;
    }

    private static String chinesePrefix(Random random) {
        String alphabet = UnicodeAlphabets.CHINESE;
        return alphabet.charAt(random.nextInt(alphabet.length()))
                + String.valueOf(alphabet.charAt(random.nextInt(alphabet.length()))) + "_";
    }

    private static String segment(Random random, boolean chinese) {
        String alphabet = chinese
                ? UnicodeAlphabets.CHINESE
                : "abcdefghijklmnopqrstuvwxyz";
        String digits = "0123456789";
        int length = 2 + random.nextInt(2);
        StringBuilder out = new StringBuilder(length);
        out.append(alphabet.charAt(random.nextInt(alphabet.length())));
        for (int i = 1; i < length; i++) {
            out.append(random.nextBoolean()
                    ? alphabet.charAt(random.nextInt(alphabet.length()))
                    : digits.charAt(random.nextInt(digits.length())));
        }
        return out.toString().toLowerCase(Locale.ROOT);
    }
}
