package io.umbra.core.util;

import io.umbra.core.model.ClassPool;
import io.umbra.core.runtime.crypto.CryptoSupport;

public final class NativeNames {

    public static final String PREFIX = "UMP_";

    private NativeNames() {
    }

    public static String allocate(ClassPool pool, long seed, String salt) {
        java.util.Random random = new java.util.Random(
                seed ^ salt.hashCode() * 0x9E3779B97F4A7C15L);
        NameGenerator names = new NameGenerator(random, "",
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", 10);
        for (int attempt = 0; attempt < 10000; attempt++) {
            String candidate = PREFIX + names.random(10);
            if (pool.getClass(candidate) == null) return candidate;
        }
        throw new IllegalStateException("Unable to allocate a native loader name");
    }
}
