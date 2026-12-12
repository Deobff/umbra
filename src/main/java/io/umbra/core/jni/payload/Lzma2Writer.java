package io.umbra.core.jni.payload;

import java.io.ByteArrayOutputStream;

public final class Lzma2Writer {

    public static final int MAX_STORED_CHUNK = 65536;

    private Lzma2Writer() {
    }

    public static byte[] encode(byte[] raw) {
        if (raw == null) {
            throw new NullPointerException("raw");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(
                raw.length + (raw.length / MAX_STORED_CHUNK + 1) * 3 + 1);
        int offset = 0;
        boolean first = true;
        while (offset < raw.length) {
            int n = Math.min(MAX_STORED_CHUNK, raw.length - offset);
            out.write(first ? 1 : 2);
            out.write((n - 1) >>> 8);
            out.write((n - 1) & 0xFF);
            out.write(raw, offset, n);
            offset += n;
            first = false;
        }
        out.write(0);
        return out.toByteArray();
    }
}
