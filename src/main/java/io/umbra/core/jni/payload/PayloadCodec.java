package io.umbra.core.jni.payload;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

public final class PayloadCodec {

    private PayloadCodec() {
    }

    public static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(8192);
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) >= 0) {
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    public static byte[] decodeAll(byte[] payload) throws IOException {
        return decodeAll(payload, Lzma2Stream.DEFAULT_DICT_SIZE);
    }

    public static byte[] decodeAll(byte[] payload, int dictSize) throws IOException {
        Lzma2Stream stream = new Lzma2Stream(new ByteArrayInputStream(payload), dictSize);
        try {
            return readAll(stream);
        } finally {
            stream.close();
        }
    }

    public static byte[] decodeSlice(byte[] payload, long start, long end) throws IOException {
        if (start < 0 || end < start) {
            throw new IllegalArgumentException("bad slice " + start + ".." + end);
        }
        Lzma2Stream stream = new Lzma2Stream(new ByteArrayInputStream(payload));
        try {
            long position = 0L;
            byte[] discard = new byte[8192];
            while (position < start) {
                long want = Math.min(discard.length, start - position);
                int read = stream.read(discard, 0, (int) want);
                if (read < 0) {
                    throw new IOException("payload ended before offset " + start);
                }
                position += read;
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream((int) Math.min(end - start, 1 << 20));
            byte[] buffer = new byte[8192];
            while (position < end) {
                int want = (int) Math.min(buffer.length, end - position);
                int read = stream.read(buffer, 0, want);
                if (read < 0) {
                    throw new IOException("payload ended at " + position + ", wanted " + end);
                }
                out.write(buffer, 0, read);
                position += read;
            }
            return out.toByteArray();
        } finally {
            stream.close();
        }
    }

    public static byte[] concat(java.util.List<byte[]> parts) {
        int total = 0;
        for (byte[] part : parts) {
            total += part.length;
        }
        byte[] out = new byte[total];
        int cursor = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, cursor, part.length);
            cursor += part.length;
        }
        return out;
    }
}
