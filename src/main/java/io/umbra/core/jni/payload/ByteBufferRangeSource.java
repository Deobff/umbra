package io.umbra.core.jni.payload;

import java.io.IOException;

public final class ByteBufferRangeSource extends RangeDecoder {

    public final byte[] buf = new byte[65531];
    public int pos = this.buf.length;

    @Override
    public void normalize() throws IOException {
        if ((this.range & 0xFF000000) == 0) {
            if (this.pos >= this.buf.length) {
                throw new IOException("lzma: range coder overran the chunk");
            }
            this.code = (this.code << 8) | (this.buf[this.pos++] & 0xFF);
            this.range <<= 8;
        }
    }
}
