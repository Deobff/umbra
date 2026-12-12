package io.umbra.core.pass.impl.noise;

import org.objectweb.asm.Attribute;
import org.objectweb.asm.ByteVector;
import org.objectweb.asm.ClassWriter;

public final class NoiseAttribute extends Attribute {

    private final byte[] payload;

    public NoiseAttribute(String name, byte[] payload) {
        super(name == null || name.isEmpty() ? "Noise" : name);
        this.payload = payload == null ? new byte[0] : payload;
    }

    public int payloadLength() {
        return payload.length;
    }

    @Override
    protected ByteVector write(ClassWriter classWriter, byte[] code, int codeLength,
                               int maxStack, int maxLocals) {
        return new ByteVector().putByteArray(payload, 0, payload.length);
    }
}
