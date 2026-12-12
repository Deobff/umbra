package io.umbra.core.pass.impl.polystring;

import io.umbra.core.util.AsmUtil;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.Locale;

public enum StringCodec {

    MASK, CAESAR, IV, POOL;

    public static StringCodec parse(String value, StringCodec fallback) {
        if (value == null) {
            return fallback;
        }
        String normalised = value.trim().toLowerCase(Locale.ROOT);
        for (StringCodec codec : values()) {
            if (codec.name().toLowerCase(Locale.ROOT).equals(normalised)) {
                return codec;
            }
        }
        return fallback;
    }

    public int encode(int value, int index, int key) {
        switch (this) {
            case CAESAR:
                return (value - key) & 0xFFFF;
            case IV:
                return (value ^ ivKey(index, key)) & 0xFFFF;
            case POOL:
                return (value - key) & 0xFFFF;
            default:
                return value & 0xFFFF;
        }
    }

    public int decode(int value, int index, int key) {
        switch (this) {
            case CAESAR:
            case POOL:
                return (value + key) & 0xFFFF;
            case IV:
                return (value ^ ivKey(index, key)) & 0xFFFF;
            default:
                return value & 0xFFFF;
        }
    }

    private static void pushKey(InsnList out, int keySlot, boolean keyIsLong) {
        if (keyIsLong) {
            out.add(new VarInsnNode(Opcodes.LLOAD, keySlot));
            out.add(new InsnNode(Opcodes.L2I));
        } else {
            out.add(new VarInsnNode(Opcodes.ILOAD, keySlot));
        }
    }

    private static int ivKey(int index, int key) {
        return (key * (index + 1)) >>> 8;
    }

    public void emit(InsnList out, int indexSlot, int keySlot, boolean keyIsLong) {
        switch (this) {
            case CAESAR:
            case POOL:
                pushKey(out, keySlot, keyIsLong);
                out.add(new InsnNode(Opcodes.IADD));
                AsmUtil.pushInt(out, 0xFFFF);
                out.add(new InsnNode(Opcodes.IAND));
                return;
            case IV:
                out.add(new VarInsnNode(Opcodes.ILOAD, indexSlot));
                out.add(new InsnNode(Opcodes.ICONST_1));
                out.add(new InsnNode(Opcodes.IADD));
                pushKey(out, keySlot, keyIsLong);
                out.add(new InsnNode(Opcodes.IMUL));
                AsmUtil.pushInt(out, 8);
                out.add(new InsnNode(Opcodes.IUSHR));
                out.add(new InsnNode(Opcodes.IXOR));
                return;
            default:
                return;
        }
    }
}
