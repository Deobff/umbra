package io.umbra.core.pass.impl.integer.masks;

import io.umbra.core.pass.impl.integer.IntMask;
import io.umbra.core.util.AsmUtil;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;

public final class NegMask extends IntMask<NegMask> {
    @Override
    public int apply(int num) {
        return -num;
    }

    @Override
    public int applyInverse(int num) {
        return -num;
    }

    @Override
    public InsnList insns() {
        InsnList list = new InsnList();
        list.add(new InsnNode(Opcodes.INEG));
        return list;
    }

    @Override
    public String family() {
        return "neg";
    }
}
