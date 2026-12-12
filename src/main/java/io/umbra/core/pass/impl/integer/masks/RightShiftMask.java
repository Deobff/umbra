package io.umbra.core.pass.impl.integer.masks;

import io.umbra.core.pass.impl.integer.IntMask;
import io.umbra.core.util.AsmUtil;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;

public final class RightShiftMask extends IntMask<RightShiftMask> {
    @Override
    public int apply(int num) {
        return num >> value;
    }

    @Override
    public InsnList insns() {
        InsnList list = new InsnList();
        AsmUtil.pushInt(list, value);
        list.add(new InsnNode(Opcodes.ISHR));
        return list;
    }

    @Override
    public String family() {
        return "shr";
    }
}
