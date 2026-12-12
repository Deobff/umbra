package io.umbra.core.pass.impl;

import io.umbra.core.api.PassContext;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.MethodNode;


public final class LockSafety {

    private LockSafety() {
    }

    public static boolean skip(PassContext context, MethodNode method) {
        if (!context.config().optionBool("flow.keepBalancedLocks", false)) return false;
        if ((method.access & Opcodes.ACC_SYNCHRONIZED) != 0) return true;
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn.getOpcode() == Opcodes.MONITORENTER || insn.getOpcode() == Opcodes.MONITOREXIT) {
                return true;
            }
        }
        return false;
    }
}
