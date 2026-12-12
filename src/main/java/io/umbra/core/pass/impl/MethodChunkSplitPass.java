package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;






public final class MethodChunkSplitPass implements Pass {

    @Override
    public String name() {
        return "method-chunk-split";
    }

    @Override
    public int order() {
        return 52;
    }

    @Override
    public boolean enabled(PassContext context) {
        return context.config().optionBool("methodSplit.enabled", false);
    }

    @Override
    public void run(PassContext context) {
        int split = 0;
        for (ClassNode node : context.classes().classes().values()) {
            if (node == null || context.classes().isGenerated(node.name) || context.classes().isFrozen(node.name)) continue;
            for (MethodNode method : new ArrayList<MethodNode>(node.methods)) {
                if (!eligible(method)) continue;
                if (LockSafety.skip(context, method)) continue;
                String chunkName = "c$" + Integer.toHexString((node.name + method.name + method.desc).hashCode());
                if (hasMethod(node, chunkName, method.desc)) continue;
                MethodNode chunk = new MethodNode(
                        (method.access & Opcodes.ACC_STATIC) | Opcodes.ACC_PRIVATE | Opcodes.ACC_SYNTHETIC,
                        chunkName, method.desc, method.signature, method.exceptions == null ? null
                        : method.exceptions.toArray(new String[0]));
                chunk.instructions = method.instructions;
                chunk.tryCatchBlocks = method.tryCatchBlocks;
                chunk.localVariables = method.localVariables;
                chunk.maxLocals = method.maxLocals;
                chunk.maxStack = method.maxStack;
                method.instructions = new InsnList();
                method.tryCatchBlocks = new ArrayList<org.objectweb.asm.tree.TryCatchBlockNode>();
                method.localVariables = null;

                InsnList wrapper = new InsnList();
                boolean isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
                int slot = 0;
                if (!isStatic) {
                    wrapper.add(new VarInsnNode(Opcodes.ALOAD, slot++));
                }
                for (Type arg : Type.getArgumentTypes(method.desc)) {
                    wrapper.add(new VarInsnNode(arg.getOpcode(Opcodes.ILOAD), slot));
                    slot += arg.getSize();
                }
                wrapper.add(new MethodInsnNode(isStatic ? Opcodes.INVOKESTATIC : Opcodes.INVOKESPECIAL,
                        node.name, chunk.name, chunk.desc, false));
                wrapper.add(new InsnNode(Type.getReturnType(method.desc).getOpcode(Opcodes.IRETURN)));
                method.instructions.add(wrapper);
                method.maxStack = Math.max(1, slot + 1);
                node.methods.add(chunk);
                split++;
            }
        }
        context.stats().add("methodSplit.chunks", split);
        context.log().info("method-chunk-split: %d synthetic chunks", Integer.valueOf(split));
    }

    private static boolean eligible(MethodNode method) {
        if (method == null || method.instructions == null || method.instructions.size() < 4) return false;
        if ("<init>".equals(method.name) || "<clinit>".equals(method.name)) return false;
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return false;
        return true;
    }

    private static boolean hasMethod(ClassNode node, String name, String desc) {
        for (MethodNode method : node.methods) {
            if (name.equals(method.name) && desc.equals(method.desc)) return true;
        }
        return false;
    }
}
