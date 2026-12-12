package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.LinkedHashMap;
import java.util.Map;







public final class ParameterKeyChainPass implements Pass {

    @Override
    public String name() {
        return "parameter-key-chain";
    }

    @Override
    public int order() {
        return 47;
    }

    @Override
    public boolean enabled(PassContext context) {
        return context.config().optionBool("paramKeyChain.enabled", false);
    }

    @Override
    public void run(PassContext context) {
        Map<String, KeyedMethod> keys = new LinkedHashMap<String, KeyedMethod>();
        for (ClassNode node : context.classes().classes().values()) {
            if (node == null || context.classes().isGenerated(node.name)) continue;
            for (MethodNode method : node.methods) {
                if (!eligible(method)) continue;
                Type type = Type.getMethodType(method.desc);
                Type[] args = type.getArgumentTypes();
                Type[] next = new Type[args.length + 1];
                System.arraycopy(args, 0, next, 0, args.length);
                next[args.length] = Type.INT_TYPE;
                String newDesc = Type.getMethodDescriptor(type.getReturnType(), next);
                int keySlot = 0;
                for (Type arg : args) keySlot += arg.getSize();
                int key = mix(context.config().seed(), node.name, method.name, method.desc);
                keys.put(node.name + "." + method.name + method.desc,
                        new KeyedMethod(method, newDesc, keySlot, key));
            }
        }

        for (KeyedMethod keyed : keys.values()) {
            MethodNode method = keyed.method;
            method.desc = keyed.desc;
            method.maxLocals = Math.max(method.maxLocals, keyed.keySlot + 1);
            method.maxStack = Math.max(method.maxStack, 1);
            method.instructions.insert(new InsnNode(Opcodes.POP));
            method.instructions.insert(new VarInsnNode(Opcodes.ILOAD, keyed.keySlot));
        }

        for (ClassNode node : context.classes().classes().values()) {
            if (node == null) continue;
            for (MethodNode method : node.methods) {
                for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (!(insn instanceof MethodInsnNode)) continue;
                    MethodInsnNode call = (MethodInsnNode) insn;
                    if (call.getOpcode() != Opcodes.INVOKESTATIC) continue;
                    KeyedMethod keyed = keys.get(call.owner + "." + call.name + call.desc);
                    if (keyed == null) continue;
                    call.desc = keyed.desc;
                    method.instructions.insertBefore(call, new LdcInsnNode(Integer.valueOf(keyed.key)));
                    method.maxStack = Math.max(method.maxStack, 2);
                }
            }
        }
        context.stats().add("paramKeyChain.methods", keys.size());
        context.log().info("parameter-key-chain: %d private static methods keyed", Integer.valueOf(keys.size()));
    }

    private static boolean eligible(MethodNode method) {
        if (method == null || method.instructions == null) return false;
        if ((method.access & (Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC)) !=
                (Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC)) return false;
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return false;
        return !"<clinit>".equals(method.name) && !"<init>".equals(method.name);
    }

    private static int mix(long seed, String owner, String name, String desc) {
        int hash = (int) (seed ^ (seed >>> 32));
        hash = 31 * hash + owner.hashCode();
        hash = 31 * hash + name.hashCode();
        hash = 31 * hash + desc.hashCode();
        return hash | 1;
    }

    private static final class KeyedMethod {
        final MethodNode method;
        final String desc;
        final int keySlot;
        final int key;

        KeyedMethod(MethodNode method, String desc, int keySlot, int key) {
            this.method = method;
            this.desc = desc;
            this.keySlot = keySlot;
            this.key = key;
        }
    }
}
