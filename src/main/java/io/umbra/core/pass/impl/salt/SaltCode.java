package io.umbra.core.pass.impl.salt;

import io.umbra.core.util.AsmUtil;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LocalVariableNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

public final class SaltCode implements Opcodes {

    public static final long FNV_OFFSET = 0xcbf29ce484222325L;

    public static final long FNV_PRIME = 0x100000001b3L;

    public static final String MAP_DESC = "Ljava/util/Map;";
    public static final String MAP_NAME = "java/util/Map";
    public static final String HASH_MAP = "java/util/HashMap";
    public static final String LONG_NAME = "java/lang/Long";
    public static final String INT_NAME = "java/lang/Integer";
    public static final String STRING_NAME = "java/lang/String";
    public static final String OBJECT_NAME = "java/lang/Object";
    public static final String CLASS_NAME = "java/lang/Class";
    public static final String THROWABLE = "java/lang/Throwable";
    public static final String STACK_ELEMENT = "java/lang/StackTraceElement";
    public static final String HANDLES = "java/lang/invoke/MethodHandles";
    public static final String LOOKUP = "java/lang/invoke/MethodHandles$Lookup";

    public static final String RETRIEVE_DESC = "(Ljava/lang/Object;I)I";

    private SaltCode() {
    }

    public static void emitSelfCancelField(InsnList list, String owner, String field, int mask, int value) {
        list.add(new FieldInsnNode(GETSTATIC, owner, field, "I"));
        AsmUtil.pushInt(list, mask);
        list.add(new InsnNode(IAND));
        list.add(new FieldInsnNode(GETSTATIC, owner, field, "I"));
        AsmUtil.pushInt(list, mask);
        list.add(new InsnNode(IAND));
        AsmUtil.pushInt(list, value);
        list.add(new InsnNode(IXOR));
        list.add(new InsnNode(IXOR));
    }

    public static void emitSelfCancelLocal(InsnList list, int local, int mask, int value) {
        list.add(new VarInsnNode(ILOAD, local));
        AsmUtil.pushInt(list, mask);
        list.add(new InsnNode(IAND));
        list.add(new VarInsnNode(ILOAD, local));
        AsmUtil.pushInt(list, mask);
        list.add(new InsnNode(IAND));
        AsmUtil.pushInt(list, value);
        list.add(new InsnNode(IXOR));
        list.add(new InsnNode(IXOR));
    }

    public static void emitDispatcherStore(InsnList list, SaltPlan.DispatcherNames names,
                                           int fakeValue, String owner, String field) {
        list.add(new MethodInsnNode(INVOKESTATIC, HANDLES, "lookup",
                "()L" + LOOKUP + ";", false));
        list.add(new MethodInsnNode(INVOKEVIRTUAL, LOOKUP, "lookupClass", "()Ljava/lang/Class;", false));
        AsmUtil.pushInt(list, fakeValue);
        list.add(new MethodInsnNode(INVOKESTATIC, names.className, names.retrieve, RETRIEVE_DESC, false));
        list.add(new FieldInsnNode(PUTSTATIC, owner, field, "I"));
    }

    public static void emitConstantStore(InsnList list, int value, String owner, String field) {
        AsmUtil.pushInt(list, value);
        list.add(new FieldInsnNode(PUTSTATIC, owner, field, "I"));
    }

    public static long fnv(String text) {
        long hash = FNV_OFFSET;
        for (int i = 0; i < text.length(); i++) {
            hash ^= text.charAt(i);
            hash *= FNV_PRIME;
        }
        return hash;
    }

    public static String appendInt(String desc) {
        int close = desc.indexOf(')');
        if (close < 0) {
            return desc;
        }
        return desc.substring(0, close) + "I" + desc.substring(close);
    }

    public static int argumentSlots(MethodNode method) {
        int slots = (method.access & ACC_STATIC) == 0 ? 1 : 0;
        Type[] arguments = Type.getArgumentTypes(method.desc);
        for (Type argument : arguments) {
            slots += argument.getSize();
        }
        return slots;
    }

    public static int argumentSlots(String desc, boolean isStatic) {
        int slots = isStatic ? 0 : 1;
        Type[] arguments = Type.getArgumentTypes(desc);
        for (Type argument : arguments) {
            slots += argument.getSize();
        }
        return slots;
    }

    public static void shiftLocalSlots(MethodNode method, int from, int delta) {
        if (method.instructions != null) {
            for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                if (insn instanceof VarInsnNode) {
                    VarInsnNode variable = (VarInsnNode) insn;
                    if (variable.var >= from) {
                        variable.var += delta;
                    }
                } else if (insn instanceof IincInsnNode) {
                    IincInsnNode increment = (IincInsnNode) insn;
                    if (increment.var >= from) {
                        increment.var += delta;
                    }
                }
            }
        }
        if (method.localVariables != null) {
            for (LocalVariableNode local : method.localVariables) {
                if (local.index >= from) {
                    local.index += delta;
                }
            }
        }
        method.maxLocals += delta;
    }
}
