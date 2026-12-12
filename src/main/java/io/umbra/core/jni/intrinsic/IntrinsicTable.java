package io.umbra.core.jni.intrinsic;

import org.objectweb.asm.tree.MethodInsnNode;

import java.util.LinkedHashMap;
import java.util.Map;

public final class IntrinsicTable {

    public static final String STRING_EQUALS = "string.equals";

    public static final String STRING_LENGTH = "string.length";

    public static final String OBJECT_GET_CLASS = "object.getClass";

    private static final Map<String, String> HANDLERS = new LinkedHashMap<String, String>();

    static {
        HANDLERS.put(key("java/lang/String", "equals", "(Ljava/lang/Object;)Z"), STRING_EQUALS);
        HANDLERS.put(key("java/lang/String", "length", "()I"), STRING_LENGTH);
        HANDLERS.put(key("java/lang/Object", "getClass", "()Ljava/lang/Class;"),
                OBJECT_GET_CLASS);
    }

    private IntrinsicTable() {
    }

    private static String key(String owner, String name, String descriptor) {
        return owner + '#' + name + '#' + descriptor;
    }

    public static String lookup(MethodInsnNode insn) {
        if (insn == null) {
            return null;
        }
        return HANDLERS.get(key(insn.owner, insn.name, insn.desc));
    }

    public static int size() {
        return HANDLERS.size();
    }
}
