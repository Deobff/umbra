package io.umbra.core.pass.impl.salt;

import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

public final class SaltPlan {

    private SaltPlan() {
    }

    public static final class ClassSalt {
        public final String owner;
        public final String fieldName;
        public final int value;
        public final int fakeValue;

        public final int position;
        public boolean materialized;

        public ClassSalt(String owner, String fieldName, int value, int fakeValue, int position) {
            this.owner = owner;
            this.fieldName = fieldName;
            this.value = value;
            this.fakeValue = fakeValue;
            this.position = position;
        }

        public String dottedName() {
            return owner.replace('/', '.');
        }
    }

    public static final class MethodSalt {
        public final String owner;
        public final String name;
        public final String desc;
        public final int value;
        public final int mask;

        public int local = -1;
        public boolean applied;

        public MethodNode node;

        public MethodSalt(String owner, String name, String desc, int value, int mask) {
            this.owner = owner;
            this.name = name;
            this.desc = desc;
            this.value = value;
            this.mask = mask;
        }

        public String key() {
            return owner + "#" + name + "#" + desc;
        }
    }

    public static final class ParamSalt {
        public final String owner;
        public final String name;
        public final String desc;
        public final String newDesc;
        public final int value;

        public ParamSalt(String owner, String name, String desc, String newDesc, int value) {
            this.owner = owner;
            this.name = name;
            this.desc = desc;
            this.newDesc = newDesc;
            this.value = value;
        }

        public String key() {
            return owner + "#" + name + "#" + desc;
        }
    }

    public static final class CallSite {
        public final ClassNode callerClass;
        public final MethodNode caller;
        public final MethodInsnNode insn;

        public final boolean indirect;

        public CallSite(ClassNode callerClass, MethodNode caller, MethodInsnNode insn, boolean indirect) {
            this.callerClass = callerClass;
            this.caller = caller;
            this.insn = insn;
            this.indirect = indirect;
        }
    }

    public static final class DispatcherNames {
        public String className;
        public String hasher;
        public String initValues;
        public String retrieve;
        public String retrieveOrdered;
        public String classValues;
        public String initializedValues;

        public boolean complete() {
            return className != null && hasher != null && initValues != null
                    && retrieve != null && retrieveOrdered != null
                    && classValues != null && initializedValues != null;
        }
    }
}
