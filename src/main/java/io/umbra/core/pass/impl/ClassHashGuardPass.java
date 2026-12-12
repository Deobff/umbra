package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.compat.ClassRenameMap;
import io.umbra.core.model.UmbraMethodGuard;
import io.umbra.core.runtime.TemplateInjector;
import io.umbra.core.runtime.integrity.ClassHashRuntime;
import io.umbra.core.util.RuntimeNames;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.List;







public final class ClassHashGuardPass implements Pass {

    private static final String RUNTIME_DESC = "(Ljava/lang/Class;I[III)Z";
    private static final String METHOD_RUNTIME_DESC = "(Ljava/lang/Class;III[I[I[ZIII)Z";
    private static final String GUARD_METHOD_DESC = "(Ljava/lang/Class;III)Z";

    @Override
    public String name() {
        return "class-hash-guard";
    }

    @Override
    public int order() {
        return 250;
    }

    @Override
    public boolean enabled(PassContext context) {
        if (!context.config().optionBool("classHash.enabled", false)) {
            return false;
        }
        if (context.config().optionBool("classEncryption.enabled", false)) {
            context.log().info("class-hash-guard: skipped because class encryption owns archive bytes");
            return false;
        }
        return true;
    }

    @Override
    public void run(PassContext context) {
        String runtime = TemplateInjector.inject(context.classes(), ClassHashRuntime.class,
                RuntimeNames.path("CHR"), context.config().seed()).replace('/', '.');
        String runtimeInternal = runtime.replace('.', '/');
        String guardInternal = RuntimeNames.path("CHG");
        String guard = guardInternal.replace('/', '.');
        int key1 = context.random().nextInt();
        int key2 = context.random().nextInt();

        List<ClassNode> hosts = new ArrayList<ClassNode>();
        for (ClassNode node : context.classes().classes().values()) {
            if (node == null || context.classes().isGenerated(node.name)) continue;
            if ((node.access & Opcodes.ACC_ANNOTATION) != 0) continue;
            if ("module-info".equals(node.name)) continue;
            hosts.add(node);
        }
        if (hosts.isEmpty()) {
            return;
        }

        int sample = context.config().optionInt("classHash.sampleRate", 8);
        if (sample < 1) sample = 1;
        if ((sample & (sample - 1)) != 0) sample = Integer.highestOneBit(sample);
        List<HostMethod> methods = new ArrayList<HostMethod>();
        for (int i = 0; i < hosts.size(); i++) {
            ClassNode host = hosts.get(i);
            injectCheck(host, guardInternal, i);
            for (int m = 0; m < host.methods.size(); m++) {
                MethodNode method = host.methods.get(m);
                if (!eligible(method)) continue;
                HostMethod plan = new HostMethod(host, i, m, method, methods.size());
                methods.add(plan);
                injectMethodCheck(host, method, guardInternal, i, m, plan.globalId);
            }
        }

        int[] expected = new int[hosts.size() * 4];
        int[] methodHashes = new int[methods.size() * 4];
        int[] methodIndexes = new int[methods.size()];
        boolean[] critical = new boolean[methods.size()];
        int cursor = 0;
        for (int i = 0; i < hosts.size(); i++) {
            byte[] bytes = serialize(context, hosts.get(i));
            int[] digest = ClassHashRuntime.expected(bytes, key1, key2);
            if (digest == null) {
                throw new IllegalStateException("class-hash-guard: HMAC failed for " + hosts.get(i).name);
            }
            System.arraycopy(digest, 0, expected, i * 4, 4);
            int[] perMethod = ClassHashRuntime.methodHashes(bytes, key1, key2);
            if (perMethod == null) {
                throw new IllegalStateException("class-hash-guard: method parse failed for " + hosts.get(i).name);
            }
            while (cursor < methods.size() && methods.get(cursor).hostId == i) {
                HostMethod plan = methods.get(cursor);
                int actualIndex = ClassHashRuntime.methodIndex(bytes, plan.method.name, plan.method.desc);
                if (actualIndex < 0 || (actualIndex + 1) * 4 > perMethod.length) {
                    throw new IllegalStateException("class-hash-guard: method index out of range "
                            + plan.method.name + " in " + hosts.get(i).name);
                }
                methodIndexes[plan.globalId] = actualIndex;
                System.arraycopy(perMethod, actualIndex * 4, methodHashes, plan.globalId * 4, 4);
                critical[plan.globalId] = isCritical(context, plan.method.name);
                cursor++;
            }
        }

        ClassNode guardNode = buildGuard(guardInternal, runtimeInternal, expected, methodHashes,
                methodIndexes, critical, sample, key1, key2);
        context.classes().addGenerated(guardNode);
        context.stats().add("classHash.classes", hosts.size());
        context.stats().add("classHash.methods", methods.size());
        context.stats().add("classHash.bits", (expected.length + methodHashes.length) * 32);
        context.log().info("class-hash-guard: %d host classes, %d methods, guard=%s",
                Integer.valueOf(hosts.size()), Integer.valueOf(methods.size()), guard);
    }

    private static boolean isCritical(PassContext context, String name) {
        String configured = context.config().option("classHash.critical", "main");
        if (configured == null || configured.trim().isEmpty()) return false;
        for (String item : configured.split(",")) {
            if (item.trim().equals(name)) return true;
        }
        return false;
    }

    private static final class HostMethod {
        final ClassNode host;
        final int hostId;
        final int methodIndex;
        final MethodNode method;
        final int globalId;

        HostMethod(ClassNode host, int hostId, int methodIndex, MethodNode method, int globalId) {
            this.host = host;
            this.hostId = hostId;
            this.methodIndex = methodIndex;
            this.method = method;
            this.globalId = globalId;
        }
    }

    private static boolean eligible(MethodNode method) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return false;
        return !"<init>".equals(method.name) && !"<clinit>".equals(method.name);
    }

    private static void injectMethodCheck(ClassNode node, MethodNode method, String guardInternal,
                                          int classId, int methodIndex, int globalId) {
        LabelNode ok = new LabelNode();
        InsnList check = new InsnList();
        check.add(new LdcInsnNode(Type.getObjectType(node.name)));
        check.add(pushInt(classId));
        check.add(pushInt(methodIndex));
        check.add(pushInt(globalId));
        check.add(new MethodInsnNode(Opcodes.INVOKESTATIC, guardInternal, "checkMethod",
                GUARD_METHOD_DESC, false));
        check.add(new JumpInsnNode(Opcodes.IFNE, ok));
        check.add(new MethodInsnNode(Opcodes.INVOKESTATIC, guardInternal, "poison", "()V", false));
        defaultReturn(check, method.desc);
        check.add(ok);
        check.add(new FrameNode(Opcodes.F_SAME, 0, null, 0, null));
        method.instructions.insert(check);
        method.maxStack = Math.max(method.maxStack, 4);
    }

    private static void defaultReturn(InsnList out, String desc) {
        Type type = Type.getReturnType(desc);
        switch (type.getSort()) {
            case Type.VOID: out.add(new InsnNode(Opcodes.RETURN)); break;
            case Type.BOOLEAN: case Type.BYTE: case Type.CHAR: case Type.SHORT:
            case Type.INT: out.add(new InsnNode(Opcodes.ICONST_0)); out.add(new InsnNode(Opcodes.IRETURN)); break;
            case Type.LONG: out.add(new InsnNode(Opcodes.LCONST_0)); out.add(new InsnNode(Opcodes.LRETURN)); break;
            case Type.FLOAT: out.add(new InsnNode(Opcodes.FCONST_0)); out.add(new InsnNode(Opcodes.FRETURN)); break;
            case Type.DOUBLE: out.add(new InsnNode(Opcodes.DCONST_0)); out.add(new InsnNode(Opcodes.DRETURN)); break;
            default: out.add(new InsnNode(Opcodes.ACONST_NULL)); out.add(new InsnNode(Opcodes.ARETURN)); break;
        }
    }

    private static void injectCheck(ClassNode node, String guardInternal, int id) {
        MethodNode clinit = null;
        for (MethodNode method : node.methods) {
            if ("<clinit>".equals(method.name)) {
                clinit = method;
                break;
            }
        }
        if (clinit == null) {
            clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
            node.methods.add(clinit);
        }
        InsnList check = new InsnList();
        LabelNode ok = new LabelNode();
        check.add(new LdcInsnNode(Type.getObjectType(node.name)));
        check.add(pushInt(id));
        check.add(new MethodInsnNode(Opcodes.INVOKESTATIC, guardInternal, "check",
                "(Ljava/lang/Class;I)Z", false));
        check.add(new JumpInsnNode(Opcodes.IFNE, ok));
        check.add(new MethodInsnNode(Opcodes.INVOKESTATIC, guardInternal, "poison", "()V", false));
        check.add(new InsnNode(Opcodes.RETURN));
        check.add(ok);
        check.add(new FrameNode(Opcodes.F_SAME, 0, null, 0, null));
        clinit.instructions.insert(check);
        clinit.maxStack = Math.max(clinit.maxStack, 2);
    }

    private static AbstractInsnNode pushInt(int value) {
        if (value >= -1 && value <= 5) return new InsnNode(Opcodes.ICONST_0 + value);
        if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) return new IntInsnNode(Opcodes.BIPUSH, value);
        if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) return new IntInsnNode(Opcodes.SIPUSH, value);
        return new LdcInsnNode(Integer.valueOf(value));
    }

    private static byte[] serialize(PassContext context, ClassNode node) {
        try {
            return UmbraMethodGuard.toBytes(node, context.classes(), ClassRenameMap.EMPTY,
                    context.hierarchy(), context.log());
        } catch (RuntimeException failure) {
            ClassWriter writer = new ClassWriter(0);
            node.accept(writer);
            return writer.toByteArray();
        }
    }

    private static ClassNode buildGuard(String guardInternal, String runtimeInternal,
                                        int[] expected, int[] methodHashes, int[] methodIndexes,
                                        boolean[] critical, int sample, int key1, int key2) {
        ClassNode node = new ClassNode();
        node.version = Opcodes.V1_8;
        node.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER;
        node.name = guardInternal;
        node.superName = "java/lang/Object";
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "H", "[I", null, null));
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "MH", "[I", null, null));
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "MI", "[I", null, null));
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "CRIT", "[Z", null, null));
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "S", "I", null, null));
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "K1", "I", null, null));
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "K2", "I", null, null));

        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.instructions.add(pushInt(expected.length));
        clinit.instructions.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        for (int i = 0; i < expected.length; i++) {
            clinit.instructions.add(new InsnNode(Opcodes.DUP));
            clinit.instructions.add(pushInt(i));
            clinit.instructions.add(pushInt(expected[i]));
            clinit.instructions.add(new InsnNode(Opcodes.IASTORE));
        }
        clinit.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, guardInternal, "H", "[I"));
        clinit.instructions.add(pushInt(methodHashes.length));
        clinit.instructions.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        for (int i = 0; i < methodHashes.length; i++) {
            clinit.instructions.add(new InsnNode(Opcodes.DUP));
            clinit.instructions.add(pushInt(i));
            clinit.instructions.add(pushInt(methodHashes[i]));
            clinit.instructions.add(new InsnNode(Opcodes.IASTORE));
        }
        clinit.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, guardInternal, "MH", "[I"));
        clinit.instructions.add(pushInt(methodIndexes.length));
        clinit.instructions.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        for (int i = 0; i < methodIndexes.length; i++) {
            clinit.instructions.add(new InsnNode(Opcodes.DUP));
            clinit.instructions.add(pushInt(i));
            clinit.instructions.add(pushInt(methodIndexes[i]));
            clinit.instructions.add(new InsnNode(Opcodes.IASTORE));
        }
        clinit.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, guardInternal, "MI", "[I"));
        clinit.instructions.add(pushInt(critical.length));
        clinit.instructions.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_BOOLEAN));
        for (int i = 0; i < critical.length; i++) {
            if (!critical[i]) continue;
            clinit.instructions.add(new InsnNode(Opcodes.DUP));
            clinit.instructions.add(pushInt(i));
            clinit.instructions.add(new InsnNode(Opcodes.ICONST_1));
            clinit.instructions.add(new InsnNode(Opcodes.BASTORE));
        }
        clinit.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, guardInternal, "CRIT", "[Z"));
        clinit.instructions.add(pushInt(sample));
        clinit.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, guardInternal, "S", "I"));
        clinit.instructions.add(pushInt(key1));
        clinit.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, guardInternal, "K1", "I"));
        clinit.instructions.add(pushInt(key2));
        clinit.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, guardInternal, "K2", "I"));
        clinit.instructions.add(new InsnNode(Opcodes.RETURN));
        clinit.maxStack = 3;
        node.methods.add(clinit);

        MethodNode check = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "check",
                "(Ljava/lang/Class;I)Z", null, null);
        check.instructions.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ALOAD, 0));
        check.instructions.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ILOAD, 1));
        check.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, guardInternal, "H", "[I"));
        check.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, guardInternal, "K1", "I"));
        check.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, guardInternal, "K2", "I"));
        check.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, runtimeInternal, "check",
                RUNTIME_DESC, false));
        check.instructions.add(new InsnNode(Opcodes.IRETURN));
        check.maxStack = 5;
        node.methods.add(check);

        MethodNode checkMethod = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "checkMethod",
                GUARD_METHOD_DESC, null, null);
        checkMethod.instructions.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ALOAD, 0));
        checkMethod.instructions.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ILOAD, 1));
        checkMethod.instructions.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ILOAD, 2));
        checkMethod.instructions.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ILOAD, 3));
        checkMethod.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, guardInternal, "MH", "[I"));
        checkMethod.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, guardInternal, "MI", "[I"));
        checkMethod.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, guardInternal, "CRIT", "[Z"));
        checkMethod.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, guardInternal, "S", "I"));
        checkMethod.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, guardInternal, "K1", "I"));
        checkMethod.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, guardInternal, "K2", "I"));
        checkMethod.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, runtimeInternal,
                "checkMethod", METHOD_RUNTIME_DESC, false));
        checkMethod.instructions.add(new InsnNode(Opcodes.IRETURN));
        checkMethod.maxStack = 9;
        node.methods.add(checkMethod);

        MethodNode poison = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "poison", "()V", null, null);
        poison.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, runtimeInternal, "poison", "()V", false));
        poison.instructions.add(new InsnNode(Opcodes.RETURN));
        poison.maxStack = 0;
        node.methods.add(poison);
        return node;
    }
}
