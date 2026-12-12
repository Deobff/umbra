package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Random;

public final class GroupOpaquePredicatePass implements Pass {

    private static final String FIELD = "z$opaque$g";

    @Override
    public String name() {
        return "group-opaque-predicate";
    }

    @Override
    public int order() {
        return 94;
    }

    @Override
    public boolean enabled(PassContext context) {
        return context.config().optionBool("groupOpaque.enabled", false);
    }

    @Override
    public void run(PassContext context) {
        Random random = new Random(context.config().seed() ^ 0x4F5041515545L);
        boolean global = context.config().optionBool("groupOpaque.global", false);
        Map<String, Carrier> carriers = new LinkedHashMap<String, Carrier>();
        for (ClassNode node : context.classes().classes().values()) {
            if (node == null || context.classes().isGenerated(node.name)) continue;
            if ((node.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0) continue;
            int slash = node.name.lastIndexOf('/');
            String group = global ? "*" : (slash < 0 ? "" : node.name.substring(0, slash));
            if (!carriers.containsKey(group)) {
                int value = random.nextInt() | 1;
                String name = FIELD + Integer.toHexString(random.nextInt());
                node.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                        name, "I", null, null));
                addInitializer(node, name, value);
                carriers.put(group, new Carrier(node.name, name, value,
                        random.nextInt() | 1));
            }
        }

        int injected = 0;
        for (ClassNode node : context.classes().classes().values()) {
            if (node == null || context.classes().isGenerated(node.name)) continue;
            int slash = node.name.lastIndexOf('/');
            String group = global ? "*" : (slash < 0 ? "" : node.name.substring(0, slash));
            Carrier carrier = carriers.get(group);
            if (carrier == null) continue;
            for (MethodNode method : node.methods) {
                if (method == null || method.instructions == null) continue;
                if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                if ("<clinit>".equals(method.name)) continue;
                if (LockSafety.skip(context, method)) continue;
                LabelNode real = new LabelNode();
                InsnList list = new InsnList();
                list.add(new FieldInsnNode(Opcodes.GETSTATIC, carrier.owner, carrier.field, "I"));
                list.add(new LdcInsnNode(Integer.valueOf(carrier.mask)));
                list.add(new InsnNode(Opcodes.IXOR));
                list.add(new JumpInsnNode(Opcodes.IFNE, real));
                list.add(new InsnNode(Opcodes.NOP));
                list.add(real);
                method.instructions.insert(list);
                method.maxStack = Math.max(method.maxStack, 2);
                injected++;
            }
        }
        context.stats().add("groupOpaque.groups", carriers.size());
        context.stats().add("groupOpaque.methods", injected);
        context.log().info("group-opaque: %d carriers, %d method predicates",
                Integer.valueOf(carriers.size()), Integer.valueOf(injected));
    }

    private static void addInitializer(ClassNode node, String field, int value) {
        MethodNode clinit = null;
        for (MethodNode method : node.methods) {
            if ("<clinit>".equals(method.name)) { clinit = method; break; }
        }
        if (clinit == null) {
            clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
            node.methods.add(clinit);
        }
        InsnList init = new InsnList();
        init.add(new LdcInsnNode(Integer.valueOf(value)));
        init.add(new FieldInsnNode(Opcodes.PUTSTATIC, node.name, field, "I"));
        clinit.instructions.insert(init);
        clinit.maxStack = Math.max(clinit.maxStack, 1);
    }

    private static final class Carrier {
        final String owner;
        final String field;
        final int value;
        final int mask;

        Carrier(String owner, String field, int value, int mask) {
            this.owner = owner;
            this.field = field;
            this.value = value;
            this.mask = value == mask ? mask ^ 1 : mask;
        }
    }
}
