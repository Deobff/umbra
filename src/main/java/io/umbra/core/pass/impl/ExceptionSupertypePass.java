package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;







public final class ExceptionSupertypePass implements Pass {

    @Override
    public String name() {
        return "exception-common-supertype";
    }

    @Override
    public int order() {
        return 96;
    }

    @Override
    public boolean enabled(PassContext context) {
        return context.config().optionBool("exceptions.commonSuper", false);
    }

    @Override
    public void run(PassContext context) {
        int handlers = 0;
        for (ClassNode node : context.classes().classes().values()) {
            if (node == null || context.classes().isGenerated(node.name) || context.classes().isFrozen(node.name)) continue;
            for (MethodNode method : node.methods) {
                if (method.tryCatchBlocks == null || method.tryCatchBlocks.size() < 2) continue;
                if (LockSafety.skip(context, method)) continue;
                List<TryCatchBlockNode> blocks = new ArrayList<TryCatchBlockNode>(method.tryCatchBlocks);
                Set<String> seen = new LinkedHashSet<String>();
                int inserted = 0;
                for (TryCatchBlockNode first : blocks) {
                    if (first.type == null || first.type.startsWith("java/lang/Throwable")) continue;
                    String key = first.start.getLabel().toString() + ":" + first.end.getLabel().toString();
                    if (!seen.add(key)) continue;
                    List<TryCatchBlockNode> group = new ArrayList<TryCatchBlockNode>();
                    for (TryCatchBlockNode block : blocks) {
                        if (block.type != null && block.start == first.start && block.end == first.end) {
                            group.add(block);
                        }
                    }
                    if (group.size() < 2) continue;
                    String common = null;
                    for (TryCatchBlockNode block : group) {
                        common = common == null ? block.type
                                : context.hierarchy().getCommonSuperClass(common, block.type);
                    }
                    if (common == null || "java/lang/Object".equals(common)) continue;
                    if (!context.hierarchy().isAssignableFrom("java/lang/Throwable", common)) continue;
                    LabelNode handler = new LabelNode();
                    int local = method.maxLocals;
                    method.maxLocals++;
                    InsnList code = new InsnList();
                    code.add(handler);
                    code.add(new VarInsnNode(Opcodes.ASTORE, local));
                    for (int i = 0; i < group.size(); i++) {
                        TryCatchBlockNode block = group.get(i);
                        LabelNode next = new LabelNode();
                        code.add(new VarInsnNode(Opcodes.ALOAD, local));
                        code.add(new TypeInsnNode(Opcodes.INSTANCEOF, block.type));
                        code.add(new JumpInsnNode(Opcodes.IFEQ, next));
                        code.add(new VarInsnNode(Opcodes.ALOAD, local));
                        code.add(new JumpInsnNode(Opcodes.GOTO, block.handler));
                        code.add(next);
                    }
                    code.add(new VarInsnNode(Opcodes.ALOAD, local));
                    code.add(new InsnNode(Opcodes.ATHROW));
                    method.instructions.add(code);
                    method.tryCatchBlocks.add(0, new TryCatchBlockNode(first.start, first.end, handler, common));
                    method.maxStack = Math.max(method.maxStack, 2);
                    inserted++;
                    handlers++;
                }
                if (inserted > 0) {
                    context.stats().add("exceptions.commonSuperHandlers", inserted);
                }
            }
        }
        context.log().info("exception-common-supertype: %d dispatch handlers", Integer.valueOf(handlers));
    }
}
