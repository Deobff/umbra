package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;






public final class ReturnTypeOverloadPass implements Pass {

    @Override
    public String name() {
        return "return-type-overload";
    }

    @Override
    public int order() {
        return 51;
    }

    @Override
    public boolean enabled(PassContext context) {
        return context.config().optionBool("rename.overloadReturn", false);
    }

    @Override
    public void run(PassContext context) {
        Map<String, String> renames = new LinkedHashMap<String, String>();
        int groups = 0;
        for (ClassNode node : context.classes().classes().values()) {
            if (node == null || context.classes().isGenerated(node.name)
                    || context.classes().isFrozen(node.name)) continue;
            Map<String, List<MethodNode>> byArgs = new LinkedHashMap<String, List<MethodNode>>();
            for (MethodNode method : node.methods) {
                if (!eligible(method)) continue;
                if (LockSafety.skip(context, method)) continue;
                String args = argsDescriptor(method.desc);
                List<MethodNode> list = byArgs.get(args);
                if (list == null) {
                    list = new ArrayList<MethodNode>();
                    byArgs.put(args, list);
                }
                list.add(method);
            }
            for (List<MethodNode> list : byArgs.values()) {
                if (list.size() < 2) continue;
                Map<String, MethodNode> byReturn = new LinkedHashMap<String, MethodNode>();
                for (MethodNode method : list) {
                    String ret = Type.getReturnType(method.desc).getDescriptor();
                    if (!byReturn.containsKey(ret)) byReturn.put(ret, method);
                }
                if (byReturn.size() < 2) continue;
                MethodNode first = list.get(0);
                String target = first.name;
                for (MethodNode method : byReturn.values()) {
                    if (method.desc.equals(first.desc)) continue;
                    renames.put(node.name + "." + method.name + method.desc, target);
                    context.mappings().mapMethod(node.name, method.name, method.desc, target);
                    method.name = target;
                }
                groups++;
            }
        }
        int calls = 0;
        for (ClassNode node : context.classes().classes().values()) {
            if (node == null) continue;
            for (MethodNode method : node.methods) {
                if (method.instructions == null) continue;
                for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (!(insn instanceof MethodInsnNode)) continue;
                    MethodInsnNode call = (MethodInsnNode) insn;
                    String newName = renames.get(call.owner + "." + call.name + call.desc);
                    if (newName != null) {
                        call.name = newName;
                        calls++;
                    }
                }
            }
        }
        context.stats().add("rename.overloadGroups", groups);
        context.stats().add("rename.overloadCalls", calls);
        context.log().info("return-type-overload: %d groups, %d call sites", Integer.valueOf(groups), Integer.valueOf(calls));
    }

    private static boolean eligible(MethodNode method) {
        if (method == null || method.instructions == null || method.instructions.size() == 0) return false;
        if ("<init>".equals(method.name) || "<clinit>".equals(method.name)) return false;
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_BRIDGE)) != 0) return false;
        return (method.access & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED)) == 0;
    }

    private static String argsDescriptor(String desc) {
        Type method = Type.getMethodType(desc);
        StringBuilder out = new StringBuilder("(");
        for (Type arg : method.getArgumentTypes()) out.append(arg.getDescriptor());
        return out.append(')').toString();
    }
}
