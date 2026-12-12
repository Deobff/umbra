package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.model.ClassPool;
import io.umbra.core.runtime.TemplateInjector;
import io.umbra.core.runtime.reg.RegisterVmRuntime;
import io.umbra.core.util.AsmUtil;
import io.umbra.core.util.NameGenerator;
import io.umbra.core.util.RuntimeNames;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;






public final class RegisterVmPass implements Pass {

    private static final String RUN_DESC = "([Ljava/lang/Object;)Ljava/lang/Object;";
    private static final String RUNTIME_DESC = "([I[Ljava/lang/Object;[Ljava/lang/Object;I)Ljava/lang/Object;";

    private String runtime;

    @Override
    public String name() {
        return "register-vm";
    }

    @Override
    public int order() {
        return 49;
    }

    @Override
    public boolean enabled(PassContext context) {
        return context.config().optionBool("registerVm.enabled", false);
    }

    @Override
    public void run(PassContext context) {
        ClassPool pool = context.classes();
        List<ClassNode> snapshot = new ArrayList<ClassNode>(pool.classes().values());
        for (ClassNode node : snapshot) {
            if (pool.isGenerated(node.name) || pool.isFrozen(node.name)) continue;
            for (MethodNode method : new ArrayList<MethodNode>(node.methods)) {
                if ((method.access & Opcodes.ACC_STATIC) == 0) continue;
                if (method.tryCatchBlocks != null && !method.tryCatchBlocks.isEmpty()) continue;
                if ("<clinit>".equals(method.name)) continue;
                context.stats().add("registerVm.candidates", 1);
                Program program = compile(method, context.config().optionBool("registerVm.decoys", true));
                if (program == null) continue;
                if (runtime == null) {
                    runtime = TemplateInjector.inject(context.classes(), RegisterVmRuntime.class,
                            RuntimeNames.path("R"), context.config().seed() ^ 0x524547564DL);
                }
                String holder = createHolder(context, program,
                        context.config().option("registerVm.environment", "").hashCode());
                rewrite(method, holder, program.maxLocals);
                context.stats().add("registerVm.methods", 1);
            }
        }
        context.stats().add("registerVm.holders", 1);
    }

    private String createHolder(PassContext context, Program program, int environment) {
        String name;
        do {
            name = RuntimeNames.path("Q") + Long.toHexString(context.random().nextLong());
        } while (context.classes().getClass(name) != null);
        ClassNode node = new ClassNode();
        node.version = Opcodes.V1_8;
        node.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER | Opcodes.ACC_SYNTHETIC;
        node.name = name;
        node.superName = "java/lang/Object";
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL
                | Opcodes.ACC_SYNTHETIC, "c", "[I", null, null));
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL
                | Opcodes.ACC_SYNTHETIC, "k", "[Ljava/lang/Object;", null, null));
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        InsnList init = clinit.instructions;
        AsmUtil.pushInt(init, program.code.size());
        init.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        init.add(new FieldInsnNode(Opcodes.PUTSTATIC, name, "c", "[I"));
        AsmUtil.pushInt(init, program.constants.size());
        init.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
        init.add(new FieldInsnNode(Opcodes.PUTSTATIC, name, "k", "[Ljava/lang/Object;"));
        for (int i = 0; i < program.code.size(); i++) {
            init.add(new FieldInsnNode(Opcodes.GETSTATIC, name, "c", "[I"));
            AsmUtil.pushInt(init, i);
            AsmUtil.pushInt(init, program.code.get(i).intValue());
            init.add(new InsnNode(Opcodes.IASTORE));
        }
        for (int i = 0; i < program.constants.size(); i++) {
            init.add(new FieldInsnNode(Opcodes.GETSTATIC, name, "k", "[Ljava/lang/Object;"));
            AsmUtil.pushInt(init, i);
            Object value = program.constants.get(i);
            if (value instanceof String) init.add(new LdcInsnNode(value));
            else init.add(new InsnNode(Opcodes.ACONST_NULL));
            init.add(new InsnNode(Opcodes.AASTORE));
        }
        init.add(new InsnNode(Opcodes.RETURN));
        clinit.maxStack = 4;
        node.methods.add(clinit);
        MethodNode run = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                "run", RUN_DESC, null, null);
        InsnList code = run.instructions;
        AsmUtil.pushInt(code, environment == "".hashCode() ? 0 : environment);
        code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, runtime, "checkEnv", "(I)V", false));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, name, "c", "[I"));
        code.add(new VarInsnNode(Opcodes.ALOAD, 0));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, name, "k", "[Ljava/lang/Object;"));
        AsmUtil.pushInt(code, RegisterVmRuntime.payloadHash(
                program.code.stream().mapToInt(Integer::intValue).toArray(),
                program.constants.toArray(new Object[program.constants.size()])));
        code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, runtime, "run", RUNTIME_DESC, false));
        code.add(new InsnNode(Opcodes.ARETURN));
        run.maxStack = 4;
        run.maxLocals = 1;
        node.methods.add(run);
        context.classes().addGenerated(node);
        return name;
    }

    private void rewrite(MethodNode method, String holder, int maxLocals) {
        InsnList out = new InsnList();
        int slot = 0;
        AsmUtil.pushInt(out, Math.max(1, maxLocals));
        out.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
        out.add(new VarInsnNode(Opcodes.ASTORE, maxLocals));
        for (Type argument : Type.getArgumentTypes(method.desc)) {
            out.add(new VarInsnNode(Opcodes.ALOAD, maxLocals));
            AsmUtil.pushInt(out, slot);
            out.add(new VarInsnNode(AsmUtil.loadOpcode(argument), slot));
            box(out, argument);
            out.add(new InsnNode(Opcodes.AASTORE));
            slot += argument.getSize();
        }
        out.add(new VarInsnNode(Opcodes.ALOAD, maxLocals));
        out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, holder, "run", RUN_DESC, false));
        Type returns = Type.getReturnType(method.desc);
        if (returns.getSort() == Type.VOID) {
            out.add(new InsnNode(Opcodes.POP));
            out.add(new InsnNode(Opcodes.RETURN));
        } else if (returns.getSort() == Type.INT) {
            out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Integer", "intValue", "()I", false));
            out.add(new InsnNode(Opcodes.IRETURN));
        } else {
            throw new IllegalStateException("register-vm return");
        }
        method.instructions = out;
        method.maxLocals = maxLocals + 1;
        method.maxStack = Math.max(4, slot + 2);
        method.tryCatchBlocks.clear();
    }

    private static void box(InsnList code, Type type) {
        switch (type.getSort()) {
            case Type.INT:
            case Type.BOOLEAN:
            case Type.BYTE:
            case Type.CHAR:
            case Type.SHORT:
                code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf",
                        "(I)Ljava/lang/Integer;", false));
                break;
            default:
                break;
        }
    }

    private Program compile(MethodNode method, boolean decoys) {
        Program program = new Program(method.maxLocals);
        if (decoys) {
            int junk = program.temp();
            program.emit(RegisterVmRuntime.JUNK, junk);
            int jump = program.emit(RegisterVmRuntime.JNZ, junk, -1);
            program.emit(RegisterVmRuntime.HONEY_PRINT);
            program.emit(RegisterVmRuntime.HALT);
            program.code.set(jump + 2, Integer.valueOf(program.code.size()));
            int junk2 = program.temp();
            program.emit(RegisterVmRuntime.JUNK2, junk2);
            int jump2 = program.emit(RegisterVmRuntime.JNZ, junk2, -1);
            program.emit(RegisterVmRuntime.HONEY_LOOP);
            program.emit(RegisterVmRuntime.HALT);
            program.code.set(jump2 + 2, Integer.valueOf(program.code.size()));
        }
        Map<LabelNode, Integer> labels = new HashMap<LabelNode, Integer>();
        List<int[]> patches = new ArrayList<int[]>();
        List<Value> stack = new ArrayList<Value>();
        boolean out = false;
        Integer pendingString = null;
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof LabelNode) {
                labels.put((LabelNode) insn, Integer.valueOf(program.code.size()));
                continue;
            }
            int opcode = insn.getOpcode();
            if (opcode < 0) continue;
            switch (opcode) {
                case Opcodes.ICONST_M1: case Opcodes.ICONST_0: case Opcodes.ICONST_1:
                case Opcodes.ICONST_2: case Opcodes.ICONST_3: case Opcodes.ICONST_4:
                case Opcodes.ICONST_5: {
                    int reg = program.temp();
                    program.emit(RegisterVmRuntime.MOVI, reg, opcode - Opcodes.ICONST_0);
                    pushInt(stack, reg);
                    break;
                }
                case Opcodes.BIPUSH: case Opcodes.SIPUSH: {
                    int reg = program.temp();
                    program.emit(RegisterVmRuntime.MOVI, reg, ((IntInsnNode) insn).operand);
                    pushInt(stack, reg);
                    break;
                }
                case Opcodes.LDC: {
                    Object value = ((LdcInsnNode) insn).cst;
                    if (value instanceof Integer) {
                        int reg = program.temp();
                        program.emit(RegisterVmRuntime.MOVI, reg, ((Integer) value).intValue());
                        pushInt(stack, reg);
                    } else if (value instanceof String) {
                        pendingString = Integer.valueOf(program.constant(value));
                    } else {
                        return null;
                    }
                    break;
                }
                case Opcodes.ILOAD: {
                    int var = ((VarInsnNode) insn).var;
                    if (var < 0 || var >= program.maxLocals) return null;
                    pushInt(stack, var);
                    break;
                }
                case Opcodes.ISTORE: {
                    Value value = popInt(stack);
                    if (value == null) return null;
                    program.emit(RegisterVmRuntime.MOV, ((VarInsnNode) insn).var, value.reg);
                    break;
                }
                case Opcodes.ALOAD: {
                    int var = ((VarInsnNode) insn).var;
                    if (var < 0 || var >= program.maxLocals) return null;
                    int ref = program.tempRef();
                    program.emit(RegisterVmRuntime.LOAD_REF, ref, var);
                    pushRef(stack, ref);
                    break;
                }
                case Opcodes.ASTORE: {
                    Value value = popRef(stack);
                    if (value == null) return null;
                    program.emit(RegisterVmRuntime.STORE_REF, ((VarInsnNode) insn).var, value.reg);
                    break;
                }
                case Opcodes.IINC: {
                    IincInsnNode inc = (IincInsnNode) insn;
                    if (inc.var < 0 || inc.var >= program.maxLocals) return null;
                    int temp = program.temp();
                    program.emit(RegisterVmRuntime.MOVI, temp, inc.incr);
                    program.emit(RegisterVmRuntime.ADD, inc.var, inc.var, temp);
                    break;
                }
                case Opcodes.IADD: case Opcodes.ISUB: case Opcodes.IMUL: {
                    Value b = popInt(stack);
                    Value a = popInt(stack);
                    if (a == null || b == null) return null;
                    int variant = program.code.size() % 3;
                    int op = opcode == Opcodes.IADD
                            ? (variant == 1 ? RegisterVmRuntime.ADD_V2
                            : variant == 2 ? RegisterVmRuntime.ADD_V3 : RegisterVmRuntime.ADD)
                            : opcode == Opcodes.ISUB
                            ? (variant == 1 ? RegisterVmRuntime.SUB_V2
                            : variant == 2 ? RegisterVmRuntime.SUB_V3 : RegisterVmRuntime.SUB)
                            : RegisterVmRuntime.MUL;
                    int dest = program.temp();
                    program.emit(op, dest, a.reg, b.reg);
                    pushInt(stack, dest);
                    break;
                }
                case Opcodes.DUP:
                    if (stack.isEmpty()) return null;
                    stack.add(stack.get(stack.size() - 1));
                    break;
                case Opcodes.POP:
                    if (!stack.isEmpty()) stack.remove(stack.size() - 1);
                    break;
                case Opcodes.NEWARRAY: {
                    IntInsnNode array = (IntInsnNode) insn;
                    if (array.operand != Opcodes.T_INT) return null;
                    Value length = popInt(stack);
                    if (length == null) return null;
                    int ref = program.tempRef();
                    program.emit(RegisterVmRuntime.NEWARRAY, ref, length.reg);
                    pushRef(stack, ref);
                    break;
                }
                case Opcodes.IALOAD: {
                    Value index = popInt(stack);
                    Value array = popRef(stack);
                    if (array == null || index == null) return null;
                    int dest = program.temp();
                    program.emit(RegisterVmRuntime.IALOAD, dest, array.reg, index.reg);
                    pushInt(stack, dest);
                    break;
                }
                case Opcodes.IASTORE: {
                    Value value = popInt(stack);
                    Value index = popInt(stack);
                    Value array = popRef(stack);
                    if (array == null || index == null || value == null) return null;
                    program.emit(RegisterVmRuntime.IASTORE, array.reg, index.reg, value.reg);
                    break;
                }
                case Opcodes.ARRAYLENGTH: {
                    Value array = popRef(stack);
                    if (array == null) return null;
                    int dest = program.temp();
                    program.emit(RegisterVmRuntime.ARRAYLENGTH, dest, array.reg);
                    pushInt(stack, dest);
                    break;
                }
                case Opcodes.GETSTATIC:
                    FieldInsnNode field = (FieldInsnNode) insn;
                    if (!"java/lang/System".equals(field.owner) || !"out".equals(field.name)) return null;
                    out = true;
                    break;
                case Opcodes.INVOKEVIRTUAL: {
                    MethodInsnNode call = (MethodInsnNode) insn;
                    if (!out || !"java/io/PrintStream".equals(call.owner)) return null;
                    if ("(Ljava/lang/String;)V".equals(call.desc) && pendingString != null) {
                        program.emit(RegisterVmRuntime.PRINT_STR, pendingString.intValue());
                        pendingString = null;
                    } else if ("(I)V".equals(call.desc)) {
                        Value value = popInt(stack);
                        if (value == null) return null;
                        program.emit(RegisterVmRuntime.PRINT_INT, value.reg);
                    } else {
                        return null;
                    }
                    out = false;
                    break;
                }
                case Opcodes.IF_ICMPEQ: case Opcodes.IF_ICMPNE: case Opcodes.IF_ICMPLT:
                case Opcodes.IF_ICMPGE: case Opcodes.IF_ICMPGT: case Opcodes.IF_ICMPLE: {
                    Value b = popInt(stack);
                    Value a = popInt(stack);
                    if (a == null || b == null) return null;
                    int cmp = opcode - Opcodes.IF_ICMPEQ;
                    program.emit(RegisterVmRuntime.IFCMP, cmp, a.reg, b.reg, -1);
                    patches.add(new int[] { program.code.size() - 1, 0 });
                    break;
                }
                case Opcodes.IFEQ: case Opcodes.IFNE: case Opcodes.IFLT:
                case Opcodes.IFGE: case Opcodes.IFGT: case Opcodes.IFLE: {
                    Value a = popInt(stack);
                    if (a == null) return null;
                    int zero = program.temp();
                    program.emit(RegisterVmRuntime.MOVI, zero, 0);
                    int cmp = opcode - Opcodes.IFEQ;
                    program.emit(RegisterVmRuntime.IFCMP, cmp, a.reg, zero, -1);
                    patches.add(new int[] { program.code.size() - 1, 0 });
                    break;
                }
                case Opcodes.GOTO:
                    program.emit(RegisterVmRuntime.JMP, -1);
                    patches.add(new int[] { program.code.size() - 1, 0 });
                    break;
                case Opcodes.RETURN:
                    program.emit(RegisterVmRuntime.HALT);
                    break;
                case Opcodes.IRETURN: {
                    Value value = popInt(stack);
                    if (value == null) return null;
                    program.emit(RegisterVmRuntime.RET_INT, value.reg);
                    break;
                }
                default:
                    return null;
            }
        }
        if (decoys) {
            program.emit(RegisterVmRuntime.HONEY_PRINT);
            program.emit(RegisterVmRuntime.HONEY_LOOP);
            program.emit(RegisterVmRuntime.FAKE_XOR, program.temp(), program.temp(), program.temp());
            program.emit(RegisterVmRuntime.FAKE_ADD, program.temp(), program.temp(), program.temp());
            program.emit(RegisterVmRuntime.FAKE_SUB, program.temp(), program.temp(), program.temp());
            program.emit(RegisterVmRuntime.FAKE_PRINT);
            program.emit(RegisterVmRuntime.FAKE_LOOP);
            program.emit(RegisterVmRuntime.FAKE_HALT);
        }
        return patchProgram(program, method, labels, patches);
    }

    private Program patchProgram(Program program, MethodNode method,
                                 Map<LabelNode, Integer> labels, List<int[]> patches) {
        
        List<LabelNode> targets = new ArrayList<LabelNode>();
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            int opcode = insn.getOpcode();
            if (opcode >= Opcodes.IF_ICMPEQ && opcode <= Opcodes.IF_ICMPLE) {
                targets.add(((JumpInsnNode) insn).label);
            } else if (opcode >= Opcodes.IFEQ && opcode <= Opcodes.IFLE) {
                targets.add(((JumpInsnNode) insn).label);
            } else if (opcode == Opcodes.GOTO) {
                targets.add(((JumpInsnNode) insn).label);
            }
        }
        if (targets.size() != patches.size()) return null;
        for (int i = 0; i < patches.size(); i++) {
            Integer target = labels.get(targets.get(i));
            if (target == null) return null;
            program.code.set(patches.get(i)[0], target);
        }
        return program;
    }

    private static void push(Program program, List<Integer> stack, int reg) {
        stack.add(Integer.valueOf(reg));
    }

    private static final class Value {
        final int reg;
        final boolean ref;

        Value(int reg, boolean ref) {
            this.reg = reg;
            this.ref = ref;
        }
    }

    private static void pushInt(List<Value> stack, int reg) {
        stack.add(new Value(reg, false));
    }

    private static void pushRef(List<Value> stack, int reg) {
        stack.add(new Value(reg, true));
    }

    private static Value popInt(List<Value> stack) {
        if (stack.isEmpty()) return null;
        Value value = stack.remove(stack.size() - 1);
        return value.ref ? null : value;
    }

    private static Value popRef(List<Value> stack) {
        if (stack.isEmpty()) return null;
        Value value = stack.remove(stack.size() - 1);
        return value.ref ? value : null;
    }

    private static final class Program {
        final List<Integer> code = new ArrayList<Integer>();
        final List<Object> constants = new ArrayList<Object>();
        final int maxLocals;
        int temps;
        int refTemps;

        Program(int maxLocals) { this.maxLocals = Math.max(1, maxLocals); }

        int temp() {
            if (maxLocals + temps >= 64) throw new IllegalStateException("register-vm temp");
            return maxLocals + temps++;
        }

        int tempRef() {
            if (refTemps >= 64) throw new IllegalStateException("register-vm ref temp");
            return refTemps++;
        }

        int constant(Object value) {
            int index = constants.size();
            constants.add(value);
            return index;
        }

        int emit(int... values) {
            for (int value : values) code.add(Integer.valueOf(value));
            return code.size() - values.length;
        }
    }
}
