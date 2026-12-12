package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.pass.impl.LockSafety;
import io.umbra.core.pass.impl.flow.KeyRootMask;
import io.umbra.core.runtime.TemplateInjector;
import io.umbra.core.runtime.UmbraCantrip;
import io.umbra.core.runtime.vm2.UmbraVM2;
import io.umbra.core.runtime.vm2.Vm2Format;
import io.umbra.core.util.AsmUtil;
import io.umbra.core.util.Cipher;
import io.umbra.core.util.NameGenerator;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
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
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.Map;
import java.util.Random;
import io.umbra.core.util.RuntimeNames;

public final class VirtualizationPass implements Pass {

    private static final String ANNOTATION = "Lio/umbra/annotations/MethodVirtualization;";
    private static final int MAX_LOCALS = 4096;
    private static final int MAX_PAYLOAD_SLOTS = 4000;

    private static final String INDY_BRIDGE_PREFIX = "umbra$i";

    private static final String CONSTRUCTOR_BODY_PREFIX = "umbra$c";
    private static final String VM_DESC =
            "([I[Ljava/lang/Object;[Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/Object;";
    private static final String VM2_DESC =
            "([I[I[[I[Ljava/lang/Object;)Ljava/lang/Object;";
    private static final String VM2_HASH_DESC =
            "([I[I[[I[Ljava/lang/Object;I)Ljava/lang/Object;";

    private static final String VM2_LOCALS_DESC = "([Ljava/lang/Object;)Ljava/lang/Object;";

    private static final String VM2_DISPATCH_DESC = "(I[Ljava/lang/Object;)Ljava/lang/Object;";

    private static final String VM2_BOOTSTRAP_DESC =
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                    + "Ljava/lang/invoke/MethodType;I)Ljava/lang/invoke/CallSite;";

    private static final String VM2_ENTRY_TEMPLATE = "run";
    private static final String VM2_BOOTSTRAP_TEMPLATE = "bootstrap";

    private String decryptor;
    private String virtualMachine;
    private String vm2Engine;
    private String vm2EntryName;
    private String vm2BootstrapName;
    private final List<Vm2Engine> vm2Engines = new ArrayList<Vm2Engine>();
    private Vm2Chunk vm2MapHolder;
    private List<Vm2Dispatch> vm2Payloads = new ArrayList<Vm2Dispatch>();
    private boolean cantripEnabled;
    private int cantripLevel;
    private String cantripInterpreter;
    private int cantripPrograms;
    private long cantripValues;
    private long cantripChunks;

    @Override
    public String name() {
        return "stack-bytecode-vm";
    }

    @Override
    public int order() {

        return 68;
    }

    @Override
    public boolean enabled(PassContext context) {

        return context.config().methodVirtualization().enabled()
                || context.config().optionBool("vm2.enabled", false);
    }

    @Override
    public void run(PassContext context) {
        cantripEnabled = false;
        cantripLevel = 1;
        cantripInterpreter = null;
        cantripPrograms = 0;
        cantripValues = 0L;
        cantripChunks = 0L;
        boolean cantripRequested = context.config().optionBool("cantrip.enabled", false);
        if (cantripRequested) {
            if (!context.config().optionBool("vm2.enabled", false)) {
                context.log().warn("cantrip: requires vm2.enabled=true; ignoring");
            } else {
                cantripEnabled = true;
                cantripLevel = Math.max(1, Math.min(2,
                        context.config().optionInt("cantrip.level", 1)));
                context.log().info("cantrip: enabled (level %d) - VM2 payload chunks are "
                        + "reconstructed by a Cantrip dialect interpreter",
                        Integer.valueOf(cantripLevel));
            }
        }
        if (context.config().optionBool("vm2.enabled", false)) {
            runVm2(context);
        } else {
            runClassic(context);
        }
        if (cantripEnabled) {
            context.stats().add("cantrip.programs", cantripPrograms);
            context.stats().add("cantrip.chunks", (int) cantripChunks);
            context.stats().add("cantrip.values", (int) Math.min(Integer.MAX_VALUE, cantripValues));
            context.stats().add("cantrip.level", cantripLevel);
            context.log().info("cantrip: %d values reconstructed from %d chunks "
                    + "by %d Cantrip dialect programs",
                    Long.valueOf(cantripValues), Long.valueOf(cantripChunks),
                    Integer.valueOf(cantripPrograms));
        }
    }

    private void runClassic(PassContext context) {
        int maxInstructions = context.config().methodVirtualization().maxInstructions();
        int maxMethods = context.config().methodVirtualization().maxMethods();
        int methods = 0;
        int instructions = 0;
        int skipped = 0;

        List<ClassNode> snapshot = new ArrayList<ClassNode>(context.classes().classes().values());
        for (ClassNode node : snapshot) {
            if (context.classes().isGenerated(node.name) || context.classes().isFrozen(node.name)) {
                continue;
            }
                if (context.rules().skipBodyTransform(node.name)) {
                    continue;
                }
            if ("module-info".equals(node.name)) {
                continue;
            }
            if ((node.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0) {

                continue;
            }
            if (!context.rules().transformClass(node)) {
                continue;
            }
            Boolean classEnabled = AsmUtil.annotationBoolean(node.invisibleAnnotations, ANNOTATION, "enabled");
            if (classEnabled == null) {
                classEnabled = AsmUtil.annotationBoolean(node.visibleAnnotations, ANNOTATION, "enabled");
            }
            if (Boolean.FALSE.equals(classEnabled)) {
                continue;
            }

            int perClass = 0;
            for (MethodNode method : node.methods) {
                if (maxMethods > 0 && perClass >= maxMethods) {
                    break;
                }
                if (!eligible(context, node, method, maxInstructions)) {
                    continue;
                }
                try {
                    Payload payload = translate(node, method);
                    if (payload == null) {
                        skipped++;
                        continue;
                    }
                    if (payload.slots() > MAX_PAYLOAD_SLOTS) {
                        skipped++;
                        context.log().debug("virtualization skipped %s.%s: payload too large",
                                node.name, method.name);
                        continue;
                    }
                    if (virtualMachine == null) {
                        virtualMachine = context.runtime().ensureVirtualMachine(
                                context.classes(), context.config().seed());
                    }
                    Holder holder = createHolder(context, payload);
                    rewrite(node, method, payload, holder);
                    methods++;
                    perClass++;
                    instructions += payload.code.size();
                } catch (SkipMethod e) {
                    skipped++;
                    context.log().debug("virtualization skipped %s.%s: %s",
                            node.name, method.name, e.getMessage());
                } catch (RuntimeException e) {
                    skipped++;
                    context.log().debug("virtualization failed %s.%s: %s",
                            node.name, method.name, e.getMessage());
                }
            }
        }

        context.stats().add("virtualization.methods", methods);
        context.stats().add("virtualization.instructions", instructions);
        context.stats().add("virtualization.skipped", skipped);
        context.log().info("method-virtualization: virtualized %d methods (%d instructions), %d skipped",
                methods, instructions, skipped);
    }

    private static boolean eligible(PassContext context, ClassNode owner, MethodNode method, int max) {
        if (LockSafety.skip(context, method)) return false;
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
            return false;
        }
        if (method.name.startsWith("<")) {
            return false;
        }
        if (method.tryCatchBlocks != null && !method.tryCatchBlocks.isEmpty()) {
            return false;
        }
        if (method.instructions == null || method.instructions.size() < 3
                || method.instructions.size() > max) {
            return false;
        }
        if (method.maxLocals > MAX_LOCALS) {
            return false;
        }
        Boolean methodEnabled = AsmUtil.annotationBoolean(method.invisibleAnnotations, ANNOTATION, "enabled");
        if (methodEnabled == null) {
            methodEnabled = AsmUtil.annotationBoolean(method.visibleAnnotations, ANNOTATION, "enabled");
        }
        if (Boolean.FALSE.equals(methodEnabled)) {
            return false;
        }
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            int opcode = insn.getOpcode();
            if (opcode < 0) {
                continue;
            }
            if (insn instanceof InvokeDynamicInsnNode) {
                return false;
            }
            if (opcode == Opcodes.NEW || opcode == Opcodes.JSR || opcode == Opcodes.RET
                    || opcode == Opcodes.MONITORENTER || opcode == Opcodes.MONITOREXIT) {
                return false;
            }
            if (insn instanceof LdcInsnNode) {
                Object constant = ((LdcInsnNode) insn).cst;
                if (constant instanceof Handle || constant instanceof ConstantDynamic) {
                    return false;
                }
            }
            if (insn instanceof MethodInsnNode) {
                MethodInsnNode call = (MethodInsnNode) insn;
                if (call.getOpcode() == Opcodes.INVOKESPECIAL
                        && !"<init>".equals(call.name)
                        && !owner.name.equals(call.owner)) {

                    return false;
                }

                if (isCallerSensitive(call.owner, call.name)) {
                    return false;
                }
            }
        }
        return true;
    }

    private Payload translate(ClassNode owner, MethodNode method) {
        Map<LabelNode, Integer> labels = new IdentityHashMap<LabelNode, Integer>();
        int pc = 0;
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof LabelNode) {
                labels.put((LabelNode) insn, Integer.valueOf(pc));
                continue;
            }
            int opcode = insn.getOpcode();
            if (opcode < 0) {
                continue;
            }
            pc += length(insn);
        }

        Payload payload = new Payload();
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            int opcode = insn.getOpcode();
            if (opcode < 0) {
                continue;
            }
            if (insn instanceof LdcInsnNode) {
                payload.code.add(Opcodes.LDC);
                payload.code.add(payload.constant(((LdcInsnNode) insn).cst));
            } else if (insn instanceof IntInsnNode) {
                IntInsnNode value = (IntInsnNode) insn;
                if (opcode == Opcodes.BIPUSH || opcode == Opcodes.SIPUSH) {
                    payload.code.add(Opcodes.LDC);
                    payload.code.add(payload.constant(Integer.valueOf(value.operand)));
                } else if (opcode == Opcodes.NEWARRAY) {
                    payload.code.add(opcode);
                    payload.code.add(value.operand);
                } else {
                    throw new SkipMethod("unsupported integer instruction " + opcode);
                }
            } else if (insn instanceof VarInsnNode) {
                payload.code.add(opcode);
                payload.code.add(((VarInsnNode) insn).var);
            } else if (insn instanceof IincInsnNode) {
                IincInsnNode iinc = (IincInsnNode) insn;
                payload.code.add(Opcodes.IINC);
                payload.code.add(iinc.var);
                payload.code.add(iinc.incr);
            } else if (insn instanceof FieldInsnNode) {
                FieldInsnNode field = (FieldInsnNode) insn;
                payload.code.add(opcode);
                payload.code.add(payload.ref("F|" + field.owner + "|" + field.name + "|" + field.desc));
            } else if (insn instanceof MethodInsnNode) {
                MethodInsnNode call = (MethodInsnNode) insn;
                payload.code.add(opcode);
                payload.code.add(payload.ref("M|" + call.owner + "|" + call.name + "|" + call.desc));
            } else if (insn instanceof TypeInsnNode) {
                if (opcode == Opcodes.NEW) {
                    throw new SkipMethod("NEW");
                }
                payload.code.add(opcode);
                payload.code.add(payload.ref("T|" + ((TypeInsnNode) insn).desc));
            } else if (insn instanceof JumpInsnNode) {
                payload.code.add(opcode);
                payload.code.add(label(labels, ((JumpInsnNode) insn).label));
            } else if (insn instanceof TableSwitchInsnNode) {
                TableSwitchInsnNode table = (TableSwitchInsnNode) insn;
                payload.code.add(Opcodes.TABLESWITCH);
                payload.code.add(label(labels, table.dflt));
                payload.code.add(table.min);
                payload.code.add(table.max);
                for (LabelNode target : table.labels) {
                    payload.code.add(label(labels, target));
                }
            } else if (insn instanceof LookupSwitchInsnNode) {
                LookupSwitchInsnNode lookup = (LookupSwitchInsnNode) insn;
                payload.code.add(Opcodes.LOOKUPSWITCH);
                payload.code.add(label(labels, lookup.dflt));
                payload.code.add(lookup.keys.size());
                for (int i = 0; i < lookup.keys.size(); i++) {
                    payload.code.add(((Integer) lookup.keys.get(i)).intValue());
                    payload.code.add(label(labels, lookup.labels.get(i)));
                }
            } else if (insn instanceof MultiANewArrayInsnNode) {
                MultiANewArrayInsnNode multi = (MultiANewArrayInsnNode) insn;
                payload.code.add(Opcodes.MULTIANEWARRAY);
                payload.code.add(payload.ref("T|" + multi.desc));
                payload.code.add(multi.dims);
            } else if (insn instanceof InsnNode) {
                if (opcode == Opcodes.NEW || opcode == Opcodes.MONITORENTER
                        || opcode == Opcodes.MONITOREXIT) {
                    throw new SkipMethod("unsupported instruction " + opcode);
                }
                payload.code.add(opcode);
            } else {
                throw new SkipMethod("unsupported instruction " + insn.getClass().getSimpleName());
            }
        }
        payload.finish();
        return payload;
    }

    private static int length(AbstractInsnNode insn) {
        int opcode = insn.getOpcode();
        if (insn instanceof TableSwitchInsnNode) {
            TableSwitchInsnNode table = (TableSwitchInsnNode) insn;
            return 4 + table.labels.size();
        }
        if (insn instanceof LookupSwitchInsnNode) {
            return 3 + 2 * ((LookupSwitchInsnNode) insn).labels.size();
        }
        if (insn instanceof MultiANewArrayInsnNode) {
            return 3;
        }
        if (insn instanceof IincInsnNode) {
            return 3;
        }
        if (insn instanceof LdcInsnNode || insn instanceof IntInsnNode
                || insn instanceof VarInsnNode || insn instanceof JumpInsnNode
                || insn instanceof FieldInsnNode || insn instanceof MethodInsnNode
                || insn instanceof TypeInsnNode) {
            return 2;
        }
        if (insn instanceof LabelNode) {
            return 0;
        }
        if (opcode < 0) {
            return 0;
        }
        return 1;
    }

    private static int label(Map<LabelNode, Integer> labels, LabelNode label) {
        Integer pc = labels.get(label);
        if (pc == null) {
            throw new SkipMethod("unresolved label");
        }
        return pc.intValue();
    }

    private Holder createHolder(PassContext context, Payload payload) {
        String name;
        do {
            name = RuntimeNames.path("V") + Long.toHexString(context.random().nextLong());
        } while (context.classes().getClass(name) != null);

        NameGenerator names = new NameGenerator(context.random(), "");
        Holder holder = new Holder(name, names.random(5), names.random(5), names.random(5),
                names.random(5), names.random(5), names.random(5));
        Shield shield = null;
        if (context.config().antiLlm().enabled()
                && context.config().antiLlm().shieldVirtualization()) {
            shield = createShield(context);
        }

        ClassNode node = new ClassNode();
        node.version = Opcodes.V1_8;
        node.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER | Opcodes.ACC_SYNTHETIC;
        node.name = name;
        node.superName = "java/lang/Object";
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL
                | Opcodes.ACC_SYNTHETIC, holder.codeField, "[I", null, null));
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL
                | Opcodes.ACC_SYNTHETIC, holder.constantField, "[Ljava/lang/Object;", null, null));
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL
                | Opcodes.ACC_SYNTHETIC, holder.refField, "[Ljava/lang/String;", null, null));

        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        InsnList code = clinit.instructions;
        AsmUtil.pushInt(code, payload.code.size());
        code.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, name, holder.codeField, "[I"));
        AsmUtil.pushInt(code, payload.constants.size());
        code.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, name, holder.constantField, "[Ljava/lang/Object;"));
        AsmUtil.pushInt(code, payload.refs.length);
        code.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/String"));
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, name, holder.refField, "[Ljava/lang/String;"));

        for (int i = 0; i < payload.code.size(); i++) {
            code.add(new FieldInsnNode(Opcodes.GETSTATIC, name, holder.codeField, "[I"));
            AsmUtil.pushInt(code, i);
            int value = payload.code.get(i);
            if (shield != null) {
                value ^= shield.keys[i & (shield.keys.length - 1)];
            }
            AsmUtil.pushInt(code, value);
            code.add(new InsnNode(Opcodes.IASTORE));
        }
        for (int i = 0; i < payload.constants.size(); i++) {
            code.add(new FieldInsnNode(Opcodes.GETSTATIC, name, holder.constantField, "[Ljava/lang/Object;"));
            AsmUtil.pushInt(code, i);
            emitConstant(context, code, payload.constants.get(i));
            code.add(new InsnNode(Opcodes.AASTORE));
        }
        for (int i = 0; i < payload.refs.length; i++) {
            code.add(new FieldInsnNode(Opcodes.GETSTATIC, name, holder.refField, "[Ljava/lang/String;"));
            AsmUtil.pushInt(code, i);
            emitString(context, code, payload.refs[i]);
            code.add(new InsnNode(Opcodes.AASTORE));
        }
        if (shield != null) {
            emitDecryptLoop(code, name, holder.codeField, shield);
            clinit.maxLocals = Math.max(clinit.maxLocals, 1);
            context.stats().add("antiLlm.shieldedPayloads", 1);
        }
        code.add(new InsnNode(Opcodes.RETURN));

        clinit.maxStack = 6;
        node.methods.add(clinit);
        node.methods.add(holderAccessor(name, holder.codeField, holder.codeAccessor, "[I"));
        node.methods.add(holderAccessor(name, holder.constantField, holder.constantAccessor, "[Ljava/lang/Object;"));
        node.methods.add(holderAccessor(name, holder.refField, holder.refAccessor, "[Ljava/lang/String;"));

        context.classes().addGenerated(node);
        context.stats().add("virtualization.holders", 1);
        return holder;
    }

    private Shield createShield(PassContext context) {
        String holderName;
        do {
            holderName = RuntimeNames.path("K") + Long.toHexString(context.random().nextLong());
        } while (context.classes().getClass(holderName) != null);
        NameGenerator names = new NameGenerator(context.random(), "");
        String keyField = names.random(5);
        String keyAccessor = names.random(5);
        int length = 8;
        int seed = context.random().nextInt();
        int[] keys = new int[length];
        int state = seed;
        for (int i = 0; i < length; i++) {
            state = state * 1103515245 + 12345;
            keys[i] = state ^ (i * 0x9E3779B9);
        }

        ClassNode node = new ClassNode();
        node.version = Opcodes.V1_8;
        node.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER | Opcodes.ACC_SYNTHETIC;
        node.name = holderName;
        node.superName = "java/lang/Object";
        node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL
                | Opcodes.ACC_SYNTHETIC, keyField, "[I", null, null));

        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        InsnList code = clinit.instructions;
        AsmUtil.pushInt(code, length);
        code.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, holderName, keyField, "[I"));
        AsmUtil.pushInt(code, seed);
        code.add(new VarInsnNode(Opcodes.ISTORE, 0));
        AsmUtil.pushInt(code, 0);
        code.add(new VarInsnNode(Opcodes.ISTORE, 1));
        LabelNode loop = new LabelNode();
        LabelNode end = new LabelNode();
        code.add(loop);
        code.add(new VarInsnNode(Opcodes.ILOAD, 1));
        AsmUtil.pushInt(code, length);
        code.add(new JumpInsnNode(Opcodes.IF_ICMPGE, end));
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        AsmUtil.pushInt(code, 1103515245);
        code.add(new InsnNode(Opcodes.IMUL));
        AsmUtil.pushInt(code, 12345);
        code.add(new InsnNode(Opcodes.IADD));
        code.add(new VarInsnNode(Opcodes.ISTORE, 0));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, holderName, keyField, "[I"));
        code.add(new VarInsnNode(Opcodes.ILOAD, 1));
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        code.add(new VarInsnNode(Opcodes.ILOAD, 1));
        AsmUtil.pushInt(code, 0x9E3779B9);
        code.add(new InsnNode(Opcodes.IMUL));
        code.add(new InsnNode(Opcodes.IXOR));
        code.add(new InsnNode(Opcodes.IASTORE));
        code.add(new IincInsnNode(1, 1));
        code.add(new JumpInsnNode(Opcodes.GOTO, loop));
        code.add(end);
        code.add(new InsnNode(Opcodes.RETURN));
        clinit.maxLocals = 2;

        clinit.maxStack = 5;
        node.methods.add(clinit);
        node.methods.add(holderAccessor(holderName, keyField, keyAccessor, "[I"));

        context.classes().addGenerated(node);
        context.stats().add("antiLlm.keyHolders", 1);
        return new Shield(holderName, keyField, keyAccessor, keys);
    }

    private static void emitDecryptLoop(InsnList code, String holderName, String codeField, Shield shield) {
        AsmUtil.pushInt(code, 0);
        code.add(new VarInsnNode(Opcodes.ISTORE, 0));
        LabelNode loop = new LabelNode();
        LabelNode end = new LabelNode();
        code.add(loop);
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, holderName, codeField, "[I"));
        code.add(new InsnNode(Opcodes.ARRAYLENGTH));
        code.add(new JumpInsnNode(Opcodes.IF_ICMPGE, end));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, holderName, codeField, "[I"));
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, holderName, codeField, "[I"));
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        code.add(new InsnNode(Opcodes.IALOAD));
        code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, shield.holderName, shield.keyAccessor, "()[I", false));
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        AsmUtil.pushInt(code, shield.keys.length - 1);
        code.add(new InsnNode(Opcodes.IAND));
        code.add(new InsnNode(Opcodes.IALOAD));
        code.add(new InsnNode(Opcodes.IXOR));
        code.add(new InsnNode(Opcodes.IASTORE));
        code.add(new IincInsnNode(0, 1));
        code.add(new JumpInsnNode(Opcodes.GOTO, loop));
        code.add(end);
    }

    private void emitConstant(PassContext context, InsnList code, Object value) {
        if (value instanceof String) {
            emitString(context, code, (String) value);
        } else if (value instanceof Integer) {
            AsmUtil.pushInt(code, ((Integer) value).intValue());
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf",
                    "(I)Ljava/lang/Integer;", false));
        } else if (value instanceof Long) {
            code.add(new LdcInsnNode(value));
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf",
                    "(J)Ljava/lang/Long;", false));
        } else if (value instanceof Float) {
            code.add(new LdcInsnNode(value));
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf",
                    "(F)Ljava/lang/Float;", false));
        } else if (value instanceof Double) {
            code.add(new LdcInsnNode(value));
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf",
                    "(D)Ljava/lang/Double;", false));
        } else if (value instanceof Type) {

            AsmUtil.pushInt(code, 2);
            code.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/String"));
            code.add(new InsnNode(Opcodes.DUP));
            AsmUtil.pushInt(code, 0);
            code.add(new LdcInsnNode("C"));
            code.add(new InsnNode(Opcodes.AASTORE));
            code.add(new InsnNode(Opcodes.DUP));
            AsmUtil.pushInt(code, 1);
            code.add(new LdcInsnNode(((Type) value).getDescriptor()));
            code.add(new InsnNode(Opcodes.AASTORE));
        } else {
            code.add(new LdcInsnNode(value));
        }
    }

    private void emitString(PassContext context, InsnList code, String value) {
        if (!context.config().stringEncryption().enabled()
                || value.length() < context.config().stringEncryption().minLength()) {
            code.add(new LdcInsnNode(value));
            return;
        }
        if (decryptor == null) {
            decryptor = context.runtime().ensureStringDecryptor(
                    context.classes(), context.config().seed());
        }
        long key = context.random().nextLong();
        if (key == 0L) {
            key = 0x5A17L;
        }
        code.add(new LdcInsnNode(Cipher.encrypt(value, key)));
        code.add(new LdcInsnNode(Long.valueOf(key)));
        code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, decryptor, "d",
                "(Ljava/lang/String;J)Ljava/lang/String;", false));
    }

    private void rewrite(ClassNode owner, MethodNode method, Payload payload, Holder holder) {

        int localsSlot = Math.max(1, Math.max(method.maxLocals, argumentSlots(method)));
        int resultSlot = localsSlot + 1;
        InsnList out = new InsnList();
        AsmUtil.pushInt(out, localsSlot);
        out.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
        out.add(new VarInsnNode(Opcodes.ASTORE, localsSlot));

        boolean isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
        if (!isStatic) {
            out.add(new VarInsnNode(Opcodes.ALOAD, localsSlot));
            AsmUtil.pushInt(out, 0);
            out.add(new VarInsnNode(Opcodes.ALOAD, 0));
            out.add(new InsnNode(Opcodes.AASTORE));
        }
        int slot = isStatic ? 0 : 1;
        for (Type argument : Type.getArgumentTypes(method.desc)) {
            out.add(new VarInsnNode(Opcodes.ALOAD, localsSlot));
            AsmUtil.pushInt(out, slot);
            out.add(new VarInsnNode(AsmUtil.loadOpcode(argument), slot));
            box(out, argument);
            out.add(new InsnNode(Opcodes.AASTORE));
            slot += argument.getSize();
        }

        out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, holder.name, holder.codeAccessor, "()[I", false));
        out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, holder.name, holder.constantAccessor,
                "()[Ljava/lang/Object;", false));
        out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, holder.name, holder.refAccessor,
                "()[Ljava/lang/String;", false));
        out.add(new VarInsnNode(Opcodes.ALOAD, localsSlot));
        out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, virtualMachine, "run", VM_DESC, false));
        out.add(new VarInsnNode(Opcodes.ASTORE, resultSlot));

        Type returns = Type.getReturnType(method.desc);
        if (returns.getSort() == Type.VOID) {
            out.add(new InsnNode(Opcodes.RETURN));
        } else {
            out.add(new VarInsnNode(Opcodes.ALOAD, resultSlot));
            switch (returns.getSort()) {
                case Type.BOOLEAN: {

                    LabelNode numberPath = new LabelNode();
                    out.add(new InsnNode(Opcodes.DUP));
                    out.add(new TypeInsnNode(Opcodes.INSTANCEOF, "java/lang/Boolean"));
                    out.add(new JumpInsnNode(Opcodes.IFEQ, numberPath));
                    out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Boolean"));
                    out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Boolean",
                            "booleanValue", "()Z", false));
                    out.add(new InsnNode(Opcodes.IRETURN));
                    out.add(numberPath);
                    out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                    out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                            "intValue", "()I", false));
                    out.add(new InsnNode(Opcodes.IRETURN));
                    break;
                }
                case Type.BYTE:
                case Type.CHAR:
                case Type.SHORT:
                case Type.INT:
                    out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                    out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                            "intValue", "()I", false));
                    out.add(new InsnNode(Opcodes.IRETURN));
                    break;
                case Type.LONG:
                    out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                    out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                            "longValue", "()J", false));
                    out.add(new InsnNode(Opcodes.LRETURN));
                    break;
                case Type.FLOAT:
                    out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                    out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                            "floatValue", "()F", false));
                    out.add(new InsnNode(Opcodes.FRETURN));
                    break;
                case Type.DOUBLE:
                    out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                    out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                            "doubleValue", "()D", false));
                    out.add(new InsnNode(Opcodes.DRETURN));
                    break;
                default:
                    out.add(new TypeInsnNode(Opcodes.CHECKCAST,
                            returns.getSort() == Type.ARRAY ? returns.getDescriptor() : returns.getInternalName()));
                    out.add(new InsnNode(Opcodes.ARETURN));
                    break;
            }
        }

        method.instructions = out;
        method.maxLocals = localsSlot + 2;

        method.maxStack = 4;
        method.tryCatchBlocks = new ArrayList<org.objectweb.asm.tree.TryCatchBlockNode>();
        method.localVariables = null;
        method.visibleLocalVariableAnnotations = null;
        method.invisibleLocalVariableAnnotations = null;
    }

    private static int argumentSlots(MethodNode method) {
        int slots = (method.access & Opcodes.ACC_STATIC) == 0 ? 1 : 0;
        for (Type argument : Type.getArgumentTypes(method.desc)) {
            slots += argument.getSize();
        }
        return slots;
    }

    private static void box(InsnList out, Type type) {
        switch (type.getSort()) {
                case Type.BOOLEAN:

                    out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf",
                            "(I)Ljava/lang/Integer;", false));
                    break;
            case Type.BYTE:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Byte", "valueOf",
                        "(B)Ljava/lang/Byte;", false));
                break;
            case Type.CHAR:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Character", "valueOf",
                        "(C)Ljava/lang/Character;", false));
                break;
            case Type.SHORT:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Short", "valueOf",
                        "(S)Ljava/lang/Short;", false));
                break;
            case Type.INT:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf",
                        "(I)Ljava/lang/Integer;", false));
                break;
            case Type.LONG:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf",
                        "(J)Ljava/lang/Long;", false));
                break;
            case Type.FLOAT:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf",
                        "(F)Ljava/lang/Float;", false));
                break;
            case Type.DOUBLE:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf",
                        "(D)Ljava/lang/Double;", false));
                break;
            default:
                break;
        }
    }

    private void runVm2(PassContext context) {
        vm2Engine = null;
        vm2EntryName = null;
        vm2BootstrapName = null;
        vm2Engines.clear();
        vm2MapHolder = null;
        vm2Payloads = new ArrayList<Vm2Dispatch>();
        int maxMethods = context.config().methodVirtualization().maxMethods();
        int typedMax = context.config().methodVirtualization().maxInstructions();
        Vm2Counters counters = new Vm2Counters();
        counters.encrypt = context.config().optionBool("vm2.encryptPayload", true);
        counters.opcodeMap = context.config().optionBool("vm2.opcodeMap", true);
        counters.trys = context.config().optionBool("vm2.trys", true);
        counters.news = context.config().optionBool("vm2.news", false);
        counters.indy = context.config().optionBool("vm2.indy", true);
        counters.fusion = context.config().optionBool("vm2.fusion", true);
        counters.constructors = context.config().optionBool("vm2.constructors", false);
        counters.nested = counters.encrypt
                && context.config().optionBool("vm2.nested", true);

        counters.keyedPerm = counters.opcodeMap
                && context.config().optionBool("vm2.perPayloadOpcodes", true);
        counters.callShadow = context.config().optionBool("vm2.callShadow", true);
        counters.callShadowAll = context.config().optionBool("vm2.callShadowAll", false);
        counters.forwarderQuota = Math.max(0,
                context.config().optionInt("vm2.forwarderQuota", 0));
        counters.smallPayloadInts = Math.max(0,
                context.config().optionInt("vm2.smallPayloadInts", 512));
        counters.semanticCodes = context.config().optionBool("vm2.semanticCodes", true);
        counters.localCallIds = context.config().optionBool("vm2.localCallIds", true);
        counters.maxInstructions = Math.max(16,
                context.config().optionInt("vm2.maxInstructions", Math.max(4000, typedMax)));
        counters.holderCount = context.config().optionInt("vm2.holders", 2);
        if (counters.holderCount < 1) {
            counters.holderCount = 1;
        }
        if (counters.holderCount > 8) {
            counters.holderCount = 8;
        }
        counters.flags = 0;
        if (counters.encrypt) {
            counters.flags |= Vm2Format.FLAG_ENCRYPT;
        }
        if (counters.nested) {
            counters.flags |= Vm2Format.FLAG_NESTED;
        }
        if (counters.opcodeMap) {
            counters.flags |= Vm2Format.FLAG_OPCODES;
        }
        if (counters.trys) {
            counters.flags |= Vm2Format.FLAG_TRYS;
        }
        if (counters.keyedPerm) {
            counters.flags |= Vm2Format.FLAG_KEYED_PERM;
        }
        if (counters.semanticCodes) {
            counters.flags |= Vm2Format.FLAG_SEMANTIC;
        }

        String isaDomain = context.config().option("vm2.isaDomain",
                context.config().preset() == null ? "default" : context.config().preset());
        Random isaRandom = new Random(context.random().nextLong()
                ^ (((long) isaDomain.hashCode()) << 32) ^ 0x9E3779B97F4A7C15L);
        int[] sharedEncodedByReal = counters.opcodeMap && !counters.keyedPerm
                ? Vm2Format.opcodePermutation(isaRandom) : null;
        int[] mapValues = sharedEncodedByReal == null
                ? null : Vm2Format.decoderTable(sharedEncodedByReal);
        FusionPlan fusion = counters.fusion ? FusionPlan.create(context) : null;

        List<ClassNode> snapshot = new ArrayList<ClassNode>(context.classes().classes().values());
        for (ClassNode node : snapshot) {
            if (context.classes().isGenerated(node.name) || context.classes().isFrozen(node.name)) {
                continue;
            }
            if (context.rules().skipBodyTransform(node.name)) {
                continue;
            }
            if ("module-info".equals(node.name)) {
                continue;
            }
            if ((node.access & Opcodes.ACC_ANNOTATION) != 0) {
                continue;
            }
            if (!context.rules().transformClass(node)) {
                continue;
            }
            Boolean classEnabled = AsmUtil.annotationBoolean(node.invisibleAnnotations, ANNOTATION, "enabled");
            if (classEnabled == null) {
                classEnabled = AsmUtil.annotationBoolean(node.visibleAnnotations, ANNOTATION, "enabled");
            }
            if (Boolean.FALSE.equals(classEnabled)) {
                continue;
            }
            List<MethodNode> snapshotMethods = new ArrayList<MethodNode>(node.methods);
            List<MethodNode> constructorBodies = new ArrayList<MethodNode>();
            int perClass = 0;
            int forwarders = 0;

            for (MethodNode method : rankVm2Candidates(snapshotMethods)) {
                boolean forwarder = isPureForwarder(method);

                boolean overQuota = maxMethods > 0 && perClass >= maxMethods;
                if (overQuota) {
                    if (!forwarder) {
                        break;
                    }
                    if (counters.forwarderQuota <= 0
                            || forwarders >= counters.forwarderQuota) {
                        counters.forwardersSkipped++;
                        continue;
                    }
                }
                if (isIndyBridge(method) || isConstructorBody(method)) {
                    continue;
                }
                if ("<init>".equals(method.name)) {
                    if (counters.constructors) {
                        try {
                            MethodNode body = extractConstructorBody(context, node, method);
                            if (body != null) {
                                counters.constructorsExtracted++;
                                constructorBodies.add(body);
                            }
                        } catch (RuntimeException e) {
                            context.log().debug("vm2 constructor extraction failed %s.%s: %s",
                                    node.name, method.name, e);
                        }
                    }
                    continue;
                }
                if (!eligibleVm2(context, node, method, counters)) {
                    continue;
                }
                if (virtualizeVm2(context, node, method, counters, sharedEncodedByReal,
                        mapValues, fusion, forwarder)) {
                    perClass++;
                    if (forwarder) {
                        forwarders++;
                    }
                }
            }
            for (MethodNode body : constructorBodies) {
                if (maxMethods > 0 && perClass >= maxMethods) {
                    break;
                }
                if (virtualizeVm2(context, node, body, counters, sharedEncodedByReal,
                        mapValues, fusion, false)) {
                    perClass++;
                    counters.constructorBodies++;
                }
            }
        }

        if (vm2Engine != null && !vm2Payloads.isEmpty()) {
            addVm2Dispatchers(context);
        }

        context.stats().add("virtualization.methods", counters.methods);
        context.stats().add("virtualization.instructions", counters.instructions);
        context.stats().add("virtualization.skipped", counters.skipped);
        context.stats().add("virtualization.vm2.payloads", counters.methods);
        context.stats().text("vm2.isaDomain", isaDomain);
        context.stats().add("virtualization.vm2.encryptedPayloads", counters.encrypt ? counters.methods : 0);
        context.stats().add("virtualization.vm2.nestedPayloads", counters.nestedPayloads);
        context.stats().add("virtualization.vm2.handlers", counters.handlers);
        context.stats().add("virtualization.vm2.blocks", counters.chunks);
        context.stats().add("virtualization.vm2.indyBridges", counters.indyBridges);
        context.stats().add("virtualization.vm2.constructorsExtracted", counters.constructorsExtracted);
        context.stats().add("virtualization.vm2.constructorBodies", counters.constructorBodies);
        context.stats().add("virtualization.vm2.fusion", counters.fusion ? 1 : 0);
        context.stats().add("virtualization.vm2.fused", counters.fused);
        context.stats().add("virtualization.vm2.format", Vm2Format.ROLLING_FORMAT);
        context.stats().add("virtualization.vm2.opcodeTables", mapValues == null ? 0 : 1);
        context.stats().add("virtualization.vm2.keyedPayloads", counters.keyedPayloads);
        int patterns = 0;
        for (int opcode = 0; opcode < counters.superUsed.length; opcode++) {
            if (counters.superUsed[opcode]) {
                patterns++;
            }
        }
        context.stats().add("virtualization.vm2.fusionFamilies",
                fusion == null ? 0 : fusion.enabledFamilies);
        context.stats().add("virtualization.vm2.fusionPatterns", patterns);
        context.stats().add("virtualization.vm2.semanticPayloads", counters.semanticPayloads);
        context.stats().add("virtualization.vm2.localIdCalls", counters.localIdCalls);
        context.stats().add("virtualization.vm2.callSites", counters.callSites);
        context.stats().add("virtualization.vm2.shadowedCalls", counters.shadowedCalls);
        context.stats().add("virtualization.vm2.forwarders", counters.forwarders);
        context.stats().add("virtualization.vm2.forwarders.constTarget",
                counters.forwarderConstTargets);
        context.stats().add("virtualization.vm2.forwarders.skipped", counters.forwardersSkipped);
        context.log().info("method-virtualization[vm2]: virtualized %d methods (%d instructions, "
                        + "%d handlers, %d indy bridges, %d constructor bodies, %d fused "
                        + "instructions), %d skipped",
                counters.methods, counters.instructions, counters.handlers, counters.indyBridges,
                counters.constructorBodies, counters.fused, counters.skipped);
        context.log().info("method-virtualization[vm2]: opcodes=%s (%d keyed payloads, %d shared "
                        + "tables), semantics=%d payloads, localIds=%d, fusion=%s (%d/%d families, "
                        + "%d patterns), calls=%d shadowed=%d, "
                        + "forwarders=%d (const target=%d, skipped=%d)",
                counters.keyedPerm ? "per-payload" : "shared", Integer.valueOf(counters.keyedPayloads),
                Integer.valueOf(mapValues == null ? 0 : 1),
                Integer.valueOf(counters.semanticPayloads), Integer.valueOf(counters.localIdCalls),
                fusion == null ? "off" : "random",
                Integer.valueOf(fusion == null ? 0 : fusion.enabledFamilies),
                Integer.valueOf(FAMILY_COUNT), Integer.valueOf(patterns),
                Integer.valueOf(counters.callSites), Integer.valueOf(counters.shadowedCalls),
                Integer.valueOf(counters.forwarders),
                Integer.valueOf(counters.forwarderConstTargets),
                Integer.valueOf(counters.forwardersSkipped));
    }

    private void prepareVm2Engine(PassContext context) {
        int variants = context.config().optionInt("vm2.variants", 1);
        if (variants < 1) variants = 1;
        if (variants > 5) variants = 5;
        for (int i = 0; i < variants; i++) {
            String name = TemplateInjector.inject(context.classes(), UmbraVM2.class,
                    RuntimeNames.path("V"), context.config().seed() + i * 0x9E3779B9L);
            ClassNode node = context.classes().getClass(name);
            NameGenerator names = new NameGenerator(context.random(), "");
            String entry = renameTemplate(node, VM2_ENTRY_TEMPLATE, VM2_DESC, names.random(6));
            renameTemplate(node, VM2_ENTRY_TEMPLATE, VM2_HASH_DESC, entry);
            for (MethodNode method : node.methods) {
                for (org.objectweb.asm.tree.AbstractInsnNode insn = method.instructions.getFirst();
                     insn != null; insn = insn.getNext()) {
                    if (insn instanceof MethodInsnNode) {
                        MethodInsnNode call = (MethodInsnNode) insn;
                        if (node.name.equals(call.owner) && "run".equals(call.name)
                                && (VM2_DESC.equals(call.desc) || VM2_HASH_DESC.equals(call.desc))) {
                            call.name = entry;
                        }
                    }
                }
            }
            String bootstrap = renameTemplate(node, VM2_BOOTSTRAP_TEMPLATE, VM2_BOOTSTRAP_DESC,
                    names.random(6));
            randomizeVm2Handlers(node, entry, bootstrap, context.random());
            vm2Engines.add(new Vm2Engine(name, entry, bootstrap));
            if (i == 0) {
                vm2EntryName = entry;
                vm2BootstrapName = bootstrap;
                vm2Engine = name;
            }
        }
    }

    private static void randomizeVm2Handlers(ClassNode node, String entry, String bootstrap, Random random) {
        Set<String> reserved = new HashSet<String>();
        reserved.add(entry);
        reserved.add(bootstrap);
        for (MethodNode method : node.methods) {
            if (reserved.contains(method.name)) continue;
            if ((method.access & (Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC)) == 0) continue;
            String oldName = method.name;
            String newName = "h" + Long.toHexString(random.nextLong());
            method.name = newName;
            for (MethodNode caller : node.methods) {
                for (org.objectweb.asm.tree.AbstractInsnNode insn = caller.instructions.getFirst();
                     insn != null; insn = insn.getNext()) {
                    if (insn instanceof MethodInsnNode) {
                        MethodInsnNode call = (MethodInsnNode) insn;
                        if (node.name.equals(call.owner) && oldName.equals(call.name)) {
                            call.name = newName;
                        }
                    }
                }
            }
        }
    }

    private static String renameTemplate(ClassNode node, String method, String desc,
                                         String replacement) {
        if (node != null) {
            for (MethodNode candidate : node.methods) {
                if (method.equals(candidate.name) && desc.equals(candidate.desc)) {
                    candidate.name = replacement;
                    return replacement;
                }
            }
        }
        throw new IllegalStateException("VM2 interpreter template is missing " + method + desc);
    }

    private void addVm2Dispatchers(PassContext context) {
        ClassNode node = context.classes().getClass(vm2Engine);
        if (node == null) {
            throw new IllegalStateException("VM2 interpreter class is missing");
        }
        int count = vm2Payloads.size();
        for (int i = 1; i < count; i++) {
            if (vm2Payloads.get(i).payloadId <= vm2Payloads.get(i - 1).payloadId) {
                throw new IllegalStateException("VM2 payload ids are not ascending");
            }
        }
        NameGenerator names = new NameGenerator(context.random(), "");
        int shardSize = Math.max(128, context.config().optionInt("vm2.dispatchShardSize", 1024));
        int shards = (count + shardSize - 1) / shardSize;
        if (shards <= 1) {
            node.methods.add(dispatchMethod(freeDispatchName(node, names), 0, count));
            return;
        }

        List<String> shardClasses = new ArrayList<String>(shards);
        List<String> shardEntries = new ArrayList<String>(shards);
        for (int shard = 0; shard < shards; shard++) {
            int from = shard * shardSize;
            int to = Math.min(count, from + shardSize);
            String className = randomRuntimeName(context, "V");
            String entryName = names.random(6);
            ClassNode shardNode = new ClassNode();
            shardNode.version = Opcodes.V1_8;
            shardNode.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER
                    | Opcodes.ACC_SYNTHETIC;
            shardNode.name = className;
            shardNode.superName = "java/lang/Object";
            shardNode.methods.add(dispatchMethod(entryName, from, to));
            context.classes().addGenerated(shardNode);
            shardClasses.add(className);
            shardEntries.add(entryName);
        }

        MethodNode entry = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC
                | Opcodes.ACC_SYNTHETIC, freeDispatchName(node, names), VM2_DISPATCH_DESC, null, null);
        InsnList code = entry.instructions;
        LabelNode unknown = new LabelNode();
        LabelNode[] labels = new LabelNode[shards];
        for (int i = 0; i < shards; i++) {
            labels[i] = new LabelNode();
        }
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        code.add(new InsnNode(Opcodes.ICONST_1));
        code.add(new InsnNode(Opcodes.ISUB));
        AsmUtil.pushInt(code, shardSize);
        code.add(new InsnNode(Opcodes.IDIV));
        code.add(new TableSwitchInsnNode(0, shards - 1, unknown, labels));
        for (int shard = 0; shard < shards; shard++) {
            code.add(labels[shard]);
            code.add(new VarInsnNode(Opcodes.ILOAD, 0));
            code.add(new VarInsnNode(Opcodes.ALOAD, 1));
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, shardClasses.get(shard),
                    shardEntries.get(shard), VM2_DISPATCH_DESC, false));
            code.add(new InsnNode(Opcodes.ARETURN));
        }
        code.add(unknown);
        emitDispatchFailure(code);
        entry.maxLocals = 2;
        entry.maxStack = 2;
        node.methods.add(entry);
        context.stats().add("virtualization.vm2.dispatchers", shards);
    }

    private MethodNode dispatchMethod(String name, int from, int to) {
        MethodNode method = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC
                | Opcodes.ACC_SYNTHETIC, name, VM2_DISPATCH_DESC, null, null);
        InsnList code = method.instructions;
        int count = to - from;
        int[] keys = new int[count];
        LabelNode[] labels = new LabelNode[count];
        for (int i = 0; i < count; i++) {
            keys[i] = vm2Payloads.get(from + i).payloadId;
            labels[i] = new LabelNode();
        }
        LabelNode unknown = new LabelNode();
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        code.add(new LookupSwitchInsnNode(unknown, keys, labels));
        for (int i = 0; i < count; i++) {
            Vm2Dispatch payload = vm2Payloads.get(from + i);
            code.add(labels[i]);
            code.add(new VarInsnNode(Opcodes.ALOAD, 1));
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, payload.holder,
                    payload.entryName, VM2_LOCALS_DESC, false));
            code.add(new InsnNode(Opcodes.ARETURN));
        }
        code.add(unknown);
        emitDispatchFailure(code);
        method.maxLocals = 2;
        method.maxStack = 2;
        return method;
    }

    private static void emitDispatchFailure(InsnList code) {
        code.add(new TypeInsnNode(Opcodes.NEW, "java/lang/IllegalStateException"));
        code.add(new InsnNode(Opcodes.DUP));
        code.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/IllegalStateException",
                "<init>", "()V", false));
        code.add(new InsnNode(Opcodes.ATHROW));
    }

    private static void maskVm2Branches(int[] code, int seed) {
        int[] stateOfPc = stateMap(code.length, seed);
        int i = 0;
        while (i < code.length) {
            int op = code[i++];
            int slots = Vm2Format.operandSlots(op, code, i);
            if ((op >= 153 && op <= 167) || op == 198 || op == 199) {
                if (i < code.length) code[i] = stateOfPc[code[i]];
            } else if (op >= Vm2Format.SUPER_IF_ICMPEQ_LL && op <= Vm2Format.SUPER_IF_ICMPLE_LL) {
                if (i + 2 < code.length) code[i + 2] = stateOfPc[code[i + 2]];
            } else if (op == 170) {
                int low = code[i + 1];
                int high = code[i + 2];
                code[i] = stateOfPc[code[i]];
                for (int t = 0; t <= high - low; t++) code[i + 3 + t] = stateOfPc[code[i + 3 + t]];
            } else if (op == 171) {
                int pairs = code[i + 1];
                code[i] = stateOfPc[code[i]];
                for (int t = 0; t < pairs; t++) code[i + 2 + 2 * t + 1] = stateOfPc[code[i + 2 + 2 * t + 1]];
            }
            if (slots <= 0) break;
            i += slots;
        }
    }

    private static void encodeVm2Handlers(int[] handlers, int length, int seed) {
        int[] stateOfPc = stateMap(length, seed);
        for (int h = 0; h + 3 < handlers.length; h += 4) {
            if (handlers[h] >= 0) handlers[h] = stateOfPc[handlers[h]];
            if (handlers[h + 1] >= 0) handlers[h + 1] = stateOfPc[handlers[h + 1]];
            if (handlers[h + 3] >= 0) handlers[h + 3] = stateOfPc[handlers[h + 3]];
        }
    }

    private static int[] stateMap(int length, int seed) {
        int[] stateOfPc = new int[length];
        for (int i = 0; i < length; i++) stateOfPc[i] = i;
        java.util.Random random = new java.util.Random(seed);
        for (int i = length - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            int value = stateOfPc[i];
            stateOfPc[i] = stateOfPc[j];
            stateOfPc[j] = value;
        }
        return stateOfPc;
    }

    private static String freeDispatchName(ClassNode node, NameGenerator names) {
        for (int attempt = 0; attempt < 512; attempt++) {
            String candidate = names.random(6);
            boolean taken = false;
            for (MethodNode method : node.methods) {
                if (candidate.equals(method.name) && VM2_DISPATCH_DESC.equals(method.desc)) {
                    taken = true;
                    break;
                }
            }
            if (!taken) {
                return candidate;
            }
        }
        throw new IllegalStateException("cannot allocate a VM2 dispatcher name");
    }

    private static String randomRuntimeName(PassContext context, String prefix) {
        String candidate;
        do {
            candidate = RuntimeNames.prefix() + prefix + Long.toHexString(context.random().nextLong());
        } while (context.classes().getClass(candidate) != null);
        return candidate;
    }

    private static final class Vm2Counters {
        boolean encrypt;
        boolean opcodeMap;
        boolean trys;
        boolean news;
        boolean indy;
        boolean fusion;
        boolean constructors;
        boolean nested;

        boolean keyedPerm;

        boolean callShadow;

        boolean callShadowAll;

        int forwarderQuota;

        boolean semanticCodes;

        boolean localCallIds;
        int semanticPayloads;
        int localIdCalls;

        int smallPayloadInts;
        int flags;
        int maxInstructions;
        int holderCount;
        int methods;
        int instructions;
        int skipped;
        int handlers;
        int chunks;
        int nestedPayloads;
        int indyBridges;
        int constructorsExtracted;
        int constructorBodies;
        int fused;
        int keyedPayloads;
        int sharedTables;
        int forwarders;
        int forwarderConstTargets;
        int forwardersSkipped;
        int callSites;
        int shadowedCalls;
        final boolean[] superUsed = new boolean[256];
    }

    private boolean virtualizeVm2(PassContext context, ClassNode node, MethodNode method,
                                  Vm2Counters counters, int[] sharedEncodedByReal, int[] mapValues,
                                  FusionPlan fusion, boolean forwarder) {
        try {
            Map<AbstractInsnNode, String> indyBridges = null;
            if (containsInvokeDynamic(method)) {
                if (!counters.indy) {
                    return false;
                }
                indyBridges = createIndyBridges(context, node, method, counters);
            }
            int payloadId = counters.methods + 1;

            long key = context.random().nextLong();
            if (key == 0L) {
                key = 0x51ED270B1F2A3C4DL;
            }
            int salt = context.random().nextInt();
            int[] meta = new int[] {
                    0, (int) key, (int) (key >>> 32), 0, 0, 0,
                    counters.flags | (payloadId << 16), salt
            };
            long stage1 = Vm2Format.metaKey(meta);
            meta[0] = Vm2Format.magicFor(meta);
            int[] encodedByReal = counters.keyedPerm
                    ? Vm2Format.keyedPermutation(stage1) : sharedEncodedByReal;
            boolean shadowCalls = counters.callShadow && (forwarder || counters.callShadowAll);
            Vm2Engine engine = vm2Engines.get(counters.methods % vm2Engines.size());
            Vm2Format.Program program = translateVm2(context, node, method, counters,
                    encodedByReal, indyBridges, fusion, shadowCalls);
            maskVm2Branches(program.code, meta[7]);
            encodeVm2Handlers(program.handlers, program.code.length, meta[7]);
            if (program.code.length > 200000) {
                counters.skipped++;
                context.log().debug("vm2 skipped %s.%s: payload too large", node.name, method.name);
                return false;
            }
            context.log().debug("vm2 #%d %s.%s: %s", payloadId, node.name, method.name,
                    Vm2Format.describe(program));
            if (vm2Engine == null) {
                prepareVm2Engine(context);
            }
            if (mapValues != null && vm2MapHolder == null) {
                vm2MapHolder = createVm2Chunk(context, mapValues, RuntimeNames.path("M"),
                        "virtualization.holders");
            }
            Vm2Format.Encoded encoded = Vm2Format.serialize(program, stage1);

            int requestedBlocks = encoded.payload.length < counters.smallPayloadInts
                    ? 1 : counters.holderCount;
            int payloadBlockCount = Vm2Format.blockCount(encoded.payload.length,
                    requestedBlocks);
            List<int[]> blocks = new ArrayList<int[]>();
            if (counters.nested) {
                int[] outer = Vm2Format.generateOuterProgram(context.random());
                long stage2 = Vm2Format.runOuterProgram(outer, stage1, salt,
                        encoded.payload.length, payloadBlockCount);
                if (stage2 == 0L) {
                    stage2 = stage1 ^ 0x5DEECE66DL;
                }
                Vm2Format.crypt(encoded.payload, stage2);
                int[] outerEncrypted = new int[outer.length];
                System.arraycopy(outer, 0, outerEncrypted, 0, outer.length);
                Vm2Format.crypt(outerEncrypted, stage1);
                blocks.add(outerEncrypted);
                counters.nestedPayloads++;
            } else if (counters.encrypt) {
                Vm2Format.crypt(encoded.payload, stage1);
            }
            blocks.addAll(Vm2Format.split(encoded.payload, payloadBlockCount));
            meta[3] = encoded.payload.length;
            meta[4] = payloadBlockCount;
            meta[5] = encoded.integrity;
            Vm2Holder holder = createVm2Holders(context, meta, blocks, mapValues != null, mapValues, engine);
            rewriteVm2(context, node, method, payloadId, engine);
            vm2Payloads.add(new Vm2Dispatch(payloadId, holder.name, holder.entryName));
            counters.methods++;
            counters.instructions += program.code.length;
            counters.handlers += program.handlers.length / 4;
            counters.chunks += blocks.size();
            if (counters.keyedPerm) {
                counters.keyedPayloads++;
            }
            if (counters.semanticCodes) {
                counters.semanticPayloads++;
            }
            if (forwarder) {
                counters.forwarders++;
                if (!shadowCalls) {
                    counters.forwarderConstTargets++;
                }
            }
            return true;
        } catch (SkipMethod e) {
            counters.skipped++;
            context.log().debug("vm2 skipped %s.%s: %s", node.name, method.name, e.getMessage());
            return false;
        } catch (RuntimeException e) {
            counters.skipped++;
            context.log().debug("vm2 failed %s.%s: %s", node.name, method.name, e);
            if (context.log().verbose()) {
                e.printStackTrace();
            }
            return false;
        }
    }

    private static boolean containsInvokeDynamic(MethodNode method) {
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof InvokeDynamicInsnNode) {
                return true;
            }
        }
        return false;
    }

    private static boolean isIndyBridge(MethodNode method) {
        return method.name.startsWith(INDY_BRIDGE_PREFIX);
    }

    private static boolean isConstructorBody(MethodNode method) {
        return method.name.startsWith(CONSTRUCTOR_BODY_PREFIX);
    }

    private static boolean isPureForwarder(MethodNode method) {
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE
                | Opcodes.ACC_SYNCHRONIZED)) != 0) {
            return false;
        }
        if (method.tryCatchBlocks != null && !method.tryCatchBlocks.isEmpty()) {
            return false;
        }
        if (method.instructions == null) {
            return false;
        }
        int real = 0;
        boolean call = false;
        boolean returned = false;
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            int opcode = insn.getOpcode();
            if (opcode < 0) {
                continue;
            }
            real++;
            if (returned) {
                return false;
            }
            if (insn instanceof VarInsnNode && opcode >= Opcodes.ILOAD && opcode <= Opcodes.ALOAD) {
                continue;
            }

            if (!call && (insn instanceof InvokeDynamicInsnNode
                    || (insn instanceof MethodInsnNode && opcode == Opcodes.INVOKESTATIC))) {
                call = true;
                continue;
            }
            if (opcode >= Opcodes.IRETURN && opcode <= Opcodes.RETURN) {
                returned = true;
                continue;
            }
            return false;
        }
        return call && returned && real >= 3;
    }

    private static List<MethodNode> rankVm2Candidates(List<MethodNode> methods) {
        List<MethodNode> ranked = new ArrayList<MethodNode>(methods);
        Collections.sort(ranked, new Comparator<MethodNode>() {
            @Override
            public int compare(MethodNode left, MethodNode right) {
                return score(right) - score(left);
            }

            private int score(MethodNode method) {
                if (isPureForwarder(method)) {
                    return 0;
                }
                return method.instructions == null ? 1 : method.instructions.size() + 1;
            }
        });
        return ranked;
    }

    private Map<AbstractInsnNode, String> createIndyBridges(PassContext context, ClassNode owner,
                                                            MethodNode method, Vm2Counters counters) {
        Map<AbstractInsnNode, String> bridges = new IdentityHashMap<AbstractInsnNode, String>();
        List<MethodNode> pending = new ArrayList<MethodNode>();
        boolean interfaceOwner = (owner.access & Opcodes.ACC_INTERFACE) != 0;
        if (interfaceOwner && (owner.version & 0xFFFF) < Opcodes.V1_8) {
            throw new SkipMethod("invokedynamic in a pre-Java-8 interface cannot be bridged");
        }
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (!(insn instanceof InvokeDynamicInsnNode)) {
                continue;
            }
            InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) insn;
            String name = uniqueMethodName(context, owner, INDY_BRIDGE_PREFIX);
            int access = interfaceOwner
                    ? Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC
                    : Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC;
            MethodNode bridge = new MethodNode(access, name, indy.desc, null, null);
            InsnList code = bridge.instructions;
            int slot = 0;
            for (Type argument : Type.getArgumentTypes(indy.desc)) {
                code.add(new VarInsnNode(AsmUtil.loadOpcode(argument), slot));
                slot += argument.getSize();
            }
            code.add(new InvokeDynamicInsnNode(indy.name, indy.desc, indy.bsm, indy.bsmArgs));
            code.add(new InsnNode(AsmUtil.returnOpcode(Type.getReturnType(indy.desc))));
            bridge.maxLocals = slot;
            bridge.maxStack = Math.max(2, slot + 2);
            pending.add(bridge);
            bridges.put(insn, "M|" + owner.name + "|" + name + "|" + indy.desc);
            counters.indyBridges++;
        }
        if (!pending.isEmpty()) {
            owner.methods.addAll(pending);
        }
        return bridges;
    }

    private MethodNode extractConstructorBody(PassContext context, ClassNode owner,
                                              MethodNode constructor) {
        if ((owner.access & Opcodes.ACC_INTERFACE) != 0) {
            return null;
        }
        if ((constructor.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE
                | Opcodes.ACC_SYNCHRONIZED)) != 0) {
            return null;
        }
        if (constructor.instructions == null) {
            return null;
        }
        MethodInsnNode initializer = null;
        int initializerIndex = -1;
        int index = 0;
        for (AbstractInsnNode insn = constructor.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            if (insn instanceof MethodInsnNode) {
                MethodInsnNode call = (MethodInsnNode) insn;
                if (call.getOpcode() == Opcodes.INVOKESPECIAL && "<init>".equals(call.name)
                        && (call.owner.equals(owner.superName) || call.owner.equals(owner.name))) {
                    if (initializer != null) {
                        return null;
                    }
                    initializer = call;
                    initializerIndex = index;
                }
            }
            index++;
        }
        if (initializer == null || initializerIndex < 0) {
            return null;
        }

        index = 0;
        boolean sawInitializer = false;
        for (AbstractInsnNode insn = constructor.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            int opcode = insn.getOpcode();
            if (opcode >= 0 && (insn instanceof JumpInsnNode
                    || insn instanceof TableSwitchInsnNode
                    || insn instanceof LookupSwitchInsnNode
                    || opcode == Opcodes.MONITORENTER || opcode == Opcodes.MONITOREXIT)) {
                return null;
            }
            if (insn == initializer) {
                sawInitializer = true;
            }
            index++;
        }
        if (!sawInitializer) {
            return null;
        }

        Map<LabelNode, Integer> labelIndex = new IdentityHashMap<LabelNode, Integer>();
        index = 0;
        List<AbstractInsnNode> instructions = new ArrayList<AbstractInsnNode>();
        for (AbstractInsnNode insn = constructor.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            instructions.add(insn);
            if (insn instanceof LabelNode) {
                labelIndex.put((LabelNode) insn, Integer.valueOf(index));
            }
            index++;
        }
        if (constructor.tryCatchBlocks != null) {
            for (org.objectweb.asm.tree.TryCatchBlockNode block : constructor.tryCatchBlocks) {
                Integer start = labelIndex.get(block.start);
                Integer end = labelIndex.get(block.end);
                Integer handler = labelIndex.get(block.handler);
                if (start == null || end == null || handler == null
                        || start.intValue() <= initializerIndex
                        || end.intValue() <= initializerIndex
                        || handler.intValue() <= initializerIndex) {
                    return null;
                }
            }
        }

        for (int i = initializerIndex + 1; i < instructions.size(); i++) {
            AbstractInsnNode insn = instructions.get(i);
            if (insn instanceof FieldInsnNode) {
                FieldInsnNode field = (FieldInsnNode) insn;
                if (field.getOpcode() == Opcodes.PUTFIELD) {
                    for (FieldNode candidate : owner.fields) {
                        if (candidate.name.equals(field.name)
                                && (candidate.access & Opcodes.ACC_FINAL) != 0) {
                            return null;
                        }
                    }
                }
            }
        }
        List<AbstractInsnNode> bodyNodes = new ArrayList<AbstractInsnNode>();
        AbstractInsnNode node = initializer.getNext();
        while (node != null) {
            bodyNodes.add(node);
            node = node.getNext();
        }
        if (bodyNodes.size() < 2) {
            return null;
        }
        String name = uniqueMethodName(context, owner, CONSTRUCTOR_BODY_PREFIX);
        MethodNode body = new MethodNode(
                Opcodes.ACC_PRIVATE | Opcodes.ACC_SYNTHETIC, name, constructor.desc, null, null);
        for (AbstractInsnNode moved : bodyNodes) {
            constructor.instructions.remove(moved);
            body.instructions.add(moved);
        }
        body.tryCatchBlocks = new ArrayList<org.objectweb.asm.tree.TryCatchBlockNode>();
        if (constructor.tryCatchBlocks != null) {
            body.tryCatchBlocks.addAll(constructor.tryCatchBlocks);
            constructor.tryCatchBlocks = new ArrayList<org.objectweb.asm.tree.TryCatchBlockNode>();
        }
        body.maxStack = Math.max(4, constructor.maxStack);
        body.maxLocals = constructor.maxLocals;
        body.localVariables = null;
        body.visibleLocalVariableAnnotations = null;
        body.invisibleLocalVariableAnnotations = null;

        int argumentSlots = argumentSlots(constructor);
        constructor.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        int slot = 1;
        for (Type argument : Type.getArgumentTypes(constructor.desc)) {
            constructor.instructions.add(new VarInsnNode(AsmUtil.loadOpcode(argument), slot));
            slot += argument.getSize();
        }
        constructor.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, owner.name,
                name, constructor.desc, false));
        constructor.instructions.add(new InsnNode(Opcodes.RETURN));
        constructor.maxStack = Math.max(constructor.maxStack, argumentSlots + 2);
        constructor.maxLocals = Math.max(constructor.maxLocals, argumentSlots);
        constructor.localVariables = null;
        constructor.visibleLocalVariableAnnotations = null;
        constructor.invisibleLocalVariableAnnotations = null;
        owner.methods.add(body);
        return body;
    }

    private static String uniqueMethodName(PassContext context, ClassNode owner, String prefix) {
        String candidate;
        int guard = 0;
        do {
            candidate = prefix + Long.toHexString(context.random().nextLong());
            if (++guard > 100000) {
                throw new IllegalStateException("unable to allocate a synthetic method name");
            }
        } while (hasMethodNamed(owner, candidate));
        return candidate;
    }

    private static boolean hasMethodNamed(ClassNode owner, String name) {
        for (MethodNode method : owner.methods) {
            if (method.name.equals(name)) {
                return true;
            }
        }
        return false;
    }

    private boolean eligibleVm2(PassContext context, ClassNode owner, MethodNode method,
                                Vm2Counters counters) {
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
            return false;
        }
        if (method.name.startsWith("<")) {

            return false;
        }
        if (isIndyBridge(method)) {

            return false;
        }
        if (method.instructions == null || method.instructions.size() < 3
                || method.instructions.size() > counters.maxInstructions) {
            return false;
        }
        if (method.maxLocals > MAX_LOCALS) {
            return false;
        }
        if (method.tryCatchBlocks != null && !method.tryCatchBlocks.isEmpty() && !counters.trys) {
            return false;
        }
        Boolean methodEnabled = AsmUtil.annotationBoolean(method.invisibleAnnotations, ANNOTATION, "enabled");
        if (methodEnabled == null) {
            methodEnabled = AsmUtil.annotationBoolean(method.visibleAnnotations, ANNOTATION, "enabled");
        }
        if (Boolean.FALSE.equals(methodEnabled)) {
            return false;
        }
        boolean interfaceOwner = (owner.access & Opcodes.ACC_INTERFACE) != 0;
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            int opcode = insn.getOpcode();
            if (opcode < 0) {
                continue;
            }
            if (insn instanceof InvokeDynamicInsnNode) {
                if (!counters.indy) {
                    return false;
                }
                if (interfaceOwner && (owner.version & 0xFFFF) < Opcodes.V1_8) {
                    return false;
                }
            }
            if (opcode == Opcodes.JSR || opcode == Opcodes.RET
                    || opcode == Opcodes.MONITORENTER || opcode == Opcodes.MONITOREXIT) {
                return false;
            }
            if (opcode == Opcodes.NEW && !counters.news) {
                return false;
            }
            if (insn instanceof LdcInsnNode) {
                Object constant = ((LdcInsnNode) insn).cst;
                if (constant instanceof Handle || constant instanceof ConstantDynamic) {
                    return false;
                }
                if (constant instanceof Type && ((Type) constant).getSort() == Type.METHOD) {
                    return false;
                }
            }
            if (insn instanceof MethodInsnNode) {
                MethodInsnNode call = (MethodInsnNode) insn;
                if (call.getOpcode() == Opcodes.INVOKESPECIAL) {
                    if ("<init>".equals(call.name)) {
                        if (!counters.news) {
                            return false;
                        }
                    } else if (!owner.name.equals(call.owner) || call.itf) {

                        return false;
                    }
                }
                if (isCallerSensitive(call.owner, call.name)) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isCallerSensitive(String owner, String name) {
        if (owner.startsWith("java/lang/reflect/") || owner.startsWith("java/lang/invoke/")
                || owner.startsWith("sun/misc/") || owner.startsWith("jdk/internal/")) {
            return true;
        }
        if ("java/lang/ClassLoader".equals(owner) || "java/security/AccessController".equals(owner)
                || "java/util/ServiceLoader".equals(owner)) {
            return true;
        }
        if ("java/lang/Class".equals(owner) && "newInstance".equals(name)) {
            return true;
        }
        if (("java/lang/System".equals(owner) || "java/lang/Runtime".equals(owner))
                && ("load".equals(name) || "loadLibrary".equals(name))) {
            return true;
        }
        return false;
    }

    private static final class Fusion {
        final int opcode;
        final int[] operands;
        final LabelNode target;
        final AbstractInsnNode last;

        Fusion(int opcode, int[] operands, LabelNode target, AbstractInsnNode last) {
            this.opcode = opcode;
            this.operands = operands;
            this.target = target;
            this.last = last;
        }
    }

    private static final int[] SUPER_INT_ARITH = {
            Vm2Format.SUPER_IADD_LL, Vm2Format.SUPER_ISUB_LL, Vm2Format.SUPER_IMUL_LL,
            Vm2Format.SUPER_IAND_LL, Vm2Format.SUPER_IOR_LL, Vm2Format.SUPER_IXOR_LL
    };

    private static final int[] SUPER_INT_ARITH_CONST = {
            Vm2Format.SUPER_ILOAD_CONST_ADD, Vm2Format.SUPER_ILOAD_CONST_SUB,
            Vm2Format.SUPER_ILOAD_CONST_MUL, Vm2Format.SUPER_ILOAD_CONST_AND,
            Vm2Format.SUPER_ILOAD_CONST_OR, Vm2Format.SUPER_ILOAD_CONST_XOR
    };

    private static final int[] SUPER_LONG_ARITH = {
            Vm2Format.SUPER_LADD_LL, Vm2Format.SUPER_LSUB_LL, Vm2Format.SUPER_LMUL_LL,
            Vm2Format.SUPER_LAND_LL, Vm2Format.SUPER_LOR_LL, Vm2Format.SUPER_LXOR_LL
    };

    private static final int[] SUPER_INT_COMPARE = {
            Vm2Format.SUPER_IF_ICMPEQ_LL, Vm2Format.SUPER_IF_ICMPNE_LL,
            Vm2Format.SUPER_IF_ICMPLT_LL, Vm2Format.SUPER_IF_ICMPGE_LL,
            Vm2Format.SUPER_IF_ICMPGT_LL, Vm2Format.SUPER_IF_ICMPLE_LL
    };

    private static final int[] SWAPPED_COMPARE = { 0, 1, 4, 5, 2, 3 };

    private static final int INT_ADD = 0;
    private static final int INT_SUB = 1;

    private static final int FAMILY_INT_ARITH = 0;
    private static final int FAMILY_INT_CONST = 1;
    private static final int FAMILY_INT_COMPARE = 2;
    private static final int FAMILY_LONG_ARITH = 3;
    private static final int FAMILY_ALOAD_GETFIELD = 4;
    private static final int FAMILY_CONST_ISTORE = 5;
    private static final int FAMILY_COUNT = 6;

    private static final class FusionPlan {
        final boolean[] families = new boolean[FAMILY_COUNT];
        final boolean variants;
        final int skipRate;
        final int enabledFamilies;
        final Random random;

        private FusionPlan(boolean[] families, boolean variants, int skipRate, Random random) {
            System.arraycopy(families, 0, this.families, 0, FAMILY_COUNT);
            this.variants = variants;
            this.skipRate = skipRate;
            this.random = random;
            int enabled = 0;
            for (int i = 0; i < FAMILY_COUNT; i++) {
                if (this.families[i]) {
                    enabled++;
                }
            }
            this.enabledFamilies = enabled;
        }

        static FusionPlan create(PassContext context) {

            Random random = new Random(context.random().nextLong());
            boolean[] families = new boolean[FAMILY_COUNT];
            int enabled = 0;
            for (int i = 0; i < FAMILY_COUNT; i++) {
                if (random.nextInt(100) < 90) {
                    families[i] = true;
                    enabled++;
                }
            }
            while (enabled < 3) {
                int pick = random.nextInt(FAMILY_COUNT);
                if (!families[pick]) {
                    families[pick] = true;
                    enabled++;
                }
            }
            boolean variants = context.config().optionBool("vm2.fusion.variants", true);

            int skipRate = context.config().optionInt("vm2.fusion.skipRate", 5);
            if (skipRate < 0) {
                skipRate = 0;
            }
            if (skipRate > 90) {
                skipRate = 90;
            }
            return new FusionPlan(families, variants, skipRate, random);
        }

        boolean family(int index) {
            return families[index];
        }
    }

    private Vm2Format.Program translateVm2(PassContext context, ClassNode owner, MethodNode method,
                                           Vm2Counters counters, int[] encodedByReal,
                                           Map<AbstractInsnNode, String> indyBridges,
                                           FusionPlan fusion, boolean shadowCalls) {
        Random shadowRandom = shadowCalls ? context.random() : null;
        boolean earlyStatic = (method.access & Opcodes.ACC_STATIC) != 0;
        int earlyArgSlots = earlyStatic ? 0 : 1;
        for (Type argument : Type.getArgumentTypes(method.desc)) {
            earlyArgSlots += argument.getSize();
        }

        int callSlot = shadowRandom == null ? -1
                : Math.max(method.maxLocals, earlyArgSlots);
        boolean[] localCallUsed = new boolean[1];
        IntList code = new IntList();
        IntList opcodeSlots = new IntList();
        Map<LabelNode, Integer> labels = new IdentityHashMap<LabelNode, Integer>();
        List<Integer> patchSlots = new ArrayList<Integer>();
        List<LabelNode> patchLabels = new ArrayList<LabelNode>();
        List<Object> constants = new ArrayList<Object>();
        Map<Object, Integer> constantIndex = new LinkedHashMap<Object, Integer>();
        List<String> refs = new ArrayList<String>();
        Map<String, Integer> refIndex = new LinkedHashMap<String, Integer>();

        AbstractInsnNode cursor = method.instructions.getFirst();
        while (cursor != null) {
            if (cursor instanceof LabelNode) {
                labels.put((LabelNode) cursor, Integer.valueOf(code.size()));
                cursor = cursor.getNext();
                continue;
            }
            if (cursor.getOpcode() < 0) {
                cursor = cursor.getNext();
                continue;
            }
            if (fusion != null) {
                Fusion matched = matchFusion(fusion, cursor, refs, refIndex);
                if (matched != null) {
                    emitVm2Opcode(code, opcodeSlots, matched.opcode, encodedByReal);
                    for (int i = 0; i < matched.operands.length; i++) {
                        code.add(matched.operands[i]);
                    }
                    if (matched.target != null) {
                        patchSlots.add(Integer.valueOf(code.size()));
                        patchLabels.add(matched.target);
                        code.add(0);
                    }
                    counters.fused++;
                    counters.superUsed[matched.opcode] = true;
                    cursor = matched.last.getNext();
                    continue;
                }
            }
            if (cursor instanceof MethodInsnNode || cursor instanceof InvokeDynamicInsnNode) {
                counters.callSites++;
                if (shadowCalls) {
                    counters.shadowedCalls++;
                }
            }
            if (emitVm2Instruction(method, cursor, code, opcodeSlots, patchSlots, patchLabels,
                    constants, constantIndex, refs, refIndex, encodedByReal, indyBridges,
                    shadowRandom, callSlot, counters.localCallIds)) {
                localCallUsed[0] = true;
                counters.localIdCalls++;
            }
            cursor = cursor.getNext();
        }

        int[] codeArray = code.toArray();
        int[] opcodePositions = opcodeSlots.toArray();
        for (int i = 0; i < patchSlots.size(); i++) {
            Integer slot = labels.get(patchLabels.get(i));
            if (slot == null) {
                throw new SkipMethod("unresolved label");
            }
            codeArray[patchSlots.get(i).intValue()] = slot.intValue();
            if (!vm2InstructionBoundary(opcodePositions, slot.intValue())) {
                throw new SkipMethod("label target " + slot + " is not an instruction boundary (label "
                        + method.instructions.indexOf(patchLabels.get(i)) + ")");
            }
        }

        List<HandlerEntry> handlerEntries = new ArrayList<HandlerEntry>();
        if (method.tryCatchBlocks != null) {
            for (org.objectweb.asm.tree.TryCatchBlockNode block : method.tryCatchBlocks) {
                handlerEntries.add(new HandlerEntry(block.start, block.end, block.handler, block.type));
            }
        }
        int[] handlerTable = new int[handlerEntries.size() * 4];
        for (int i = 0; i < handlerEntries.size(); i++) {
            HandlerEntry entry = handlerEntries.get(i);
            Integer start = labels.get(entry.start);
            Integer end = labels.get(entry.end);
            Integer target = labels.get(entry.handler);
            if (start == null || end == null || target == null) {
                throw new SkipMethod("unresolved handler label");
            }
            if (!vm2InstructionBoundary(opcodePositions, start.intValue())
                    || !vm2InstructionBoundary(opcodePositions, target.intValue())) {
                throw new SkipMethod("handler label is not an instruction boundary");
            }
            handlerTable[i * 4] = start.intValue();
            handlerTable[i * 4 + 1] = end.intValue();
            handlerTable[i * 4 + 2] = entry.type == null ? -1
                    : vm2Ref(refs, refIndex, "T|" + entry.type);
            handlerTable[i * 4 + 3] = target.intValue();
        }

        boolean isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
        int argSlots = isStatic ? 0 : 1;
        for (Type argument : Type.getArgumentTypes(method.desc)) {
            argSlots += argument.getSize();
        }
        int[] argKinds = new int[argSlots];
        int slot = isStatic ? 0 : 1;
        if (!isStatic) {
            argKinds[0] = Vm2Format.KIND_REF;
        }
        for (Type argument : Type.getArgumentTypes(method.desc)) {
            argKinds[slot] = vm2Kind(argument);
            if (argument.getSize() == 2) {
                argKinds[slot + 1] = Vm2Format.KIND_UNUSED;
            }
            slot += argument.getSize();
        }
        int maxLocals = Math.max(method.maxLocals, argSlots)
                + (localCallUsed[0] ? 1 : 0);
        int stackHint = Math.max(32, method.maxStack + 16);
        Vm2Format.Program program = new Vm2Format.Program(codeArray,
                constants.toArray(new Object[0]), refs.toArray(new String[0]), handlerTable,
                maxLocals, argSlots, argKinds, stackHint, counters.flags, opcodePositions);
        validateVm2Program(program, opcodePositions, method, encodedByReal);
        return program;
    }

    private static boolean emitVm2Instruction(MethodNode method, AbstractInsnNode insn,
                                           IntList code, IntList opcodeSlots,
                                           List<Integer> patchSlots, List<LabelNode> patchLabels,
                                           List<Object> constants, Map<Object, Integer> constantIndex,
                                           List<String> refs, Map<String, Integer> refIndex,
                                           int[] encodedByReal,
                                           Map<AbstractInsnNode, String> indyBridges,
                                           Random shadowRandom, int callSlot,
                                           boolean localCallIds) {
        boolean localCall = false;
        int opcode = insn.getOpcode();
        if (opcode == Opcodes.IADD || opcode == Opcodes.ISUB) {
            int base = opcode == Opcodes.IADD ? 240 : 243;
            emitVm2Opcode(code, opcodeSlots, base + Math.abs(code.size() % 3), encodedByReal);
            return false;
        }
        if (insn instanceof LdcInsnNode) {
            emitVm2Opcode(code, opcodeSlots, Opcodes.LDC, encodedByReal);
            code.add(vm2Constant(constants, constantIndex, ((LdcInsnNode) insn).cst));
        } else if (insn instanceof IntInsnNode) {
            IntInsnNode value = (IntInsnNode) insn;
            if (opcode == Opcodes.BIPUSH || opcode == Opcodes.SIPUSH
                    || opcode == Opcodes.NEWARRAY) {
                emitVm2Opcode(code, opcodeSlots, opcode, encodedByReal);
                code.add(value.operand);
            } else {
                throw new SkipMethod("unsupported integer instruction " + opcode);
            }
        } else if (insn instanceof VarInsnNode) {
            emitVm2Opcode(code, opcodeSlots, opcode, encodedByReal);
            code.add(((VarInsnNode) insn).var);
        } else if (insn instanceof IincInsnNode) {
            emitVm2Opcode(code, opcodeSlots, Opcodes.IINC, encodedByReal);
            code.add(((IincInsnNode) insn).var);
            code.add(((IincInsnNode) insn).incr);
        } else if (insn instanceof FieldInsnNode) {
            FieldInsnNode field = (FieldInsnNode) insn;
            emitVm2Opcode(code, opcodeSlots, opcode, encodedByReal);
            code.add(vm2Ref(refs, refIndex, "F|" + field.owner + "|" + field.name + "|" + field.desc));
        } else if (insn instanceof MethodInsnNode) {
            MethodInsnNode call = (MethodInsnNode) insn;
            localCall = emitVm2Call(code, opcodeSlots,
                    vm2Ref(refs, refIndex, "M|" + call.owner + "|" + call.name + "|" + call.desc),
                    opcode, encodedByReal, shadowRandom, constants, constantIndex,
                    callSlot, localCallIds);
        } else if (insn instanceof TypeInsnNode) {
            TypeInsnNode type = (TypeInsnNode) insn;
            emitVm2Opcode(code, opcodeSlots, opcode, encodedByReal);
            code.add(vm2Ref(refs, refIndex, "T|" + type.desc));
        } else if (insn instanceof JumpInsnNode) {
            emitVm2Opcode(code, opcodeSlots, opcode, encodedByReal);
            patchSlots.add(Integer.valueOf(code.size()));
            patchLabels.add(((JumpInsnNode) insn).label);
            code.add(0);
        } else if (insn instanceof TableSwitchInsnNode) {
            TableSwitchInsnNode table = (TableSwitchInsnNode) insn;
            emitVm2Opcode(code, opcodeSlots, Opcodes.TABLESWITCH, encodedByReal);
            patchSlots.add(Integer.valueOf(code.size()));
            patchLabels.add(table.dflt);
            code.add(0);
            code.add(table.min);
            code.add(table.max);
            for (LabelNode target : table.labels) {
                patchSlots.add(Integer.valueOf(code.size()));
                patchLabels.add(target);
                code.add(0);
            }
        } else if (insn instanceof LookupSwitchInsnNode) {
            LookupSwitchInsnNode lookup = (LookupSwitchInsnNode) insn;
            emitVm2Opcode(code, opcodeSlots, Opcodes.LOOKUPSWITCH, encodedByReal);
            patchSlots.add(Integer.valueOf(code.size()));
            patchLabels.add(lookup.dflt);
            code.add(0);
            code.add(lookup.keys.size());
            for (int i = 0; i < lookup.keys.size(); i++) {
                code.add(((Integer) lookup.keys.get(i)).intValue());
                patchSlots.add(Integer.valueOf(code.size()));
                patchLabels.add(lookup.labels.get(i));
                code.add(0);
            }
        } else if (insn instanceof MultiANewArrayInsnNode) {
            MultiANewArrayInsnNode multi = (MultiANewArrayInsnNode) insn;
            emitVm2Opcode(code, opcodeSlots, Opcodes.MULTIANEWARRAY, encodedByReal);
            code.add(vm2Ref(refs, refIndex, "T|" + multi.desc));
            code.add(multi.dims);
        } else if (insn instanceof InvokeDynamicInsnNode) {
            String bridge = indyBridges == null ? null : indyBridges.get(insn);
            if (bridge == null) {
                throw new SkipMethod("invokedynamic without bridge");
            }
            localCall = emitVm2Call(code, opcodeSlots, vm2Ref(refs, refIndex, bridge),
                    Opcodes.INVOKESTATIC, encodedByReal, shadowRandom, constants, constantIndex,
                    callSlot, localCallIds);
        } else if (insn instanceof InsnNode) {
            emitVm2Opcode(code, opcodeSlots, opcode, encodedByReal);
        } else {
            throw new SkipMethod("unsupported instruction " + insn.getClass().getSimpleName());
        }
        return localCall;
    }

    private static boolean emitVm2Call(IntList code, IntList opcodeSlots, int refSlot, int opcode,
                                       int[] encodedByReal, Random shadowRandom,
                                       List<Object> constants, Map<Object, Integer> constantIndex,
                                       int callSlot, boolean localCallIds) {
        if (shadowRandom == null) {
            emitVm2Opcode(code, opcodeSlots, opcode, encodedByReal);
            code.add(refSlot);
            return false;
        }
        int first = shadowRandom.nextInt();
        int second = first ^ refSlot;

        boolean local = localCallIds && callSlot >= 0 && shadowRandom.nextBoolean();
        emitVm2Opcode(code, opcodeSlots, Opcodes.LDC, encodedByReal);
        code.add(vm2Constant(constants, constantIndex, Integer.valueOf(first)));
        emitVm2Opcode(code, opcodeSlots, Opcodes.LDC, encodedByReal);
        code.add(vm2Constant(constants, constantIndex, Integer.valueOf(second)));
        emitVm2Opcode(code, opcodeSlots, Opcodes.IXOR, encodedByReal);
        if (local) {
            emitVm2Opcode(code, opcodeSlots, Opcodes.ISTORE, encodedByReal);
            code.add(callSlot);
            emitVm2Opcode(code, opcodeSlots, Vm2Format.SUPER_CALL_LOCAL, encodedByReal);
            code.add(opcode);
            code.add(callSlot);
            return true;
        }
        emitVm2Opcode(code, opcodeSlots, Vm2Format.SUPER_CALL, encodedByReal);
        code.add(opcode);
        return false;
    }

    private static Fusion matchFusion(FusionPlan plan, AbstractInsnNode first, List<String> refs,
                                      Map<String, Integer> refIndex) {

        if (plan.skipRate > 0 && plan.random.nextInt(100) < plan.skipRate) {
            return null;
        }
        int opcode = first.getOpcode();
        AbstractInsnNode second = nextFusable(first);
        if (second == null) {
            return null;
        }
        if (opcode == Opcodes.ILOAD) {
            int variable = ((VarInsnNode) first).var;
            if (second.getOpcode() == Opcodes.ILOAD) {
                AbstractInsnNode third = nextFusable(second);
                if (third == null) {
                    return null;
                }
                int other = ((VarInsnNode) second).var;
                int compare = compareIndex(third.getOpcode());
                if (compare >= 0 && third instanceof JumpInsnNode
                        && plan.family(FAMILY_INT_COMPARE)) {
                    int a = variable;
                    int b = other;

                    if (plan.variants && plan.random.nextBoolean()) {
                        a = other;
                        b = variable;
                        compare = SWAPPED_COMPARE[compare];
                    }
                    int[] operands = { a, b };
                    return new Fusion(SUPER_INT_COMPARE[compare], operands,
                            ((JumpInsnNode) third).label, third);
                }
                int arithmetic = intArithmeticIndex(third.getOpcode());
                if (arithmetic >= 0 && plan.family(FAMILY_INT_ARITH)) {
                    int a = variable;
                    int b = other;
                    if (plan.variants && isCommutative(arithmetic) && plan.random.nextBoolean()) {
                        a = other;
                        b = variable;
                    }
                    int[] operands = { a, b };
                    return new Fusion(SUPER_INT_ARITH[arithmetic], operands, null, third);
                }
                return null;
            }
            Integer constant = constantValue(second);
            if (constant != null && plan.family(FAMILY_INT_CONST)) {
                AbstractInsnNode third = nextFusable(second);
                if (third == null) {
                    return null;
                }
                int arithmetic = intArithmeticIndex(third.getOpcode());
                if (arithmetic >= 0) {
                    int constantValue = constant.intValue();

                    if (plan.variants && (arithmetic == INT_ADD || arithmetic == INT_SUB)
                            && plan.random.nextBoolean()) {
                        arithmetic = arithmetic == INT_ADD ? INT_SUB : INT_ADD;
                        constantValue = -constantValue;
                    }
                    int[] operands = { variable, constantValue };
                    return new Fusion(SUPER_INT_ARITH_CONST[arithmetic], operands, null, third);
                }
                return null;
            }
            if (second instanceof FieldInsnNode && second.getOpcode() == Opcodes.GETFIELD
                    && plan.family(FAMILY_ALOAD_GETFIELD)) {
                FieldInsnNode field = (FieldInsnNode) second;
                int[] operands = { variable,
                        vm2Ref(refs, refIndex, "F|" + field.owner + "|" + field.name + "|" + field.desc) };
                return new Fusion(Vm2Format.SUPER_ALOAD_GETFIELD, operands, null, second);
            }
            return null;
        }
        if (opcode == Opcodes.LLOAD && plan.family(FAMILY_LONG_ARITH)) {
            if (second.getOpcode() == Opcodes.LLOAD) {
                AbstractInsnNode third = nextFusable(second);
                if (third == null) {
                    return null;
                }
                int arithmetic = longArithmeticIndex(third.getOpcode());
                if (arithmetic >= 0) {
                    int a = ((VarInsnNode) first).var;
                    int b = ((VarInsnNode) second).var;
                    if (plan.variants && isCommutative(arithmetic) && plan.random.nextBoolean()) {
                        a = b;
                        b = ((VarInsnNode) first).var;
                    }
                    int[] operands = { a, b };
                    return new Fusion(SUPER_LONG_ARITH[arithmetic], operands, null, third);
                }
            }
            return null;
        }
        Integer constant = constantValue(first);
        if (constant != null && second instanceof VarInsnNode
                && second.getOpcode() == Opcodes.ISTORE && plan.family(FAMILY_CONST_ISTORE)) {
            int[] operands = { constant.intValue(), ((VarInsnNode) second).var };
            return new Fusion(Vm2Format.SUPER_CONST_ISTORE, operands, null, second);
        }
        return null;
    }

    private static boolean isCommutative(int index) {
        return index == 0 || index >= 2;
    }

    private static AbstractInsnNode nextFusable(AbstractInsnNode node) {
        for (AbstractInsnNode next = node.getNext(); next != null; next = next.getNext()) {
            if (next instanceof LabelNode) {
                return null;
            }
            if (next.getOpcode() >= 0) {
                return next;
            }
        }
        return null;
    }

    private static Integer constantValue(AbstractInsnNode insn) {
        int opcode = insn.getOpcode();
        if (opcode >= Opcodes.ICONST_M1 && opcode <= Opcodes.ICONST_5) {
            return Integer.valueOf(opcode - Opcodes.ICONST_0);
        }
        if (insn instanceof IntInsnNode
                && (opcode == Opcodes.BIPUSH || opcode == Opcodes.SIPUSH)) {
            return Integer.valueOf(((IntInsnNode) insn).operand);
        }
        return null;
    }

    private static int intArithmeticIndex(int opcode) {
        switch (opcode) {
            case Opcodes.IADD: return 0;
            case Opcodes.ISUB: return 1;
            case Opcodes.IMUL: return 2;
            case Opcodes.IAND: return 3;
            case Opcodes.IOR: return 4;
            case Opcodes.IXOR: return 5;
            default: return -1;
        }
    }

    private static int longArithmeticIndex(int opcode) {
        switch (opcode) {
            case Opcodes.LADD: return 0;
            case Opcodes.LSUB: return 1;
            case Opcodes.LMUL: return 2;
            case Opcodes.LAND: return 3;
            case Opcodes.LOR: return 4;
            case Opcodes.LXOR: return 5;
            default: return -1;
        }
    }

    private static int compareIndex(int opcode) {
        switch (opcode) {
            case Opcodes.IF_ICMPEQ: return 0;
            case Opcodes.IF_ICMPNE: return 1;
            case Opcodes.IF_ICMPLT: return 2;
            case Opcodes.IF_ICMPGE: return 3;
            case Opcodes.IF_ICMPGT: return 4;
            case Opcodes.IF_ICMPLE: return 5;
            default: return -1;
        }
    }

    private static void validateVm2Program(Vm2Format.Program program, int[] opcodePositions,
                                           MethodNode method, int[] encodedByReal) {
        int[] decoder = null;
        if ((program.flags & Vm2Format.FLAG_OPCODES) != 0 && encodedByReal != null) {
            decoder = Vm2Format.decoderTable(encodedByReal);
        }
        int[] code = program.code;
        int p = 0;
        int slotIndex = 0;
        while (p < code.length) {
            if (slotIndex >= opcodePositions.length || opcodePositions[slotIndex] != p) {
                throw new SkipMethod("translated stream desynchronized at slot " + p
                        + " (expected " + (slotIndex < opcodePositions.length
                        ? opcodePositions[slotIndex] : -1) + ") in " + method.name);
            }
            slotIndex++;
            int op;
            if (decoder == null) {
                op = code[p];
            } else {
                int encoded = code[p];
                if (encoded < 0 || encoded >= decoder.length || decoder[encoded] < 0) {
                    throw new SkipMethod("undecodable opcode " + encoded + " at " + p);
                }
                op = decoder[encoded];
            }
            int operands = Vm2Format.operandSlots(op, code, p);
            if (operands < 0 || p + 1 + operands > code.length) {
                throw new SkipMethod("operand overflow at slot " + p + " in " + method.name);
            }
            p += 1 + operands;
        }
        if (slotIndex != opcodePositions.length) {
            throw new SkipMethod("translated stream has trailing slots in " + method.name);
        }
    }

    private static void emitVm2Opcode(IntList code, IntList opcodeSlots, int opcode,
                                      int[] encodedByReal) {
        opcodeSlots.add(code.size());
        code.add(encodedByReal == null ? opcode : encodedByReal[opcode]);
    }

    private static boolean vm2InstructionBoundary(int[] positions, int value) {
        int low = 0;
        int high = positions.length - 1;
        while (low <= high) {
            int middle = (low + high) >>> 1;
            int candidate = positions[middle];
            if (candidate == value) {
                return true;
            }
            if (candidate < value) {
                low = middle + 1;
            } else {
                high = middle - 1;
            }
        }
        return false;
    }

    private static int vm2Constant(List<Object> constants, Map<Object, Integer> index, Object value) {
        Integer existing = index.get(value);
        if (existing != null) {
            return existing.intValue();
        }
        int position = constants.size();
        constants.add(value);
        index.put(value, Integer.valueOf(position));
        return position;
    }

    private static int vm2Ref(List<String> refs, Map<String, Integer> index, String value) {
        Integer existing = index.get(value);
        if (existing != null) {
            return existing.intValue();
        }
        int position = refs.size();
        refs.add(value);
        index.put(value, Integer.valueOf(position));
        return position;
    }

    private static int vm2Kind(Type type) {
        switch (type.getSort()) {
            case Type.BOOLEAN:
            case Type.BYTE:
            case Type.CHAR:
            case Type.SHORT:
            case Type.INT:
                return Vm2Format.KIND_INT;
            case Type.LONG:
                return Vm2Format.KIND_LONG;
            case Type.FLOAT:
                return Vm2Format.KIND_FLOAT;
            case Type.DOUBLE:
                return Vm2Format.KIND_DOUBLE;
            default:
                return Vm2Format.KIND_REF;
        }
    }

    private Vm2Holder createVm2Holders(PassContext context, int[] meta, List<int[]> blocks,
                                       boolean hasOpcodeMap, int[] mapValues, Vm2Engine engine) {
        List<Vm2Chunk> chunkHolders = new ArrayList<Vm2Chunk>(blocks.size());
        for (int[] block : blocks) {
            chunkHolders.add(createVm2Chunk(context, block, RuntimeNames.path("X"),
                    "virtualization.holders"));
        }
        String name = uniqueClassName(context, RuntimeNames.path("V"));
        NameGenerator names = new NameGenerator(context.random(), "");
        String metaField = names.random(5);
        String entryName = names.random(5);

        ClassNode node = new ClassNode();
        node.version = Opcodes.V1_8;
        node.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER | Opcodes.ACC_SYNTHETIC;
        node.name = name;
        node.superName = "java/lang/Object";
        node.fields.add(new FieldNode(
                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC
                        | Opcodes.ACC_TRANSIENT,
                metaField, "[I", null, null));

        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        InsnList code = clinit.instructions;
        AsmUtil.pushInt(code, meta.length);
        code.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, name, metaField, "[I"));

        KeyRootMask mask = KeyRootMask.create(context, false);
        for (int i = 0; i < meta.length; i++) {
            code.add(new FieldInsnNode(Opcodes.GETSTATIC, name, metaField, "[I"));
            AsmUtil.pushInt(code, i);
            if (mask == null) {
                pushOpaqueInt(context, code, meta[i]);
            } else {
                AsmUtil.pushInt(code, meta[i] ^ mask.value(i));
                mask.emit(code, i);
                code.add(new InsnNode(Opcodes.IXOR));
            }
            code.add(new InsnNode(Opcodes.IASTORE));
        }
        code.add(new InsnNode(Opcodes.RETURN));
        clinit.maxLocals = 0;

        clinit.maxStack = 5;
        node.methods.add(clinit);
        int expectedHash = UmbraVM2.payloadHash(meta, mapValues, blocks.toArray(new int[blocks.size()][]));
        node.methods.add(holderEntry(name, metaField, entryName, chunkHolders, hasOpcodeMap, expectedHash, engine));
        context.classes().addGenerated(node);
        context.stats().add("virtualization.holders", 1);
        return new Vm2Holder(name, entryName);
    }

    private MethodNode holderEntry(String owner, String metaField, String entry,
                                   List<Vm2Chunk> chunks, boolean hasOpcodeMap, int expectedHash, Vm2Engine engine) {
        MethodNode method = new MethodNode(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                entry, VM2_LOCALS_DESC, null, null);
        InsnList code = method.instructions;
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, owner, metaField, "[I"));
        if (hasOpcodeMap && vm2MapHolder != null) {
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, vm2MapHolder.className,
                    vm2MapHolder.accessorName, "()[I", false));
        } else {
            code.add(new InsnNode(Opcodes.ACONST_NULL));
        }
        AsmUtil.pushInt(code, chunks.size());
        code.add(new TypeInsnNode(Opcodes.ANEWARRAY, "[I"));
        for (int i = 0; i < chunks.size(); i++) {
            Vm2Chunk chunk = chunks.get(i);
            code.add(new InsnNode(Opcodes.DUP));
            AsmUtil.pushInt(code, i);
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, chunk.className,
                    chunk.accessorName, "()[I", false));
            code.add(new InsnNode(Opcodes.AASTORE));
        }
        code.add(new VarInsnNode(Opcodes.ALOAD, 0));
        AsmUtil.pushInt(code, expectedHash);
        code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, engine.name, engine.entry,
                VM2_HASH_DESC, false));
        code.add(new InsnNode(Opcodes.ARETURN));
        method.maxLocals = 1;

        method.maxStack = 5;
        return method;
    }

    private static MethodNode holderAccessor(String owner, String field, String accessor) {
        MethodNode method = new MethodNode(
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                accessor, "()[I", null, null);
        method.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, owner, field, "[I"));
        method.instructions.add(new InsnNode(Opcodes.ARETURN));
        method.maxLocals = 0;
        method.maxStack = 1;
        return method;
    }

    private Vm2Chunk createCantripChunk(PassContext context, int[] values, String name,
                                          String field, String accessor, ClassNode node,
                                          String statKey) {
        if (cantripInterpreter == null) {
            cantripInterpreter = TemplateInjector.inject(context.classes(), UmbraCantrip.class,
                    RuntimeNames.path("B"), context.config().seed());
        }
        List<String> plain = encodeCantripChunks(values);

        boolean sealed = context.config().optionBool("cantrip.seal", true);
        int dialectKey = (int) (context.config().seed() ^ 0x43414E54524950L);
        List<String> chunks = sealed
                ? Arrays.asList(UmbraCantrip.seal(plain.toArray(new String[0]), dialectKey))
                : plain;
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        InsnList code = clinit.instructions;
        AsmUtil.pushInt(code, chunks.size());
        code.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/String"));
        for (int i = 0; i < chunks.size(); i++) {
            code.add(new InsnNode(Opcodes.DUP));
            AsmUtil.pushInt(code, i);
            code.add(new LdcInsnNode(chunks.get(i)));
            code.add(new InsnNode(Opcodes.AASTORE));
        }
        if (sealed) {
            AsmUtil.pushInt(code, dialectKey);
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, cantripInterpreter,
                    "runSealed", "([Ljava/lang/String;I)[I", false));
            context.stats().add("cantrip.sealed", 1);
        } else {
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, cantripInterpreter,
                    "run", "([Ljava/lang/String;)[I", false));
        }
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, name, field, "[I"));
        code.add(new InsnNode(Opcodes.RETURN));
        clinit.maxLocals = 0;
        clinit.maxStack = 5;
        node.methods.add(clinit);
        node.methods.add(holderAccessor(name, field, accessor));
        context.classes().addGenerated(node);
        context.stats().add(statKey, 1);
        cantripPrograms++;
        cantripChunks += chunks.size();
        cantripValues += values.length;
        return new Vm2Chunk(name, accessor);
    }

    private static List<String> encodeCantripChunks(int[] values) {
        List<String> chunks = new ArrayList<String>();
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < values.length; i++) {
            String token = "~" + values[i] + ";.";
            if (current.length() + token.length() > 6000) {
                chunks.add(current.toString());
                current.setLength(0);
            }
            current.append(token);
        }
        if (current.length() > 0) {
            chunks.add(current.toString());
        }
        return chunks;
    }

    private Vm2Chunk createVm2Chunk(PassContext context, int[] values, String prefix,
                                    String statKey) {
        String name = uniqueClassName(context, prefix);
        NameGenerator names = new NameGenerator(context.random(), "");
        String field = names.random(5);
        String accessor = names.random(5);
        ClassNode node = new ClassNode();
        node.version = Opcodes.V1_8;
        node.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER | Opcodes.ACC_SYNTHETIC;
        node.name = name;
        node.superName = "java/lang/Object";
        node.fields.add(new FieldNode(
                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC
                        | Opcodes.ACC_TRANSIENT,
                field, "[I", null, null));
        if (cantripEnabled && (cantripLevel >= 2 || !prefix.startsWith(RuntimeNames.path("M")))) {
            return createCantripChunk(context, values, name, field, accessor, node, statKey);
        }
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        InsnList code = clinit.instructions;
        String encoded = Vm2Format.encodeBlock(values);
        if (encoded.length() > 60000) {
            throw new IllegalStateException("VM2 block string too large");
        }
        AsmUtil.pushInt(code, values.length);
        code.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, name, field, "[I"));
        code.add(new LdcInsnNode(encoded));
        code.add(new VarInsnNode(Opcodes.ASTORE, 2));
        AsmUtil.pushInt(code, 0);
        code.add(new VarInsnNode(Opcodes.ISTORE, 0));
        LabelNode loop = new LabelNode();
        LabelNode end = new LabelNode();
        code.add(loop);
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, name, field, "[I"));
        code.add(new InsnNode(Opcodes.ARRAYLENGTH));
        code.add(new JumpInsnNode(Opcodes.IF_ICMPGE, end));

        AsmUtil.pushInt(code, 0);
        code.add(new VarInsnNode(Opcodes.ISTORE, 3));
        for (int group = 0; group < Vm2Format.CHARS_PER_INT; group++) {
            code.add(new VarInsnNode(Opcodes.ILOAD, 3));
            code.add(new VarInsnNode(Opcodes.ALOAD, 2));
            code.add(new VarInsnNode(Opcodes.ILOAD, 0));
            AsmUtil.pushInt(code, Vm2Format.CHARS_PER_INT);
            code.add(new InsnNode(Opcodes.IMUL));
            AsmUtil.pushInt(code, group);
            code.add(new InsnNode(Opcodes.IADD));
            code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String",
                    "charAt", "(I)C", false));
            AsmUtil.pushInt(code, Vm2Format.BLOCK_BASE);
            code.add(new InsnNode(Opcodes.ISUB));
            if (group > 0) {
                AsmUtil.pushInt(code, group * 6);
                code.add(new InsnNode(Opcodes.ISHL));
            }
            code.add(new InsnNode(Opcodes.IOR));
            code.add(new VarInsnNode(Opcodes.ISTORE, 3));
        }
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, name, field, "[I"));
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        code.add(new VarInsnNode(Opcodes.ILOAD, 3));
        code.add(new InsnNode(Opcodes.IASTORE));
        code.add(new IincInsnNode(0, 1));
        code.add(new JumpInsnNode(Opcodes.GOTO, loop));
        code.add(end);
        code.add(new InsnNode(Opcodes.RETURN));
        clinit.maxLocals = 4;
        clinit.maxStack = 6;
        node.methods.add(clinit);
        node.methods.add(holderAccessor(name, field, accessor));
        context.classes().addGenerated(node);
        context.stats().add(statKey, 1);
        return new Vm2Chunk(name, accessor);
    }

    private static void pushOpaqueInt(PassContext context, InsnList code, int value) {
        if ((context.random().nextInt() & 3) == 0) {
            AsmUtil.pushInt(code, value);
            return;
        }
        int left = context.random().nextInt();
        int right = value ^ left;
        AsmUtil.pushInt(code, left);
        AsmUtil.pushInt(code, right);
        code.add(new InsnNode(Opcodes.IXOR));
    }

    private String uniqueClassName(PassContext context, String prefix) {
        String candidate;
        int guard = 0;
        do {
            candidate = prefix + Long.toHexString(context.random().nextLong());
            if (++guard > 100000) {
                throw new IllegalStateException("unable to allocate a unique VM2 holder name");
            }
        } while (context.classes().getClass(candidate) != null);
        return candidate;
    }

    private void rewriteVm2(PassContext context, ClassNode owner, MethodNode method,
                            int payloadId, Vm2Engine engine) {
        int argumentSlots = argumentSlots(method);
        int localsSlot = Math.max(1, Math.max(method.maxLocals, argumentSlots));
        int resultSlot = localsSlot + 1;
        InsnList out = new InsnList();
        AsmUtil.pushInt(out, localsSlot);
        out.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
        out.add(new VarInsnNode(Opcodes.ASTORE, localsSlot));

        boolean isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
        if (!isStatic) {
            out.add(new VarInsnNode(Opcodes.ALOAD, localsSlot));
            AsmUtil.pushInt(out, 0);
            out.add(new VarInsnNode(Opcodes.ALOAD, 0));
            out.add(new InsnNode(Opcodes.AASTORE));
        }
        int slot = isStatic ? 0 : 1;
        for (Type argument : Type.getArgumentTypes(method.desc)) {
            out.add(new VarInsnNode(Opcodes.ALOAD, localsSlot));
            AsmUtil.pushInt(out, slot);
            out.add(new VarInsnNode(AsmUtil.loadOpcode(argument), slot));
            boxVm2(out, argument);
            out.add(new InsnNode(Opcodes.AASTORE));
            slot += argument.getSize();
        }

        out.add(new VarInsnNode(Opcodes.ALOAD, localsSlot));

        out.add(new InvokeDynamicInsnNode(new NameGenerator(context.random(), "").random(6),
                VM2_LOCALS_DESC, new Handle(Opcodes.H_INVOKESTATIC, engine.name, engine.bootstrap,
                        VM2_BOOTSTRAP_DESC, false), Integer.valueOf(payloadId)));

        Type returns = Type.getReturnType(method.desc);
        if (returns.getSort() == Type.VOID) {
            out.add(new InsnNode(Opcodes.POP));
            out.add(new InsnNode(Opcodes.RETURN));
        } else {
            out.add(new VarInsnNode(Opcodes.ASTORE, resultSlot));
            emitVm2Unbox(out, returns, resultSlot);
        }

        method.instructions = out;
        method.maxLocals = localsSlot + 2;
        method.maxStack = 6;
        method.tryCatchBlocks = new ArrayList<org.objectweb.asm.tree.TryCatchBlockNode>();
        method.localVariables = null;
        method.visibleLocalVariableAnnotations = null;
        method.invisibleLocalVariableAnnotations = null;
    }

    private static void boxVm2(InsnList out, Type type) {
        switch (type.getSort()) {
            case Type.BOOLEAN:
            case Type.BYTE:
            case Type.CHAR:
            case Type.SHORT:
            case Type.INT:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf",
                        "(I)Ljava/lang/Integer;", false));
                break;
            case Type.LONG:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf",
                        "(J)Ljava/lang/Long;", false));
                break;
            case Type.FLOAT:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf",
                        "(F)Ljava/lang/Float;", false));
                break;
            case Type.DOUBLE:
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf",
                        "(D)Ljava/lang/Double;", false));
                break;
            default:
                break;
        }
    }

    private static void emitVm2Unbox(InsnList out, Type returns, int resultSlot) {
        switch (returns.getSort()) {
            case Type.BOOLEAN: {
                LabelNode numeric = new LabelNode();
                out.add(new VarInsnNode(Opcodes.ALOAD, resultSlot));
                out.add(new InsnNode(Opcodes.DUP));
                out.add(new TypeInsnNode(Opcodes.INSTANCEOF, "java/lang/Boolean"));
                out.add(new JumpInsnNode(Opcodes.IFEQ, numeric));
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Boolean"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Boolean",
                        "booleanValue", "()Z", false));
                out.add(new InsnNode(Opcodes.IRETURN));
                out.add(numeric);
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                        "intValue", "()I", false));
                out.add(new InsnNode(Opcodes.IRETURN));
                break;
            }
            case Type.CHAR: {
                LabelNode numeric = new LabelNode();
                out.add(new VarInsnNode(Opcodes.ALOAD, resultSlot));
                out.add(new InsnNode(Opcodes.DUP));
                out.add(new TypeInsnNode(Opcodes.INSTANCEOF, "java/lang/Character"));
                out.add(new JumpInsnNode(Opcodes.IFEQ, numeric));
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Character"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Character",
                        "charValue", "()C", false));
                out.add(new InsnNode(Opcodes.IRETURN));
                out.add(numeric);
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                        "intValue", "()I", false));
                out.add(new InsnNode(Opcodes.IRETURN));
                break;
            }
            case Type.BYTE:
            case Type.SHORT:
            case Type.INT:
                out.add(new VarInsnNode(Opcodes.ALOAD, resultSlot));
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                        "intValue", "()I", false));
                out.add(new InsnNode(Opcodes.IRETURN));
                break;
            case Type.LONG:
                out.add(new VarInsnNode(Opcodes.ALOAD, resultSlot));
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                        "longValue", "()J", false));
                out.add(new InsnNode(Opcodes.LRETURN));
                break;
            case Type.FLOAT:
                out.add(new VarInsnNode(Opcodes.ALOAD, resultSlot));
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                        "floatValue", "()F", false));
                out.add(new InsnNode(Opcodes.FRETURN));
                break;
            case Type.DOUBLE:
                out.add(new VarInsnNode(Opcodes.ALOAD, resultSlot));
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Number"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Number",
                        "doubleValue", "()D", false));
                out.add(new InsnNode(Opcodes.DRETURN));
                break;
            default:
                out.add(new VarInsnNode(Opcodes.ALOAD, resultSlot));
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, returns.getSort() == Type.ARRAY
                        ? returns.getDescriptor() : returns.getInternalName()));
                out.add(new InsnNode(Opcodes.ARETURN));
                break;
        }
    }

    private static final class IntList {
        private int[] values = new int[64];
        private int size;

        void add(int value) {
            if (size == values.length) {
                int[] grown = new int[values.length * 2];
                System.arraycopy(values, 0, grown, 0, values.length);
                values = grown;
            }
            values[size++] = value;
        }

        int get(int index) {
            return values[index];
        }

        int size() {
            return size;
        }

        int[] toArray() {
            int[] out = new int[size];
            System.arraycopy(values, 0, out, 0, size);
            return out;
        }
    }

    private static final class Payload {
        final IntList code = new IntList();
        final List<Object> constants = new ArrayList<Object>();
        final Map<Object, Integer> constantIndex = new LinkedHashMap<Object, Integer>();
        final Map<String, Integer> refIndex = new LinkedHashMap<String, Integer>();
        String[] refs = new String[0];

        int constant(Object value) {
            Integer index = constantIndex.get(value);
            if (index == null) {
                index = Integer.valueOf(constants.size());
                constants.add(value);
                constantIndex.put(value, index);
            }
            return index.intValue();
        }

        int ref(String value) {
            Integer index = refIndex.get(value);
            if (index == null) {
                index = Integer.valueOf(refIndex.size());
                refIndex.put(value, index);
            }
            return index.intValue();
        }

        void finish() {
            refs = refIndex.keySet().toArray(new String[0]);
        }

        int slots() {
            return code.size() + constants.size() + refs.length;
        }
    }

    private static MethodNode holderAccessor(String owner, String field, String accessor, String desc) {
        MethodNode method = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                accessor, "()" + desc, null, null);
        method.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, owner, field, desc));
        method.instructions.add(new InsnNode(Opcodes.ARETURN));
        method.maxStack = 1;
        method.maxLocals = 0;
        return method;
    }

    private static final class Shield {
        final String holderName;
        final String keyField;
        final String keyAccessor;
        final int[] keys;

        Shield(String holderName, String keyField, String keyAccessor, int[] keys) {
            this.holderName = holderName;
            this.keyField = keyField;
            this.keyAccessor = keyAccessor;
            this.keys = keys;
        }
    }

    private static final class Vm2Engine {
        final String name;
        final String entry;
        final String bootstrap;

        Vm2Engine(String name, String entry, String bootstrap) {
            this.name = name;
            this.entry = entry;
            this.bootstrap = bootstrap;
        }
    }

    private static final class Holder {
        final String name;
        final String codeField;
        final String constantField;
        final String refField;
        final String codeAccessor;
        final String constantAccessor;
        final String refAccessor;

        Holder(String name, String codeField, String constantField, String refField,
               String codeAccessor, String constantAccessor, String refAccessor) {
            this.name = name;
            this.codeField = codeField;
            this.constantField = constantField;
            this.refField = refField;
            this.codeAccessor = codeAccessor;
            this.constantAccessor = constantAccessor;
            this.refAccessor = refAccessor;
        }
    }

    private static final class HandlerEntry {
        final LabelNode start;
        final LabelNode end;
        final LabelNode handler;
        final String type;

        HandlerEntry(LabelNode start, LabelNode end, LabelNode handler, String type) {
            this.start = start;
            this.end = end;
            this.handler = handler;
            this.type = type;
        }
    }

    private static final class Vm2Holder {
        final String name;
        final String entryName;

        Vm2Holder(String name, String entryName) {
            this.name = name;
            this.entryName = entryName;
        }
    }

    private static final class Vm2Dispatch {
        final int payloadId;
        final String holder;
        final String entryName;

        Vm2Dispatch(int payloadId, String holder, String entryName) {
            this.payloadId = payloadId;
            this.holder = holder;
            this.entryName = entryName;
        }
    }

    private static final class Vm2Chunk {
        final String className;
        final String accessorName;

        Vm2Chunk(String className, String accessorName) {
            this.className = className;
            this.accessorName = accessorName;
        }
    }

    private static final class SkipMethod extends RuntimeException {
        SkipMethod(String message) {
            super(message);
        }
    }
}
