package io.umbra.core.pass.impl.flowints;

import io.umbra.core.pass.impl.flow.RuntimeTable;
import io.umbra.core.util.AsmUtil;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.Map;
import java.util.Random;
import java.util.TreeMap;

public final class FlowIntEmitter {

    private final RuntimeTable table;
    private final Random random;
    private final int stateLocal;
    private final int methodSeed;
    private final boolean confuse;
    private final int confusePercent;
    private final RuntimeTable.Pair seedPair;
    private int tableConstants;
    private int fallbackConstants;

    public FlowIntEmitter(RuntimeTable table, Random random, int stateLocal, int methodSeed,
                          boolean confuse, int confusePercent) {
        this.table = table;
        this.random = random;
        this.stateLocal = stateLocal;
        this.methodSeed = methodSeed;
        this.confuse = confuse;
        this.confusePercent = Math.max(0, Math.min(100, confusePercent));
        this.seedPair = table == null ? null : table.pair(methodSeed);
    }

    public int stateLocal() {
        return stateLocal;
    }

    public int methodSeed() {
        return methodSeed;
    }

    public int tableConstants() {
        return tableConstants;
    }

    public int fallbackConstants() {
        return fallbackConstants;
    }

    public void emitConst(InsnList out, int value) {
        if (table != null) {
            RuntimeTable.Pair pair = table.pair(value);
            if (pair != null) {
                table.emitInt(out, pair);
                tableConstants++;
                return;
            }
        }
        AsmUtil.pushInt(out, value);
        fallbackConstants++;
    }

    private void emitSeedConst(InsnList out) {
        if (table != null && seedPair != null) {
            table.emitInt(out, seedPair);
            tableConstants++;
            return;
        }
        AsmUtil.pushInt(out, methodSeed);
        fallbackConstants++;
    }

    public void emitSeed(InsnList out, int value) {
        emitConst(out, value);
        out.add(new VarInsnNode(Opcodes.ISTORE, stateLocal));
    }

    public void emitAdvance(InsnList out, int from, int to) {
        if (confuse && random.nextInt(100) < confusePercent) {
            emitConfusedAdvance(out, from, to);
            return;
        }
        emitLinearAdvance(out, from, to);
    }

    private void emitLinearAdvance(InsnList out, int from, int to) {
        int a = oddMultiplier();
        int b = to - from * a;
        out.add(new VarInsnNode(Opcodes.ILOAD, stateLocal));
        emitConst(out, a);
        out.add(new InsnNode(Opcodes.IMUL));
        emitConst(out, b);
        out.add(new InsnNode(Opcodes.IADD));
        out.add(new VarInsnNode(Opcodes.ISTORE, stateLocal));
    }

    private int oddMultiplier() {
        int a = random.nextInt() | 1;
        if (a == 1) {
            a = 3;
        }
        return a;
    }

    private void emitConfusedAdvance(InsnList out, int from, int to) {
        LabelNode dispatch = new LabelNode();
        LabelNode real = new LabelNode();
        LabelNode decoyA = new LabelNode();
        LabelNode decoyB = new LabelNode();
        LabelNode exit = new LabelNode();

        int spareA = uniqueKey(from, 0);
        int spareB = uniqueKey(from, spareA);
        TreeMap<Integer, LabelNode> cases = new TreeMap<Integer, LabelNode>();
        cases.put(Integer.valueOf(from), real);
        cases.put(Integer.valueOf(spareA), decoyA);
        cases.put(Integer.valueOf(spareB), decoyB);
        int[] keys = new int[cases.size()];
        LabelNode[] labels = new LabelNode[cases.size()];
        int cursor = 0;
        for (Map.Entry<Integer, LabelNode> entry : cases.entrySet()) {
            keys[cursor] = entry.getKey().intValue();
            labels[cursor] = entry.getValue();
            cursor++;
        }

        out.add(dispatch);
        out.add(new VarInsnNode(Opcodes.ILOAD, stateLocal));
        out.add(new LookupSwitchInsnNode(decoyA, keys, labels));
        out.add(real);
        emitLinearAdvance(out, from, to);
        out.add(new JumpInsnNode(Opcodes.GOTO, exit));
        out.add(decoyA);
        out.add(new VarInsnNode(Opcodes.ILOAD, stateLocal));
        emitConst(out, random.nextInt());
        out.add(new InsnNode(Opcodes.IXOR));
        out.add(new VarInsnNode(Opcodes.ISTORE, stateLocal));
        out.add(new JumpInsnNode(Opcodes.GOTO, exit));
        out.add(decoyB);
        out.add(new VarInsnNode(Opcodes.ILOAD, stateLocal));
        emitConst(out, random.nextInt());
        out.add(new InsnNode(Opcodes.IXOR));
        out.add(new VarInsnNode(Opcodes.ISTORE, stateLocal));
        out.add(new JumpInsnNode(Opcodes.GOTO, exit));
        out.add(exit);
    }

    private int uniqueKey(int avoid, int avoidToo) {
        int candidate = random.nextInt();
        int guard = 0;
        while ((candidate == avoid || (avoidToo != 0 && candidate == avoidToo)) && guard++ < 64) {
            candidate = ~candidate ^ 0x5BF03635;
        }
        if (candidate == avoid || candidate == avoidToo) {
            candidate = avoid ^ 0x9E3779B9;
        }
        return candidate;
    }

    public void emitIntSite(InsnList out, int blockState, int target) {
        out.add(new VarInsnNode(Opcodes.ILOAD, stateLocal));
        emitSeedConst(out);
        out.add(new InsnNode(Opcodes.IOR));
        emitConst(out, (blockState | methodSeed) ^ target);
        out.add(new InsnNode(Opcodes.IXOR));
    }

    public void emitLongSite(InsnList out, int blockState, long target) {
        long mask = blockState & 0xFFFFFFFFL;
        long low = (target & 0xFFFFFFFFL) ^ mask;
        long high = (target >>> 32) ^ mask;
        long obfuscated = low | (high << 32);
        emitLongConst(out, obfuscated);
        out.add(new InsnNode(Opcodes.DUP2));
        AsmUtil.pushInt(out, 32);
        out.add(new InsnNode(Opcodes.LSHL));
        AsmUtil.pushInt(out, 32);
        out.add(new InsnNode(Opcodes.LUSHR));
        out.add(new VarInsnNode(Opcodes.ILOAD, stateLocal));
        out.add(new InsnNode(Opcodes.I2L));
        out.add(new LdcInsnNode(Long.valueOf(0xFFFFFFFFL)));
        out.add(new InsnNode(Opcodes.LAND));
        out.add(new InsnNode(Opcodes.LXOR));
        out.add(new InsnNode(Opcodes.DUP2_X2));
        out.add(new InsnNode(Opcodes.POP2));
        AsmUtil.pushInt(out, 32);
        out.add(new InsnNode(Opcodes.LUSHR));
        out.add(new VarInsnNode(Opcodes.ILOAD, stateLocal));
        out.add(new InsnNode(Opcodes.I2L));
        out.add(new LdcInsnNode(Long.valueOf(0xFFFFFFFFL)));
        out.add(new InsnNode(Opcodes.LAND));
        out.add(new InsnNode(Opcodes.LXOR));
        AsmUtil.pushInt(out, 32);
        out.add(new InsnNode(Opcodes.LSHL));
        out.add(new InsnNode(Opcodes.LOR));
    }

    private void emitLongConst(InsnList out, long value) {
        if (table != null && table.emitLong(out, value)) {
            tableConstants += 2;
            return;
        }
        out.add(new LdcInsnNode(Long.valueOf(value)));
        fallbackConstants++;
    }

    public static int intValue(AbstractInsnNode insn) {
        int opcode = insn.getOpcode();
        if (opcode >= Opcodes.ICONST_M1 && opcode <= Opcodes.ICONST_5) {
            return opcode - Opcodes.ICONST_0;
        }
        if (opcode == Opcodes.BIPUSH || opcode == Opcodes.SIPUSH) {
            return ((IntInsnNode) insn).operand;
        }
        if (insn instanceof LdcInsnNode) {
            Object constant = ((LdcInsnNode) insn).cst;
            if (constant instanceof Integer) {
                return ((Integer) constant).intValue();
            }
        }
        throw new IllegalArgumentException("not an int push");
    }

    public static long longValue(AbstractInsnNode insn) {
        int opcode = insn.getOpcode();
        if (opcode == Opcodes.LCONST_0) {
            return 0L;
        }
        if (opcode == Opcodes.LCONST_1) {
            return 1L;
        }
        if (insn instanceof LdcInsnNode) {
            Object constant = ((LdcInsnNode) insn).cst;
            if (constant instanceof Long) {
                return ((Long) constant).longValue();
            }
        }
        throw new IllegalArgumentException("not a long push");
    }
}
