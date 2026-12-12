package io.umbra.core.pass.impl.numberhash;

import io.umbra.core.util.AsmUtil;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

public final class RandomShiftNumberCodec implements NumberHashCodec {

    private static final int KIND_SHR = 0;
    private static final int KIND_SHL = 1;
    private static final int KIND_AND = 2;

    private final int starting;
    private final int[] kinds;
    private final int[] amounts;
    private final boolean[] fromStarting;
    private final int firstSeed;

    public RandomShiftNumberCodec(Random random) {
        this.starting = random.nextInt();
        int rounds = random.nextInt(4);
        this.kinds = new int[rounds];
        this.amounts = new int[rounds];
        this.fromStarting = new boolean[rounds];
        boolean switcher = false;
        for (int i = 0; i < rounds; i++) {
            int kind = random.nextInt(3);
            kinds[i] = kind;
            fromStarting[i] = switcher;
            if (switcher) {
                amounts[i] = starting;
            } else if (kind == KIND_AND) {
                amounts[i] = random.nextInt(254) + 1;
            } else {
                amounts[i] = random.nextInt(127) + 1;
            }
            switcher = !switcher;
        }
        this.firstSeed = fold(starting);
    }

    private int fold(int value) {
        int current = value;
        for (int i = 0; i < kinds.length; i++) {
            current = apply(current, i);
        }
        return current;
    }

    private int apply(int value, int index) {
        int amount = amounts[index];
        switch (kinds[index]) {
            case KIND_SHR:
                return value >> amount;
            case KIND_SHL:
                return value << amount;
            case KIND_AND:
            default:
                return value & amount;
        }
    }

    @Override
    public String name() {
        return "randomshift";
    }

    @Override
    public int encode(int value) {
        return value ^ firstSeed;
    }

    @Override
    public int decode(int value) {
        return value ^ firstSeed;
    }

    @Override
    public InsnList emitDecode(InsnList out, int slotBudget) {
        AsmUtil.pushInt(out, starting);
        for (int i = 0; i < kinds.length; i++) {
            AsmUtil.pushInt(out, amounts[i]);
            switch (kinds[i]) {
                case KIND_SHR:
                    out.add(new InsnNode(Opcodes.ISHR));
                    break;
                case KIND_SHL:
                    out.add(new InsnNode(Opcodes.ISHL));
                    break;
                case KIND_AND:
                default:
                    out.add(new InsnNode(Opcodes.IAND));
                    break;
            }
        }
        out.add(new InsnNode(Opcodes.IXOR));
        return out;
    }

    @Override
    public int stackNeed() {
        return 2;
    }

    @Override
    public boolean prefersSpill() {
        return false;
    }

    @Override
    public void useSpillSlot(int slot) {

    }

    @Override
    public boolean bijective() {
        return true;
    }

    @Override
    public String domain() {
        return Hashes.DOMAIN_FULL;
    }

    public String program() {
        List<String> parts = new ArrayList<String>();
        for (int i = 0; i < kinds.length; i++) {
            String op = kinds[i] == KIND_SHR ? ">>" : (kinds[i] == KIND_SHL ? "<<" : "&");
            parts.add(op + amounts[i]);
        }
        return "start=0x" + Integer.toHexString(starting)
                + " seed=0x" + Integer.toHexString(firstSeed)
                + " chain=[" + join(parts) + "]";
    }

    private static String join(List<String> parts) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) {
                out.append(", ");
            }
            out.append(parts.get(i));
        }
        return out.toString();
    }
}
