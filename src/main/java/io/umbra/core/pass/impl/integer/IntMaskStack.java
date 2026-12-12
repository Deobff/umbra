package io.umbra.core.pass.impl.integer;

import io.umbra.core.pass.impl.integer.masks.AddMask;
import io.umbra.core.pass.impl.integer.masks.AndMask;
import io.umbra.core.pass.impl.integer.masks.DivMask;
import io.umbra.core.pass.impl.integer.masks.LeftShiftMask;
import io.umbra.core.pass.impl.integer.masks.MulMask;
import io.umbra.core.pass.impl.integer.masks.NegMask;
import io.umbra.core.pass.impl.integer.masks.OrMask;
import io.umbra.core.pass.impl.integer.masks.RightShiftMask;
import io.umbra.core.pass.impl.integer.masks.SubMask;
import io.umbra.core.pass.impl.integer.masks.UShiftRightMask;
import io.umbra.core.pass.impl.integer.masks.XorMask;
import io.umbra.core.util.AsmUtil;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;

public final class IntMaskStack {

    public static final int OPERAND_BOUND = Character.MAX_VALUE;

    public static final int LOOP_MIN_KEYS = 4;
    public static final int LOOP_MAX_KEYS = 32;

    private static final int LOOP_KEY_BOUND = 256;

    private final List<IntMask<?>> masks;
    private final int[] loopKeys;

    private IntMaskStack(List<IntMask<?>> masks, int[] loopKeys) {
        this.masks = masks;
        this.loopKeys = loopKeys;
    }

    public static IntMaskStack of(IntMask<?>... masks) {
        List<IntMask<?>> list = new ArrayList<IntMask<?>>(masks.length);
        for (int i = 0; i < masks.length; i++) {
            if (masks[i] == null) {
                throw new IllegalArgumentException("null mask at index " + i);
            }
            list.add(masks[i]);
        }
        return new IntMaskStack(list, null);
    }

    public static IntMaskStack random(Random random, int count, boolean allowNonInvertible) {
        if (random == null) {
            throw new IllegalArgumentException("random");
        }
        List<IntMask<?>> list = new ArrayList<IntMask<?>>(Math.max(0, count));
        for (int i = 0; i < count; i++) {
            list.add(nextMask(random, allowNonInvertible));
        }
        return new IntMaskStack(list, null);
    }

    public static IntMaskStack randomLoop(Random random, int count, boolean allowNonInvertible) {
        return random(random, count, allowNonInvertible).withLoopKeys(random);
    }

    public IntMaskStack withLoopKeys(Random random) {
        if (random == null) {
            throw new IllegalArgumentException("random");
        }
        int length = LOOP_MIN_KEYS + random.nextInt(LOOP_MAX_KEYS - LOOP_MIN_KEYS + 1);
        int[] keys = new int[length];
        for (int i = 0; i < length; i++) {
            keys[i] = random.nextInt(LOOP_KEY_BOUND);
        }
        return new IntMaskStack(masks, keys);
    }

    public IntMaskStack withLoopKeys(int[] keys) {
        if (keys == null || keys.length == 0) {
            throw new IllegalArgumentException("empty loop key table");
        }
        return new IntMaskStack(masks, keys.clone());
    }

    private static IntMask<?> nextMask(Random random, boolean allowNonInvertible) {
        if (!allowNonInvertible) {
            switch (random.nextInt(3)) {
                case 0:
                    return new XorMask().ofRandomValue(random, OPERAND_BOUND);
                case 1:
                    return new AddMask().ofRandomValue(random, OPERAND_BOUND);
                default:
                    return new SubMask().ofRandomValue(random, OPERAND_BOUND);
            }
        }
        switch (random.nextInt(11)) {
            case 0:
                return new AddMask().ofRandomValue(random, OPERAND_BOUND);
            case 1:
                return new SubMask().ofRandomValue(random, OPERAND_BOUND);
            case 2:
                return new MulMask().ofRandomValue(random);
            case 3:

                return new DivMask().ofValue(1 + random.nextInt(OPERAND_BOUND));
            case 4:
                return new UShiftRightMask().ofValue(random.nextInt(32));
            case 5:
                return new RightShiftMask().ofValue(random.nextInt(32));
            case 6:
                return new LeftShiftMask().ofValue(random.nextInt(32));
            case 7:
                return new XorMask().ofRandomValue(random, OPERAND_BOUND);
            case 8:
                return new OrMask().ofRandomValue(random);
            case 9:
                return new AndMask().ofRandomValue(random);
            default:
                return new NegMask();
        }
    }

    public int size() {
        return masks.size();
    }

    public boolean isEmpty() {
        return masks.isEmpty();
    }

    public List<IntMask<?>> masks() {
        return Collections.unmodifiableList(masks);
    }

    public int apply(int n) {
        int value = n;
        for (int i = 0; i < masks.size(); i++) {
            value = masks.get(i).apply(value);
        }
        return value;
    }

    public int applyInverse(int n) {
        int value = n;
        for (int i = masks.size() - 1; i >= 0; i--) {
            value = masks.get(i).applyInverse(value);
        }
        return value;
    }

    public int applyLooped(int n, int index) {
        return apply(n) ^ keyAt(index);
    }

    public int applyLoopedInverse(int n, int index) {
        return applyInverse(n ^ keyAt(index));
    }

    public int keyAt(int index) {
        if (loopKeys == null) {
            throw new IllegalStateException("chain has no loop key table");
        }
        int slot = index % loopKeys.length;
        if (slot < 0) {
            slot = 0;
        }
        return loopKeys[slot];
    }

    public int[] loopKeys() {
        return loopKeys == null ? null : loopKeys.clone();
    }

    public boolean hasLoop() {
        return loopKeys != null;
    }

    public boolean invertible() {
        for (int i = 0; i < masks.size(); i++) {
            if (!masks.get(i).invertible()) {
                return false;
            }
        }
        return true;
    }

    public String families() {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < masks.size(); i++) {
            if (i > 0) {
                out.append('+');
            }
            out.append(masks.get(i).family());
        }
        return out.toString();
    }

    public InsnList dump() {
        InsnList out = new InsnList();
        for (int i = 0; i < masks.size(); i++) {
            out.add(masks.get(i).insns());
        }
        return out;
    }

    public InsnList dumpWithLocal(int slot) {
        if (slot < 0) {
            throw new IllegalArgumentException("negative local slot " + slot);
        }
        InsnList out = new InsnList();
        for (int i = 0; i < masks.size(); i++) {
            out.add(masks.get(i).insns());
            out.add(new VarInsnNode(Opcodes.ISTORE, slot));
            out.add(new VarInsnNode(Opcodes.ILOAD, slot));
        }
        return out;
    }

    public InsnList dumpWithIndex(int slot) {
        if (loopKeys == null) {
            throw new IllegalStateException("chain has no loop key table: call withLoopKeys first");
        }
        if (slot < 0) {
            throw new IllegalArgumentException("negative local slot " + slot);
        }
        InsnList out = new InsnList();
        LabelNode end = new LabelNode();
        LabelNode[] routes = new LabelNode[loopKeys.length];
        for (int i = 0; i < routes.length; i++) {
            routes[i] = new LabelNode();
        }
        out.add(new VarInsnNode(Opcodes.ILOAD, slot));
        AsmUtil.pushInt(out, loopKeys.length);
        out.add(new InsnNode(Opcodes.IREM));
        out.add(new TableSwitchInsnNode(0, loopKeys.length - 1, routes[0], routes));
        for (int i = 0; i < routes.length; i++) {
            out.add(routes[i]);
            AsmUtil.pushInt(out, loopKeys[i]);
            out.add(new JumpInsnNode(Opcodes.GOTO, end));
        }
        out.add(end);
        out.add(new InsnNode(Opcodes.IXOR));
        return out;
    }

    public InsnList dumpLooped(int slot) {
        InsnList out = new InsnList();
        out.add(dump());
        out.add(dumpWithIndex(slot));
        return out;
    }

    public String describe() {
        StringBuilder out = new StringBuilder("masks=").append(masks.size());
        out.append(" [").append(families()).append(']');
        out.append(" invertible=").append(invertible());
        if (loopKeys != null) {
            out.append(" loopKeys=").append(loopKeys.length).append(Arrays.toString(loopKeys));
        }
        return out.toString();
    }

    @Override
    public String toString() {
        return describe();
    }
}
