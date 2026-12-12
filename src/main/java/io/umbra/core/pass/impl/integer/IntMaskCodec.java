package io.umbra.core.pass.impl.integer;

import io.umbra.core.api.PassContext;
import io.umbra.core.pass.impl.integer.masks.AddMask;
import io.umbra.core.pass.impl.integer.masks.SubMask;
import io.umbra.core.pass.impl.integer.masks.XorMask;
import io.umbra.core.util.AsmUtil;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

public final class IntMaskCodec {

    public static final String OPTION_ENABLED = "integer.masks";

    public static final String OPTION_COUNT = "integer.masks.count";

    public static final String OPTION_RANDOM_SIZE = "integer.masks.random";

    public static final String OPTION_NONINVERTIBLE = "integer.masks.noninvertible";

    public static final int DEFAULT_MIN_MASKS = 3;
    public static final int DEFAULT_MAX_MASKS = 7;

    private static final long SITE_SALT = 0x9E3779B97F4A7C15L;

    private final PassContext context;
    private final String ownerName;
    private final boolean enabled;
    private final int nominalCount;
    private final boolean randomSize;
    private final boolean allowNonInvertible;
    private final long overflowSeed;
    private final List<IntMaskStack> stacks;
    private final Map<Integer, IntMaskStack> overflow = new HashMap<Integer, IntMaskStack>();
    private final IntegerMaskStats stats = new IntegerMaskStats();

    private IntMaskCodec(PassContext context, String ownerName, boolean enabled, int nominalCount,
                         boolean randomSize, boolean allowNonInvertible, Random classRandom,
                         int siteCount) {
        this.context = context;
        this.ownerName = ownerName;
        this.enabled = enabled;
        this.nominalCount = nominalCount;
        this.randomSize = randomSize;
        this.allowNonInvertible = allowNonInvertible;
        this.stacks = new ArrayList<IntMaskStack>(enabled ? siteCount : 0);
        if (!enabled) {

            this.overflowSeed = 0L;
            return;
        }

        this.overflowSeed = classRandom.nextLong();
        for (int site = 0; site < siteCount; site++) {
            this.stacks.add(build(classRandom));
        }
    }

    public static IntMaskCodec create(PassContext context, ClassNode owner, Random classRandom,
                                      int siteCount) {
        if (context == null) {
            throw new IllegalArgumentException("context");
        }
        if (classRandom == null) {
            throw new IllegalArgumentException("classRandom");
        }
        boolean on = context.config().optionBool(OPTION_ENABLED, false);
        int count = context.config().optionInt(OPTION_COUNT, 0);
        boolean randomSize = context.config().optionBool(OPTION_RANDOM_SIZE, true);
        boolean nonInvertible = context.config().optionBool(OPTION_NONINVERTIBLE, false);
        IntMaskCodec codec = new IntMaskCodec(context, owner == null ? null : owner.name,
                on && count > 0, Math.max(1, count), randomSize, nonInvertible, classRandom,
                Math.max(0, siteCount));
        if (codec.enabled && context.log() != null) {
            context.log().debug("int-mask: %s sites=%d chain=%s nonInvertible=%s",
                    codec.ownerName, Integer.valueOf(siteCount),
                    codec.randomSize ? (DEFAULT_MIN_MASKS + ".." + DEFAULT_MAX_MASKS)
                            : String.valueOf(codec.nominalCount),
                    Boolean.valueOf(codec.allowNonInvertible));
        }
        return codec;
    }

    private IntMaskStack build(Random random) {
        int size = randomSize
                ? DEFAULT_MIN_MASKS + random.nextInt(DEFAULT_MAX_MASKS - DEFAULT_MIN_MASKS + 1)
                : nominalCount;
        IntMaskStack chain = IntMaskStack.random(random, size, allowNonInvertible);
        if (!chain.invertible()) {

            chain = IntMaskStack.random(random, size, false);
            stats.swapped();
            if (context != null && context.log() != null) {
                context.log().debug("int-mask: %s drew a non-invertible chain, swapped it", ownerName);
            }
        }
        stats.record(chain);
        return chain;
    }

    private IntMaskStack stackFor(int site) {
        int key = Math.max(0, site);
        if (key < stacks.size()) {
            return stacks.get(key);
        }
        Integer boxed = Integer.valueOf(key);
        IntMaskStack chain = overflow.get(boxed);
        if (chain == null) {

            Random derived = new Random(overflowSeed * SITE_SALT + key);
            chain = build(derived);
            overflow.put(boxed, chain);
        }
        return chain;
    }

    public boolean enabled() {
        return enabled;
    }

    public int nominalCount() {
        return nominalCount;
    }

    public int siteCount() {
        return stacks.size();
    }

    public IntMaskStack stack(int site) {
        return stackFor(site);
    }

    public int encode(int original, int site) {
        if (!enabled) {
            return original;
        }
        return stackFor(site).applyInverse(original);
    }

    public long encodeLong(long original, int site) {
        if (!enabled) {
            return original;
        }
        return inverseLong(stackFor(site), original);
    }

    public int encodeLongLow(long original, int site) {
        return (int) encodeLong(original, site);
    }

    public int encodeLongHigh(long original, int site) {
        return (int) (encodeLong(original, site) >>> 32);
    }

    public InsnList emitDecode(int site) {
        if (!enabled) {
            return new InsnList();
        }
        return stackFor(site).dump();
    }

    public InsnList emitDecodeLong(int site) {
        InsnList out = new InsnList();
        if (!enabled) {
            return out;
        }
        List<IntMask<?>> masks = stackFor(site).masks();
        for (int i = 0; i < masks.size(); i++) {
            IntMask<?> mask = masks.get(i);
            AsmUtil.pushInt(out, mask.value());
            out.add(new InsnNode(Opcodes.I2L));
            out.add(new InsnNode(longOpcode(mask)));
        }
        return out;
    }

    public String statsKey() {
        for (int i = 0; i < stacks.size(); i++) {
            if (stacks.get(i).hasLoop()) {
                return "mask+loop";
            }
        }
        for (IntMaskStack chain : overflow.values()) {
            if (chain.hasLoop()) {
                return "mask+loop";
            }
        }
        return "mask";
    }

    public IntegerMaskStats stats() {
        return stats;
    }

    public String describeSite(int site) {
        return "site=" + site + " " + stackFor(site).describe();
    }

    private static long inverseLong(IntMaskStack chain, long value) {
        List<IntMask<?>> masks = chain.masks();
        long result = value;
        for (int i = masks.size() - 1; i >= 0; i--) {
            IntMask<?> mask = masks.get(i);
            long operand = mask.value();
            if (mask instanceof XorMask) {
                result ^= operand;
            } else if (mask instanceof AddMask) {
                result -= operand;
            } else if (mask instanceof SubMask) {
                result += operand;
            } else {
                throw new UnsupportedOperationException(
                        "long domain has no implementation for mask family (" + mask.family() + ")");
            }
        }
        return result;
    }

    private static int longOpcode(IntMask<?> mask) {
        if (mask instanceof XorMask) {
            return Opcodes.LXOR;
        }
        if (mask instanceof AddMask) {
            return Opcodes.LADD;
        }
        if (mask instanceof SubMask) {
            return Opcodes.LSUB;
        }
        throw new UnsupportedOperationException(
                "long domain has no implementation for mask family (" + mask.family() + ")");
    }
}
