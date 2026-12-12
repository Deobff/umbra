package io.umbra.core.pass.impl.opaque;

public final class SeedSite {

    public static final int OPERAND_LOCAL = 0;

    public static final int OPERAND_ZERO = 1;

    public static final int OPERAND_PRIVATE = 2;

    public final int outcome;
    public final int starting;
    public final int operand;
    public final int privateValue;

    public SeedSite(int outcome, int starting, int operand, int privateValue) {
        this.outcome = outcome;
        this.starting = starting;
        this.operand = operand;
        this.privateValue = privateValue;
    }

    public int mask() {
        return outcome ^ starting;
    }
}
