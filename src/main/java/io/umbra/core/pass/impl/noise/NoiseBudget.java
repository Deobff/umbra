package io.umbra.core.pass.impl.noise;

public final class NoiseBudget {

    private final int perClassLimit;
    private final int globalLimit;
    private int used;

    public NoiseBudget(int perClassLimit, int globalLimit) {
        this.perClassLimit = Math.max(0, perClassLimit);
        this.globalLimit = Math.max(0, globalLimit);
    }

    public int perClassLimit() {
        return perClassLimit;
    }

    public int globalLimit() {
        return globalLimit;
    }

    public int remaining() {
        return Math.max(0, globalLimit - used);
    }

    public int used() {
        return used;
    }

    public boolean charge(int bytes) {
        if (bytes < 0) {
            return false;
        }
        if (used + bytes > globalLimit) {
            return false;
        }
        used += bytes;
        return true;
    }
}
