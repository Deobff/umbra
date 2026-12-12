package io.umbra.core.pass.impl.integer;

import org.objectweb.asm.tree.InsnList;

import java.util.Random;

public abstract class IntMask<T extends IntMask<T>> {

    protected int value;

    public abstract int apply(int num);

    public abstract InsnList insns();

    public int applyInverse(int num) {
        throw new UnsupportedOperationException(
                "No implementation for applyInverse in class (" + getClass().getName() + ")");
    }

    public T ofValue(int value) {
        this.value = value;
        return self();
    }

    public T ofRandomValue(Random random, int bound) {
        this.value = random.nextInt(bound);
        return self();
    }

    public T ofRandomValue(Random random) {
        this.value = random.nextInt();
        return self();
    }

    @SuppressWarnings("unchecked")
    private T self() {
        return (T) this;
    }

    public int value() {
        return value;
    }

    public abstract String family();

    public boolean invertible() {
        try {
            applyInverse(0);
            return true;
        } catch (UnsupportedOperationException expected) {
            return false;
        }
    }

    @Override
    public String toString() {
        return family() + "(0x" + Integer.toHexString(value) + ")";
    }
}
