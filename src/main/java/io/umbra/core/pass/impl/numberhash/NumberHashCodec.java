package io.umbra.core.pass.impl.numberhash;

import org.objectweb.asm.tree.InsnList;

public interface NumberHashCodec {

    String name();

    int encode(int value);

    int decode(int value);

    InsnList emitDecode(InsnList out, int slotBudget);

    int stackNeed();

    boolean prefersSpill();

    void useSpillSlot(int slot);

    boolean bijective();

    String domain();
}
