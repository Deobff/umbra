package io.umbra.core.pass.impl.opaque;

import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.MethodNode;

public interface PredicateRenderer {

    String name();

    void emitGuard(InsnList out, InsnList deferred, MethodNode method, ClassState state, int local,
                   int value, boolean junk, boolean throwDead);
}
