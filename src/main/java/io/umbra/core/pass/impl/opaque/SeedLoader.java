package io.umbra.core.pass.impl.opaque;

import org.objectweb.asm.tree.InsnList;

public interface SeedLoader {

    String name();

    boolean needsHelper();

    void install(ClassState state);

    void pushValue(InsnList out, ClassState state, int local, SeedSite site);

    void materialize(ClassState state);
}
