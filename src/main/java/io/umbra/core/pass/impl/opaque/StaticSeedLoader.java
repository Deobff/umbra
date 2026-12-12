package io.umbra.core.pass.impl.opaque;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.MethodInsnNode;

public final class StaticSeedLoader implements SeedLoader {

    @Override
    public String name() {
        return "static";
    }

    @Override
    public boolean needsHelper() {
        return true;
    }

    @Override
    public void install(ClassState state) {
        XorHelper.install(state, XorHelper.plain(state.swapped()), 2, 2);
    }

    @Override
    public void pushValue(InsnList out, ClassState state, int local, SeedSite site) {
        Operands.push(out, state, local, site);
        state.pushConstant(out, site.mask());
        out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, state.node().name,
                state.helperName(), "(II)I", false));
    }

    @Override
    public void materialize(ClassState state) {
    }
}
