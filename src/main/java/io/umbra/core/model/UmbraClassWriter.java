package io.umbra.core.model;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;

public final class UmbraClassWriter extends ClassWriter {

    private final Hierarchy hierarchy;

    public UmbraClassWriter(int flags, Hierarchy hierarchy) {
        super(flags);
        this.hierarchy = hierarchy;
    }

    @Override
    protected String getCommonSuperClass(String type1, String type2) {
        return hierarchy.getCommonSuperClass(type1, type2);
    }

    public static byte[] toBytesWithoutComputation(ClassNode node, Hierarchy hierarchy) {
        UmbraClassWriter writer = new UmbraClassWriter(0, hierarchy);
        node.accept(writer);
        return writer.toByteArray();
    }

    public static byte[] toBytesPreservingFrames(ClassNode node, Hierarchy hierarchy) {
        UmbraClassWriter writer = new UmbraClassWriter(ClassWriter.COMPUTE_MAXS, hierarchy);
        node.accept(writer);
        return writer.toByteArray();
    }

    public static byte[] toBytes(ClassNode node, Hierarchy hierarchy) {
        try {
            UmbraClassWriter writer = new UmbraClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS, hierarchy);
            node.accept(writer);
            return writer.toByteArray();
        } catch (RuntimeException first) {
            if ((node.version & 0xFFFF) >= Opcodes.V1_6) {
                throw first;
            }
            UmbraClassWriter writer = new UmbraClassWriter(ClassWriter.COMPUTE_MAXS, hierarchy);
            node.accept(writer);
            return writer.toByteArray();
        }
    }
}
