package io.umbra.core.rules;

import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

public interface RuleSet {

    boolean keepClass(ClassNode node);

    boolean keepClass(String internalName);

    boolean softKeepClass(ClassNode node);

    boolean transformClass(ClassNode node);

    boolean allowClassRename(ClassNode node);

    boolean keepMethod(String owner, MethodNode method);

    boolean keepField(String owner, FieldNode field);

    boolean allowMethodRename(String owner, MethodNode method);

    boolean allowFieldRename(String owner, FieldNode field);

    default boolean skipBodyTransform(String owner) {
        return false;
    }

    boolean hasKeepAnnotation(ClassNode node);

    boolean hasKeepAnnotation(MethodNode method);

    boolean hasKeepAnnotation(FieldNode field);
}
