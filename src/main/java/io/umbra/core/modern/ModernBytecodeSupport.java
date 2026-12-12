package io.umbra.core.modern;

import io.umbra.core.engine.MappingSet;
import io.umbra.core.model.ClassPool;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.RecordComponentNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

public final class ModernBytecodeSupport {

    public static final String DESERIALIZE_LAMBDA = "$deserializeLambda$";

    public static final String LAMBDA_BODY_PREFIX = "lambda$";

    public static final String SERIALIZED_LAMBDA_DESCRIPTOR =
            "(Ljava/lang/invoke/SerializedLambda;)Ljava/lang/Object;";

    private static final String LAMBDA_METAFACTORY = "java/lang/invoke/LambdaMetafactory";
    private static final String STRING_CONCAT_FACTORY = "java/lang/invoke/StringConcatFactory";
    private static final String OBJECT_METHODS = "java/lang/runtime/ObjectMethods";
    private static final String MAKE_CONCAT = "makeConcat";
    private static final String MAKE_CONCAT_WITH_CONSTANTS = "makeConcatWithConstants";
    private static final String OBJECT_HASH_CODE = "hashCode";
    private static final String OBJECT_TO_STRING = "toString";

    private ModernBytecodeSupport() {
    }

    public static boolean isLambdaSerializationHook(String methodName) {
        if (methodName == null) {
            return false;
        }
        return DESERIALIZE_LAMBDA.equals(methodName) || methodName.startsWith(LAMBDA_BODY_PREFIX);
    }

    public static final class Report {

        public int records;

        public int sealed;

        public int nest;

        public int indy;

        public int skipped;
    }

    public static void linkRecordComponents(ClassNode node, MappingSet mappings, Report report) {
        if (node == null || node.recordComponents == null || node.recordComponents.isEmpty()) {
            return;
        }
        for (RecordComponentNode component : node.recordComponents) {
            FieldNode field = findField(node, component.name, component.descriptor);
            if (field == null) {
                report.skipped++;
                continue;
            }
            String mappedField = mappings.mappedField(field.name, field.desc);
            if (mappedField.equals(field.name)) {
                continue;
            }
            MethodNode accessor = findAccessor(node, component.name, component.descriptor);
            if (accessor == null) {
                report.skipped++;
                continue;
            }
            String mappedAccessor = mappings.mappedMethod(accessor.name, accessor.desc);
            if (!mappedAccessor.equals(mappedField)) {
                mappings.mapMethod(node.name, accessor.name, accessor.desc, mappedField);
            }
            report.records++;
        }
    }

    public static void rewriteInvokeDynamic(ClassNode node, ClassPool pool, MappingSet mappings,
                                            Set<String> memberRenamable, Report report) {
        if (node == null || node.methods == null) {
            return;
        }
        for (MethodNode method : node.methods) {
            if (method.instructions == null) {
                continue;
            }
            for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null;
                 insn = insn.getNext()) {
                if (!(insn instanceof InvokeDynamicInsnNode)) {
                    continue;
                }
                InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) insn;
                Handle bootstrap = indy.bsm;
                if (bootstrap == null) {
                    report.skipped++;
                    continue;
                }
                if (LAMBDA_METAFACTORY.equals(bootstrap.getOwner())) {
                    rewriteLambdaName(indy, pool, mappings, memberRenamable, report);
                } else if (STRING_CONCAT_FACTORY.equals(bootstrap.getOwner())) {

                    if (MAKE_CONCAT.equals(indy.name) || MAKE_CONCAT_WITH_CONSTANTS.equals(indy.name)) {
                        report.indy++;
                    } else {
                        report.skipped++;
                    }
                } else if (OBJECT_METHODS.equals(bootstrap.getOwner())) {
                    rewriteObjectMethodsRecipe(node, indy, mappings, report);
                }
            }
        }
    }

    public static void countRemappedAttributes(ClassNode node, MappingSet mappings, Report report) {
        if (node == null) {
            return;
        }
        if (node.permittedSubclasses != null) {
            for (String subclass : node.permittedSubclasses) {
                if (!mappings.mappedClass(subclass).equals(subclass)) {
                    report.sealed++;
                }
            }
        }
        if (node.nestHostClass != null
                && !mappings.mappedClass(node.nestHostClass).equals(node.nestHostClass)) {
            report.nest++;
        }
        if (node.nestMembers != null) {
            for (String member : node.nestMembers) {
                if (!mappings.mappedClass(member).equals(member)) {
                    report.nest++;
                }
            }
        }
    }

    public static void rewriteDeserializeLambda(ClassNode node, MappingSet mappings, Report report) {
        if (node == null || node.methods == null) {
            return;
        }
        String mappedName = mappings.mappedClass(node.name);
        if (mappedName.equals(node.name)) {
            return;
        }
        String mappedBinary = mappedName.replace('/', '.');
        String internalBinary = node.name.replace('/', '.');
        for (MethodNode method : node.methods) {
            if (!DESERIALIZE_LAMBDA.equals(method.name) || method.instructions == null) {
                continue;
            }
            for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null;
                 insn = insn.getNext()) {
                if (!(insn instanceof LdcInsnNode)) {
                    continue;
                }
                Object constant = ((LdcInsnNode) insn).cst;
                if (!(constant instanceof String)) {
                    continue;
                }
                String text = (String) constant;
                if (text.equals(node.name)) {
                    ((LdcInsnNode) insn).cst = mappedName;
                    report.indy++;
                } else if (text.equals(internalBinary)) {
                    ((LdcInsnNode) insn).cst = mappedBinary;
                    report.indy++;
                }
            }
        }
    }

    public static void rewriteAttributes(ClassNode node, Set<String> removedClasses, Report report) {
        if (node == null || removedClasses == null || removedClasses.isEmpty()) {
            return;
        }
        if (node.permittedSubclasses != null && !node.permittedSubclasses.isEmpty()) {
            List<String> kept = new ArrayList<String>(node.permittedSubclasses.size());
            for (String subclass : node.permittedSubclasses) {
                if (removedClasses.contains(subclass)) {
                    report.sealed++;
                } else {
                    kept.add(subclass);
                }
            }
            node.permittedSubclasses = kept.isEmpty() ? null : kept;
        }
        if (node.nestHostClass != null && removedClasses.contains(node.nestHostClass)) {
            node.nestHostClass = null;
            report.nest++;
        }
        if (node.nestMembers != null && !node.nestMembers.isEmpty()) {
            List<String> kept = new ArrayList<String>(node.nestMembers.size());
            for (String member : node.nestMembers) {
                if (removedClasses.contains(member)) {
                    report.nest++;
                } else {
                    kept.add(member);
                }
            }
            node.nestMembers = kept.isEmpty() ? null : kept;
        }
    }

    private static void rewriteLambdaName(InvokeDynamicInsnNode indy, ClassPool pool,
                                          MappingSet mappings, Set<String> memberRenamable,
                                          Report report) {
        Type returned = Type.getReturnType(indy.desc);
        if (returned.getSort() != Type.OBJECT) {
            report.skipped++;
            return;
        }
        ClassNode functionalInterface = pool.getClass(returned.getInternalName());
        if (functionalInterface == null || !memberRenamable.contains(functionalInterface.name)) {

            report.indy++;
            return;
        }
        String mapped = null;
        int matches = 0;
        for (MethodNode candidate : functionalInterface.methods) {
            if (!candidate.name.equals(indy.name)) {
                continue;
            }
            matches++;
            mapped = mappings.mappedMethod(candidate.name, candidate.desc);
        }
        if (matches != 1 || mapped == null) {
            report.skipped++;
            return;
        }
        if (!mapped.equals(indy.name)) {
            indy.name = mapped;
        }
        report.indy++;
    }

    private static void rewriteObjectMethodsRecipe(ClassNode node, InvokeDynamicInsnNode indy,
                                                   MappingSet mappings, Report report) {

        if (indy.bsmArgs == null || indy.bsmArgs.length < 2 || !(indy.bsmArgs[1] instanceof String)) {
            report.skipped++;
            return;
        }
        String recipe = (String) indy.bsmArgs[1];
        String[] components = recipe.split(";", -1);
        StringBuilder rebuilt = new StringBuilder(recipe.length() + 8);
        boolean changed = false;
        for (int i = 0; i < components.length; i++) {
            if (i > 0) {
                rebuilt.append(';');
            }
            String mapped = mappedComponentName(node, components[i], mappings);
            if (!mapped.equals(components[i])) {
                changed = true;
            }
            rebuilt.append(mapped);
        }
        if (changed) {
            indy.bsmArgs[1] = rebuilt.toString();
            report.records++;
        }
        report.indy++;
    }

    private static String mappedComponentName(ClassNode node, String componentName, MappingSet mappings) {
        if (node.recordComponents == null) {
            return componentName;
        }
        for (RecordComponentNode component : node.recordComponents) {
            if (!component.name.equals(componentName)) {
                continue;
            }
            FieldNode field = findField(node, component.name, component.descriptor);
            return field == null ? componentName : mappings.mappedField(field.name, field.desc);
        }
        return componentName;
    }

    private static FieldNode findField(ClassNode node, String name, String descriptor) {
        for (FieldNode field : node.fields) {
            if (field.name.equals(name) && field.desc.equals(descriptor)) {
                return field;
            }
        }
        FieldNode unique = null;
        for (FieldNode field : node.fields) {
            if (!field.desc.equals(descriptor)) {
                continue;
            }
            if (unique != null) {
                return null;
            }
            unique = field;
        }
        return unique;
    }

    private static MethodNode findAccessor(ClassNode node, String name, String descriptor) {
        String accessorDescriptor = "()" + descriptor;
        for (MethodNode method : node.methods) {
            if (method.name.equals(name) && method.desc.equals(accessorDescriptor)) {
                return method;
            }
        }
        MethodNode unique = null;
        for (MethodNode method : node.methods) {
            if (!method.desc.equals(accessorDescriptor)) {
                continue;
            }
            if (OBJECT_HASH_CODE.equals(method.name) && "()I".equals(method.desc)) {
                continue;
            }
            if (OBJECT_TO_STRING.equals(method.name) && "()Ljava/lang/String;".equals(method.desc)) {
                continue;
            }
            if (unique != null) {
                return null;
            }
            unique = method;
        }
        return unique;
    }
}
