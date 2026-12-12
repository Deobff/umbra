package io.umbra.core.runtime;

import io.umbra.core.util.AsmUtil;
import io.umbra.core.util.NameGenerator;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.JarURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public final class TemplateScrubber {

    private static final int LCG_MULTIPLIER = 1103515245;
    private static final int LCG_INCREMENT = 12345;
    private static final String[] SCAN_ROOTS = {
            "io/umbra/core/runtime/"
    };

    private static final String[] BUILTIN_RESERVED = {
            "main", "loadClass", "findClass", "findLibrary", "getResource", "getResourceAsStream",
            "getPackage", "getPackages", "toString", "hashCode", "equals", "compareTo", "run",
            "call", "close", "clone", "finalize", "readObject", "writeObject", "readResolve",
            "writeReplace", "valueOf", "values", "getInstance", "iterator", "size", "next",
            "hasNext", "invoke", "initialize", "init", "start", "stop", "destroy",
            "serialVersionUID", "rootOrNull", "carrier", "challenge", "guard", "watch",
            "runSealed", "nativeDecrypt", "d", "e", "check", "attest", "onDetection",
            "detected", "nativeCheck", "nativeInit", "nativeSelfTest", "nativeToken",
            "nativeNext", "deriveKey", "setHandshake", "keyRoot", "keyRoot2", "ensureLoaded",
            "decodePayload", "decodeCodeLibrary", "mask", "defineClass0", "installCodeLibraryBytes",
            "installCodeLibrary", "bindNames", "bindOwnNames", "verifyLoader",
            "verifyChallenge", "register", "assertLoaded", "gateChallenge", "gateAttest",
            "gateTick", "installHostRoot", "bootstrap", "bootstrapVirtual", "bootstrapString",
            "bootstrapFieldGetStatic", "bootstrapFieldGet", "bootstrapFieldSetStatic",
            "bootstrapFieldSet", "entry", "execute", "dispatch"
    };

    private static final String[] PRIVATE_PROTOCOL = {
            "nativeCheck", "carrier", "challenge", "guard", "watch", "runSealed",
            "nativeDecrypt", "d", "e"
    };

    private static final Object RESERVED_LOCK = new Object();
    private static Set<String> reservedNames;
    private static boolean reservedComplete;

    private TemplateScrubber() {
    }

    public static final class Plan {
        public final Map<String, String> fields = new LinkedHashMap<String, String>();
        public final Map<String, String> methods = new LinkedHashMap<String, String>();
        public boolean renamesEnabled = true;
    }

    public static final class Result {
        public int fieldsRenamed;
        public int methodsRenamed;
        public int stringsEncoded;
        public int constantsEncoded;
        public boolean renamesEnabled = true;
    }

    public static Plan plan(ClassNode node, long seed, Set<String> inheritedMethods) {
        Plan plan = new Plan();
        if (node == null) {
            plan.renamesEnabled = false;
            return plan;
        }
        Set<String> reserved = reservedNames();
        if (reserved == null) {
            plan.renamesEnabled = false;
            return plan;
        }
        Random random = new Random(mix(seed, node.name));
        NameGenerator names = new NameGenerator(random, "");
        Set<String> taken = takenNames(node);
        for (FieldNode field : node.fields) {
            if (field.name.indexOf('$') >= 0 || reserved.contains(field.name)) {
                continue;
            }
            plan.fields.put(memberKey(field.name, field.desc), freshName(names, random, taken));
        }
        Map<String, String> byName = new HashMap<String, String>();
        for (MethodNode method : node.methods) {
            if (method.name.startsWith("<") || method.name.indexOf('$') >= 0) {
                continue;
            }
            if ((method.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) != 0) {
                continue;
            }
            boolean isPrivate = (method.access & Opcodes.ACC_PRIVATE) != 0;
            boolean isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
            if (isPrivate) {
                if (privateProtocol(method.name)) {
                    continue;
                }
            } else {
                if (reserved.contains(method.name)) {
                    continue;
                }
                if (!isStatic && (inheritedMethods == null
                        || inheritedMethods.contains(method.name + method.desc))) {
                    continue;
                }
            }
            String replacement = byName.get(method.name);
            if (replacement == null) {
                replacement = freshName(names, random, taken);
                byName.put(method.name, replacement);
            }
            plan.methods.put(memberKey(method.name, method.desc), replacement);
        }
        return plan;
    }

    public static Result apply(ClassNode node, Plan plan, long seed) {
        Result result = new Result();
        if (node == null || plan == null) {
            result.renamesEnabled = false;
            return result;
        }
        Random random = new Random(mix(seed ^ 0x5DEECE66DL, node.name));
        NameGenerator names = new NameGenerator(random, "");
        stripAttributes(node);
        node.access &= ~Opcodes.ACC_SYNTHETIC;
        result.renamesEnabled = plan.renamesEnabled;
        if (plan.renamesEnabled) {
            for (FieldNode field : node.fields) {
                String replacement = plan.fields.get(memberKey(field.name, field.desc));
                if (replacement != null) {
                    field.name = replacement;
                    result.fieldsRenamed++;
                }
            }
            for (MethodNode method : node.methods) {
                String replacement = plan.methods.get(memberKey(method.name, method.desc));
                if (replacement != null) {
                    method.name = replacement;
                    result.methodsRenamed++;
                }
            }
        }
        encodeConstants(node, random, names, result);
        return result;
    }

    public static void rewriteReferences(ClassNode node, Map<String, Plan> plans) {
        if (node == null || plans.isEmpty()) {
            return;
        }
        for (MethodNode method : node.methods) {
            if (method.instructions == null) {
                continue;
            }
            for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; ) {
                AbstractInsnNode next = insn.getNext();
                if (insn instanceof FieldInsnNode) {
                    FieldInsnNode access = (FieldInsnNode) insn;
                    Plan plan = plans.get(access.owner);
                    if (plan != null) {
                        String replacement = plan.fields.get(memberKey(access.name, access.desc));
                        if (replacement != null) {
                            access.name = replacement;
                        }
                    }
                } else if (insn instanceof MethodInsnNode) {
                    MethodInsnNode call = (MethodInsnNode) insn;
                    Plan plan = plans.get(call.owner);
                    if (plan != null) {
                        String replacement = plan.methods.get(memberKey(call.name, call.desc));
                        if (replacement != null) {
                            call.name = replacement;
                        }
                    }
                } else if (insn instanceof InvokeDynamicInsnNode) {
                    InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) insn;
                    indy.bsm = mapHandle(indy.bsm, plans);
                    for (int i = 0; i < indy.bsmArgs.length; i++) {
                        indy.bsmArgs[i] = mapConstant(indy.bsmArgs[i], plans);
                    }
                } else if (insn instanceof LdcInsnNode) {
                    LdcInsnNode ldc = (LdcInsnNode) insn;
                    Object mapped = mapConstant(ldc.cst, plans);
                    if (mapped != null && mapped != ldc.cst) {
                        ldc.cst = mapped;
                    }
                }
                insn = next;
            }
        }
    }

    private static long mix(long seed, String name) {
        long value = seed ^ 0x9E3779B97F4A7C15L;
        if (name != null) {
            for (int i = 0; i < name.length(); i++) {
                value = value * 0x100000001B3L + name.charAt(i);
                value ^= value >>> 29;
            }
        }
        return value;
    }

    private static Set<String> takenNames(ClassNode node) {
        Set<String> taken = new HashSet<String>();
        for (FieldNode field : node.fields) {
            taken.add(field.name);
        }
        for (MethodNode method : node.methods) {
            taken.add(method.name);
        }
        return taken;
    }

    private static String freshName(NameGenerator names, Random random, Set<String> taken) {
        for (int attempt = 0; attempt < 1000; attempt++) {
            String candidate = names.random(2 + random.nextInt(3));
            if (!taken.contains(candidate) && !NameGenerator.isKeyword(candidate)) {
                taken.add(candidate);
                return candidate;
            }
        }
        String fallback = names.random(12);
        taken.add(fallback);
        return fallback;
    }

    private static boolean privateProtocol(String name) {
        for (int i = 0; i < PRIVATE_PROTOCOL.length; i++) {
            if (PRIVATE_PROTOCOL[i].equals(name)) {
                return true;
            }
        }
        return false;
    }

    private static String memberKey(String name, String desc) {
        return name + "(" + desc + ")";
    }

    private static Object mapConstant(Object constant, Map<String, Plan> plans) {
        if (constant instanceof Handle) {
            return mapHandle((Handle) constant, plans);
        }
        if (constant instanceof ConstantDynamic) {
            ConstantDynamic dynamic = (ConstantDynamic) constant;
            Handle bsm = mapHandle(dynamic.getBootstrapMethod(), plans);
            Object[] args = new Object[dynamic.getBootstrapMethodArgumentCount()];
            boolean changed = bsm != dynamic.getBootstrapMethod();
            for (int i = 0; i < args.length; i++) {
                Object original = dynamic.getBootstrapMethodArgument(i);
                args[i] = mapConstant(original, plans);
                if (args[i] != original) {
                    changed = true;
                }
            }
            if (!changed) {
                return dynamic;
            }
            try {
                return new ConstantDynamic(dynamic.getName(), dynamic.getDescriptor(), bsm, args);
            } catch (RuntimeException unsupported) {
                return dynamic;
            }
        }
        return constant;
    }

    private static Handle mapHandle(Handle handle, Map<String, Plan> plans) {
        if (handle == null) {
            return null;
        }
        Plan plan = plans.get(handle.getOwner());
        if (plan == null) {
            return handle;
        }
        int tag = handle.getTag();
        String replacement;
        if (tag == Opcodes.H_GETFIELD || tag == Opcodes.H_PUTFIELD
                || tag == Opcodes.H_GETSTATIC || tag == Opcodes.H_PUTSTATIC) {
            replacement = plan.fields.get(memberKey(handle.getName(), handle.getDesc()));
        } else {
            replacement = plan.methods.get(memberKey(handle.getName(), handle.getDesc()));
        }
        if (replacement == null || replacement.equals(handle.getName())) {
            return handle;
        }
        return new Handle(tag, handle.getOwner(), replacement, handle.getDesc(), handle.isInterface());
    }

    public static int stripDiagnostics(ClassNode node) {
        if (node == null) {
            return 0;
        }
        int stripped = 0;
        for (MethodNode method : node.methods) {
            if (!"say".equals(method.name) && !"diag".equals(method.name)
                    && !"trace".equals(method.name)) {
                continue;
            }
            if (!"()V".equals(method.desc) && !"(Ljava/lang/String;)V".equals(method.desc)) {
                continue;
            }
            if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
                continue;
            }
            InsnList body = new InsnList();
            body.add(new InsnNode(Opcodes.RETURN));
            method.instructions = body;
            if (method.tryCatchBlocks != null) {
                method.tryCatchBlocks.clear();
            }
            if (method.localVariables != null) {
                method.localVariables.clear();
            }
            stripped++;
        }
        return stripped;
    }

    private static void stripAttributes(ClassNode node) {
        node.sourceFile = null;
        node.sourceDebug = null;
        node.signature = null;
        node.outerClass = null;
        node.outerMethod = null;
        node.outerMethodDesc = null;
        node.nestHostClass = null;
        node.nestMembers = null;
        node.permittedSubclasses = null;
        node.recordComponents = null;
        node.module = null;
        node.attrs = null;
        node.visibleAnnotations = null;
        node.invisibleAnnotations = null;
        node.visibleTypeAnnotations = null;
        node.invisibleTypeAnnotations = null;
        if (node.innerClasses != null) {
            node.innerClasses.clear();
        }
        for (FieldNode field : node.fields) {
            field.signature = null;
            field.attrs = null;
            field.visibleAnnotations = null;
            field.invisibleAnnotations = null;
            field.visibleTypeAnnotations = null;
            field.invisibleTypeAnnotations = null;
        }
        for (MethodNode method : node.methods) {
            method.signature = null;
            method.attrs = null;
            method.annotationDefault = null;
            method.parameters = null;
            method.visibleAnnotations = null;
            method.invisibleAnnotations = null;
            method.visibleTypeAnnotations = null;
            method.invisibleTypeAnnotations = null;
            method.visibleParameterAnnotations = null;
            method.invisibleParameterAnnotations = null;
            method.visibleAnnotableParameterCount = 0;
            method.invisibleAnnotableParameterCount = 0;
            method.visibleLocalVariableAnnotations = null;
            method.invisibleLocalVariableAnnotations = null;
            if (method.localVariables != null) {
                method.localVariables.clear();
            }
        }
    }

    private static void encodeConstants(ClassNode node, Random random, NameGenerator names,
                                        Result result) {
        List<MethodNode> siteOwners = new ArrayList<MethodNode>();
        List<LdcInsnNode> sites = new ArrayList<LdcInsnNode>();
        List<String> values = new ArrayList<String>();
        List<FieldNode> constantFields = new ArrayList<FieldNode>();
        List<Object> constantValues = new ArrayList<Object>();
        for (MethodNode method : node.methods) {
            if (method.instructions == null) {
                continue;
            }
            for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null;
                 insn = insn.getNext()) {
                if (insn instanceof LdcInsnNode) {
                    Object constant = ((LdcInsnNode) insn).cst;
                    if (constant instanceof String) {
                        siteOwners.add(method);
                        sites.add((LdcInsnNode) insn);
                        values.add((String) constant);
                    }
                }
            }
        }
        for (FieldNode field : node.fields) {
            if (field.value != null) {
                constantFields.add(field);
                constantValues.add(field.value);
            }
        }
        if (sites.isEmpty() && constantFields.isEmpty()) {
            return;
        }
        String decoderName = uniqueMember(node, names, random);
        String tableName = uniqueMember(node, names, random);
        String keyName = uniqueMember(node, names, random);
        int classKey = random.nextInt();
        Literals literals = new Literals(random);
        int[] offsets = new int[values.size()];
        int[] seeds = new int[values.size()];
        for (int i = 0; i < values.size(); i++) {
            Encoded encoded = literals.add(values.get(i));
            offsets[i] = encoded.offset;
            seeds[i] = encoded.seed;
        }
        for (int i = 0; i < sites.size(); i++) {
            LdcInsnNode site = sites.get(i);
            InsnList replacement = decoderCall(node.name, decoderName, keyName, classKey,
                    offsets[i], values.get(i).length(), seeds[i]);
            siteOwners.get(i).instructions.insertBefore(site, replacement);
            siteOwners.get(i).instructions.remove(site);
        }
        result.stringsEncoded = sites.size();
        List<InsnList> assignments = new ArrayList<InsnList>();
        for (int i = 0; i < constantFields.size(); i++) {
            FieldNode field = constantFields.get(i);
            Object value = constantValues.get(i);
            InsnList assignment = constantAssignment(node, field, value, random, decoderName,
                    keyName, classKey, literals);
            field.value = null;
            if (assignment.size() > 0) {
                assignments.add(assignment);
                result.constantsEncoded++;
            }
        }
        InsnList prologue = new InsnList();
        boolean tableNeeded = literals.size() > 0;
        if (tableNeeded) {
            prologue.add(keyInitializer(node, keyName, classKey));
            prologue.add(tableInitializer(node, tableName, literals));
        }
        for (InsnList assignment : assignments) {
            prologue.add(assignment);
        }
        if (prologue.size() > 0) {
            clinit(node).instructions.insert(prologue);
        }
        if (tableNeeded) {
            node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC
                    | Opcodes.ACC_FINAL, tableName, "[I", null, null));
            node.fields.add(new FieldNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC
                    | Opcodes.ACC_FINAL, keyName, "I", null, null));
            node.methods.add(decoder(node, decoderName, tableName, keyName));
        }
    }

    private static MethodNode clinit(ClassNode node) {
        for (MethodNode method : node.methods) {
            if ("<clinit>".equals(method.name)) {
                if (method.instructions == null) {
                    method.instructions = new InsnList();
                }
                return method;
            }
        }
        MethodNode created = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        created.instructions = new InsnList();
        created.instructions.add(new InsnNode(Opcodes.RETURN));
        node.methods.add(created);
        return created;
    }

    private static String uniqueMember(ClassNode node, NameGenerator names, Random random) {
        return freshName(names, random, takenNames(node));
    }

    private static InsnList decoderCall(String owner, String decoderName, String keyName,
                                        int classKey, int offset, int length, int seed) {
        InsnList code = new InsnList();
        AsmUtil.pushInt(code, ((offset << 12) | (length & 0xFFF)) ^ classKey);
        AsmUtil.pushInt(code, seed);
        code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, owner, decoderName,
                "(II)Ljava/lang/String;", false));
        return code;
    }

    private static InsnList keyInitializer(ClassNode node, String keyName, int classKey) {
        InsnList code = new InsnList();
        AsmUtil.pushInt(code, classKey);
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, node.name, keyName, "I"));
        return code;
    }

    private static InsnList tableInitializer(ClassNode node, String tableName, Literals literals) {
        InsnList code = new InsnList();
        AsmUtil.pushInt(code, literals.size());
        code.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        for (int i = 0; i < literals.size(); i++) {
            code.add(new InsnNode(Opcodes.DUP));
            AsmUtil.pushInt(code, i);
            AsmUtil.pushInt(code, literals.word(i));
            code.add(new InsnNode(Opcodes.IASTORE));
        }
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, node.name, tableName, "[I"));
        return code;
    }

    private static InsnList constantAssignment(ClassNode node, FieldNode field, Object value,
                                               Random random, String decoderName, String keyName,
                                               int classKey, Literals literals) {
        InsnList code = new InsnList();
        int kind = Type.getType(field.desc).getSort();
        if (kind == Type.OBJECT && "Ljava/lang/String;".equals(field.desc) && value instanceof String) {
            String text = (String) value;
            Encoded encoded = literals.add(text);
            code.add(decoderCall(node.name, decoderName, keyName, classKey, encoded.offset,
                    text.length(), encoded.seed));
        } else if (kind == Type.INT || kind == Type.SHORT || kind == Type.BYTE || kind == Type.CHAR
                || kind == Type.BOOLEAN) {
            if (!(value instanceof Number)) {
                return code;
            }
            int raw = ((Number) value).intValue();
            int mask = random.nextInt() | 1;
            AsmUtil.pushInt(code, raw ^ mask);
            AsmUtil.pushInt(code, mask);
            code.add(new InsnNode(Opcodes.IXOR));
            if (kind == Type.BOOLEAN) {
                LabelNode truthy = new LabelNode();
                LabelNode done = new LabelNode();
                code.add(new JumpInsnNode(Opcodes.IFNE, truthy));
                code.add(new InsnNode(Opcodes.ICONST_0));
                code.add(new JumpInsnNode(Opcodes.GOTO, done));
                code.add(truthy);
                code.add(new InsnNode(Opcodes.ICONST_1));
                code.add(done);
            } else if (kind == Type.SHORT) {
                code.add(new InsnNode(Opcodes.I2S));
            } else if (kind == Type.BYTE) {
                code.add(new InsnNode(Opcodes.I2B));
            } else if (kind == Type.CHAR) {
                code.add(new InsnNode(Opcodes.I2C));
            }
        } else if (kind == Type.LONG && value instanceof Long) {
            long mask = random.nextLong() | 1L;
            code.add(new LdcInsnNode(Long.valueOf(((Long) value).longValue() ^ mask)));
            code.add(new LdcInsnNode(Long.valueOf(mask)));
            code.add(new InsnNode(Opcodes.LXOR));
        } else if (kind == Type.FLOAT && value instanceof Float) {
            int bits = Float.floatToRawIntBits(((Float) value).floatValue());
            int mask = random.nextInt();
            AsmUtil.pushInt(code, bits ^ mask);
            AsmUtil.pushInt(code, mask);
            code.add(new InsnNode(Opcodes.IXOR));
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Float",
                    "intBitsToFloat", "(I)F", false));
        } else if (kind == Type.DOUBLE && value instanceof Double) {
            long bits = Double.doubleToRawLongBits(((Double) value).doubleValue());
            long mask = random.nextLong();
            code.add(new LdcInsnNode(Long.valueOf(bits ^ mask)));
            code.add(new LdcInsnNode(Long.valueOf(mask)));
            code.add(new InsnNode(Opcodes.LXOR));
            code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Double",
                    "longBitsToDouble", "(J)D", false));
        } else {
            return code;
        }
        code.add(new FieldInsnNode(Opcodes.PUTSTATIC, node.name, field.name, field.desc));
        return code;
    }

    private static MethodNode decoder(ClassNode node, String decoderName, String tableName,
                                      String keyName) {
        MethodNode method = new MethodNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
                decoderName, "(II)Ljava/lang/String;", null, null);
        InsnList code = method.instructions;
        code.add(new VarInsnNode(Opcodes.ILOAD, 0));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, node.name, keyName, "I"));
        code.add(new InsnNode(Opcodes.IXOR));
        code.add(new VarInsnNode(Opcodes.ISTORE, 2));
        code.add(new VarInsnNode(Opcodes.ILOAD, 2));
        AsmUtil.pushInt(code, 0xFFF);
        code.add(new InsnNode(Opcodes.IAND));
        code.add(new VarInsnNode(Opcodes.ISTORE, 3));
        code.add(new VarInsnNode(Opcodes.ILOAD, 2));
        code.add(new IntInsnNode(Opcodes.BIPUSH, 12));
        code.add(new InsnNode(Opcodes.IUSHR));
        AsmUtil.pushInt(code, 0xFFFFF);
        code.add(new InsnNode(Opcodes.IAND));
        code.add(new VarInsnNode(Opcodes.ISTORE, 4));
        code.add(new VarInsnNode(Opcodes.ILOAD, 3));
        code.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_CHAR));
        code.add(new VarInsnNode(Opcodes.ASTORE, 5));
        code.add(new VarInsnNode(Opcodes.ILOAD, 1));
        code.add(new VarInsnNode(Opcodes.ISTORE, 6));
        code.add(new InsnNode(Opcodes.ICONST_0));
        code.add(new VarInsnNode(Opcodes.ISTORE, 7));
        LabelNode loop = new LabelNode();
        LabelNode end = new LabelNode();
        code.add(loop);
        code.add(new VarInsnNode(Opcodes.ILOAD, 7));
        code.add(new VarInsnNode(Opcodes.ILOAD, 3));
        code.add(new JumpInsnNode(Opcodes.IF_ICMPGE, end));
        code.add(new VarInsnNode(Opcodes.ILOAD, 6));
        code.add(new LdcInsnNode(Integer.valueOf(LCG_MULTIPLIER)));
        code.add(new InsnNode(Opcodes.IMUL));
        code.add(new LdcInsnNode(Integer.valueOf(LCG_INCREMENT)));
        code.add(new InsnNode(Opcodes.IADD));
        code.add(new VarInsnNode(Opcodes.ISTORE, 6));
        code.add(new VarInsnNode(Opcodes.ALOAD, 5));
        code.add(new VarInsnNode(Opcodes.ILOAD, 7));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, node.name, tableName, "[I"));
        code.add(new VarInsnNode(Opcodes.ILOAD, 4));
        code.add(new VarInsnNode(Opcodes.ILOAD, 7));
        code.add(new InsnNode(Opcodes.ICONST_1));
        code.add(new InsnNode(Opcodes.ISHR));
        code.add(new InsnNode(Opcodes.IADD));
        code.add(new InsnNode(Opcodes.IALOAD));
        code.add(new VarInsnNode(Opcodes.ILOAD, 7));
        code.add(new InsnNode(Opcodes.ICONST_1));
        code.add(new InsnNode(Opcodes.IAND));
        code.add(new IntInsnNode(Opcodes.BIPUSH, 16));
        code.add(new InsnNode(Opcodes.IMUL));
        code.add(new InsnNode(Opcodes.IUSHR));
        code.add(new VarInsnNode(Opcodes.ILOAD, 6));
        code.add(new IntInsnNode(Opcodes.BIPUSH, 16));
        code.add(new InsnNode(Opcodes.IUSHR));
        code.add(new InsnNode(Opcodes.IXOR));
        code.add(new InsnNode(Opcodes.I2C));
        code.add(new InsnNode(Opcodes.CASTORE));
        code.add(new IincInsnNode(7, 1));
        code.add(new JumpInsnNode(Opcodes.GOTO, loop));
        code.add(end);
        code.add(new TypeInsnNode(Opcodes.NEW, "java/lang/String"));
        code.add(new InsnNode(Opcodes.DUP));
        code.add(new VarInsnNode(Opcodes.ALOAD, 5));
        code.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/String", "<init>", "([C)V",
                false));
        code.add(new InsnNode(Opcodes.ARETURN));
        method.maxStack = 8;
        method.maxLocals = 8;
        return method;
    }

    private static final class Encoded {
        private final int offset;
        private final int seed;

        Encoded(int offset, int seed) {
            this.offset = offset;
            this.seed = seed;
        }
    }

    private static final class Literals {
        private final Random random;
        private final List<Integer> words = new ArrayList<Integer>();
        private Integer pending;

        Literals(Random random) {
            this.random = random;
        }

        int size() {
            return words.size();
        }

        int word(int index) {
            return words.get(index).intValue();
        }

        Encoded add(String value) {
            if (pending != null) {
                append(0);
            }
            int offset = words.size();
            int seed = random.nextInt();
            int state = seed;
            for (int i = 0; i < value.length(); i++) {
                state = state * LCG_MULTIPLIER + LCG_INCREMENT;
                append((value.charAt(i) ^ (state >>> 16)) & 0xFFFF);
            }
            if (pending != null) {
                append(0);
            }
            return new Encoded(offset, seed);
        }

        private void append(int code) {
            if (pending == null) {
                pending = Integer.valueOf(code & 0xFFFF);
            } else {
                words.add(Integer.valueOf(pending.intValue() | ((code & 0xFFFF) << 16)));
                pending = null;
            }
        }
    }

    private static Set<String> reservedNames() {
        Set<String> local = reservedNames;
        if (local != null || reservedComplete) {
            return local;
        }
        synchronized (RESERVED_LOCK) {
            if (reservedNames == null && !reservedComplete) {
                Set<String> scanned = scanCoreStrings();
                if (scanned == null) {
                    reservedComplete = true;
                } else {
                    reservedNames = scanned;
                }
            }
            return reservedNames;
        }
    }

    private static Set<String> scanCoreStrings() {
        Set<String> strings = new HashSet<String>(Arrays.asList(BUILTIN_RESERVED));
        try {
            Class<?> anchor = TemplateScrubber.class;
            URL location = anchor.getProtectionDomain().getCodeSource().getLocation();
            if (location == null) {
                return null;
            }
            File root = "file".equals(location.getProtocol()) ? new File(location.toURI()) : null;
            if (root != null && root.isFile()) {
                return scanJar(root, strings) ? strings : null;
            }
            if (root != null && root.isDirectory()) {
                File core = new File(root, "io" + File.separator + "umbra" + File.separator + "core");
                File runtime = new File(core, "runtime");
                if (!runtime.isDirectory()) {
                    return null;
                }
                collectFromDirectory(runtime, strings);
                return strings;
            }
            URL coreUrl = anchor.getResource("/io/umbra/core");
            if (coreUrl == null || !"jar".equals(coreUrl.getProtocol())) {
                return null;
            }
            JarURLConnection connection = (JarURLConnection) coreUrl.openConnection();
            connection.setUseCaches(false);
            JarFile jar = connection.getJarFile();
            try {
                return scanJar(jar, strings) ? strings : null;
            } finally {
                jar.close();
            }
        } catch (Throwable unavailable) {
            return null;
        }
    }

    private static boolean scanJar(File file, Set<String> strings) throws Exception {
        JarFile jar = new JarFile(file);
        try {
            return scanJar(jar, strings);
        } finally {
            jar.close();
        }
    }

    private static boolean scanJar(JarFile jar, Set<String> strings) throws Exception {
        boolean found = false;
        Enumeration<JarEntry> entries = jar.entries();
        while (entries.hasMoreElements()) {
            JarEntry entry = entries.nextElement();
            String name = entry.getName();
            if (entry.isDirectory() || !name.endsWith(".class") || !underRoots(name)) {
                continue;
            }
            found = true;
            InputStream in = jar.getInputStream(entry);
            try {
                collect(readAll(in), strings);
            } finally {
                in.close();
            }
        }
        return found;
    }

    private static boolean underRoots(String entryName) {
        for (int i = 0; i < SCAN_ROOTS.length; i++) {
            if (entryName.startsWith(SCAN_ROOTS[i])) {
                return true;
            }
        }
        return false;
    }

    private static boolean looksUpMemberByName(String owner, String name) {
        if ("java/lang/Class".equals(owner)) {
            return "getMethod".equals(name) || "getDeclaredMethod".equals(name)
                    || "getField".equals(name) || "getDeclaredField".equals(name);
        }
        if ("java/lang/invoke/MethodHandles$Lookup".equals(owner)) {
            return name.startsWith("find");
        }
        return false;
    }

    private static void collectFromDirectory(File directory, Set<String> strings) throws Exception {
        File[] files = directory.listFiles();
        if (files == null) {
            return;
        }
        for (File file : files) {
            if (file.isDirectory()) {
                collectFromDirectory(file, strings);
            } else if (file.getName().endsWith(".class")) {
                FileInputStream in = new FileInputStream(file);
                try {
                    collect(readAll(in), strings);
                } finally {
                    in.close();
                }
            }
        }
    }

    private static void collect(byte[] bytes, final Set<String> strings) {
        try {
            new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                 String signature, String[] exceptions) {
                    return new MethodVisitor(Opcodes.ASM9) {
                        private final java.util.ArrayDeque<String> recent =
                                new java.util.ArrayDeque<String>();

                        @Override
                        public void visitLdcInsn(Object value) {
                            if (value instanceof String) {
                                recent.addLast((String) value);
                                if (recent.size() > 8) {
                                    recent.removeFirst();
                                }
                            }
                        }

                        @Override
                        public void visitMethodInsn(int opcode, String owner, String method,
                                                    String methodDesc, boolean itf) {
                            if (looksUpMemberByName(owner, method)) {
                                strings.addAll(recent);
                            }
                        }

                        @Override
                        public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                            return stringsVisitor();
                        }
                    };
                }

                @Override
                public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                    return stringsVisitor();
                }

                @Override
                public FieldVisitor visitField(int access, String name, String descriptor,
                                               String signature, Object value) {
                    if (value instanceof String) {
                        strings.add((String) value);
                    }
                    return null;
                }

                private AnnotationVisitor stringsVisitor() {
                    return new AnnotationVisitor(Opcodes.ASM9) {
                        @Override
                        public void visit(String name, Object value) {
                            if (value instanceof String) {
                                strings.add((String) value);
                            }
                        }
                    };
                }
            }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        } catch (RuntimeException ignored) {
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream(4096);
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) >= 0) {
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }
}
