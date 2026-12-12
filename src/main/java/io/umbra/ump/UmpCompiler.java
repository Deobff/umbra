package io.umbra.ump;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class UmpCompiler {

    private static final int HEADER = 64;
    private static final int MAX_FIELDS = 16;

    private UmpCompiler() {
    }

    public static byte[] compile(byte[] classBytes) throws IOException {
        return compile(Arrays.asList(classBytes));
    }

    public static byte[] compile(List<byte[]> inputs) throws IOException {
        List<ClassNode> classes = new ArrayList<ClassNode>();
        Map<String, ClassNode> byName = new LinkedHashMap<String, ClassNode>();
        for (byte[] bytes : inputs) {
            ClassNode node = new ClassNode();
            new ClassReader(bytes).accept(node, 0);
            if (byName.containsKey(node.name)) {
                throw new IOException("duplicate class " + node.name);
            }
            classes.add(node);
            byName.put(node.name, node);
        }
        Map<String, Integer> classIds = new LinkedHashMap<String, Integer>();
        for (int i = 0; i < classes.size(); i++) classIds.put(classes.get(i).name, i);
        Map<String, Integer> fieldIds = new LinkedHashMap<String, Integer>();
        for (ClassNode node : classes) {
            for (FieldNode field : node.fields) {
                if (!isSupportedField(field.desc)) {
                    throw new IOException("unsupported field type " + field.desc + " on " + field.name);
                }
                String key = node.name + "." + field.name;
                if (!fieldIds.containsKey(key)) fieldIds.put(key, fieldIds.size());
            }
        }
        if (fieldIds.size() > MAX_FIELDS) {
            throw new IOException("too many fields (" + fieldIds.size() + ")");
        }
        List<ClassMethod> methods = new ArrayList<ClassMethod>();
        Map<String, Integer> methodIds = new LinkedHashMap<String, Integer>();
        int entry = -1;
        for (ClassNode node : classes) {
            for (MethodNode method : node.methods) {
                if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0
                        || method.name.startsWith("<")) {
                    continue;
                }
                String key = node.name + "." + method.name + method.desc;
                methodIds.put(key, methods.size());
                ClassMethod item = new ClassMethod();
                item.owner = node;
                item.method = method;
                item.classId = classIds.get(node.name);
                item.argc = Type.getArgumentTypes(method.desc).length
                        + ((method.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1);
                methods.add(item);
                if ("main".equals(method.name) && "([Ljava/lang/String;)V".equals(method.desc)) {
                    entry = methods.size() - 1;
                }
            }
        }
        if (entry < 0) {
            throw new IOException("no main(String[]) in the input classes");
        }
        List<String> strings = new ArrayList<String>();
        Map<String, Integer> stringIds = new LinkedHashMap<String, Integer>();
        StringTable table = new StringTable(strings, stringIds);
        for (ClassNode node : classes) table.id(node.name);
        for (String key : fieldIds.keySet()) table.id(key.substring(key.indexOf('.') + 1));
        for (ClassMethod item : methods) table.id(item.method.name);
        List<byte[]> codes = new ArrayList<byte[]>();
        for (ClassMethod item : methods) {
            codes.add(new CodeBuilder(item, classes, byName, classIds, fieldIds, methodIds, table)
                    .build(item.method));
        }
        int classOffset = HEADER;
        int methodOffset = classOffset + classes.size() * 16;
        int stringOffset = methodOffset + methods.size() * 24;
        ByteArrayOutputStream stringTable = new ByteArrayOutputStream();
        for (String value : strings) {
            byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
            writeInt(stringTable, bytes.length);
            stringTable.write(bytes);
        }
        int codeOffset = stringOffset + stringTable.size();
        int codeSize = 0;
        int[] codeOffsets = new int[codes.size()];
        for (int i = 0; i < codes.size(); i++) {
            codeOffsets[i] = codeOffset + codeSize;
            codeSize += codes.get(i).length;
        }
        byte[] module = new byte[codeOffset + codeSize];
        writeInt(module, 0, 0x21504D55);
        writeInt(module, 4, 1);
        writeInt(module, 8, entry);
        writeInt(module, 12, classes.size());
        writeInt(module, 16, methods.size());
        writeInt(module, 20, strings.size());
        writeInt(module, 24, codeSize);
        writeInt(module, 28, codeOffset);
        writeInt(module, 32, classOffset);
        writeInt(module, 36, methodOffset);
        writeInt(module, 40, stringOffset);
        int cursor = classOffset;
        for (ClassNode node : classes) {
            int fieldLimit = fieldLimit(node, byName, fieldIds);
            writeInt(module, cursor, stringIds.get(node.name));
            writeInt(module, cursor + 4, superId(node, classIds));
            writeInt(module, cursor + 8, fieldLimit);
            writeInt(module, cursor + 12, 0);
            cursor += 16;
        }
        cursor = methodOffset;
        for (int i = 0; i < methods.size(); i++) {
            ClassMethod item = methods.get(i);
            writeInt(module, cursor, item.classId);
            writeInt(module, cursor + 4, stringIds.get(item.method.name));
            writeInt(module, cursor + 8, (item.method.access & Opcodes.ACC_STATIC) != 0 ? 1 : 0);
            module[cursor + 12] = (byte) Math.min(64, item.method.maxStack);
            module[cursor + 13] = (byte) Math.min(32, item.method.maxLocals);
            module[cursor + 14] = (byte) Math.min(32, item.argc);
            module[cursor + 15] = 0;
            writeInt(module, cursor + 16, codeOffsets[i]);
            writeInt(module, cursor + 20, codes.get(i).length);
            cursor += 24;
        }
        byte[] stringBytes = stringTable.toByteArray();
        System.arraycopy(stringBytes, 0, module, stringOffset, stringBytes.length);
        int position = codeOffset;
        for (byte[] code : codes) {
            System.arraycopy(code, 0, module, position, code.length);
            position += code.length;
        }
        return module;
    }

    private static boolean isSupportedField(String desc) {
        return "I".equals(desc) || desc.startsWith("L") || desc.startsWith("[");
    }

    private static int superId(ClassNode node, Map<String, Integer> classIds) throws IOException {
        if (node.superName == null || "java/lang/Object".equals(node.superName)) return -1;
        Integer id = classIds.get(node.superName);
        if (id == null) {
            throw new IOException("superclass " + node.superName + " is not in the UMP module");
        }
        return id.intValue();
    }

    private static int fieldLimit(ClassNode node, Map<String, ClassNode> byName,
                                  Map<String, Integer> fieldIds) {
        int limit = 0;
        ClassNode cursor = node;
        while (cursor != null) {
            for (FieldNode field : cursor.fields) {
                Integer id = fieldIds.get(cursor.name + "." + field.name);
                if (id != null) limit = Math.max(limit, id.intValue() + 1);
            }
            cursor = cursor.superName == null ? null : byName.get(cursor.superName);
        }
        return limit;
    }

    private static String key(String name, String desc) {
        return name + desc;
    }

    private static void writeInt(ByteArrayOutputStream out, int value) {
        out.write(value & 0xFF);
        out.write((value >>> 8) & 0xFF);
        out.write((value >>> 16) & 0xFF);
        out.write((value >>> 24) & 0xFF);
    }

    private static void writeInt(byte[] target, int offset, int value) {
        target[offset] = (byte) (value & 0xFF);
        target[offset + 1] = (byte) ((value >>> 8) & 0xFF);
        target[offset + 2] = (byte) ((value >>> 16) & 0xFF);
        target[offset + 3] = (byte) ((value >>> 24) & 0xFF);
    }

    private static final class ClassMethod {
        ClassNode owner;
        MethodNode method;
        int classId;
        int argc;
    }

    private static final class StringTable {
        final List<String> values;
        final Map<String, Integer> ids;

        StringTable(List<String> values, Map<String, Integer> ids) {
            this.values = values;
            this.ids = ids;
        }

        int id(String value) {
            Integer id = ids.get(value);
            if (id == null) {
                id = values.size();
                values.add(value);
                ids.put(value, id);
            }
            return id.intValue();
        }
    }

    private static final class CodeBuilder {
        private final ClassMethod item;
        private final List<ClassNode> classes;
        private final Map<String, ClassNode> byName;
        private final Map<String, Integer> classIds;
        private final Map<String, Integer> fieldIds;
        private final Map<String, Integer> methodIds;
        private final StringTable strings;
        private final ByteArrayOutputStream code = new ByteArrayOutputStream();
        private final IdentityHashMap<LabelNode, Integer> labels = new IdentityHashMap<LabelNode, Integer>();
        private final List<LabelPatch> patches = new ArrayList<LabelPatch>();
        private boolean pendingThrowable;
        private Integer pendingThrowMessage;

        CodeBuilder(ClassMethod item, List<ClassNode> classes, Map<String, ClassNode> byName,
                    Map<String, Integer> classIds, Map<String, Integer> fieldIds,
                    Map<String, Integer> methodIds, StringTable strings) {
            this.item = item;
            this.classes = classes;
            this.byName = byName;
            this.classIds = classIds;
            this.fieldIds = fieldIds;
            this.methodIds = methodIds;
            this.strings = strings;
        }

        byte[] build(MethodNode method) throws IOException {
            for (AbstractInsnNode instruction = method.instructions.getFirst();
                 instruction != null; instruction = instruction.getNext()) {
                if (instruction instanceof LabelNode) {
                    labels.put((LabelNode) instruction, code.size());
                    continue;
                }
                if (instruction.getOpcode() < 0) continue;
                translate(instruction);
            }
            if (code.size() == 0) code.write(0x31);
            byte[] body = code.toByteArray();
            for (LabelPatch patch : patches) {
                int target = labels.containsKey(patch.label) ? labels.get(patch.label) : body.length;
                UmpCompiler.writeInt(body, patch.position, target - (patch.position + 4));
            }
            List<TryCatchBlockNode> catches = method.tryCatchBlocks;
            if (catches == null || catches.isEmpty()) return body;
            ByteArrayOutputStream framed = new ByteArrayOutputStream();
            framed.write(0x50);
            framed.write(catches.size());
            for (TryCatchBlockNode block : catches) {
                int start = labels.containsKey(block.start) ? labels.get(block.start) : 0;
                int finish = labels.containsKey(block.end) ? labels.get(block.end) : body.length;
                int handler = labels.containsKey(block.handler) ? labels.get(block.handler) : body.length;
                writeInt(framed, start);
                writeInt(framed, finish);
                writeInt(framed, handler);
            }
            framed.write(body, 0, body.length);
            return framed.toByteArray();
        }

        private void translate(AbstractInsnNode instruction) throws IOException {
            int opcode = instruction.getOpcode();
            if (opcode >= Opcodes.ICONST_M1 && opcode <= Opcodes.ICONST_5) {
                push(opcode - Opcodes.ICONST_0);
                return;
            }
            if (opcode == Opcodes.BIPUSH || opcode == Opcodes.SIPUSH) {
                push(((IntInsnNode) instruction).operand);
                return;
            }
            if (opcode == Opcodes.ACONST_NULL) {
                code.write(0x25);
                return;
            }
            if (opcode == Opcodes.LDC) {
                Object value = ((LdcInsnNode) instruction).cst;
                if (pendingThrowable && value instanceof String) {
                    pendingThrowMessage = strings.id((String) value);
                    return;
                }
                if (value instanceof Integer) {
                    push(((Integer) value).intValue());
                    return;
                }
                if (value instanceof String) {
                    code.write(0x23);
                    writeInt(strings.id((String) value));
                    return;
                }
                throw new IOException("unsupported constant " + value);
            }
            if (instruction instanceof VarInsnNode) {
                VarInsnNode variable = (VarInsnNode) instruction;
                if (opcode == Opcodes.ILOAD || opcode == Opcodes.ALOAD) {
                    code.write(0x02);
                    code.write(variable.var);
                    return;
                }
                if (opcode == Opcodes.ISTORE || opcode == Opcodes.ASTORE) {
                    code.write(0x03);
                    code.write(variable.var);
                    return;
                }
                throw new IOException("unsupported variable opcode " + opcode);
            }
            if (instruction instanceof IincInsnNode) {
                IincInsnNode increment = (IincInsnNode) instruction;
                code.write(0x02);
                code.write(increment.var);
                push(increment.incr);
                code.write(0x06);
                code.write(0x03);
                code.write(increment.var);
                return;
            }
            if (instruction instanceof FieldInsnNode) {
                FieldInsnNode field = (FieldInsnNode) instruction;
                if (opcode == Opcodes.GETSTATIC && "java/lang/System".equals(field.owner)
                        && "out".equals(field.name)) {
                    code.write(0x22);
                    return;
                }
                Integer fieldId = resolveField(field.owner, field.name);
                if (fieldId == null) {
                    throw new IOException("unknown field " + field.owner + "." + field.name);
                }
                if (opcode == Opcodes.GETFIELD) {
                    code.write(0x11);
                    code.write(fieldId.intValue());
                    return;
                }
                if (opcode == Opcodes.PUTFIELD) {
                    code.write(0x12);
                    code.write(fieldId.intValue());
                    return;
                }
                throw new IOException("unsupported field opcode " + opcode);
            }
            if (instruction instanceof TypeInsnNode) {
                TypeInsnNode type = (TypeInsnNode) instruction;
                if (opcode == Opcodes.NEW) {
                    Integer id = classIds.get(type.desc);
                    if (id != null) {
                        code.write(0x10);
                        code.write(id.intValue());
                        return;
                    }
                    if (type.desc.endsWith("Exception")
                            || type.desc.endsWith("Error")
                            || "java/lang/Throwable".equals(type.desc)) {
                        pendingThrowable = true;
                        pendingThrowMessage = null;
                        return;
                    }
                    throw new IOException("unknown class " + type.desc);
                }
                if (opcode == Opcodes.ANEWARRAY) {
                    code.write(0x13);
                    code.write(1);
                    return;
                }
                if (opcode == Opcodes.CHECKCAST) {
                    return;
                }
                throw new IOException("unsupported type instruction " + opcode);
            }
            if (instruction instanceof MethodInsnNode) {
                MethodInsnNode call = (MethodInsnNode) instruction;
                if (opcode == Opcodes.INVOKEVIRTUAL
                        && "java/io/PrintStream".equals(call.owner)
                        && "println".equals(call.name)
                        && "(Ljava/lang/String;)V".equals(call.desc)) {
                    code.write(0x21);
                    code.write(0);
                    return;
                }
                if (opcode == Opcodes.INVOKEVIRTUAL
                        && "java/io/PrintStream".equals(call.owner)
                        && "println".equals(call.name)
                        && "(I)V".equals(call.desc)) {
                    code.write(0x21);
                    code.write(1);
                    return;
                }
                if (opcode == Opcodes.INVOKESTATIC) {
                    Integer id = methodIds.get(key(call.owner, call.desc, call.name));
                    if (id == null) {
                        throw new IOException("unknown static method " + call.owner + "." + call.name);
                    }
                    code.write(0x20);
                    writeInt(id.intValue());
                    return;
                }
                if (opcode == Opcodes.INVOKEVIRTUAL) {
                    int argc = Type.getArgumentTypes(call.desc).length + 1;
                    code.write(0x24);
                    writeInt(strings.id(call.name));
                    code.write(argc);
                    return;
                }
                if (opcode == Opcodes.INVOKESPECIAL && "<init>".equals(call.name)) {
                    int count = Type.getArgumentTypes(call.desc).length + 1;
                    for (int i = 0; i < count; i++) code.write(0x05);
                    return;
                }
                throw new IOException("unsupported method instruction " + call.owner + "."
                        + call.name + call.desc);
            }
            if (instruction instanceof InsnNode) {
                if (opcode == Opcodes.IADD) { code.write(0x06); return; }
                if (opcode == Opcodes.ISUB) { code.write(0x07); return; }
                if (opcode == Opcodes.IMUL) { code.write(0x08); return; }
                if (opcode == Opcodes.IDIV) { code.write(0x09); return; }
                if (opcode == Opcodes.DUP) {
                    if (pendingThrowable) return;
                    code.write(0x04);
                    return;
                }
                if (opcode == Opcodes.POP) { code.write(0x05); return; }
                if (opcode == Opcodes.ATHROW) {
                    if (!pendingThrowable) throw new IOException("ATHROW without supported throwable");
                    code.write(0x23);
                    writeInt(pendingThrowMessage == null ? 0 : pendingThrowMessage.intValue());
                    code.write(0x40);
                    pendingThrowable = false;
                    return;
                }
                if (opcode == Opcodes.IRETURN) { code.write(0x30); return; }
                if (opcode == Opcodes.RETURN) { code.write(0x31); return; }
                if (opcode == Opcodes.IALOAD) { code.write(0x14); code.write(0); return; }
                if (opcode == Opcodes.AALOAD) { code.write(0x14); code.write(1); return; }
                if (opcode == Opcodes.IASTORE) { code.write(0x15); code.write(0); return; }
                if (opcode == Opcodes.AASTORE) { code.write(0x15); code.write(1); return; }
                if (opcode == Opcodes.ARRAYLENGTH) { code.write(0x16); return; }
                throw new IOException("unsupported simple opcode " + opcode);
            }
            if (instruction instanceof JumpInsnNode) {
                JumpInsnNode jump = (JumpInsnNode) instruction;
                if (opcode == Opcodes.GOTO) code.write(0x0A);
                else if (opcode == Opcodes.IFEQ) code.write(0x0B);
                else if (opcode == Opcodes.IFNE) code.write(0x0C);
                else if (opcode == Opcodes.IF_ICMPEQ) code.write(0x60);
                else if (opcode == Opcodes.IF_ICMPNE) code.write(0x61);
                else if (opcode == Opcodes.IF_ICMPLT) code.write(0x62);
                else if (opcode == Opcodes.IF_ICMPGE) code.write(0x63);
                else if (opcode == Opcodes.IF_ICMPGT) code.write(0x64);
                else if (opcode == Opcodes.IF_ICMPLE) code.write(0x65);
                else throw new IOException("unsupported jump " + opcode);
                LabelPatch patch = new LabelPatch(jump.label, code.size());
                patches.add(patch);
                writeInt(code, 0);
                return;
            }
            if (opcode == Opcodes.NEWARRAY) {
                IntInsnNode array = (IntInsnNode) instruction;
                code.write(0x13);
                code.write(array.operand == Opcodes.T_INT ? 0 : 127);
                return;
            }
            throw new IOException("unsupported opcode " + opcode + " in " + item.owner.name
                    + "#" + item.method.name);
        }

        private Integer resolveField(String owner, String name) {
            ClassNode node = byName.get(owner);
            while (node != null) {
                Integer id = fieldIds.get(node.name + "." + name);
                if (id != null) return id;
                node = node.superName == null ? null : byName.get(node.superName);
            }
            return null;
        }

        private void push(int value) {
            code.write(0x01);
            writeInt(value);
        }

        private void writeInt(int value) {
            writeInt(code, value);
        }

        private void writeInt(ByteArrayOutputStream out, int value) {
            out.write(value & 0xFF);
            out.write((value >>> 8) & 0xFF);
            out.write((value >>> 16) & 0xFF);
            out.write((value >>> 24) & 0xFF);
        }
    }

    private static String key(String owner, String desc, String name) {
        return owner + "." + name + desc;
    }

    private static final class LabelPatch {
        final LabelNode label;
        final int position;

        LabelPatch(LabelNode label, int position) {
            this.label = label;
            this.position = position;
        }
    }
}
