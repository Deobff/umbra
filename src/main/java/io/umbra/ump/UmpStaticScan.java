package io.umbra.ump;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public final class UmpStaticScan {

    private UmpStaticScan() {
    }

    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("usage: UmpStaticScan <jar>");
            System.exit(2);
        }
        List<String> findings = new ArrayList<String>();
        try {
            JarFile jar = new JarFile(args[0]);
            try {
                Enumeration<JarEntry> entries = jar.entries();
                while (entries.hasMoreElements()) {
                    JarEntry entry = entries.nextElement();
                    if (!entry.getName().endsWith(".class")) continue;
                    InputStream stream = jar.getInputStream(entry);
                    ClassNode node = new ClassNode();
                    new ClassReader(stream).accept(node, 0);
                    stream.close();
                    scan(node, findings);
                }
            } finally {
                jar.close();
            }
        } catch (Exception error) {
            System.err.println("ump-scan: " + error.getMessage());
            System.exit(2);
        }
        for (String finding : findings) System.out.println(finding);
        if (!findings.isEmpty()) {
            System.err.println("ump-scan: " + findings.size() + " forbidden patterns");
            System.exit(1);
        }
        System.out.println("ump-scan: clean");
    }

    private static void scan(ClassNode node, List<String> findings) {
        for (FieldNode field : node.fields) {
            if ((field.access & (Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL))
                    == (Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL)
                    && "[I".equals(field.desc)) {
                findings.add(node.name + "." + field.name + " public static final int[]");
            }
        }
        for (MethodNode method : node.methods) {
            for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                if (insn instanceof LdcInsnNode) {
                    Object value = ((LdcInsnNode) insn).cst;
                    if (value instanceof String) {
                        String text = (String) value;
                        if (text.contains("M|") || text.contains("F|")) {
                            findings.add(node.name + "#" + method.name + " literal " + text);
                        }
                    }
                }
                if (insn instanceof MethodInsnNode) {
                    MethodInsnNode call = (MethodInsnNode) insn;
                    if ("intern".equals(call.name) && "java/lang/String".equals(call.owner)) {
                        findings.add(node.name + "#" + method.name + " String.intern()");
                    }
                }
            }
        }
    }
}
