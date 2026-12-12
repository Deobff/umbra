package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.runtime.TemplateInjector;
import io.umbra.core.runtime.crypto.CryptoSupport;
import io.umbra.core.runtime.reflection.ReflectionNameHashRuntime;
import io.umbra.core.util.RuntimeNames;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;






public final class ReflectionNameHashPass implements Pass {

    private static final String FOR_NAME_DESC = "(Ljava/lang/String;)Ljava/lang/Class;";
    private static final String LOAD_CLASS_DESC = "(Ljava/lang/String;)Ljava/lang/Class;";

    @Override
    public String name() {
        return "reflection-name-hash";
    }

    @Override
    public int order() {
        return 66;
    }

    @Override
    public boolean enabled(PassContext context) {
        return context.config().optionBool("reflectionHash.enabled", false);
    }

    @Override
    public void run(PassContext context) {
        Map<String, Integer> entries = new LinkedHashMap<String, Integer>();
        Random random = new Random(context.config().seed() ^ 0x5248464C4543L);
        int key = random.nextInt() | 1;
        List<Site> sites = new ArrayList<Site>();
        for (ClassNode node : context.classes().classes().values()) {
            if (node == null || context.classes().isGenerated(node.name)) continue;
            for (MethodNode method : node.methods) {
                if (method.instructions == null) continue;
                for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (!(insn instanceof MethodInsnNode)) continue;
                    MethodInsnNode call = (MethodInsnNode) insn;
                    boolean forName = call.getOpcode() == Opcodes.INVOKESTATIC
                            && "java/lang/Class".equals(call.owner) && "forName".equals(call.name)
                            && FOR_NAME_DESC.equals(call.desc);
                    boolean loadClass = call.getOpcode() == Opcodes.INVOKEVIRTUAL
                            && "java/lang/ClassLoader".equals(call.owner) && "loadClass".equals(call.name)
                            && LOAD_CLASS_DESC.equals(call.desc);
                    if (!forName && !loadClass) continue;
                    AbstractInsnNode prev = previousValue(call);
                    if (!(prev instanceof LdcInsnNode) || !(((LdcInsnNode) prev).cst instanceof String)) continue;
                    String name = (String) ((LdcInsnNode) prev).cst;
                    int id = hash(name, key);
                    entries.put(name, Integer.valueOf(id));
                    sites.add(new Site(method, call, prev, id, name));
                }
            }
        }
        if (sites.isEmpty()) {
            context.stats().add("reflectionHash.sites", 0);
            context.log().info("reflection-name-hash: no one-argument Class.forName sites");
            return;
        }

        int decoys = context.config().optionInt("reflectionHash.decoys", 8);
        for (int i = 0; i < decoys; i++) {
            String name = "j$decoy" + i + "." + Long.toHexString(random.nextLong());
            entries.put(name, Integer.valueOf(hash(name, key)));
        }

        String runtimeInternal = TemplateInjector.inject(context.classes(), ReflectionNameHashRuntime.class,
                RuntimeNames.path("RH"), context.config().seed());
        context.classes().unmarkTemplate(runtimeInternal);
        String runtime = runtimeInternal.replace('/', '.');
        ClassNode runtimeNode = context.classes().getClass(runtimeInternal);
        Map<String, String> replacements = new LinkedHashMap<String, String>();
        replacements.put("@@TABLE@@", encode(entries, key));
        CryptoSupport.replaceConstants(runtimeNode, replacements);

        for (Site site : sites) {
            site.method.instructions.remove(site.constant);
            site.method.instructions.insertBefore(site.call,
                    new LdcInsnNode(Integer.valueOf(site.id)));
            site.method.instructions.insertBefore(site.call,
                    new MethodInsnNode(Opcodes.INVOKESTATIC, runtimeInternal, "name",
                            "(I)Ljava/lang/String;", false));
            site.method.maxStack = Math.max(site.method.maxStack, 2);
        }
        context.stats().add("reflectionHash.sites", sites.size());
        context.stats().add("reflectionHash.entries", entries.size());
        context.stats().add("reflectionHash.decoys", decoys);
        context.log().info("reflection-name-hash: %d sites, %d table entries (%d decoys)",
                Integer.valueOf(sites.size()), Integer.valueOf(entries.size()), Integer.valueOf(decoys));
    }

    private static AbstractInsnNode previousValue(AbstractInsnNode insn) {
        AbstractInsnNode prev = insn.getPrevious();
        while (prev != null && (prev.getOpcode() < 0
                || prev instanceof org.objectweb.asm.tree.LabelNode
                || prev instanceof org.objectweb.asm.tree.LineNumberNode)) {
            prev = prev.getPrevious();
        }
        return prev;
    }

    private static int hash(String name, int key) {
        int hash = key;
        for (int i = 0; i < name.length(); i++) {
            hash = 31 * hash + name.charAt(i);
        }
        return hash;
    }

    private static String encode(Map<String, Integer> entries, int key) {
        StringBuilder text = new StringBuilder();
        text.append(key).append('\n');
        for (Map.Entry<String, Integer> entry : entries.entrySet()) {
            text.append(entry.getValue()).append(':');
            byte[] bytes = entry.getKey().getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < bytes.length; i++) {
                text.append((char) ((bytes[i] & 0xFF) ^ ((key >>> (8 * (i & 3))) & 0xFF)));
            }
            text.append('\n');
        }
        byte[] raw = text.toString().getBytes(StandardCharsets.ISO_8859_1);
        return Base64.getEncoder().encodeToString(raw);
    }

    private static final class Site {
        final MethodNode method;
        final MethodInsnNode call;
        final AbstractInsnNode constant;
        final int id;
        final String name;

        Site(MethodNode method, MethodInsnNode call, AbstractInsnNode constant, int id, String name) {
            this.method = method;
            this.call = call;
            this.constant = constant;
            this.id = id;
            this.name = name;
        }
    }
}
