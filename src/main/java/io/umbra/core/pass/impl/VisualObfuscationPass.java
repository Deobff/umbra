package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.model.ClassPool;
import io.umbra.core.util.NameGenerator;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.Random;





public final class VisualObfuscationPass implements Pass {

    private static final String[] FACES = {
            "  /\\_/\\      ",
            " ( o.o )     ",
            "  > ^ <      ",
            " /  |  \\    ",
            "(   |   )   ",
            " \\__|__/    "
    };

    private static final String[] FRAMES = {
            "   ╭──────────────╮   ",
            "   │  ┌────────┐  │   ",
            "   │  │        │  │   ",
            "   ╰──┴────────┴──╯   ",
            "      ╲  ／  ╱        ",
            "       ╳    ╳         "
    };

    private static final char[] ZERO = { '\u200B', '\u200C', '\u200D', '\u2060', '\uFEFF' };

    @Override
    public String name() {
        return "visual-obfuscation";
    }

    @Override
    public int order() {
        return 45;
    }

    @Override
    public boolean enabled(PassContext context) {
        return context.config().optionBool("visual.enabled", false);
    }

    @Override
    public void run(PassContext context) {
        int lines = clamp(context.config().optionInt("visual.lines", 28), 8, 160);
        int width = clamp(context.config().optionInt("visual.width", 64), 24, 160);
        boolean everyClass = context.config().optionBool("visual.allClasses", true);
        Random random = new Random(context.config().seed() ^ 0x56495355414CL);
        ClassPool pool = context.classes();
        int injected = 0;
        for (ClassNode node : pool.classes().values()) {
            if (pool.isGenerated(node.name) || pool.isFrozen(node.name)) continue;
            String art = buildArt(random, lines, width, node.name);
            if (everyClass || injected == 0) {
                node.sourceDebug = art;
                injectConstant(node, art, random);
                if ((node.access & Opcodes.ACC_INTERFACE) == 0) injectMethod(node, art, random);
                injected++;
            }
        }
        context.stats().add("visual.classes", injected);
        context.log().info("visual-obfuscation: injected %d decoy block(s)", injected);
    }

    private static String buildArt(Random random, int lines, int width, String owner) {
        StringBuilder out = new StringBuilder(lines * (width + 16));
        out.append("/*\n");
        out.append(" *  ").append(zeroPadding(owner, 8)).append("\n");
        for (int i = 0; i < lines; i++) {
            String face = FACES[random.nextInt(FACES.length)];
            String frame = FRAMES[random.nextInt(FRAMES.length)];
            StringBuilder line = new StringBuilder(width + 16);
            line.append(" *  ");
            line.append(i % 2 == 0 ? frame : face);
            while (line.length() < width) {
                line.append(random.nextBoolean() ? ' ' : ZERO[random.nextInt(ZERO.length)]);
            }
            line.append(ZERO[random.nextInt(ZERO.length)]);
            line.append("\n");
            out.append(line);
        }
        out.append(" *  ").append(ZERO[random.nextInt(ZERO.length)]);
        out.append("\n */");
        return out.toString();
    }

    private static String zeroPadding(String owner, int count) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < count; i++) out.append(ZERO[i % ZERO.length]);
        out.append(owner);
        return out.toString();
    }

    private static void injectMethod(ClassNode node, String art, Random random) {
        String name = "m" + Long.toHexString(random.nextLong());
        for (MethodNode method : node.methods) {
            if (method.name.equals(name)) return;
        }
        MethodNode method = new MethodNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                name, "()Ljava/lang/String;", null, null);
        method.instructions.add(new LdcInsnNode(art));
        method.instructions.add(new InsnNode(Opcodes.ARETURN));
        method.maxStack = 1;
        method.maxLocals = 0;
        node.methods.add(method);
    }

    private static void injectConstant(ClassNode node, String art, Random random) {
        boolean isInterface = (node.access & Opcodes.ACC_INTERFACE) != 0;
        int access = Opcodes.ACC_STATIC | Opcodes.ACC_FINAL | Opcodes.ACC_SYNTHETIC;
        access |= isInterface ? Opcodes.ACC_PUBLIC : Opcodes.ACC_PRIVATE;
        String name = "v" + Long.toHexString(random.nextLong());
        for (FieldNode field : node.fields) {
            if (field.name.equals(name)) return;
        }
        node.fields.add(new FieldNode(access, name, "Ljava/lang/String;", null, art));
    }

    private static int clamp(int value, int min, int max) {
        if (value < min) return min;
        if (value > max) return max;
        return value;
    }
}
