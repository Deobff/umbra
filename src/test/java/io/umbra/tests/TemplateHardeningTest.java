package io.umbra.tests;

import io.umbra.core.api.ProgressListener;
import io.umbra.core.config.UmbraConfig;
import io.umbra.core.engine.EngineResult;
import io.umbra.core.engine.UmbraEngine;
import io.umbra.core.util.Log;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public final class TemplateHardeningTest {

    private static final Set<String> PROTOCOL_NAMES = new HashSet<String>(Arrays.asList(
            "main", "check", "attest", "onDetection", "detected", "nativeCheck", "deriveKey",
            "setHandshake", "keyRoot", "keyRoot2", "ensureLoaded", "installCodeLibrary",
            "bindNames", "bindOwnNames", "verifyLoader", "verifyChallenge", "register",
            "assertLoaded", "gateChallenge", "gateAttest", "gateTick", "installHostRoot",
            "bootstrap", "bootstrapVirtual", "bootstrapString", "bootstrapFieldGetStatic",
            "bootstrapFieldGet", "bootstrapFieldSetStatic", "bootstrapFieldSet", "entry",
            "execute", "dispatch", "nativeNext", "nativeInit", "nativeSelfTest", "nativeToken",
            "loadClass", "findClass", "findLibrary", "getResource", "getResourceAsStream",
            "toString", "hashCode", "equals", "run", "close", "valueOf", "RESOURCE", "SITE_SEED",
            "BINDING_SEED", "legacyIndex", "siteSeedConstant", "rootOrNull", "carrier",
            "challenge", "guard", "watch", "runSealed", "nativeDecrypt", "d", "e"));

    private static final String[] LEAK_TOKENS = {
            "INDEX", "SEED", "GUARD", "WATCHDOG", "BINDING", "NATIVE", "STRING", "ALG_",
            "RUNTIME", "LOG_", "ACTION", "MAGIC", "VERSION", "FLAG", "CODELIB", "UMBRA",
            "PAYLOAD", "MANIFEST", "DIGEST", "NONCE", "HMAC", "CIPHER", "DECRYPT", "GATE",
            "LOADER", "CHECK", "ATTEST", "MASTER", "ENTRY", "SITE"
    };

    private static int checks;

    public static void main(String[] args) throws Exception {
        Path demo = demoJar();
        if (demo == null) {
            System.out.println("TemplateHardeningTest: demo/demo.jar not present, skipping");
            return;
        }
        startWatchdog();
        Path dir = Files.createTempDirectory("umbra-template-hardening");
        try {
            Path output = dir.resolve("protected.jar");
            UmbraConfig config = new UmbraConfig.Builder()
                    .input(demo)
                    .output(output)
                    .seed(424242L)
                    .option("antiDebug.level", "2")
                    .option("antiDebug.action", "throw")
                    .option("antiDebug.nativeGuard", "false")
                    .option("classEncryption.enabled", "false")
                    .option("integrity.enabled", "false")
                    .option("watermark.enabled", "false")
                    .option("templateHardening.enabled", "true")
                    .build();
            EngineResult result = new UmbraEngine(Log.console(false)).run(config, ProgressListener.NONE);
            String reported = result.stats().text("templateHardening.templates");
            check(reported != null && !reported.isEmpty(),
                    "the hardening pass reported the template classes it processed");
            List<String> templates = new ArrayList<String>(Arrays.asList(reported.split(",")));
            check(templates.size() >= 4,
                    "several runtime templates were injected and hardened (" + templates.size() + ")");
            check(result.stats().snapshot().get("templateHardening.fields").longValue() > 50,
                    "descriptive fields were renamed");
            check(result.stats().snapshot().get("templateHardening.strings").longValue() > 0,
                    "string constants were encoded");

            Map<String, byte[]> classes = readClasses(output);
            int decoders = 0;
            boolean protocolSurvived = false;
            for (String template : templates) {
                byte[] bytes = classes.get(template);
                check(bytes != null, "hardened template " + template + " is in the output");
                ClassNode node = new ClassNode();
                new ClassReader(bytes).accept(node, 0);
                assertNoMetadata(template, node);
                assertNoLeakingNames(template, node);
                assertNoPlaintextConstants(template, node);
                if (hasDecoder(node)) {
                    decoders++;
                }
                if (declaresProtocol(node)) {
                    protocolSurvived = true;
                }
            }
            check(decoders > 0, "encoded constants share one private decoder per class");
            check(protocolSurvived, "reflective protocol methods kept their names");

            runProtectedJar(output);
        } finally {
            deleteRecursively(dir);
        }
        System.out.println("TemplateHardeningTest: " + checks + " checks passed");
    }

    private static void assertNoMetadata(String template, ClassNode node) {
        check(node.sourceFile == null, template + ": no SourceFile attribute");
        check(node.sourceDebug == null, template + ": no SourceDebugExtension");
        check(node.signature == null, template + ": no generic Signature");
        check(node.visibleAnnotations == null && node.invisibleAnnotations == null,
                template + ": no class annotations");
        check(node.innerClasses == null || node.innerClasses.isEmpty(),
                template + ": no InnerClasses attribute");
        check(node.outerClass == null, template + ": no EnclosingMethod attribute");
        for (FieldNode field : node.fields) {
            check(field.value == null, template + "." + field.name + ": no ConstantValue attribute");
            check(field.signature == null, template + "." + field.name + ": no field Signature");
            check(field.visibleAnnotations == null && field.invisibleAnnotations == null,
                    template + "." + field.name + ": no field annotations");
        }
        for (MethodNode method : node.methods) {
            check(method.signature == null, template + "." + method.name + ": no method Signature");
            check(method.parameters == null, template + "." + method.name + ": no MethodParameters");
            check(method.localVariables == null || method.localVariables.isEmpty(),
                    template + "." + method.name + ": no LocalVariableTable");
            check(method.visibleAnnotations == null && method.invisibleAnnotations == null,
                    template + "." + method.name + ": no method annotations");
            if (method.instructions == null) {
                continue;
            }
            for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null;
                 insn = insn.getNext()) {
                check(!(insn instanceof LineNumberNode),
                        template + "." + method.name + ": no LineNumberTable");
            }
        }
    }

    private static void assertNoLeakingNames(String template, ClassNode node) {
        for (FieldNode field : node.fields) {
            check(!leaks(field.name), template + ": field name leaks the purpose: " + field.name);
        }
        for (MethodNode method : node.methods) {
            if (method.name.startsWith("<")) {
                continue;
            }
            check(!leaks(method.name), template + ": method name leaks the purpose: " + method.name);
        }
    }

    private static boolean leaks(String name) {
        if (PROTOCOL_NAMES.contains(name)) {
            return false;
        }
        String upper = name.toUpperCase(java.util.Locale.ROOT);
        for (String token : LEAK_TOKENS) {
            if (upper.contains(token)) {
                return true;
            }
        }
        return name.indexOf('_') >= 0 || name.length() > 6;
    }

    private static void assertNoPlaintextConstants(String template, ClassNode node) {
        for (MethodNode method : node.methods) {
            if (method.instructions == null) {
                continue;
            }
            for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null;
                 insn = insn.getNext()) {
                if (!(insn instanceof LdcInsnNode)) {
                    continue;
                }
                Object constant = ((LdcInsnNode) insn).cst;
                check(!(constant instanceof String),
                        template + "." + method.name + ": plaintext string constant survived: "
                                + constant);
            }
        }
    }

    private static boolean hasDecoder(ClassNode node) {
        boolean table = false;
        for (FieldNode field : node.fields) {
            if ("[I".equals(field.desc) && (field.access & Opcodes.ACC_PRIVATE) != 0
                    && (field.access & Opcodes.ACC_STATIC) != 0) {
                table = true;
            }
        }
        if (!table) {
            return false;
        }
        for (MethodNode method : node.methods) {
            if ("(II)Ljava/lang/String;".equals(method.desc)
                    && (method.access & Opcodes.ACC_PRIVATE) != 0
                    && (method.access & Opcodes.ACC_STATIC) != 0) {
                return true;
            }
        }
        return false;
    }

    private static boolean declaresProtocol(ClassNode node) {
        for (MethodNode method : node.methods) {
            if ("check".equals(method.name) || "attest".equals(method.name)
                    || "deriveKey".equals(method.name) || "onDetection".equals(method.name)) {
                return true;
            }
        }
        return false;
    }

    private static void runProtectedJar(Path jar) throws Exception {
        String javaHome = System.getProperty("java.home");
        Path java = Paths.get(javaHome, "bin", isWindows() ? "java.exe" : "java");
        if (!Files.isRegularFile(java)) {
            check(true, "no java launcher; skipping the runtime check");
            return;
        }
        List<String> command = new ArrayList<String>();
        command.add(java.toString());
        command.add("-jar");
        command.add(jar.toString());
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        Process process = builder.start();
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        InputStream stream = process.getInputStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = stream.read(buffer)) >= 0) {
            captured.write(buffer, 0, read);
        }
        int code = process.waitFor();
        String output = new String(captured.toByteArray(), StandardCharsets.UTF_8);
        check(code == 0, "the hardened program runs (exit=" + code + ", output="
                + tail(output) + ")");
        check(output.contains("OK"), "the hardened program still prints OK (output="
                + tail(output) + ")");
    }

    private static Map<String, byte[]> readClasses(Path jar) throws Exception {
        Map<String, byte[]> classes = new LinkedHashMap<String, byte[]>();
        JarFile file = new JarFile(jar.toFile());
        try {
            java.util.Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) {
                    continue;
                }
                InputStream in = file.getInputStream(entry);
                try {
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    byte[] buffer = new byte[8192];
                    int read;
                    while ((read = in.read(buffer)) >= 0) {
                        out.write(buffer, 0, read);
                    }
                    classes.put(entry.getName().substring(0, entry.getName().length() - 6),
                            out.toByteArray());
                } finally {
                    in.close();
                }
            }
        } finally {
            file.close();
        }
        return classes;
    }

    private static Path demoJar() {
        Path candidate = Paths.get(System.getProperty("user.dir")).toAbsolutePath();
        for (int i = 0; i < 6 && candidate != null; i++) {
            Path demo = candidate.resolve("demo").resolve("demo.jar");
            if (Files.isRegularFile(demo)) {
                return demo;
            }
            candidate = candidate.getParent();
        }
        return null;
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");
    }

    private static String tail(String text) {
        String trimmed = text.trim();
        if (trimmed.length() <= 400) {
            return trimmed;
        }
        return trimmed.substring(trimmed.length() - 400);
    }

    private static void deleteRecursively(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try {
            List<Path> paths = new ArrayList<Path>();
            Files.walk(root).forEach(paths::add);
            Collections.sort(paths, Collections.reverseOrder());
            for (Path path : paths) {
                try {
                    Files.deleteIfExists(path);
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static void check(boolean condition, String message) {
        checks++;
        if (!condition) {
            throw new AssertionError("TemplateHardeningTest FAILED: " + message);
        }
    }

    private static void startWatchdog() {
        final long timeout = Long.parseLong(
                System.getProperty("umbra.templateHardening.watchdog", "180000"));
        Thread watchdog = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Thread.sleep(timeout);
                } catch (InterruptedException ignored) {
                    return;
                }
                System.err.println("TemplateHardeningTest WATCHDOG after " + timeout + "ms");
                Runtime.getRuntime().halt(3);
            }
        }, "template-hardening-watchdog");
        watchdog.setDaemon(true);
        watchdog.start();
    }
}
