package io.umbra.core.pass.impl.flow;

import io.umbra.core.api.PassContext;
import io.umbra.core.compat.JarLayout;
import io.umbra.core.compat.LayoutRegistry;
import io.umbra.core.runtime.UmbraKeyRootMask;
import io.umbra.core.runtime.crypto.UmbraCrypto;
import io.umbra.core.util.AsmUtil;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.MethodInsnNode;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

public final class KeyRootMask {

    private static final int ROOT_BYTES = 32;

    private static final String ROOT_LABEL = "umbra.flow.mask.v1";

    private static byte[] cachedRawRoot;
    private static long cachedSeed = Long.MIN_VALUE;

    private final String helper;
    private final byte[] root;

    private KeyRootMask(String helper, byte[] root) {
        this.helper = helper;
        this.root = root;
    }

    public static KeyRootMask create(PassContext context, boolean publish) {
        if (context == null || !context.config().optionBool(RuntimeTable.OPTION_ENABLED, true)) {
            return null;
        }
        if (context.config().optionBool("classEncryption.libraryMode", false)) {

            context.stats().text("flow.tableMode", "static");
            context.log().info("flow: library mode keeps the static table tier "
                    + "(the host key root is not visible to the runtime mask)");
            return null;
        }
        try {
            if (!nativeGuardActive(context)) {
                return null;
            }
            if (!nativeKeyBridgeRequested(context)) {
                context.stats().text("flow.tableMode", "static");
                context.log().debug("key-root mask: no native key bridge is requested "
                        + "(classEncryption off, nativeKey off or fallback accepted); static tier");
                return null;
            }
            if (!publish && !publisherEnabled(context)) {

                return null;
            }
            byte[] raw = context.secret(PassContext.NATIVE_KEY_ROOT);
            if (raw == null) {
                raw = derivedRawRoot(context);
                if (publish) {
                    context.putSecret(PassContext.NATIVE_KEY_ROOT, raw);
                }
            }
            byte[] root = UmbraCrypto.nativeKeyRoot(raw, UmbraCrypto.ROOT_SLOT,
                    UmbraCrypto.ROOT_SUB);
            if (root == null || root.length != ROOT_BYTES) {
                return null;
            }
            String helper = context.runtime().ensureKeyRootMask(context.classes(),
                    context.config().seed());
            if (helper == null || context.classes().getClass(helper) == null) {

                context.log().debug("key-root mask: injected helper is missing; keeping the "
                        + "static table tier");
                return null;
            }
            return new KeyRootMask(helper, root);
        } catch (RuntimeException failure) {
            context.log().debug("key-root mask: unavailable (%s); keeping the static table tier",
                    failure.toString());
            return null;
        }
    }

    private static boolean nativeKeyBridgeRequested(PassContext context) {
        if (!context.config().optionBool("classEncryption.enabled", false)) {
            return false;
        }
        if (!context.config().optionBool("classEncryption.nativeKey", true)) {
            return false;
        }
        if (context.config().optionBool("classEncryption.nativeKey.fallback", false)) {
            return false;
        }
        return true;
    }

    private static boolean publisherEnabled(PassContext context) {
        return context.config().flow().enabled()
                || context.config().exceptionObfuscation().enabled()
                || context.config().optionBool("mba.enabled", false);
    }

    private static boolean nativeGuardActive(PassContext context) {
        boolean requested = context.config().optionInt("antiDebug.level", 0) > 0
                || context.config().antiDebug()
                || context.config().optionBool("antiDebug.enabled", false);
        if (!requested || !context.config().optionBool("antiDebug.nativeGuard", true)) {
            return false;
        }
        if (isEclipseRunnableJar(context)) {

            context.stats().text("flow.tableMode", "static");
            if (context.stats().text("flow.tableTier.note") == null) {
                context.stats().text("flow.tableTier.note", "eclipse-runnable-jar=static");
                context.log().info("flow: Eclipse runnable jar keeps the static table tier "
                        + "(the Rsrc loader cannot install the native key root)");
            }
            return false;
        }
        JarLayout layout = LayoutRegistry.layout(context.classes());
        return (layout.isFlat() && !layout.moduleInfo())
                || context.config().optionBool("layout.forceEntryProtection", false);
    }

    private static boolean isEclipseRunnableJar(PassContext context) {
        try {
            io.umbra.core.model.ClassPool.Resource manifest =
                    context.classes().resource("META-INF/MANIFEST.MF");
            if (manifest == null) {
                return false;
            }
            return io.umbra.core.util.Jars.parseManifest(manifest.bytes())
                    .get("Rsrc-Main-Class") != null;
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    private static synchronized byte[] derivedRawRoot(PassContext context) {
        long seed = context.config().seed();
        if (cachedRawRoot != null && cachedSeed == seed) {
            return cachedRawRoot;
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] label = ROOT_LABEL.getBytes(StandardCharsets.UTF_8);
            digest.update(label);
            byte[] material = new byte[label.length + 8];
            System.arraycopy(label, 0, material, 0, label.length);
            for (int i = 0; i < 8; i++) {
                material[label.length + i] = (byte) (seed >>> (i * 8));
            }
            byte[] root = digest.digest(material);
            cachedRawRoot = root;
            cachedSeed = seed;
            return root;
        } catch (java.security.NoSuchAlgorithmException missing) {
            throw new IllegalStateException("SHA-256 unavailable", missing);
        }
    }

    public int value(int slot) {
        return UmbraKeyRootMask.mix(root, slot);
    }

    public void emit(InsnList out, int slot) {
        AsmUtil.pushInt(out, slot);
        out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, helper, "mask", "(I)I", false));
    }

    public String helper() {
        return helper;
    }
}
