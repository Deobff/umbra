package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.config.UmbraConfig;
import io.umbra.core.pass.impl.NativeGuardPass;
import io.umbra.core.runtime.TemplateInjector;
import io.umbra.core.runtime.crypto.GuardSupport;
import io.umbra.core.runtime.crypto.UmbraWatchdog;

import java.util.LinkedHashMap;
import java.util.Map;
import io.umbra.core.util.RuntimeNames;

public final class AntiDebugPass implements Pass {

    @Override
    public String name() {
        return "anti-debug";
    }

    @Override
    public int order() {
        return 115;
    }

    @Override
    public boolean enabled(PassContext context) {
        return resolveLevel(context.config()) > 0;
    }

    @Override
    public void run(PassContext context) {
        UmbraConfig config = context.config();
        int level = resolveLevel(config);
        if (level <= 0) {
            context.log().debug("anti-debug: disabled");
            return;
        }
        boolean thread = config.optionBool("antiDebug.thread", true);
        boolean jvmti = config.optionBool("antiDebug.jvmti", true);
        boolean attach = config.optionBool("antiDebug.attach", true);
        boolean environment = config.optionBool("antiDebug.env", true);
        boolean timing = config.optionBool("antiDebug.timing", true);
        boolean attachWatch = config.optionBool("antiDebug.attachWatch", true);
        boolean portProbe = config.optionBool("antiDebug.portProbe", false);
        long watchdogMs = Math.max(1000L, config.optionLong("antiDebug.watchdogMs", 4000L));
        String action = resolveAction(config);

        String watchdog = "";
        if (level >= 3 && thread) {
            watchdog = TemplateInjector.inject(context.classes(), UmbraWatchdog.class,
                    RuntimeNames.path("W"), config.seed()).replace('/', '.');
        }
        Map<String, String> replacements = new LinkedHashMap<String, String>();
        replacements.put("@@LEVEL@@", String.valueOf(level));
        replacements.put("@@THREAD@@", String.valueOf(level >= 3 && thread));
        replacements.put("@@JVMTI@@", String.valueOf(jvmti));
        replacements.put("@@ATTACH@@", String.valueOf(attach));
        replacements.put("@@ATTACHWATCH@@", String.valueOf(attachWatch));
        replacements.put("@@PORTPROBE@@", String.valueOf(portProbe));
        replacements.put("@@ENV@@", String.valueOf(environment));
        replacements.put("@@TIMING@@", String.valueOf(timing));
        replacements.put("@@ACTION@@", action);
        replacements.put("@@WATCHDOG@@", watchdog);
        replacements.put("@@WATCHMS@@", String.valueOf(watchdogMs));
        replacements.put("@@LOGTOKEN@@", logToken(config));
        replacements.put("@@AIDETECT@@", String.valueOf(config.optionBool("antiDebug.aiTools", true)));
        replacements.put("@@DUMPDETECT@@", String.valueOf(config.optionBool("antiDebug.dumpTools", true)));

        byte[] gateSecret = context.secret(NativeGuardPass.GATE_SECRET);
        replacements.put("@@GATESECRET@@", gateSecret == null ? ""
                : java.util.Base64.getEncoder().encodeToString(gateSecret));
        String guard = GuardSupport.ensureRuntimeGuard(context.classes(), config.seed(), replacements);

        String[] entry = GuardSupport.parseEntryPoint(
                config.optionBool("classEncryption.enabled", false)
                        ? config.option("classEncryption.entry", "") : "");
        int instrumented = entry == null
                ? GuardSupport.instrumentMains(context.classes(), guard)
                : GuardSupport.instrumentEntryPoints(context.classes(), guard, entry[0], entry[1]);
        if (instrumented == 0) {
            context.log().warn("anti-debug: no program entry point found; injected guard %s is "
                    + "referenced by the runtime layers only", guard);
        }
        if (instrumented > 0) {
            context.stats().add("protection.antiDebug", instrumented);
        }
        context.stats().add("antiDebug.level", level);
        context.stats().add("antiDebug.entryPoints", instrumented);
        context.stats().add("antiDebug.env", environment ? 1 : 0);
        context.stats().add("antiDebug.timing", timing ? 1 : 0);
        context.stats().add("antiDebug.attachWatch", attachWatch ? 1 : 0);
        context.stats().add("antiDebug.portProbe", portProbe ? 1 : 0);
        if (level >= 3 && thread) {
            context.stats().add("antiDebug.watchdog", watchdogMs);
        }
        context.log().info("anti-debug: level %d unified guard %s called from %d entry point(s) "
                        + "(action=%s, thread=%s, jvmti=%s, attach=%s, attachWatch=%s, portProbe=%s, "
                        + "env=%s, timing=%s, watchdog=%s)",
                level, guard, instrumented, action, Boolean.valueOf(thread), Boolean.valueOf(jvmti),
                Boolean.valueOf(attach), Boolean.valueOf(attachWatch), Boolean.valueOf(portProbe),
                Boolean.valueOf(environment), Boolean.valueOf(timing),
                watchdog.isEmpty() ? "-" : watchdog + " @ " + watchdogMs + "ms");
    }

    static int resolveLevel(UmbraConfig config) {
        if (config.options().containsKey("antiDebug.level")) {
            return clamp(config.optionInt("antiDebug.level", 0));
        }
        if (config.antiDebug() || config.optionBool("antiDebug.enabled", false)) {
            return 2;
        }
        return 0;
    }

    static String resolveAction(UmbraConfig config) {
        String value = config.option("antiDebug.action", "throw").trim().toLowerCase(java.util.Locale.ROOT);
        if ("exit".equals(value) || "throw".equals(value) || "corrupt".equals(value)
                || "destroy".equals(value) || "log".equals(value)) {
            return value;
        }
        return "throw";
    }

    static String logToken(UmbraConfig config) {
        String alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
        java.util.Random random = new java.util.Random(
                config.seed() ^ 0x4C4F47544F4B454EL);
        StringBuilder builder = new StringBuilder(8);
        for (int i = 0; i < 8; i++) {
            builder.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return builder.toString();
    }

    private static int clamp(int level) {
        if (level < 0) {
            return 0;
        }
        return Math.min(level, 3);
    }
}
