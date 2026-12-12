package io.umbra.core.engine;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.api.OutputPostProcessor;
import io.umbra.core.api.ProgressListener;
import io.umbra.core.api.RuntimeSupport;
import io.umbra.core.compat.JarLayout;
import io.umbra.core.compat.LayoutReport;
import io.umbra.core.config.UmbraConfig;
import io.umbra.core.enterprise.AuditReport;
import io.umbra.core.enterprise.RiskReport;
import io.umbra.core.model.ClassPool;
import io.umbra.core.model.Hierarchy;
import io.umbra.core.minecraft.MinecraftAdapter;
import io.umbra.core.minecraft.MinecraftProfile;
import io.umbra.core.pass.impl.AntiLlmPass;
import io.umbra.core.pass.impl.BodyOptimizePass;
import io.umbra.core.pass.impl.BranchShapePass;
import io.umbra.core.pass.impl.ClassHashGuardPass;
import io.umbra.core.pass.impl.ClassInitOrderPass;
import io.umbra.core.pass.impl.DefinalizePass;
import io.umbra.core.pass.impl.FlowIntsPass;
import io.umbra.core.pass.impl.GroupOpaquePredicatePass;
import io.umbra.core.pass.impl.NumberHashPass;
import io.umbra.core.pass.impl.OpaquePass;
import io.umbra.core.pass.impl.polystring.PolyStringPass;
import io.umbra.core.pass.impl.SaltPass;
import io.umbra.core.pass.impl.NativeLoaderDigestPass;
import io.umbra.core.pass.impl.ClassEncryptionPass;
import io.umbra.core.pass.impl.ControlFlowFlatteningPass;
import io.umbra.core.pass.impl.AntiDebugPass;
import io.umbra.core.pass.impl.DecompilerNoisePass;
import io.umbra.core.pass.impl.DebugInfoPass;
import io.umbra.core.pass.impl.ExceptionObfuscationPass;
import io.umbra.core.pass.impl.ExceptionSupertypePass;
import io.umbra.core.pass.impl.FieldInitializationPass;
import io.umbra.core.pass.impl.FlowObfuscationPass;
import io.umbra.core.pass.impl.IntegrityPass;
import io.umbra.core.pass.impl.IntegerEncryptionPass;
import io.umbra.core.pass.impl.InvokeWrapperPass;
import io.umbra.core.pass.impl.JunkMemberPass;
import io.umbra.core.pass.impl.KeyRootPublishPass;
import io.umbra.core.pass.impl.MbaPass;
import io.umbra.core.pass.impl.MemberShufflePass;
import io.umbra.core.pass.impl.MethodChunkSplitPass;
import io.umbra.core.pass.impl.MemberTrimPass;
import io.umbra.core.pass.impl.NativeCodePass;
import io.umbra.core.pass.impl.NativeGuardPass;
import io.umbra.core.pass.impl.NocturnePass;
import io.umbra.core.pass.impl.ParameterKeyChainPass;
import io.umbra.core.pass.impl.ParameterObfuscationPass;
import io.umbra.core.pass.impl.ReferenceObfuscationPass;
import io.umbra.core.pass.impl.ReflectionAnalysisPass;
import io.umbra.core.pass.impl.ReflectionGatePass;
import io.umbra.core.pass.impl.ReflectionNameHashPass;
import io.umbra.core.pass.impl.RenamePass;
import io.umbra.core.pass.impl.ResourcePathObfuscationPass;
import io.umbra.core.pass.impl.ReturnTypeOverloadPass;
import io.umbra.core.pass.impl.ResourceRewritePass;
import io.umbra.core.pass.impl.StringEncryptionPass;
import io.umbra.core.pass.impl.TemplateHardeningPass;
import io.umbra.core.pass.impl.TypeConfusionPass;
import io.umbra.core.pass.impl.VirtualizationPass;
import io.umbra.core.pass.impl.WatermarkPass;
import io.umbra.core.pass.impl.VisualObfuscationPass;
import io.umbra.core.pass.impl.RegisterVmPass;
import io.umbra.core.jni.NativeCompiler;
import io.umbra.core.rules.DefaultRuleSet;
import io.umbra.core.rules.RuleSet;
import io.umbra.core.runtime.DefaultRuntimeSupport;
import io.umbra.core.util.AsmUtil;
import io.umbra.core.util.DomainTags;
import io.umbra.core.util.FailureReport;
import io.umbra.core.util.Jars;
import io.umbra.core.util.NameGenerator;
import io.umbra.core.util.Log;
import org.objectweb.asm.tree.ClassNode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import io.umbra.core.util.RuntimeNames;
import io.umbra.core.util.UnicodeAlphabets;

public final class UmbraEngine {

    private final Log log;

    public UmbraEngine(Log log) {
        this.log = log;
    }

    public EngineResult run(UmbraConfig config, ProgressListener progress) throws Exception {
        long start = System.currentTimeMillis();
        final ProgressListener delegate = progress == null ? ProgressListener.NONE : progress;
        ProgressListener listener = new ProgressListener() {
            @Override
            public void onProgress(int percent, String message) {
                FailureReport.progress(percent, message);
                delegate.onProgress(percent, message);
            }

            @Override
            public boolean isCancelled() {
                return delegate.isCancelled();
            }
        };
        FailureReport.reset();
        FailureReport.fact("input", String.valueOf(config.input()));
        FailureReport.fact("output", String.valueOf(config.output()));
        FailureReport.fact("preset", String.valueOf(config.preset()));
        requireNativeToolchain(config, log);

        boolean outputExistedBefore = config.output() != null && Files.exists(config.output());

        FailureReport.phase("loading input");
        warnIfHeapIsTight(config);
        listener.onProgress(2, "Loading input " + config.input());
        ClassPool pool = new ClassPool();
        JarLayout layout = Jars.read(config.input(), pool, log, config.options());
        log.info("Loaded %d classes and %d resources from %s (%s layout)",
                pool.classes().size(), pool.resources().size(), config.input(),
                layout == null ? "flat" : layout.describe());

        FailureReport.phase("building hierarchy");
        FailureReport.fact("classes.loaded", Integer.toString(pool.classes().size()));
        FailureReport.fact("resources.loaded", Integer.toString(pool.resources().size()));
        if (layout != null) {
            FailureReport.fact("layout", layout.describe());
        }
        listener.onProgress(8, "Building hierarchy");

        RuntimeNames.configure(config, pool);
        if (!RuntimeNames.DEFAULT.equals(RuntimeNames.base())) {
            log.info("runtime helpers live in %s (runtime.package=pinned or seed-derived)",
                    RuntimeNames.base());
        }
        Hierarchy hierarchy = new Hierarchy();
        for (ClassNode node : pool.classes().values()) {
            hierarchy.addInput(node);
        }
        for (Path library : config.libraries()) {
            loadLibrary(library, hierarchy);
        }

        FailureReport.phase("inspecting mod container");
        listener.onProgress(9, "Inspecting mod container");
        MinecraftProfile minecraft = config.optionBool("minecraft.enabled", true)
                ? MinecraftAdapter.detect(pool, config, log) : MinecraftProfile.NONE;
        if (minecraft.detected()) {
            config = minecraft.adjust(config);
            log.info("minecraft: detected %s (%d keep rules, %d body-skip classes, %d targets)",
                    minecraft.loader(), minecraft.keepRules().size(),
                    minecraft.bodySkipGlobs().size(), minecraft.targetCount());
            for (String note : minecraft.notes()) {
                log.info("minecraft: %s", note);
            }
        } else {
            log.debug("minecraft: no mod container metadata detected");
        }

        boolean preservedMultiRelease = layout.multiRelease()
                && !"flatten".equalsIgnoreCase(config.option("layout.multiRelease", "preserve"));
        boolean classEncryptionBlocked = false;

        boolean sealedLibrary = config.optionBool("classEncryption.libraryMode", false);
        boolean moduleInfoSealable = sealedLibrary && layout.isFlat() && !preservedMultiRelease;
        if (config.optionBool("classEncryption.enabled", false)
                && !config.optionBool("layout.forceEntryProtection", false)
                && (!layout.isFlat() || preservedMultiRelease
                        || (layout.moduleInfo() && !moduleInfoSealable))) {
            String layoutReason = preservedMultiRelease ? "preserved multi-release entries"
                    : (layout.moduleInfo() ? "module-info" : layout.kindId());

            if (!config.optionBool("classEncryption.allowSkip", false)) {
                throw new IllegalStateException("layout: class encryption cannot seal a "
                        + layout.kindId() + " layout with " + layoutReason
                        + "; refusing to produce an archive whose class encryption is silently OFF"
                        + " (set classEncryption.allowSkip=true to accept an unsealed archive,"
                        + " or layout.forceEntryProtection=true to attempt sealing anyway;"
                        + " sealed libraries are planned in docs/LIBRARY-MODE.md)");
            }
            config = config.toBuilder()
                    .option("classEncryption.enabled", "false")
                    .option("layout.classEncryptionSkipped", "true")
                    .option("layout.classEncryptionSkipReason", layoutReason)
                    .build();
            classEncryptionBlocked = true;
            log.warn("layout: class encryption cannot seal a %s layout with %s; archive left "
                            + "UNENCRYPTED because classEncryption.allowSkip=true",
                    layout.kindId(), layoutReason);
        }

        if (config.optionBool("nocturne.enabled", false)) {
            boolean compatible = config.optionBool("nocturne.compatible", true)
                    || !config.optionBool("nocturne.exclusive", true);
            if (compatible) {
                log.info("nocturne: compatible mode - classic body passes run first "
                        + "and Nocturne shadows their output");
            } else {
                config = nocturneExclusive(config, log);
            }
        }

        Stats stats = new Stats();
        stats.add("input.classes", pool.classes().size());
        stats.add("input.resources", pool.resources().size());
        stats.add("minecraft.detected", minecraft.detected() ? 1 : 0);
        stats.add("minecraft.keepRules", minecraft.keepRules().size());
        stats.add("minecraft.frozenClasses", minecraft.frozenClasses().size());
        stats.add("minecraft.bodySkipClasses", minecraft.bodySkipGlobs().size());
        stats.add("minecraft.targets", minecraft.targetCount());
        if (minecraft.detected()) {
            stats.text("minecraft.loader", minecraft.loader());
            stats.text("minecraft.modIds", join(minecraft.modIds()));
            stats.text("minecraft.evidence", join(minecraft.evidence()));
        }
        if (classEncryptionBlocked) {
            stats.add("classEncryption.skipped.layout", 1);
            stats.text("classEncryption.skipReason", layout.kindId()
                    + (preservedMultiRelease ? "+multi-release" : "")
                    + (layout.moduleInfo() ? "+module-info" : ""));
        }
        RiskReport risk = RiskReport.scan(pool, hierarchy);

        Map<String, String> inputHashes = new LinkedHashMap<String, String>();
        for (Map.Entry<String, ClassNode> entry : pool.classes().entrySet()) {
            byte[] bytes = pool.originalBytes(entry.getKey());
            if (bytes != null) {
                inputHashes.put(entry.getKey(), IncrementalCache.hash(bytes));
            }
        }
        IncrementalCache.Plan incremental = IncrementalCache.load(config, inputHashes, log);

        DefaultRuleSet rules = new DefaultRuleSet(config.keep(), config.softKeep(),
                config.keepPublicApi(), config.softKeepPublicApi());
        for (String rule : minecraft.keepRules()) {
            rules.addKeepRule(rule);
        }

        if (isEclipseRunnableJar(pool)) {
            rules.addKeepRule("org.eclipse.jdt.internal.jarinjarloader.**");
            rules.addBodySkipGlob("org.eclipse.jdt.internal.jarinjarloader.**");
            log.info("layout: Eclipse loader kept verbatim (names and bodies)");
            if (config.optionBool("integrity.enabled", false)) {

                config = config.toBuilder()
                        .option("integrity.enabled", "false")
                        .build();
                stats.add("integrity.skipped.layout", 1);
                stats.text("layout.guard.integrity", "skipped:eclipse-runnable-jar");
                log.warn("layout: the integrity seal is a root-JAR launcher construct and cannot "
                        + "host the Eclipse Rsrc loader; integrity is OFF for this archive while "
                        + "renaming, flow, string and native transforms still run");
            }
            if (config.optionBool("classEncryption.enabled", false)
                    && !config.optionBool("layout.forceEntryProtection", false)) {

                if (!config.optionBool("classEncryption.allowSkip", false)) {
                    throw new IllegalStateException("layout: class encryption cannot seal an Eclipse "
                            + "runnable jar (Rsrc-Main-Class); refusing to produce an unsealed "
                            + "archive (set classEncryption.allowSkip=true to accept this downgrade)");
                }
                config = config.toBuilder()
                        .option("classEncryption.enabled", "false")

                        .option("classEncryption.nativeKey.fallback", "true")
                        .option("layout.classEncryptionSkipped", "true")
                        .option("layout.classEncryptionSkipReason", "eclipse-runnable-jar")
                        .build();
                stats.add("classEncryption.skipped.layout", 1);
                stats.text("classEncryption.skipReason", "eclipse-runnable-jar");
                log.warn("layout: an Eclipse runnable jar starts through its JarRsrcLoader, which "
                        + "loads the nested libraries before any root class can run; class "
                        + "encryption is OFF and the string key tier falls back to the documented "
                        + "seed tier for this archive while renaming, flow, string encryption and "
                        + "the native guard still run (classEncryption.allowSkip=true was set "
                        + "explicitly)");
            }
        }
        for (String rule : minecraft.softKeepRules()) {
            rules.addKeepRule(rule);
        }
        for (String glob : minecraft.bodySkipGlobs()) {
            rules.addBodySkipGlob(glob);
        }

        boolean chineseNames = "true".equalsIgnoreCase(
                String.valueOf(config.option("renamer.chinese", "false")).trim());
        if (chineseNames) NameGenerator.setDefaultAlphabet(UnicodeAlphabets.CHINESE);
        else NameGenerator.resetDefaultAlphabet();
        DomainTags.install(config.seed());
        RuntimeSupport runtime = new DefaultRuntimeSupport();
        MappingSet mappings = new MappingSet();
        Random random = new Random(config.seed());
        PassContext context = new PassContext(config, pool, hierarchy, rules, runtime,
                mappings, stats, log, random, listener);

        FailureReport.phase("preparing transforms");
        List<Pass> passes = passes();
        Collections.sort(passes, new Comparator<Pass>() {
            @Override
            public int compare(Pass a, Pass b) {
                return Integer.compare(a.order(), b.order());
            }
        });

        Map<String, Long> timings = new LinkedHashMap<String, Long>();
        int index = 0;
        for (Pass pass : passes) {
            index++;
            if (listener.isCancelled()) {
                throw new java.util.concurrent.CancellationException("Umbra run cancelled");
            }
            if (!pass.enabled(context)) {
                log.debug("Pass %s is disabled", pass.name());
                continue;
            }
            int percent = 10 + (int) (80.0 * (index - 1) / Math.max(1, passes.size()));
            FailureReport.phase("transforms");
            FailureReport.pass(pass.name());
            listener.onProgress(percent, "Running " + pass.name());
            long passStart = System.currentTimeMillis();
            log.info("Pass %s started", pass.name());
            try {
                pass.run(context);
            } catch (RuntimeException | Error failure) {

                log.error("Pass %s (%s) failed after %d ms: %s", pass.name(),
                        pass.getClass().getSimpleName(), System.currentTimeMillis() - passStart,
                        FailureReport.causeLine(failure));
                discardNewOutput(config, outputExistedBefore);
                throw failure;
            }
            long elapsed = System.currentTimeMillis() - passStart;
            timings.put(pass.name(), Long.valueOf(elapsed));
            stats.add("pass." + pass.name() + ".ms", elapsed);
            log.info("Pass %s finished in %d ms", pass.name(), elapsed);
        }

        if (incremental != null) {
            incremental.apply(pool, mappings, stats);
        }

        int versionBumped = AsmUtil.ensureConstantCompatibleVersions(pool, log);
        if (versionBumped > 0) {
            stats.add("output.version.bumped", versionBumped);
            log.info("version-safety: upgraded %d class(es) to a class file version that supports their constants",
                    versionBumped);
        }
        FailureReport.phase("writing output");
        FailureReport.pass(null);
        listener.onProgress(92, "Writing " + config.output());
        LayoutReport layoutReport = Jars.write(config.output(), pool, hierarchy,
                config.preserveTimestamps(), log, config.options(),
                mappings.classes(), mappings.globalMethods(), mappings.globalFields());
        if (layoutReport != null) {
            for (Map.Entry<String, Long> entry : layoutReport.counts().entrySet()) {
                stats.add(entry.getKey(), entry.getValue().longValue());
            }
            for (Map.Entry<String, String> entry : layoutReport.texts().entrySet()) {
                stats.text(entry.getKey(), entry.getValue());
            }
        }

        int postIndex = 0;
        for (OutputPostProcessor processor : new ArrayList<OutputPostProcessor>(context.postProcessors())) {
            postIndex++;
            listener.onProgress(93 + (int) (5.0 * postIndex / Math.max(1, context.postProcessors().size())),
                    "Post-processing " + processor.name());
            long postStart = System.currentTimeMillis();
            FailureReport.phase("post-processing");
            FailureReport.fact("postProcessor", processor.name());
            log.info("Post-processor %s started", processor.name());
            try {
                processor.process(config.output(), context);
            } catch (RuntimeException | Error failure) {
                log.error("Post-processor %s failed: %s", processor.name(),
                        FailureReport.causeLine(failure));
                discardNewOutput(config, outputExistedBefore);
                throw failure;
            } catch (java.io.IOException failure) {
                log.error("Post-processor %s failed: %s", processor.name(),
                        FailureReport.causeLine(failure));
                discardNewOutput(config, outputExistedBefore);
                throw failure;
            }
            long postElapsed = System.currentTimeMillis() - postStart;
            timings.put("post." + processor.name(), Long.valueOf(postElapsed));
            stats.add("post." + processor.name() + ".ms", postElapsed);
            log.info("Post-processor %s finished in %d ms", processor.name(), postElapsed);
        }

        try {
            IncrementalCache.write(config, inputHashes, mappings, log);
        } catch (Exception cacheFailure) {
            log.warn("incremental metadata could not be written: %s", cacheFailure.getMessage());
            stats.add("incremental.writeFailed", 1);
        }
        listener.onProgress(100, "Done");

        stats.add("output.classes", pool.classes().size());
        stats.add("output.resources", pool.resources().size());
        stats.add("duration.ms", System.currentTimeMillis() - start);
        Path html = reportPath(config, config.report().htmlFile());
        Path json = reportPath(config, config.report().jsonFile());
        EngineResult result = new EngineResult(config.output(), pool.classes().size(), pool.resources().size(),
                System.currentTimeMillis() - start, timings, stats, risk, html, json);
        if (reportEnabled(config)) {
            try {
                AuditReport.write(html, json, config, result, stats, risk);
                log.info("Audit report written (%s, %s)", html, json);
            } catch (Exception reportFailure) {
                log.warn("audit report could not be written: %s", reportFailure.getMessage());
                stats.add("report.writeFailed", 1);
            }
        }

        try (java.util.zip.ZipFile finished = new java.util.zip.ZipFile(config.output().toFile())) {
            String comment = finished.getComment();
            String binding = context.stats().text("classEncryption.masterBinding");
            boolean needsComment = binding != null && binding.indexOf("native(") >= 0;
            if (needsComment && (comment == null || comment.isEmpty())) {
                throw new IllegalStateException("archive lost its ZIP comment: a late "
                        + "post-processor rewrote it without copying. The comment feeds the "
                        + "master key derivation, so the artifact would not start");
            }
        } catch (java.io.IOException unreadable) {
            throw new IllegalStateException("archive could not be re-read for the ZIP comment "
                    + "check: " + unreadable.getMessage(), unreadable);
        }
        log.info("Output written to %s (%d classes, %d resources, %d ms)",
                config.output(), result.classes(), result.resources(), result.millis());
        return result;
    }

    private static void requireNativeToolchain(UmbraConfig config, Log log) {
        boolean nativeCode = config.optionBool("native.enabled", false);
        int level = config.optionBool("antiDebug.enabled", false) && config.optionInt("antiDebug.level", 0) == 0
                ? 2 : Math.max(0, config.optionInt("antiDebug.level", 0));
        boolean nativeGuard = level > 0 && config.optionBool("antiDebug.nativeGuard", true);
        boolean nativeKey = config.optionBool("classEncryption.enabled", false)
                && config.optionBool("classEncryption.nativeKey", true)
                && !config.optionBool("classEncryption.nativeKey.fallback", false);
        if (!nativeCode && !nativeGuard && !nativeKey) {
            return;
        }
        String compiler = NativeCompiler.resolve(config.option("native.compiler", ""), log);
        if (compiler == null) {
            throw new IllegalStateException("native protection is enabled but no C toolchain was found: "
                    + "install zig (https://ziglang.org/download) and put zig.exe on PATH, or point "
                    + "native.compiler at it. For a Java-only build set native.enabled=false, "
                    + "antiDebug.nativeGuard=false and classEncryption.nativeKey.fallback=true");
        }
        log.info("native toolchain: %s%s", compiler,
                NativeCompiler.isZig(compiler) ? " (zig cc)" : "");
    }

    private void warnIfHeapIsTight(UmbraConfig config) {
        try {
            Path input = config.input();
            if (input == null || !Files.isRegularFile(input)) {
                return;
            }
            long size = Files.size(input);
            long max = Runtime.getRuntime().maxMemory();
            if (size <= 0L || max <= 0L || size <= max / 8L) {
                return;
            }
            long suggested = Math.max(max / (1024L * 1024L) * 4L, size / (1024L * 1024L) * 8L);
            log.warn("input is %d MB and the JVM heap is %d MB; protecting an archive this size "
                            + "can end in an OutOfMemoryError. Re-run with -Xmx%dm or larger",
                    Long.valueOf(size / (1024L * 1024L)), Long.valueOf(max / (1024L * 1024L)),
                    Long.valueOf(suggested));
        } catch (Throwable ignored) {

        }
    }

    private static void discardNewOutput(UmbraConfig config, boolean existedBefore) {
        if (existedBefore) {
            return;
        }
        try {
            Path output = config.output();
            if (output != null) {
                java.nio.file.Files.deleteIfExists(output);
            }

        } catch (Throwable ignored) {

        }
    }

    private static List<Pass> passes() {
        List<Pass> passes = new ArrayList<Pass>();

        passes.add(new KeyRootPublishPass());
        passes.add(new ReflectionAnalysisPass());
        passes.add(new MemberTrimPass());

        passes.add(new DefinalizePass());
        passes.add(new ClassInitOrderPass());
        passes.add(new SaltPass());
        passes.add(new FieldInitializationPass());
        passes.add(new DebugInfoPass());
        passes.add(new VisualObfuscationPass());
        passes.add(new ReturnTypeOverloadPass());
        passes.add(new MemberShufflePass());
        passes.add(new InvokeWrapperPass());
        passes.add(new ParameterKeyChainPass());
        passes.add(new ParameterObfuscationPass());
        passes.add(new RenamePass());
        passes.add(new AntiLlmPass());
        passes.add(new TypeConfusionPass());
        passes.add(new RegisterVmPass());
        passes.add(new MethodChunkSplitPass());
        passes.add(new VirtualizationPass());
        passes.add(new ResourcePathObfuscationPass());
        passes.add(new ReferenceObfuscationPass());

        passes.add(new PolyStringPass());
        passes.add(new StringEncryptionPass());
        passes.add(new NumberHashPass());
        passes.add(new IntegerEncryptionPass());
        passes.add(new FlowObfuscationPass());
        passes.add(new GroupOpaquePredicatePass());
        passes.add(new ControlFlowFlatteningPass());
        passes.add(new ExceptionObfuscationPass());
        passes.add(new ExceptionSupertypePass());
        passes.add(new JunkMemberPass());
        passes.add(new BodyOptimizePass());
        passes.add(new WatermarkPass());
        passes.add(new AntiDebugPass());
        passes.add(new ReflectionNameHashPass());
        passes.add(new ReflectionGatePass());
        passes.add(new MbaPass());

        passes.add(new OpaquePass());
        passes.add(new BranchShapePass());
        passes.add(new FlowIntsPass());
        passes.add(new NocturnePass());
        passes.add(new DecompilerNoisePass());
        passes.add(new NativeGuardPass());
        passes.add(new NativeCodePass());

        passes.add(new NativeLoaderDigestPass());
        passes.add(new ClassHashGuardPass());
        passes.add(new IntegrityPass());
        passes.add(new ClassEncryptionPass());
        passes.add(new TemplateHardeningPass());
        passes.add(new ResourceRewritePass());
        return passes;
    }

    private static UmbraConfig nocturneExclusive(UmbraConfig base, Log log) {
        UmbraConfig.Builder b = base.toBuilder();
        b.flow(new UmbraConfig.FlowOptions(false, base.flow().level(),
                base.flow().maxInstructions(), false));
        b.exceptionObfuscation(new UmbraConfig.ExceptionOptions(false));
        b.methodVirtualization(new UmbraConfig.VirtualizationOptions(false,
                base.methodVirtualization().maxInstructions(),
                base.methodVirtualization().maxMethods()));
        b.antiLlm(new UmbraConfig.AntiLlmOptions(false,
                base.antiLlm().decoyMethodsPerClass(), base.antiLlm().decoyCallSitesPerClass(),
                base.antiLlm().wrapperLayers(), base.antiLlm().maxWrappedMethodsPerClass(),
                false));
        b.invokeWrapper(new UmbraConfig.WrapperOptions(false, base.invokeWrapper().maxPerClass()));
        b.parameterObfuscation(new UmbraConfig.ParameterOptions(false));
        b.referenceObfuscation(new UmbraConfig.ReferenceOptions(false));
        b.trim(new UmbraConfig.TrimOptions(false, false, false));
        b.junk(new UmbraConfig.JunkOptions(false, 0, 0));
        b.option("mba.enabled", "false");
        b.option("typeConfusion.enabled", "false");
        b.option("vm2.enabled", "false");
        b.option("native.enabled", "false");
        b.option("nocturne.exclusive", "true");
        log.info("nocturne: exclusive mode — flow/flattening/exception/MBA/VM/native/"
                + "reference-hiding/anti-LLM/parameter/junk passes disabled");
        try {
            return b.build();
        } catch (io.umbra.core.config.ConfigException e) {
            return base;
        }
    }

    private static String join(java.util.List<String> values) {
        if (values == null || values.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder();
        for (String value : values) {
            if (out.length() > 0) {
                out.append(',');
            }
            out.append(value);
        }
        return out.toString();
    }

    private static Path resolveRelative(UmbraConfig config, String value) {
        Path path = java.nio.file.Paths.get(value.trim());
        if (path.isAbsolute()) {
            return path;
        }
        Path parent = config.output().toAbsolutePath().getParent();
        return parent == null ? path : parent.resolve(path);
    }

    private static boolean reportEnabled(UmbraConfig config) {
        return config.report().enabled();
    }

    private static Path reportPath(UmbraConfig config, String value) {
        if (value == null || value.trim().isEmpty()) {
            return null;
        }
        Path path = java.nio.file.Paths.get(value.trim());
        if (path.isAbsolute()) {
            return path;
        }
        Path parent = config.output().toAbsolutePath().getParent();
        return parent == null ? path : parent.resolve(path);
    }

    private void loadLibrary(Path path, Hierarchy hierarchy) throws IOException {
        if (!Files.exists(path)) {
            log.warn("Library not found: %s", path);
            return;
        }
        if (Files.isDirectory(path)) {
            List<Path> files = new ArrayList<Path>();
            try (java.util.stream.Stream<Path> stream = Files.walk(path)) {
                stream.filter(p -> Files.isRegularFile(p) && p.toString().endsWith(".class"))
                        .forEach(files::add);
            }
            for (Path file : files) {
                try {
                    hierarchy.addLibrary(Files.readAllBytes(file));
                } catch (RuntimeException e) {
                    log.debug("Skipping library class %s: %s", file, e.getMessage());
                }
            }
            log.info("Loaded library directory %s (%d classes)", path, files.size());
        } else {
            hierarchy.addLibraryJar(path);
            log.info("Loaded library %s", path);
        }
    }

    private static void freezeEclipseLoader(ClassPool pool, Log log) {
        ClassPool.Resource manifest = pool.resource("META-INF/MANIFEST.MF");
        if (manifest == null) {
            return;
        }
        java.util.Map<String, String> attributes =
                io.umbra.core.util.Jars.parseManifest(manifest.bytes());
        if (attributes.get("Rsrc-Main-Class") == null) {
            return;
        }
        int frozen = 0;
        for (String name : new java.util.ArrayList<String>(pool.classes().keySet())) {
            if (name.startsWith("org/eclipse/jdt/internal/jarinjarloader/")) {
                pool.freeze(name);
                frozen++;
            }
        }
        log.info("layout: Eclipse runnable jar detected, %d loader class(es) frozen", frozen);
        log.info("layout: archive sealing is skipped for this layout (loader needs plain classes)");
    }

    private static boolean isEclipseRunnableJar(ClassPool pool) {
        ClassPool.Resource manifest = pool.resource("META-INF/MANIFEST.MF");
        if (manifest == null) {
            return false;
        }
        return io.umbra.core.util.Jars.parseManifest(manifest.bytes()).get("Rsrc-Main-Class") != null;
    }
}
