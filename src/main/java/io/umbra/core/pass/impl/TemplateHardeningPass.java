package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.model.ClassInfo;
import io.umbra.core.model.ClassPool;
import io.umbra.core.model.Hierarchy;
import io.umbra.core.runtime.TemplateScrubber;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class TemplateHardeningPass implements Pass {

    @Override
    public String name() {
        return "template-hardening";
    }

    @Override
    public int order() {
        return 210;
    }

    @Override
    public boolean enabled(PassContext context) {
        return context.config().optionBool("templateHardening.enabled", true)
                && !context.classes().templateNames().isEmpty();
    }

    @Override
    public void run(PassContext context) {
        ClassPool pool = context.classes();
        List<String> templates = new ArrayList<String>(pool.templateNames());
        Collections.sort(templates);
        long seed = context.config().seed();
        Map<String, TemplateScrubber.Plan> plans =
                new LinkedHashMap<String, TemplateScrubber.Plan>();
        for (String name : templates) {
            ClassNode node = pool.getClass(name);
            if (node == null) {
                continue;
            }
            plans.put(name, TemplateScrubber.plan(node, seed ^ (long) name.hashCode(),
                    inheritedMethods(pool, context.hierarchy(), node)));
        }
        if (!plans.isEmpty()) {
            for (ClassNode node : pool.classes().values()) {
                TemplateScrubber.rewriteReferences(node, plans);
            }
        }
        int hardened = 0;
        int fields = 0;
        int methods = 0;
        int strings = 0;
        int constants = 0;
        int renameDisabled = 0;
        int diagnostics = 0;
        for (Map.Entry<String, TemplateScrubber.Plan> entry : plans.entrySet()) {
            ClassNode node = pool.getClass(entry.getKey());
            if (node == null) {
                continue;
            }
            if (context.config().optionBool("templateHardening.stripDiagnostics", true)) {
                diagnostics += TemplateScrubber.stripDiagnostics(node);
            }
            TemplateScrubber.Result result = TemplateScrubber.apply(node, entry.getValue(),
                    seed ^ (long) entry.getKey().hashCode());
            hardened++;
            fields += result.fieldsRenamed;
            methods += result.methodsRenamed;
            strings += result.stringsEncoded;
            constants += result.constantsEncoded;
            if (!result.renamesEnabled) {
                renameDisabled++;
            }
        }
        StringBuilder names = new StringBuilder();
        for (String name : plans.keySet()) {
            if (names.length() > 0) {
                names.append(',');
            }
            names.append(name);
        }
        context.stats().text("templateHardening.templates", names.toString());
        context.stats().add("templateHardening.classes", hardened);
        context.stats().add("templateHardening.fields", fields);
        context.stats().add("templateHardening.methods", methods);
        context.stats().add("templateHardening.strings", strings);
        context.stats().add("templateHardening.constants", constants);
        context.stats().add("templateHardening.diagnostics", diagnostics);
        if (renameDisabled > 0) {
            context.log().warn("template-hardening: %d template class(es) kept their member names "
                    + "(the tool's own constant pool could not be read)", renameDisabled);
            context.stats().add("templateHardening.renamesSkipped", renameDisabled);
        }
        context.log().info("template-hardening: %d templates, %d fields and %d methods renamed, "
                + "%d strings and %d constants encoded, %d diagnostics silenced", hardened,
                fields, methods, strings, constants, diagnostics);
    }

    private static Set<String> inheritedMethods(ClassPool pool, Hierarchy hierarchy, ClassNode node) {
        Set<String> keys = new HashSet<String>();
        Deque<String> queue = new ArrayDeque<String>();
        if (node.superName != null) {
            queue.add(node.superName);
        }
        for (String itf : node.interfaces) {
            queue.add(itf);
        }
        Set<String> seen = new HashSet<String>();
        int guard = 0;
        while (!queue.isEmpty() && guard++ < 64) {
            String current = queue.poll();
            if (current == null || "java/lang/Object".equals(current) || !seen.add(current)) {
                continue;
            }
            ClassNode pooled = pool.getClass(current);
            if (pooled != null) {
                for (MethodNode method : pooled.methods) {
                    keys.add(method.name + method.desc);
                }
                if (pooled.superName != null) {
                    queue.add(pooled.superName);
                }
                for (String itf : pooled.interfaces) {
                    queue.add(itf);
                }
            } else {
                ClassInfo info = hierarchy.resolve(current);
                keys.addAll(info.methods());
                if (info.superName() != null) {
                    queue.add(info.superName());
                }
                for (String itf : info.interfaces()) {
                    queue.add(itf);
                }
            }
        }
        return keys;
    }
}
