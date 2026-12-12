package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.engine.Stats;
import io.umbra.core.model.ClassInfo;
import io.umbra.core.model.UmbraClassWriter;
import io.umbra.core.pass.impl.flow.MethodGate;
import io.umbra.core.pass.impl.salt.SaltCode;
import io.umbra.core.pass.impl.salt.SaltDispatcher;
import io.umbra.core.pass.impl.salt.SaltPlan;
import io.umbra.core.util.AsmUtil;
import io.umbra.core.util.BuildRoot;
import io.umbra.core.util.NameGenerator;
import io.umbra.core.util.RuntimeNames;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LocalVariableAnnotationNode;
import org.objectweb.asm.tree.LocalVariableNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

public final class SaltPass implements Pass {

    public static final int ORDER = 51;

    private static final String KEEP_DESC = "Lio/umbra/annotations/Keep;";
    private static final String DOMAIN = "salt";

    @Override
    public String name() {
        return "binding-salt";
    }

    @Override
    public int order() {
        return ORDER;
    }

    @Override
    public boolean enabled(PassContext context) {
        return context.config().optionBool("salt.enabled", false);
    }

    @Override
    public void run(PassContext context) {
        final Stats stats = context.stats();
        final Options options = new Options(context);
        if (!options.any()) {
            context.log().info("salt: every salt layer is disabled");
            return;
        }
        boolean methodSalts = options.methodSalts;
        if (methodSalts && !options.classSalts) {
            context.log().warn("salt: salt.method needs salt.class because the method salt reads the "
                    + "class salt field; method salts stay off");
            methodSalts = false;
        }

        List<ClassNode> candidates = new ArrayList<ClassNode>();
        int skipped = 0;
        for (ClassNode node : context.classes().classes().values()) {
            if (context.classes().isGenerated(node.name)) {
                continue;
            }
            if (context.classes().isFrozen(node.name)) {
                skipped++;
                stats.add("salt.skip.frozen", 1);
                continue;
            }
            if (context.rules().skipBodyTransform(node.name)) {
                skipped++;
                stats.add("salt.skip.body", 1);
                continue;
            }
            if (!context.rules().transformClass(node)) {
                skipped++;
                stats.add("salt.skip.keep", 1);
                continue;
            }
            if ((node.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0
                    || "module-info".equals(node.name) || node.name.endsWith("/module-info")) {
                skipped++;
                stats.add("salt.skip.interface", 1);
                continue;
            }
            if (AsmUtil.hasAnnotation(node, KEEP_DESC)) {
                skipped++;
                stats.add("salt.skip.keep", 1);
                continue;
            }
            candidates.add(node);
        }

        List<SaltPlan.ClassSalt> classSalts = new ArrayList<SaltPlan.ClassSalt>();
        Map<String, SaltPlan.ClassSalt> saltByOwner = new LinkedHashMap<String, SaltPlan.ClassSalt>();
        if (options.classSalts) {
            for (ClassNode node : candidates) {
                Random random = classStream(context, node.name);
                NameGenerator names = new NameGenerator(random, "");
                int value = random.nextInt();
                int fake = random.nextInt();
                String fieldName = uniqueFieldName(node, names, random);
                int position = random.nextInt(node.fields.size() + 1);
                SaltPlan.ClassSalt salt = new SaltPlan.ClassSalt(node.name, fieldName, value, fake, position);
                classSalts.add(salt);
                saltByOwner.put(node.name, salt);
            }
        }

        Map<String, List<SaltPlan.MethodSalt>> methodSaltsByOwner =
                new LinkedHashMap<String, List<SaltPlan.MethodSalt>>();
        Map<String, SaltPlan.MethodSalt> methodSaltByKey = new LinkedHashMap<String, SaltPlan.MethodSalt>();
        if (methodSalts) {
            for (ClassNode node : candidates) {
                Random random = classStream(context, node.name + "#methods");
                List<SaltPlan.MethodSalt> salts = new ArrayList<SaltPlan.MethodSalt>();
                for (MethodNode method : node.methods) {
                    if (!localSaltEligible(context, node, method)) {
                        skipped++;
                        continue;
                    }
                    SaltPlan.MethodSalt salt = new SaltPlan.MethodSalt(node.name, method.name, method.desc,
                            random.nextInt(), random.nextInt());
                    salt.node = method;
                    salts.add(salt);
                    methodSaltByKey.put(salt.key(), salt);
                }
                if (!salts.isEmpty()) {
                    methodSaltsByOwner.put(node.name, salts);
                }
            }
        }

        SaltPlan.DispatcherNames dispatcherNames = null;
        ClassNode dispatcher = null;
        if (options.dispatcher && !classSalts.isEmpty()) {
            dispatcherNames = dispatcherNames(context);
            ClassNode built = SaltDispatcher.build(classSalts, dispatcherNames);
            if (verifyGenerated(context, built)) {
                dispatcher = built;
            } else {
                context.log().warn("salt: generated dispatcher failed verification; "
                        + "class salts fall back to inline constants");
                dispatcherNames = null;
            }
        }

        int classCount = 0;
        int fieldCount = 0;
        int methodCount = 0;
        int fakeCount = 0;
        for (ClassNode node : candidates) {
            SaltPlan.ClassSalt classSalt = saltByOwner.get(node.name);
            List<SaltPlan.MethodSalt> salts = methodSaltsByOwner.get(node.name);
            if (classSalt == null && (salts == null || salts.isEmpty())) {
                continue;
            }
            int[] applied = applyClassSalts(context, node, classSalt, salts, options, dispatcherNames);
            if (applied == null) {
                continue;
            }
            if (applied[0] > 0) {
                classCount += applied[0];
                fieldCount += applied[0];
                fakeCount += applied[0];
            }
            methodCount += applied[1];
            if (applied[0] == 0) {

                if (salts != null) {
                    for (SaltPlan.MethodSalt salt : salts) {
                        salt.applied = false;
                        salt.local = -1;
                    }
                }
            }
        }

        if (dispatcher != null && fieldCount > 0) {
            context.classes().addGenerated(dispatcher);
            stats.add("salt.dispatchers", 1);
        } else if (dispatcher != null) {
            context.log().debug("salt: no class kept its salt field, dispatcher discarded");
        }

        int paramCount = 0;
        int siteCount = 0;
        if (options.paramSalts) {
            Map<String, List<SaltPlan.CallSite>> callSites = collectCallSites(context);
            List<SaltPlan.ParamSalt> paramSalts =
                    planParamSalts(context, candidates, callSites, options, stats);
            if (!paramSalts.isEmpty()) {
                int[] applied = applyParamSalts(context, paramSalts, callSites, methodSaltByKey);
                if (applied != null) {
                    paramCount = applied[0];
                    siteCount = applied[1];
                }
            }
        }

        for (SaltPlan.ClassSalt salt : classSalts) {
            if (salt.materialized) {
                putSecretInt(context, "salt.class." + salt.owner, salt.value);
            }
        }
        for (SaltPlan.MethodSalt salt : methodSaltByKey.values()) {
            if (salt.applied && salt.node != null) {
                putSecretInt(context, "salt.method." + salt.owner + "." + salt.node.name + salt.node.desc,
                        salt.value);
            }
        }

        for (ClassNode node : context.classes().classes().values()) {
            if (!context.classes().isGenerated(node.name)) {
                context.hierarchy().addInput(node);
            }
        }

        stats.add("salt.classes", classCount);
        stats.add("salt.fields", fieldCount);
        stats.add("salt.methods", methodCount);
        stats.add("salt.methodParams", paramCount);
        stats.add("salt.methodParams.sites", siteCount);
        stats.add("salt.sites", siteCount);
        stats.add("salt.fakeValues", fakeCount);
        stats.add("salt.skipped", skipped);
        if (stats.snapshot().get("salt.skip.rollback") == null) {
            stats.add("salt.skip.rollback", 0L);
        }
        context.log().info("salt: %d class salt(s), %d method salt(s), %d parameter salt(s) over "
                        + "%d call site(s), dispatcher=%s, %d skipped",
                Integer.valueOf(classCount), Integer.valueOf(methodCount), Integer.valueOf(paramCount),
                Integer.valueOf(siteCount), Boolean.valueOf(dispatcher != null), Integer.valueOf(skipped));
    }

    private static final class Options {
        final boolean classSalts;
        final boolean methodSalts;
        final boolean paramSalts;
        final boolean dispatcher;
        final boolean unifyAccess;
        final boolean nonPrivate;

        Options(PassContext context) {
            this.classSalts = context.config().optionBool("salt.class", true);
            this.methodSalts = context.config().optionBool("salt.method", true);
            this.paramSalts = context.config().optionBool("salt.methodParams", false);
            this.dispatcher = context.config().optionBool("salt.dispatcher", true);
            this.unifyAccess = context.config().optionBool("salt.unifyAccess", true);
            this.nonPrivate = context.config().optionBool("salt.method.public", false);
        }

        boolean any() {
            return classSalts || methodSalts || paramSalts;
        }
    }

    private static boolean localSaltEligible(PassContext context, ClassNode node, MethodNode method) {
        if (method.name.startsWith("<")) {
            return false;
        }
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
            return false;
        }
        if (method.instructions == null || method.instructions.size() == 0) {
            return false;
        }
        if (AsmUtil.hasAnnotation(method, KEEP_DESC)) {
            return false;
        }
        return !context.rules().keepMethod(node.name, method);
    }

    private static boolean serializationHook(String name) {
        return "readObject".equals(name) || "writeObject".equals(name) || "readResolve".equals(name)
                || "writeReplace".equals(name) || "readObjectNoData".equals(name);
    }

    private static boolean editableClass(PassContext context, ClassNode node) {
        if (context.classes().isGenerated(node.name) || context.classes().isFrozen(node.name)) {
            return false;
        }
        if (context.rules().skipBodyTransform(node.name)) {
            return false;
        }
        return context.rules().transformClass(node);
    }

    private static boolean paramSaltCandidate(PassContext context, ClassNode node, MethodNode method,
                                              Options options, Set<String> handleKeys,
                                              Set<String> reflectiveNames) {
        if (method.name.startsWith("<") || "main".equals(method.name)) {
            return false;
        }
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE | Opcodes.ACC_VARARGS)) != 0) {
            return false;
        }
        if (method.instructions == null || method.instructions.size() == 0) {
            return false;
        }
        if (method.visibleParameterAnnotations != null || method.invisibleParameterAnnotations != null
                || method.parameters != null) {
            return false;
        }
        if (serializationHook(method.name)) {
            return false;
        }
        if (AsmUtil.hasAnnotation(method, KEEP_DESC)) {
            return false;
        }
        if (context.rules().keepMethod(node.name, method)) {
            return false;
        }
        if (reflectiveNames.contains(method.name)) {
            return false;
        }
        if (handleKeys.contains(node.name + "#" + method.name + "#" + method.desc)) {
            return false;
        }
        boolean isPrivate = (method.access & Opcodes.ACC_PRIVATE) != 0;
        if (!isPrivate) {
            if (!options.nonPrivate) {
                return false;
            }
            if ((method.access & Opcodes.ACC_STATIC) == 0
                    || (method.access & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED)) != 0
                    || (method.access & Opcodes.ACC_FINAL) == 0) {
                return false;
            }
            if ((node.access & Opcodes.ACC_FINAL) == 0) {
                return false;
            }
        }
        return !declaredInAncestors(context, node.name, method.name, method.desc);
    }

    private static boolean declaredInAncestors(PassContext context, String owner, String name, String desc) {
        Deque<String> queue = new ArrayDeque<String>();
        Set<String> seen = new HashSet<String>();
        ClassInfo info = context.hierarchy().resolve(owner);
        if (info.superName() != null) {
            queue.add(info.superName());
        }
        for (String itf : info.interfaces()) {
            queue.add(itf);
        }
        while (!queue.isEmpty()) {
            String current = queue.poll();
            if (current == null || !seen.add(current)) {
                continue;
            }
            ClassInfo ancestor = context.hierarchy().resolve(current);
            if (ancestor.hasMethod(name, desc)) {
                return true;
            }
            if (ancestor.superName() != null) {
                queue.add(ancestor.superName());
            }
            for (String itf : ancestor.interfaces()) {
                queue.add(itf);
            }
        }
        return false;
    }

    private static Map<String, List<SaltPlan.CallSite>> collectCallSites(PassContext context) {
        Map<String, List<SaltPlan.CallSite>> sites = new LinkedHashMap<String, List<SaltPlan.CallSite>>();
        for (ClassNode node : context.classes().classes().values()) {
            if (context.classes().isGenerated(node.name)) {
                continue;
            }
            for (MethodNode method : node.methods) {
                if (method.instructions == null) {
                    continue;
                }
                for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (!(insn instanceof MethodInsnNode)) {
                        continue;
                    }
                    MethodInsnNode call = (MethodInsnNode) insn;
                    String declaring = call.owner;
                    ClassInfo resolved = context.hierarchy().resolveMethod(call.owner, call.name, call.desc);
                    if (resolved != null) {
                        declaring = resolved.name();
                    }
                    boolean indirect = !declaring.equals(call.owner);
                    if (context.hierarchy().isKnown(declaring) && !context.hierarchy().isInput(declaring)) {

                        indirect = true;
                    }
                    String key = declaring + "#" + call.name + "#" + call.desc;
                    List<SaltPlan.CallSite> list = sites.get(key);
                    if (list == null) {
                        list = new ArrayList<SaltPlan.CallSite>();
                        sites.put(key, list);
                    }
                    list.add(new SaltPlan.CallSite(node, method, call, indirect));
                }
            }
        }
        return sites;
    }

    private static List<SaltPlan.ParamSalt> planParamSalts(PassContext context, List<ClassNode> candidates,
                                                           Map<String, List<SaltPlan.CallSite>> callSites,
                                                           Options options, Stats stats) {
        Set<String> handleKeys = scanHandles(context);
        Set<String> reflectiveNames = scanReflectiveNames(context);
        Map<MethodNode, Boolean> verifiedCallers = new IdentityHashMap<MethodNode, Boolean>();
        List<SaltPlan.ParamSalt> items = new ArrayList<SaltPlan.ParamSalt>();
        int skipped = 0;
        for (ClassNode node : candidates) {
            Random random = classStream(context, node.name + "#params");
            for (MethodNode method : node.methods) {
                if (!paramSaltCandidate(context, node, method, options, handleKeys, reflectiveNames)) {
                    skipped++;
                    continue;
                }
                String key = node.name + "#" + method.name + "#" + method.desc;
                List<SaltPlan.CallSite> sites = callSites.get(key);
                if (sites == null || sites.isEmpty()) {
                    skipped++;
                    stats.add("salt.skip.param.noCallSite", 1);
                    continue;
                }
                String refusal = null;
                List<SaltPlan.CallSite> usable = new ArrayList<SaltPlan.CallSite>();
                boolean isPrivate = (method.access & Opcodes.ACC_PRIVATE) != 0;
                for (SaltPlan.CallSite site : sites) {
                    if (site.indirect && isPrivate) {

                        refusal = "indirect";
                        break;
                    }
                    if (!editableClass(context, site.callerClass)) {
                        refusal = "readonly";
                        break;
                    }
                    Boolean ok = verifiedCallers.get(site.caller);
                    if (ok == null) {
                        MethodGate gate = new MethodGate(context);
                        ok = Boolean.valueOf(gate.verify(site.callerClass, MethodGate.copy(site.caller)));
                        verifiedCallers.put(site.caller, ok);
                    }
                    if (!ok.booleanValue()) {
                        refusal = "unverifiable";
                        break;
                    }
                    usable.add(site);
                }
                if (refusal != null) {
                    skipped++;
                    stats.add("salt.skip.param." + refusal, 1);
                    continue;
                }
                if (usable.isEmpty()) {
                    skipped++;
                    stats.add("salt.skip.param.unused", 1);
                    continue;
                }
                items.add(new SaltPlan.ParamSalt(node.name, method.name, method.desc,
                        SaltCode.appendInt(method.desc), random.nextInt()));
            }
        }
        if (skipped > 0) {
            stats.add("salt.methodParams.skipped", skipped);
        }
        if (items.isEmpty() && options.paramSalts) {
            context.log().info("salt: no method qualified for a parameter salt");
        }
        return items;
    }

    private static Set<String> scanHandles(PassContext context) {
        Set<String> keys = new LinkedHashSet<String>();
        for (ClassNode node : context.classes().classes().values()) {
            for (MethodNode method : node.methods) {
                if (method.instructions == null) {
                    continue;
                }
                for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof InvokeDynamicInsnNode) {
                        InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) insn;
                        addHandle(indy.bsm, keys);
                        for (Object argument : indy.bsmArgs) {
                            if (argument instanceof Handle) {
                                addHandle((Handle) argument, keys);
                            }
                        }
                    } else if (insn instanceof LdcInsnNode) {
                        Object constant = ((LdcInsnNode) insn).cst;
                        if (constant instanceof Handle) {
                            addHandle((Handle) constant, keys);
                        } else if (constant instanceof ConstantDynamic) {
                            ConstantDynamic dynamic = (ConstantDynamic) constant;
                            addHandle(dynamic.getBootstrapMethod(), keys);
                            for (int i = 0; i < dynamic.getBootstrapMethodArgumentCount(); i++) {
                                Object argument = dynamic.getBootstrapMethodArgument(i);
                                if (argument instanceof Handle) {
                                    addHandle((Handle) argument, keys);
                                }
                            }
                        }
                    }
                }
            }
        }
        return keys;
    }

    private static void addHandle(Handle handle, Set<String> keys) {
        if (handle != null) {
            keys.add(handle.getOwner() + "#" + handle.getName() + "#" + handle.getDesc());
        }
    }

    private static Set<String> scanReflectiveNames(PassContext context) {
        Set<String> names = new LinkedHashSet<String>();
        for (ClassNode node : context.classes().classes().values()) {
            for (MethodNode method : node.methods) {
                if (method.instructions == null) {
                    continue;
                }
                String last = null;
                for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof LdcInsnNode) {
                        Object constant = ((LdcInsnNode) insn).cst;
                        if (constant instanceof String) {
                            last = (String) constant;
                        }
                        continue;
                    }
                    if (!(insn instanceof MethodInsnNode)) {
                        continue;
                    }
                    MethodInsnNode call = (MethodInsnNode) insn;
                    if (last != null && isLookup(call)) {
                        names.add(last);
                    }
                    last = null;
                }
            }
        }
        return names;
    }

    private static boolean isLookup(MethodInsnNode call) {
        if ("java/lang/Class".equals(call.owner)) {
            return "getMethod".equals(call.name) || "getDeclaredMethod".equals(call.name)
                    || "getField".equals(call.name) || "getDeclaredField".equals(call.name);
        }
        return SaltCode.LOOKUP.equals(call.owner);
    }

    private static int[] applyClassSalts(PassContext context, ClassNode node, SaltPlan.ClassSalt classSalt,
                                         List<SaltPlan.MethodSalt> salts, Options options,
                                         SaltPlan.DispatcherNames dispatcherNames) {
        if (classSalt == null && (salts == null || salts.isEmpty())) {
            return null;
        }
        final Stats stats = context.stats();
        List<FieldNode> savedFields = new ArrayList<FieldNode>(node.fields);
        int savedAccess = node.access;
        List<Snapshot> snapshots = new ArrayList<Snapshot>();
        List<MethodNode> targets = new ArrayList<MethodNode>();
        List<MethodNode> works = new ArrayList<MethodNode>();
        List<SaltPlan.MethodSalt> planned = new ArrayList<SaltPlan.MethodSalt>();
        MethodNode createdClinit = null;
        MethodGate gate = new MethodGate(context);
        boolean committed = false;
        try {
            if (classSalt != null && salts != null) {
                Map<String, MethodNode> byKey = new LinkedHashMap<String, MethodNode>();
                for (MethodNode method : node.methods) {
                    byKey.put(method.name + method.desc, method);
                }
                for (SaltPlan.MethodSalt salt : salts) {
                    MethodNode target = byKey.get(salt.name + salt.desc);
                    if (target == null) {
                        continue;
                    }
                    salt.node = target;
                    snapshots.add(Snapshot.of(target));
                    MethodNode work = MethodGate.copy(target);
                    int slot = Math.max(work.maxLocals, SaltCode.argumentSlots(work));
                    InsnList head = new InsnList();
                    SaltCode.emitSelfCancelField(head, node.name, classSalt.fieldName, salt.mask, salt.value);
                    head.add(new VarInsnNode(Opcodes.ISTORE, slot));
                    work.instructions.insert(head);
                    work.maxLocals = slot + 1;
                    if (!gate.verify(node, work)) {
                        stats.add("salt.skipped", 1);
                        stats.add("salt.skip.verify", 1);
                        continue;
                    }
                    salt.local = slot;
                    targets.add(target);
                    works.add(work);
                    planned.add(salt);
                }
            }

            if (classSalt != null) {
                node.fields.add(Math.min(classSalt.position, node.fields.size()),
                        new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                                classSalt.fieldName, "I", null, null));
                if (options.unifyAccess) {
                    unifyAccess(node, stats);
                }
                MethodNode clinit = findClinit(node);
                MethodNode clinitWork;
                if (clinit == null) {
                    clinitWork = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
                    clinitWork.instructions.add(new InsnNode(Opcodes.RETURN));
                } else {
                    snapshots.add(Snapshot.of(clinit));
                    clinitWork = MethodGate.copy(clinit);
                }
                InsnList head = new InsnList();
                if (dispatcherNames != null) {
                    SaltCode.emitDispatcherStore(head, dispatcherNames, classSalt.fakeValue,
                            node.name, classSalt.fieldName);
                } else {
                    SaltCode.emitConstantStore(head, classSalt.value, node.name, classSalt.fieldName);
                }
                clinitWork.instructions.insert(head);
                if (!gate.verify(node, clinitWork)) {
                    throw new IllegalStateException("class salt store does not verify in " + node.name);
                }
                if (clinit == null) {
                    node.methods.add(clinitWork);
                    createdClinit = clinitWork;
                } else {
                    MethodGate.commit(clinit, clinitWork);
                }
            }

            for (int i = 0; i < targets.size(); i++) {
                MethodGate.commit(targets.get(i), works.get(i));
            }
            if (!gate.writes(node)) {
                throw new IllegalStateException("class does not serialise after salting: " + node.name);
            }
            committed = true;
        } catch (RuntimeException failure) {
            context.log().debug("salt: rolling back %s: %s", node.name, String.valueOf(failure));
        } finally {
            if (!committed) {
                for (Snapshot snapshot : snapshots) {
                    snapshot.restore();
                }
                node.fields.clear();
                node.fields.addAll(savedFields);
                node.access = savedAccess;
                if (createdClinit != null) {
                    node.methods.remove(createdClinit);
                }
                stats.add("salt.skip.rollback", 1);
                stats.add("salt.skipped", 1);
                return null;
            }
        }

        for (SaltPlan.MethodSalt salt : planned) {
            salt.applied = true;
        }
        if (classSalt != null) {
            classSalt.materialized = true;
        }
        return new int[] { classSalt == null ? 0 : 1, planned.size() };
    }

    private static void unifyAccess(ClassNode node, Stats stats) {
        if ((node.access & Opcodes.ACC_ENUM) != 0
                || (node.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION | Opcodes.ACC_MODULE)) != 0) {
            return;
        }
        if ((node.access & Opcodes.ACC_PUBLIC) != 0) {
            return;
        }
        node.access = (node.access | Opcodes.ACC_PUBLIC)
                & ~(Opcodes.ACC_PRIVATE | Opcodes.ACC_PROTECTED);
        stats.add("salt.unified", 1);
    }

    private static int[] applyParamSalts(PassContext context, List<SaltPlan.ParamSalt> items,
                                         Map<String, List<SaltPlan.CallSite>> callSites,
                                         Map<String, SaltPlan.MethodSalt> methodSalts) {
        final Stats stats = context.stats();
        List<Edit> edits = new ArrayList<Edit>();
        Map<MethodNode, Edit> index = new IdentityHashMap<MethodNode, Edit>();

        String failure = null;
        for (SaltPlan.ParamSalt item : items) {
            ClassNode owner = context.classes().getClass(item.owner);
            MethodNode target = owner == null ? null : findMethod(owner, item.name, item.desc);
            if (target == null) {
                failure = "method vanished: " + item.owner + "." + item.name + item.desc;
                break;
            }
            Edit edit = edit(edits, index, owner, target);
            edit.descChange = true;
            edit.newDesc = item.newDesc;
            SaltCode.shiftLocalSlots(edit.work, SaltCode.argumentSlots(target), 1);
            edit.work.desc = item.newDesc;
            edit.work.signature = null;
        }

        if (failure == null) {
            for (SaltPlan.ParamSalt item : items) {
                List<SaltPlan.CallSite> sites = callSites.get(item.key());
                if (sites == null) {
                    continue;
                }
                for (SaltPlan.CallSite site : sites) {
                    Edit edit = edit(edits, index, site.callerClass, site.caller);
                    AbstractInsnNode workInsn = edit.instructions.get(site.insn);
                    if (workInsn == null) {
                        failure = "call site not found in the copy of "
                                + site.callerClass.name + "." + site.caller.name;
                        break;
                    }
                    InsnList head = new InsnList();
                    SaltPlan.MethodSalt callerSalt = methodSalts.get(
                            site.callerClass.name + "#" + site.caller.name + "#" + site.caller.desc);
                    if (callerSalt != null && callerSalt.applied && callerSalt.local >= 0) {
                        int local = callerSalt.local + (edit.descChange ? 1 : 0);
                        SaltCode.emitSelfCancelLocal(head, local, callerSalt.mask, item.value);
                    } else {

                        AsmUtil.pushInt(head, item.value);
                    }
                    edit.work.instructions.insertBefore(workInsn, head);
                    ((MethodInsnNode) workInsn).desc = item.newDesc;
                    edit.sites++;
                }
                if (failure != null) {
                    break;
                }
            }
        }

        if (failure != null) {
            context.log().warn("salt: parameter salt transaction aborted (%s)", failure);
            stats.add("salt.skip.rollback", 1);
            stats.add("salt.methodParams.aborted", 1);
            return null;
        }

        for (Edit edit : edits) {
            MethodGate gate = new MethodGate(context);
            if (!gate.verify(edit.owner, edit.work)) {
                context.log().warn("salt: parameter salt transaction aborted (%s.%s)",
                        edit.owner.name, edit.target.name);
                stats.add("salt.skip.rollback", 1);
                stats.add("salt.methodParams.aborted", 1);
                return null;
            }
        }

        int methods = 0;
        int sites = 0;
        for (Edit edit : edits) {
            MethodGate.commit(edit.target, edit.work);
            if (edit.descChange) {
                edit.target.desc = edit.newDesc;
                edit.target.signature = null;
                methods++;
            }
            sites += edit.sites;
        }
        return new int[] { methods, sites };
    }

    private static Edit edit(List<Edit> edits, Map<MethodNode, Edit> index, ClassNode owner,
                             MethodNode target) {
        Edit existing = index.get(target);
        if (existing != null) {
            return existing;
        }
        Edit created = new Edit(owner, target);
        edits.add(created);
        index.put(target, created);
        return created;
    }

    private static final class Edit {
        final ClassNode owner;
        final MethodNode target;
        final MethodNode work;
        final Map<AbstractInsnNode, AbstractInsnNode> instructions =
                new IdentityHashMap<AbstractInsnNode, AbstractInsnNode>();
        boolean descChange;
        String newDesc;
        int sites;

        Edit(ClassNode owner, MethodNode target) {
            this.owner = owner;
            this.target = target;
            this.work = MethodGate.copy(target);
            for (AbstractInsnNode original = target.instructions.getFirst(),
                    copy = work.instructions.getFirst();
                    original != null && copy != null;
                    original = original.getNext(), copy = copy.getNext()) {
                instructions.put(original, copy);
            }
        }
    }

    private static final class Snapshot {
        private final MethodNode live;
        private final MethodNode saved;
        private final List<LocalVariableNode> locals;
        private final List<LocalVariableAnnotationNode> visibleLocal;
        private final List<LocalVariableAnnotationNode> invisibleLocal;

        private Snapshot(MethodNode live, MethodNode saved, List<LocalVariableNode> locals,
                         List<LocalVariableAnnotationNode> visibleLocal,
                         List<LocalVariableAnnotationNode> invisibleLocal) {
            this.live = live;
            this.saved = saved;
            this.locals = locals;
            this.visibleLocal = visibleLocal;
            this.invisibleLocal = invisibleLocal;
        }

        static Snapshot of(MethodNode live) {
            return new Snapshot(live, MethodGate.copy(live), live.localVariables,
                    live.visibleLocalVariableAnnotations, live.invisibleLocalVariableAnnotations);
        }

        void restore() {
            live.instructions = saved.instructions;
            live.tryCatchBlocks = saved.tryCatchBlocks;
            live.maxStack = saved.maxStack;
            live.maxLocals = saved.maxLocals;
            live.desc = saved.desc;
            live.signature = saved.signature;
            live.access = saved.access;
            live.localVariables = locals;
            live.visibleLocalVariableAnnotations = visibleLocal;
            live.invisibleLocalVariableAnnotations = invisibleLocal;
        }
    }

    private static MethodNode findMethod(ClassNode node, String name, String desc) {
        for (MethodNode method : node.methods) {
            if (method.name.equals(name) && method.desc.equals(desc)) {
                return method;
            }
        }
        return null;
    }

    private static MethodNode findClinit(ClassNode node) {
        for (MethodNode method : node.methods) {
            if ("<clinit>".equals(method.name)) {
                return method;
            }
        }
        return null;
    }

    private static String uniqueFieldName(ClassNode node, NameGenerator names, Random random) {
        for (int attempt = 0; attempt < 64; attempt++) {
            String candidate = names.random(3 + random.nextInt(5));
            boolean clash = false;
            for (FieldNode field : node.fields) {
                if (field.name.equals(candidate)) {
                    clash = true;
                    break;
                }
            }
            if (!clash) {
                return candidate;
            }
        }
        return names.random(14) + "x";
    }

    private static SaltPlan.DispatcherNames dispatcherNames(PassContext context) {
        Random random = classStream(context, "dispatcher");
        NameGenerator names = new NameGenerator(random, "");
        SaltPlan.DispatcherNames out = new SaltPlan.DispatcherNames();
        String className = RuntimeNames.path(names.random(3));
        for (int attempt = 0; attempt < 64 && context.classes().getClass(className) != null; attempt++) {
            className = RuntimeNames.path(names.random(3 + random.nextInt(3)));
        }
        out.className = className;
        Set<String> used = new HashSet<String>();
        out.hasher = uniqueName(names, used);
        out.initValues = uniqueName(names, used);
        out.retrieve = uniqueName(names, used);
        out.retrieveOrdered = uniqueName(names, used);
        out.classValues = uniqueName(names, used);
        out.initializedValues = uniqueName(names, used);
        return out;
    }

    private static String uniqueName(NameGenerator names, Set<String> used) {
        for (int attempt = 0; attempt < 64; attempt++) {
            String candidate = names.next();
            if (used.add(candidate)) {
                return candidate;
            }
        }
        return names.random(12);
    }

    private static boolean verifyGenerated(PassContext context, ClassNode node) {
        try {
            byte[] bytes = UmbraClassWriter.toBytes(node, context.hierarchy());
            StringWriter errors = new StringWriter();
            CheckClassAdapter.verify(new ClassReader(bytes), false, new PrintWriter(errors));
            if (errors.toString().trim().isEmpty()) {
                return true;
            }
            context.log().warn("salt: dispatcher verification: %s", errors.toString().trim());
            return false;
        } catch (Throwable failure) {
            context.log().warn("salt: dispatcher generation failed: %s", String.valueOf(failure));
            return false;
        }
    }

    private static void putSecretInt(PassContext context, String key, int value) {
        context.putSecret(key, new byte[] {
                (byte) (value >>> 24), (byte) (value >>> 16), (byte) (value >>> 8), (byte) value });
    }

    private static Random classStream(PassContext context, String className) {
        byte[] material = BuildRoot.derive(context.config().seed(), DOMAIN);
        long domain = 0L;
        for (int i = 0; i < 8; i++) {
            domain |= (material[i] & 0xFFL) << (8 * i);
        }
        long nameHash = className == null ? 0L : (long) className.hashCode();
        return new Random(domain ^ (nameHash * 0x9E3779B97F4A7C15L) ^ context.config().seed());
    }
}
