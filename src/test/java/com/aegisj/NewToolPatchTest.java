package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.NewToolPatchPass;
import com.aegisj.patches.PatchCatalog;
import com.aegisj.patches.VendorPatch;
import com.aegisj.patchemit.EmitterRegistry;
import com.aegisj.patchemit.NewToolEmitters;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Stream;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Standalone proof for the new-tool countermeasures: runs {@link NewToolPatchPass}, writes a real
 * JAR, asserts each emitted bytecode shape with ASM, then loads the classes and checks that the
 * expected plaintext / poison is returned in the correct caller context.
 *
 * <p>Prints PASS/FAIL per check and exits nonzero on any failure.</p>
 */
public final class NewToolPatchTest {

    private static final long SEED = 12345L;
    private static final String APP = "fixture/LinkApp";
    private static final String POISON = NewToolEmitters.POISON;
    private static final List<String> OLD_FIXED_NAMES = List.of(
            "com/aegisj/emitted/newtool/", "com.aegisj.emitted.newtool.",
            "NtThreadtearVmGuard", "NtRecafInlineGuard", "NtRecafFlowTrap",
            "NtOpastorelloLookupGuard", "NtOpastorelloCaller", "NtJmdRuntimeKey",
            "NtZkmDecoy", "NtZkmReal");

    private static Map<String, byte[]> jarBytes;
    private static int checks;
    private static int failures;

    private NewToolPatchTest() {
    }

    public static void main(String[] args) throws Exception {
        checkProfileGate();

        Path work = Files.createTempDirectory("aegisj-newtool-");
        try {
            run(work);
        } finally {
            deleteTree(work);
        }
        summary();
    }

    private static void run(Path work) throws Exception {
        Config config = new Config();
        config.profile = Profile.FORTRESS;
        config.seed = SEED;
        config.verbose = false;
        Workspace workspace = new Workspace();
        PassContext ctx = new PassContext(workspace, config, new RandomSource(config.seed));

        NewToolPatchPass pass = new NewToolPatchPass();
        pass.apply(ctx);
        int afterFirst = workspace.classes.size();
        pass.apply(ctx); // idempotent
        check("pass is idempotent", workspace.classes.size() == afterFirst,
                "first=" + afterFirst + " second=" + workspace.classes.size());
        check("missing application main is measured",
                ctx.metrics.get("patches.newtool.linkSkippedNoMain") == 2,
                "metric=" + ctx.metrics.get("patches.newtool.linkSkippedNoMain"));
        checkNames(ctx);

        Path jar = work.resolve("newtool.jar");
        JarWriter.write(workspace, jar, config);
        Map<String, ClassNode> classes = readClasses(jar);
        jarBytes = readBytes(jar);
        Map<String, byte[]> bytes = jarBytes;
        System.out.println("[newtool-test] output = " + jar);
        System.out.println("[newtool-test] classes = " + classes.size());

        checkCatalog();
        checkNoFixedNames(bytes);
        checkReachability(work);
        checkNoGotoMainIdempotence();
        checkThreadtear(classes, bytes);
        checkRecafInline(classes);
        checkRecafFlow(classes);
        checkOpastorello(classes);
        checkJmd(classes);
        checkZelix(classes);
    }

    // ------------------------------------------------------------------ profile

    private static void checkProfileGate() {
        NewToolPatchPass pass = new NewToolPatchPass();
        check("pass id is F-newtool-patches", "F-newtool-patches".equals(pass.id()));
        Config balanced = new Config();
        balanced.profile = Profile.BALANCED;
        Config hard = new Config();
        hard.profile = Profile.HARD;
        Config fortress = new Config();
        fortress.profile = Profile.FORTRESS;
        check("BALANCED does not emit new-tool patches", !pass.enabled(balanced));
        check("HARD emits new-tool patches", pass.enabled(hard));
        check("FORTRESS emits new-tool patches", pass.enabled(fortress));
    }

    private static void checkCatalog() {
        check("catalogue has six new-tool entries", PatchCatalog.ALL.stream()
                .filter(p -> p.id().startsWith("NT-")).count() == 6);
        for (String id : NewToolEmitters.IDS) {
            VendorPatch vp = PatchCatalog.ALL.stream().filter(p -> p.id().equals(id))
                    .findFirst().orElse(null);
            check("catalogue " + id + " is emitted=true", vp != null && vp.emitted());
            check("registry has emitter for " + id, EmitterRegistry.implementedIds().contains(id));
        }
        check("emitted count grew from 88 to at least 94", PatchCatalog.emittedCount() >= 94,
                "emitted=" + PatchCatalog.emittedCount());
    }

    // ---------------------------------------------------------- names / reachability

    private static void checkNames(PassContext ctx) {
        List<String> names = NewToolEmitters.emittedNames(ctx);
        List<String> repeated = NewToolEmitters.emittedNames(context(SEED));
        List<String> other = NewToolEmitters.emittedNames(context(SEED + 1));
        check("eight concrete NewTool classes have names", names.size() == 8, "names=" + names);
        check("NewTool names are unique", new HashSet<>(names).size() == names.size());
        check("same seed yields identical neutral class names", names.equals(repeated));
        boolean changed = names.size() == other.size();
        for (int i = 0; changed && i < names.size(); i++) changed = !names.get(i).equals(other.get(i));
        check("different seeds yield different class names", changed);

        List<String> forbidden = List.of("aegisj", "newtool", "nt", "threadtear", "recaf",
                "opastorello", "jmd", "zelix", "zkm", "guard", "trap", "decoy");
        boolean neutral = true;
        for (String name : names) {
            String lower = name.toLowerCase(java.util.Locale.ROOT);
            neutral &= name.matches("p/[0-9a-f]{32}/c[0-9a-f]{32}");
            for (String token : forbidden) neutral &= !lower.contains(token);
        }
        check("NewTool class names are valid and contain no fixed/tool/purpose tokens", neutral,
                "names=" + names);
    }

    private static void checkNoFixedNames(Map<String, byte[]> bytes) {
        List<String> found = new ArrayList<>();
        for (Map.Entry<String, byte[]> entry : bytes.entrySet()) {
            if (!entry.getKey().endsWith(".class")) continue;
            String text = new String(entry.getValue(), StandardCharsets.ISO_8859_1);
            for (String old : OLD_FIXED_NAMES) {
                if (entry.getKey().contains(old) || text.contains(old)) found.add(entry.getKey() + ":" + old);
            }
        }
        check("no old fixed generated package/class names remain in output bytecode", found.isEmpty(),
                String.join(", ", found));
    }

    private static void checkReachability(Path work) throws Exception {
        Workspace workspace = new Workspace();
        ClassNode app = linkApplication();
        workspace.putClass(app);
        Config config = new Config();
        config.profile = Profile.HARD;
        config.seed = SEED;
        config.verbose = false;
        config.controlFlow.uncommonObfuscation = false;
        PassContext ctx = new PassContext(workspace, config, new RandomSource(SEED));

        byte[] original = serialize(app);
        ByteLoader baselineLoader = new ByteLoader(Map.of(APP.replace('/', '.'), original), null);
        int[] expected = mainBehavior(baselineLoader.loadClass(APP.replace('/', '.')));
        check("synthetic main baseline behaves as expected", Arrays.equals(new int[]{-1, 0, 4}, expected),
                Arrays.toString(expected));

        MethodNode main = method(app, "main");
        insertIndependentDeadBlock(main); // another pass owns an entry block before ours
        NewToolPatchPass pass = new NewToolPatchPass();
        pass.apply(ctx);
        List<String> owners = NewToolEmitters.emittedNames(ctx);
        check("application main is linked once", ctx.metrics.get("patches.newtool.linkedMains") == 1,
                "metric=" + ctx.metrics.get("patches.newtool.linkedMains"));
        check("all eight structural reachability edges are recorded",
                ctx.metrics.get("patches.newtool.reachabilityEdges") == owners.size(),
                "metric=" + ctx.metrics.get("patches.newtool.reachabilityEdges"));
        for (String owner : owners) {
            check("application main directly references " + owner,
                    directReferenceCount(main, owner) == 1,
                    "count=" + directReferenceCount(main, owner));
        }
        check("reachability calls are enclosed by a statically never-taken branch",
                hasLinkBlock(main, owners));
        check("independent entry block composes before NewTool linking",
                constantFalseBranches(main) == 2, "branches=" + constantFalseBranches(main));

        int classCount = workspace.classes.size();
        insertIndependentDeadBlock(main); // and another pass prepends a block after ours
        pass.apply(ctx);
        check("repeated linking remains bytecode-idempotent", workspace.classes.size() == classCount
                && owners.stream().allMatch(owner -> directReferenceCount(main, owner) == 1));
        check("repeated linking detects its invokes rather than assuming pristine main",
                ctx.metrics.get("patches.newtool.alreadyLinkedMains") == 1
                        && ctx.metrics.get("patches.newtool.linkedMains") == 1);
        check("independent entry block composes after NewTool linking",
                constantFalseBranches(main) == 3 && hasLinkBlock(main, owners),
                "branches=" + constantFalseBranches(main));

        Path jar = work.resolve("linked.jar");
        JarWriter.write(workspace, jar, config);
        Map<String, byte[]> bytes = readBytes(jar);
        checkNoFixedNames(bytes);
        ClassNode writtenApp = readClasses(jar).get(APP);
        MethodNode writtenMain = writtenApp == null ? null : method(writtenApp, "main");
        check("serialized main directly references every generated NewTool class",
                writtenMain != null && owners.stream()
                        .allMatch(owner -> directReferenceCount(writtenMain, owner) == 1));
        check("serialized reachability branch remains statically never taken",
                writtenMain != null && hasLinkBlock(writtenMain, owners));
        Map<String, byte[]> definitions = new HashMap<>();
        definitions.put(APP.replace('/', '.'), bytes.get(APP + ".class"));
        for (String owner : owners) definitions.put(owner.replace('/', '.'), bytes.get(owner + ".class"));
        ByteLoader loader = new ByteLoader(definitions, null);

        String mainReport = verify(APP, bytes.get(APP + ".class"), loader);
        check("CheckClassAdapter.verify passes for modified application main", mainReport.isBlank(),
                mainReport);
        for (String owner : owners) {
            String report = verify(owner, bytes.get(owner + ".class"), loader);
            check("CheckClassAdapter.verify passes for " + owner, report.isBlank(), report);
        }

        int[] actual = mainBehavior(loader.loadClass(APP.replace('/', '.')));
        check("original main behavior is unchanged", Arrays.equals(expected, actual),
                "expected=" + Arrays.toString(expected) + " actual=" + Arrays.toString(actual));
        check("guard code cannot execute because every sole reference is in the never-taken block",
                hasLinkBlock(main, owners)
                        && owners.stream().allMatch(owner -> directReferenceCount(main, owner) == 1));
    }

    private static void checkNoGotoMainIdempotence() throws Exception {
        ClassNode app = new ClassNode();
        app.version = Opcodes.V17;
        app.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        app.name = "fixture/NoGotoApp";
        app.superName = "java/lang/Object";
        MethodNode main = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "main", "([Ljava/lang/String;)V", null, null);
        main.instructions.add(new InsnNode(Opcodes.RETURN));
        main.maxLocals = 1;
        app.methods.add(main);

        Workspace workspace = new Workspace();
        workspace.putClass(app);
        Config config = new Config();
        config.profile = Profile.HARD;
        config.seed = SEED;
        PassContext ctx = new PassContext(workspace, config, new RandomSource(SEED));
        NewToolPatchPass pass = new NewToolPatchPass();
        pass.apply(ctx);
        pass.apply(ctx);

        List<String> owners = NewToolEmitters.emittedNames(ctx);
        check("main without GOTO is linked once", ctx.metrics.get("patches.newtool.linkedMains") == 1,
                "metric=" + ctx.metrics.get("patches.newtool.linkedMains"));
        check("main without GOTO receives no duplicate guard references",
                owners.stream().allMatch(owner -> directReferenceCount(main, owner) == 1));
        check("main without GOTO is recognized as already linked",
                ctx.metrics.get("patches.newtool.alreadyLinkedMains") == 1,
                "metric=" + ctx.metrics.get("patches.newtool.alreadyLinkedMains"));
    }

    private static ClassNode linkApplication() {
        ClassNode cn = new ClassNode();
        cn.version = Opcodes.V17;
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        cn.name = APP;
        cn.superName = "java/lang/Object";
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "RESULT", "I", null, null));

        MethodNode constructor = new MethodNode(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        constructor.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/Object",
                "<init>", "()V", false));
        constructor.instructions.add(new InsnNode(Opcodes.RETURN));
        constructor.maxStack = 1;
        constructor.maxLocals = 1;
        cn.methods.add(constructor);

        LabelNode nonNull = new LabelNode();
        LabelNode done = new LabelNode();
        MethodNode main = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "main",
                "([Ljava/lang/String;)V", null, null);
        main.instructions.add(new InsnNode(Opcodes.ICONST_0));
        main.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, APP, "RESULT", "I"));
        main.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        main.instructions.add(new JumpInsnNode(Opcodes.IFNONNULL, nonNull));
        main.instructions.add(new InsnNode(Opcodes.ICONST_M1));
        main.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, APP, "RESULT", "I"));
        main.instructions.add(new InsnNode(Opcodes.RETURN));
        main.instructions.add(nonNull);
        main.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        main.instructions.add(new InsnNode(Opcodes.ARRAYLENGTH));
        main.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, APP, "RESULT", "I"));
        main.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        main.instructions.add(new InsnNode(Opcodes.ARRAYLENGTH));
        main.instructions.add(new JumpInsnNode(Opcodes.IFLE, done));
        main.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC, APP, "RESULT", "I"));
        main.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        main.instructions.add(new InsnNode(Opcodes.ICONST_0));
        main.instructions.add(new InsnNode(Opcodes.AALOAD));
        main.instructions.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String",
                "length", "()I", false));
        main.instructions.add(new InsnNode(Opcodes.IADD));
        main.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC, APP, "RESULT", "I"));
        main.instructions.add(done);
        main.instructions.add(new InsnNode(Opcodes.RETURN));
        main.maxStack = 3;
        main.maxLocals = 1;
        cn.methods.add(main);
        return cn;
    }

    private static void insertIndependentDeadBlock(MethodNode main) {
        LabelNode dead = new LabelNode();
        LabelNode live = new LabelNode();
        InsnList block = new InsnList();
        block.add(new InsnNode(Opcodes.ICONST_0));
        block.add(new JumpInsnNode(Opcodes.IFNE, dead));
        block.add(new JumpInsnNode(Opcodes.GOTO, live));
        block.add(dead);
        block.add(new LdcInsnNode("independent-entry"));
        block.add(new InsnNode(Opcodes.POP));
        block.add(live);
        main.instructions.insert(block);
        main.maxStack = Math.max(main.maxStack, 1);
    }

    private static int directReferenceCount(MethodNode main, String owner) {
        int count = 0;
        for (AbstractInsnNode insn : main.instructions) {
            if (insn instanceof MethodInsnNode call && call.getOpcode() == Opcodes.INVOKESTATIC
                    && owner.equals(call.owner)) count++;
        }
        return count;
    }

    private static int constantFalseBranches(MethodNode main) {
        int count = 0;
        for (AbstractInsnNode insn : main.instructions) {
            if (!(insn instanceof JumpInsnNode branch) || branch.getOpcode() != Opcodes.IFNE) continue;
            AbstractInsnNode previous = branch.getPrevious();
            while (previous != null && previous.getOpcode() < 0) previous = previous.getPrevious();
            if (previous != null && previous.getOpcode() == Opcodes.ICONST_0) count++;
        }
        return count;
    }

    private static boolean hasLinkBlock(MethodNode main, List<String> owners) {
        Set<String> expected = new HashSet<>(owners);
        for (AbstractInsnNode insn : main.instructions) {
            if (!(insn instanceof JumpInsnNode branch) || branch.getOpcode() != Opcodes.IFNE) continue;
            AbstractInsnNode previous = branch.getPrevious();
            while (previous != null && previous.getOpcode() < 0) previous = previous.getPrevious();
            if (previous == null || previous.getOpcode() != Opcodes.ICONST_0) continue;
            Set<String> calls = new HashSet<>();
            for (AbstractInsnNode n = branch.label.getNext(); n != null; n = n.getNext()) {
                if (n instanceof MethodInsnNode call && call.getOpcode() == Opcodes.INVOKESTATIC
                        && expected.contains(call.owner)) calls.add(call.owner);
                if (n instanceof JumpInsnNode merge && merge.getOpcode() == Opcodes.GOTO) break;
            }
            if (calls.equals(expected)) return true;
        }
        return false;
    }

    private static byte[] serialize(ClassNode cn) {
        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cn.accept(writer);
        return writer.toByteArray();
    }

    private static int[] mainBehavior(Class<?> type) throws Exception {
        java.lang.reflect.Method main = type.getMethod("main", String[].class);
        int[] result = new int[3];
        main.invoke(null, (Object) null);
        result[0] = type.getField("RESULT").getInt(null);
        main.invoke(null, (Object) new String[0]);
        result[1] = type.getField("RESULT").getInt(null);
        main.invoke(null, (Object) new String[]{"abc"});
        result[2] = type.getField("RESULT").getInt(null);
        return result;
    }

    private static String verify(String name, byte[] bytecode, ClassLoader loader) {
        StringWriter report = new StringWriter();
        PrintWriter writer = new PrintWriter(report);
        try {
            CheckClassAdapter.verify(new ClassReader(bytecode), loader, false, writer);
        } catch (Throwable failure) {
            return name + ": " + failure;
        } finally {
            writer.flush();
        }
        return report.toString();
    }

    // ------------------------------------------------------------------ NT-TTVM

    private static void checkThreadtear(Map<String, ClassNode> classes,
                                        Map<String, byte[]> bytes) throws Exception {
        ClassNode cn = classes.get(name("NT-TTVM"));
        check("NT-TTVM guard class emitted", cn != null);
        if (cn == null) return;
        MethodNode m = method(cn, "decrypt");
        check("NT-TTVM decrypt(String)String exists", m != null
                && m.desc.equals("(Ljava/lang/String;)Ljava/lang/String;"));
        if (m == null) return;
        List<AbstractInsnNode> ins = insns(m);
        // P48: the stack walker is a static field, created once in <clinit>. Creating it per
        // call put a walker allocation (and a fresh traversal buffer) on the hot path of
        // every encrypted constant: one million literal reads cost about eight seconds.
        check("NT-TTVM does not create a stack walker per call",
                !hasCall(ins, Opcodes.INVOKESTATIC, "java/lang/StackWalker", "getInstance"));
        check("NT-TTVM reads the shared stack walker",
                ins.stream().anyMatch(n -> n instanceof FieldInsnNode f
                        && f.getOpcode() == Opcodes.GETSTATIC
                        && "Ljava/lang/StackWalker;".equals(f.desc)));
        MethodNode ttvmClinit = method(cn, "<clinit>");
        check("NT-TTVM creates the stack walker once, in <clinit>", ttvmClinit != null
                && hasCall(insns(ttvmClinit), Opcodes.INVOKESTATIC,
                "java/lang/StackWalker", "getInstance"));
        check("NT-TTVM calls StackWalker.getCallerClass", hasCall(ins, Opcodes.INVOKEVIRTUAL,
                "java/lang/StackWalker", "getCallerClass"));
        check("NT-TTVM calls MethodHandles.lookup().lookupClass()",
                hasCall(ins, Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup")
                        && hasCall(ins, Opcodes.INVOKEVIRTUAL,
                        "java/lang/invoke/MethodHandles$Lookup", "lookupClass"));
        check("NT-TTVM checks java/security/CodeSource",
                hasCall(ins, Opcodes.INVOKEVIRTUAL, "java/security/ProtectionDomain", "getCodeSource")
                        && ins.stream().anyMatch(n -> n instanceof TypeInsnNode t
                        && t.getOpcode() == Opcodes.INSTANCEOF
                        && "java/security/CodeSource".equals(t.desc)));
        check("NT-TTVM embeds the Threadtear VM tool identifier", hasLdc(ins,
                "me.nov.threadtear.asm.vm.VM"));

        // A normal CodeSource and a normal caller return the token unchanged.
        CodeSource benignCs = new CodeSource(new URL("file:/aegisj-benign/"),
                (java.security.cert.Certificate[]) null);
        String guardEntry = guardName().replace('.', '/') + ".class";
        ByteLoader benignLoader = new ByteLoader(Map.of(guardName(), bytes.get(guardEntry)),
                new ProtectionDomain(benignCs, null));
        Class<?> benignGuard = benignLoader.loadClass(guardName());
        Object plain = benignGuard.getMethod("decrypt", String.class).invoke(null, "HELLO");
        check("NT-TTVM runtime: benign caller with CodeSource -> plaintext",
                "HELLO".equals(plain), "got=" + plain);

        // Same bytes defined without a CodeSource -> poison.
        Map<String, byte[]> nullSource = Map.of(guardName(), bytes.get(guardEntry));
        ByteLoader noSource = new ByteLoader(nullSource,
                new ProtectionDomain((CodeSource) null, null));
        Class<?> noSourceGuard = noSource.loadClass(guardName());
        Object poisoned = noSourceGuard.getMethod("decrypt", String.class).invoke(null, "HELLO");
        check("NT-TTVM runtime: null CodeSource -> poison", POISON.equals(poisoned),
                "got=" + poisoned);

        // A real class named like Threadtear's VM calling the guard -> poison.
        Map<String, byte[]> withVm = new HashMap<>(nullSource);
        withVm.put("me.nov.threadtear.asm.vm.VM", fakeThreadtearVm());
        CodeSource cs = new CodeSource(new URL("file:/aegisj-fake/"),
                (java.security.cert.Certificate[]) null);
        ByteLoader vmLoader = new ByteLoader(withVm, new ProtectionDomain(cs, null));
        Class<?> vm = vmLoader.loadClass("me.nov.threadtear.asm.vm.VM");
        Object vmResult = vm.getMethod("call", String.class).invoke(null, "HELLO");
        check("NT-TTVM runtime: me.nov.threadtear.asm.vm.VM caller -> poison",
                POISON.equals(vmResult), "got=" + vmResult);
        Class<?> vmGuard = vmLoader.loadClass(guardName());
        Object benignInVmLoader = vmGuard.getMethod("decrypt", String.class).invoke(null, "HELLO");
        check("NT-TTVM runtime: same loader but benign caller -> plaintext",
                "HELLO".equals(benignInVmLoader), "got=" + benignInVmLoader);
    }

    // ---------------------------------------------------------------- NT-REC-INL

    private static void checkRecafInline(Map<String, ClassNode> classes) throws Exception {
        ClassNode cn = classes.get(name("NT-REC-INL"));
        check("NT-REC-INL guard class emitted", cn != null);
        if (cn == null) return;
        MethodNode floor = method(cn, "dynamicFloor");
        MethodNode salt = method(cn, "identitySalt");
        MethodNode bump = method(cn, "bump");
        MethodNode decrypt = method(cn, "decrypt");
        check("NT-REC-INL helpers dynamicFloor/identitySalt/bump exist",
                floor != null && salt != null && bump != null && decrypt != null);
        if (floor == null || salt == null || bump == null || decrypt == null) return;

        List<AbstractInsnNode> fi = insns(floor);
        check("NT-REC-INL dynamicFloor reads mutable STATE", fi.stream().anyMatch(n ->
                n instanceof FieldInsnNode f && f.getOpcode() == Opcodes.GETSTATIC
                        && f.name.equals("STATE")));
        check("NT-REC-INL dynamicFloor calls System.nanoTime", hasCall(fi,
                Opcodes.INVOKESTATIC, "java/lang/System", "nanoTime"));
        List<AbstractInsnNode> si = insns(salt);
        check("NT-REC-INL identitySalt uses IdentityHashMap", si.stream().anyMatch(n ->
                        n instanceof TypeInsnNode t && t.getOpcode() == Opcodes.NEW
                                && "java/util/IdentityHashMap".equals(t.desc))
                && hasCall(si, Opcodes.INVOKEVIRTUAL, "java/util/IdentityHashMap", "size"));
        check("NT-REC-INL STATE is written outside <clinit>", cn.methods.stream()
                .filter(m -> !"<clinit>".equals(m.name))
                .flatMap(m -> insns(m).stream())
                .anyMatch(n -> n instanceof FieldInsnNode f && f.getOpcode() == Opcodes.PUTSTATIC
                        && f.name.equals("STATE")));
        List<AbstractInsnNode> di = insns(decrypt);
        check("NT-REC-INL decrypt calls both non-foldable helpers",
                hasCall(di, Opcodes.INVOKESTATIC, cn.name, "dynamicFloor")
                        && hasCall(di, Opcodes.INVOKESTATIC, cn.name, "identitySalt"));

        Class<?> c = loadFromJar(cn);
        Object before = c.getMethod("decrypt", String.class).invoke(null, xor("RECAF", 1));
        check("NT-REC-INL runtime: default STATE gives the default plaintext",
                "RECAF".equals(before), "got=" + before);
        c.getMethod("bump").invoke(null);
        Object after = c.getMethod("decrypt", String.class).invoke(null, xor("RECAF", 11));
        check("NT-REC-INL runtime: bump() changes the key to 11",
                "RECAF".equals(after), "got=" + after);
        Object stale = c.getMethod("decrypt", String.class).invoke(null, xor("RECAF", 1));
        check("NT-REC-INL runtime: old ciphertext is now wrong",
                !"RECAF".equals(stale), "got=" + stale);
    }

    // ---------------------------------------------------------------- NT-REC-FLOW

    private static void checkRecafFlow(Map<String, ClassNode> classes) {
        ClassNode cn = classes.get(name("NT-REC-FLOW"));
        check("NT-REC-FLOW trap class emitted", cn != null);
        if (cn == null) return;
        MethodNode m = method(cn, "dispatch");
        check("NT-REC-FLOW dispatch(I)I exists", m != null && m.desc.equals("(I)I"));
        if (m == null) return;
        List<AbstractInsnNode> ins = insns(m);
        check("NT-REC-FLOW has a real LOOKUPSWITCH with 3 keys", ins.stream()
                .anyMatch(n -> n instanceof LookupSwitchInsnNode s && s.keys.size() == 3));
        List<JumpInsnNode> gotos = new ArrayList<>();
        for (AbstractInsnNode n : ins) {
            if (n instanceof JumpInsnNode j && j.getOpcode() == Opcodes.GOTO) gotos.add(j);
        }
        check("NT-REC-FLOW has cross-jumping GOTOs (>=4)", gotos.size() >= 4,
                "gotos=" + gotos.size());
        Map<LabelNode, Integer> incoming = new LinkedHashMap<>();
        for (JumpInsnNode j : gotos) incoming.merge(j.label, 1, Integer::sum);
        check("NT-REC-FLOW shares one handler label from >=3 edges", incoming.values().stream()
                .anyMatch(count -> count >= 3), "incoming=" + incoming);
        check("NT-REC-FLOW has a backward GOTO", gotos.stream().anyMatch(j ->
                ins.indexOf(j.label) >= 0 && ins.indexOf(j.label) < ins.indexOf(j)));

        try {
            Class<?> c = loadFromJar(cn);
            check("NT-REC-FLOW runtime: dispatch(11)=12",
                    Integer.valueOf(12).equals(c.getMethod("dispatch", int.class).invoke(null, 11)));
            check("NT-REC-FLOW runtime: dispatch(22)=24",
                    Integer.valueOf(24).equals(c.getMethod("dispatch", int.class).invoke(null, 22)));
            check("NT-REC-FLOW runtime: dispatch(33)=36",
                    Integer.valueOf(36).equals(c.getMethod("dispatch", int.class).invoke(null, 33)));
            check("NT-REC-FLOW runtime: dispatch(9)=18 (default edge)",
                    Integer.valueOf(18).equals(c.getMethod("dispatch", int.class).invoke(null, 9)));
        } catch (Throwable t) {
            fail("NT-REC-FLOW runtime", t);
        }
    }

    // ---------------------------------------------------------------- NT-OPA-SBX

    private static void checkOpastorello(Map<String, ClassNode> classes) throws Exception {
        ClassNode guard = classes.get(name("NT-OPA-SBX", 0));
        ClassNode caller = classes.get(name("NT-OPA-SBX", 1));
        check("NT-OPA-SBX guard and caller classes emitted", guard != null && caller != null);
        if (guard == null || caller == null) return;
        MethodNode decrypt = method(guard, "decrypt");
        check("NT-OPA-SBX decrypt(Lookup,String)String exists", decrypt != null
                && decrypt.desc.equals("(Ljava/lang/invoke/MethodHandles$Lookup;"
                + "Ljava/lang/String;)Ljava/lang/String;"));
        if (decrypt == null) return;
        List<AbstractInsnNode> di = insns(decrypt);
        check("NT-OPA-SBX decrypt consumes the caller's Lookup",
                hasCall(di, Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                        "lookupClass"));
        check("NT-OPA-SBX decrypt checks the caller class name",
                hasCall(di, Opcodes.INVOKEVIRTUAL, "java/lang/StackWalker", "getCallerClass")
                        && hasCall(di, Opcodes.INVOKEVIRTUAL, "java/lang/String", "hashCode"));
        check("NT-OPA-SBX decrypt does not create a stack walker per call",
                !hasCall(di, Opcodes.INVOKESTATIC, "java/lang/StackWalker", "getInstance"));
        MethodNode sbxClinit = method(guard, "<clinit>");
        check("NT-OPA-SBX creates the stack walker once, in <clinit>", sbxClinit != null
                && hasCall(insns(sbxClinit), Opcodes.INVOKESTATIC,
                "java/lang/StackWalker", "getInstance"));
        check("NT-OPA-SBX decrypt never calls MethodHandles.lookup() itself",
                di.stream().noneMatch(n -> n instanceof MethodInsnNode m
                        && m.getOpcode() == Opcodes.INVOKESTATIC
                        && "java/lang/invoke/MethodHandles".equals(m.owner)
                        && "lookup".equals(m.name)));
        check("NT-OPA-SBX caller owns MethodHandles.lookup()",
                allInsns(caller).stream().anyMatch(n -> n instanceof MethodInsnNode m
                        && m.getOpcode() == Opcodes.INVOKESTATIC
                        && "java/lang/invoke/MethodHandles".equals(m.owner)
                        && "lookup".equals(m.name)));
        check("NT-OPA-SBX caller feeds the decryptor", allInsns(caller).stream()
                .anyMatch(n -> n instanceof MethodInsnNode m && m.name.equals("decrypt")));

        try {
            ByteLoader sameLoader = new ByteLoader(Map.of(
                    guard.name.replace('/', '.'), jarBytes.get(guard.name + ".class"),
                    caller.name.replace('/', '.'), jarBytes.get(caller.name + ".class")), null);
            Class<?> g = sameLoader.loadClass(guard.name.replace('/', '.'));
            Class<?> c = sameLoader.loadClass(caller.name.replace('/', '.'));
            String callerName = caller.name.replace('/', '.');
            int key = (callerName.hashCode() & 0xF) + 1;
            String cipher = xor("SANDBOX", key);
            Object good = c.getMethod("read", String.class).invoke(null, cipher);
            check("NT-OPA-SBX runtime: caller-owned lookup -> plaintext",
                    "SANDBOX".equals(good), "got=" + good);
            Object nullLookup = g.getMethod("decrypt", java.lang.invoke.MethodHandles.Lookup.class,
                    String.class).invoke(null, null, cipher);
            check("NT-OPA-SBX runtime: null lookup -> poison", POISON.equals(nullLookup),
                    "got=" + nullLookup);
            Object foreign = g.getMethod("decrypt", java.lang.invoke.MethodHandles.Lookup.class,
                    String.class).invoke(null, c.getMethod("lookup").invoke(null), cipher);
            check("NT-OPA-SBX runtime: foreign lookup -> poison", POISON.equals(foreign),
                    "got=" + foreign);
        } catch (Throwable t) {
            fail("NT-OPA-SBX runtime", t);
        }
    }

    // ---------------------------------------------------------------- NT-JMD-STR

    private static void checkJmd(Map<String, ClassNode> classes) throws Exception {
        ClassNode cn = classes.get(name("NT-JMD-STR"));
        check("NT-JMD-STR class emitted", cn != null);
        if (cn == null) return;
        MethodNode clinit = method(cn, "<clinit>");
        MethodNode decrypt = method(cn, "decrypt");
        check("NT-JMD-STR <clinit> and decrypt exist", clinit != null && decrypt != null);
        if (clinit == null || decrypt == null) return;
        List<AbstractInsnNode> ci = insns(clinit);
        check("NT-JMD-STR key is runtime-derived (Runtime.version().feature())",
                hasCall(ci, Opcodes.INVOKESTATIC, "java/lang/Runtime", "version")
                        && hasCall(ci, Opcodes.INVOKEVIRTUAL, "java/lang/Runtime$Version", "feature"));
        List<AbstractInsnNode> all = allInsns(cn);
        List<IntInsnNode> arrays = new ArrayList<>();
        for (AbstractInsnNode n : all) {
            if (n instanceof IntInsnNode i && i.getOpcode() == Opcodes.NEWARRAY) arrays.add(i);
        }
        check("NT-JMD-STR uses int[] (no plain byte[] table)",
                arrays.stream().anyMatch(i -> i.operand == Opcodes.T_INT)
                        && arrays.stream().noneMatch(i -> i.operand == Opcodes.T_BYTE));
        check("NT-JMD-STR table is written with IASTORE", all.stream().anyMatch(n ->
                n.getOpcode() == Opcodes.IASTORE));
        int readAt = indexOf(all, n -> n.getOpcode() == Opcodes.IALOAD);
        boolean computedIndex = readAt >= 0;
        if (computedIndex) {
            List<AbstractInsnNode> window = all.subList(Math.max(0, readAt - 8), readAt);
            computedIndex = window.stream().anyMatch(n -> n.getOpcode() == Opcodes.ILOAD)
                    && window.stream().anyMatch(n -> n.getOpcode() == Opcodes.IAND);
        }
        check("NT-JMD-STR decryption reads at a computed index", computedIndex);
        check("NT-JMD-STR decrypt reads the field-held key", insns(decrypt).stream()
                .anyMatch(n -> n instanceof FieldInsnNode f && f.getOpcode() == Opcodes.GETSTATIC
                        && f.name.equals("ROOT_KEY")));

        try {
            Class<?> c = loadFromJar(cn);
            int rootKey = "aegisj".length() ^ Runtime.version().feature();
            int slot = 3;
            int idx = (slot * 3 + 1) & 7;
            int mix = 0;
            for (int i = 0; i < 8; i++) {
                if (((i * 3 + 1) & 7) == idx) mix = (i * 31 + rootKey) & 0xF;
            }
            Object plain = c.getMethod("decrypt", int.class, String.class)
                    .invoke(null, slot, xor("JMDKEY", mix ^ rootKey));
            check("NT-JMD-STR runtime: runtime-key decryption -> plaintext",
                    "JMDKEY".equals(plain), "got=" + plain);
        } catch (Throwable t) {
            fail("NT-JMD-STR runtime", t);
        }
    }

    // ---------------------------------------------------------------- NT-ZKM-DEC

    private static void checkZelix(Map<String, ClassNode> classes) throws Exception {
        ClassNode decoy = classes.get(name("NT-ZKM-DEC", 0));
        ClassNode real = classes.get(name("NT-ZKM-DEC", 1));
        check("NT-ZKM-DEC decoy and real classes emitted", decoy != null && real != null);
        if (decoy == null || real == null) return;
        List<AbstractInsnNode> di = allInsns(decoy);
        check("NT-ZKM-DEC decoy contains DES/CBC/PKCS5Padding LDC", hasLdc(di,
                "DES/CBC/PKCS5Padding"));
        check("NT-ZKM-DEC decoy calls Cipher.getInstance", hasCall(di, Opcodes.INVOKESTATIC,
                "javax/crypto/Cipher", "getInstance"));
        check("NT-ZKM-DEC decoy uses a zero IV (new byte[8])", di.stream().anyMatch(n ->
                n instanceof IntInsnNode i && i.getOpcode() == Opcodes.NEWARRAY
                        && i.operand == Opcodes.T_BYTE)
                && di.stream().anyMatch(n -> n instanceof MethodInsnNode m
                && "javax/crypto/spec/IvParameterSpec".equals(m.owner)
                && "<init>".equals(m.name)));
        check("NT-ZKM-DEC decoy has a static-BSM invokedynamic", di.stream()
                .anyMatch(n -> n instanceof InvokeDynamicInsnNode));
        List<AbstractInsnNode> ri = allInsns(real);
        check("NT-ZKM-DEC real decryptor avoids the ZKM/Cipher shape",
                ri.stream().noneMatch(n -> hasLdc(List.of(n), "DES/CBC/PKCS5Padding"))
                        && ri.stream().noneMatch(n -> n instanceof MethodInsnNode m
                        && "javax/crypto/Cipher".equals(m.owner)));

        try {
            Class<?> d = loadFromJar(decoy);
            Class<?> r = loadFromJar(real);
            Object poisoned = d.getMethod("decrypt", String.class).invoke(null, "ANY");
            check("NT-ZKM-DEC runtime: decoy shape returns poison", POISON.equals(poisoned),
                    "got=" + poisoned);
            Object indy = d.getMethod("indy", String.class).invoke(null, "BOUND");
            check("NT-ZKM-DEC runtime: decoy invokedynamic still resolves",
                    "BOUND".equals(indy), "got=" + indy);
            int key = ("aegisj".length() * 7) ^ 3;
            Object plain = r.getMethod("decrypt", String.class).invoke(null, xor("ZKMREAL", key));
            check("NT-ZKM-DEC runtime: real decryptor returns plaintext",
                    "ZKMREAL".equals(plain), "got=" + plain);
        } catch (Throwable t) {
            fail("NT-ZKM-DEC runtime", t);
        }
    }

    // ------------------------------------------------------------------ helpers

    private static String name(String emitterId) {
        return NewToolEmitters.internalName(context(SEED), emitterId);
    }

    private static String name(String emitterId, int variant) {
        return NewToolEmitters.internalName(context(SEED), emitterId, variant);
    }

    private static PassContext context(long seed) {
        Config config = new Config();
        config.seed = seed;
        return new PassContext(new Workspace(), config, new RandomSource(seed));
    }

    private static String guardName() {
        return name("NT-TTVM").replace('/', '.');
    }

    /** Loads the exact serialized bytes from the written JAR (frames included). */
    private static Class<?> loadFromJar(ClassNode cn) {
        try {
            byte[] b = jarBytes.get(cn.name + ".class");
            if (b == null) throw new IllegalStateException("No bytes for " + cn.name);
            return new ByteLoader(Map.of(cn.name.replace('/', '.'), b), null)
                    .loadClass(cn.name.replace('/', '.'));
        } catch (Throwable t) {
            throw new IllegalStateException("Cannot load emitted class " + cn.name, t);
        }
    }

    /** Symmetric char XOR, shared by the emitter and the expected-value computation. */
    private static String xor(String text, int key) {
        char[] out = new char[text.length()];
        for (int i = 0; i < text.length(); i++) out[i] = (char) (text.charAt(i) ^ key);
        return new String(out);
    }

    private static MethodNode method(ClassNode cn, String name) {
        return cn.methods.stream().filter(m -> m.name.equals(name)).findFirst().orElse(null);
    }

    private static List<AbstractInsnNode> insns(MethodNode m) {
        List<AbstractInsnNode> out = new ArrayList<>();
        for (AbstractInsnNode i = m.instructions.getFirst(); i != null; i = i.getNext()) out.add(i);
        return out;
    }

    private static List<AbstractInsnNode> allInsns(ClassNode cn) {
        List<AbstractInsnNode> out = new ArrayList<>();
        for (MethodNode m : cn.methods) out.addAll(insns(m));
        return out;
    }

    private static boolean hasCall(List<AbstractInsnNode> insns, int opcode,
                                   String owner, String name) {
        return insns.stream().anyMatch(n -> n instanceof MethodInsnNode m
                && m.getOpcode() == opcode && owner.equals(m.owner) && name.equals(m.name));
    }

    private static boolean hasLdc(List<AbstractInsnNode> insns, String text) {
        return insns.stream().anyMatch(n -> n instanceof LdcInsnNode l && text.equals(l.cst));
    }

    private static int indexOf(List<AbstractInsnNode> insns,
                               Predicate<AbstractInsnNode> predicate) {
        for (int i = 0; i < insns.size(); i++) {
            if (predicate.test(insns.get(i))) return i;
        }
        return -1;
    }

    private static Map<String, ClassNode> readClasses(Path jar) throws Exception {
        Map<String, ClassNode> result = new LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] b;
                try (var in = file.getInputStream(entry)) {
                    b = in.readAllBytes();
                }
                ClassNode node = new ClassNode();
                new org.objectweb.asm.ClassReader(b).accept(node,
                        org.objectweb.asm.ClassReader.SKIP_DEBUG
                                | org.objectweb.asm.ClassReader.SKIP_FRAMES);
                result.put(node.name, node);
            }
        }
        return result;
    }

    private static Map<String, byte[]> readBytes(Path jar) throws Exception {
        Map<String, byte[]> result = new LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                try (var in = file.getInputStream(entry)) {
                    result.put(entry.getName(), in.readAllBytes());
                }
            }
        }
        return result;
    }

    /** A class named exactly like Threadtear's VM that calls our decryptor directly. */
    private static byte[] fakeThreadtearVm() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "me/nov/threadtear/asm/vm/VM",
                null, "java/lang/Object", null);
        MethodVisitor ctor = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(Opcodes.ALOAD, 0);
        ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(Opcodes.RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();
        MethodVisitor call = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "call",
                "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        call.visitCode();
        call.visitVarInsn(Opcodes.ALOAD, 0);
        call.visitMethodInsn(Opcodes.INVOKESTATIC, guardName().replace('.', '/'), "decrypt",
                "(Ljava/lang/String;)Ljava/lang/String;", false);
        call.visitInsn(Opcodes.ARETURN);
        call.visitMaxs(0, 0);
        call.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    /** Defines supplied classes directly from bytes with a caller-chosen ProtectionDomain. */
    private static final class ByteLoader extends ClassLoader {
        private final Map<String, byte[]> defs;
        private final ProtectionDomain domain;

        ByteLoader(Map<String, byte[]> defs, ProtectionDomain domain) {
            super(NewToolPatchTest.class.getClassLoader());
            this.defs = defs;
            this.domain = domain;
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            synchronized (getClassLoadingLock(name)) {
                Class<?> c = findLoadedClass(name);
                if (c == null) {
                    byte[] b = defs.get(name);
                    if (b != null) {
                        c = domain == null
                                ? defineClass(name, b, 0, b.length)
                                : defineClass(name, b, 0, b.length, domain);
                    } else {
                        c = super.loadClass(name, false);
                    }
                }
                if (resolve) resolveClass(c);
                return c;
            }
        }
    }

    private static void deleteTree(Path root) throws IOException {
        try (Stream<Path> paths = Files.walk(root)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    private static void summary() {
        System.out.printf("%n[newtool-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (!passed && detail != null) System.out.println("[newtool-test] detail: " + detail);
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }

    private static void fail(String description, Throwable t) {
        checks++;
        failures++;
        System.out.println("[FAIL] " + description + " -> " + t);
        StackTraceElement[] trace = t.getStackTrace();
        for (int i = 0; i < Math.min(4, trace.length); i++) {
            System.out.println("        at " + trace[i]);
        }
    }
}
