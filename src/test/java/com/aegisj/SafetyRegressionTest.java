package com.aegisj;

import com.aegisj.analysis.SootAnalysisPass;
import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.Workspace;
import com.aegisj.governor.MultiReleaseHardener;
import com.aegisj.module.AiHardeningPass;
import com.aegisj.module.CConstantEncryptor;
import com.aegisj.module.EControlFlowEngine;
import com.aegisj.rt.AegisIntegrity;
import com.aegisj.rt.AegisRuntime;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.HashSet;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public final class SafetyRegressionTest implements Opcodes {
    private static int checks;
    private static int failures;

    private SafetyRegressionTest() {
    }

    public static void main(String[] args) {
        run("flattened conditional branches verify and execute", SafetyRegressionTest::flattenedBranches);
        run("pipeline emits diversified inline MBA", SafetyRegressionTest::pipelineMba);
        run("constant pass emits diversified inline MBA", SafetyRegressionTest::constantMba);
        run("constant pass leaves virtualizer targets intact", SafetyRegressionTest::virtualizerTargets);
        run("anti-dump preserves interface handlers and legal fields", SafetyRegressionTest::interfaceSafety);
        run("multi-release hardening emits diversified inline MBA", SafetyRegressionTest::multiReleaseMba);
        run("Soot materialization rejects path traversal", SafetyRegressionTest::pathTraversal);
        run("watchdog performs its first sample immediately", SafetyRegressionTest::watchdogFirstSample);
        run("TestMain records caught runtime failures", SafetyRegressionTest::testMainFailureAccounting);
        System.out.printf("%n[safety-regression] %d checks, %d failures%n", checks, failures);
        if (failures != 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private static void flattenedBranches() throws Exception {
        Workspace workspace = new Workspace();
        ClassNode node = branchClass();
        workspace.putClass(node);

        Config config = new Config();
        config.profile = Profile.BALANCED;
        config.controlFlow.enabled = true;
        config.controlFlow.flattening = true;
        config.controlFlow.branchFlattening = true;
        config.controlFlow.opaquePredicates = false;
        config.controlFlow.bogusFlow = false;
        config.controlFlow.mba = false;
        config.controlFlow.antiDump = false;
        config.controlFlow.antiLlmPatterns = false;
        config.controlFlow.uncommonObfuscation = false;

        PassContext context = new PassContext(workspace, config, new RandomSource(12345L));
        new EControlFlowEngine().apply(context);
        check("only verifier-safe branch methods were flattened",
                context.metrics.get("controlflow.flattened") == 2);

        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        node.accept(writer);
        byte[] classBytes = writer.toByteArray();
        Class<?> type = new GeneratedClassLoader().define(classBytes);
        Method choose = type.getMethod("choose", int.class);
        Method compare = type.getMethod("compare", int.class, int.class);
        Method acrossBlocks = type.getMethod("acrossBlocks", int.class);
        Object chooseZero = choose.invoke(null, 0);
        Object choosePositive = choose.invoke(null, 1);
        Object chooseNegative = choose.invoke(null, -1);
        check("unary conditional results are preserved",
                chooseZero.equals(1) && choosePositive.equals(2) && chooseNegative.equals(3),
                "choose(0)=" + chooseZero + ", choose(1)=" + choosePositive
                        + ", choose(-1)=" + chooseNegative);
        Object compareEqual = compare.invoke(null, 2, 2);
        Object compareGreater = compare.invoke(null, 3, 2);
        Object compareSmaller = compare.invoke(null, 1, 2);
        check("binary conditional results are preserved",
                compareEqual.equals(1) && compareGreater.equals(2) && compareSmaller.equals(3),
                "compare(2,2)=" + compareEqual + ", compare(3,2)=" + compareGreater
                        + ", compare(1,2)=" + compareSmaller);
        Object acrossZero = acrossBlocks.invoke(null, 0);
        Object acrossPositive = acrossBlocks.invoke(null, 1);
        Object acrossNegative = acrossBlocks.invoke(null, -1);
        check("cross-block local results are preserved",
                acrossZero.equals(11) && acrossPositive.equals(6) && acrossNegative.equals(6),
                "acrossBlocks(0)=" + acrossZero + ", acrossBlocks(1)=" + acrossPositive
                        + ", acrossBlocks(-1)=" + acrossNegative);
        Method categoryTwo = type.getMethod("categoryTwo", long.class);
        check("category-2 stack shapes remain executable",
                categoryTwo.invoke(null, -1L).equals(2L)
                        && categoryTwo.invoke(null, 0L).equals(2L)
                        && categoryTwo.invoke(null, 1L).equals(1L));
        check("category-2 stack shapes are not flattened",
                context.metrics.get("controlflow.flattened") == 2
                        && containsOpcode(findMethod(node, "categoryTwo"), DUP2));

        StringWriter report = new StringWriter();
        CheckClassAdapter.verify(new ClassReader(classBytes), new GeneratedClassLoader(), false,
                new PrintWriter(report));
        check("flattened output verifies", report.toString().isBlank(), report.toString());
    }

    private static void pipelineMba() throws Exception {
        Workspace workspace = new Workspace();
        ClassNode node = mbaClass("safety/Mba");
        workspace.putClass(node);

        Config config = new Config();
        config.profile = Profile.BALANCED;
        config.controlFlow.enabled = true;
        config.controlFlow.mba = true;
        config.controlFlow.flattening = false;
        config.controlFlow.branchFlattening = false;
        config.controlFlow.opaquePredicates = false;
        config.controlFlow.bogusFlow = false;
        config.controlFlow.antiDump = false;
        config.controlFlow.antiLlmPatterns = false;
        config.controlFlow.uncommonObfuscation = false;
        config.controlFlow.emitZkmShapes = false;

        PassContext context = new PassContext(workspace, config, new RandomSource(12345L));
        new EControlFlowEngine().apply(context);

        boolean uniformHelper = node.methods.stream().anyMatch(SafetyRegressionTest::callsMbaHelper);
        check("pipeline removes the uniform MBA helper signature", !uniformHelper);
        check("pipeline accounts for both transformed additions",
                context.metrics.get("controlflow.mba") == 2);
        if (uniformHelper) return;

        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        node.accept(writer);
        byte[] bytecode = writer.toByteArray();
        StringWriter report = new StringWriter();
        CheckClassAdapter.verify(new ClassReader(bytecode), new GeneratedClassLoader(), false,
                new PrintWriter(report));
        check("pipeline MBA output verifies", report.toString().isBlank(), report.toString());

        Class<?> fixture = new GeneratedClassLoader().define(bytecode);
        Method addInt = fixture.getMethod("addInt", int.class, int.class);
        Method addLong = fixture.getMethod("addLong", long.class, long.class);
        int[] ints = {Integer.MIN_VALUE, Integer.MAX_VALUE, -1, 0, 1, 0x55555555, (int) 0xAAAAAAAAL};
        long[] longs = {Long.MIN_VALUE, Long.MAX_VALUE, -1L, 0L, 1L,
                0x5555555555555555L, 0xAAAAAAAAAAAAAAAAL};
        boolean boundaries = true;
        for (int left : ints) {
            for (int right : ints) {
                boundaries &= (int) addInt.invoke(null, left, right) == left + right;
            }
        }
        for (long left : longs) {
            for (long right : longs) {
                boundaries &= (long) addLong.invoke(null, left, right) == left + right;
            }
        }
        check("pipeline int and long MBA preserve wrapping boundaries", boundaries);

        Random random = new Random(0x4D4241L);
        boolean randomInputs = true;
        for (int i = 0; i < 500; i++) {
            int left = random.nextInt();
            int right = random.nextInt();
            long wideLeft = random.nextLong();
            long wideRight = random.nextLong();
            randomInputs &= (int) addInt.invoke(null, left, right) == left + right;
            randomInputs &= (long) addLong.invoke(null, wideLeft, wideRight) == wideLeft + wideRight;
        }
        check("pipeline int and long MBA preserve random inputs", randomInputs);
    }

    private static void constantMba() throws Exception {
        Workspace workspace = new Workspace();
        ClassNode node = additionHeavyClass("safety/ConstantMba");
        workspace.putClass(node);

        Config config = new Config();
        config.profile = Profile.BALANCED;
        config.constants.enabled = true;
        config.constants.integerLongMbaBlending = true;
        config.constants.encryptStrings = false;
        config.constants.encryptInts = false;
        config.constants.encryptLongs = false;
        config.constants.decoyConstants = false;
        config.constants.writeFieldsTwice = false;
        config.constants.runtimeAlgorithmStrings = false;
        config.constants.encryptedStatics = false;
        config.constants.polymorphicDecryptors = false;

        PassContext context = new PassContext(workspace, config, new RandomSource(12345L));
        new CConstantEncryptor().apply(context);

        boolean uniformHelper = node.methods.stream().anyMatch(SafetyRegressionTest::callsMbaHelper);
        check("constant pass removes the uniform MBA helper signature", !uniformHelper);
        check("constant pass transforms additions", context.metrics.get("constants.mba") > 0);
        if (uniformHelper) return;

        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        node.accept(writer);
        byte[] bytecode = writer.toByteArray();
        StringWriter report = new StringWriter();
        CheckClassAdapter.verify(new ClassReader(bytecode), new GeneratedClassLoader(), false,
                new PrintWriter(report));
        check("constant-pass MBA output verifies", report.toString().isBlank(), report.toString());

        Class<?> fixture = new GeneratedClassLoader().define(bytecode);
        Method addInt = fixture.getMethod("addInt", int.class, int.class);
        Method addLong = fixture.getMethod("addLong", long.class, long.class);
        Random random = new Random(0x434F4E53L);
        boolean semantics = true;
        for (int i = 0; i < 200; i++) {
            int left = random.nextInt();
            int right = random.nextInt();
            long wideLeft = random.nextLong();
            long wideRight = random.nextLong();
            int expectedInt = left;
            long expectedLong = wideLeft;
            for (int addition = 0; addition < 24; addition++) {
                expectedInt += right;
                expectedLong += wideRight;
            }
            semantics &= (int) addInt.invoke(null, left, right) == expectedInt;
            semantics &= (long) addLong.invoke(null, wideLeft, wideRight) == expectedLong;
        }
        check("constant-pass int and long MBA preserve repeated wrapping additions", semantics);
    }

    private static void virtualizerTargets() throws Exception {
        Workspace workspace = new Workspace();
        ClassNode node = additionHeavyClass("safety/VmTargets");
        workspace.putClass(node);

        Config config = new Config();
        config.profile = Profile.BALANCED;
        config.constants.enabled = true;
        config.constants.integerLongMbaBlending = true;
        config.constants.encryptStrings = false;
        config.constants.encryptInts = false;
        config.constants.encryptLongs = false;
        config.constants.decoyConstants = false;
        config.constants.writeFieldsTwice = false;
        config.constants.runtimeAlgorithmStrings = false;
        config.constants.encryptedStatics = false;
        config.constants.polymorphicDecryptors = false;
        config.virtualizer.enabled = true;
        config.virtualizer.methods.add("addInt");
        config.virtualizer.methods.add("safety/VmTargets#addLong");

        PassContext context = new PassContext(workspace, config, new RandomSource(12345L));
        new CConstantEncryptor().apply(context);

        check("constant pass does not blend bare-name virtualizer targets",
                countOpcode(findMethod(node, "addInt"), IADD) == 24);
        check("constant pass does not blend qualified virtualizer targets",
                countOpcode(findMethod(node, "addLong"), LADD) == 24);
        check("constant pass records no MBA for virtualizer targets",
                context.metrics.get("constants.mba") == 0);
    }

    private static void interfaceSafety() throws Exception {
        Workspace workspace = new Workspace();
        ClassNode node = interfaceClass();
        workspace.putClass(node);

        Config config = new Config();
        config.profile = Profile.HARD;
        config.controlFlow.enabled = true;
        config.controlFlow.antiDump = true;
        config.controlFlow.antiLlmPatterns = true;
        config.controlFlow.flattening = false;
        config.controlFlow.branchFlattening = false;
        config.controlFlow.opaquePredicates = false;
        config.controlFlow.bogusFlow = false;
        config.controlFlow.mba = false;
        config.controlFlow.exceptionObfuscation = false;
        config.controlFlow.verifierHostile = false;
        config.controlFlow.uncommonObfuscation = false;
        config.controlFlow.emitZkmShapes = false;

        PassContext context = new PassContext(workspace, config, new RandomSource(12345L));
        new EControlFlowEngine().apply(context);

        MethodNode license = findMethod(node, "license");
        Set<AbstractInsnNode> boundLabels = new HashSet<>();
        for (AbstractInsnNode instruction : license.instructions.toArray()) {
            boundLabels.add(instruction);
        }
        boolean handlersBound = license.tryCatchBlocks.size() == 1;
        for (TryCatchBlockNode handler : license.tryCatchBlocks) {
            handlersBound &= boundLabels.contains(handler.start)
                    && boundLabels.contains(handler.end)
                    && boundLabels.contains(handler.handler);
        }
        check("anti-dump preserves try/catch label bindings", handlersBound);

        int required = ACC_PUBLIC | ACC_STATIC | ACC_FINAL | ACC_SYNTHETIC;
        boolean legalFields = node.fields.size() >= 2;
        for (FieldNode field : node.fields) {
            legalFields &= (field.access & required) == required && (field.access & ACC_PRIVATE) == 0;
        }
        check("interface predicates emit public static final synthetic fields", legalFields);

        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        node.accept(writer);
        byte[] bytecode = writer.toByteArray();
        StringWriter report = new StringWriter();
        CheckClassAdapter.verify(new ClassReader(bytecode),
                new GeneratedClassLoader(SafetyRegressionTest.class.getClassLoader()), false,
                new PrintWriter(report));
        check("interface hardening output verifies", report.toString().isBlank(), report.toString());
        if (!report.toString().isBlank()) return;

        GeneratedClassLoader loader = new GeneratedClassLoader(SafetyRegressionTest.class.getClassLoader());
        ClassNode probe = workspace.classes.get(AiHardeningPass.PROBE);
        ClassWriter probeWriter = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        probe.accept(probeWriter);
        loader.define(probeWriter.toByteArray());
        Class<?> fixture = loader.define(bytecode);
        Method licenseMethod = fixture.getMethod("license", String.class);
        Method valueMethod = fixture.getMethod("value");
        check("hardened interface preserves exception and predicate behavior",
                licenseMethod.invoke(null, (Object) null).equals(false)
                        && licenseMethod.invoke(null, "").equals(false)
                        && licenseMethod.invoke(null, "ok").equals(true)
                        && valueMethod.invoke(null).equals(42));
    }

    private static void multiReleaseMba() throws Exception {
        Workspace workspace = new Workspace();
        ClassNode original = mbaClass("safety/Mr");
        ClassWriter originalWriter = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        original.accept(originalWriter);
        String path = "META-INF/versions/21/safety/Mr.class";
        workspace.resources.put(path, originalWriter.toByteArray());

        Config config = new Config();
        config.profile = Profile.BALANCED;
        config.constants.enabled = false;
        config.controlFlow.enabled = true;
        config.controlFlow.mba = true;
        config.controlFlow.opaquePredicates = false;
        config.packager.multiReleaseHardening = true;

        PassContext context = new PassContext(workspace, config, new RandomSource(12345L));
        int hardened = MultiReleaseHardener.harden(workspace, config);
        check("multi-release hardening rewrites the versioned class", hardened == 1);

        ClassNode node = new ClassNode();
        new ClassReader(workspace.resources.get(path)).accept(node, 0);
        boolean uniformHelper = node.methods.stream().anyMatch(SafetyRegressionTest::callsMbaHelper);
        check("multi-release hardening removes the uniform MBA helper signature", !uniformHelper);
        if (uniformHelper) return;

        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        node.accept(writer);
        byte[] bytecode = writer.toByteArray();
        StringWriter report = new StringWriter();
        CheckClassAdapter.verify(new ClassReader(bytecode), new GeneratedClassLoader(), false,
                new PrintWriter(report));
        check("multi-release MBA output verifies", report.toString().isBlank(), report.toString());

        Class<?> fixture = new GeneratedClassLoader().define(bytecode);
        Method addInt = fixture.getMethod("addInt", int.class, int.class);
        Method addLong = fixture.getMethod("addLong", long.class, long.class);
        Random random = new Random(0x4D524D42L);
        boolean semantics = true;
        for (int i = 0; i < 500; i++) {
            int left = random.nextInt();
            int right = random.nextInt();
            long wideLeft = random.nextLong();
            long wideRight = random.nextLong();
            semantics &= (int) addInt.invoke(null, left, right) == left + right;
            semantics &= (long) addLong.invoke(null, wideLeft, wideRight) == wideLeft + wideRight;
        }
        check("multi-release int and long MBA preserve random wrapping additions", semantics);
    }

    private static boolean callsMbaHelper(MethodNode method) {
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            if (insn instanceof MethodInsnNode call
                    && call.owner.equals("com/aegisj/rt/CipherKit")
                    && call.name.startsWith("mbaAdd")) {
                return true;
            }
        }
        return false;
    }

    private static ClassNode mbaClass(String internalName) {
        ClassNode node = new ClassNode();
        node.version = V21;
        node.access = ACC_PUBLIC | ACC_SUPER;
        node.name = internalName;
        node.superName = "java/lang/Object";

        MethodNode constructor = new MethodNode(ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.instructions.add(new VarInsnNode(ALOAD, 0));
        constructor.instructions.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false));
        constructor.instructions.add(new InsnNode(RETURN));
        constructor.maxStack = 1;
        constructor.maxLocals = 1;
        node.methods.add(constructor);

        MethodNode addInt = new MethodNode(ACC_PUBLIC | ACC_STATIC, "addInt", "(II)I", null, null);
        addInt.instructions.add(new VarInsnNode(ILOAD, 0));
        addInt.instructions.add(new VarInsnNode(ILOAD, 1));
        addInt.instructions.add(new InsnNode(IADD));
        addInt.instructions.add(new InsnNode(IRETURN));
        addInt.maxStack = 2;
        addInt.maxLocals = 2;
        node.methods.add(addInt);

        MethodNode addLong = new MethodNode(ACC_PUBLIC | ACC_STATIC, "addLong", "(JJ)J", null, null);
        addLong.instructions.add(new VarInsnNode(LLOAD, 0));
        addLong.instructions.add(new VarInsnNode(LLOAD, 2));
        addLong.instructions.add(new InsnNode(LADD));
        addLong.instructions.add(new InsnNode(LRETURN));
        addLong.maxStack = 4;
        addLong.maxLocals = 4;
        node.methods.add(addLong);
        return node;
    }

    private static ClassNode additionHeavyClass(String internalName) {
        ClassNode node = new ClassNode();
        node.version = V21;
        node.access = ACC_PUBLIC | ACC_SUPER;
        node.name = internalName;
        node.superName = "java/lang/Object";

        MethodNode constructor = new MethodNode(ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.instructions.add(new VarInsnNode(ALOAD, 0));
        constructor.instructions.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false));
        constructor.instructions.add(new InsnNode(RETURN));
        constructor.maxStack = 1;
        constructor.maxLocals = 1;
        node.methods.add(constructor);

        MethodNode addInt = new MethodNode(ACC_PUBLIC | ACC_STATIC, "addInt", "(II)I", null, null);
        addInt.instructions.add(new VarInsnNode(ILOAD, 0));
        for (int i = 0; i < 24; i++) {
            addInt.instructions.add(new VarInsnNode(ILOAD, 1));
            addInt.instructions.add(new InsnNode(IADD));
        }
        addInt.instructions.add(new InsnNode(IRETURN));
        addInt.maxStack = 2;
        addInt.maxLocals = 2;
        node.methods.add(addInt);

        MethodNode addLong = new MethodNode(ACC_PUBLIC | ACC_STATIC, "addLong", "(JJ)J", null, null);
        addLong.instructions.add(new VarInsnNode(LLOAD, 0));
        for (int i = 0; i < 24; i++) {
            addLong.instructions.add(new VarInsnNode(LLOAD, 2));
            addLong.instructions.add(new InsnNode(LADD));
        }
        addLong.instructions.add(new InsnNode(LRETURN));
        addLong.maxStack = 4;
        addLong.maxLocals = 4;
        node.methods.add(addLong);
        return node;
    }

    private static void pathTraversal() throws Exception {
        Workspace workspace = new Workspace();
        ClassNode malicious = new ClassNode();
        malicious.name = "../escape";
        workspace.putClass(malicious);

        Method materialize = SootAnalysisPass.class.getDeclaredMethod("materialize", Workspace.class);
        materialize.setAccessible(true);
        try {
            materialize.invoke(null, workspace);
            throw new AssertionError("path traversal was accepted");
        } catch (InvocationTargetException expected) {
            check("invalid internal name fails closed",
                    expected.getCause() instanceof IOException
                            && expected.getCause().getMessage().contains("escapes Soot workspace"));
        }
    }

    private static void watchdogFirstSample() throws Exception {
        AegisIntegrity.configureWatchdog(32);
        System.clearProperty("aegisj.watchdog.interval");
        resetCounter(AegisIntegrity.class, "SAMPLE");
        resetCounter(AegisIntegrity.class, "WATCHDOG_CHECKS");
        setField(AegisIntegrity.class, "tampered", false);
        AegisRuntime.started = true;

        AegisIntegrity.watchdog();
        check("first watchdog call performs verification", AegisIntegrity.watchdogChecks() == 1);
    }

    private static void testMainFailureAccounting() throws Exception {
        Field failures = TestMain.class.getDeclaredField("failures");
        failures.setAccessible(true);
        int before = failures.getInt(null);
        Method fail = TestMain.class.getDeclaredMethod("fail", String.class, Throwable.class);
        fail.setAccessible(true);
        PrintStream originalOut = System.out;
        try {
            System.setOut(new PrintStream(OutputStream.nullOutputStream()));
            fail.invoke(null, "forced regression failure", new IllegalStateException("expected"));
        } finally {
            System.setOut(originalOut);
        }
        check("caught exception increments the failure counter", failures.getInt(null) == before + 1);
    }

    private static ClassNode branchClass() {
        ClassNode node = new ClassNode();
        node.version = V21;
        node.access = ACC_PUBLIC | ACC_SUPER;
        node.name = "safety/Flattened";
        node.superName = "java/lang/Object";

        MethodNode constructor = new MethodNode(ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.instructions.add(new VarInsnNode(ALOAD, 0));
        constructor.instructions.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false));
        constructor.instructions.add(new InsnNode(RETURN));
        constructor.maxStack = 1;
        constructor.maxLocals = 1;
        node.methods.add(constructor);

        MethodNode choose = new MethodNode(ACC_PUBLIC | ACC_STATIC, "choose", "(I)I", null, null);
        LabelNode nonzero = new LabelNode();
        LabelNode negative = new LabelNode();
        choose.instructions.add(new VarInsnNode(ILOAD, 0));
        choose.instructions.add(new JumpInsnNode(IFNE, nonzero));
        choose.instructions.add(new InsnNode(ICONST_1));
        choose.instructions.add(new InsnNode(IRETURN));
        choose.instructions.add(nonzero);
        choose.instructions.add(new VarInsnNode(ILOAD, 0));
        choose.instructions.add(new JumpInsnNode(IFLE, negative));
        choose.instructions.add(new InsnNode(ICONST_2));
        choose.instructions.add(new InsnNode(IRETURN));
        choose.instructions.add(negative);
        choose.instructions.add(new InsnNode(ICONST_3));
        choose.instructions.add(new InsnNode(IRETURN));
        choose.maxStack = 1;
        choose.maxLocals = 1;
        node.methods.add(choose);

        MethodNode compare = new MethodNode(ACC_PUBLIC | ACC_STATIC, "compare", "(II)I", null, null);
        LabelNode equal = new LabelNode();
        LabelNode smaller = new LabelNode();
        compare.instructions.add(new VarInsnNode(ILOAD, 0));
        compare.instructions.add(new VarInsnNode(ILOAD, 1));
        compare.instructions.add(new JumpInsnNode(IF_ICMPEQ, equal));
        compare.instructions.add(new VarInsnNode(ILOAD, 0));
        compare.instructions.add(new VarInsnNode(ILOAD, 1));
        compare.instructions.add(new JumpInsnNode(IF_ICMPLE, smaller));
        compare.instructions.add(new InsnNode(ICONST_2));
        compare.instructions.add(new InsnNode(IRETURN));
        compare.instructions.add(equal);
        compare.instructions.add(new InsnNode(ICONST_1));
        compare.instructions.add(new InsnNode(IRETURN));
        compare.instructions.add(smaller);
        compare.instructions.add(new InsnNode(ICONST_3));
        compare.instructions.add(new InsnNode(IRETURN));
        compare.maxStack = 2;
        compare.maxLocals = 2;
        node.methods.add(compare);

        MethodNode acrossBlocks = new MethodNode(ACC_PUBLIC | ACC_STATIC, "acrossBlocks", "(I)I", null, null);
        LabelNode afterNegative = new LabelNode();
        LabelNode nonZero = new LabelNode();
        acrossBlocks.instructions.add(new VarInsnNode(ILOAD, 0));
        acrossBlocks.instructions.add(new InsnNode(ICONST_1));
        acrossBlocks.instructions.add(new InsnNode(IADD));
        acrossBlocks.instructions.add(new VarInsnNode(ISTORE, 2));
        acrossBlocks.instructions.add(new VarInsnNode(ILOAD, 0));
        acrossBlocks.instructions.add(new JumpInsnNode(IFGE, afterNegative));
        acrossBlocks.instructions.add(new InsnNode(ICONST_2));
        acrossBlocks.instructions.add(new VarInsnNode(ILOAD, 2));
        acrossBlocks.instructions.add(new InsnNode(IADD));
        acrossBlocks.instructions.add(new VarInsnNode(ISTORE, 2));
        acrossBlocks.instructions.add(afterNegative);
        acrossBlocks.instructions.add(new VarInsnNode(ILOAD, 0));
        acrossBlocks.instructions.add(new JumpInsnNode(IFEQ, nonZero));
        acrossBlocks.instructions.add(new VarInsnNode(ILOAD, 2));
        acrossBlocks.instructions.add(new InsnNode(ICONST_3));
        acrossBlocks.instructions.add(new InsnNode(IMUL));
        acrossBlocks.instructions.add(new InsnNode(IRETURN));
        acrossBlocks.instructions.add(nonZero);
        acrossBlocks.instructions.add(new VarInsnNode(ILOAD, 2));
        acrossBlocks.instructions.add(new IntInsnNode(BIPUSH, 10));
        acrossBlocks.instructions.add(new InsnNode(IADD));
        acrossBlocks.instructions.add(new InsnNode(IRETURN));
        acrossBlocks.maxStack = 2;
        acrossBlocks.maxLocals = 3;
        node.methods.add(acrossBlocks);

        MethodNode categoryTwo = new MethodNode(ACC_PUBLIC | ACC_STATIC, "categoryTwo", "(J)J", null, null);
        LabelNode negativeTwo = new LabelNode();
        LabelNode nonNegative = new LabelNode();
        categoryTwo.instructions.add(new VarInsnNode(LLOAD, 0));
        categoryTwo.instructions.add(new InsnNode(DUP2));
        categoryTwo.instructions.add(new InsnNode(POP2));
        categoryTwo.instructions.add(new InsnNode(LCONST_0));
        categoryTwo.instructions.add(new InsnNode(LCMP));
        categoryTwo.instructions.add(new JumpInsnNode(IFLE, negativeTwo));
        categoryTwo.instructions.add(new VarInsnNode(LLOAD, 0));
        categoryTwo.instructions.add(new InsnNode(LCONST_0));
        categoryTwo.instructions.add(new InsnNode(LCMP));
        categoryTwo.instructions.add(new JumpInsnNode(IFGE, nonNegative));
        categoryTwo.instructions.add(new InsnNode(LCONST_1));
        categoryTwo.instructions.add(new InsnNode(LRETURN));
        categoryTwo.instructions.add(negativeTwo);
        categoryTwo.instructions.add(new LdcInsnNode(2L));
        categoryTwo.instructions.add(new InsnNode(LRETURN));
        categoryTwo.instructions.add(nonNegative);
        categoryTwo.instructions.add(new VarInsnNode(LLOAD, 0));
        categoryTwo.instructions.add(new InsnNode(LRETURN));
        categoryTwo.maxStack = 6;
        categoryTwo.maxLocals = 2;
        node.methods.add(categoryTwo);
        return node;
    }

    private static ClassNode interfaceClass() {
        ClassNode node = new ClassNode();
        node.version = V21;
        node.access = ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT;
        node.name = "safety/HardenedInterface";
        node.superName = "java/lang/Object";

        MethodNode license = new MethodNode(ACC_PUBLIC | ACC_STATIC, "license",
                "(Ljava/lang/String;)Z", null, null);
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode normal = new LabelNode();
        LabelNode handler = new LabelNode();
        license.instructions.add(start);
        license.instructions.add(new VarInsnNode(ALOAD, 0));
        license.instructions.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "isEmpty",
                "()Z", false));
        license.instructions.add(new JumpInsnNode(IFEQ, normal));
        license.instructions.add(new TypeInsnNode(NEW, "java/lang/RuntimeException"));
        license.instructions.add(new InsnNode(DUP));
        license.instructions.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/RuntimeException", "<init>",
                "()V", false));
        license.instructions.add(new InsnNode(ATHROW));
        license.instructions.add(end);
        license.instructions.add(normal);
        license.instructions.add(new InsnNode(ICONST_1));
        license.instructions.add(new InsnNode(IRETURN));
        license.instructions.add(handler);
        license.instructions.add(new VarInsnNode(ASTORE, 1));
        license.instructions.add(new InsnNode(ICONST_0));
        license.instructions.add(new InsnNode(IRETURN));
        license.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/Throwable"));
        license.maxStack = 2;
        license.maxLocals = 2;
        node.methods.add(license);

        MethodNode value = new MethodNode(ACC_PUBLIC | ACC_STATIC, "value", "()I", null, null);
        value.instructions.add(new IntInsnNode(BIPUSH, 42));
        value.instructions.add(new InsnNode(IRETURN));
        value.maxStack = 1;
        node.methods.add(value);
        return node;
    }

    private static MethodNode findMethod(ClassNode node, String name) {
        return node.methods.stream().filter(method -> method.name.equals(name)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Missing method " + name));
    }

    private static int countOpcode(MethodNode method, int opcode) {
        int count = 0;
        for (AbstractInsnNode instruction : method.instructions.toArray()) {
            if (instruction.getOpcode() == opcode) count++;
        }
        return count;
    }

    private static boolean containsOpcode(MethodNode method, int opcode) {
        return countOpcode(method, opcode) > 0;
    }

    private static void resetCounter(Class<?> owner, String name) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        Object counter = field.get(null);
        if (counter instanceof AtomicInteger integer) {
            integer.set(0);
        } else if (counter instanceof AtomicLong number) {
            number.set(0);
        } else {
            throw new IllegalArgumentException("Not an atomic counter: " + owner.getName() + "." + name);
        }
    }

    private static void setField(Class<?> owner, String name, Object value) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        field.set(null, value);
    }

    private static void run(String name, Check check) {
        try {
            check.run();
            check(name, true);
        } catch (Throwable failure) {
            System.out.println("[safety-regression] " + name + " -> " + failure);
            check(name, false);
        }
    }

    private static void check(String name, boolean passed) {
        check(name, passed, null);
    }

    private static void check(String name, boolean passed, String detail) {
        checks++;
        if (passed) {
            System.out.println("[PASS] " + name);
        } else {
            failures++;
            System.out.println("[FAIL] " + name + (detail == null ? "" : ": " + detail));
        }
    }

    @FunctionalInterface
    private interface Check {
        void run() throws Exception;
    }

    private static final class GeneratedClassLoader extends ClassLoader {
        private GeneratedClassLoader() {
            this(null);
        }

        private GeneratedClassLoader(ClassLoader parent) {
            super(parent);
        }

        private Class<?> define(byte[] bytes) {
            return defineClass(null, bytes, 0, bytes.length);
        }
    }
}
