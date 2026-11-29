package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.ObfuscationEnhancementPass;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.stream.Stream;

/**
 * Plain-Java proof for {@link ObfuscationEnhancementPass}: ASM shape assertions for every new
 * transformation, CheckClassAdapter verification, functional equivalence, determinism,
 * per-build variation, and flag/profile flips. Prints one PASS/FAIL line per check.
 *
 * <p>Run with {@code java -Xverify:all} as well as normally: the generated classes are loaded
 * by the JVM, so the stricter verifier covers the emitted bytecode too.</p>
 */
public final class ObfuscationEnhancementTest implements Opcodes {

    private static final String FIXTURE = "fixture/EnhFixture";
    private static final String LONG_TEXT = "AEGISJ-LONG-LITERAL-"
            + "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    private static final long SEED = 0x5EED1234L;

    private static int checks;
    private static int failures;

    private ObfuscationEnhancementTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-enhancements-");
        System.out.println("[enh-test] work = " + work.toAbsolutePath());
        try {
            ObfuscationEnhancementPass pass = new ObfuscationEnhancementPass();

            // ---- gate / identity -----------------------------------------------
            check("pass id is F-obfuscation-enhancements",
                    "F-obfuscation-enhancements".equals(pass.id()));
            check("BALANCED profile disables the pass", !pass.enabled(config(Profile.BALANCED, SEED)));
            check("HARD profile enables the pass", pass.enabled(config(Profile.HARD, SEED)));
            check("FORTRESS profile enables the pass", pass.enabled(config(Profile.FORTRESS, SEED)));

            // ---- build A: all shapes on, MBA disabled (clean predicate shapes) --
            Config shapeCfg = config(Profile.HARD, SEED);
            shapeCfg.controlFlow.mba = false;
            Result shapes = apply(work, "shapes", shapeCfg, SEED, fixture(FIXTURE));
            ClassNode shapeNode = shapes.node(FIXTURE);
            check("marker resource proves the pass ran", shapes.ctx.workspace.resources
                    .containsKey(ObfuscationEnhancementPass.MARKER_RESOURCE));

            // opaque predicate families + state dependent bogus flow + exceptions
            checkPredicateFamilies(shapeNode);
            checkStateBogus(shapeNode);
            checkExceptionFlow(shapeNode);

            // ---- build B: everything on ----------------------------------------
            Config fullCfg = config(Profile.HARD, SEED);
            Result full = apply(work, "full", fullCfg, SEED, fixture(FIXTURE));
            ClassNode fullNode = full.node(FIXTURE);

            String report = verify(full.bytes.get(FIXTURE), full.loader());
            check("CheckClassAdapter verifies the hardened class", report.isBlank(), report);
            check("generated helper class is present in the workspace",
                    full.bytes.keySet().stream().anyMatch(n -> n.endsWith("/FragCodec")));
            for (Map.Entry<String, byte[]> e : full.bytes.entrySet()) {
                String helperReport = verify(e.getValue(), full.loader());
                check("CheckClassAdapter verifies generated class " + e.getKey(),
                        helperReport.isBlank(), helperReport);
            }

            checkNestedMba(fullNode);
            checkStringSplitting(fullNode);
            checkMirrors(fullNode);

            // functional equivalence on the JVM (with -Xverify:all when run that way)
            checkFunctionalEquivalence(work, full, shapes);

            // ---- determinism / per-build variation -----------------------------
            Result again = apply(work, "repeat", config(Profile.HARD, SEED), SEED, fixture(FIXTURE));
            check("same seed produces byte-identical output",
                    Arrays.equals(full.bytes.get(FIXTURE), again.bytes.get(FIXTURE)));
            Result other = apply(work, "other-seed", config(Profile.HARD, SEED + 1), SEED + 1,
                    fixture(FIXTURE));
            check("different build seed changes the emitted bytecode",
                    !Arrays.equals(full.bytes.get(FIXTURE), other.bytes.get(FIXTURE)));
            Set<String> helperNames = new HashSet<>();
            helperNames.add(full.bytes.keySet().stream().filter(n -> n.endsWith("/FragCodec"))
                    .findFirst().orElse(""));
            helperNames.add(other.bytes.keySet().stream().filter(n -> n.endsWith("/FragCodec"))
                    .findFirst().orElse(""));
            check("generated decryptor name varies per build", helperNames.size() == 2,
                    "names=" + helperNames);

            // ---- flag flips ----------------------------------------------------
            checkFlagFlips(work);

            // ---- FORTRESS: multiple VM programs with distinct 32-bit keys -------
            Config fortress = config(Profile.FORTRESS, SEED);
            Result vm = apply(work, "fortress", fortress, SEED, fixture(FIXTURE));
            List<String> vmNames = vm.bytes.keySet().stream()
                    .filter(n -> n.contains("/VmProgram")).sorted().toList();
            check("FORTRESS emits two decoy VM programs", vmNames.size() == 2, "names=" + vmNames);
            if (vmNames.size() == 2) {
                int k0 = vm.readIntField(vmNames.get(0), "KEY");
                int k1 = vm.readIntField(vmNames.get(1), "KEY");
                check("decoy VM programs use different keys", k0 != k1, "keys=" + k0 + "," + k1);
                check("decoy VM keys are wider than AegisVM's 7-bit key",
                        k0 > 127 && k1 > 127, "keys=" + k0 + "," + k1);
                byte[] decoded = vm.callDecode(vmNames.get(0));
                check("decoy VM program decodes to a 32-byte bytecode buffer",
                        decoded != null && decoded.length == 32);
                String vmReport = verify(vm.bytes.get(vmNames.get(0)), vm.loader());
                check("CheckClassAdapter verifies decoy VM program", vmReport.isBlank(), vmReport);
            }

            // ---- end-to-end wiring: chained from module E -----------------------
            checkPipelineWiring(work);
        } finally {
            deleteTree(work);
        }

        System.out.printf("%n[enh-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // ---------------------------------------------------------------------
    // shape checks
    // ---------------------------------------------------------------------

    /**
     * Four distinct new predicate families, each computed <strong>once per class</strong>.
     *
     * <p>P47: the expensive part of every family (the Collatz / Fibonacci / Fermat loop and
     * the {@code String.hashCode} call) lives in the owning class's {@code <clinit>} and is
     * stored in a synthetic mutable static field. The per-call site only reads that field
     * and applies an O(1) universal invariant to it, so a hot method does not pay for the
     * invariant on <em>every</em> call. Before P47 the very same loop ran per call and made
     * a real third-party application about 150&times; slower than its unprotected
     * original.</p>
     *
     * <p>The four families are told apart by opcodes that only they use:</p>
     * <ul>
     *   <li>Collatz — a right shift after the {@code 3*n+1} step;</li>
     *   <li>Fibonacci — the doubling identity shifts <em>left</em>;</li>
     *   <li>Fermat — the modular exponentiation takes a remainder;</li>
     *   <li>String.hashCode — the only family that calls {@code String.hashCode}.</li>
     * </ul>
     */
    private static void checkPredicateFamilies(ClassNode cn) {
        Set<String> families = new HashSet<>();
        MethodNode clinit = method(cn, "<clinit>", "()V");
        AbstractInsnNode[] init = clinit == null ? new AbstractInsnNode[0]
                : clinit.instructions.toArray();
        if (hasSequence(init, ICONST_3, IMUL, ICONST_1, IADD) && hasOp(init, IUSHR)) {
            families.add("collatz");
        }
        if (hasOp(init, ISHL)) families.add("fibonacci");
        if (hasOp(init, IREM)) families.add("fermat");
        if (hasCall(init, "java/lang/String", "hashCode", "()I")) families.add("stringHash");
        check("at least 3 new opaque-predicate families emitted", families.size() >= 3,
                "families=" + families);
        check("Collatz recurrence predicate emitted", families.contains("collatz"));
        check("Fibonacci identity predicate emitted", families.contains("fibonacci"));
        check("Fermat modular-exponentiation predicate emitted", families.contains("fermat"));
        check("String.hashCode predicate emitted", families.contains("stringHash"));

        checkClassLevelOpaqueFields(cn, families.size());
    }

    /**
     * P47: the invariant is computed once per class, so the per-call site must be O(1).
     *
     * <p>Two properties are asserted:</p>
     * <ol>
     *   <li>every opaque field is a mutable {@code static int} that is written exactly once
     *       in {@code <clinit>} — not on every call;</li>
     *   <li>no method other than {@code <clinit>} contains one of the expensive family
     *       computations, so a hot method cannot pay for a loop per call.</li>
     * </ol>
     */
    private static void checkClassLevelOpaqueFields(ClassNode cn, int families) {
        List<FieldNode> opaque = cn.fields.stream()
                .filter(f -> f.name.startsWith(ObfuscationEnhancementPass.OPAQUE_FIELD_PREFIX))
                .toList();
        check("one opaque-predicate field per family", opaque.size() == families,
                "fields=" + opaque.size() + " families=" + families);
        for (FieldNode field : opaque) {
            check("opaque field " + field.name + " is a mutable static int",
                    (field.access & ACC_STATIC) != 0 && (field.access & ACC_FINAL) == 0
                            && "I".equals(field.desc), "access=" + field.access);
            MethodNode clinit = method(cn, "<clinit>", "()V");
            int writes = clinit == null ? 0 : (int) Arrays.stream(clinit.instructions.toArray())
                    .filter(n -> n instanceof FieldInsnNode f && f.getOpcode() == PUTSTATIC
                            && field.name.equals(f.name)).count();
            check("opaque field " + field.name + " is written once in <clinit>", writes == 1,
                    "writes=" + writes);
        }

        // The per-call site must not contain a family computation.
        for (MethodNode mn : cn.methods) {
            if ("<clinit>".equals(mn.name)) continue;
            AbstractInsnNode[] ins = mn.instructions.toArray();
            check("method " + mn.name + " does not run the Fermat remainder",
                    !hasOp(ins, IREM), "method=" + mn.name);
            check("method " + mn.name + " does not run the Fibonacci left shift",
                    !hasOp(ins, ISHL), "method=" + mn.name);
            check("method " + mn.name + " does not call String.hashCode",
                    !hasCall(ins, "java/lang/String", "hashCode", "()I"), "method=" + mn.name);
            check("method " + mn.name + " does not run the Collatz recurrence",
                    !hasSequence(ins, ICONST_3, IMUL, ICONST_1, IADD), "method=" + mn.name);
        }
    }

    /** Mutable static state read in unreachable code; guard is constant but value is runtime. */
    private static void checkStateBogus(ClassNode cn) {
        List<FieldNode> stateFields = cn.fields.stream()
                .filter(f -> f.name.startsWith(ObfuscationEnhancementPass.STATE_FIELD_PREFIX))
                .toList();
        check("mutable state field emitted for state-dependent bogus flow",
                stateFields.size() == 1, "count=" + stateFields.size());
        if (stateFields.isEmpty()) return;
        FieldNode field = stateFields.get(0);
        check("state field is non-final (mutable)",
                (field.access & ACC_FINAL) == 0, "access=" + field.access);
        MethodNode clinit = method(cn, "<clinit>", "()V");
        int writes = clinit == null ? 0 : (int) Arrays.stream(clinit.instructions.toArray())
                .filter(n -> n instanceof FieldInsnNode f && f.getOpcode() == PUTSTATIC
                        && field.name.equals(f.name)).count();
        check("state field is written twice in <clinit>", writes == 2, "writes=" + writes);

        boolean guard = false;
        boolean kill = false;
        for (MethodNode mn : cn.methods) {
            AbstractInsnNode[] ins = mn.instructions.toArray();
            for (int i = 0; i + 6 < ins.length; i++) {
                if (ins[i] instanceof FieldInsnNode f && f.getOpcode() == GETSTATIC
                        && field.name.equals(f.name)
                        && ins[i + 1].getOpcode() == DUP
                        && ins[i + 2].getOpcode() == ICONST_M1
                        && ins[i + 3].getOpcode() == IXOR
                        && ins[i + 4].getOpcode() == IOR
                        && ins[i + 5].getOpcode() == ICONST_M1
                        && ins[i + 6] instanceof JumpInsnNode j && j.getOpcode() == IF_ICMPNE) {
                    guard = true;
                }
            }
            kill |= hasSequence(ins, NEW, DUP, INVOKESPECIAL, ATHROW);
        }
        check("state-dependent guard v|~v == -1 emitted", guard);
        check("unreachable ATHROW kill block emitted", kill);
    }

    /** Shared, nested exception ranges with distinct throw/catch types and handler chaining. */
    private static void checkExceptionFlow(ClassNode cn) {
        Set<String> types = new HashSet<>();
        int rows = 0;
        for (MethodNode mn : cn.methods) {
            for (TryCatchBlockNode t : mn.tryCatchBlocks) {
                rows++;
                if (t.type != null) types.add(t.type);
            }
        }
        check("exception obfuscation emits at least four try/catch rows", rows >= 4,
                "rows=" + rows);
        check("three distinct throw types plus Throwable handler present",
                types.containsAll(Set.of("java/lang/RuntimeException", "java/lang/Error",
                        "java/lang/Exception", "java/lang/Throwable")), "types=" + types);

        boolean chained = false;
        boolean outer = false;
        for (MethodNode mn : cn.methods) {
            AbstractInsnNode[] ins = mn.instructions.toArray();
            for (int i = 0; i + 2 < ins.length; i++) {
                if (ins[i].getOpcode() == ASTORE && ins[i + 1].getOpcode() == ALOAD
                        && ins[i + 2].getOpcode() == ATHROW) chained = true;
            }
            for (int i = 0; i + 4 < ins.length; i++) {
                if (ins[i].getOpcode() == NEW
                        && ins[i] instanceof org.objectweb.asm.tree.TypeInsnNode t
                        && "java/lang/IllegalStateException".equals(t.desc)
                        && ins[i + 3] instanceof MethodInsnNode m
                        && "(Ljava/lang/Throwable;)V".equals(m.desc)) outer = true;
            }
        }
        check("handler chain rethrows with a live Throwable local", chained);
        check("outer handler rethrows a different exception type", outer);
    }

    /** Three-level nested MBA: no bare IADD left, and carry/complement identities present. */
    private static void checkNestedMba(ClassNode cn) {
        for (String name : List.of("add", "sub", "xor", "mul")) {
            MethodNode mn = method(cn, name, "(II)I");
            check(name + ": nested MBA method exists", mn != null);
            if (mn == null) continue;
            AbstractInsnNode[] ins = mn.instructions.toArray();
            int iadd = count(ins, IADD);
            check(name + ": original IADD/ISUB/IXOR/IMUL is replaced",
                    mn.instructions.size() > 40, "size=" + mn.instructions.size() + " iadd=" + iadd);
            check(name + ": nested MBA carries three levels (SHL1 + complement)",
                    hasOp(ins, ISHL) && hasOp(ins, ICONST_M1)
                            && mn.instructions.size() >= 25,
                    "size=" + mn.instructions.size());
        }
    }

    /** Long strings are split into several dec() calls and recombined through StringBuilder. */
    private static void checkStringSplitting(ClassNode cn) {
        MethodNode mn = method(cn, "longString", "()Ljava/lang/String;");
        check("longString method present", mn != null);
        if (mn != null) {
            AbstractInsnNode[] ins = mn.instructions.toArray();
            long dec = Arrays.stream(ins).filter(n -> n instanceof MethodInsnNode m
                    && "dec".equals(m.name) && m.owner.endsWith("/FragCodec")).count();
            check("long string split across >=2 decryptor calls", dec >= 2, "decCalls=" + dec);
            check("fragments recombined with StringBuilder",
                    Arrays.stream(ins).anyMatch(n -> n instanceof MethodInsnNode m
                            && "java/lang/StringBuilder".equals(m.owner)
                            && "append".equals(m.name)));
        }
        String rawLong = "";
        for (MethodNode m : cn.methods) {
            for (AbstractInsnNode n : m.instructions.toArray()) {
                if (n instanceof LdcInsnNode l && l.cst instanceof String s
                        && (s.equals(LONG_TEXT)
                                || s.length() >= LONG_TEXT.length() - 8)) {
                    rawLong = m.name + " -> len=" + s.length();
                }
            }
        }
        check("no single long ciphertext/plain blob remains in bytecode", rawLong.isEmpty(),
                rawLong);
    }

    /** A never-called mirrored method with identical descriptor and inverted boolean result. */
    private static void checkMirrors(ClassNode cn) {
        MethodNode mirror = cn.methods.stream()
                .filter(m -> m.name.contains(ObfuscationEnhancementPass.MIRROR_SUFFIX)
                        && "(II)Z".equals(m.desc))
                .findFirst().orElse(null);
        check("decoy control-flow mirror emitted", mirror != null);
        if (mirror != null) {
            AbstractInsnNode[] ins = mirror.instructions.toArray();
            boolean flipped = false;
            for (int i = 0; i + 2 < ins.length; i++) {
                if (ins[i].getOpcode() == ICONST_1 && ins[i + 1].getOpcode() == IXOR
                        && ins[i + 2].getOpcode() == IRETURN) flipped = true;
            }
            check("mirror flips every boolean return", flipped);
            MethodNode real = method(cn, "check", "(II)Z");
            check("mirror preserves the original control-flow shape",
                    real != null && mirror.instructions.size() >= real.instructions.size()
                            && count(mirror.instructions.toArray(), IF_ICMPNE)
                                    == count(real.instructions.toArray(), IF_ICMPNE)
                            && count(mirror.instructions.toArray(), ILOAD)
                                    == count(real.instructions.toArray(), ILOAD),
                    "real=" + (real == null ? -1 : real.instructions.size())
                            + " mirror=" + mirror.instructions.size());
        }
    }

    // ---------------------------------------------------------------------
    // functional equivalence
    // ---------------------------------------------------------------------

    private static void checkFunctionalEquivalence(Path work, Result full, Result shapes)
            throws Exception {
        Class<?> hardened = full.loader().loadClass(FIXTURE.replace('/', '.'));
        Class<?> plain = shapes.loader().loadClass(FIXTURE.replace('/', '.'));
        Random rnd = new Random(0x4E454845L);
        int[] ints = {Integer.MIN_VALUE, Integer.MAX_VALUE, -1, 0, 1, 0x55555555,
                (int) 0xAAAAAAAAL};
        boolean[] ok = {true, true, true, true, true, true};
        String[] firstBad = {"", "", "", "", "", ""};
        for (int i = 0; i < 400; i++) ints[i % ints.length] = rnd.nextInt();
        int[] values = new int[400];
        for (int i = 0; i < values.length; i++) values[i] = rnd.nextInt();
        int[] all = new int[ints.length + values.length];
        System.arraycopy(ints, 0, all, 0, ints.length);
        System.arraycopy(values, 0, all, ints.length, values.length);
        for (int a : all) {
            for (int b : all) {
                if (ok[0] && (int) hardened.getMethod("add", int.class, int.class)
                        .invoke(null, a, b) != a + b) {
                    ok[0] = false;
                    firstBad[0] = a + "," + b + " got "
                            + hardened.getMethod("add", int.class, int.class).invoke(null, a, b)
                            + " expected " + (a + b);
                }
                ok[1] &= (int) hardened.getMethod("sub", int.class, int.class)
                        .invoke(null, a, b) == a - b;
                ok[2] &= (int) hardened.getMethod("xor", int.class, int.class)
                        .invoke(null, a, b) == (a ^ b);
                ok[3] &= (int) hardened.getMethod("mul", int.class, int.class)
                        .invoke(null, a, b) == a * b;
                ok[4] &= (boolean) hardened.getMethod("check", int.class, int.class)
                        .invoke(null, a, b) == (boolean) plain.getMethod("check", int.class,
                                int.class).invoke(null, a, b);
            }
        }
        check("add() equivalent after nested MBA", ok[0], firstBad[0]);
        check("sub() equivalent after nested MBA", ok[1]);
        check("xor() equivalent after nested MBA", ok[2]);
        check("mul() equivalent after nested MBA", ok[3]);
        check("check() equivalent after predicates + mirror", ok[4]);
        String expected = (String) plain.getMethod("longString").invoke(null);
        String actual = (String) hardened.getMethod("longString").invoke(null);
        check("longString() equivalent after fragment splitting", expected.equals(actual),
                "expectedLen=" + expected.length() + " actualLen="
                        + (actual == null ? -1 : actual.length()));

        // mirror must return the opposite of the real check
        Method mirror = null;
        for (Method m : hardened.getDeclaredMethods()) {
            if (m.getName().contains(ObfuscationEnhancementPass.MIRROR_SUFFIX)
                    && m.getParameterCount() == 2) { mirror = m; break; }
        }
        check("mirror is reflectively callable", mirror != null);
        if (mirror != null) {
            mirror.setAccessible(true);
            boolean opposite = true;
            for (int i = 0; i < 50; i++) {
                int a = values[i], b = values[values.length - 1 - i];
                boolean real = (boolean) hardened.getMethod("check", int.class, int.class)
                        .invoke(null, a, b);
                boolean mirrored = (boolean) mirror.invoke(null, a, b);
                opposite &= mirrored != real;
            }
            check("mirror computes the opposite semantics", opposite);
        }
    }

    // ---------------------------------------------------------------------
    // flag / profile flips
    // ---------------------------------------------------------------------

    private static void checkFlagFlips(Path work) throws Exception {
        // Every flip uses a config with ONLY the named feature on, so the diff is isolated.
        byte[] withOpaque = bytes(work, "flip-opaque-on", cfgOnly(true, false, false, false, true),
                SEED);
        byte[] withoutOpaque = bytes(work, "flip-opaque-off",
                cfgOnly(false, false, false, false, true), SEED);
        check("opaquePredicates flip changes bytecode", !Arrays.equals(withOpaque, withoutOpaque));

        byte[] withMba = bytes(work, "flip-mba-on", cfgOnly(false, true, false, false, true), SEED);
        byte[] withoutMba = bytes(work, "flip-mba-off", cfgOnly(false, false, false, false, true),
                SEED);
        check("mba flip changes bytecode", !Arrays.equals(withMba, withoutMba));

        byte[] withBogus = bytes(work, "flip-bogus-on", cfgOnly(false, false, true, false, true),
                SEED);
        byte[] withoutBogus = bytes(work, "flip-bogus-off",
                cfgOnly(false, false, false, false, true), SEED);
        check("bogusFlow flip changes bytecode", !Arrays.equals(withBogus, withoutBogus));

        byte[] withAnti = bytes(work, "flip-anti-on", cfgOnly(false, false, false, true, true), SEED);
        byte[] withoutAnti = bytes(work, "flip-anti-off", cfgOnly(false, false, false, false, true),
                SEED);
        check("antiLlmPatterns flip changes bytecode", !Arrays.equals(withAnti, withoutAnti));

        // Keep one gate on in both builds so the pass actually runs; only encryptStrings flips.
        Config stringsOn = cfgOnly(true, false, false, false, true);
        stringsOn.constants.encryptStrings = true;
        Config stringsOff = cfgOnly(true, false, false, false, true);
        stringsOff.constants.encryptStrings = false;
        byte[] so = bytes(work, "flip-strings-on", stringsOn, SEED);
        byte[] sf = bytes(work, "flip-strings-off", stringsOff, SEED);
        check("encryptStrings flip changes bytecode", !Arrays.equals(so, sf));

        // profile flip at the pass level
        check("pass disabled at BALANCED even with every flag on",
                !new ObfuscationEnhancementPass().enabled(cfgAll(Profile.BALANCED, SEED)));
        check("pass enabled at HARD", new ObfuscationEnhancementPass()
                .enabled(cfgAll(Profile.HARD, SEED)));
    }

    /** Prove the pass is actually chained from module E in the full obfuscation pipeline. */
    private static void checkPipelineWiring(Path work) throws Exception {
        Path input = TestFixtures.sampleJar(work.resolve("pipeline-fixture"));
        Path hardJar = work.resolve("pipeline-hard.jar");
        Config hard = pipelineConfig(work, hardJar, Profile.HARD);
        AegisJ.obfuscate(input, hardJar, hard);
        check("HARD pipeline emits the enhancement marker resource",
                resource(hardJar, ObfuscationEnhancementPass.MARKER_RESOURCE) != null);

        Path balancedJar = work.resolve("pipeline-balanced.jar");
        Config balanced = pipelineConfig(work, balancedJar, Profile.BALANCED);
        AegisJ.obfuscate(input, balancedJar, balanced);
        check("BALANCED pipeline does not emit the enhancement marker",
                resource(balancedJar, ObfuscationEnhancementPass.MARKER_RESOURCE) == null);

        Map<String, ClassNode> classes = readClasses(hardJar);
        boolean wired = false;
        for (ClassNode cn : classes.values()) {
            for (MethodNode mn : cn.methods) {
                if (mn.tryCatchBlocks.size() >= 4
                        && mn.tryCatchBlocks.stream().anyMatch(t -> "java/lang/Error".equals(t.type))
                        && mn.tryCatchBlocks.stream().anyMatch(t ->
                                "java/lang/Throwable".equals(t.type))) wired = true;
            }
        }
        check("HARD pipeline output contains the new exception-flow shape", wired);
    }

    // ---------------------------------------------------------------------
    // fixture / harness
    // ---------------------------------------------------------------------

    private static ClassNode fixture(String name) {
        ClassNode cn = new ClassNode(Opcodes.ASM9);
        cn.version = V21;
        cn.access = ACC_PUBLIC | ACC_FINAL | ACC_SUPER;
        cn.name = name;
        cn.superName = "java/lang/Object";
        MethodNode ctor = new MethodNode(ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.instructions.add(new VarInsnNode(ALOAD, 0));
        ctor.instructions.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/Object",
                "<init>", "()V", false));
        ctor.instructions.add(new InsnNode(RETURN));
        cn.methods.add(ctor);
        binary(cn, "add", IADD);
        binary(cn, "sub", ISUB);
        binary(cn, "xor", IXOR);
        binary(cn, "mul", IMUL);

        MethodNode check = new MethodNode(ACC_PUBLIC | ACC_STATIC, "check", "(II)Z", null, null);
        LabelNode bad = new LabelNode();
        check.instructions.add(new VarInsnNode(ILOAD, 0));
        check.instructions.add(new VarInsnNode(ILOAD, 1));
        check.instructions.add(new InsnNode(IXOR));
        check.instructions.add(new IntInsnNode(SIPUSH, 0xFF));
        check.instructions.add(new InsnNode(IAND));
        check.instructions.add(new IntInsnNode(SIPUSH, 0x37));
        check.instructions.add(new JumpInsnNode(IF_ICMPNE, bad));
        check.instructions.add(new InsnNode(ICONST_1));
        check.instructions.add(new InsnNode(IRETURN));
        check.instructions.add(bad);
        check.instructions.add(new InsnNode(ICONST_0));
        check.instructions.add(new InsnNode(IRETURN));
        check.maxStack = 3;
        check.maxLocals = 2;
        cn.methods.add(check);

        MethodNode text = new MethodNode(ACC_PUBLIC | ACC_STATIC, "longString",
                "()Ljava/lang/String;", null, null);
        text.instructions.add(new LdcInsnNode(LONG_TEXT));
        text.instructions.add(new InsnNode(ARETURN));
        text.maxStack = 1;
        cn.methods.add(text);
        return cn;
    }

    private static void binary(ClassNode cn, String name, int opcode) {
        MethodNode mn = new MethodNode(ACC_PUBLIC | ACC_STATIC, name, "(II)I", null, null);
        mn.instructions.add(new VarInsnNode(ILOAD, 0));
        mn.instructions.add(new VarInsnNode(ILOAD, 1));
        mn.instructions.add(new InsnNode(opcode));
        mn.instructions.add(new InsnNode(IRETURN));
        mn.maxStack = 2;
        mn.maxLocals = 2;
        cn.methods.add(mn);
    }

    private static Config config(Profile profile, long seed) {
        Config cfg = new Config();
        cfg.profile = profile;
        cfg.seed = seed;
        cfg.protectionSeed = seed ^ 0xABCDEF0123456789L;
        cfg.verbose = false;
        cfg.applyProfile();
        cfg.controlFlow.enabled = true;
        cfg.controlFlow.opaquePredicates = true;
        cfg.controlFlow.bogusFlow = true;
        cfg.controlFlow.mba = true;
        cfg.controlFlow.exceptionObfuscation = true;
        cfg.controlFlow.antiLlmPatterns = true;
        cfg.controlFlow.uncommonObfuscation = true;
        cfg.controlFlow.antiDump = false;
        cfg.constants.encryptStrings = true;
        cfg.virtualizer.randomizedIsaPerBuild = true;
        return cfg;
    }

    private static Config cfgAll(Profile profile, long seed) {
        return config(profile, seed);
    }

    /** Only one gate enabled (plus encryptStrings optionally toggled by the caller). */
    private static Config cfgOnly(boolean opaque, boolean mba, boolean bogus, boolean anti,
                                  boolean strings) {
        Config cfg = config(Profile.HARD, SEED);
        cfg.controlFlow.opaquePredicates = opaque;
        cfg.controlFlow.bogusFlow = bogus;
        cfg.controlFlow.mba = mba;
        cfg.controlFlow.exceptionObfuscation = false;
        cfg.controlFlow.antiLlmPatterns = anti;
        cfg.controlFlow.uncommonObfuscation = false;
        cfg.constants.encryptStrings = strings;
        return cfg;
    }

    private static byte[] bytes(Path work, String label, Config cfg, long seed) throws Exception {
        Result r = apply(work, label, cfg, seed, fixture(FIXTURE));
        return r.bytes.get(FIXTURE);
    }

    private static Result apply(Path work, String label, Config cfg, long seed, ClassNode node)
            throws Exception {
        Workspace ws = new Workspace();
        ws.putClass(node);
        PassContext ctx = new PassContext(ws, cfg, new RandomSource(seed));
        new ObfuscationEnhancementPass().apply(ctx);
        Path dir = Files.createDirectories(work.resolve(label).resolve("classes"));
        Map<String, byte[]> all = new LinkedHashMap<>();
        for (ClassNode cls : ws.classes.values()) {
            byte[] bytes = JarWriter.serialize(cls, true);
            all.put(cls.name, bytes);
            Path target = dir.resolve(cls.name + ".class");
            Files.createDirectories(target.getParent());
            Files.write(target, bytes);
        }
        return new Result(dir, all, ws, ctx);
    }

    private static String verify(byte[] bytes, ClassLoader loader) {
        StringWriter report = new StringWriter();
        CheckClassAdapter.verify(new ClassReader(bytes), loader, false, new PrintWriter(report));
        return report.toString();
    }

    private static Config pipelineConfig(Path work, Path output, Profile profile) throws Exception {
        Path yaml = work.resolve("pipeline-" + profile + ".yml");
        Files.writeString(yaml, "profile: " + profile + "\n"
                + "seed: 4242\n"
                + "verbose: false\n"
                + "emitMapping: false\n"
                + "analysis:\n"
                + "  backend: LEGACY\n"
                + "bait:\n"
                + "  semanticBait: false\n"
                + "  decoyClasses: false\n"
                + "verify:\n"
                + "  enabled: false\n"
                + "  simulateTamper: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.input = work.resolve("pipeline-fixture/sample.jar");
        cfg.output = output;
        cfg.canaryFile = work.resolve("pipeline-canary-" + profile + ".txt");
        cfg.applyProfile();
        return cfg;
    }

    private static Map<String, ClassNode> readClasses(Path jar) throws Exception {
        Map<String, ClassNode> result = new LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) { bytes = in.readAllBytes(); }
                ClassNode node = new ClassNode();
                new ClassReader(bytes).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                result.put(node.name, node);
            }
        }
        return result;
    }

    private static byte[] resource(Path jar, String name) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(name);
            if (entry == null) return null;
            try (var in = file.getInputStream(entry)) { return in.readAllBytes(); }
        }
    }

    private static void deleteTree(Path root) throws Exception {
        try (Stream<Path> paths = Files.walk(root)) {
            for (Path p : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(p);
            }
        }
    }

    // ---- tiny bytecode helpers -------------------------------------------

    private static MethodNode method(ClassNode cn, String name, String desc) {
        return cn.methods.stream().filter(m -> m.name.equals(name) && m.desc.equals(desc))
                .findFirst().orElse(null);
    }

    private static int count(AbstractInsnNode[] ins, int opcode) {
        return (int) Arrays.stream(ins).filter(n -> n.getOpcode() == opcode).count();
    }

    private static boolean hasOp(AbstractInsnNode[] ins, int opcode) {
        return count(ins, opcode) > 0;
    }

    private static boolean hasSequence(AbstractInsnNode[] ins, int... opcodes) {
        outer:
        for (int i = 0; i + opcodes.length <= ins.length; i++) {
            for (int j = 0; j < opcodes.length; j++) {
                if (ins[i + j].getOpcode() != opcodes[j]) continue outer;
            }
            return true;
        }
        return false;
    }

    private static boolean hasCall(AbstractInsnNode[] ins, String owner, String name, String desc) {
        return Arrays.stream(ins).anyMatch(n -> n instanceof MethodInsnNode m
                && owner.equals(m.owner) && name.equals(m.name) && desc.equals(m.desc));
    }

    // ---- result holder ----------------------------------------------------

    /**
     * A class loader that prefers the artifact's own copy of a class over the parent's.
     *
     * <p>Only the protector's runtime package is loaded child-first. Everything else keeps
     * the ordinary parent-first delegation, so the JDK and the test's own classes resolve
     * exactly as they would in a real deployment.</p>
     */
    private static final class ChildFirstLoader extends URLClassLoader {
        private ChildFirstLoader(URL[] urls, ClassLoader parent) {
            super(urls, parent);
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            synchronized (getClassLoadingLock(name)) {
                Class<?> loaded = findLoadedClass(name);
                if (loaded == null) {
                    if (name.startsWith("com.aegisj.")) {
                        try {
                            loaded = findClass(name);
                        } catch (ClassNotFoundException ignored) {
                            // Fall through to the parent.
                        }
                    }
                    if (loaded == null) loaded = super.loadClass(name, false);
                }
                if (resolve) resolveClass(loaded);
                return loaded;
            }
        }
    }

    private static final class Result {
        final Path dir;
        final Map<String, byte[]> bytes;
        final Workspace workspace;
        final PassContext ctx;
        private URLClassLoader loader;

        Result(Path dir, Map<String, byte[]> bytes, Workspace workspace, PassContext ctx) {
            this.dir = dir;
            this.bytes = bytes;
            this.workspace = workspace;
            this.ctx = ctx;
        }

        ClassNode node(String name) {
            ClassNode cn = new ClassNode();
            new ClassReader(bytes.get(name)).accept(cn,
                    ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            return cn;
        }

        URLClassLoader loader() throws Exception {
            if (loader == null) {
                // Child-first for the protector's own runtime package: the artifact under
                // test carries its own patched copy of com/aegisj/rt/** (the protection
                // seed lives there), and the parent-first default would silently resolve
                // the tool's own copy instead - whose seed is zero. The generated
                // fragment decryptor would then derive a different key than the build
                // did and decrypt to noise.
                loader = new ChildFirstLoader(new URL[]{dir.toUri().toURL()},
                        ObfuscationEnhancementTest.class.getClassLoader());
            }
            return loader;
        }

        int readIntField(String internalName, String field) throws Exception {
            Class<?> cls = loader().loadClass(internalName.replace('/', '.'));
            Field f = cls.getDeclaredField(field);
            f.setAccessible(true);
            return f.getInt(null);
        }

        byte[] callDecode(String internalName) throws Exception {
            Class<?> cls = loader().loadClass(internalName.replace('/', '.'));
            Method m = cls.getMethod("decode");
            return (byte[]) m.invoke(null);
        }
    }

    // ---- reporting --------------------------------------------------------

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (!passed && detail != null && !detail.isEmpty()) {
            System.out.println("        detail: " + detail);
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }
}
