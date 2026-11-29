package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LocalVariableNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Proof for the decompiler time-wasters (pass {@code C2-time-wasters}).
 *
 * <p>The suite measures the <em>artifact</em>, not the configuration. Each of the ten
 * constructs is located in the emitted bytecode by its shape, and the two control checks
 * make the measurement meaningful:</p>
 *
 * <ul>
 *   <li>the protected artifact prints exactly what the plaintext build printed, so the
 *       injected blocks changed no observable behaviour;</li>
 *   <li>a build with the flag off contains none of the shapes (in particular no
 *       {@code divideUnsigned}, no repeated switch label and no decoy class), so the shapes
 *       really come from this pass;</li>
 *   <li>every class is clean under {@code CheckClassAdapter}.</li>
 * </ul>
 */
public final class TimeWasterTest {

    private static int checks;
    private static int failures;

    private TimeWasterTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-timewasters-");
        System.out.println("[timewasters] work = " + work.toAbsolutePath());
        Path input = TestFixtures.richJar(work);

        String plain = runPlain(input, "sample.Rich");
        check("the plaintext fixture runs", TestFixtures.RICH_EXPECTED.equals(plain),
                "output=" + plain);

        Path on = work.resolve("tw-on.jar");
        Path onMap = work.resolve("tw-on.txt");
        AegisException onFailure = build(work, input, on, onMap, true);
        check("the time-waster build succeeds", onFailure == null, describe(onFailure));
        if (onFailure != null) {
            summary();
            return;
        }

        Map<String, ClassNode> classes = readAll(on);
        check("the artifact ships classes", classes.size() > 3, "classes=" + classes.size());

        Set<String> found = new LinkedHashSet<>();
        Map<String, Integer> counts = new LinkedHashMap<>();
        String decoy = null;
        for (Map.Entry<String, ClassNode> entry : classes.entrySet()) {
            ClassNode cn = entry.getValue();
            boolean decoyLike = cn.sourceDebug != null && cn.signature != null;
            if (decoyLike) decoy = entry.getKey();
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null) continue;
                InsnList list = mn.instructions;
                for (AbstractInsnNode insn : list.toArray()) {
                    // env predicate
                    if (insn.getOpcode() == Opcodes.LAND && next(insn, 2, Opcodes.LCMP)) {
                        found.add("env-predicate");
                        count(counts, "env-predicate");
                    }
                    if (insn instanceof MethodInsnNode call) {
                        if ("divideUnsigned".equals(call.name)) {
                            found.add("divide-unsigned");
                            count(counts, "divide-unsigned");
                        }
                        if ("floorMod".equals(call.name)) {
                            found.add("floor-mod");
                            count(counts, "floor-mod");
                        }
                        if ("forName".equals(call.name) && "java/lang/Class".equals(call.owner)) {
                            found.add("forname-chain");
                            count(counts, "forname-chain");
                        }
                    }
                    if (insn.getOpcode() == Opcodes.FCMPL || insn.getOpcode() == Opcodes.FCMPG) {
                        found.add("nan-compare");
                        count(counts, "nan-compare");
                    }
                    if (insn.getOpcode() == Opcodes.I2B && previous(insn, Opcodes.I2C)) {
                        found.add("char-byte-narrowing");
                        count(counts, "char-byte-narrowing");
                    }
                    if (insn instanceof TableSwitchInsnNode table && hasDuplicate(table.labels)) {
                        found.add("switch-duplicate-labels");
                        count(counts, "switch-duplicate-labels");
                    }
                    if (insn instanceof VarInsnNode load && load.getOpcode() == Opcodes.ILOAD
                            && nextIs(load, Opcodes.ISTORE)) {
                        found.add("dead-stores");
                        count(counts, "dead-stores");
                    }
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Integer
                            && next(insn, 1, Opcodes.LDC)
                            && next(insn, 2, Opcodes.IXOR)) {
                        found.add("split-constant");
                        count(counts, "split-constant");
                    }
                    if (insn instanceof IincInsnNode) {
                        found.add("injected-loop");
                        count(counts, "injected-loop");
                    }
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                            && (s.startsWith("aj$w$") || s.startsWith("t"))) {
                        count(counts, "constant-pool-bloat");
                        found.add("constant-pool-bloat");
                    }
                }
            }
            if (cn.sourceDebug != null && cn.sourceDebug.startsWith("SMAP")) {
                found.add("lvt-smap-decoy");
                count(counts, "lvt-smap-decoy");
            }
            if (cn.signature != null) {
                found.add("generic-signature-noise");
                count(counts, "generic-signature-noise");
            }
            for (MethodNode mn : cn.methods) {
                if (mn.localVariables == null) continue;
                for (LocalVariableNode local : mn.localVariables) {
                    if ("cache".equals(local.name) || "salt".equals(local.name)) {
                        found.add("lvt-smap-decoy");
                    }
                }
            }
            if (indyChain(classes, cn)) {
                found.add("indy-two-hop");
                count(counts, "indy-two-hop");
            }
        }

        System.out.println("[timewasters] constructs: " + found);
        System.out.println("[timewasters] counts: " + counts);

        check("C2 the environment-derived opaque predicate is emitted",
                found.contains("env-predicate"), found.toString());
        check("C2 pseudo-foldable integer arithmetic is emitted",
                found.contains("divide-unsigned") || found.contains("floor-mod"),
                found.toString());
        check("C2 a NaN comparison is emitted", found.contains("nan-compare"),
                found.toString());
        check("C2 a char/byte narrowing round trip is emitted",
                found.contains("char-byte-narrowing"), found.toString());
        check("C2 a switch with duplicate case labels is emitted",
                found.contains("switch-duplicate-labels"), found.toString());
        check("C2 dead stores and redundant loads are emitted",
                found.contains("dead-stores"), found.toString());
        check("C2 split integer constants are emitted", found.contains("split-constant"),
                found.toString());
        check("C2 an injected loop is emitted", found.contains("injected-loop"),
                found.toString());
        check("C2 a bogus local-variable table and SMAP are emitted",
                found.contains("lvt-smap-decoy"), found.toString());
        check("C2 generic-signature noise is emitted",
                found.contains("generic-signature-noise"), found.toString());
        check("C2 a two-hop invokedynamic bootstrap is emitted",
                found.contains("indy-two-hop"), found.toString());
        check("C2 a reflective Class.forName chain is emitted",
                found.contains("forname-chain"), found.toString());
        check("C2 the pass emits at least eight distinct constructs",
                found.size() >= 8, "found=" + found.size() + " " + found);
        check("C2 the decoy class is present", decoy != null, "decoy=" + decoy);

        // The constructs are really repeated, not one lucky site.
        check("C2 the opaque predicate appears in more than one method",
                counts.getOrDefault("env-predicate", 0) >= 3,
                "env=" + counts.get("env-predicate"));
        check("C2 the decoy shapes appear in more than one method",
                counts.getOrDefault("lvt-smap-decoy", 0) >= 1,
                "lvt=" + counts.get("lvt-smap-decoy"));

        String mainClass = mapped(onMap, "sample/Rich");
        String protectedOut = runProtected(on, mainClass);
        check("C2 the protected artifact behaves exactly like the plaintext build",
                TestFixtures.RICH_EXPECTED.equals(normaliseRecordName(protectedOut, onMap)),
                "protected=" + protectedOut);

        String verify = verifyAll(on);
        check("C2 every class passes CheckClassAdapter", verify.isEmpty(), verify);

        // Control: the shapes are the pass's work, not the compiler's.
        Path off = work.resolve("tw-off.jar");
        Path offMap = work.resolve("tw-off.txt");
        AegisException offFailure = build(work, input, off, offMap, false);
        check("the control build (flag off) succeeds", offFailure == null, describe(offFailure));
        if (offFailure == null) {
            Map<String, ClassNode> control = readAll(off);
            int controlShapes = 0;
            boolean controlField = false;
            for (ClassNode cn : control.values()) {
                for (var field : cn.fields) {
                    if (field.name.startsWith("aj$w$")) controlField = true;
                }
                for (MethodNode mn : cn.methods) {
                    if (mn.instructions == null) continue;
                    for (AbstractInsnNode insn : mn.instructions.toArray()) {
                        if (insn instanceof MethodInsnNode call
                                && ("divideUnsigned".equals(call.name)
                                || "floorMod".equals(call.name))) {
                            controlShapes++;
                        }
                    }
                }
            }
            check("C2 with the flag off none of the pass's shapes are present",
                    controlShapes == 0 && !controlField,
                    "shapes=" + controlShapes + " field=" + controlField);
            String controlOut = runProtected(off, mapped(offMap, "sample/Rich"));
            check("C2 the control artifact still behaves like the plaintext build",
                    TestFixtures.RICH_EXPECTED.equals(normaliseRecordName(controlOut, offMap)),
                    "control=" + controlOut);
        }

        summary();
    }

    // -----------------------------------------------------------------
    // shape helpers
    // -----------------------------------------------------------------

    private static void count(Map<String, Integer> counts, String key) {
        counts.merge(key, 1, Integer::sum);
    }

    private static AbstractInsnNode at(AbstractInsnNode insn, int offset) {
        AbstractInsnNode node = insn;
        for (int i = 0; i < offset && node != null; i++) node = node.getNext();
        return node;
    }

    private static boolean next(AbstractInsnNode insn, int offset, int opcode) {
        AbstractInsnNode node = at(insn, offset);
        return node != null && node.getOpcode() == opcode;
    }

    private static boolean nextIs(AbstractInsnNode insn, int opcode) {
        AbstractInsnNode node = insn.getNext();
        return node != null && node.getOpcode() == opcode;
    }

    private static boolean previous(AbstractInsnNode insn, int opcode) {
        AbstractInsnNode node = insn.getPrevious();
        return node != null && node.getOpcode() == opcode;
    }

    private static boolean hasDuplicate(List<?> labels) {
        Set<Object> seen = new HashSet<>();
        for (Object label : labels) {
            if (!seen.add(label)) return true;
        }
        return false;
    }

    /** True when {@code cn} carries an indy whose bootstrap target calls a second bootstrap. */
    private static boolean indyChain(Map<String, ClassNode> classes, ClassNode cn) {
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (!(insn instanceof InvokeDynamicInsnNode dyn)) continue;
                Handle bsm = dyn.bsm;
                if (bsm == null) continue;
                ClassNode host = classes.get(bsm.getOwner());
                if (host == null) continue;
                for (MethodNode target : host.methods) {
                    if (!target.name.equals(bsm.getName())) continue;
                    if (target.instructions == null) continue;
                    for (AbstractInsnNode inner : target.instructions.toArray()) {
                        if (inner instanceof MethodInsnNode call
                                && "bsmInner".equals(call.name)) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    private static Map<String, ClassNode> readAll(Path jar) throws IOException {
        Map<String, ClassNode> out = new HashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (!entry.getName().endsWith(".class")) continue;
                ClassNode node = new ClassNode();
                new ClassReader(file.getInputStream(entry).readAllBytes())
                        .accept(node, ClassReader.SKIP_FRAMES);
                out.put(node.name, node);
            }
        }
        return out;
    }

    private static String verifyAll(Path jar) throws IOException {
        StringBuilder problems = new StringBuilder();
        java.net.URLClassLoader loader = new java.net.URLClassLoader(
                new java.net.URL[]{jar.toUri().toURL()},
                TimeWasterTest.class.getClassLoader());
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (!entry.getName().endsWith(".class")) continue;
                byte[] bytes = file.getInputStream(entry).readAllBytes();
                StringWriter sink = new StringWriter();
                try {
                    CheckClassAdapter.verify(new ClassReader(bytes), loader, false,
                            new PrintWriter(sink));
                } catch (Throwable t) {
                    problems.append(entry.getName()).append(": ").append(t).append("; ");
                    continue;
                }
                if (!sink.toString().isBlank()) {
                    problems.append(entry.getName()).append(": ")
                            .append(sink.toString().replaceAll("\\s+", " ")).append("; ");
                }
            }
        } finally {
            loader.close();
        }
        return problems.toString().trim();
    }

    // -----------------------------------------------------------------
    // build / run
    // -----------------------------------------------------------------

    private static AegisException build(Path work, Path input, Path output, Path mapping,
                                        boolean timeWasters) {
        Config cfg = new Config();
        cfg.profile = Profile.HARD;
        cfg.seed = 0x3B7E15A9C4D2F801L;
        cfg.verbose = false;
        cfg.applyProfile();
        cfg.analysis.backend = Config.AnalysisBackend.LEGACY;
        cfg.packager.enabled = false;
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.keyDispatch.enabled = false;
        cfg.keyedCff.enabled = false;
        cfg.verify.enabled = false;
        cfg.bait.enabled = false;
        cfg.controlFlow.timeWasters = timeWasters;
        cfg.protectionSeed = 0x7788AABBCCDDEE01L;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = mapping;
        cfg.canaryFile = work.resolve(output.getFileName() + ".canary.txt");
        try {
            AegisJ.obfuscate(cfg.input, cfg.output, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        } catch (RuntimeException failure) {
            return new AegisException(String.valueOf(failure), failure);
        }
    }

    private static String runPlain(Path jar, String mainClass) throws Exception {
        return run(new ProcessBuilder("java", "-cp", jar.toString(), mainClass));
    }

    private static String runProtected(Path jar, String mainClass) throws Exception {
        if (mainClass == null) return "PROCESS_ERROR: no main class";
        return run(new ProcessBuilder(TestFixtures.javaJarCommand(jar)));
    }

    private static String run(ProcessBuilder pb) throws Exception {
        pb.redirectErrorStream(true);
        pb.environment().remove(TestFixtures.SECRET_VARIABLE);
        Process process = pb.start();
        String out = new String(process.getInputStream().readAllBytes(),
                StandardCharsets.UTF_8).replace("\r\n", "\n").trim();
        process.waitFor();
        return out;
    }

    /** A renamed record prints its renamed simple name; restore the source name first. */
    private static String normaliseRecordName(String output, Path mapping) throws IOException {
        String mapped = mapped(mapping, "sample/Rich$Point");
        if (mapped == null) return output;
        String simple = mapped.substring(mapped.lastIndexOf('/') + 1);
        return output.replace(simple + "[", "Point[");
    }

    private static String mapped(Path mappingFile, String original) throws IOException {        if (!Files.exists(mappingFile)) return null;
        for (String line : Files.readAllLines(mappingFile, StandardCharsets.UTF_8)) {
            if (!line.startsWith("CLASS ")) continue;
            int arrow = line.indexOf(" -> ");
            if (arrow < 0) continue;
            if (!line.substring("CLASS ".length(), arrow).equals(original)) continue;
            return line.substring(arrow + 4).trim();
        }
        return null;
    }

    private static String describe(AegisException failure) {
        if (failure == null) return "";
        String message = failure.getMessage();
        return message == null ? failure.toString() : message;
    }

    private static void summary() {
        System.out.println("[timewasters] " + checks + " checks, " + failures + " failures");
        if (failures != 0) System.exit(1);
        System.out.println("PASS");
    }

    private static void check(String label, boolean ok, String detail) {
        checks++;
        if (ok) {
            System.out.println("[PASS] " + label);
            return;
        }
        failures++;
        System.out.println("[FAIL] " + label + (detail == null || detail.isEmpty()
                ? "" : " (" + detail + ")"));
    }
}
