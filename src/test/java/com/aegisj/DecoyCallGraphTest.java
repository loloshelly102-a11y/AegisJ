package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Proof for the decoy call graph and the mirror world (pass {@code H2-decoy-graph}).
 *
 * <p>The round-2 and round-3 audits discarded the decoy classes in one step because nothing
 * in the application referenced them. This suite measures the opposite property on two real
 * artifacts built from the same input:</p>
 *
 * <ul>
 *   <li>the number of call-graph <em>edges from a non-generated class into a generated
 *       class</em> grows by at least 3x when the pass is on;</li>
 *   <li>every generated decoy has at least one in-edge (no orphan island);</li>
 *   <li>the generated surface contains {@code invokedynamic} sites, reflective
 *       {@code Class.forName} lookups, a real {@code META-INF/services} provider, decoy
 *       {@code main} methods, fake native declarations and synthetic accessors;</li>
 *   <li>the mirror world contains classes that share a real class's simple name in a
 *       different package and carry the same method descriptors;</li>
 *   <li>the protected artifact behaves exactly like the plaintext build, and every class is
 *       clean under {@code CheckClassAdapter}.</li>
 * </ul>
 */
public final class DecoyCallGraphTest {

    private static int checks;
    private static int failures;

    private DecoyCallGraphTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-decoy-graph-");
        System.out.println("[decoy-graph] work = " + work.toAbsolutePath());
        Path input = TestFixtures.richJar(work);

        String plain = runPlain(input, "sample.Rich");
        check("the plaintext fixture runs", TestFixtures.RICH_EXPECTED.equals(plain),
                "output=" + plain);

        Path on = work.resolve("graph-on.jar");
        Path onMap = work.resolve("graph-on.txt");
        AegisException onFailure = build(work, input, on, onMap, true);
        check("the decoy-graph build succeeds", onFailure == null, describe(onFailure));
        if (onFailure != null) {
            summary();
            return;
        }

        Path off = work.resolve("graph-off.jar");
        Path offMap = work.resolve("graph-off.txt");
        AegisException offFailure = build(work, input, off, offMap, false);
        check("the control build (flag off) succeeds", offFailure == null, describe(offFailure));
        if (offFailure != null) {
            summary();
            return;
        }

        Map<String, ClassNode> onClasses = readAll(on);
        Map<String, ClassNode> offClasses = readAll(off);
        check("the protected artifact ships classes", !onClasses.isEmpty(),
                "classes=" + onClasses.size());

        // 1. The 3x property, measured on the artifacts, not on the configuration.
        int baseline = edgesIntoGenerated(offClasses);
        int hardened = edgesIntoGenerated(onClasses);
        System.out.println("[decoy-graph] edges into generated classes: baseline=" + baseline
                + " hardened=" + hardened);
        check("H2 the decoy graph at least triples the edges into generated classes",
                hardened >= Math.max(3, baseline * 3), "baseline=" + baseline
                        + " hardened=" + hardened);

        // 2. No orphan island: every generated decoy has an in-edge from a real class.
        Set<String> generated = new LinkedHashSet<>();
        for (String name : onClasses.keySet()) {
            if (isGenerated(name)) generated.add(name);
        }
        check("H2 at least 30 generated decoy classes are shipped",
                generated.size() >= 30, "generated=" + generated.size());
        Set<String> referenced = new HashSet<>();
        for (Map.Entry<String, ClassNode> entry : onClasses.entrySet()) {
            if (isGenerated(entry.getKey())) continue;
            for (String target : edgeTargets(entry.getValue())) {
                if (generated.contains(target)) referenced.add(target);
            }
        }
        check("H2 every generated decoy is referenced from a non-generated class",
                referenced.containsAll(generated),
                "referenced=" + referenced.size() + " generated=" + generated.size());
        check("H2 no generated decoy has zero in-edges",
                generated.stream().allMatch(referenced::contains),
                "orphans=" + generated.stream().filter(n -> !referenced.contains(n)).count());

        // 3. Plausible invokedynamic sites with a two-hop bootstrap.
        int indy = 0;
        int twoHop = 0;
        for (ClassNode cn : onClasses.values()) {
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null) continue;
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    if (!(insn instanceof InvokeDynamicInsnNode dyn)) continue;
                    indy++;
                    Handle bsm = dyn.bsm;
                    if (bsm == null) continue;
                    ClassNode host = onClasses.get(bsm.getOwner());
                    if (host == null) continue;
                    for (MethodNode target : host.methods) {
                        if (!target.name.equals(bsm.getName())
                                || !target.desc.equals(bsm.getDesc())) continue;
                        if (callsAny(target, host.name)) twoHop++;
                    }
                }
            }
        }
        check("H2 the artifact carries plausible invokedynamic sites", indy >= 30,
                "indy=" + indy);
        check("H2 the bootstrap resolves through a second hop at run time", twoHop >= 1,
                "twoHop=" + twoHop);

        // 4. Reflective decoy lookups.
        int forName = 0;
        for (ClassNode cn : onClasses.values()) {
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null) continue;
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    if (insn instanceof MethodInsnNode call
                            && "java/lang/Class".equals(call.owner)
                            && "forName".equals(call.name)
                            && "(Ljava/lang/String;)Ljava/lang/Class;".equals(call.desc)) {
                        forName++;
                    }
                }
            }
        }
        check("H2 reflective Class.forName lookups are part of the graph", forName >= 10,
                "forName=" + forName);

        // 5. A real service declaration that names a shipped provider.
        String serviceEntry = null;
        String provider = null;
        try (JarFile jar = new JarFile(on.toFile())) {
            var entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (!entry.getName().startsWith("META-INF/services/")) continue;
                String body = new String(jar.getInputStream(entry).readAllBytes(),
                        StandardCharsets.UTF_8).trim();
                if (body.isEmpty()) continue;
                String first = body.split("\\R")[0].trim();
                if (onClasses.containsKey(first.replace('.', '/'))) {
                    serviceEntry = entry.getName();
                    provider = first;
                    break;
                }
            }
        }
        check("H2 a META-INF/services declaration names a shipped provider",
                serviceEntry != null && provider != null,
                "entry=" + serviceEntry + " provider=" + provider);

        // 6. Decoy entry points, fake natives and synthetic accessors.
        int mains = 0;
        int nativeMethods = 0;
        int accessors = 0;
        for (String name : generated) {
            ClassNode cn = onClasses.get(name);
            for (MethodNode mn : cn.methods) {
                if ("main".equals(mn.name) && "([Ljava/lang/String;)V".equals(mn.desc)) mains++;
                if ((mn.access & Opcodes.ACC_NATIVE) != 0) nativeMethods++;
                if (mn.name.startsWith("access$")) accessors++;
            }
        }
        check("H2 decoy classes expose main entry points", mains >= 3, "mains=" + mains);
        check("H2 decoy classes carry fake native declarations", nativeMethods >= 3,
                "native=" + nativeMethods);
        check("H2 decoy classes carry synthetic accessors", accessors >= 10,
                "accessors=" + accessors);

        // 7. Mirror world: same simple name, different package, same member descriptors.
        int mirrors = 0;
        List<String> mirrorDetail = new ArrayList<>();
        for (Map.Entry<String, ClassNode> entry : onClasses.entrySet()) {
            String name = entry.getKey();
            if (!isGenerated(name)) continue;
            String simple = simpleName(name);
            ClassNode real = null;
            for (Map.Entry<String, ClassNode> other : onClasses.entrySet()) {
                if (isGenerated(other.getKey())) continue;
                if (!simpleName(other.getKey()).equals(simple)) continue;
                if (packageOf(other.getKey()).equals(packageOf(name))) continue;
                real = other.getValue();
                break;
            }
            if (real == null) continue;
            if (sameShape(real, entry.getValue())) {
                mirrors++;
                mirrorDetail.add(simple + " in " + packageOf(name));
            }
        }
        check("H2 a mirror world shares a real class name in another package",
                mirrors >= 4, "mirrors=" + mirrors + " " + mirrorDetail);

        // 8. The dead block is really dead: behaviour is byte-identical.
        String mainClass = mapped(onMap, "sample/Rich");
        String protectedOut = runProtected(on, mainClass);
        check("H2 the protected artifact behaves exactly like the plaintext build",
                TestFixtures.RICH_EXPECTED.equals(normaliseRecordName(protectedOut, onMap)),
                "protected=" + protectedOut + " main=" + mainClass);

        // 9. Every class stays legal.
        String verify = verifyAll(on);
        check("H2 every generated and application class passes CheckClassAdapter",
                verify.isEmpty(), verify);
        check("H2 the artifact loads and runs under a fresh JVM",
                !protectedOut.startsWith("PROCESS_ERROR"), protectedOut);

        summary();
    }

    // -----------------------------------------------------------------
    // measurement helpers
    // -----------------------------------------------------------------

    private static boolean isGenerated(String internalName) {
        if (internalName == null || !internalName.startsWith("p/s")) return false;
        int slash = internalName.indexOf('/', 3);
        if (slash < 0 || slash == 3) return false;
        for (int i = 3; i < slash; i++) {
            if (Character.digit(internalName.charAt(i), 16) < 0) return false;
        }
        return true;
    }

    private static String simpleName(String internalName) {
        return internalName.substring(internalName.lastIndexOf('/') + 1);
    }

    private static String packageOf(String internalName) {
        int slash = internalName.lastIndexOf('/');
        return slash < 0 ? "" : internalName.substring(0, slash);
    }

    /** Every class, method and field reference the class makes. */
    private static Set<String> edgeTargets(ClassNode cn) {
        Set<String> out = new HashSet<>();
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (insn instanceof MethodInsnNode call) out.add(call.owner);
                else if (insn instanceof org.objectweb.asm.tree.FieldInsnNode f) out.add(f.owner);
                else if (insn instanceof org.objectweb.asm.tree.TypeInsnNode t) out.add(t.desc);
                else if (insn instanceof org.objectweb.asm.tree.LdcInsnNode ldc
                        && ldc.cst instanceof org.objectweb.asm.Type type
                        && type.getSort() == org.objectweb.asm.Type.OBJECT) {
                    out.add(type.getInternalName());
                }
            }
            if (mn.exceptions != null) out.addAll(mn.exceptions);
        }
        for (FieldNode fn : cn.fields) {
            if (fn.desc != null && fn.desc.startsWith("L") && fn.desc.endsWith(";")) {
                out.add(fn.desc.substring(1, fn.desc.length() - 1));
            }
        }
        // Annotation references are class references too (the semantic-bait annotation
        // interface is only reachable through an annotation attribute).
        if (cn.visibleAnnotations != null) {
            for (var annotation : cn.visibleAnnotations) {
                addAnnotationEdge(out, annotation.desc);
            }
        }
        if (cn.invisibleAnnotations != null) {
            for (var annotation : cn.invisibleAnnotations) {
                addAnnotationEdge(out, annotation.desc);
            }
        }
        out.remove(null);
        return out;
    }

    private static void addAnnotationEdge(Set<String> out, String descriptor) {
        if (descriptor != null && descriptor.startsWith("L") && descriptor.endsWith(";")) {
            out.add(descriptor.substring(1, descriptor.length() - 1));
        }
    }

    private static int edgesIntoGenerated(Map<String, ClassNode> classes) {
        int edges = 0;
        for (Map.Entry<String, ClassNode> entry : classes.entrySet()) {
            if (isGenerated(entry.getKey())) continue;
            for (String target : edgeTargets(entry.getValue())) {
                if (isGenerated(target)) edges++;
            }
        }
        return edges;
    }

    private static boolean callsAny(MethodNode mn, String owner) {
        if (mn.instructions == null) return false;
        for (AbstractInsnNode insn : mn.instructions.toArray()) {
            if (insn instanceof MethodInsnNode call && owner.equals(call.owner)) return true;
        }
        return false;
    }

    /** True when both classes share at least two method name+descriptor pairs. */
    private static boolean sameShape(ClassNode a, ClassNode b) {
        Set<String> left = new HashSet<>();
        for (MethodNode mn : a.methods) left.add(mn.name + mn.desc);
        int shared = 0;
        for (MethodNode mn : b.methods) {
            if (left.contains(mn.name + mn.desc)) shared++;
        }
        return shared >= 2;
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
                DecoyCallGraphTest.class.getClassLoader());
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
                                        boolean graph) {
        Config cfg = new Config();
        cfg.profile = Profile.HARD;
        cfg.seed = 0x6D2A11C9F0E4B7A3L;
        cfg.verbose = false;
        cfg.applyProfile();
        cfg.analysis.backend = Config.AnalysisBackend.LEGACY;
        cfg.packager.enabled = false;
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.keyDispatch.enabled = false;
        cfg.keyedCff.enabled = false;
        cfg.verify.enabled = false;
        cfg.bait.enabled = true;
        cfg.bait.decoyCallGraph = graph;
        cfg.bait.decoyCallGraphClasses = graph ? 44 : 0;
        cfg.bait.mirrorClasses = graph ? 6 : 0;
        cfg.protectionSeed = 0x1A2B3C4D5E6F7788L;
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
        ProcessBuilder pb = new ProcessBuilder("java", "-cp", jar.toString(), mainClass);
        return run(pb);
    }

    private static String runProtected(Path jar, String mainClass) throws Exception {
        if (mainClass == null) return "PROCESS_ERROR: no main class";
        ProcessBuilder pb = new ProcessBuilder(TestFixtures.javaJarCommand(jar));
        return run(pb);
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

    /**
     * A renamed record prints its own renamed simple name, so the expected line is restored
     * before the comparison. That is a property of record {@code toString}, not of the pass
     * under test.
     */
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
        System.out.println("[decoy-graph] " + checks + " checks, " + failures + " failures");
        if (failures != 0) System.exit(1);
        System.out.println("PASS");
    }

    private static void check(String label, boolean ok) {
        check(label, ok, "");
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
