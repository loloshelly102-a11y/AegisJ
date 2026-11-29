package com.aegisj;

import com.aegisj.AegisJ;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.OutputStream;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;

/**
 * ITEM G artifact-level proof for {@code packager.hiddenClass} and
 * {@code virtualizer.hiddenClassPayload}.
 *
 * <p>Builds the fixture JAR, obfuscates it with each flag on and off, compares the resulting
 * JAR resource names, launches both packaged JARs with {@code java -jar} in separate
 * processes, and finally loads the virtualized jars in-process to prove correct results and to
 * dump the rewritten method with ASM.</p>
 */
public final class HiddenClassTest {

    private static final String OWNER = TestFixtures.OWNER;
    private static final String LICENSE = TestFixtures.LICENSE_METHOD;
    private static final String VM_OWNER = "sample/VmSample";
    private static final String VM_METHOD = "compute";
    private static final Path HERE = Path.of("").toAbsolutePath();

    private static int checks;
    private static int failures;

    private HiddenClassTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-itemg-");
        Path input = TestFixtures.sampleJar(work.resolve("fixture"));
        System.out.println("[item-g] fixture = " + input);

        // --- packager.hiddenClass on / off ----------------------------------
        Path plainJar = work.resolve("packager-plain.jar");
        Path hiddenJar = work.resolve("packager-hidden.jar");
        AegisJ.obfuscate(input, plainJar, config(work, "packager-plain", plainJar,
                false, false, false));
        AegisJ.obfuscate(input, hiddenJar, config(work, "packager-hidden", hiddenJar,
                true, false, false));

        Set<String> plainEntries = entries(plainJar);
        Set<String> hiddenEntries = entries(hiddenJar);
        check("hiddenClass changes output JAR contents", !plainEntries.equals(hiddenEntries));
        // The payloads are content-addressed and their directory is neutralized as well
        // (P13), so they are recognised by their layout and not by their seed-derived
        // name. The ordinary payload lives in <root>/<word>/<2 hex>/<38 hex>.class, the
        // hidden copy of the main class in <root>/<word>/<40 hex>.class.
        long plainPayloads = countPayloads(plainEntries);
        long hiddenPayloads = countPayloads(hiddenEntries);
        long plainHiddenCopies = countHiddenCopies(plainEntries);
        long hiddenHiddenCopies = countHiddenCopies(hiddenEntries);
        System.out.println("[item-g] payloads plain=" + plainPayloads + " hidden=" + hiddenPayloads
                + " hidden-copies plain=" + plainHiddenCopies + " hidden=" + hiddenHiddenCopies);
        check("hiddenClass adds a second encrypted main payload",
                plainHiddenCopies == 0 && hiddenHiddenCopies == 1
                        && hiddenPayloads == plainPayloads && plainPayloads >= 1);
        check("hiddenClass removes the old decoy note",
                !hiddenEntries.contains("aegisj-hidden-class.md"));
        check("both paths keep the normal encrypted main payload",
                plainPayloads >= 1 && hiddenPayloads >= 1);

        ProcessResult plainRun = runJar(plainJar);
        check("non-hidden packaged JAR runs via java -jar", plainRun.ok(),
                "exit=" + plainRun.exit + " out=" + plainRun.output.replace('\n', '|'));
        check("non-hidden packaged JAR prints the fixture output",
                plainRun.output.contains("hello") && plainRun.output.contains("reflective-payload"));
        check("non-hidden packaged JAR does NOT report hiddenClass=true",
                !plainRun.output.contains("hiddenClass=true"));

        ProcessResult hiddenRun = runJar(hiddenJar);
        check("hidden packaged JAR runs via java -jar", hiddenRun.ok(),
                "exit=" + hiddenRun.exit + " out=" + hiddenRun.output.replace('\n', '|'));
        check("hidden packaged JAR prints the fixture output",
                hiddenRun.output.contains("hello") && hiddenRun.output.contains("reflective-payload"));
        check("defineHiddenClass was actually invoked (hiddenClass=true)",
                hiddenRun.output.contains("hiddenClass=true"),
                "out=" + hiddenRun.output.replace('\n', '|'));
        check("the hidden loader is present in the hidden JAR",
                declaresMethod(hiddenJar, "invokeHiddenMain"),
                "AegisHiddenLoader is renamed by the structure hiding, so it is recognised"
                        + " by the method it declares");

        // --- virtualizer.hiddenClassPayload on / off -------------------------
        // The bundled fixture's checkLicense has an IFNULL, which the conservative F
        // lifter refuses. Use a purpose-built, provably liftable method instead.
        Path vmInput = vmFixture(work.resolve("vm-fixture"));
        Path vmPlainJar = work.resolve("vm-plain.jar");
        Path vmHiddenJar = work.resolve("vm-hidden.jar");
        AegisJ.obfuscate(vmInput, vmPlainJar, config(work, "vm-plain", vmPlainJar,
                false, false, true));
        AegisJ.obfuscate(vmInput, vmHiddenJar, config(work, "vm-hidden", vmHiddenJar,
                false, true, true));

        Set<String> vmPlainEntries = entries(vmPlainJar);
        Set<String> vmHiddenEntries = entries(vmHiddenJar);
        check("hiddenClassPayload changes output JAR contents", !vmPlainEntries.equals(vmHiddenEntries));
        String holderEntry = "aegisj-vm/sample/VmSample.compute.holder.bin";
        check("hiddenClassPayload stores an encrypted holder resource",
                vmHiddenEntries.contains(holderEntry) && !vmPlainEntries.contains(holderEntry));
        check("hiddenClassPayload leaves no plain .bin payload",
                vmHiddenEntries.stream().noneMatch(n -> n.startsWith("aegisj-vm/") && n.endsWith(".bin")
                        && !n.endsWith(".holder.bin")));

        check("inline VM path still computes the correct result",
                checkCompute(vmPlainJar, true));
        check("hidden VM holder path computes the correct result",
                checkCompute(vmHiddenJar, true));

        String inlineDump = dumpMethod(vmPlainJar, VM_METHOD);
        String hiddenDump = dumpMethod(vmHiddenJar, VM_METHOD);
        System.out.println("--- ASM dump: virtualizer.hiddenClassPayload=false ---");
        System.out.println(inlineDump);
        System.out.println("--- ASM dump: virtualizer.hiddenClassPayload=true ---");
        System.out.println(hiddenDump);

        check("inline VM method contains an inline byte[] (NEWARRAY T_BYTE / BASTORE)",
                inlineDump.contains("NEWARRAY[8]") && inlineDump.contains("BASTORE"));
        check("hidden VM method has NO inline byte[] (no NEWARRAY T_BYTE / BASTORE)",
                !hiddenDump.contains("NEWARRAY[8]") && !hiddenDump.contains("BASTORE"));
        check("hidden VM method calls AegisHiddenLoader.vmProgramFromHolder",
                hiddenDump.contains("AegisHiddenLoader.vmProgramFromHolder"));
        check("inline VM method does not call the hidden loader",
                !inlineDump.contains("AegisHiddenLoader.vmProgramFromHolder"));

        System.out.printf("%n[item-g] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // --- configuration ------------------------------------------------------

    private static Config config(Path work, String label, Path output,
                                 boolean hiddenClass, boolean vmHidden, boolean vm) throws Exception {
        Path yaml = work.resolve("config-" + label + ".yml");
        Files.writeString(yaml, "profile: HARD\n"
                + "seed: 12345\n"
                + "verbose: false\n"
                + "emitMapping: true\n"
                + "verify:\n"
                + "  enabled: false\n"
                + "  runExternalTools: false\n"
                + "  simulateTamper: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.seed = 12345L;
        cfg.input = work.resolve("fixture/sample.jar");
        cfg.output = output;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.verify.enabled = false;
        if (vm) {
            // Isolate module F: earlier passes otherwise rename/rewrite checkLicense into a
            // shape the conservative lifter refuses, which would make this test vacuous.
            cfg.trimmer.enabled = false;
            cfg.renamer.enabled = false;
            cfg.constants.enabled = false;
            cfg.reflection.enabled = false;
            cfg.controlFlow.enabled = false;
            cfg.integrity.enabled = false;
            cfg.bait.enabled = false;
            cfg.packager.enabled = false;
            cfg.virtualizer.enabled = true;
            cfg.virtualizer.methods.add(VM_OWNER + "#" + VM_METHOD);
            cfg.virtualizer.hiddenClassPayload = vmHidden;
        } else {
            cfg.packager.enabled = true;
            cfg.packager.customClassLoader = true;
            cfg.packager.hiddenClass = hiddenClass;
            cfg.virtualizer.enabled = false;
        }
        return cfg;
    }

    // --- verification helpers ------------------------------------------------

    private record ProcessResult(int exit, String output) {
        boolean ok() {
            return exit == 0;
        }
    }

    private static ProcessResult runJar(Path jar) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("java", "-jar", jar.toString());
        pb.directory(HERE.toFile());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new ProcessResult(process.waitFor(), out);
    }

    private static Set<String> entries(Path jar) throws Exception {
        Set<String> names = new LinkedHashSet<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            var enumeration = file.entries();
            while (enumeration.hasMoreElements()) {
                JarEntry e = enumeration.nextElement();
                if (!e.isDirectory()) names.add(e.getName());
            }
        }
        return names;
    }

    /**
     * Encrypted application payloads, recognised by their content-addressed layout.
     *
     * <p>{@code <root>/<word>/<2 hex>/<38 hex>.class}: the first two path segments are the
     * neutral resource root and the neutral payload directory, the last two are the
     * split content address.</p>
     */
    private static long countPayloads(Set<String> entries) {
        return entries.stream().filter(name -> name.matches("[^/]+/[^/]+/[0-9a-f]{2}/[0-9a-f]{38}\\.class")).count();
    }

    /**
     * Hidden copies of the main class, recognised by their content-addressed layout.
     *
     * <p>{@code <root>/<word>/<40 hex>.class}: one segment less than the ordinary payload,
     * because the hidden directory holds the address unsplit.</p>
     */
    private static long countHiddenCopies(Set<String> entries) {
        return entries.stream().filter(name -> name.matches("[^/]+/[^/]+/[0-9a-f]{40}\\.class")).count();
    }

    /**
     * True when some class in the JAR declares a method with the given name.
     *
     * <p>The protector's class names are neutralized (P13), so a runtime class is
     * recognised by the method it declares instead of by its name. Method names that do
     * not start with {@code aegisj} are not renamed, so {@code invokeHiddenMain}
     * survives the structure hiding.</p>
     *
     * <p>Encrypted payloads are also named {@code *.class}, so the class-file magic is
     * checked before a reader is created - an encrypted payload must not be mistaken for
     * a class file.</p>
     */
    private static boolean declaresMethod(Path jar, String methodName) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            var enumeration = file.entries();
            while (enumeration.hasMoreElements()) {
                JarEntry e = enumeration.nextElement();
                if (e.isDirectory() || !e.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(e)) {
                    bytes = in.readAllBytes();
                }
                if (!isClassFile(bytes)) continue;
                ClassNode node = new ClassNode();
                new ClassReader(bytes).accept(node,
                        ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                for (MethodNode mn : node.methods) {
                    if (mn.name.equals(methodName)) return true;
                }
            }
        }
        return false;
    }

    /** True when the bytes start with the class-file magic {@code 0xCAFEBABE}. */
    private static boolean isClassFile(byte[] bytes) {
        return bytes != null && bytes.length >= 4
                && (bytes[0] & 0xff) == 0xCA && (bytes[1] & 0xff) == 0xFE
                && (bytes[2] & 0xff) == 0xBA && (bytes[3] & 0xff) == 0xBE;
    }

    /** Compile a tiny fixture whose method is inside module F's provably-liftable subset. */
    private static Path vmFixture(Path work) throws Exception {
        Path srcDir = Files.createDirectories(work.resolve("src/sample"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = srcDir.resolve("VmSample.java");
        Files.writeString(source, """
                package sample;
                public final class VmSample {
                    public static int compute(int a, int b) { return (a + b * 7) ^ 42; }
                    public static void main(String[] args) { System.out.println("vm " + compute(3, 4)); }
                }
                """, StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("JDK required for the VM fixture");
        int result = compiler.run(null, null, null, "--release", "21",
                "-d", classesDir.toString(), source.toString());
        if (result != 0) throw new IllegalStateException("VM fixture compilation failed: " + result);

        Path jar = work.resolve("vm-fixture.jar");
        try (OutputStream fileOut = Files.newOutputStream(jar);
             JarOutputStream out = new JarOutputStream(fileOut)) {
            out.putNextEntry(new JarEntry("META-INF/MANIFEST.MF"));
            out.write(("Manifest-Version: 1.0\r\nMain-Class: sample.VmSample\r\n\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
            try (Stream<Path> paths = Files.walk(classesDir)) {
                for (Path cls : paths.filter(Files::isRegularFile)
                        .filter(p -> p.getFileName().toString().endsWith(".class"))
                        .sorted(Comparator.comparing(Path::toString)).toList()) {
                    String name = classesDir.relativize(cls).toString().replace('\\', '/');
                    out.putNextEntry(new JarEntry(name));
                    out.write(Files.readAllBytes(cls));
                    out.closeEntry();
                }
            }
        }
        return jar;
    }

    /** Load the virtualized method in-process and check a known input/output pair. */
    private static boolean checkCompute(Path jar, boolean verbose) throws Exception {
        try (URLClassLoader loader = new URLClassLoader(
                new java.net.URL[]{jar.toUri().toURL()}, null)) {
            Class<?> sample = loader.loadClass("sample.VmSample");
            int value = (int) sample.getMethod(VM_METHOD, int.class, int.class)
                    .invoke(null, 3, 4);
            if (verbose) System.out.println("[item-g] " + jar.getFileName() + ": compute(3,4)=" + value);
            return value == 53; // (3 + 4*7) ^ 42 = 53
        } catch (Throwable t) {
            System.out.println("[item-g] checkCompute failure: " + t);
            return false;
        }
    }

    /** ASM instruction dump of a virtualized method, one instruction per line. */
    private static String dumpMethod(Path jar, String methodName) throws Exception {
        byte[] bytes;
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry("sample/VmSample.class");
            if (entry == null) return "<missing sample/VmSample.class>";
            try (var in = file.getInputStream(entry)) {
                bytes = in.readAllBytes();
            }
        }
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        StringBuilder out = new StringBuilder();
        for (MethodNode mn : node.methods) {
            if (!mn.name.equals(methodName)) continue;
            out.append("METHOD ").append(mn.name).append(mn.desc).append('\n');
            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                int op = insn.getOpcode();
                if (op < 0) continue;
                String name = opcodeName(insn, op);
                out.append("  ").append(name).append('\n');
            }
        }
        return out.toString();
    }

    /** Human-readable opcode name, e.g. {@code NEWARRAY[8]} or a call target. */
    private static String opcodeName(AbstractInsnNode insn, int op) {
        String raw = org.objectweb.asm.util.Printer.OPCODES[op];
        if (insn instanceof IntInsnNode i && op == org.objectweb.asm.Opcodes.NEWARRAY) {
            return "NEWARRAY[" + i.operand + "]";
        }
        if (insn instanceof MethodInsnNode m) {
            return raw + " " + m.owner + "." + m.name + m.desc;
        }
        if (insn instanceof LdcInsnNode l) {
            return raw + " " + l.cst;
        }
        return raw;
    }

    // --- checks -------------------------------------------------------------

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isEmpty()) System.out.println("[item-g] detail: " + detail);
        if (passed) {
            System.out.println("[PASS] " + description);
        } else {
            failures++;
            System.out.println("[FAIL] " + description);
        }
    }
}
