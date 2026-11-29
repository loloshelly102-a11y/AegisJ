package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;

/**
 * Plain-Java proof that the T1 (javaagent class dump) and T2 (CFR decompilation) attacks are
 * harder after the anti-dump patch.
 *
 * <p>(a) obfuscates the fixture with controlFlow.antiDump on and off; (b) runs the protected
 * JAR clean and under a javaagent that sets the marker, asserting different behaviour;
 * (c) dumps classes through that agent and inspects real bytecode with ASM for a flattened
 * dispatcher plus at least three decoy String.equals branches; (d) checks clean results.</p>
 */
public final class AgentDumpDefenseTest {

    private static int checks;
    private static int failures;

    private static final String AGENT_SOURCE = """
            package probe;
            public final class MarkerAgent {
              public static void premain(String args, java.lang.instrument.Instrumentation inst) {
                System.setProperty("aegisj.agent.marker", "1");
                final String dump = args == null ? "" : args;
                inst.addTransformer(new java.lang.instrument.ClassFileTransformer() {
                  public byte[] transform(ClassLoader loader, String className, Class<?> redefining,
                      java.security.ProtectionDomain domain, byte[] bytes) {
                    if (className != null && className.startsWith("sample/") && !dump.isEmpty()) {
                      try {
                        java.nio.file.Path target = java.nio.file.Path.of(dump, className + ".class");
                        java.nio.file.Files.createDirectories(target.getParent());
                        java.nio.file.Files.write(target, bytes);
                      } catch (Throwable ignored) { }
                    }
                    return null;
                  }
                });
              }
            }
            """;

    private AgentDumpDefenseTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-agent-defense-");
        Path fixture = TestFixtures.sampleJar(work.resolve("fixture"));

        Path onJar = work.resolve("protected-on.jar");
        Path offJar = work.resolve("protected-off.jar");
        Config on = config(work, onJar, true);
        Config off = config(work, offJar, false);
        AegisJ.obfuscate(fixture, onJar, on);
        AegisJ.obfuscate(fixture, offJar, off);
        check("antiDump on/off obfuscation completes", Files.size(onJar) > 0 && Files.size(offJar) > 0);

        byte[] onBytes = classBytes(onJar, "sample/Sample.class");
        byte[] offBytes = classBytes(offJar, "sample/Sample.class");
        check("flipping controlFlow.antiDump changes sample/Sample bytecode",
                onBytes != null && offBytes != null && !Arrays.equals(onBytes, offBytes));

        // --- (b) clean run vs instrumented run -----------------------------
        Run clean = run("java", "-jar", onJar.toString());
        check("clean run exits successfully", clean.exit == 0, clean.output);
        check("clean run prints the real secret and handshake",
                clean.output.contains(TestFixtures.SECRET_LITERAL)
                        && clean.output.contains("reflective-payload"), clean.output);

        Path dumpDir = Files.createDirectories(work.resolve("dump"));
        Path agentJar = buildAgentJar(work.resolve("agent"));
        Run instrumented = run("java", "-javaagent:" + agentJar + "=" + dumpDir,
                "-jar", onJar.toString());
        check("instrumented run exits successfully", instrumented.exit == 0, instrumented.output);
        check("instrumented run poisons the result (no real secret)",
                instrumented.output.contains("AEGISJ-ANTIDUMP-POISON")
                        && !instrumented.output.contains(TestFixtures.SECRET_LITERAL),
                instrumented.output);

        // --- (c) dumped bytecode structure ---------------------------------
        Path dumped = dumpDir.resolve("sample/Sample.class");
        check("javaagent dumped the real class", Files.isRegularFile(dumped));
        if (Files.isRegularFile(dumped)) {
            ClassNode node = new ClassNode();
            new ClassReader(Files.readAllBytes(dumped)).accept(node,
                    ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            MethodNode license = null;
            for (MethodNode m : node.methods) {
                if ("(Ljava/lang/String;)Z".equals(m.desc)) { license = m; break; }
            }
            check("dumped license method found", license != null);
            if (license != null) {
                int switches = 0;
                int equalsBranches = 0;
                int decoyConstants = 0;
                for (AbstractInsnNode insn : license.instructions) {
                    if (insn instanceof LookupSwitchInsnNode) switches++;
                    if (insn instanceof MethodInsnNode m
                            && "equals".equals(m.name)
                            && "java/lang/String".equals(m.owner)) equalsBranches++;
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                            && s.startsWith("AEGISJ-LICENSE-OK")) decoyConstants++;
                }
                check("real method has a flattened dispatcher (LOOKUPSWITCH)", switches >= 1,
                        "switches=" + switches);
                check("real method has >=3 decoy String.equals branches", equalsBranches >= 3,
                        "equalsBranches=" + equalsBranches);
                check("decoy comparison constants are present", decoyConstants >= 3,
                        "decoyConstants=" + decoyConstants);
            }
        }

        // --- (d) clean behaviour is still correct --------------------------
        cleanBehaviour(onJar);

        System.out.printf("%n[aegisj-agent-defense] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private static Config config(Path work, Path output, boolean antiDump) {
        Config cfg = new Config();
        cfg.profile = Profile.HARD;
        cfg.seed = 12345L;
        cfg.verbose = false;
        cfg.input = work.resolve("fixture/sample.jar");
        cfg.output = output;
        cfg.mappingFile = work.resolve("mapping-" + antiDump + ".txt");
        cfg.canaryFile = work.resolve("canary-" + antiDump + ".txt");
        cfg.controlFlow.antiDump = antiDump;
        // Keep the proof focused on T1/T2: the caller-checked polymorphic decryptor layer is
        // exercised by its own tests. Plain decryptors let this test assert the actual
        // license/handshake results instead of a runtime guard's poison token.
        cfg.constants.polymorphicDecryptors = false;
        cfg.constants.callerCheck = false;
        cfg.constants.callerDerivedKey = false;
        // hideBuildSeed is a newer, optional hardening layer; disable it reflectively so this
        // proof keeps compiling against older Config revisions too.
        try {
            java.lang.reflect.Field f = Config.Constants.class.getField("hideBuildSeed");
            f.setBoolean(cfg.constants, false);
        } catch (Throwable ignored) {
            // absent in older revisions — nothing to disable
        }
        cfg.verify.enabled = false;
        return cfg.applyProfile();
    }

    /** Compiles a tiny premain agent and packages it with a valid Premain-Class manifest. */
    private static Path buildAgentJar(Path base) throws Exception {
        Path srcDir = Files.createDirectories(base.resolve("src/probe"));
        Path classes = Files.createDirectories(base.resolve("classes"));
        Path jar = base.resolve("marker-agent.jar");
        Path source = srcDir.resolve("MarkerAgent.java");
        Files.writeString(source, AGENT_SOURCE, StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("JDK required to compile the test agent");
        int result = compiler.run(null, null, null, "--release", "21",
                "-d", classes.toString(), source.toString());
        if (result != 0) throw new IllegalStateException("agent compilation failed: " + result);
        try (OutputStream out = Files.newOutputStream(jar);
             JarOutputStream jout = new JarOutputStream(out)) {
            jout.putNextEntry(new JarEntry("META-INF/MANIFEST.MF"));
            jout.write(("Manifest-Version: 1.0\r\nPremain-Class: probe.MarkerAgent\r\n\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            jout.closeEntry();
            try (Stream<Path> paths = Files.walk(classes)) {
                for (Path p : paths.filter(Files::isRegularFile).sorted().toList()) {
                    String name = classes.relativize(p).toString().replace('\\', '/');
                    jout.putNextEntry(new JarEntry(name));
                    jout.write(Files.readAllBytes(p));
                    jout.closeEntry();
                }
            }
        }
        return jar;
    }

    private static byte[] classBytes(Path jar, String entryName) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(entryName);
            if (entry == null) {
                // The class may have been renamed; fall back to the single sample class.
                Enumeration<JarEntry> all = file.entries();
                while (all.hasMoreElements()) {
                    JarEntry e = all.nextElement();
                    if (!e.isDirectory() && e.getName().endsWith(".class")
                            && e.getName().contains("Sample")) {
                        try (var in = file.getInputStream(e)) { return in.readAllBytes(); }
                    }
                }
                return null;
            }
            try (var in = file.getInputStream(entry)) { return in.readAllBytes(); }
        }
    }

    private static void cleanBehaviour(Path jar) {
        try (java.net.URLClassLoader loader = new java.net.URLClassLoader(
                new java.net.URL[]{jar.toUri().toURL()}, null)) {
            Class<?> sample = loader.loadClass("sample.Sample");
            boolean good = (boolean) sample.getMethod(TestFixtures.LICENSE_METHOD, String.class)
                    .invoke(null, "AEGISJ-LICENSE-OK");
            boolean bad = (boolean) sample.getMethod(TestFixtures.LICENSE_METHOD, String.class)
                    .invoke(null, "WRONG-KEY");
            check("clean checkLicense accepts the valid key", good);
            check("clean checkLicense rejects the wrong key", !bad);
            String handshake = (String) sample.getMethod(TestFixtures.REFLECTIVE_METHOD).invoke(null);
            check("clean handshake is not poisoned", "reflective-payload".equals(handshake), handshake);
        } catch (Throwable t) {
            fail("clean in-process behaviour", t);
        }
    }

    private record Run(int exit, String output) {
    }

    private static Run run(String... command) {
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            return new Run(p.waitFor(), output);
        } catch (Throwable t) {
            fail("process " + String.join(" ", command), t);
            return new Run(-1, "");
        }
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (passed) {
            System.out.println("[PASS] " + description);
        } else {
            failures++;
            System.out.println("[FAIL] " + description);
            if (detail != null && !detail.isBlank()) {
                System.out.println("       detail: " + detail.trim().replace('\n', '|'));
            }
        }
    }

    private static void fail(String description, Throwable t) {
        checks++;
        failures++;
        System.out.println("[FAIL] " + description + " -> " + t);
        StackTraceElement[] trace = t.getStackTrace();
        for (int i = 0; i < Math.min(4, trace.length); i++) {
            System.out.println("       at " + trace[i]);
        }
    }
}
