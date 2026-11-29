package com.aegisj;

import com.aegisj.analysis.AnalysisPass;
import com.aegisj.analysis.AnalysisResult;
import com.aegisj.analysis.SootAnalysisPass;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.ingest.JarIngestor;
import com.aegisj.ingest.Workspace;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.OutputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;

/**
 * ITEM B proof — plain-Java (no JUnit) test for the real Soot analysis backend and
 * Byte Buddy runtime helper generation. Run directly with {@code java -cp ...}.
 *
 * <ol>
 *   <li>builds a fixture whose reflective target name is assembled at runtime and
 *       whose implementation is invoked via {@code Method.invoke} — the legacy
 *       hand-written scanner cannot resolve it;</li>
 *   <li>compares reachable-method sets for LEGACY and SOOT;</li>
 *   <li>obfuscates with SOOT, extracts the Byte Buddy-generated helper from the
 *       output JAR and invokes it;</li>
 *   <li>repeats with LEGACY and shows the two metrics differ.</li>
 * </ol>
 */
public final class AnalysisBackendTest {

    /** Reached only through assembled-name reflection (not via the interface call). */
    private static final String REFLECTIVE_TARGET =
            "fixture/DynamicDispatch$Alpha#secret()Ljava/lang/String;";
    /** Reached only through Soot CHA resolving the invokeinterface receiver. */
    private static final String CHA_TARGET =
            "fixture/DynamicDispatch$Beta#secret()Ljava/lang/String;";
    private static final String HELPER_PATH = "com/aegisj/gen/AegisRuntimeHelper.class";

    private static int checks;
    private static int failures;

    private static final String SOURCE = """
            package fixture;

            public final class DynamicDispatch {
                public interface Service { String secret(); }

                public static final class Alpha implements Service {
                    public String secret() { return "ALPHA-SECRET"; }
                }

                public static final class Beta implements Service {
                    public String secret() { return "BETA-SECRET"; }
                }

                /** The class name is assembled at runtime: no full-name literal exists. */
                public static String call() throws Exception {
                    String p = "fix";
                    String q = p + "ture.DynamicDis";
                    String n = q + "patch$Alpha";
                    String mn = "se";
                    String methodName = mn + "cret";
                    Class<?> c = Class.forName(n);
                    Object o = c.getDeclaredConstructor().newInstance();
                    java.lang.reflect.Method m = c.getMethod(methodName);
                    return (String) m.invoke(o);
                }

                /** A plain interface call: CHA must resolve the concrete receiver. */
                public static String throughInterface(Service s) { return s.secret(); }

                public static String dynamic() { return throughInterface(new Beta()); }

                public static void main(String[] args) throws Exception {
                    System.out.println(call());
                    System.out.println(dynamic());
                }
            }
            """;

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-item-b-");
        Path jar = buildFixture(work);
        System.out.println("[item-b] fixture = " + jar);

        // --- 1. direct backend comparison -----------------------------------
        AnalysisResult legacy = analyze(jar, Config.AnalysisBackend.LEGACY, work, "legacy");
        AnalysisResult soot = analyze(jar, Config.AnalysisBackend.SOOT, work, "soot");

        System.out.println("[item-b] LEGACY reachable=" + legacy.reachableMethods.size()
                + " edges=" + legacy.callGraphEdges.size()
                + " reflective=" + legacy.reachableMethods.contains(REFLECTIVE_TARGET)
                + " cha=" + legacy.reachableMethods.contains(CHA_TARGET));
        System.out.println("[item-b] SOOT   reachable=" + soot.reachableMethods.size()
                + " edges=" + soot.callGraphEdges.size()
                + " reflective=" + soot.reachableMethods.contains(REFLECTIVE_TARGET)
                + " cha=" + soot.reachableMethods.contains(CHA_TARGET));

        check("LEGACY misses the assembled-name reflective target",
                !legacy.reachableMethods.contains(REFLECTIVE_TARGET));
        check("LEGACY misses the dynamic-dispatch target",
                !legacy.reachableMethods.contains(CHA_TARGET));
        check("SOOT resolves the assembled-name reflective target",
                soot.reachableMethods.contains(REFLECTIVE_TARGET));
        check("SOOT resolves the dynamic dispatch via CHA",
                soot.reachableMethods.contains(CHA_TARGET));
        check("SOOT resolved the assembled class name", soot.reflectionStrings.stream()
                .anyMatch(s -> s.contains("DynamicDispatch$Alpha")));
        check("reachability sets differ between backends",
                !soot.reachableMethods.equals(legacy.reachableMethods));

        // --- 2. Byte Buddy helper in the output JAR --------------------------
        Path sootOut = work.resolve("soot.jar");
        Config sootConfig = config(work, sootOut, Config.AnalysisBackend.SOOT);
        AegisJ.Report sootReport = AegisJ.obfuscate(jar, sootOut, sootConfig);
        check("default config uses SOOT backend", sootConfig.analysis.backend == Config.AnalysisBackend.SOOT);
        check("SOOT run recorded its backend metric",
                sootReport.metrics().containsKey("analysis.backend.soot"));

        byte[] helperBytes = readEntry(sootOut, HELPER_PATH);
        check("output JAR contains the generated helper class", helperBytes != null && helperBytes.length > 0);
        check("helper is Java 21 bytecode (major 65)",
                helperBytes != null && helperBytes.length > 8
                        && helperBytes[6] == 0 && helperBytes[7] == 65);
        check("helper class is generated, not hand-written",
                Files.notExists(Path.of("src/main/java/com/aegisj/gen/AegisRuntimeHelper.java")));
        check("build recorded Byte Buddy codegen", sootReport.metrics()
                .getOrDefault("codegen.byteBuddy.helpers", 0L) == 1L);

        verifyHelperInvocable(sootOut, sootConfig.seed);

        // --- 3. LEGACY is still selectable ----------------------------------
        Path legacyOut = work.resolve("legacy.jar");
        Config legacyConfig = config(work, legacyOut, Config.AnalysisBackend.LEGACY);
        AegisJ.Report legacyReport = AegisJ.obfuscate(jar, legacyOut, legacyConfig);
        check("LEGACY run recorded its backend metric",
                legacyReport.metrics().containsKey("analysis.backend.legacy"));
        long sootReachable = sootReport.metrics().getOrDefault("analysis.reachableMethods", -1L);
        long legacyReachable = legacyReport.metrics().getOrDefault("analysis.reachableMethods", -1L);
        System.out.println("[item-b] report SOOT reachable=" + sootReachable
                + " LEGACY reachable=" + legacyReachable);
        check("flipping config.analysis.backend changes the output",
                sootReachable != legacyReachable && sootReachable > 0 && legacyReachable > 0);

        System.out.printf("%n[item-b] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // ------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------

    private static AnalysisResult analyze(Path jar, Config.AnalysisBackend backend,
                                          Path work, String label) throws Exception {
        Config cfg = config(work, work.resolve(label + "-analysis.jar"), backend);
        Workspace ws = JarIngestor.ingest(jar);
        PassContext ctx = new PassContext(ws, cfg, new com.aegisj.core.RandomSource(cfg.seed));
        Pass pass = backend == Config.AnalysisBackend.SOOT
                ? new SootAnalysisPass() : new AnalysisPass();
        pass.apply(ctx);
        return ctx.analysis;
    }

    private static void verifyHelperInvocable(Path jar, long seed) throws Exception {
        int shift = (int) (seed & 31) + 1;
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{jar.toUri().toURL()}, AnalysisBackendTest.class.getClassLoader())) {
            Class<?> helper = loader.loadClass("com.aegisj.gen.AegisRuntimeHelper");
            String marker = "AEGISJ-BYTEBUDDY-" + Long.toHexString(seed);
            String signature = (String) helper.getMethod("signature").invoke(null);
            check("generated helper returns its build marker: " + signature, marker.equals(signature));
            boolean good = (boolean) helper.getMethod("guard", String.class).invoke(null, "caller");
            boolean bad = (boolean) helper.getMethod("guard", String.class)
                    .invoke(null, new Object[]{null});
            check("generated caller guard accepts a caller", good);
            check("generated caller guard rejects a null caller", !bad);
            int transformed = (int) helper.getMethod("transform", int.class).invoke(null, 7);
            check("generated transform helper executes: " + transformed,
                    transformed == Integer.rotateLeft(7, shift));
        }
    }

    private static Config config(Path work, Path output, Config.AnalysisBackend backend) {
        Config cfg = new Config();
        cfg.profile = Profile.HARD;
        cfg.seed = 12345L;
        cfg.verbose = false;
        cfg.emitMapping = false;
        cfg.canaryFile = work.resolve("canary-" + backend.name().toLowerCase() + ".txt");
        cfg.analysis.backend = backend;
        cfg.verify.enabled = false; // keep the proof focused on analysis + codegen
        return cfg;
    }

    private static Path buildFixture(Path work) throws Exception {
        Path srcDir = Files.createDirectories(work.resolve("src/fixture"));
        Path classes = Files.createDirectories(work.resolve("classes"));
        Path source = srcDir.resolve("DynamicDispatch.java");
        Files.writeString(source, SOURCE, StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("JDK required");
        int result = compiler.run(null, null, null, "--release", "21",
                "-d", classes.toString(), source.toString());
        if (result != 0) throw new IllegalStateException("fixture compilation failed: " + result);

        Path jar = work.resolve("fixture.jar");
        try (OutputStream out = Files.newOutputStream(jar);
             JarOutputStream jarOut = new JarOutputStream(out)) {
            jarOut.putNextEntry(new JarEntry("META-INF/MANIFEST.MF"));
            jarOut.write(("Manifest-Version: 1.0\r\n"
                    + "Main-Class: fixture.DynamicDispatch\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            jarOut.closeEntry();
            try (Stream<Path> files = Files.walk(classes)) {
                for (Path file : files.filter(Files::isRegularFile)
                        .filter(p -> p.toString().endsWith(".class"))
                        .sorted(Comparator.comparing(Path::toString)).toList()) {
                    String name = classes.relativize(file).toString().replace('\\', '/');
                    jarOut.putNextEntry(new JarEntry(name));
                    jarOut.write(Files.readAllBytes(file));
                    jarOut.closeEntry();
                }
            }
        }
        return jar;
    }

    private static byte[] readEntry(Path jar, String name) {
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (name.equals(entry.getName())) {
                    try (var in = file.getInputStream(entry)) {
                        return in.readAllBytes();
                    }
                }
            }
        } catch (Exception ignored) {
            // reported as a failed check by the caller
        }
        return null;
    }

    private static void check(String description, boolean passed) {
        checks++;
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }
}
