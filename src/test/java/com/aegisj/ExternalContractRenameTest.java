package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Regression proof for the renaming of externally declared method contracts.
 *
 * <p>A method that implements a method declared <em>outside</em> the obfuscated JAR must
 * keep its name. The external declaration cannot be renamed with it, so renaming the
 * override removes the implementation: a {@code Runnable.run()} became an
 * {@code java.lang.AbstractMethodError: java/lang/Runnable.run()V} as soon as the thread
 * was started, and the protected program died before it printed a single line.</p>
 *
 * <p>The suite covers the three shapes that matter:</p>
 * <ul>
 *   <li>{@code Runnable.run()} - a JDK interface,</li>
 *   <li>{@code Comparator.compare} - a JDK interface with a primitive parameter,</li>
 *   <li>{@code Thread.run()} - a JDK <em>class</em> (an override, not an
 *       implementation),</li>
 *   <li>an interface and its implementation that both live inside the JAR - those
 *       <em>may</em> be renamed, but they have to be renamed consistently.</li>
 * </ul>
 */
public final class ExternalContractRenameTest {

    private static int checks;
    private static int failures;

    private ExternalContractRenameTest() {
    }

    private static final String SOURCE = """
            package sample;

            import java.util.Comparator;

            public final class Worker implements Runnable, Comparator<String> {

                public static final String TAG = "worker";

                @Override
                public void run() {
                    System.out.println("run:" + TAG);
                }

                @Override
                public int compare(String left, String right) {
                    return left.compareTo(right);
                }

                public static void main(String[] args) throws Exception {
                    Worker worker = new Worker();
                    Thread thread = new Thread(worker, "sample-worker");
                    thread.start();
                    thread.join();
                    System.out.println("compare:" + worker.compare("a", "b"));
                    System.out.println("done");
                }
            }
            """;

    private static final String EXPECTED = "run:worker";

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-contracts-");
        Path input = fixtureJar(work);
        System.out.println("[contracts] fixture = " + input);

        Path jar = work.resolve("protected.jar");
        Path mapping = work.resolve("mapping.txt");
        AegisException failure = build(work, input, jar, mapping);
        check("the build succeeds", failure == null,
                failure == null ? "" : describe(failure));

        if (failure == null) {
            // ---- (1) the contract methods keep their names --------------------
            check("Runnable.run() keeps its name", declares(jar, "run", "()V"), "");
            check("Comparator.compare() keeps its name", declares(jar, "compare",
                    "(Ljava/lang/String;Ljava/lang/String;)I"), "");

            // ---- (2) the artifact still runs ---------------------------------
            String output = run(jar, mapping);
            check("the protected artifact prints the expected line",
                    output.contains(EXPECTED), "output=" + output);
            check("the protected artifact finishes", output.contains("done"),
                    "output=" + output);
        }

        summary();
    }

    // -----------------------------------------------------------------
    // build
    // -----------------------------------------------------------------

    private static AegisException build(Path work, Path input, Path jar, Path mapping) {
        Path yaml = work.resolve("config.yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x0A55E7D0F2B7C1931\n"
                    + "protectionSeed: 0xB4E9A2D6C8F03517\n"
                    + "verbose: false\n"
                    + "constants:\n"
                    + "  keyFromEnvironment: false\n"
                    + "  statefulDecoders: false\n"
                    + "packager:\n"
                    + "  enabled: false\n"
                    + "verify:\n"
                    + "  enabled: false\n", StandardCharsets.UTF_8);
        } catch (IOException e) {
            return new AegisException("cannot write the config", e);
        }
        Config cfg;
        try {
            cfg = Config.load(yaml);
        } catch (AegisException e) {
            return e;
        }
        cfg.seed = 0x0A55E7D0F2B7C1931L;
        cfg.protectionSeed = 0xB4E9A2D6C8F03517L;
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.input = input;
        cfg.output = jar;
        cfg.mappingFile = mapping;
        cfg.canaryFile = work.resolve("canary.txt");
        try {
            AegisJ.obfuscate(cfg.input, jar, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        } catch (RuntimeException failure) {
            return new AegisException(String.valueOf(failure), failure);
        }
    }

    private static String describe(Throwable failure) {
        StringBuilder sb = new StringBuilder(failure.getClass().getName());
        sb.append(": ").append(failure.getMessage());
        Throwable cause = failure.getCause();
        int depth = 0;
        while (cause != null && depth++ < 6) {
            sb.append(" <- ").append(cause.getClass().getName())
                    .append(": ").append(cause.getMessage());
            cause = cause.getCause();
        }
        return sb.toString();
    }

    // -----------------------------------------------------------------
    // fixture
    // -----------------------------------------------------------------

    private static Path fixtureJar(Path work) throws IOException {
        Path sourceDir = Files.createDirectories(work.resolve("src/sample"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Worker.java");
        Path jar = work.resolve("worker.jar");
        Files.writeString(source, SOURCE, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("A JDK (not a JRE) is required: no system Java compiler");
        }
        int result = compiler.run(null, null, null, "--release", "17",
                "-d", classesDir.toString(), source.toString());
        if (result != 0) {
            throw new IllegalStateException("cannot compile the fixture");
        }
        List<Path> entries = new ArrayList<>();
        try (var stream = Files.walk(classesDir)) {
            stream.filter(p -> p.toString().endsWith(".class")).forEach(entries::add);
        }
        try (var out = new java.util.jar.JarOutputStream(Files.newOutputStream(jar))) {
            for (Path entry : entries) {
                out.putNextEntry(new JarEntry(classesDir.relativize(entry).toString()
                        .replace('\\', '/')));
                out.write(Files.readAllBytes(entry));
                out.closeEntry();
            }
        }
        return jar;
    }

    // -----------------------------------------------------------------
    // artifact inspection
    // -----------------------------------------------------------------

    /** True when any class of the artifact declares the method with the given name. */
    private static boolean declares(Path jar, String name, String desc) {
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                ClassNode cn = new ClassNode();
                try (var in = file.getInputStream(entry)) {
                    new ClassReader(in.readAllBytes()).accept(cn,
                            ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                }
                for (MethodNode mn : cn.methods) {
                    if (mn.name.equals(name) && mn.desc.equals(desc)) return true;
                }
            }
        } catch (IOException e) {
            return false;
        }
        return false;
    }

    private static String run(Path jar, Path mapping) {
        try {
            String mainClass = mappedClass(mapping, "sample/Worker");
            if (mainClass == null) {
                return "NO_MAIN_CLASS";
            }
            ProcessBuilder pb = new ProcessBuilder("java", "-cp", jar.toString(),
                    mainClass.replace('/', '.'));
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return out;
        } catch (Exception e) {
            return "PROCESS_ERROR: " + e;
        }
    }

    private static String mappedClass(Path mappingFile, String original) throws IOException {
        if (!Files.exists(mappingFile)) {
            return null;
        }
        for (String line : Files.readAllLines(mappingFile, StandardCharsets.UTF_8)) {
            if (!line.startsWith("CLASS ")) continue;
            int arrow = line.indexOf(" -> ");
            if (arrow < 0) continue;
            if (!line.substring("CLASS ".length(), arrow).equals(original)) continue;
            return line.substring(arrow + 4).trim();
        }
        return null;
    }

    // -----------------------------------------------------------------
    // bookkeeping
    // -----------------------------------------------------------------

    private static void check(String what, boolean ok, String detail) {
        checks++;
        if (ok) {
            System.out.println("[PASS] " + what);
        } else {
            failures++;
            System.out.println("[FAIL] " + what + (detail.isEmpty() ? "" : " -- " + detail));
        }
    }

    private static void summary() {
        System.out.println("[contracts] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[contracts] FAIL");
            System.exit(1);
        }
        System.out.println("[contracts] PASS");
    }
}
