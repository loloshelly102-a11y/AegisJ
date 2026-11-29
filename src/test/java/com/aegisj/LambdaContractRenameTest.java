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
 * Regression proof for the invokedynamic call sites of lambdas and method references.
 *
 * <p>A lambda or a method reference is an {@code invokedynamic} whose
 * <em>call-site name is the name of the functional interface's single abstract
 * method</em>. {@code LambdaMetafactory} uses that name to generate the class that
 * implements the interface. If the renamer rewrites the call-site name, the generated
 * class no longer implements the interface method and the JVM reports
 * {@code java.lang.AbstractMethodError} as soon as the lambda is invoked.</p>
 *
 * <p>The renamer rewrote the call-site name with its <em>global</em> name map, so any
 * unrelated method in the JAR with the same simple name decided the new spelling. A
 * third-party sample application declared {@code apply} and {@code run} of its own, and
 * every {@code Integer::sum} and {@code Sound::drainLoop} in the program broke with
 * {@code AbstractMethodError: ... does not define or inherit an implementation of the
 * resolved method 'abstract void run()' of interface java.lang.Runnable}.</p>
 *
 * <p>The suite covers the three shapes that matter:</p>
 * <ul>
 *   <li>an <b>external</b> functional interface ({@code Runnable},
 *       {@code BiFunction}) whose SAM name also exists as an unrelated method inside the
 *       JAR - the call-site name must not be rewritten;</li>
 *   <li>an <b>internal</b> functional interface used by a lambda and by a method
 *       reference - its SAM keeps its name, and the interface itself is renamed
 *       consistently in the {@code MethodType} of the bootstrap arguments;</li>
 *   <li>a method reference to a JAR method whose name collides with an external SAM
 *       name.</li>
 * </ul>
 */
public final class LambdaContractRenameTest {

    private static int checks;
    private static int failures;

    private LambdaContractRenameTest() {
    }

    private static final String SOURCE = """
            package sample;

            interface Greeter {
                String greet(String name);
            }

            public final class Worker implements Greeter {

                @Override
                public String greet(String name) {
                    return "greet:" + name;
                }

                /** A method whose name collides with an external SAM name. */
                public static int apply(int left, int right) {
                    return left + right;
                }

                /** A method whose name collides with an external SAM name. */
                public static int run(int value) {
                    return value + 1;
                }

                /** A static method used as a method reference to the internal interface. */
                public static String shout(String name) {
                    return "greet:" + name;
                }

                public static void main(String[] args) throws Exception {
                    Greeter lambda = name -> "lambda:" + name;
                    System.out.println(lambda.greet("a"));

                    Greeter reference = Worker::shout;
                    System.out.println(reference.greet("b"));

                    java.util.function.BiFunction<Integer, Integer, Integer> sum =
                            Worker::apply;
                    System.out.println(sum.apply(2, 3));

                    java.util.function.IntUnaryOperator next = Worker::run;
                    System.out.println(next.applyAsInt(41));

                    Runnable task = () -> System.out.println("task");
                    task.run();

                    System.out.println("done");
                }
            }
            """;

    private static final String[] EXPECTED = {
            "lambda:a", "greet:b", "5", "42", "task", "done"
    };

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-lambdas-");
        Path input = fixtureJar(work);
        System.out.println("[lambda] fixture = " + input);

        Path jar = work.resolve("protected.jar");
        Path mapping = work.resolve("mapping.txt");
        AegisException failure = build(work, input, jar, mapping);
        check("the build succeeds", failure == null,
                failure == null ? "" : describe(failure));

        if (failure == null) {
            // ---- (1) the internal functional interface keeps its SAM name ---
            check("the internal functional interface keeps its SAM name",
                    declares(jar, "greet", "(Ljava/lang/String;)Ljava/lang/String;"), "");

            // ---- (2) the artifact still runs ---------------------------------
            String output = run(jar, mapping);
            for (String expected : EXPECTED) {
                check("the protected artifact prints " + expected,
                        output.contains(expected), "output=" + output);
            }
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
        System.out.println("[lambda] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[lambda] FAIL");
            System.exit(1);
        }
        System.out.println("[lambda] PASS");
    }
}
