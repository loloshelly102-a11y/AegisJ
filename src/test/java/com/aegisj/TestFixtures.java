package com.aegisj;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;

/**
 * Builds a tiny, self-contained Java fixture JAR for the plain-Java self-test.
 *
 * <p>No test framework is involved: the fixture is written as source, compiled with the
 * system {@link JavaCompiler} and packaged with {@link JarOutputStream}. The source is
 * deliberately rich enough to exercise strings, int/long constants, a boolean license
 * check, a reflectively invoked method and an executable {@code main}.</p>
 */
public final class TestFixtures {

    /** Plain string literal that the constant encryptor must remove from the output. */
    public static final String SECRET_LITERAL = "AEGISJ_SECRET_LITERAL_7f3a91";

    /** Method named in {@code virtualizer.methods} for the FORTRESS run. */
    public static final String LICENSE_METHOD = "checkLicense";

    /** Method invoked reflectively from the fixture's {@code main}. */
    public static final String REFLECTIVE_METHOD = "secretHandshake";

    /** Internal owner name used by both the fixture and the virtualizer method list. */
    public static final String OWNER = "sample/Sample";

    private static final String SOURCE = """
            package sample;

            /** Minimal sample that exercises the obfuscator's main transformation layers. */
            public final class Sample {
                public static final int MAGIC = 4242;
                public static final long BIG = 1234567890123L;
                private static final String EXPECTED = "AEGISJ-LICENSE-OK";

                public static boolean checkLicense(String key) {
                    int adjusted = MAGIC + 7;
                    long mixed = BIG ^ 0x5DEECE66DL;
                    return key != null && key.equals(EXPECTED) && adjusted == 4249 && mixed != 0L;
                }

                public static String secretHandshake() {
                    return "reflective-payload";
                }

                public static void main(String[] args) throws Exception {
                    String greetings = "hello %s";
                    String viaReflection = (String) Sample.class
                            .getDeclaredMethod("secretHandshake")
                            .invoke(null);
                    System.out.println(String.format(greetings, "LITERAL_PLACEHOLDER")
                            + " " + viaReflection);
                }
            }
            """.replace("LITERAL_PLACEHOLDER", SECRET_LITERAL);

    private TestFixtures() {
    }

    /**
     * Writes, compiles and packages the fixture JAR into a fresh temp directory.
     *
     * @return path to the generated {@code .jar}
     * @throws IOException           if the source cannot be written or the JAR cannot be created
     * @throws IllegalStateException if no system Java compiler is available or compilation fails
     */
    public static Path sampleJar() throws IOException {
        Path work = Files.createTempDirectory("aegisj-fixture-");
        return sampleJar(work);
    }

    /**
     * Same as {@link #sampleJar()} but uses a caller-supplied working directory.
     *
     * @param work directory in which {@code src}, {@code classes} and {@code sample.jar} are created
     * @return path to the generated JAR
     */
    public static Path sampleJar(Path work) throws IOException {
        Path sourceDir = Files.createDirectories(work.resolve("src/sample"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Sample.java");
        Path jar = work.resolve("sample.jar");

        Files.writeString(source, SOURCE, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("A JDK (not a JRE) is required: no system Java compiler");
        }
        int result = compiler.run(null, null, null,
                "--release", "21",
                "-d", classesDir.toString(),
                source.toString());
        if (result != 0) {
            throw new IllegalStateException("Fixture compilation failed with exit code " + result);
        }

        List<Path> classFiles;
        try (Stream<Path> paths = Files.walk(classesDir)) {
            classFiles = paths.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".class"))
                    .sorted(Comparator.comparing(Path::toString))
                    .toList();
        }
        if (classFiles.isEmpty()) {
            throw new IllegalStateException("Fixture compilation produced no class files");
        }

        try (OutputStream fileOut = Files.newOutputStream(jar);
             JarOutputStream out = new JarOutputStream(fileOut)) {
            JarEntry manifest = new JarEntry("META-INF/MANIFEST.MF");
            out.putNextEntry(manifest);
            out.write(("Manifest-Version: 1.0\r\n"
                    + "Main-Class: sample.Sample\r\n"
                    + "\r\n").getBytes(StandardCharsets.UTF_8));
            out.closeEntry();

            for (Path classFile : classFiles) {
                String name = classesDir.relativize(classFile).toString().replace('\\', '/');
                out.putNextEntry(new JarEntry(name));
                out.write(Files.readAllBytes(classFile));
                out.closeEntry();
            }
        }
        return jar;
    }

    /** Convenience for callers that only need the desired virtualizer method name. */
    public static List<String> virtualizerMethods() {
        return new ArrayList<>(List.of(OWNER + "." + LICENSE_METHOD));
    }

    /**
     * The source of the rich fixture: it exercises every shape the decompiler-trap and
     * extraction passes claim to handle.
     */
    public static final String RICH_SOURCE = """
            package sample;

            import java.util.ArrayList;
            import java.util.List;

            /** Rich fixture for the decompiler-trap and extraction tests. */
            public class Rich {
                private static int counter;
                private static final String PREFIX = "rich";

                public Rich() {
                    counter++;
                }

                /** Integer locals, long/float/double comparisons and control flow. */
                public int compute(int seed) {
                    int local = seed + 11;
                    int other = local * 3;
                    long big = (long) local << 32;
                    long compared = big > 123456789L ? 7L : -7L;
                    int sum = (int) compared + other;
                    float low = 1.5f;
                    float high = 2.5f;
                    if (low < high) {
                        sum += 1;
                    }
                    if (low > high) {
                        sum -= 1000;
                    }
                    double dLow = 1.5d;
                    double dHigh = 2.5d;
                    if (dLow < dHigh) {
                        sum += 2;
                    }
                    if (dLow > dHigh) {
                        sum -= 1000;
                    }
                    return sum;
                }

                /** instanceof and String.equals. */
                public boolean check(Object value, String text) {
                    boolean isText = value instanceof String;
                    return isText && text.equals("rich");
                }

                /** A try/catch block. */
                public int guarded(int value) {
                    try {
                        if (value == 42) {
                            throw new IllegalStateException("boom");
                        }
                        return value * 2;
                    } catch (IllegalStateException e) {
                        return -1;
                    }
                }

                /** A constructor call and a nested class. */
                public int nested(int value) {
                    Nested nested = new Nested(value);
                    return nested.doubled();
                }

                /** A private static helper, the extraction candidate. */
                private static int helper(int a, int b) {
                    int result = a + b;
                    result = result * 3;
                    result = result ^ 0x5A;
                    return result;
                }

                /** Calls the private static helper. */
                public int viaHelper(int a, int b) {
                    return helper(a, b);
                }

                /** A nested class. */
                public static class Nested {
                    private final int value;

                    public Nested(int value) {
                        this.value = value;
                    }

                    public int doubled() {
                        return value * 2;
                    }
                }

                /** A generic holder with a generic field. */
                public static class Holder<T> {
                    public List<T> items = new ArrayList<>();
                    public String name = "holder";
                }

                /** An enum; its constants must keep their names. */
                public enum Mode {
                    FAST, SLOW
                }

                /** A record; its components must keep their names. */
                public record Point(int x, int y) {
                }

                public static void main(String[] args) {
                    Rich rich = new Rich();
                    System.out.println(PREFIX + " " + rich.compute(5) + " " + rich.check("x", "rich")
                            + " " + rich.guarded(7) + " " + rich.guarded(42) + " " + rich.nested(4)
                            + " " + rich.viaHelper(2, 3) + " " + Mode.FAST + " " + new Point(1, 2));
                }
            }
            """;

    /** The output the rich fixture prints when it runs unchanged. */
    public static final String RICH_EXPECTED =
            "rich 58 true 14 -1 8 85 FAST Point[x=1, y=2]";

    // ---------------------------------------------------------------------
    // Deployment secret
    //
    // The FORTRESS profile binds the artifact to an out-of-band deployment
    // secret: the build refuses to produce an artifact without it, and the
    // artifact refuses to start without it. A test that builds a FORTRESS
    // artifact therefore has to act like a deployment pipeline: it hands the
    // secret to the build and to the child JVM that launches the artifact.
    // ---------------------------------------------------------------------

    /** The deployment secret the tests bind their artifacts to. */
    public static final String DEPLOYMENT_SECRET = "aegisj-test-deployment-secret-91c4e2";

    /** The system property the runtime reads the deployment secret from. */
    public static final String SECRET_PROPERTY = "aegisj.key";

    /** The environment variable the runtime falls back to. */
    public static final String SECRET_VARIABLE = "AEGISJ_KEY";

    /**
     * Installs the deployment secret in this JVM.
     *
     * <p>The system property wins over the environment variable inside the runtime,
     * so pinning it here makes the build and the child JVM agree regardless of
     * what the surrounding environment happens to contain.</p>
     *
     * @return the previous value of the property, or {@code null}
     */
    public static String installDeploymentSecret() {
        return System.setProperty(SECRET_PROPERTY, DEPLOYMENT_SECRET);
    }

    /** Removes the deployment secret from this JVM again. */
    public static void removeDeploymentSecret() {
        System.clearProperty(SECRET_PROPERTY);
    }

    /**
     * The command line that launches a protected JAR with the deployment secret.
     *
     * <p>The child JVM gets the secret as a system property, so it does not depend
     * on the ambient environment and the environment variable is scrubbed from the
     * child process to keep the test hermetic.</p>
     */
    public static List<String> javaJarCommand(Path jar) {
        List<String> command = new ArrayList<>();
        command.add("java");
        command.add("-D" + SECRET_PROPERTY + "=" + DEPLOYMENT_SECRET);
        command.add("-jar");
        command.add(jar.toString());
        return command;
    }

    /**
     * Runs a protected JAR with the deployment secret and returns its output.
     *
     * @param jar the artifact to launch
     * @return the merged stdout/stderr of the child process
     */
    public static String runProtectedJar(Path jar) {
        try {
            ProcessBuilder pb = new ProcessBuilder(javaJarCommand(jar));
            pb.redirectErrorStream(true);
            pb.environment().remove(SECRET_VARIABLE);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return out;
        } catch (Exception e) {
            return "PROCESS_ERROR: " + e;
        }
    }

    /**
     * Writes, compiles and packages the rich fixture JAR.
     *
     * @param work directory in which the sources, classes and JAR are created
     * @return path to the generated JAR
     */
    public static Path richJar(Path work) throws IOException {
        Path sourceDir = Files.createDirectories(work.resolve("rich-src/sample"));
        Path classesDir = Files.createDirectories(work.resolve("rich-classes"));
        Path source = sourceDir.resolve("Rich.java");
        Path jar = work.resolve("rich.jar");

        Files.writeString(source, RICH_SOURCE, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("A JDK (not a JRE) is required: no system Java compiler");
        }
        int result = compiler.run(null, null, null,
                "--release", "21",
                "-d", classesDir.toString(),
                source.toString());
        if (result != 0) {
            throw new IllegalStateException("Rich fixture compilation failed with exit code " + result);
        }

        List<Path> classFiles;
        try (Stream<Path> paths = Files.walk(classesDir)) {
            classFiles = paths.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".class"))
                    .sorted(Comparator.comparing(Path::toString))
                    .toList();
        }
        if (classFiles.isEmpty()) {
            throw new IllegalStateException("Rich fixture compilation produced no class files");
        }

        try (OutputStream fileOut = Files.newOutputStream(jar);
             JarOutputStream out = new JarOutputStream(fileOut)) {
            JarEntry manifest = new JarEntry("META-INF/MANIFEST.MF");
            out.putNextEntry(manifest);
            out.write(("Manifest-Version: 1.0\r\n"
                    + "Main-Class: sample.Rich\r\n"
                    + "\r\n").getBytes(StandardCharsets.UTF_8));
            out.closeEntry();

            for (Path classFile : classFiles) {
                String name = classesDir.relativize(classFile).toString().replace('\\', '/');
                out.putNextEntry(new JarEntry(name));
                out.write(Files.readAllBytes(classFile));
                out.closeEntry();
            }
        }
        return jar;
    }
}
