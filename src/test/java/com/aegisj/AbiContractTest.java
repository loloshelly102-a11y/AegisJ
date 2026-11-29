package com.aegisj;

import com.aegisj.analysis.AbiGuards;
import com.aegisj.analysis.AnalysisResult;
import com.aegisj.analysis.ReflectionScanner;
import com.aegisj.analysis.ServiceProviderAbi;
import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.ingest.JarIngestor;
import com.aegisj.ingest.Workspace;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Proof for the ABI contract guards (P49–P54).
 *
 * <p>Each contract is asserted twice: once structurally, on the analysis result that the
 * scanner publishes, and once at run time, on the artifact that the obfuscator writes. The
 * runtime half is the one that matters — a guard that is computed but never consulted
 * still passes the structural half.</p>
 *
 * <ol>
 *   <li><strong>P49 — reflected method names.</strong> A method that the application resolves
 *       through {@code Class.getDeclaredMethod("name", …)} must keep its spelling.</li>
 *   <li><strong>P50 — shape-sensitive classes.</strong> A class that enumerates its own
 *       declared members must keep the <em>order</em> of those members, because
 *       {@code renamer.reorderMembers} is part of the FORTRESS profile.</li>
 *   <li><strong>P51 — serialization ABI.</strong> A stream written by the plaintext build
 *       must still be readable by the protected build. That only holds when the default
 *       serialised form keeps its field names and the magic methods keep their names.</li>
 *   <li><strong>P52 — service-provider ABI.</strong> {@code ServiceLoader} must find the
 *       provider in the protected artifact, which requires the declaration file name and
 *       the provider line to follow the class rename.</li>
 *   <li><strong>P53 — bridge family.</strong> A covariant override keeps a working bridge,
 *       which is only possible when the bridge and its target share one name.</li>
 *   <li><strong>P54 — varargs metadata.</strong> {@code ACC_VARARGS} must still agree with
 *       the descriptor, and reflection must still report the method as variable arity.</li>
 * </ol>
 */
public final class AbiContractTest {

    private static int checks;
    private static int failures;

    // -----------------------------------------------------------------
    // P49 / P50
    // -----------------------------------------------------------------

    private static final String PROBE_SOURCE = """
            package reflect;

            import java.lang.reflect.Field;
            import java.lang.reflect.Method;
            import java.lang.reflect.Modifier;

            public final class Probe {
                /** Distinctive values so the declaration order is observable. */
                public static int alpha = 0x5EED0001;
                public static int beta = 0x5EED0002;

                /** Resolved by name at run time, so the spelling must survive. */
                public static int target() {
                    return 41;
                }

                /** Enumerates the declared shape, so the member order must survive. */
                public static String shape() {
                    Field[] fields = Probe.class.getDeclaredFields();
                    StringBuilder sb = new StringBuilder();
                    for (Field f : fields) {
                        if (f.getType() != int.class) continue;
                        if (!Modifier.isStatic(f.getModifiers())) continue;
                        try {
                            sb.append(f.getInt(null)).append(';');
                        } catch (Throwable ignored) {
                            sb.append("?;");
                        }
                    }
                    return sb.toString();
                }

                public static String reflected() {
                    try {
                        Method m = Probe.class.getDeclaredMethod("target");
                        return String.valueOf(m.invoke(null));
                    } catch (Throwable t) {
                        return "MISSING:" + t.getClass().getSimpleName();
                    }
                }

                public static void main(String[] args) {
                    System.out.println("target=" + reflected());
                    System.out.println("shape=" + shape());
                }
            }
            """;

    // -----------------------------------------------------------------
    // P51 — serialization
    // -----------------------------------------------------------------

    private static final String PAYLOAD_SOURCE = """
            package ser;

            import java.io.IOException;
            import java.io.ObjectInputStream;
            import java.io.ObjectOutputStream;
            import java.io.Serializable;
            import java.nio.file.Files;
            import java.nio.file.Path;

            public class PayloadMain implements Serializable {
                private static final long serialVersionUID = 0x51E7A1L;

                /** The field NAME is part of the default serialised form. */
                public int amount = 7;
                public String label = "plain";

                /** A magic method: ObjectStreamClass looks it up by name and descriptor. */
                private void writeObject(ObjectOutputStream out) throws IOException {
                    out.defaultWriteObject();
                    out.writeInt(0xBEEF);
                }

                /** A magic method: runs only when the spelling and descriptor survive. */
                private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
                    in.defaultReadObject();
                    int marker = in.readInt();
                    if (marker != 0xBEEF) throw new IOException("bad marker " + marker);
                    this.label = "decoded:" + marker;
                }

                public static void main(String[] args) throws Exception {
                    Path file = Path.of(args[0]);
                    if (args.length > 1 && "write".equals(args[1])) {
                        PayloadMain value = new PayloadMain();
                        try (ObjectOutputStream out = new ObjectOutputStream(Files.newOutputStream(file))) {
                            out.writeObject(value);
                        }
                        System.out.println("wrote amount=" + value.amount + " label=" + value.label);
                        return;
                    }
                    try (ObjectInputStream in = new ObjectInputStream(Files.newInputStream(file))) {
                        PayloadMain value = (PayloadMain) in.readObject();
                        System.out.println("read amount=" + value.amount + " label=" + value.label);
                    }
                }
            }
            """;

    // -----------------------------------------------------------------
    // P52 — service provider
    // -----------------------------------------------------------------

    private static final String PLUGIN_SOURCE = """
            package svc;

            public interface Plugin {
                String describe();
            }
            """;

    private static final String PLUGIN_IMPL_SOURCE = """
            package svc;

            public final class PluginImpl implements Plugin {
                public PluginImpl() {
                }

                @Override
                public String describe() {
                    return "plugin-impl";
                }
            }
            """;

    private static final String LOADER_SOURCE = """
            package svc;

            import java.util.ServiceLoader;

            public final class LoaderMain {
                public static void main(String[] args) {
                    StringBuilder sb = new StringBuilder();
                    for (Plugin plugin : ServiceLoader.load(Plugin.class)) {
                        sb.append(plugin.describe()).append(';');
                    }
                    System.out.println("plugins=" + sb);
                }
            }
            """;

    // -----------------------------------------------------------------
    // P53 — bridge family
    // -----------------------------------------------------------------

    private static final String BASE_SOURCE = """
            package bridge;

            public class BaseMain {
                public Object value() {
                    return "base";
                }

                public static void main(String[] args) {
                    // Declared type is BaseMain, so the erased descriptor is Object and the
                    // call only reaches Sub.value through the synthetic bridge.
                    BaseMain instance = new Sub();
                    System.out.println("viaBase=" + instance.value());
                }
            }
            """;

    private static final String SUB_SOURCE = """
            package bridge;

            public final class Sub extends BaseMain {
                @Override
                public String value() {
                    return "sub";
                }
            }
            """;

    // -----------------------------------------------------------------
    // P54 — varargs
    // -----------------------------------------------------------------

    private static final String VARARGS_SOURCE = """
            package varargs;

            import java.lang.reflect.Method;

            public final class VarargsMain {
                /** Private and static, so the method extraction pass may move it. */
                private static int sum(int... values) {
                    int total = 0;
                    for (int value : values) total += value;
                    return total;
                }

                public static void main(String[] args) throws Exception {
                    Method method = VarargsMain.class.getDeclaredMethod("sum", int[].class);
                    System.out.println("varargs=" + method.isVarArgs() + " total=" + sum(1, 2, 3, 4));
                }
            }
            """;

    private AbiContractTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-abi-");
        Path input = fixtureJar(work);
        System.out.println("[abi] fixture = " + input);

        checkAnalysis(input);

        Path jar = work.resolve("protected.jar");
        Path mapping = work.resolve("mapping.txt");
        AegisException failure = build(work, input, jar, mapping);
        check("the build succeeds", failure == null, failure == null ? "" : describe(failure));
        if (failure != null) {
            summary();
            return;
        }

        checkReflection(input, jar, mapping);
        checkSerialization(work, input, jar, mapping);
        checkServiceLoader(jar, mapping);
        checkBridge(jar, mapping);
        checkVarargs(jar, mapping);
        checkSecondSeed(work, input, mapping);

        summary();
    }

    // -----------------------------------------------------------------
    // structural: the analysis published the contracts
    // -----------------------------------------------------------------

    private static void checkAnalysis(Path input) throws Exception {
        Workspace ws = JarIngestor.ingest(input);
        AnalysisResult result = new AnalysisResult();
        ReflectionScanner.scan(ws, result, null);

        check("P49 the scanner pins the reflected method name",
                AbiGuards.isMethodNamePinned(result, "reflect/Probe", "target"),
                "pins=" + result.reflectedMethodNames);
        check("P49 an unrelated name stays renamable",
                !AbiGuards.isMethodNamePinned(result, "reflect/Probe", "shape"));
        check("P50 the scanner marks the shape-sensitive class",
                AbiGuards.isShapeSensitive(result, "reflect/Probe"),
                "shapeSensitive=" + result.shapeSensitiveClasses);
        check("P50 no unresolvable shape observation was recorded",
                !result.unknownShapeObservation);
        check("P52 the scanner records the service interface",
                ServiceProviderAbi.isServiceInterface(result, "svc/Plugin"),
                "interfaces=" + result.serviceInterfaces);
        check("P52 the scanner records the service provider",
                ServiceProviderAbi.isServiceProvider(result, "svc/PluginImpl"),
                "providers=" + result.serviceProviders);
    }

    // -----------------------------------------------------------------
    // P49 / P50 at run time
    // -----------------------------------------------------------------

    private static void checkReflection(Path input, Path jar, Path mapping) throws Exception {
        // The fixture is listed as an entry point, so its *class name* is frozen by design;
        // the mapped form is used when a build renames it anyway.
        String mainClass = mainClass(mapping, "reflect/Probe");
        check("the protected artifact exposes the entry class",
                jarContainsClass(jar, mainClass), "class=" + mainClass);

        String plain = run(input, "reflect.Probe");
        String prot = run(jar, mainClass);
        System.out.println("[abi] unprotected: " + plain);
        System.out.println("[abi] protected:   " + prot);

        check("the protected artifact runs", prot != null && !prot.isBlank());
        check("P49 reflection resolves the method by its original name",
                prot != null && prot.contains("target=41"), "output=" + prot);
        check("P50 the declared field order is preserved",
                orderPreserved(prot), "output=" + prot);
    }

    // -----------------------------------------------------------------
    // P51 at run time: a plaintext stream read by the protected build
    // -----------------------------------------------------------------

    private static void checkSerialization(Path work, Path input, Path jar, Path mapping)
            throws Exception {
        Path stream = work.resolve("payload.bin");
        Files.deleteIfExists(stream);
        String written = run(input, "ser.PayloadMain", stream.toString(), "write");
        System.out.println("[abi] P51 plaintext write: " + written);
        check("P51 the plaintext build writes a stream",
                written != null && written.contains("amount=7"), "output=" + written);

        String mainClass = mainClass(mapping, "ser/PayloadMain");
        String read = run(jar, mainClass, stream.toString());
        System.out.println("[abi] P51 protected read:  " + read);
        check("P51 the protected build reads the plaintext stream", read != null
                && read.contains("amount=7") && read.contains("label=decoded:48879"),
                "output=" + read);
    }

    // -----------------------------------------------------------------
    // P52 at run time
    // -----------------------------------------------------------------

    private static void checkServiceLoader(Path jar, Path mapping) throws Exception {
        String mainClass = mainClass(mapping, "svc/LoaderMain");
        String out = run(jar, mainClass);
        System.out.println("[abi] P52 ServiceLoader: " + out);
        check("P52 ServiceLoader finds the provider in the protected artifact",
                out != null && out.contains("plugins=plugin-impl;"), "output=" + out);
    }

    // -----------------------------------------------------------------
    // P53 at run time
    // -----------------------------------------------------------------

    private static void checkBridge(Path jar, Path mapping) throws Exception {
        String mainClass = mainClass(mapping, "bridge/BaseMain");
        String out = run(jar, mainClass);
        System.out.println("[abi] P53 bridge: " + out);
        check("P53 a covariant override still dispatches through the bridge",
                out != null && out.contains("viaBase=sub"), "output=" + out);
    }

    // -----------------------------------------------------------------
    // P54 at run time
    // -----------------------------------------------------------------

    private static void checkVarargs(Path jar, Path mapping) throws Exception {
        String mainClass = mainClass(mapping, "varargs/VarargsMain");
        String out = run(jar, mainClass);
        System.out.println("[abi] P54 varargs: " + out);
        check("P54 a variable-arity method still reports isVarArgs()",
                out != null && out.contains("varargs=true"), "output=" + out);
        check("P54 a variable-arity method still accepts a variable number of arguments",
                out != null && out.contains("total=10"), "output=" + out);
    }

    // -----------------------------------------------------------------
    // P50 control: a second seed must not change the order
    // -----------------------------------------------------------------

    private static void checkSecondSeed(Path work, Path input, Path mapping)
            throws Exception {
        String prot = run(work.resolve("protected.jar"), mainClass(mapping, "reflect/Probe"));
        Path jar2 = work.resolve("protected-2.jar");
        Path mapping2 = work.resolve("mapping-2.txt");
        AegisException second = build(work, input, jar2, mapping2, 0x1234_5678_9ABC_DEF0L);
        check("the second build succeeds", second == null,
                second == null ? "" : describe(second));
        if (second == null) {
            String prot2 = run(jar2, mainClass(mapping2, "reflect/Probe"));
            System.out.println("[abi] protected2:  " + prot2);
            check("P50 a different build seed keeps the same declared order",
                    orderPreserved(prot2) && sameOrder(prot, prot2),
                    "first=" + prot + " second=" + prot2);
        }
    }

    /** True when both runs list the two original fields at the same positions. */
    private static boolean sameOrder(String a, String b) {
        return shapePositions(a).equals(shapePositions(b));
    }

    private static List<Integer> shapePositions(String output) {
        List<Integer> out = new ArrayList<>();
        if (output == null) return out;
        String shape = null;
        for (String line : output.split("\\R")) {
            if (line.startsWith("shape=")) shape = line.substring("shape=".length());
        }
        if (shape == null) return out;
        String[] parts = shape.split(";");
        for (int i = 0; i < parts.length; i++) {
            if ("1592590337".equals(parts[i]) || "1592590338".equals(parts[i])) out.add(i);
        }
        return out;
    }

    /** The fixture declares {@code alpha} before {@code beta}; the protected build must too. */
    private static boolean orderPreserved(String output) {
        if (output == null) return false;
        String shape = null;
        for (String line : output.split("\\R")) {
            if (line.startsWith("shape=")) shape = line.substring("shape=".length());
        }
        if (shape == null) return false;
        int alpha = shape.indexOf("1592590337"); // 0x5EED0001
        int beta = shape.indexOf("1592590338");  // 0x5EED0002
        return alpha >= 0 && beta >= 0 && alpha < beta;
    }

    // -----------------------------------------------------------------
    // build
    // -----------------------------------------------------------------

    private static AegisException build(Path work, Path input, Path jar, Path mapping) {
        return build(work, input, jar, mapping, 0x0A55E7D0F2B7C1931L);
    }

    private static AegisException build(Path work, Path input, Path jar, Path mapping, long seed) {
        Path yaml = work.resolve("config-" + Long.toHexString(seed) + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: " + seed + "\n"
                    + "protectionSeed: " + (seed ^ 0x51ED27055DEECE66L) + "\n"
                    + "verbose: false\n"
                    + "entryPoints:\n"
                    + "  - reflect.Probe\n"
                    + "renamer:\n"
                    + "  reorderMembers: true\n"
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
        cfg.seed = seed;
        cfg.protectionSeed = seed ^ 0x51ED27055DEECE66L;
        cfg.applyProfile();
        cfg.renamer.reorderMembers = true;
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.input = input;
        cfg.output = jar;
        cfg.mappingFile = mapping;
        cfg.canaryFile = work.resolve("canary-" + Long.toHexString(seed) + ".txt");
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

    private record Source(String path, String text) {
    }

    private static Path fixtureJar(Path work) throws IOException {
        Path sourceRoot = Files.createDirectories(work.resolve("src"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path jar = work.resolve("probe.jar");

        List<Source> sources = List.of(
                new Source("reflect/Probe.java", PROBE_SOURCE),
                new Source("ser/PayloadMain.java", PAYLOAD_SOURCE),
                new Source("svc/Plugin.java", PLUGIN_SOURCE),
                new Source("svc/PluginImpl.java", PLUGIN_IMPL_SOURCE),
                new Source("svc/LoaderMain.java", LOADER_SOURCE),
                new Source("bridge/BaseMain.java", BASE_SOURCE),
                new Source("bridge/Sub.java", SUB_SOURCE),
                new Source("varargs/VarargsMain.java", VARARGS_SOURCE));

        List<String> arguments = new ArrayList<>();
        arguments.add("--release");
        arguments.add("17");
        arguments.add("-d");
        arguments.add(classesDir.toString());
        for (Source source : sources) {
            Path file = sourceRoot.resolve(source.path());
            Files.createDirectories(file.getParent());
            Files.writeString(file, source.text(), StandardCharsets.UTF_8);
            arguments.add(file.toString());
        }

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("A JDK (not a JRE) is required: no system Java compiler");
        }
        if (compiler.run(null, null, null, arguments.toArray(new String[0])) != 0) {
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
            // P52: the declaration is part of the application, not of the toolchain.
            out.putNextEntry(new JarEntry("META-INF/services/svc.Plugin"));
            out.write("svc.PluginImpl\n".getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
        return jar;
    }

    // -----------------------------------------------------------------
    // execution
    // -----------------------------------------------------------------

    private static String run(Path jar, String mainClass, String... arguments) {
        if (mainClass == null) return null;
        try {
            List<String> command = new ArrayList<>();
            command.add("java");
            command.add("-cp");
            command.add(jar.toString());
            command.add(mainClass.replace('/', '.'));
            command.addAll(List.of(arguments));
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return out.trim();
        } catch (Exception e) {
            System.out.println("[abi] run failed: " + e);
            return null;
        }
    }

    private static String mainClass(Path mappingFile, String original) throws IOException {
        String mapped = mappedClass(mappingFile, original);
        return mapped == null ? original : mapped;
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

    private static boolean jarContainsClass(Path jar, String internalName) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            return file.getJarEntry(internalName + ".class") != null;
        }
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
            System.out.println("[FAIL] " + what + (detail == null || detail.isEmpty()
                    ? "" : " -- " + detail));
        }
    }

    private static void check(String what, boolean ok) {
        check(what, ok, "");
    }

    private static void summary() {
        System.out.println("[abi] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[abi] FAIL");
            System.exit(1);
        }
        System.out.println("[abi] PASS");
    }
}
