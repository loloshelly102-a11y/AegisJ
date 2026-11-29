package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.JarIngestor;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.IPackager;
import com.aegisj.rt.AegisClassLoader;
import com.aegisj.rt.AegisRuntime;
import com.aegisj.rt.CipherKit;
import com.aegisj.util.Injector;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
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
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;

/** Plain-Java proof that emitted R/B/I flags match the build in both launch modes. */
public final class NativeFlagParityTest {
    private static final String APP_INTERNAL = "nativeflags/NativeFlagSample";
    private static final String APP_BINARY = "nativeflags.NativeFlagSample";
    private static final String VM_INTERNAL = "nativeflags/VmSample";
    private static final String CIPHER_KIT = "com/aegisj/rt/CipherKit";
    private static final String BOOTSTRAP = "com/aegisj/rt/AegisBootstrap";
    private static final String RUNTIME = "com/aegisj/rt/AegisRuntime";
    private static final String SECRET = "native-flag-parity-secret-7f3a91";
    private static final long SEED = 0x51A7E5L;
    private static final long PROTECTION_SEED = 0x123456789ABCDEFL;
    private static final long ROOT_SEED = 987654321L;
    private static final String ROOT_OWNER = "native-flag-root";
    private static final int VM_KEY = 37;
    private static final int VM_RESULT = 42;

    private static int checks;
    private static int failures;

    private NativeFlagParityTest() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0) throw new IllegalArgumentException("scratch directory required");
        Path scratch = Files.createDirectories(Path.of(args[0]).toAbsolutePath());
        if (args.length > 1 && "--native-probe".equals(args[1])) {
            nativeProbe(scratch);
        } else {
            parityMatrix(scratch);
        }
        finish();
    }

    private static void parityMatrix(Path scratch) throws Exception {
        if (!Boolean.getBoolean("aegisj.native.disabled") || AegisRuntime.nativeAvailable()) {
            throw new IllegalStateException(
                    "fallback parity matrix requires -Daegisj.native.disabled=true");
        }
        Files.createDirectories(scratch);
        Path fixture = buildFixture(scratch.resolve("fixture"));
        for (int mask = 0; mask < 8; mask++) {
            Flags flags = new Flags((mask & 1) != 0, (mask & 2) != 0, (mask & 4) != 0);
            runCase(fixture, scratch.resolve(flags.label() + "-unpackaged"), flags, false, false);
            runCase(fixture, scratch.resolve(flags.label() + "-packaged"), flags, true, false);
        }
        repeatedPackaging(fixture, scratch.resolve("idempotence"));
        structureHidingSmoke(fixture, scratch.resolve("structure-hiding"));
    }

    private static void structureHidingSmoke(Path fixture, Path work) throws Exception {
        Files.createDirectories(work);
        Path output = work.resolve("packaged.jar");
        Flags flags = new Flags(false, true, true);
        Config cfg = config(output, flags, true, false);
        cfg.packager.hideStructure = true;
        AegisJ.obfuscate(fixture, output, cfg);

        String expectedRoot = HexFormat.of().formatHex(
                CipherKit.nativeRootForTest(ROOT_SEED, ROOT_OWNER, CipherKit.TIER_STRONG));
        long expectedBootstrap = AegisRuntime.bootstrapSeed(ROOT_SEED);
        boolean expectedNative = AegisRuntime.nativeAvailable();
        ProcessResult process = launch(output, true, false);
        check("default structure-hiding packaged fallback runtime parity",
                runtimeParity(process, flags, expectedRoot, expectedBootstrap, expectedNative),
                process.output().replace('\n', '|'));
    }

    private static void nativeProbe(Path scratch) throws Exception {
        Files.createDirectories(scratch);
        check("build JVM has the native root available", AegisRuntime.nativeAvailable());
        Path fixture = buildFixture(scratch.resolve("fixture"));
        Flags flags = new Flags(false, true, true);
        runCase(fixture, scratch.resolve("native-unpackaged"), flags, false, true);
        runCase(fixture, scratch.resolve("native-packaged"), flags, true, true);
        check("native interpreter changes the opcode domain",
                AegisRuntime.decodeVmOpcode(0x5A, VM_KEY) != (0x5A ^ VM_KEY));
    }

    private static void runCase(Path fixture, Path work, Flags flags, boolean packaged,
                                boolean nativeRuntime) throws Exception {
        Files.createDirectories(work);
        Path output = work.resolve(packaged ? "packaged.jar" : "unpackaged.jar");
        Config cfg = config(output, flags, packaged, nativeRuntime);
        AegisJ.obfuscate(fixture, output, cfg);

        String expectedRoot = HexFormat.of().formatHex(
                CipherKit.nativeRootForTest(ROOT_SEED, ROOT_OWNER, CipherKit.TIER_STRONG));
        long expectedBootstrap = AegisRuntime.bootstrapSeed(ROOT_SEED);
        boolean expectedNative = AegisRuntime.nativeAvailable();
        String label = flags.label() + " " + (packaged ? "packaged" : "unpackaged")
                + (nativeRuntime ? " native" : " fallback");

        ProcessResult process = launch(output, packaged, nativeRuntime);
        check(label + " runtime parity",
                runtimeParity(process, flags, expectedRoot, expectedBootstrap, expectedNative),
                process.output().replace('\n', '|'));

        boolean bytecodeOk = inspectArtifact(output, packaged);
        check(label + " bytecode wiring", bytecodeOk);
    }

    private static boolean runtimeParity(ProcessResult process, Flags flags, String expectedRoot,
                                         long expectedBootstrap, boolean expectedNative) {
        Map<String, String> values = parseOutput(process.output());
        return process.exit() == 0
                && SECRET.equals(values.get("value"))
                && flags.text().equals(values.get("flags"))
                && expectedRoot.equals(values.get("root"))
                && String.valueOf(VM_RESULT).equals(values.get("vm"))
                && String.valueOf(expectedBootstrap).equals(values.get("bootstrap"))
                && String.valueOf(expectedNative).equals(values.get("native"));
    }

    private static boolean inspectArtifact(Path jar, boolean packaged) throws Exception {
        ClassNode cipher = parse(entry(jar, CIPHER_KIT + ".class"));
        ClassNode bootstrap = parse(entry(jar, BOOTSTRAP + ".class"));
        if (cipher == null || bootstrap == null) return false;
        if (countCalls(cipher, CIPHER_KIT, "configureNativeFeatures", "(ZZZ)V") != 1) return false;
        if (countCalls(bootstrap, RUNTIME, "configureNative", "(ZZZ)V") != 0) return false;
        if (countLdc(bootstrap, "aegisj.profile") != 1
                || countLdc(bootstrap, "aegisj.native.requireForFortress") != 1) return false;

        // The payload resource names are content-addressed (P13): they disclose neither the
        // package nor the simple name of the class they carry.
        byte[] appBytes = packaged
                ? AegisClassLoader.decryptToken(entry(jar,
                        AegisClassLoader.payloadResourceName(APP_INTERNAL)),
                        PROTECTION_SEED, "app")
                : entry(jar, APP_INTERNAL + ".class");
        byte[] vmBytes = packaged
                ? AegisClassLoader.decryptToken(entry(jar,
                        AegisClassLoader.payloadResourceName(VM_INTERNAL)),
                        PROTECTION_SEED, "app")
                : entry(jar, VM_INTERNAL + ".class");
        ClassNode app = parse(appBytes);
        ClassNode vm = parse(vmBytes);
        if (app == null || vm == null) return false;
        boolean rawSecret = false;
        for (MethodNode method : app.methods) {
            for (AbstractInsnNode insn : method.instructions) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String value
                        && value.contains(SECRET)) rawSecret = true;
            }
        }
        MethodNode compute = null;
        for (MethodNode method : vm.methods) {
            if ("compute".equals(method.name)) compute = method;
        }
        return !rawSecret
                && countCalls(app, RUNTIME, "s", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;") > 0
                && compute != null
                && countCalls(compute, "com/aegisj/rt/AegisVM", "run",
                        "([B[Ljava/lang/Object;)Ljava/lang/Object;") == 1;
    }

    private static void repeatedPackaging(Path fixture, Path work) throws Exception {
        Files.createDirectories(work);
        Config cfg = config(work.resolve("unused.jar"), new Flags(false, true, true), true, false);
        Workspace ws = JarIngestor.ingest(fixture);
        Injector.ensureRuntime(ws, SEED, PROTECTION_SEED, false);
        PassContext ctx = new PassContext(ws, cfg, new RandomSource(SEED));
        IPackager packager = new IPackager();
        packager.apply(ctx);
        byte[] cipherFirst = JarWriter.serialize(ws.classes.get(CIPHER_KIT), ws);
        byte[] bootstrapFirst = JarWriter.serialize(ws.classes.get(BOOTSTRAP), ws);
        Map<String, byte[]> resourcesFirst = deepCopy(ws.resources);
        Map<String, String> manifestFirst = Map.copyOf(ws.manifestAttributes);

        packager.apply(ctx);
        check("repeated packaging leaves CipherKit bytecode unchanged",
                Arrays.equals(cipherFirst, JarWriter.serialize(ws.classes.get(CIPHER_KIT), ws)));
        check("repeated packaging leaves bootstrap bytecode unchanged",
                Arrays.equals(bootstrapFirst, JarWriter.serialize(ws.classes.get(BOOTSTRAP), ws)));
        check("repeated packaging leaves payload resources and manifest unchanged",
                sameBytes(resourcesFirst, ws.resources) && manifestFirst.equals(ws.manifestAttributes));
    }

    private static ProcessResult launch(Path jar, boolean packaged, boolean nativeRuntime) throws Exception {
        String javaExecutable = Path.of(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").toLowerCase().contains("win") ? "java.exe" : "java")
                .toString();
        List<String> command = new ArrayList<>();
        command.add(javaExecutable);
        if (!nativeRuntime) command.add("-Daegisj.native.disabled=true");
        if (packaged && !nativeRuntime) {
            command.add("-jar");
            command.add(jar.toString());
        } else {
            String classpath = nativeRuntime
                    ? jar + java.io.File.pathSeparator + System.getProperty("java.class.path")
                    : jar.toString();
            command.add("-cp");
            command.add(classpath);
            command.add(packaged ? "com.aegisj.rt.AegisBootstrap" : APP_BINARY);
        }
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.directory(Path.of("").toAbsolutePath().toFile());
        builder.redirectErrorStream(true);
        Process process = builder.start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new ProcessResult(process.waitFor(), output);
    }

    private static Config config(Path output, Flags flags, boolean packaged, boolean nativeRuntime) {
        Config cfg = new Config();
        cfg.profile = Profile.HARD;
        cfg.seed = SEED;
        cfg.protectionSeed = PROTECTION_SEED;
        cfg.output = output;
        cfg.verbose = false;
        cfg.emitMapping = false;
        cfg.mappingFile = null;
        cfg.canaryFile = null;

        cfg.constants.enabled = true;
        cfg.constants.encryptStrings = true;
        cfg.constants.encryptInts = false;
        cfg.constants.encryptLongs = false;
        cfg.constants.callerCheck = false;
        cfg.constants.callerDerivedKey = false;
        cfg.constants.polymorphicDecryptors = false;
        cfg.constants.statefulDecoders = false;
        cfg.constants.decoyConstants = false;
        cfg.constants.encryptedStatics = false;
        cfg.constants.constantDynamic = false;
        cfg.constants.integerLongMbaBlending = false;
        cfg.constants.writeFieldsTwice = false;
        cfg.constants.hideBuildSeed = false;
        cfg.constants.chachaNativeRoot = flags.root;

        cfg.renamer.enabled = false;
        cfg.trimmer.enabled = false;
        cfg.reflection.enabled = false;
        cfg.controlFlow.enabled = false;
        cfg.controlFlow.uncommonObfuscation = false;
        cfg.integrity.enabled = false;
        cfg.bait.enabled = false;
        cfg.analysis.backend = Config.AnalysisBackend.LEGACY;
        cfg.verify.enabled = false;

        cfg.virtualizer.enabled = true;
        cfg.virtualizer.methods.add(VM_INTERNAL + "#compute");
        cfg.virtualizer.randomizedIsaPerBuild = false;
        cfg.virtualizer.encryptedOperands = true;
        cfg.virtualizer.superinstructions = false;
        cfg.virtualizer.statefulDecode = false;
        cfg.virtualizer.hiddenClassPayload = false;
        cfg.virtualizer.nativeInterpreter = flags.interpreter;

        cfg.packager.enabled = packaged;
        cfg.packager.customClassLoader = true;
        cfg.packager.hiddenClass = false;
        cfg.packager.nativeBootstrap = flags.bootstrap;
        cfg.packager.multiReleaseHardening = false;
        cfg.packager.hideStructure = false;
        cfg.nativeCfg.requireForFortress = false;
        if (nativeRuntime) {
            cfg.nativeCfg.libraryDir = Path.of("native").toAbsolutePath().toString();
        }
        return cfg;
    }

    private static Path buildFixture(Path work) throws Exception {
        Path srcDir = Files.createDirectories(work.resolve("src/nativeflags"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = srcDir.resolve("NativeFlagSample.java");
        Files.writeString(source, """
                package nativeflags;
                import com.aegisj.rt.AegisRuntime;
                import com.aegisj.rt.CipherKit;
                import java.util.HexFormat;
                public final class NativeFlagSample {
                    private static final String SECRET = "native-flag-parity-secret-7f3a91";
                    public static String value() { return SECRET; }
                    public static void main(String[] args) {
                        System.out.println("value=" + value());
                        System.out.println("flags=" + CipherKit.isNativeRootEnabled() + ","
                                + CipherKit.isNativeBootstrap() + "," + CipherKit.isNativeInterpreter());
                        System.out.println("root=" + HexFormat.of().formatHex(
                                CipherKit.nativeRootForTest(987654321L, "native-flag-root", 2)));
                        System.out.println("vm=" + VmSample.compute(19, 23));
                        System.out.println("bootstrap=" + AegisRuntime.bootstrapSeed(987654321L));
                        System.out.println("native=" + AegisRuntime.nativeAvailable());
                    }
                }
                final class VmSample {
                    static int compute(int a, int b) { return a + b; }
                }
                """, StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("JDK required");
        int rc = compiler.run(null, null, null, "--release", "21",
                "-cp", System.getProperty("java.class.path"),
                "-d", classesDir.toString(), source.toString());
        if (rc != 0) throw new IllegalStateException("fixture compilation failed: " + rc);

        Path jar = work.resolve("fixture.jar");
        try (OutputStream fileOut = Files.newOutputStream(jar);
             JarOutputStream out = new JarOutputStream(fileOut)) {
            out.putNextEntry(new JarEntry("META-INF/MANIFEST.MF"));
            out.write(("Manifest-Version: 1.0\r\nMain-Class: " + APP_BINARY + "\r\n\r\n")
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

    private static Map<String, String> parseOutput(String output) {
        Map<String, String> values = new LinkedHashMap<>();
        for (String line : output.split("\\R")) {
            int equals = line.indexOf('=');
            if (equals > 0) values.put(line.substring(0, equals), line.substring(equals + 1));
        }
        return values;
    }

    private static ClassNode parse(byte[] bytes) {
        if (bytes == null) return null;
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return node;
    }

    private static int countCalls(ClassNode node, String owner, String name, String desc) {
        return countCalls(node.methods.toArray(MethodNode[]::new), owner, name, desc);
    }

    private static int countCalls(MethodNode method, String owner, String name, String desc) {
        return countCalls(new MethodNode[]{method}, owner, name, desc);
    }

    private static int countCalls(MethodNode[] methods, String owner, String name, String desc) {
        int count = 0;
        for (MethodNode method : methods) {
            for (AbstractInsnNode insn : method.instructions) {
                if (insn instanceof MethodInsnNode call
                        && owner.equals(call.owner) && name.equals(call.name) && desc.equals(call.desc)) {
                    count++;
                }
            }
        }
        return count;
    }

    private static int countLdc(ClassNode node, String value) {
        int count = 0;
        for (MethodNode method : node.methods) {
            for (AbstractInsnNode insn : method.instructions) {
                if (insn instanceof LdcInsnNode ldc && value.equals(ldc.cst)) count++;
            }
        }
        return count;
    }

    private static byte[] entry(Path jar, String name) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(name);
            if (entry == null) return null;
            try (var in = file.getInputStream(entry)) {
                return in.readAllBytes();
            }
        }
    }

    private static Map<String, byte[]> deepCopy(Map<String, byte[]> source) {
        Map<String, byte[]> copy = new LinkedHashMap<>();
        source.forEach((name, bytes) -> copy.put(name, bytes.clone()));
        return copy;
    }

    private static boolean sameBytes(Map<String, byte[]> first, Map<String, byte[]> second) {
        if (!first.keySet().equals(second.keySet())) return false;
        for (Map.Entry<String, byte[]> entry : first.entrySet()) {
            if (!Arrays.equals(entry.getValue(), second.get(entry.getKey()))) return false;
        }
        return true;
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) {
            failures++;
            if (detail != null) System.out.println("       " + detail);
        }
    }

    private static void finish() {
        System.out.printf("%n[native-flags] %d checks, %d failures%n", checks, failures);
        if (failures != 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private record Flags(boolean root, boolean bootstrap, boolean interpreter) {
        String label() {
            return "R" + (root ? 1 : 0) + "B" + (bootstrap ? 1 : 0)
                    + "I" + (interpreter ? 1 : 0);
        }

        String text() {
            return root + "," + bootstrap + "," + interpreter;
        }
    }

    private record ProcessResult(int exit, String output) {
    }
}
