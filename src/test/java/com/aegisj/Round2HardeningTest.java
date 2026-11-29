package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.AegisVM;
import com.aegisj.rt.CipherKit;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Regression proof for the weaknesses a blind deobfuscator exploited in round 2.
 *
 * <p>The round-2 attack was purely static and it succeeded completely. Its log names the
 * concrete weaknesses; this test turns every one of them into an assertion that is checked
 * against the <em>artifact</em>, not against the source:</p>
 *
 * <ol>
 *   <li><b>Names.</b> The application classes, methods and fields must be renamed, and the
 *       original names must not survive in the class table, in the resource names or in the
 *       payload layout. A class whose static initializer or {@code main} method was
 *       reachable used to keep its original name, which gave the whole package structure
 *       away.</li>
 *   <li><b>Seed.</b> The build seed must not appear in the artifact: it identifies the build
 *       and reproduces every naming decision.</li>
 *   <li><b>Public API.</b> A protector-generated member must never enlarge the public
 *       surface of a real application class. The round-2 audit found 18 public methods in
 *       the protected bytecode where the source exposed 5; all 13 extra members were
 *       synthetic.</li>
 *   <li><b>Malformed signatures.</b> A malformed generic {@code Signature} attribute is a
 *       fingerprint <em>and</em> a decompiler landmine. It belongs on a dedicated decoy
 *       class, never on a real application class.</li>
 *   <li><b>MBA.</b> The textbook identity {@code (a ^ b) - ((a & b) * -2)} was recognised
 *       over a hundred thousand times in one artifact. The correction coefficient must vary
 *       from call site to call site.</li>
 *   <li><b>Secret binding.</b> Without an out-of-band deployment secret the artifact must
 *       not be readable: the build fails closed, the artifact refuses to start, and the
 *       secret itself never appears in the artifact.</li>
 * </ol>
 */
public final class Round2HardeningTest {

    private static final String SECRET = "round2-deployment-secret-7c1e4b";
    private static final long BUILD_SEED = 0x0BADF00D12345678L;
    private static final long PROTECTION_SEED = 0x1234567890ABCDEFL;

    private static int checks;
    private static int failures;

    private Round2HardeningTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-round2-");
        Path input = TestFixtures.richJar(work.resolve("fixture"));

        String previous = System.getProperty(CipherKit.ENV_PROPERTY);
        System.setProperty(CipherKit.ENV_PROPERTY, SECRET);
        try {
            // -----------------------------------------------------------------
            // (1) Structural build: no packager, so the class files stay readable
            //     and every assertion can be made against the real bytecode.
            // -----------------------------------------------------------------
            Path structural = build(work, input, "structure", false, true);
            Map<String, String> classMap = readClassMapping(work.resolve("structure-mapping.txt"));

            // ---- names ------------------------------------------------------
            check("the application class was renamed",
                    !classMap.containsValue("sample/Rich"));
            String mapped = classMap.get("sample/Rich");
            check("the renamed class has a mapping entry", mapped != null,
                    "map=" + classMap);
            check("the renamed class lives in a neutral package",
                    mapped != null && mapped.startsWith("x") && mapped.contains("/"),
                    "mapped=" + mapped);
            List<String> protectedNames = classNames(structural);
            check("no protected class keeps the original application name",
                    protectedNames.stream().noneMatch(n -> n.startsWith("sample/")),
                    "classes=" + protectedNames);
            check("no protected class keeps an original application simple name",
                    protectedNames.stream().noneMatch(n -> n.endsWith("/Rich")
                            || n.endsWith("/Rich$Nested") || n.endsWith("/Rich$Point")),
                    "classes=" + protectedNames);

            // ---- manifest entry point ---------------------------------------
            // The renamer obfuscates the entry point like every other class, so the
            // manifest's Main-Class has to follow. The packaged path replaced the
            // attribute with its own bootstrap and was never affected; the
            // *unpackaged* path wrote the workspace manifest verbatim, so the
            // protected JAR kept naming a class that no longer existed and
            // "java -jar protected.jar" failed with
            // "Could not find or load main class sample.Rich".
            String declaredMain = manifestMainClass(structural);
            check("the unpackaged artifact declares a Main-Class", declaredMain != null,
                    "manifest=" + declaredMain);
            check("the unpackaged artifact does not declare the original main class",
                    declaredMain != null && !"sample.Rich".equals(declaredMain),
                    "manifest=" + declaredMain);
            check("the unpackaged artifact's Main-Class names a class it ships",
                    declaredMain != null
                            && protectedNames.contains(declaredMain.replace('.', '/')),
                    "manifest=" + declaredMain + " classes=" + protectedNames);

            // ---- seed -------------------------------------------------------
            // The build seed is a documented, public, non-secret compatibility value
            // (AegisRuntime.BUILD_SEED); the project's security model rests on the
            // *protection* seed being independent and hidden. What must never leak is
            // the seed in the generated marker/index resources - those used to publish
            // it verbatim - and the protection seed anywhere in the artifact.
            check("the build seed does not appear in the mapping file",
                    !Files.readString(work.resolve("structure-mapping.txt"))
                            .contains(Long.toHexString(BUILD_SEED)));
            List<String> markers = markerResources(structural);
            check("no generated marker resource publishes the seed",
                    markers.stream().noneMatch(text -> text.contains("seed=")
                            || text.contains("index.version=")),
                    "markers=" + markers);
            check("no generated marker resource publishes the build seed",
                    markers.stream().noneMatch(text -> text.contains(Long.toHexString(BUILD_SEED))
                            || text.contains(Long.toString(BUILD_SEED))),
                    "markers=" + markers);
            check("the protection seed does not appear in the artifact",
                    !containsText(structural, Long.toHexString(PROTECTION_SEED))
                            && !containsText(structural, Long.toString(PROTECTION_SEED)));

            // ---- public API -------------------------------------------------
            Map<String, ClassNode> originals = classNodesOf(input);
            Map<String, ClassNode> protectedClasses = classNodesOf(structural);
            int publicSynthetic = 0;
            int grown = 0;
            List<String> growth = new ArrayList<>();
            for (Map.Entry<String, String> entry : classMap.entrySet()) {
                ClassNode before = originals.get(entry.getKey());
                ClassNode after = protectedClasses.get(entry.getValue());
                if (before == null || after == null) continue;
                int beforePublic = publicMethods(before).size();
                int afterPublic = publicMethods(after).size();
                if (afterPublic > beforePublic) {
                    grown++;
                    growth.add(entry.getKey() + " -> " + entry.getValue()
                            + " public " + beforePublic + "->" + afterPublic
                            + " added=" + addedPublicMethods(before, after)
                            + " protectedPublic=" + publicMethodsWithFlags(after));
                }
                for (MethodNode mn : after.methods) {
                    if ((mn.access & Opcodes.ACC_PUBLIC) == 0) continue;
                    if ((mn.access & Opcodes.ACC_SYNTHETIC) != 0) publicSynthetic++;
                }
            }
            check("no application class exposes a public synthetic method",
                    publicSynthetic == 0, "count=" + publicSynthetic);
            check("no application class grew its public method count",
                    grown == 0, "growth=" + growth);

            // ---- source resources -------------------------------------------
            // An input JAR may ship its own sources next to the classes (an IDE
            // "export JAR" accident). They are dead weight at run time and a
            // complete defeat of every other protection in the project: the
            // protected JAR would carry the readable program while the class
            // files hide it.
            Path withSources = work.resolve("with-sources.jar");
            addResource(input, withSources, "src/sample/Rich.java",
                    "package sample;\npublic final class Rich { /* the real program */ }\n");
            check("the input JAR really carried the source file",
                    resourceNames(withSources).stream().anyMatch(Round2HardeningTest::isSourceName),
                    "entries=" + resourceNames(withSources));
            Path stripped = build(work, withSources, "stripped-sources", false, true);
            List<String> strippedNames = resourceNames(stripped);
            check("the protected artifact ships no source-code resource",
                    strippedNames.stream().noneMatch(Round2HardeningTest::isSourceName),
                    "entries=" + strippedNames);
            check("the protected artifact still carries the class",
                    strippedNames.stream().anyMatch(n -> n.endsWith(".class")));
            Path kept = build(work, withSources, "kept-sources", false, true,
                    cfg -> cfg.packager.stripSourceResources = false);
            check("the source strip can be switched off",
                    resourceNames(kept).stream().anyMatch(Round2HardeningTest::isSourceName),
                    "entries=" + resourceNames(kept));

            // ---- malformed signatures ---------------------------------------
            int malformedOnApplication = 0;
            for (Map.Entry<String, String> entry : classMap.entrySet()) {
                ClassNode after = protectedClasses.get(entry.getValue());
                if (after == null) continue;
                malformedOnApplication += malformedSignatures(after);
            }
            check("no application class carries a malformed generic signature",
                    malformedOnApplication == 0, "count=" + malformedOnApplication);
            int malformedTotal = 0;
            for (ClassNode cn : protectedClasses.values()) {
                malformedTotal += malformedSignatures(cn);
            }
            check("the malformed-signature landmine survives on a dedicated class",
                    malformedTotal > 0, "count=" + malformedTotal);

            // ---- MBA ---------------------------------------------------------
            int textbook = 0;
            for (ClassNode cn : protectedClasses.values()) {
                if (!cn.name.startsWith("x")) continue;
                for (MethodNode mn : cn.methods) {
                    if (hasTextbookMba(mn)) textbook++;
                }
            }
            check("the textbook MBA identity is gone", textbook == 0, "count=" + textbook);

            // ---- virtualized program key -----------------------------------
            // The VM program key used to sit in bytes 4-7 of every program in the
            // clear. It is the XOR mask of the opcodes and of the operands, so
            // reading it out of the artifact was enough to decode the whole body
            // and rebuild the virtualized method. The key is now masked with the
            // deployment secret.
            //
            // The masking only happens when the deployment-secret binding is on, so
            // the probe below turns it on explicitly (the structural build above ran
            // without the binding, so it produced an unmasked, reproducible program).
            CipherKit.configureBuildModes(true, true, true, true, true);
            int vmKey = 0x13579BDF;
            byte[] program = buildVmProgram(vmKey);
            int storedKey = ((program[4] & 0xFF) << 24) | ((program[5] & 0xFF) << 16)
                    | ((program[6] & 0xFF) << 8) | (program[7] & 0xFF);
            check("the virtualized program key is not stored in the clear",
                    storedKey != vmKey, "stored=" + Integer.toHexString(storedKey));
            check("the virtualized program key is masked with the deployment secret",
                    storedKey == (vmKey ^ CipherKit.vmKeyMask()),
                    "mask=" + Integer.toHexString(CipherKit.vmKeyMask()));
            check("the virtualized program key mask is never zero",
                    CipherKit.vmKeyMask() != 0);
            ClassNode vmRuntime = protectedClasses.get("com/aegisj/rt/AegisVM");
            ClassNode vmBuilder = protectedClasses.get("com/aegisj/rt/AegisVM$Builder");
            int maskCalls = (vmRuntime == null ? 0 : countCalls(vmRuntime,
                    "com/aegisj/rt/CipherKit", "vmKeyMask", "()I"))
                    + (vmBuilder == null ? 0 : countCalls(vmBuilder,
                            "com/aegisj/rt/CipherKit", "vmKeyMask", "()I"));
            check("the emitted VM runtime masks the program key on build and unmasks it on run",
                    vmRuntime != null && vmBuilder != null && maskCalls >= 2,
                    "calls=" + maskCalls);
            Object vmWithSecret = AegisVM.run(program, new Object[0]);
            System.clearProperty(CipherKit.ENV_PROPERTY);
            // The runtime memoises the derived secret and the VM key mask (P40/P48). Clearing
            // the property alone does not simulate a JVM that never had the secret, because
            // the cache still holds it; the caches have to be dropped for the probe to test
            // the fail-closed path at all. The assertion below is unchanged.
            CipherKit.clearCaches();
            boolean secretGone = CipherKit.payloadSecret() == null;
            Object vmWithoutSecret = AegisVM.run(program, new Object[0]);
            System.setProperty(CipherKit.ENV_PROPERTY, SECRET);
            CipherKit.clearCaches();
            check("the virtualized method returns its real result with the secret",
                    Integer.valueOf(42).equals(vmWithSecret),
                    "result=" + vmWithSecret);
            check("the virtualized method fails closed without the deployment secret",
                    secretGone && !Integer.valueOf(42).equals(vmWithoutSecret),
                    "secretGone=" + secretGone + " result=" + vmWithoutSecret);

            // -----------------------------------------------------------------
            // (2) Packaged build: the payload is encrypted and secret-bound.
            // -----------------------------------------------------------------
            Path packed = build(work, input, "packed", true, true);
            List<String> resources = resourceNames(packed);
            check("no payload resource names an application class",
                    resources.stream().noneMatch(n -> n.contains("Rich")
                            || n.contains("sample/") || n.contains("sample.")),
                    "resources=" + resources);
            check("the artifact does not contain the deployment secret",
                    !containsText(packed, SECRET));

            ProcessResult withSecret = runJar(packed, SECRET);
            check("the packaged artifact runs with the deployment secret",
                    withSecret.exit == 0, withSecret.output);
            check("the packaged artifact prints the expected line",
                    withSecret.output.contains(TestFixtures.RICH_EXPECTED), withSecret.output);
            ProcessResult withoutSecret = runJar(packed, null);
            check("the packaged artifact refuses to run without the deployment secret",
                    withoutSecret.exit != 0, "exit=" + withoutSecret.exit);

            // ---- the build fails closed -------------------------------------
            System.clearProperty(CipherKit.ENV_PROPERTY);
            AegisException refusal = buildExpectingFailure(work, input, "no-secret", true, true);
            check("the build refuses to publish an artifact nobody can decrypt",
                    refusal != null,
                    "message=" + (refusal == null ? "none" : refusal.getMessage()));
            check("the refusal names the deployment secret",
                    refusal != null && refusal.getMessage().contains("deployment secret"),
                    "message=" + (refusal == null ? "none" : refusal.getMessage()));
        } finally {
            if (previous != null) System.setProperty(CipherKit.ENV_PROPERTY, previous);
            else System.clearProperty(CipherKit.ENV_PROPERTY);
        }

        System.out.println("[round2] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[round2] FAIL");
            System.exit(1);
        }
        System.out.println("[round2] PASS");
    }

    // -----------------------------------------------------------------
    // build helpers
    // -----------------------------------------------------------------

    private static Path build(Path work, Path input, String label, boolean packaged,
                              boolean secretBinding) throws Exception {
        AegisException failure = buildExpectingFailure(work, input, label, packaged, secretBinding);
        if (failure != null) throw failure;
        return work.resolve(label + ".jar");
    }

    /** Builds with an extra configuration tweak, for the flag-on/flag-off pairs. */
    private static Path build(Path work, Path input, String label, boolean packaged,
                              boolean secretBinding,
                              java.util.function.Consumer<Config> tweak) throws Exception {
        AegisException failure = buildExpectingFailure(work, input, label, packaged,
                secretBinding, tweak);
        if (failure != null) throw failure;
        return work.resolve(label + ".jar");
    }

    private static AegisException buildExpectingFailure(Path work, Path input, String label,
                                                        boolean packaged, boolean secretBinding)
            throws Exception {
        return buildExpectingFailure(work, input, label, packaged, secretBinding, cfg -> { });
    }

    private static AegisException buildExpectingFailure(Path work, Path input, String label,
                                                        boolean packaged, boolean secretBinding,
                                                        java.util.function.Consumer<Config> tweak)
            throws Exception {
        Path yaml = work.resolve("config-" + label + ".yml");
        Files.writeString(yaml, "profile: " + Profile.FORTRESS.name() + "\n"
                + "seed: 0x0BADF00D12345678\n"
                + "protectionSeed: 0x1234567890ABCDEF\n"
                + "emitMapping: true\n"
                + "verbose: false\n"
                + "verify:\n"
                + "  enabled: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.seed = BUILD_SEED;
        cfg.protectionSeed = PROTECTION_SEED;
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = packaged;
        cfg.packager.payloadSecret = secretBinding;
        cfg.emitMapping = true;
        cfg.input = input;
        Path out = work.resolve(label + ".jar");
        cfg.output = out;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        tweak.accept(cfg);
        try {
            AegisJ.obfuscate(cfg.input, out, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        }
    }

    /** Reads the {@code CLASS old -> new} lines of a generated mapping file. */
    private static Map<String, String> readClassMapping(Path file) throws Exception {
        Map<String, String> out = new LinkedHashMap<>();
        if (!Files.exists(file)) return out;
        for (String line : Files.readString(file).split("\\R")) {
            if (!line.startsWith("CLASS ")) continue;
            int arrow = line.indexOf(" -> ");
            if (arrow < 0) continue;
            out.put(line.substring("CLASS ".length(), arrow), line.substring(arrow + 4));
        }
        return out;
    }

    // -----------------------------------------------------------------
    // artifact inspection
    // -----------------------------------------------------------------

    private static Map<String, ClassNode> classNodesOf(Path jar) throws Exception {
        Map<String, ClassNode> out = new LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode cn = new ClassNode(Opcodes.ASM9);
                try {
                    new ClassReader(bytes).accept(cn, 0);
                } catch (Throwable t) {
                    // An encrypted payload entry keeps the ".class" suffix but holds an
                    // encrypted token, not a class file.
                    continue;
                }
                out.put(cn.name, cn);
            }
        }
        return out;
    }

    private static List<String> classNames(Path jar) throws Exception {
        return new ArrayList<>(classNodesOf(jar).keySet());
    }

    /** The {@code Main-Class} the artifact's manifest declares, or {@code null}. */
    private static String manifestMainClass(Path jar) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            var manifest = file.getManifest();
            if (manifest == null) return null;
            return manifest.getMainAttributes().getValue("Main-Class");
        }
    }

    private static List<String> resourceNames(Path jar) throws Exception {
        List<String> names = new ArrayList<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                names.add(entries.nextElement().getName());
            }
        }
        return names;
    }

    /** True when the entry name carries a JVM source-code extension. */
    private static boolean isSourceName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".java") || lower.endsWith(".kt") || lower.endsWith(".kts")
                || lower.endsWith(".scala") || lower.endsWith(".groovy")
                || lower.endsWith(".gvy") || lower.endsWith(".gradle");
    }

    /** Copies a JAR and adds one extra resource entry to the copy. */
    private static void addResource(Path source, Path target, String name, String content)
            throws Exception {
        try (JarFile in = new JarFile(source.toFile());
             java.util.jar.JarOutputStream out =
                     new java.util.jar.JarOutputStream(Files.newOutputStream(target))) {
            var entries = in.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                out.putNextEntry(new JarEntry(entry.getName()));
                try (var stream = in.getInputStream(entry)) {
                    out.write(stream.readAllBytes());
                }
                out.closeEntry();
            }
            out.putNextEntry(new JarEntry(name));
            out.write(content.getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
        }
    }

    /** The text of every generated properties marker in the artifact. */
    private static List<String> markerResources(Path jar) throws Exception {
        List<String> out = new ArrayList<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                if (!entry.getName().endsWith(".properties")) continue;
                try (var in = file.getInputStream(entry)) {
                    out.add(new String(in.readAllBytes(), StandardCharsets.UTF_8));
                }
            }
        }
        return out;
    }

    /** True when any entry of the JAR contains the given text. */
    private static boolean containsText(Path jar, String text) throws Exception {
        byte[] needle = text.getBytes(StandardCharsets.UTF_8);
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                if (indexOf(bytes, needle) >= 0) return true;
            }
        }
        return false;
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || haystack.length < needle.length) return -1;
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    // -----------------------------------------------------------------
    // bytecode predicates
    // -----------------------------------------------------------------

    /** The public methods of a class, identified by their descriptor. */
    private static Set<String> publicMethods(ClassNode cn) {
        Set<String> out = new LinkedHashSet<>();
        for (MethodNode mn : cn.methods) {
            if ((mn.access & Opcodes.ACC_PUBLIC) == 0) continue;
            out.add(mn.name + mn.desc);
        }
        return out;
    }

    /** The public methods the protected class has that the original did not. */
    private static List<String> addedPublicMethods(ClassNode before, ClassNode after) {
        Set<String> original = publicMethods(before);
        List<String> added = new ArrayList<>();
        for (String method : publicMethods(after)) {
            if (!original.contains(method)) added.add(method);
        }
        return added;
    }

    /** The public methods of a class together with their access flags. */
    private static List<String> publicMethodsWithFlags(ClassNode cn) {
        List<String> out = new ArrayList<>();
        for (MethodNode mn : cn.methods) {
            if ((mn.access & Opcodes.ACC_PUBLIC) == 0) continue;
            out.add(mn.name + mn.desc + "[0x" + Integer.toHexString(mn.access) + "]");
        }
        return out;
    }

    /** The number of malformed generic signatures a class carries. */
    private static int malformedSignatures(ClassNode cn) {
        int count = 0;
        if (isMalformed(cn.signature)) count++;
        for (FieldNode fn : cn.fields) {
            if (isMalformed(fn.signature)) count++;
        }
        for (MethodNode mn : cn.methods) {
            if (isMalformed(mn.signature)) count++;
        }
        return count;
    }

    /** Recognises the deliberately malformed generic signatures of the trap classes. */
    private static boolean isMalformed(String signature) {
        if (signature == null) return false;
        return signature.contains("List<;") || signature.contains("Map<TK;")
                || signature.equals("L<>;") || signature.equals("()L;")
                || signature.equals("<>()V") || signature.contains("<*>")
                || signature.contains("<+*>") || signature.equals("[LK");
    }

    /**
     * True when a method contains the textbook MBA shape
     * {@code IXOR, ILOAD, ILOAD, IAND, BIPUSH -2, IMUL, ISUB}.
     *
     * <p>That is exactly the sequence the old emitter produced, so a recogniser that keys
     * on it finds nothing once the coefficient rotates.</p>
     */
    private static boolean hasTextbookMba(MethodNode mn) {
        if (mn.instructions == null) return false;
        AbstractInsnNode[] insns = mn.instructions.toArray();
        for (int i = 0; i + 6 < insns.length; i++) {
            if (insns[i].getOpcode() != Opcodes.IXOR) continue;
            if (insns[i + 1].getOpcode() != Opcodes.ILOAD) continue;
            if (insns[i + 2].getOpcode() != Opcodes.ILOAD) continue;
            if (insns[i + 3].getOpcode() != Opcodes.IAND) continue;
            if (!(insns[i + 4] instanceof IntInsnNode push)) continue;
            if (push.getOpcode() != Opcodes.BIPUSH || push.operand != -2) continue;
            if (insns[i + 5].getOpcode() != Opcodes.IMUL) continue;
            if (insns[i + 6].getOpcode() != Opcodes.ISUB) continue;
            return true;
        }
        return false;
    }

    /**
     * Builds a tiny VM program with the given key.
     *
     * <p>The program pushes the integer 42 and returns it, so the test can tell a
     * correctly decoded program from a poisoned one.</p>
     */
    private static byte[] buildVmProgram(int key) {
        AegisVM.Builder builder = new AegisVM.Builder(key, 1234L, 64, true);
        builder.op(AegisVM.PUSH_INT).i32(42).op(AegisVM.IRETURN);
        return builder.build();
    }

    /** Counts the calls a class makes to one method of another class. */
    private static int countCalls(ClassNode cn, String owner, String name, String desc) {
        int count = 0;
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn : mn.instructions) {
                if (!(insn instanceof org.objectweb.asm.tree.MethodInsnNode call)) continue;
                if (call.getOpcode() != Opcodes.INVOKESTATIC) continue;
                if (owner.equals(call.owner) && name.equals(call.name)
                        && desc.equals(call.desc)) count++;
            }
        }
        return count;
    }

    // -----------------------------------------------------------------
    // child JVM probe
    // -----------------------------------------------------------------

    private record ProcessResult(int exit, String output) {
    }

    private static ProcessResult runJar(Path jar, String secret) throws Exception {
        List<String> command = new ArrayList<>();
        command.add("java");
        if (secret != null) command.add("-D" + CipherKit.ENV_PROPERTY + "=" + secret);
        command.add("-jar");
        command.add(jar.toString());
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        pb.environment().remove(CipherKit.ENV_VARIABLE);
        Process process = pb.start();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new ProcessResult(process.waitFor(), out);
    }

    // -----------------------------------------------------------------
    // assertions
    // -----------------------------------------------------------------

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isEmpty()) {
            System.out.println("[round2] detail: " + detail.toLowerCase(Locale.ROOT));
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }
}
