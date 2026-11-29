package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/**
 * Proof that the structure hiding really neutralises every self-identifying name.
 *
 * <p>Plain Java (no JUnit). The protected artifact must not contain a single class, a
 * single resource or a single manifest attribute that names the protector, and not a
 * single protector class may keep a readable simple name.</p>
 */
public final class RuntimeNameNeutralizationTest {

    private static int checks;
    private static int failures;

    private RuntimeNameNeutralizationTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-names-");
        Path input = TestFixtures.richJar(work.resolve("fixture"));

        Path legacy = build(work, input, "legacy", false);
        Path hidden = build(work, input, "hidden", true);

        List<String> legacyClasses = classNames(legacy);
        List<String> hiddenClasses = classNames(hidden);
        List<String> legacyResources = resourceNames(legacy);
        List<String> hiddenResources = resourceNames(hidden);

        check("the legacy build really contains com/aegisj classes",
                legacyClasses.stream().anyMatch(n -> n.startsWith("com/aegisj/")),
                "classes=" + legacyClasses);
        check("the hidden build contains no com/aegisj class",
                hiddenClasses.stream().noneMatch(n -> n.startsWith("com/aegisj/")),
                "classes=" + hiddenClasses);
        check("the hidden build contains no zkm/fx class",
                hiddenClasses.stream().noneMatch(n -> n.startsWith("zkm/fx/")),
                "classes=" + hiddenClasses);
        check("the hidden build contains no class with a readable Aegis simple name",
                hiddenClasses.stream().noneMatch(RuntimeNameNeutralizationTest::hasAegisSimpleName),
                "classes=" + hiddenClasses);
        check("the legacy build really contains a class with a readable Aegis simple name",
                legacyClasses.stream().anyMatch(RuntimeNameNeutralizationTest::hasAegisSimpleName),
                "classes=" + legacyClasses);

        check("the hidden build contains no aegisj resource",
                hiddenResources.stream().noneMatch(n -> n.toLowerCase(Locale.ROOT)
                        .contains("aegisj")),
                "resources=" + hiddenResources);
        check("the legacy build really contains an aegisj resource",
                legacyResources.stream().anyMatch(n -> n.toLowerCase(Locale.ROOT)
                        .contains("aegisj")),
                "resources=" + legacyResources);

        Manifest legacyManifest = manifest(legacy);
        Manifest hiddenManifest = manifest(hidden);
        check("the hidden manifest has no AegisJ-* attribute",
                !hasAegisAttribute(hiddenManifest),
                "manifest=" + hiddenManifest.getMainAttributes());
        check("the legacy manifest really has an AegisJ-* attribute",
                hasAegisAttribute(legacyManifest),
                "manifest=" + legacyManifest.getMainAttributes());
        check("the hidden manifest does not name com.aegisj",
                !hiddenManifest.getMainAttributes().toString().contains("com.aegisj"),
                "manifest=" + hiddenManifest.getMainAttributes());
        check("the hidden manifest does not name com/aegisj",
                !hiddenManifest.getMainAttributes().toString().contains("com/aegisj"),
                "manifest=" + hiddenManifest.getMainAttributes());

        // The hidden build must still work.
        ProcessResult run = runJar(hidden);
        check("the hidden build runs", run.exit == 0, run.output);
        check("the hidden build prints the expected line",
                run.output.contains(TestFixtures.RICH_EXPECTED), run.output);

        System.out.println("[names] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[names] FAIL");
            System.exit(1);
        }
        System.out.println("[names] PASS");
    }

    private static boolean hasAegisSimpleName(String internalName) {
        String simple = internalName;
        int slash = simple.lastIndexOf('/');
        if (slash >= 0) simple = simple.substring(slash + 1);
        return simple.toLowerCase(Locale.ROOT).startsWith("aegis")
                || simple.toLowerCase(Locale.ROOT).contains("aegisj");
    }

    private static Path build(Path work, Path input, String label, boolean hide) throws Exception {
        Path yaml = work.resolve("config-" + label + ".yml");
        Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                + "seed: 0x0BADF00D12345678\n"
                + "protectionSeed: 0x1234567890ABCDEF\n"
                + "verify:\n"
                + "  enabled: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.seed = 0x0BADF00D12345678L;
        cfg.protectionSeed = 0x1234567890ABCDEFL;
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = true;
        cfg.packager.customClassLoader = true;
        cfg.packager.hideStructure = hide;
        cfg.input = input;
        Path out = work.resolve(label + ".jar");
        cfg.output = out;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        AegisJ.obfuscate(cfg.input, out, cfg);
        return out;
    }

    private static List<String> classNames(Path jar) throws Exception {
        List<String> names = new ArrayList<>();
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
                    // encrypted token, not a class file. It carries no readable name.
                    continue;
                }
                names.add(cn.name);
            }
        }
        return names;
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

    private static Manifest manifest(Path jar) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            Manifest manifest = file.getManifest();
            return manifest == null ? new Manifest() : manifest;
        }
    }

    private static boolean hasAegisAttribute(Manifest manifest) {
        if (manifest == null) return false;
        for (Object key : manifest.getMainAttributes().keySet()) {
            if (key.toString().regionMatches(true, 0, "AegisJ-", 0, 7)) return true;
        }
        return false;
    }

    private record ProcessResult(int exit, String output) {
    }

    private static ProcessResult runJar(Path jar) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("java", "-jar", jar.toString());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new ProcessResult(process.waitFor(), out);
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isEmpty()) {
            System.out.println("[names] detail: " + detail);
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }
}
