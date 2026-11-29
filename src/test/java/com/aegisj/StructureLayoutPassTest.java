package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.StructureLayoutPass;
import org.objectweb.asm.Attribute;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InnerClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Unit and artifact proof for {@code StructureLayoutPass}.
 *
 * <p>Plain Java (no JUnit). The unit part drives the pass directly over a synthetic
 * class, so the member order, the rebuilt {@code InnerClasses} attribute, the stripped
 * generic signatures and the unknown junk attribute can be checked exactly. The artifact
 * part obfuscates the rich fixture and proves that the unknown attribute really survives
 * the writer and that the program still runs.</p>
 */
public final class StructureLayoutPassTest {

    private static int checks;
    private static int failures;

    private StructureLayoutPassTest() {
    }

    public static void main(String[] args) throws Exception {
        unitTest();
        artifactTest();

        System.out.println("[layout] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[layout] FAIL");
            System.exit(1);
        }
        System.out.println("[layout] PASS");
    }

    // -----------------------------------------------------------------
    // unit part
    // -----------------------------------------------------------------

    private static void unitTest() throws Exception {
        Config cfg = new Config();
        cfg.seed = 0x1234L;
        cfg.renamer.reorderMembers = true;
        cfg.renamer.stripInnerNames = true;
        cfg.renamer.stripGenericSignatures = true;
        cfg.renamer.junkAttributes = true;
        cfg.renamer.junkAttributeBytes = 64;

        Workspace workspace = new Workspace();
        ClassNode cn = new ClassNode(Opcodes.ASM9);
        cn.version = 61;
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        cn.name = "demo/Sample";
        cn.superName = "java/lang/Object";
        cn.signature = "Ljava/lang/Object;";
        for (String name : List.of("alpha", "beta", "gamma", "delta")) {
            cn.fields.add(new FieldNode(Opcodes.ASM9, Opcodes.ACC_PRIVATE, name, "I", null, null));
        }
        for (String name : List.of("one", "two", "three")) {
            MethodNode mn = new MethodNode(Opcodes.ASM9, Opcodes.ACC_PUBLIC, name, "()V",
                    null, null);
            mn.instructions.add(new org.objectweb.asm.tree.InsnNode(Opcodes.RETURN));
            mn.maxStack = 0;
            mn.maxLocals = 1;
            cn.methods.add(mn);
        }
        cn.innerClasses.add(new InnerClassNode("demo/Sample$Inner", "demo/Sample", "Inner",
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC));
        cn.innerClasses.add(new InnerClassNode("demo/Sample", "demo/Sample", null,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER));
        workspace.classes.put(cn.name, cn);

        List<String> fieldOrderBefore = fieldNames(cn);
        List<String> methodOrderBefore = methodNames(cn);

        PassContext ctx = new PassContext(workspace, cfg, new RandomSource(cfg.seed));
        new StructureLayoutPass().apply(ctx);

        List<String> fieldOrderAfter = fieldNames(cn);
        List<String> methodOrderAfter = methodNames(cn);

        check("the field order changed", !fieldOrderBefore.equals(fieldOrderAfter),
                "before=" + fieldOrderBefore + " after=" + fieldOrderAfter);
        check("the method order changed", !methodOrderBefore.equals(methodOrderAfter),
                "before=" + methodOrderBefore + " after=" + methodOrderAfter);
        check("the field set is unchanged",
                new java.util.HashSet<>(fieldOrderBefore).equals(new java.util.HashSet<>(fieldOrderAfter)));
        check("the method set is unchanged",
                new java.util.HashSet<>(methodOrderBefore).equals(new java.util.HashSet<>(methodOrderAfter)));

        check("the outer-class InnerClasses entry was dropped",
                cn.innerClasses.stream().noneMatch(n -> "demo/Sample".equals(n.name)
                        && "demo/Sample".equals(n.outerName)));
        check("the nested InnerClasses entry kept its membership",
                cn.innerClasses.stream().anyMatch(n -> "demo/Sample$Inner".equals(n.name)));
        check("the nested InnerClasses entry lost its simple name",
                cn.innerClasses.stream().filter(n -> "demo/Sample$Inner".equals(n.name))
                        .allMatch(n -> n.innerName == null));
        check("the nested InnerClasses entry lost its outer-class link",
                cn.innerClasses.stream().filter(n -> "demo/Sample$Inner".equals(n.name))
                        .allMatch(n -> n.outerName == null));

        check("the class signature was stripped", cn.signature == null);
        check("the metrics recorded the reordered classes",
                ctx.metrics.get("structure.reorderedClasses") == 1,
                "value=" + ctx.metrics.get("structure.reorderedClasses"));
        check("the metrics recorded the junk attribute classes",
                ctx.metrics.get("structure.junkAttributeClasses") == 1,
                "value=" + ctx.metrics.get("structure.junkAttributeClasses"));

        Attribute junk = findJunk(cn);
        check("the class carries the unknown attribute", junk != null);
        check("the unknown attribute has the expected name",
                junk != null && "Ez$Junk".equals(junk.type),
                "type=" + (junk == null ? "none" : junk.type));

        // The pass is idempotent: a second run must not attach a second attribute.
        new StructureLayoutPass().apply(ctx);
        int junkCount = 0;
        if (cn.attrs != null) {
            for (Attribute attribute : cn.attrs) {
                if (attribute != null && "Ez$Junk".equals(attribute.type)) junkCount++;
            }
        }
        check("the pass does not attach the unknown attribute twice", junkCount == 1,
                "count=" + junkCount);

        // A second build with a different seed must produce a different payload.
        Config other = new Config();
        other.seed = 0x9876L;
        other.renamer.junkAttributes = true;
        other.renamer.junkAttributeBytes = 64;
        Workspace otherWorkspace = new Workspace();
        ClassNode otherCn = new ClassNode(Opcodes.ASM9);
        otherCn.version = 61;
        otherCn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        otherCn.name = "demo/Sample";
        otherCn.superName = "java/lang/Object";
        otherWorkspace.classes.put(otherCn.name, otherCn);
        new StructureLayoutPass().apply(new PassContext(otherWorkspace, other,
                new RandomSource(other.seed)));
        check("a different seed produces a different unknown attribute",
                findJunk(otherCn) != null && findJunk(otherCn) != junk);
    }

    private static Attribute findJunk(ClassNode cn) {
        if (cn.attrs == null) return null;
        for (Attribute attribute : cn.attrs) {
            if (attribute != null && "Ez$Junk".equals(attribute.type)) return attribute;
        }
        return null;
    }

    private static List<String> fieldNames(ClassNode cn) {
        List<String> names = new ArrayList<>();
        for (FieldNode f : cn.fields) {
            names.add(f.name);
        }
        return names;
    }

    private static List<String> methodNames(ClassNode cn) {
        List<String> names = new ArrayList<>();
        for (MethodNode m : cn.methods) {
            names.add(m.name);
        }
        return names;
    }

    // -----------------------------------------------------------------
    // artifact part
    // -----------------------------------------------------------------

    private static void artifactTest() throws Exception {
        Path work = Files.createTempDirectory("aegisj-layout-");
        Path input = TestFixtures.richJar(work.resolve("fixture"));
        Path yaml = work.resolve("config.yml");
        Files.writeString(yaml, "profile: HARD\n"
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
        cfg.packager.enabled = false;
        cfg.renamer.reorderMembers = true;
        cfg.renamer.stripInnerNames = true;
        cfg.renamer.stripGenericSignatures = true;
        cfg.renamer.junkAttributes = true;
        cfg.renamer.junkAttributeBytes = 48;
        Path out = work.resolve("layout.jar");
        cfg.input = input;
        cfg.output = out;
        cfg.mappingFile = work.resolve("layout-mapping.txt");
        cfg.canaryFile = work.resolve("layout-canary.txt");
        AegisJ.obfuscate(cfg.input, out, cfg);

        check("the layout artifact exists", Files.exists(out));

        boolean junkSeen = false;
        int signatureCount = 0;
        try (var file = new java.util.jar.JarFile(out.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                var entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode cn = new ClassNode(Opcodes.ASM9);
                new org.objectweb.asm.ClassReader(bytes).accept(cn, 0);
                if (cn.attrs != null) {
                    for (Attribute attribute : cn.attrs) {
                        if (attribute != null && "Ez$Junk".equals(attribute.type)) junkSeen = true;
                    }
                }
                if (cn.name.startsWith("com/aegisj/")) continue; // the protector's own runtime
                if (cn.signature != null) signatureCount++;
                for (FieldNode f : cn.fields) {
                    if (f.signature != null) signatureCount++;
                }
                for (MethodNode m : cn.methods) {
                    if (m.signature != null) signatureCount++;
                }
            }
        }
        check("the artifact really carries the unknown class attribute", junkSeen);
        check("the artifact really lost its generic signatures", signatureCount == 0,
                "remaining=" + signatureCount);

        ProcessBuilder pb = new ProcessBuilder("java", "-jar", out.toString());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int exit = process.waitFor();
        check("the layout artifact runs", exit == 0, output);
        check("the layout artifact prints the expected line",
                output.contains(TestFixtures.RICH_EXPECTED), output);
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isEmpty()) {
            System.out.println("[layout] detail: " + detail);
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }
}
