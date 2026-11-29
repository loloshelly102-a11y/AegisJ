package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.PatchEmitterPass;
import com.aegisj.patches.PatchCatalog;
import com.aegisj.patches.VendorPatch;
import com.aegisj.patchemit.EmitterRegistry;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Standalone ASM test for ITEM F: runs {@link PatchEmitterPass}, writes a real JAR and asserts
 * that the required adversarial bytecode shapes are present in the output.
 */
public final class PatchEmitterTest {

    private static int checks;
    private static int failures;

    private PatchEmitterTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-patch-emitter-");
        Config config = new Config();
        config.profile = Profile.FORTRESS;
        config.seed = 12345L;
        config.verbose = false;
        Workspace workspace = new Workspace();
        PassContext ctx = new PassContext(workspace, config, new RandomSource(config.seed));

        new PatchEmitterPass().apply(ctx);
        Path output = work.resolve("emitted.jar");
        JarWriter.write(workspace, output, config);

        Map<String, ClassNode> classes = readClasses(output);
        System.out.println("[patch-test] output = " + output);
        System.out.println("[patch-test] classes = " + classes.size());

        checkCoverage();
        checkC1(classes);
        checkC3C5(classes);
        checkQ10(classes);
        checkZs(classes);
        checkParameterUnpack(classes);
        checkStateClasses(classes);
        checkZkmSwitch(classes);
        checkRuntimeInitialization(output);

        System.out.printf("%n[patch-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // --- checks -------------------------------------------------------------

    private static void checkCoverage() {
        long emitted = PatchCatalog.emittedCount();
        long blocked = PatchCatalog.blockedCount();
        check("catalogue has no silent no-op entries",
                emitted + blocked == PatchCatalog.ALL.size() && emitted > 80 && blocked > 0,
                "emitted=" + emitted + " blocked=" + blocked + " total=" + PatchCatalog.ALL.size());
        check("every blocked entry has an exact reason", PatchCatalog.ALL.stream()
                .filter(p -> !p.emitted()).allMatch(VendorPatch::blocked));
        check("registry implements every emitted id", PatchCatalog.ALL.stream()
                .filter(VendorPatch::emitted)
                .allMatch(p -> EmitterRegistry.implementedIds().contains(p.id())));
    }

    private static void checkC1(Map<String, ClassNode> classes) {
        ClassNode cn = classes.get("com/aegisj/emitted/skid/C1RandomTrap");
        check("C1 class emitted", cn != null);
        if (cn == null) return;
        MethodNode roll = method(cn, "roll");
        check("C1 roll() exists", roll != null);
        if (roll == null) return;
        List<AbstractInsnNode> insns = insns(roll);
        check("C1 NEW Random / DUP / LDC long / <init>(J)V shape",
                indexOf(insns, n -> n instanceof TypeInsnNode t && t.getOpcode() == Opcodes.NEW
                        && "java/util/Random".equals(t.desc)) >= 0
                        && indexOf(insns, n -> n instanceof LdcInsnNode l && l.cst instanceof Long) >= 0
                        && indexOf(insns, n -> n instanceof MethodInsnNode m
                        && m.name.equals("<init>") && m.desc.equals("(J)V")) >= 0);
        check("C1 calls unknown Random.nextGaussian() trap",
                indexOf(insns, n -> n instanceof MethodInsnNode m
                        && m.name.equals("nextGaussian")) >= 0);
    }

    private static void checkC3C5(Map<String, ClassNode> classes) {
        List<ClassNode> shaped = new ArrayList<>();
        for (ClassNode cn : classes.values()) {
            if (cn.name.startsWith("com/aegisj/emitted/skid/C35")
                    && cn.name.length() == 33) shaped.add(cn);
        }
        check("C3/C5: two 33-character classes emitted", shaped.size() == 2,
                "found=" + shaped.size());
        if (shaped.size() != 2) return;
        long with31 = shaped.stream().filter(cn -> insns(cn).stream()
                .anyMatch(n -> n instanceof IntInsnNode i
                        && i.getOpcode() == Opcodes.BIPUSH && i.operand == 31)).count();
        check("C3/C5: exactly one class contains literal 31", with31 == 1, "with31=" + with31);
        check("C3/C5: decoy has no literal 31", shaped.stream().anyMatch(cn -> insns(cn).stream()
                .noneMatch(n -> n instanceof IntInsnNode i
                        && i.getOpcode() == Opcodes.BIPUSH && i.operand == 31)));
        check("C3/C5: 16-character method names present", shaped.stream().allMatch(cn ->
                cn.methods.stream().anyMatch(m -> m.name.length() == 16)));
        check("C5: nothing_to_see_here array field present", shaped.stream().allMatch(cn ->
                cn.fields.stream().anyMatch(f -> f.name.equals("nothing_to_see_here")
                        && f.desc.startsWith("["))));
        check("C5: private transient int fields present", shaped.stream().allMatch(cn ->
                cn.fields.stream().anyMatch(f -> f.desc.equals("I")
                        && (f.access & Opcodes.ACC_PRIVATE) != 0
                        && (f.access & Opcodes.ACC_TRANSIENT) != 0)));
        check("C3: self-xor (II)I helper present", shaped.stream().anyMatch(cn ->
                cn.methods.stream().anyMatch(m -> m.desc.equals("(II)I")
                        && insns(m).stream().anyMatch(n -> n.getOpcode() == Opcodes.IXOR))));
    }

    private static void checkQ10(Map<String, ClassNode> classes) {
        ClassNode real = classes.get("com/aegisj/emitted/zelix/Q10AesString");
        ClassNode trap = classes.get("com/aegisj/emitted/zelix/Q10bIvInlineTrap");
        check("Q10: static-IV class emitted", real != null);
        check("Q10: inline-IV trap variant emitted", trap != null);
        if (real == null || trap == null) return;
        MethodNode decrypt = method(real, "decrypt");
        check("Q10: decrypt descriptor (String,String,byte[])String",
                decrypt != null && decrypt.desc.equals("(Ljava/lang/String;Ljava/lang/String;[B)Ljava/lang/String;"));
        if (decrypt == null) return;
        List<AbstractInsnNode> insns = insns(decrypt);
        check("Q10: GETSTATIC iv at stack 0",
                !insns.isEmpty() && insns.get(0) instanceof FieldInsnNode f
                        && f.getOpcode() == Opcodes.GETSTATIC && f.name.equals("iv"));
        check("Q10: PBEKeySpec.<init>([C[BII)V present", insns.stream().anyMatch(n ->
                n instanceof MethodInsnNode m && m.name.equals("<init>")
                        && "javax/crypto/spec/PBEKeySpec".equals(m.owner)
                        && m.desc.equals("([C[BII)V")));
        check("Q10: PBKDF2WithHmacSHA1 + AES/CBC/PKCS5Padding LDCs", insns.stream()
                .anyMatch(n -> n instanceof LdcInsnNode l && "PBKDF2WithHmacSHA1".equals(l.cst))
                && insns.stream().anyMatch(n -> n instanceof LdcInsnNode l
                && "AES/CBC/PKCS5Padding".equals(l.cst)));
        check("Q10: 32-byte salt skip", insns.stream().anyMatch(n ->
                n instanceof IntInsnNode i && i.operand == 32));
        check("Q10: static IV field is present", real.fields.stream().anyMatch(f ->
                f.name.equals("iv") && f.desc.equals("[B")));
        MethodNode trapDecrypt = method(trap, "decrypt");
        check("Q10: inline-IV variant has no static iv field", trap.fields.stream()
                .noneMatch(f -> f.name.equals("iv")));
        check("Q10: inline-IV variant builds its own byte[16], not GETSTATIC iv",
                trapDecrypt != null
                        && trapDecrypt.instructions.getFirst() instanceof IntInsnNode
                        && trapDecrypt.instructions.getFirst().getNext() instanceof IntInsnNode next
                        && next.getOpcode() == Opcodes.NEWARRAY
                        && insns(trapDecrypt).stream().noneMatch(n -> n instanceof FieldInsnNode f
                        && f.getOpcode() == Opcodes.GETSTATIC && f.name.equals("iv")));
    }

    private static void checkZs(Map<String, ClassNode> classes) {
        ClassNode cn = classes.get("com/aegisj/emitted/zelix/ZSZelixString");
        check("ZS class emitted", cn != null);
        if (cn == null) return;
        MethodNode encrypt = method(cn, "encrypt");
        MethodNode decrypt = method(cn, "decrypt");
        check("ZS: (String)[C and ([C)String methods", encrypt != null
                && encrypt.desc.equals("(Ljava/lang/String;)[C")
                && decrypt != null && decrypt.desc.equals("([C)Ljava/lang/String;"));
        if (encrypt == null || decrypt == null) return;
        List<AbstractInsnNode> enc = insns(encrypt);
        boolean intBeforeXor = false;
        for (int i = 0; i + 1 < enc.size(); i++) {
            if (enc.get(i).getOpcode() == Opcodes.BIPUSH
                    && enc.get(i + 1).getOpcode() == Opcodes.IXOR) intBeforeXor = true;
        }
        check("ZS: IntInsnNode immediately before IXOR", intBeforeXor);
        check("ZS: decrypt uses only IntInsnNode key bytes", insns(decrypt).stream()
                .anyMatch(n -> n instanceof IntInsnNode && n.getOpcode() == Opcodes.BIPUSH));
        MethodNode clinit = method(cn, "<clinit>");
        check("ZS: clinit starts IntInsnNode then ANEWARRAY", clinit != null
                && clinit.instructions.getFirst() instanceof IntInsnNode
                && clinit.instructions.getFirst().getNext() instanceof TypeInsnNode t
                && t.getOpcode() == Opcodes.ANEWARRAY);
        check("ZS: two ciphertext fields", cn.fields.stream().filter(f ->
                f.name.equals("cipher1") || f.name.equals("cipher2")).count() == 2);
    }

    private static void checkParameterUnpack(Map<String, ClassNode> classes) {
        ClassNode cn = classes.get("com/aegisj/emitted/zkm/Z06ParameterUnpack");
        check("ZKM parameter-unpack class emitted", cn != null);
        if (cn == null) return;
        MethodNode unpack = cn.methods.stream()
                .filter(m -> m.desc.startsWith("([Ljava/lang/Object;)")).findFirst().orElse(null);
        check("ZKM parameter-unpack descriptor ([Ljava/lang/Object;)R", unpack != null);
        if (unpack != null) {
            List<AbstractInsnNode> insns = insns(unpack);
            boolean dummyFirst = false;
            for (int i = 0; i + 1 < insns.size(); i++) {
                if (insns.get(i).getOpcode() == Opcodes.DUP
                        && insns.get(i + 1).getOpcode() == Opcodes.ICONST_1
                        && insns.get(i + 2).getOpcode() == Opcodes.AALOAD) dummyFirst = true;
            }
            check("ZKM parameter-unpack: leading dummy element (index 1)", dummyFirst);
            check("ZKM parameter-unpack: no java/lang valueOf in unpack",
                    insns.stream().noneMatch(n -> n instanceof MethodInsnNode m
                            && m.name.equals("valueOf") && m.owner.equals("java/lang/String")));
        }
        check("ZKM parameter-unpack: DUP_X2 trap present", cn.methods.stream()
                .anyMatch(m -> insns(m).stream().anyMatch(n -> n.getOpcode() == Opcodes.DUP_X2)));
    }

    private static void checkStateClasses(Map<String, ClassNode> classes) {
        for (String name : List.of("x/y/c", "x/y/d")) {
            ClassNode cn = classes.get(name);
            check("ZKM fake state class " + name + " emitted", cn != null);
            if (cn == null) continue;
            check("ZKM state " + name + " has a0/a1/... glyph methods",
                    List.of("a0", "a1", "b0", "c0", "d0", "d1", "d2", "b").stream()
                            .allMatch(g -> method(cn, g) != null));
        }
    }

    private static void checkZkmSwitch(Map<String, ClassNode> classes) {
        ClassNode cn = classes.get("com/aegisj/emitted/zkm/Z02BiasedMemberIndy");
        check("ZKM biased member-indy class emitted", cn != null);
        if (cn == null) return;
        MethodNode resolve = method(cn, "resolve");
        check("ZKM 63-case TABLESWITCH with lowValue=1", resolve != null
                && insns(resolve).stream().anyMatch(n -> n instanceof TableSwitchInsnNode t
                && t.min == 1 && t.max == 63 && t.labels.size() == 63));
    }

    private static void checkRuntimeInitialization(Path output) throws Exception {
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{output.toUri().toURL()}, PatchEmitterTest.class.getClassLoader())) {
            try {
                Class.forName("com.aegisj.emitted.skid.C7CompatString", true, loader);
                check("C7 runtime initializer stays in bounds", true);
            } catch (Throwable t) {
                check("C7 runtime initializer stays in bounds", false, t.toString());
            }
            try {
                Class.forName("com.aegisj.emitted.zelix.Z6LongEncryption", true, loader);
                check("Z6 runtime initializer receives a non-null operator", true);
            } catch (Throwable t) {
                check("Z6 runtime initializer receives a non-null operator", false, t.toString());
            }
            try {
                Class<?> q6 = Class.forName("com.aegisj.emitted.zelix.Q6IndyString", true, loader);
                Object value = q6.getMethod("call", String.class).invoke(null, "probe");
                check("Q6 invokedynamic links and executes", "probe".equals(value));
            } catch (Throwable t) {
                check("Q6 invokedynamic links and executes", false, t.toString());
            }
            try {
                Class<?> q7 = Class.forName("com.aegisj.emitted.zelix.Q7StrongIndy", true, loader);
                Object value = q7.getMethod("call").invoke(null);
                check("Q7 invokedynamic links and executes", "q7-result".equals(value));
            } catch (Throwable t) {
                check("Q7 invokedynamic links and executes", false, t.toString());
            }
            try {
                Class<?> z02 = Class.forName("com.aegisj.emitted.zkm.Z02BiasedMemberIndy", true, loader);
                Object value = z02.getMethod("member").invoke(null);
                check("ZKM biased-member invokedynamic links and executes", "biased".equals(value));
            } catch (Throwable t) {
                check("ZKM biased-member invokedynamic links and executes", false, t.toString());
            }
        }
    }

    // --- helpers ------------------------------------------------------------

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (!passed && detail != null) System.out.println("[patch-test] detail: " + detail);
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }

    private static MethodNode method(ClassNode cn, String name) {
        return cn.methods.stream().filter(m -> m.name.equals(name)).findFirst().orElse(null);
    }

    private static List<AbstractInsnNode> insns(MethodNode m) {
        List<AbstractInsnNode> out = new ArrayList<>();
        for (AbstractInsnNode i = m.instructions.getFirst(); i != null; i = i.getNext()) out.add(i);
        return out;
    }

    private static List<AbstractInsnNode> insns(ClassNode cn) {
        List<AbstractInsnNode> out = new ArrayList<>();
        for (MethodNode m : cn.methods) out.addAll(insns(m));
        return out;
    }

    private static int indexOf(List<AbstractInsnNode> insns,
                               java.util.function.Predicate<AbstractInsnNode> predicate) {
        for (int i = 0; i < insns.size(); i++) {
            if (predicate.test(insns.get(i))) return i;
        }
        return -1;
    }

    private static Map<String, ClassNode> readClasses(Path jar) throws Exception {
        Map<String, ClassNode> result = new LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode node = new ClassNode();
                new org.objectweb.asm.ClassReader(bytes).accept(node,
                        org.objectweb.asm.ClassReader.SKIP_DEBUG | org.objectweb.asm.ClassReader.SKIP_FRAMES);
                result.put(node.name, node);
            }
        }
        return result;
    }
}
