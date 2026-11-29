package com.aegisj;

import com.aegisj.AegisJ;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.stream.Stream;

/**
 * ITEM E proof: builds a FORTRESS artifact and asserts, with ASM, that the emitted classes
 * contain the real ZKM-27 detector shapes. It also compiles and runs the vendored ZKM
 * deobfuscator in a temp directory outside the project and reports which passes throw, fail
 * or return a wrong value. A failed adversary sub-check is reported but does not fail this
 * test; a failed ASM shape assertion does.
 */
public final class ZkmFixtureTest implements Opcodes {

    private static final String ZKM_SRC = "C:\\Users\\SkibidiDario\\Documents\\"
            + "ZKM-27-Full-Deobfuscator-main\\src\\main\\java\\unlegit\\zkm";
    private static final String VENDORED = "tools/adversary/zkm27";

    private static int checks;
    private static int failures;

    private ZkmFixtureTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-zkm-fixture-");
        Path input = TestFixtures.sampleJar(work.resolve("fixture"));
        Path output = work.resolve("fortress-shapes.jar");

        // The FORTRESS profile binds the artifact to an out-of-band deployment secret:
        // the build fails closed without it and the artifact refuses to start without
        // it. The test acts like a deployment pipeline and hands the secret over.
        TestFixtures.installDeploymentSecret();

        Config cfg = new Config();
        cfg.profile = Profile.FORTRESS;
        cfg.seed = 12345L;
        cfg.verbose = false;
        cfg.packager.enabled = false; // keep cleartext classes so the shapes are inspectable
        cfg.verify.enabled = false;
        cfg.verify.simulateTamper = false;
        cfg.applyProfile();
        cfg.packager.enabled = false; // applyProfile must not turn packing back on
        AegisJ.Report report = AegisJ.obfuscate(input, output, cfg);
        System.out.println("[zkm-test] artifact = " + output.toAbsolutePath());
        System.out.println("[zkm-test] work     = " + work.toAbsolutePath());

        Map<String, ClassNode> classes = readClasses(output);
        check("output JAR is readable with ASM", !classes.isEmpty());

        // --- 1. member indy ---------------------------------------------------
        ClassNode member = classes.get("zkm/fx/MemberIndyFixture");
        check("member-indy fixture class present in output JAR", member != null);
        if (member != null) {
            MethodNode index = method(member, "index", "(JJ)I");
            TableSwitchInsnNode table = index == null ? null : first(index, TableSwitchInsnNode.class);
            check("(JJ)I accessor decoder present", index != null);
            check("TABLESWITCH min=0, max=62, exactly 63 labels",
                    table != null && table.min == 0 && table.max == 62
                            && table.labels != null && table.labels.size() == 63,
                    table == null ? "no TABLESWITCH" : "min=" + table.min + " max=" + table.max
                            + " labels=" + (table.labels == null ? -1 : table.labels.size()));
            InvokeDynamicInsnNode indy = first(member, InvokeDynamicInsnNode.class);
            check("member-indy call site present with trailing J,J descriptor",
                    indy != null && indy.desc.endsWith("JJ)Ljava/lang/Object;"),
                    indy == null ? "no indy" : indy.desc);
            check("member indy uses standard BSM, same owner, no bsmArgs",
                    indy != null && indy.bsm != null
                            && indy.bsm.getTag() == H_INVOKESTATIC
                            && "zkm/fx/MemberIndyFixture".equals(indy.bsm.getOwner())
                            && ("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                                    + "Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;")
                                    .equals(indy.bsm.getDesc())
                            && indy.bsmArgs != null && indy.bsmArgs.length == 0);
            boolean tables = hasField(member, "[Ljava/lang/Object;")
                    && hasField(member, "[Ljava/lang/String;");
            check("[Object; and [String; resolver tables present", tables);
            long lookupFactories = count(member, n -> n instanceof MethodInsnNode m
                    && "java/lang/invoke/MethodHandles$Lookup".equals(m.owner)
                    && m.name.startsWith("find"));
            check("member resolver has >=7 MethodHandles factory calls", lookupFactories >= 7,
                    "factories=" + lookupFactories);
        }

        // --- 2. DES -----------------------------------------------------------
        ClassNode des = classes.get("zkm/fx/DesFixture");
        check("DES fixture class present in output JAR", des != null);
        if (des != null) {
            MethodNode pkcs5 = method(des, "decryptPkcs5", "([B)[B");
            MethodNode noPad = method(des, "decryptNoPad", "([B)[B");
            check("both DES/CBC decryptors present", pkcs5 != null && noPad != null);
            for (MethodNode decrypt : Arrays.asList(pkcs5, noPad)) {
                if (decrypt == null) continue;
                long sb = count(decrypt, n -> n instanceof TypeInsnNode t
                        && "java/lang/StringBuilder".equals(t.desc));
                long append = count(decrypt, n -> n instanceof MethodInsnNode m
                        && "java/lang/StringBuilder".equals(m.owner) && "append".equals(m.name));
                check(decrypt.name + ": algorithm string assembled at runtime",
                        sb >= 1 && append >= 2, "StringBuilder=" + sb + " append=" + append);
                check(decrypt.name + ": no folded full algorithm LDC",
                        !hasLdc(decrypt, "DES/CBC/PKCS5Padding")
                                && !hasLdc(decrypt, "DES/CBC/NoPadding"));
                check(decrypt.name + ": Cipher.getInstance(String,Provider)",
                        hasCall(decrypt, "javax/crypto/Cipher", "getInstance",
                                "(Ljava/lang/String;Ljava/security/Provider;)Ljavax/crypto/Cipher;"));
                check(decrypt.name + ": nonzero IvParameterSpec used",
                        hasCall(decrypt, "javax/crypto/spec/IvParameterSpec", "<init>", "([B)V")
                                && hasFieldInsn(decrypt, "IV"));
            }
            MethodNode iv = method(des, "derivedIv", "(J)[B");
            check("IV derived from SHA-256 of long key with 0x5A zero replacement",
                    iv != null && hasCall(iv, "java/security/MessageDigest", "getInstance", null)
                            && hasLdc(iv, "SHA-256") && hasInt(iv, 0x5A));
            long stringFields = des.fields.stream()
                    .filter(f -> "Ljava/lang/String;".equals(f.desc)).count();
            long silentWrites = count(des, n -> n instanceof FieldInsnNode f
                    && "SILENT_WRONG".equals(f.name) && f.getOpcode() == PUTSTATIC);
            check("third static field makes fallback detector silently-wrong",
                    stringFields >= 3 && silentWrites >= 2,
                    "stringFields=" + stringFields + " silentWrites=" + silentWrites);
        }

        // --- 3. long-key state graph -----------------------------------------
        check("state graph classes x/y/c, x/y/d, x/y/LongKeyState present",
                classes.containsKey("x/y/c") && classes.containsKey("x/y/d")
                        && classes.containsKey("x/y/LongKeyState"));
        ClassNode state = classes.get("x/y/c");
        ClassNode graph = classes.get("x/y/d");
        if (state != null && graph != null) {
            Set<String> vocabulary = new HashSet<>(Arrays.asList(
                    "a0", "a1", "b0", "c0", "d0", "d1", "d2", "b", "c", "a"));
            Set<String> actual = new HashSet<>();
            for (ClassNode cn : Arrays.asList(state, graph)) {
                for (MethodNode mn : cn.methods) actual.add(mn.name);
            }
            actual.retainAll(vocabulary);
            check("ZkmLongKeyEvaluator method vocabulary emitted", actual.size() >= 8,
                    "methods=" + actual);
            int stateArray = stateMethodsIastore(state, "a0", "()V");
            int graphArray = stateMethodsIastore(graph, "<init>", "()V");
            int postArray = stateMethodsIastore(state, "b", "(Lx/y/d;)V");
            check("64-entry int[] permutations emitted in a0, b and <init>",
                    stateArray == 64 && graphArray == 64 && postArray == 64,
                    "a0=" + stateArray + " graph=<init>:" + graphArray + " b=" + postArray);
            MethodNode factory = method(state, "a", "(JJLjava/lang/Object;)Lx/y/LongKeyState;");
            check("long-key factory descriptor (JJObject)Lx/y/LongKeyState;", factory != null);
            if (factory != null) {
                check("factory has null-caller poison guard",
                        count(factory, n -> n instanceof InsnNode i && i.getOpcode() == ACONST_NULL) >= 1
                                && count(factory, n -> n instanceof org.objectweb.asm.tree.JumpInsnNode j
                                        && (j.getOpcode() == IFNULL || j.getOpcode() == IFNONNULL)) >= 2);
                check("factory checks stack and CodeSource",
                        hasCall(factory, "java/lang/Throwable", "getStackTrace", null)
                                && hasCall(factory, "java/security/ProtectionDomain",
                                        "getCodeSource", null));
            }
            ClassNode site = classes.get("zkm/fx/LongKeyFactoryFixture");
            check("reachable long-key bootstrap site present", site != null);
            if (site != null) {
                boolean bootstrap = hasCall(site, "x/y/c", "a",
                        "(JJLjava/lang/Object;)Lx/y/LongKeyState;");
                check("key site calls factory with ACONST_NULL owner",
                        bootstrap && count(site, n -> n instanceof InsnNode i
                                && i.getOpcode() == ACONST_NULL) >= 1);
            }
        }

        // --- 4. E4 MutableCallSite / SwitchPoint ------------------------------
        ClassNode e4 = classes.get("zkm/fx/E4CallSiteFixture");
        check("E4 call-site fixture class present", e4 != null);
        if (e4 != null) {
            check("real MutableCallSite + SwitchPoint allocation",
                    count(e4, n -> n instanceof TypeInsnNode t
                            && "java/lang/invoke/MutableCallSite".equals(t.desc)) >= 2
                            && count(e4, n -> n instanceof TypeInsnNode t
                                    && "java/lang/invoke/SwitchPoint".equals(t.desc)) >= 1);
            check("setTarget / guardWithTest / invalidate / syncAll emitted",
                    hasCall(e4, "java/lang/invoke/MutableCallSite", "setTarget", null)
                            && hasCall(e4, "java/lang/invoke/SwitchPoint", "guardWithTest", null)
                            && (hasCall(e4, "java/lang/invoke/SwitchPoint", "invalidate", null)
                                    || hasCall(e4, "java/lang/invoke/SwitchPoint",
                                            "invalidateAll", null))
                            && hasCall(e4, "java/lang/invoke/MutableCallSite", "syncAll", null));
        }

        // --- 5. indy / E3 / E5 -------------------------------------------------
        long allIndy = classes.values().stream().mapToLong(cn -> count(cn,
                n -> n instanceof InvokeDynamicInsnNode)).sum();
        check("invokedynamic call sites present in output classes", allIndy > 0,
                "sites=" + allIndy);
        ClassNode e3 = classes.get("zkm/fx/E3IndyFixture");
        check("E3 custom-BSM indy fixture present", e3 != null);
        if (e3 != null) {
            InvokeDynamicInsnNode call = first(e3, InvokeDynamicInsnNode.class);
            check("E3 indy uses a custom (4-arg) BSM",
                    call != null && call.bsm != null
                            && call.bsm.getDesc().startsWith("(Ljava/lang/invoke/MethodHandles$Lookup")
                            && call.bsm.getDesc().contains("Ljava/lang/Object;)Ljava/lang/invoke/CallSite;"));
        }
        ClassNode e5 = classes.get("zkm/fx/E5CircuitFixture");
        check("E5 arithmetic-circuit fixture present", e5 != null);
        if (e5 != null) {
            MethodNode predicate = method(e5, "predicate", "(I)Z");
            long circuit = predicate == null ? 0 : count(predicate, n -> {
                int op = n.getOpcode();
                return op == ISHL || op == IXOR || op == IAND || op == IOR
                        || op == ISUB || op == IUSHR;
            });
            check("E5 predicate is a nested arithmetic/boolean circuit", circuit >= 7,
                    "ops=" + circuit);
        }
        check("reflection pass routed generated helpers through indy (E3 metric)",
                report.metrics().getOrDefault("reflection.e3AllIndySites", 0L) > 0,
                "metric=" + report.metrics().get("reflection.e3AllIndySites"));
        check("control-flow pass installed real call site (E4 metric)",
                report.metrics().getOrDefault("controlflow.mutableCallSite", 0L) > 0);
        check("control-flow pass used arithmetic-circuit predicates (E5 metric)",
                report.metrics().getOrDefault("controlflow.arithmeticCircuit", 0L) > 0);

        // --- 6. reachability ---------------------------------------------------
        ClassNode app = null;
        MethodNode main = null;
        for (ClassNode candidate : classes.values()) {
            MethodNode found = method(candidate, "main", "([Ljava/lang/String;)V");
            if (found != null && !candidate.name.startsWith("com/aegisj/")) {
                app = candidate;
                main = found;
                break;
            }
        }
        check("application main still present", main != null,
                app == null ? "no renamed application main" : app.name);
        if (app != null) {
            check("fixture is reachable from application main",
                    hasCall(main, "zkm/fx/ZkmFixtureBootstrap", "touch", "()V"),
                    "owner=" + app.name);
        }
        byte[] fixtureBytes = readEntry(output, "zkm/fx/MemberIndyFixture.class");
        check("fixture classes land in the output JAR as real cleartext .class entries",
                fixtureBytes != null && fixtureBytes.length > 8 && fixtureBytes[0] == (byte) 0xCA);

        // --- 7. run the vendored adversary ------------------------------------
        runAdversary(work, output);

        System.out.printf("%n[zkm-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // -----------------------------------------------------------------
    // adversary
    // -----------------------------------------------------------------
    private static void runAdversary(Path work, Path jar) {
        Path sourceRoot = Path.of(VENDORED);
        if (!Files.isDirectory(sourceRoot)) sourceRoot = Path.of(ZKM_SRC);
        if (!Files.isDirectory(sourceRoot)) {
            blocked("ZKM deobfuscator source tree", "not found: " + sourceRoot);
            return;
        }
        Path advOut = work.resolve("zkm27-classes");
        try {
            Files.createDirectories(advOut);
            List<Path> sources;
            try (Stream<Path> stream = Files.list(sourceRoot)) {
                sources = stream.filter(p -> p.toString().endsWith(".java")).sorted().toList();
            }
            JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
            if (compiler == null) {
                blocked("ZKM deobfuscator compile", "no system JavaCompiler");
                return;
            }
            String cp = adversaryClasspath();
            List<String> argv = new ArrayList<>();
            argv.add("--release");
            argv.add("21");
            argv.add("-encoding");
            argv.add("UTF-8");
            argv.add("-cp");
            argv.add(cp);
            argv.add("-d");
            argv.add(advOut.toString());
            for (Path source : sources) argv.add(source.toString());
            int rc = compiler.run(null, null, null, argv.toArray(new String[0]));
            if (rc != 0) {
                blocked("ZKM deobfuscator compile", "javac exit=" + rc);
                return;
            }
            check("vendored ZKM-27 deobfuscator compiles in temp dir outside project", true);
            System.out.println("[zkm-test] adversary classes = " + advOut.toAbsolutePath());

            runPass("ZkmMemberIndyDeobfuscator", advOut, cp, work, jar, false);
            runPass("ZkmLongKeyEvaluator", advOut, cp, work, jar, true);
            runPass("ZkmStringDecryptor", advOut, cp, work, jar, true);
            runPass("ZkmDesHelperDeobfuscator", advOut, cp, work, jar, true);
            runPass("ZkmBootstrapSupportCleaner", advOut, cp, work, jar, true);
            runPass("ZkmFullDeobfuscator", advOut, cp, work, jar, true);
        } catch (Throwable t) {
            blocked("ZKM deobfuscator run", String.valueOf(t));
        }
    }

    private static void runPass(String simpleName, Path classes, String cp, Path work,
                                Path jar, boolean longKey) {
        Path report = work.resolve("adversary-" + simpleName);
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        if (longKey) {
            command.add("-Dopenvape.runtime.pkg=");
            command.add("-Dopenvape.runtime.state=x/y/c");
            command.add("-Dopenvape.runtime.stateInterface=x/y/LongKeyState");
            command.add("-Dopenvape.runtime.graph=x/y/d");
        }
        command.add("-cp");
        command.add(classes + System.getProperty("path.separator") + cp);
        command.add("unlegit.zkm." + simpleName);
        command.add(jar.toString());
        command.add(report.toString());
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            int exit = process.waitFor();
            String last = output.lines().filter(l -> !l.isBlank())
                    .reduce((a, b) -> b).orElse("<no output>");
            System.out.println("[ADVERSARY " + simpleName + "] exit=" + exit
                    + " last=" + last.replace('\t', ' '));
            for (String line : output.lines().limit(6).toList()) {
                System.out.println("    " + line.replace('\t', ' '));
            }
            check("adversary " + simpleName + " produced a report", Files.isDirectory(report));
        } catch (Throwable t) {
            blocked("adversary " + simpleName, String.valueOf(t));
        }
    }

    private static String adversaryClasspath() {
        String repo = Path.of(System.getProperty("user.home"), ".m2", "repository").toString();
        List<String> jars = new ArrayList<>();
        jars.add(findJar(Path.of(repo, "org", "ow2", "asm", "asm"), "asm"));
        jars.add(findJar(Path.of(repo, "org", "ow2", "asm", "asm-tree"), "asm-tree"));
        jars.add(findJar(Path.of(repo, "org", "ow2", "asm", "asm-analysis"), "asm-analysis"));
        jars.add(findJar(Path.of(repo, "org", "ow2", "asm", "asm-commons"), "asm-commons"));
        jars.add(findJar(Path.of(repo, "org", "ow2", "asm", "asm-util"), "asm-util"));
        return String.join(System.getProperty("path.separator"),
                jars.stream().filter(j -> j != null && !j.isBlank()).toList());
    }

    private static String findJar(Path dir, String prefix) {
        if (!Files.isDirectory(dir)) return "";
        try (Stream<Path> stream = Files.walk(dir)) {
            return stream.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".jar"))
                    .filter(p -> p.getFileName().toString().startsWith(prefix + "-"))
                    .sorted(Comparator.reverseOrder())
                    .map(Path::toString)
                    .findFirst().orElse("");
        } catch (Exception e) {
            return "";
        }
    }

    private static void blocked(String name, String reason) {
        System.out.println("[BLOCKED " + name + "] " + reason);
    }

    // -----------------------------------------------------------------
    // ASM helpers
    // -----------------------------------------------------------------
    private static Map<String, ClassNode> readClasses(Path jar) throws Exception {
        Map<String, ClassNode> result = new HashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (InputStream in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                try {
                    ClassNode node = new ClassNode(Opcodes.ASM9);
                    new ClassReader(bytes).accept(node,
                            ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                    result.put(node.name, node);
                } catch (Throwable ignored) {
                    // non-class payload entries are not part of this assertion set
                }
            }
        }
        return result;
    }

    private static byte[] readEntry(Path jar, String name) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(name);
            if (entry == null) return null;
            try (InputStream in = file.getInputStream(entry)) {
                return in.readAllBytes();
            }
        }
    }

    private static MethodNode method(ClassNode cn, String name, String desc) {
        if (cn == null) return null;
        for (MethodNode mn : cn.methods) {
            if (name.equals(mn.name) && desc.equals(mn.desc)) return mn;
        }
        return null;
    }

    private static <T extends AbstractInsnNode> T first(ClassNode cn, Class<T> type) {
        for (MethodNode mn : cn.methods) {
            T found = first(mn, type);
            if (found != null) return found;
        }
        return null;
    }

    private static <T extends AbstractInsnNode> T first(MethodNode mn, Class<T> type) {
        if (mn == null) return null;
        for (AbstractInsnNode n : mn.instructions) {
            if (type.isInstance(n)) return type.cast(n);
        }
        return null;
    }

    private static long count(ClassNode cn, java.util.function.Predicate<AbstractInsnNode> p) {
        long total = 0;
        for (MethodNode mn : cn.methods) total += count(mn, p);
        return total;
    }

    private static long count(MethodNode mn, java.util.function.Predicate<AbstractInsnNode> p) {
        if (mn == null || mn.instructions == null) return 0;
        long total = 0;
        for (AbstractInsnNode n : mn.instructions) if (p.test(n)) total++;
        return total;
    }

    private static boolean hasField(ClassNode cn, String desc) {
        return cn.fields.stream().anyMatch(f -> desc.equals(f.desc));
    }

    private static boolean hasFieldInsn(MethodNode mn, String name) {
        return count(mn, n -> n instanceof FieldInsnNode f && name.equals(f.name)) > 0;
    }

    private static boolean hasLdc(MethodNode mn, String value) {
        return count(mn, n -> n instanceof LdcInsnNode l && value.equals(l.cst)) > 0;
    }

    private static boolean hasInt(MethodNode mn, int value) {
        return count(mn, n -> n instanceof org.objectweb.asm.tree.IntInsnNode i
                && i.operand == value) > 0;
    }

    private static boolean hasCall(MethodNode mn, String owner, String name, String desc) {
        return count(mn, n -> n instanceof MethodInsnNode m
                && owner.equals(m.owner) && name.equals(m.name)
                && (desc == null || desc.equals(m.desc))) > 0;
    }

    private static boolean hasCall(ClassNode cn, String owner, String name, String desc) {
        for (MethodNode mn : cn.methods) if (hasCall(mn, owner, name, desc)) return true;
        return false;
    }

    private static int stateMethodsIastore(ClassNode cn, String name, String desc) {
        MethodNode mn = method(cn, name, desc);
        if (mn == null) return 0;
        return (int) count(mn, n -> n.getOpcode() == IASTORE);
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isBlank()) {
            System.out.println("        detail: " + detail);
        }
        if (passed) System.out.println("[PASS] " + description);
        else {
            failures++;
            System.out.println("[FAIL] " + description);
        }
    }
}
