package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.util.CodeSizeEstimator;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Random;

/**
 * Anti-LLM hardening pass: breaks the naming and control-flow signatures that make a
 * decompilation easy for a language model to summarise.
 *
 * <p>Four things are produced, all of them observable in the output JAR:</p>
 * <ol>
 *   <li>Four structurally different ALWAYS-FALSE predicates are rotated over ordinary
 *       methods (wrapping addition, XOR cancellation, a static field and a look-up switch).
 *       Module E already rotates its own four shapes; together an LLM cannot latch onto one
 *       recurring if-pattern.</li>
 *   <li>Unreachable landing pads contain harmless but misleading literals
 *       ({@code password}, {@code decrypt}, {@code AES key}, {@code license accepted}).</li>
 *   <li>A decoy helper class uses valid-but-different Object-like signatures
 *       ({@code toString(I)}, {@code hashCode(J)}, {@code equals(Object,int)}) and an
 *       AegisRuntime-like name. It is never invoked.</li>
 *   <li>A decoy source-map resource points at invented source files and method names.</li>
 * </ol>
 *
 * <p>The pass is idempotent: it is chained from module E (the last pass that walks every
 * ordinary method) and may additionally be registered in the PassManager by a caller; the
 * resource/class marker makes the second invocation a no-op.</p>
 */
public final class AiHardeningPass implements Pass, Opcodes {

    public static final String ID = "F-ai-hardening";
    public static final String DECOY_CLASS = "com/aegisj/decoy/AegisRuntimeCompat";
    public static final String SOURCE_MAP = "META-INF/aegisj/source-map.json";

    private static final String[] BAIT = {
            "password", "decrypt", "AES key", "license accepted"
    };

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Anti-LLM naming + control-flow hardening";
    }

    @Override
    public boolean enabled(Config config) {
        return config.controlFlow.antiLlmPatterns && config.profile.atLeast(Profile.HARD);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        if (!enabled(ctx.config)) return;
        // Guard against double registration (module E chaining + explicit PassManager slot).
        if (ctx.workspace.resources.containsKey(SOURCE_MAP)
                || ctx.workspace.classes.containsKey(DECOY_CLASS)) return;

        Config cfg = ctx.config;
        Random rnd = ctx.random.forPass(ID);
        int predicates = 0;

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            // Runtime, injected helpers and decoys are either frozen or generated later.
            if (cn.name.startsWith("com/aegisj/")) continue;
            if (cfg.isClassExcluded(cn.name)) continue;

            for (MethodNode mn : new ArrayList<>(cn.methods)) {
                if (mn == null || mn.name.equals("<init>") || mn.name.equals("<clinit>")) continue;
                if ((mn.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) continue;
                if (mn.instructions == null || mn.instructions.size() == 0) continue;
                // P55: the Code attribute is limited in bytes, so a body that already fills
                // the budget is not grown any further.
                if (!CodeSizeEstimator.withinBudget(mn)) continue;

                InsnList head = new InsnList();
                LabelNode dead = new LabelNode();
                LabelNode real = new LabelNode();
                addPredicate(predicates % 4, rnd, cn, mn, head, dead, real);
                head.add(real);
                mn.instructions.insert(head);
                predicates++;
            }
        }

        ctx.workspace.putClass(buildDecoy(rnd, cfg));
        ctx.workspace.resources.put(SOURCE_MAP, sourceMap(rnd).getBytes(StandardCharsets.UTF_8));

        ctx.metrics.increment("ai.opaque.predicates", predicates);
        ctx.metrics.increment("ai.decoy.classes", 1);
        ctx.metrics.increment("ai.decoy.resources", 1);
        if (cfg.verbose) {
            System.out.println("[aegisj] " + ID + ": " + predicates
                    + " shape-rotated predicates, decoy class + source map injected");
        }
    }

    // ---------------------------------------------------------------------
    // Always-false predicates (four distinct bytecode shapes)
    // ---------------------------------------------------------------------

    /**
     * Appends a never-taken branch to {@code dead}, a bait-only dead block, and the
     * {@code real} landing label. The operand stack is empty on both paths.
     *
     * <p>None of these shapes is a self-comparison such as {@code x != x} or
     * {@code longConst != longConst}: a peephole optimiser or a decompiler removes those
     * instantly. The arithmetic variants use wrapping identities over a parameter or a
     * side-effect-free identity hash; they never assume identity hashes are unique.</p>
     */
    private static void addPredicate(int shape, Random rnd, ClassNode owner, MethodNode method,
                                     InsnList out, LabelNode dead, LabelNode real) {
        switch (shape) {
            case 0 -> {
                emitStableValue(out, method, rnd);
                out.add(new InsnNode(DUP));
                int offset = nonzeroRandom(rnd);
                pushInt(out, offset);
                out.add(new InsnNode(IADD));
                pushInt(out, offset);
                out.add(new InsnNode(ISUB));
                out.add(new JumpInsnNode(IF_ICMPNE, dead));
            }
            case 1 -> {
                // A static field written twice with the same identityHashCode-derived value in
                // <clinit>. A one-PUTSTATIC inline assumption gets the wrong answer.
                String token = "aegisj$ai$field$" + Long.toHexString(rnd.nextLong());
                String field = identityField(owner, rnd, token);
                out.add(new FieldInsnNode(GETSTATIC, owner.name, field, "I"));
                emitIdentityHash(out, token);
                out.add(new JumpInsnNode(IF_ICMPNE, dead));
            }
            case 2 -> {
                emitStableValue(out, method, rnd);
                out.add(new InsnNode(DUP));
                int mask = nonzeroRandom(rnd);
                pushInt(out, mask);
                out.add(new InsnNode(IXOR));
                pushInt(out, mask);
                out.add(new InsnNode(IXOR));
                out.add(new JumpInsnNode(IF_ICMPNE, dead));
            }
            default -> {
                // Constant 0 is never one of the switch keys; the default lands on the
                // real path. A look-up switch is structurally unlike any if-template.
                int[] keys = {1, 2, 3};
                LabelNode[] targets = {dead, dead, dead};
                out.add(new InsnNode(ICONST_0));
                out.add(new LookupSwitchInsnNode(real, keys, targets));
            }
        }
        if (shape != 3) {
            // Skip the unreachable bait block on the real path.
            out.add(new JumpInsnNode(GOTO, real));
        }
        out.add(dead);
        addBait(out, rnd);
    }

    private static void emitIdentityHash(InsnList out, String literal) {
        out.add(new LdcInsnNode(literal));
        out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/System", "identityHashCode",
                "(Ljava/lang/Object;)I", false));
    }

    private static void emitStableValue(InsnList out, MethodNode method, Random rnd) {
        int slot = (method.access & ACC_STATIC) != 0 ? 0 : 1;
        for (Type argument : Type.getArgumentTypes(method.desc)) {
            switch (argument.getSort()) {
                case Type.INT -> {
                    out.add(new VarInsnNode(ILOAD, slot));
                    return;
                }
                case Type.LONG -> {
                    out.add(new VarInsnNode(LLOAD, slot));
                    out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Long", "hashCode",
                            "(J)I", false));
                    return;
                }
                case Type.FLOAT -> {
                    out.add(new VarInsnNode(FLOAD, slot));
                    out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Float", "floatToRawIntBits",
                            "(F)I", false));
                    return;
                }
                case Type.DOUBLE -> {
                    out.add(new VarInsnNode(DLOAD, slot));
                    out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Double", "doubleToRawLongBits",
                            "(D)J", false));
                    out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Long", "hashCode",
                            "(J)I", false));
                    return;
                }
                case Type.OBJECT, Type.ARRAY -> {
                    out.add(new VarInsnNode(ALOAD, slot));
                    out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/System", "identityHashCode",
                            "(Ljava/lang/Object;)I", false));
                    return;
                }
                default -> {
                }
            }
            slot += argument.getSize();
        }
        if ((method.access & ACC_STATIC) == 0) {
            out.add(new VarInsnNode(ALOAD, 0));
            out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/System", "identityHashCode",
                    "(Ljava/lang/Object;)I", false));
            return;
        }
        pushInt(out, nonzeroRandom(rnd));
    }

    private static int nonzeroRandom(Random rnd) {
        int value = rnd.nextInt();
        return value == 0 ? 1 : value;
    }

    /** Adds a private static int initialised twice from identityHashCode(token) in <clinit>. */
    private static String identityField(ClassNode cn, Random rnd, String token) {
        String name;
        do {
            name = "aj$id$" + Integer.toHexString(rnd.nextInt());
        } while (hasField(cn, name));
        int fieldAccess = com.aegisj.util.Injector.staticFieldAccess(cn,
                ACC_PRIVATE | ACC_SYNTHETIC);
        cn.fields.add(new FieldNode(fieldAccess, name, "I", null, null));
        MethodNode clinit = null;
        for (MethodNode m : cn.methods) {
            if ("<clinit>".equals(m.name)) { clinit = m; break; }
        }
        if (clinit == null) {
            clinit = new MethodNode(ACC_STATIC, "<clinit>", "()V", null, null);
            cn.methods.add(clinit);
        }
        InsnList writes = new InsnList();
        emitIdentityHash(writes, token);
        writes.add(new FieldInsnNode(PUTSTATIC, cn.name, name, "I"));
        emitIdentityHash(writes, token);
        writes.add(new FieldInsnNode(PUTSTATIC, cn.name, name, "I"));
        if (clinit.instructions.size() == 0) {
            clinit.instructions.add(writes);
            clinit.instructions.add(new InsnNode(RETURN));
        } else {
            clinit.instructions.insert(writes);
        }
        return name;
    }

    private static boolean hasField(ClassNode cn, String name) {
        for (FieldNode f : cn.fields) {
            if (name.equals(f.name)) return true;
        }
        return false;
    }

    private static void addBait(InsnList out, Random rnd) {
        for (String bait : BAIT) {
            out.add(new LdcInsnNode(bait));
            out.add(new InsnNode(POP));
            out.add(new LdcInsnNode("aegisj.key." + bait + "." + Long.toHexString(rnd.nextLong())));
            out.add(new InsnNode(POP));
        }
    }

    private static void pushInt(InsnList out, int v) {
        if (v >= -1 && v <= 5) {
            out.add(new InsnNode(ICONST_0 + v));
        } else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) {
            out.add(new org.objectweb.asm.tree.IntInsnNode(BIPUSH, v));
        } else {
            out.add(new org.objectweb.asm.tree.IntInsnNode(SIPUSH, v));
        }
    }

    // ---------------------------------------------------------------------
    // Decoy class
    // ---------------------------------------------------------------------

    private static ClassNode buildDecoy(Random rnd, Config cfg) {
        ClassNode cn = new ClassNode();
        cn.version = V17;
        cn.access = ACC_PUBLIC | ACC_SUPER;
        cn.name = DECOY_CLASS;
        cn.superName = "java/lang/Object";

        MethodNode ctor = new MethodNode(ACC_PUBLIC, "<init>", "()V", null, null);
        InsnList init = new InsnList();
        init.add(new VarInsnNode(ALOAD, 0));
        init.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false));
        init.add(new InsnNode(RETURN));
        ctor.instructions.add(init);
        cn.methods.add(ctor);

        if (cfg.bait.honeypots) {
            cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC | ACC_FINAL,
                    "PASSWORD", "Ljava/lang/String;", null, "hunter2"));
        }

        // Same simple names as java.lang.Object, but every descriptor differs, so these
        // are decoys rather than overrides and cannot change any real behaviour.
        addDecoyMethod(cn, ACC_PUBLIC | ACC_STATIC, "toString",
                "(I)Ljava/lang/String;", constString("runtime-ok"), rnd, 0);
        addDecoyMethod(cn, ACC_PUBLIC | ACC_STATIC, "hashCode", "(J)J", constLong(0L), rnd, 1);
        addDecoyMethod(cn, ACC_PUBLIC | ACC_STATIC, "equals",
                "(Ljava/lang/Object;I)Z", constInt(0), rnd, 2);
        if (cfg.bait.fakeDecryptors) {
            addDecoyMethod(cn, ACC_PUBLIC | ACC_STATIC, "decrypt",
                    "(Ljava/lang/String;)Ljava/lang/String;", constString("license accepted"), rnd, 3);
        }
        addDecoyMethod(cn, ACC_PUBLIC | ACC_STATIC, "licenseAccepted",
                "()Z", constInt(1), rnd, 0);
        return cn;
    }

    private static void addDecoyMethod(ClassNode cn, int access, String name, String desc,
                                       InsnList realBody, Random rnd, int shape) {
        MethodNode mn = new MethodNode(access, name, desc, null, null);
        LabelNode dead = new LabelNode();
        LabelNode real = new LabelNode();
        InsnList code = new InsnList();
        addPredicate(shape, rnd, cn, mn, code, dead, real);
        code.add(real);
        code.add(realBody);
        mn.instructions.add(code);
        mn.maxStack = 4;
        mn.maxLocals = 4;
        cn.methods.add(mn);
    }

    private static InsnList constString(String value) {
        InsnList out = new InsnList();
        out.add(new LdcInsnNode(value));
        out.add(new InsnNode(ARETURN));
        return out;
    }

    private static InsnList constLong(long value) {
        InsnList out = new InsnList();
        out.add(new LdcInsnNode(Long.valueOf(value)));
        out.add(new InsnNode(LRETURN));
        return out;
    }

    private static InsnList constInt(int value) {
        InsnList out = new InsnList();
        pushInt(out, value);
        out.add(new InsnNode(IRETURN));
        return out;
    }

    // ---------------------------------------------------------------------
    // Decoy source map
    // ---------------------------------------------------------------------

    /** Looks like a real source map; every name in it is invented. */
    private static String sourceMap(Random rnd) {
        String tag = Long.toHexString(rnd.nextLong());
        StringBuilder sb = new StringBuilder();
        sb.append("{\n")
                .append("  \"version\": 3,\n")
                .append("  \"file\": \"AegisRuntimeCompat.class\",\n")
                .append("  \"sourceRoot\": \"\",\n")
                .append("  \"sources\": [\n")
                .append("    \"com/aegisj/crypto/AesKeySchedule.java\",\n")
                .append("    \"com/aegisj/license/LicenseValidator.java\",\n")
                .append("    \"com/aegisj/runtime/PasswordDeriver.java\"\n")
                .append("  ],\n")
                .append("  \"sourcesContent\": [\n")
                .append("    \"static String decrypt(String password, String AES key) { return AES key; }\",\n")
                .append("    \"boolean license accepted = validate(password);\",\n")
                .append("    \"private static final String KEY = password + decrypt;\"\n")
                .append("  ],\n")
                .append("  \"names\": [\"decrypt\", \"password\", \"AES key\", \"license accepted\", ")
                .append("\"toString\", \"hashCode\", \"equals\", \"AegisRuntime\"],\n")
                .append("  \"mappings\": \"AAAA;AACA;AACA;AACA\",\n")
                .append("  \"buildTag\": \"").append(tag).append("\"\n")
                .append("}\n");
        return sb.toString();
    }

    // ---------------------------------------------------------------------
    // Anti-dump runtime (generated class, never present in AegisJ sources)
    // ---------------------------------------------------------------------

    /** Injected probe class. The name deliberately does not advertise its purpose. */
    public static final String PROBE = "com/aegisj/rt/EnvProbe";

    /**
     * Generates the runtime probe once per workspace. It is emitted as bytecode so the
     * obfuscator needs no JDK compiler at run time and so the detector logic is itself
     * absent from the tool's cleartext sources.
     */
    public static void installAntiDumpRuntime(PassContext ctx) {
        if (ctx.workspace.classes.containsKey(PROBE)) return;
        int policy = switch (ctx.config.integrity.responsePolicy) {
            case CORRUPT_STATE -> 1;
            case DELAYED -> 2;
            case CRASH -> 3;
            default -> 0; // SILENT_WRONG — wrong results, no crash
        };
        ClassNode cn = new ClassNode(Opcodes.ASM9);
        new ClassReader(buildProbe(policy)).accept(cn, ClassReader.SKIP_FRAMES);
        ctx.workspace.putClass(cn);
        // Nested runtime classes must ship with their outer class: a caller-check helper that
        // is compiled but not emitted turns every guarded decryptor into a poison path.
        for (String nested : new String[]{"CipherKit$CallContext"}) {
            String internal = "com/aegisj/rt/" + nested;
            if (ctx.workspace.classes.containsKey(internal)) continue;
            try (java.io.InputStream in = AiHardeningPass.class.getResourceAsStream(
                    "/com/aegisj/rt/" + nested + ".class")) {
                if (in == null) continue;
                ClassNode extra = new ClassNode(Opcodes.ASM9);
                new ClassReader(in).accept(extra, ClassReader.EXPAND_FRAMES);
                ctx.workspace.putClass(extra);
            } catch (java.io.IOException ignored) {
                // A runtime without this helper simply keeps the older decryptor shape.
            }
        }
        ctx.metrics.increment("controlflow.antiDumpRuntime");
    }

    private static byte[] buildProbe(int policy) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES);
        cw.visit(V17, ACC_PUBLIC | ACC_FINAL | ACC_SUPER, PROBE, null, "java/lang/Object", null);
        cw.visitField(ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "POLICY", "I", null,
                Integer.valueOf(policy)).visitEnd();

        MethodVisitor mv = cw.visitMethod(ACC_PRIVATE, "<init>", "()V", null, null);
        mv.visitCode();
        mv.visitVarInsn(ALOAD, 0);
        mv.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        mv.visitInsn(RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();

        buildInstrumented(cw);
        buildArgsPoison(cw);
        buildJarAgentPresent(cw);
        buildStackPoison(cw);
        buildCodeSourceOk(cw);
        buildRespond(cw);
        buildBeforeMain(cw);
        buildGuards(cw);

        cw.visitEnd();
        return cw.toByteArray();
    }

    /** Combines JVM arguments, agent jars, stack frames and CodeSource into one decision. */
    private static void buildInstrumented(ClassWriter cw) {
        MethodVisitor mv = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, "instrumented", "()Z", null, null);
        mv.visitCode();
        Label start = new Label();
        Label found = new Label();
        Label clean = new Label();
        Label handler = new Label();
        mv.visitLabel(start);
        // Marker set by an attached/premain agent that wants to be visible to the probe.
        mv.visitLdcInsn("aegisj.agent.marker");
        mv.visitMethodInsn(INVOKESTATIC, "java/lang/System", "getProperty",
                "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitJumpInsn(IFNONNULL, found);
        for (String probe : new String[]{"argsPoison", "jarAgentPresent", "stackPoison"}) {
            mv.visitMethodInsn(INVOKESTATIC, PROBE, probe, "()Z", false);
            mv.visitJumpInsn(IFNE, found);
        }
        // A dumped class loaded from a directory (not from the shipped JAR) fails this check.
        mv.visitMethodInsn(INVOKESTATIC, PROBE, "codeSourceOk", "()Z", false);
        mv.visitJumpInsn(IFNE, clean);
        mv.visitLabel(found);
        mv.visitInsn(ICONST_1);
        mv.visitInsn(IRETURN);
        mv.visitLabel(clean);
        mv.visitInsn(ICONST_0);
        mv.visitInsn(IRETURN);
        mv.visitLabel(handler);
        mv.visitInsn(ICONST_1); // fail closed: any detection error is treated as instrumented
        mv.visitInsn(IRETURN);
        mv.visitTryCatchBlock(start, clean, handler, "java/lang/Throwable");
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    /** Portable across HotSpot, OpenJ9 and GraalVM: the JVM publishes its real arguments. */
    private static void buildArgsPoison(ClassWriter cw) {
        MethodVisitor mv = cw.visitMethod(ACC_PRIVATE | ACC_STATIC, "argsPoison", "()Z", null, null);
        mv.visitCode();
        Label loop = new Label();
        Label done = new Label();
        Label found = new Label();
        mv.visitMethodInsn(INVOKESTATIC, "java/lang/management/ManagementFactory",
                "getRuntimeMXBean", "()Ljava/lang/management/RuntimeMXBean;", false);
        mv.visitMethodInsn(INVOKEINTERFACE, "java/lang/management/RuntimeMXBean",
                "getInputArguments", "()Ljava/util/List;", true);
        mv.visitVarInsn(ASTORE, 0);
        mv.visitVarInsn(ALOAD, 0);
        mv.visitMethodInsn(INVOKEINTERFACE, "java/util/List", "iterator",
                "()Ljava/util/Iterator;", true);
        mv.visitVarInsn(ASTORE, 1);
        mv.visitLabel(loop);
        mv.visitVarInsn(ALOAD, 1);
        mv.visitMethodInsn(INVOKEINTERFACE, "java/util/Iterator", "hasNext", "()Z", true);
        mv.visitJumpInsn(IFEQ, done);
        mv.visitVarInsn(ALOAD, 1);
        mv.visitMethodInsn(INVOKEINTERFACE, "java/util/Iterator", "next",
                "()Ljava/lang/Object;", true);
        mv.visitTypeInsn(CHECKCAST, "java/lang/String");
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "toLowerCase",
                "()Ljava/lang/String;", false);
        mv.visitVarInsn(ASTORE, 2);
        for (String needle : new String[]{"-javaagent", "-agentlib:", "-agentpath:",
                "-xrun", "jdwp", "-xdebug"}) {
            mv.visitVarInsn(ALOAD, 2);
            mv.visitLdcInsn(needle);
            mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "contains",
                    "(Ljava/lang/CharSequence;)Z", false);
            mv.visitJumpInsn(IFNE, found);
        }
        mv.visitJumpInsn(GOTO, loop);
        mv.visitLabel(found);
        mv.visitInsn(ICONST_1);
        mv.visitInsn(IRETURN);
        mv.visitLabel(done);
        mv.visitInsn(ICONST_0);
        mv.visitInsn(IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    /**
     * Class-presence check for instrumentation agents. {@code Class.forName} on the system
     * loader is portable across HotSpot, OpenJ9 and GraalVM, unlike internal JVM-only classes.
     * Agent jars are appended to the system class path, so their premain classes resolve here.
     */
    private static void buildJarAgentPresent(ClassWriter cw) {
        MethodVisitor mv = cw.visitMethod(ACC_PRIVATE | ACC_STATIC, "jarAgentPresent",
                "()Z", null, null);
        mv.visitCode();
        Label start = new Label();
        Label miss = new Label();
        Label handler = new Label();
        mv.visitLabel(start);
        // Do not list AegisJ's own tooling classes: they are present in the obfuscator JVM
        // that runs the self-tests and would make a clean run look instrumented.
        for (String candidate : new String[]{
                "probe.MarkerAgent", "DumpAgent", "AgentDumper"}) {
            mv.visitLdcInsn(candidate);
            mv.visitInsn(ICONST_0);
            mv.visitMethodInsn(INVOKESTATIC, "java/lang/ClassLoader", "getSystemClassLoader",
                    "()Ljava/lang/ClassLoader;", false);
            mv.visitMethodInsn(INVOKESTATIC, "java/lang/Class", "forName",
                    "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;", false);
            mv.visitInsn(POP);
            mv.visitInsn(ICONST_1);
            mv.visitInsn(IRETURN);
        }
        mv.visitLabel(miss);
        mv.visitInsn(ICONST_0);
        mv.visitInsn(IRETURN);
        // A missing agent class is the normal case; other failures fail closed upstream.
        mv.visitLabel(handler);
        mv.visitInsn(POP);
        mv.visitJumpInsn(GOTO, miss);
        mv.visitTryCatchBlock(start, miss, handler, "java/lang/ClassNotFoundException");
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    /** Detects instrumentation frames that are on the stack while the guard is executing. */
    private static void buildStackPoison(ClassWriter cw) {
        MethodVisitor mv = cw.visitMethod(ACC_PRIVATE | ACC_STATIC, "stackPoison",
                "()Z", null, null);
        mv.visitCode();
        Label loop = new Label();
        Label poison = new Label();
        Label done = new Label();
        mv.visitMethodInsn(INVOKESTATIC, "java/lang/Thread", "currentThread",
                "()Ljava/lang/Thread;", false);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/Thread", "getStackTrace",
                "()[Ljava/lang/StackTraceElement;", false);
        mv.visitVarInsn(ASTORE, 0);
        mv.visitInsn(ICONST_0);
        mv.visitVarInsn(ISTORE, 1);
        mv.visitLabel(loop);
        mv.visitVarInsn(ILOAD, 1);
        mv.visitVarInsn(ALOAD, 0);
        mv.visitInsn(ARRAYLENGTH);
        mv.visitJumpInsn(IF_ICMPGE, done);
        mv.visitVarInsn(ALOAD, 0);
        mv.visitVarInsn(ILOAD, 1);
        mv.visitInsn(AALOAD);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/StackTraceElement", "getClassName",
                "()Ljava/lang/String;", false);
        mv.visitVarInsn(ASTORE, 2);
        for (String marker : new String[]{"sun.instrument.", "java.lang.instrument.",
                "DumpAgent", "ClassFileTransformer"}) {
            mv.visitVarInsn(ALOAD, 2);
            mv.visitLdcInsn(marker);
            mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "contains",
                    "(Ljava/lang/CharSequence;)Z", false);
            mv.visitJumpInsn(IFNE, poison);
        }
        mv.visitIincInsn(1, 1);
        mv.visitJumpInsn(GOTO, loop);
        mv.visitLabel(poison);
        mv.visitInsn(ICONST_1);
        mv.visitInsn(IRETURN);
        mv.visitLabel(done);
        mv.visitInsn(ICONST_0);
        mv.visitInsn(IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    /** A real (non-dumped) class comes from a JAR CodeSource, not from a dump directory. */
    private static void buildCodeSourceOk(ClassWriter cw) {
        MethodVisitor mv = cw.visitMethod(ACC_PRIVATE | ACC_STATIC, "codeSourceOk",
                "()Z", null, null);
        mv.visitCode();
        Label bad = new Label();
        Label ok = new Label();
        Label hasSource = new Label();
        Label hasUrl = new Label();
        mv.visitLdcInsn(PROBE.replace('/', '.'));
        mv.visitMethodInsn(INVOKESTATIC, "java/lang/Class", "forName",
                "(Ljava/lang/String;)Ljava/lang/Class;", false);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/Class", "getProtectionDomain",
                "()Ljava/security/ProtectionDomain;", false);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/security/ProtectionDomain", "getCodeSource",
                "()Ljava/security/CodeSource;", false);
        mv.visitVarInsn(ASTORE, 0);
        mv.visitVarInsn(ALOAD, 0);
        mv.visitJumpInsn(IFNULL, ok); // custom class loaders define classes without a CodeSource
        mv.visitLabel(hasSource);
        mv.visitVarInsn(ALOAD, 0);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/security/CodeSource", "getLocation",
                "()Ljava/net/URL;", false);
        mv.visitVarInsn(ASTORE, 1);
        mv.visitVarInsn(ALOAD, 1);
        mv.visitJumpInsn(IFNULL, ok);
        mv.visitLabel(hasUrl);
        mv.visitVarInsn(ALOAD, 1);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/net/URL", "getProtocol",
                "()Ljava/lang/String;", false);
        mv.visitLdcInsn("file");
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "equalsIgnoreCase",
                "(Ljava/lang/String;)Z", false);
        mv.visitJumpInsn(IFEQ, ok);
        mv.visitVarInsn(ALOAD, 1);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/net/URL", "toString",
                "()Ljava/lang/String;", false);
        mv.visitLdcInsn(".jar");
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/String", "endsWith",
                "(Ljava/lang/String;)Z", false);
        mv.visitJumpInsn(IFEQ, bad); // dumped from an exploded directory
        mv.visitLabel(ok);
        mv.visitInsn(ICONST_1);
        mv.visitInsn(IRETURN);
        mv.visitLabel(bad);
        mv.visitInsn(ICONST_0);
        mv.visitInsn(IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private static void buildRespond(ClassWriter cw) {
        MethodVisitor mv = cw.visitMethod(ACC_PRIVATE | ACC_STATIC, "respond", "()V", null, null);
        mv.visitCode();
        Label notCorrupt = new Label();
        Label notCrash = new Label();
        Label done = new Label();
        mv.visitFieldInsn(GETSTATIC, PROBE, "POLICY", "I");
        mv.visitInsn(ICONST_1);
        mv.visitJumpInsn(IF_ICMPNE, notCorrupt);
        mv.visitLdcInsn("anti-dump");
        mv.visitMethodInsn(INVOKESTATIC, "com/aegisj/rt/AegisIntegrity", "respond",
                "(Ljava/lang/String;)V", false);
        mv.visitJumpInsn(GOTO, done);
        mv.visitLabel(notCorrupt);
        mv.visitFieldInsn(GETSTATIC, PROBE, "POLICY", "I");
        mv.visitInsn(ICONST_3);
        mv.visitJumpInsn(IF_ICMPNE, notCrash);
        mv.visitMethodInsn(INVOKESTATIC, "java/lang/Runtime", "getRuntime",
                "()Ljava/lang/Runtime;", false);
        mv.visitIntInsn(BIPUSH, 7);
        mv.visitMethodInsn(INVOKEVIRTUAL, "java/lang/Runtime", "halt", "(I)V", false);
        mv.visitLabel(notCrash);
        mv.visitLabel(done);
        mv.visitInsn(RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private static void buildBeforeMain(ClassWriter cw) {
        MethodVisitor mv = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, "beforeMain", "()V", null, null);
        mv.visitCode();
        Label real = new Label();
        mv.visitMethodInsn(INVOKESTATIC, PROBE, "instrumented", "()Z", false);
        mv.visitJumpInsn(IFEQ, real);
        mv.visitMethodInsn(INVOKESTATIC, PROBE, "respond", "()V", false);
        mv.visitLabel(real);
        mv.visitInsn(RETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private static void buildGuards(ClassWriter cw) {
        MethodVisitor mv = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, "guardBoolean",
                "(Z)Z", null, null);
        mv.visitCode();
        Label poison = new Label();
        Label real = new Label();
        Label one = new Label();
        mv.visitVarInsn(ILOAD, 0);
        mv.visitVarInsn(ISTORE, 1);
        mv.visitMethodInsn(INVOKESTATIC, PROBE, "instrumented", "()Z", false);
        mv.visitJumpInsn(IFEQ, real);
        mv.visitMethodInsn(INVOKESTATIC, PROBE, "respond", "()V", false);
        mv.visitVarInsn(ILOAD, 1);
        mv.visitJumpInsn(IFEQ, one);
        mv.visitInsn(ICONST_0);
        mv.visitInsn(IRETURN);
        mv.visitLabel(one);
        mv.visitInsn(ICONST_1);
        mv.visitInsn(IRETURN);
        mv.visitLabel(real);
        mv.visitVarInsn(ILOAD, 1);
        mv.visitInsn(IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();

        mv = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, "guardString",
                "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();
        Label realString = new Label();
        mv.visitVarInsn(ALOAD, 0);
        mv.visitVarInsn(ASTORE, 1);
        mv.visitMethodInsn(INVOKESTATIC, PROBE, "instrumented", "()Z", false);
        mv.visitJumpInsn(IFEQ, realString);
        mv.visitMethodInsn(INVOKESTATIC, PROBE, "respond", "()V", false);
        mv.visitLdcInsn("AEGISJ-POISONED-RESULT");
        mv.visitInsn(ARETURN);
        mv.visitLabel(realString);
        mv.visitVarInsn(ALOAD, 1);
        mv.visitInsn(ARETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    /** Kept for tests/tooling that want to recognise the bait without parsing bytecode. */
    public static String[] baitStrings() {
        return BAIT.clone();
    }
}
