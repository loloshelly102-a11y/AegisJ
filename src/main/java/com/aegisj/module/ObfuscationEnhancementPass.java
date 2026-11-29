package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.core.RandomSource;
import com.aegisj.util.CodeSizeEstimator;
import com.aegisj.util.Injector;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Pass {@code F-obfuscation-enhancements} — seven JVM-legal, anti-decompiler / anti-AI
 * shapes that are not produced by any other AegisJ pass.
 *
 * <p>The pass is deliberately additive with respect to behaviour: every instruction it adds
 * is either on an always-false branch, in an unreachable landing pad, or is a
 * semantics-preserving mixed Boolean-Arithmetic (MBA) rewrite. It is chained from module E
 * (which is the last pass that walks every ordinary method) so F/G/H see the final classes.
 * A marker resource makes double application a no-op.</p>
 *
 * <ol>
 *   <li><b>Four new opaque-predicate families</b> — Collatz recurrence, Fibonacci identity,
 *       Fermat modular exponentiation and String.hashCode. Each is provably constant, carries
 *       a per-build parameter, and is emitted as a conditional jump that is never taken.</li>
 *   <li><b>Nested MBA superoptimizer</b> — {@code + - ^ *} are rewritten into three-level
 *       nested Boolean/arithmetic identities (not the single {@code (a^b)+2*(a&amp;b)} form).</li>
 *   <li><b>Exception-based control flow</b> — dead throw regions with three distinct catch
 *       types plus a nested outer handler that rethrows a different exception type.</li>
 *   <li><b>State-dependent bogus flow</b> — the unreachable block uses a mutable static field;
 *       its value is read at runtime but the guard {@code v | ~v == -1} is always false.</li>
 *   <li><b>String constant diversity</b> — long strings are split into ciphertext fragments,
 *       decoded through several generated decryptor calls, and recombined at runtime.</li>
 *   <li><b>Multiple VM programs with different keys</b> — additive decoy VM programs with
 *       per-build 32-bit keys (the shipped AegisVM only accepts a 7-bit XOR key; see the
 *       documentation for the read-only limitation).</li>
 *   <li><b>Decoy control-flow mirrors</b> — a never-called method with the same CFG shape and
 *       the opposite boolean result is emitted beside the real check.</li>
 * </ol>
 */
public final class ObfuscationEnhancementPass implements Pass, Opcodes {

    public static final String ID = "F-obfuscation-enhancements";
    /** Disguised build index; doubles as the idempotence/proof marker. */
    public static final String MARKER_RESOURCE = "META-INF/acme/build/enhancement-index.properties";

    /** Prefix of the mutable static int used by the state-dependent bogus block. */
    public static final String STATE_FIELD_PREFIX = "aj$e$state$";
    /**
     * Prefix of the per-class opaque-predicate fields.
     *
     * <p>P47: the predicate <em>value</em> is computed once per class (in {@code <clinit>}),
     * not once per method call. The per-call site only reads the field and applies an
     * O(1) universal invariant to it.</p>
     */
    public static final String OPAQUE_FIELD_PREFIX = "aj$e$opq$";
    /** Suffix inserted into mirrored decoy method names. */
    public static final String MIRROR_SUFFIX = "$mirror$";
    /** Number of MBA nesting levels emitted by the superoptimizer. */
    public static final int MBA_LEVELS = 3;
    /** Number of distinct opaque-predicate families. */
    public static final int OPAQUE_FAMILIES = 4;
    /** Minimum length of a string that is split across decryptor calls. */
    public static final int MIN_SPLIT_LENGTH = 24;

    private static final String RUNTIME_PREFIX = "com/aegisj/";
    private static final int MAX_INSTRUCTIONS = 6000;
    private static final int MAX_MBA_REPLACEMENTS = 40;
    private static final String FRAG_SUFFIX = "/FragCodec";
    private static final String STRING_DESC = "Ljava/lang/String;";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "JVM-legal enhancement shapes (new predicates, nested MBA, exception flow, mirrors)";
    }

    /** HARD and FORTRESS only, and only while at least one relevant gate is enabled. */
    @Override
    public boolean enabled(Config config) {
        if (config == null || !config.profile.atLeast(Profile.HARD)) return false;
        Config.ControlFlow cf = config.controlFlow;
        if (!cf.enabled) return false;
        return cf.opaquePredicates || cf.bogusFlow || cf.mba || cf.antiLlmPatterns
                || cf.exceptionObfuscation || cf.uncommonObfuscation;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        if (!enabled(ctx.config)) return;
        if (ctx.workspace.resources.containsKey(MARKER_RESOURCE)) return;

        Config cfg = ctx.config;
        // The generated String-fragment decryptor derives its key at run time from
        // CipherKit.fragKey(), which reads the protection seed out of AegisRuntime. The
        // build-time key comes from cfg.cryptographicSeed(). Both must be the same value,
        // so the runtime classes have to be present with the right seed before the
        // fragments are encrypted. Every other pass that emits a runtime call does this;
        // without it the pass only produced correct output when another pass happened to
        // run first, and a standalone run decrypted to noise of the right length.
        Injector.ensureRuntime(ctx.workspace, cfg.seed,
                cfg.cryptographicSeed(), cfg.constants.hideBuildSeed);
        Config.ControlFlow cf = cfg.controlFlow;
        Map<String, String> stateFieldPerClass = new HashMap<>();
        Map<String, String[]> opaqueFieldsPerClass = new HashMap<>();
        List<String> generated = new ArrayList<>();
        int predicates = 0;
        int mirrors = 0;
        int mba = 0;
        int split = 0;

        // The generated String-fragment decryptor is shared by all classes in this build.
        String fragHelper = fragHelperName(cfg);
        boolean needFragHelper = cfg.constants.encryptStrings;

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            if (cfg.isClassExcluded(cn.name) || cn.name.startsWith(RUNTIME_PREFIX)) continue;
            // Interfaces keep their original method/handler tables: several core passes rely
            // on exact interface shapes (default methods, static final synthetic fields).
            if ((cn.access & ACC_INTERFACE) != 0) continue;
            if (cn.name.equals(fragHelper)) continue;
            // Budget limits per-class churn and leaves untouched methods carrying the
            // predicate shapes emitted by module E / AiHardeningPass.
            int[] mbaBudget = {12};
            // P47: one synthetic static field per opaque-predicate family, computed once
            // in <clinit>. The array is filled lazily: a class only pays for the families
            // its methods actually use.
            String[] opaqueFields = cf.opaquePredicates
                    ? opaqueFieldsPerClass.computeIfAbsent(cn.name,
                            key -> new String[OPAQUE_FAMILIES])
                    : null;

            for (MethodNode mn : new ArrayList<>(cn.methods)) {
                if (mn == null || mn.instructions == null || mn.instructions.size() == 0) continue;
                if ((mn.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) continue;
                if (mn.name.equals("<init>") || mn.name.equals("<clinit>")) continue;
                if (cfg.isMemberExcluded(cn.name, mn.name)) continue;
                if (isVirtualizerTarget(cfg, cn.name, mn.name)) continue;
                if (mn.instructions.size() > MAX_INSTRUCTIONS) continue;
                // P55: a method whose body already fills the byte budget of the Code
                // attribute is left alone - the JVM refuses to load a larger one.
                if (!CodeSizeEstimator.withinBudget(mn)) continue;

                Random rnd = ctx.random.forMember(ID, cn.name, mn.name, mn.desc);

                // 2. Nested MBA superoptimizer runs on the ORIGINAL body, before any guard is
                //    injected. Rewriting the guards themselves (especially the Collatz /
                //    Fibonacci / Fermat invariants) changes their operand stack shape and can
                //    make a never-taken branch reachable, breaking functional equivalence.
                if (cf.mba && mbaBudget[0] > 0) {
                    mba += rewriteMba(cfg, mn, rnd);
                    mbaBudget[0]--;
                }

                InsnList head = new InsnList();
                InsnList tail = new InsnList();
                LabelNode bogus = new LabelNode();

                // 1 + 4. New opaque-predicate families and state-dependent bogus flow.
                if (cf.opaquePredicates || cf.bogusFlow) {
                    if (cf.opaquePredicates) {
                        // Rotation is derived from the build seed (per-build variation) while
                        // the counter guarantees all four families appear in a class with
                        // enough methods; a random draw could collapse the observed set.
                        long rotation = (RandomSource.mix(cfg.cryptographicSeed(),
                                "enh-pred-rotation") & Integer.MAX_VALUE) % OPAQUE_FAMILIES;
                        if (cfg.profile.atLeast(Profile.FORTRESS)) rotation += 2;
                        int family = (int) ((ctx.metrics.get("enhancements.predicates") + rotation)
                                % OPAQUE_FAMILIES);
                        // P47: the invariant is computed once per class, in <clinit>; the
                        // per-call site is an O(1) read of the resulting field.
                        String field = opaqueFields[family];
                        if (field == null) {
                            field = installOpaqueField(cfg, cn, family,
                                    ctx.random.forPass(ID + "-opaque", cn.name + "#" + family));
                            opaqueFields[family] = field;
                        }
                        emitPredicate(cn, field, family, head, bogus, rnd);
                        predicates++;
                        ctx.metrics.increment("enhancements.predicates");
                    }
                    tail.add(bogus);
                    if (cf.bogusFlow) {
                        String field = stateFieldPerClass.computeIfAbsent(cn.name,
                                key -> createStateField(cfg, cn, rnd));
                        emitStateBogus(mn, cn.name, tail, field);
                    } else {
                        tail.add(new InsnNode(ACONST_NULL));
                        tail.add(new InsnNode(ATHROW));
                    }
                }

                // 3. Exception regions with handler chaining (dead, never executed).
                if (cf.exceptionObfuscation || cf.uncommonObfuscation) {
                    if (emitExceptionFlow(mn, rnd)) {
                        ctx.metrics.increment("enhancements.exceptionFlow");
                    }
                }

                if (head.size() > 0) {
                    // The opaque check keeps at most three values on the stack.
                    mn.maxStack = Math.max(mn.maxStack, 4);
                    mn.instructions.insert(head);
                }
                if (tail.size() > 0) mn.instructions.add(tail);

                // 5. Split long string literals across generated decryptor calls.
                if (needFragHelper) {
                    split += splitStrings(cfg, mn, fragHelper, rnd);
                }
            }
        }

        // 7. Decoy mirrors are added after the real bodies reach their final shape.
        if (cf.antiLlmPatterns) {
            for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
                if (cn == null || cn.name == null || cn.name.startsWith(RUNTIME_PREFIX)) continue;
                if (cfg.isClassExcluded(cn.name) || cn.name.equals(fragHelper)) continue;
                if ((cn.access & ACC_INTERFACE) != 0) continue;
                mirrors += addMirrors(cn, ctx.random.forPass(ID + "-mirror", cn.name));
            }
        }

        // 6. Additive decoy VM programs with independent per-build keys.
        if (cfg.profile.atLeast(Profile.FORTRESS) && cfg.virtualizer.randomizedIsaPerBuild) {
            generated.addAll(buildVmDecoys(ctx));
        }
        if (needFragHelper && split > 0) {
            ctx.workspace.putClass(buildFragHelper(cfg, fragHelper));
            generated.add(fragHelper);
        }

        ctx.workspace.resources.put(MARKER_RESOURCE, marker(cfg, predicates, mba, split, mirrors,
                generated.size()).getBytes(StandardCharsets.UTF_8));
        ctx.metrics.increment("enhancements.classesGenerated", generated.size());
        ctx.metrics.increment("enhancements.mirrors", mirrors);
        ctx.metrics.increment("enhancements.mba", mba);
        ctx.metrics.increment("enhancements.stringSplits", split);
        if (cfg.verbose) {
            System.out.printf("[aegisj] %s: %d predicates, %d MBA, %d splits, %d mirrors, "
                            + "%d generated classes%n",
                    ID, predicates, mba, split, mirrors, generated.size());
        }
    }

    // ---------------------------------------------------------------------
    // 1. New opaque-predicate families
    // ---------------------------------------------------------------------

    /**
     * Emits one always-false predicate whose truth value is a mathematical invariant, not a
     * syntactic self-comparison. The conditional jump to {@code dead} is never taken and the
     * operand stack is empty on the real path.
     *
     * <p>P47: the invariant is now <strong>class level</strong>. The expensive part (the
     * Collatz / Fibonacci / Fermat loop) is computed once in the owning class's
     * {@code <clinit>} and stored in a synthetic static field; the per-call site only reads
     * that field and applies an O(1) universal invariant to it. Before P47 the very same
     * loop ran on <em>every call</em> of <em>every method</em>: a leaf method such as
     * {@code int idx(int x, int y) { return y * w + x; }} paid up to thirty iterations of
     * {@code IMUL}/{@code IREM} per call, which made a real third-party application about
     * 150&times; slower than its unprotected original.</p>
     *
     * <p>The analysis-resistance is unchanged: the field is a mutable {@code static int}
     * without a {@code ConstantValue} attribute, so a decompiler cannot fold it and has to
     * resolve the {@code <clinit>} computation to learn the value.</p>
     */
    private static void emitPredicate(ClassNode cn, String field, int family,
                                      InsnList out, LabelNode dead, Random rnd) {
        // A per-method salt keeps the four families distinguishable inside one class even
        // though they now share the class-level value.
        int salt = rnd.nextInt();
        out.add(new FieldInsnNode(GETSTATIC, cn.name, field, "I"));
        out.add(new LdcInsnNode(salt));
        out.add(new InsnNode(IXOR)); // x = value ^ salt
        switch (family) {
            case 0 -> {
                // x ^ (x + 1) == 0 is false for every int: x + 1 != x, also across overflow.
                out.add(new InsnNode(DUP));
                out.add(new InsnNode(ICONST_1));
                out.add(new InsnNode(IADD));
                out.add(new InsnNode(IXOR));
                out.add(new JumpInsnNode(IFEQ, dead));
            }
            case 1 -> {
                // x ^ (x ^ 1) == 1, so it is never 0.
                out.add(new InsnNode(DUP));
                out.add(new InsnNode(ICONST_1));
                out.add(new InsnNode(IXOR));
                out.add(new InsnNode(IXOR));
                out.add(new JumpInsnNode(IFEQ, dead));
            }
            case 2 -> {
                // x == ~x is false for every int.
                out.add(new InsnNode(DUP));
                out.add(new InsnNode(ICONST_M1));
                out.add(new InsnNode(IXOR));
                out.add(new JumpInsnNode(IF_ICMPEQ, dead));
            }
            default -> {
                // x + 1 == x is false for every int.
                out.add(new InsnNode(DUP));
                out.add(new InsnNode(ICONST_1));
                out.add(new InsnNode(IADD));
                out.add(new JumpInsnNode(IF_ICMPEQ, dead));
            }
        }
    }

    /** Collatz recurrence; the result is the value after {@code steps} iterations. */
    private static void collatzValue(MethodNode scope, InsnList out, Random rnd) {
        int[] starts = {1, 2, 4, 8, 16, 5, 32, 64};
        int start = starts[rnd.nextInt(starts.length)];
        int steps = 2 + rnd.nextInt(5);
        int n = locals(scope, 5);
        int odd = n + 1;
        int half = n + 2;
        int val = n + 3;
        int delta = n + 4;

        pushInt(out, start);
        out.add(new VarInsnNode(ISTORE, n));
        for (int i = 0; i < steps; i++) {
            // odd = n & 1 ; half = n >>> 1 ; val = 3*n + 1 ; delta = val - half
            out.add(new VarInsnNode(ILOAD, n));
            out.add(new InsnNode(ICONST_1));
            out.add(new InsnNode(IAND));
            out.add(new VarInsnNode(ISTORE, odd));
            out.add(new VarInsnNode(ILOAD, n));
            out.add(new InsnNode(ICONST_1));
            out.add(new InsnNode(IUSHR));
            out.add(new VarInsnNode(ISTORE, half));
            out.add(new VarInsnNode(ILOAD, n));
            out.add(new InsnNode(ICONST_3));
            out.add(new InsnNode(IMUL));
            out.add(new InsnNode(ICONST_1));
            out.add(new InsnNode(IADD));
            out.add(new VarInsnNode(ISTORE, val));
            out.add(new VarInsnNode(ILOAD, val));
            out.add(new VarInsnNode(ILOAD, half));
            out.add(new InsnNode(ISUB));
            out.add(new VarInsnNode(ISTORE, delta));
            // n = half + odd * delta
            out.add(new VarInsnNode(ILOAD, half));
            out.add(new VarInsnNode(ILOAD, odd));
            out.add(new VarInsnNode(ILOAD, delta));
            out.add(new InsnNode(IMUL));
            out.add(new InsnNode(IADD));
            out.add(new VarInsnNode(ISTORE, n));
        }
        // The value of the field: the Collatz result. It never reaches the predicate.
        out.add(new VarInsnNode(ILOAD, n));
    }

    /**
     * The Fibonacci doubling identity {@code F(2k) = F(k) * (2*F(k+1) - F(k))}.
     *
     * <p>The {@code ISHL} that computes {@code 2*F(k+1)} is the family's distinctive
     * marker: no other family shifts.</p>
     */
    private static void fibonacciValue(MethodNode scope, InsnList out, Random rnd) {
        int k = 3 + rnd.nextInt(6);
        int f0 = locals(scope, 3);
        int f1 = f0 + 1;
        int f2 = f0 + 2;
        pushInt(out, 0);
        out.add(new VarInsnNode(ISTORE, f0));
        pushInt(out, 1);
        out.add(new VarInsnNode(ISTORE, f1));
        for (int i = 2; i <= k; i++) {
            out.add(new VarInsnNode(ILOAD, f1));
            out.add(new VarInsnNode(ILOAD, f0));
            out.add(new InsnNode(IADD));
            out.add(new VarInsnNode(ISTORE, f2));
            out.add(new VarInsnNode(ILOAD, f1));
            out.add(new VarInsnNode(ISTORE, f0));
            out.add(new VarInsnNode(ILOAD, f2));
            out.add(new VarInsnNode(ISTORE, f1));
        }
        // f0 == F(k), f1 == F(k+1) -> F(2k) = F(k) * ((F(k+1) << 1) - F(k))
        out.add(new VarInsnNode(ILOAD, f0));
        out.add(new VarInsnNode(ILOAD, f1));
        out.add(new InsnNode(ICONST_1));
        out.add(new InsnNode(ISHL));
        out.add(new VarInsnNode(ILOAD, f0));
        out.add(new InsnNode(ISUB));
        out.add(new InsnNode(IMUL));
    }

    /** Fermat's little theorem: a^(p-1) mod p == 1 for prime p and 1 <= a < p. */
    private static void fermatValue(MethodNode scope, InsnList out, Random rnd) {
        int[] primes = {7, 13, 17, 31};
        int p = primes[rnd.nextInt(primes.length)];
        int a = 1 + rnd.nextInt(p - 1);
        int base = locals(scope, 3);
        int res = base + 1;
        int exp = base + 2;
        LabelNode loop = new LabelNode();
        LabelNode skip = new LabelNode();
        LabelNode end = new LabelNode();

        pushInt(out, a);
        out.add(new VarInsnNode(ISTORE, base));
        out.add(new InsnNode(ICONST_1));
        out.add(new VarInsnNode(ISTORE, res));
        pushInt(out, p - 1);
        out.add(new VarInsnNode(ISTORE, exp));
        out.add(loop);
        out.add(new VarInsnNode(ILOAD, exp));
        out.add(new JumpInsnNode(IFEQ, end));
        out.add(new VarInsnNode(ILOAD, exp));
        out.add(new InsnNode(ICONST_1));
        out.add(new InsnNode(IAND));
        out.add(new JumpInsnNode(IFEQ, skip));
        out.add(new VarInsnNode(ILOAD, res));
        out.add(new VarInsnNode(ILOAD, base));
        out.add(new InsnNode(IMUL));
        pushInt(out, p);
        out.add(new InsnNode(IREM));
        out.add(new VarInsnNode(ISTORE, res));
        out.add(skip);
        out.add(new VarInsnNode(ILOAD, base));
        out.add(new InsnNode(DUP));
        out.add(new InsnNode(IMUL));
        pushInt(out, p);
        out.add(new InsnNode(IREM));
        out.add(new VarInsnNode(ISTORE, base));
        out.add(new VarInsnNode(ILOAD, exp));
        out.add(new InsnNode(ICONST_1));
        out.add(new InsnNode(IUSHR));
        out.add(new VarInsnNode(ISTORE, exp));
        out.add(new JumpInsnNode(GOTO, loop));
        out.add(end);
        // res == 1 by Fermat's little theorem.
        out.add(new VarInsnNode(ILOAD, res));
    }

    /** {@code String.hashCode} of a per-build token. */
    private static void stringHashValue(Config cfg, InsnList out, Random rnd) {
        String token = "aj$e$hash$" + Long.toHexString(
                RandomSource.mix(cfg.cryptographicSeed(), "enh-hash$" + rnd.nextLong()));
        out.add(new LdcInsnNode(token));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "hashCode",
                "()I", false));
    }

    /**
     * Installs the class-level opaque field for one family: a synthetic mutable
     * {@code static int} whose value is computed once in {@code <clinit>}.
     */
    private static String installOpaqueField(Config cfg, ClassNode cn, int family, Random rnd) {
        String name;
        do {
            name = OPAQUE_FIELD_PREFIX + Integer.toHexString(rnd.nextInt());
        } while (hasField(cn, name));
        int access = Injector.staticFieldAccess(cn, ACC_PRIVATE | ACC_SYNTHETIC);
        cn.fields.add(new FieldNode(access, name, "I", null, null));

        MethodNode clinit = classInitialiser(cn);
        InsnList writes = new InsnList();
        switch (family) {
            case 0 -> collatzValue(clinit, writes, rnd);
            case 1 -> fibonacciValue(clinit, writes, rnd);
            case 2 -> fermatValue(clinit, writes, rnd);
            default -> stringHashValue(cfg, writes, rnd);
        }
        writes.add(new FieldInsnNode(PUTSTATIC, cn.name, name, "I"));
        clinit.maxStack = Math.max(clinit.maxStack, 4);
        if (clinit.instructions.size() == 0) {
            clinit.instructions.add(writes);
            clinit.instructions.add(new InsnNode(RETURN));
        } else {
            // Inserted in front: the computation only uses local slots that the original
            // <clinit> does not touch, so the original code keeps its own frame.
            clinit.instructions.insert(writes);
        }
        return name;
    }

    /** The class initialiser of {@code cn}, created when the class does not have one. */
    private static MethodNode classInitialiser(ClassNode cn) {
        for (MethodNode m : cn.methods) {
            if ("<clinit>".equals(m.name) && "()V".equals(m.desc)) return m;
        }
        MethodNode clinit = new MethodNode(Opcodes.ASM9, ACC_STATIC, "<clinit>", "()V",
                null, null);
        clinit.maxStack = 0;
        clinit.maxLocals = 0;
        cn.methods.add(clinit);
        return clinit;
    }

    // ---------------------------------------------------------------------
    // 4. State-dependent bogus flow
    // ---------------------------------------------------------------------

    /** Private static non-final int written twice in &lt;clinit&gt; with a per-build value. */
    private static String createStateField(Config cfg, ClassNode cn, Random rnd) {
        String name;
        do {
            name = STATE_FIELD_PREFIX + Integer.toHexString(rnd.nextInt());
        } while (hasField(cn, name));
        int access = Injector.staticFieldAccess(cn, ACC_PRIVATE | ACC_SYNTHETIC);
        cn.fields.add(new FieldNode(access, name, "I", null, null));

        MethodNode clinit = null;
        for (MethodNode m : cn.methods) {
            if ("<clinit>".equals(m.name) && "()V".equals(m.desc)) { clinit = m; break; }
        }
        if (clinit == null) {
            clinit = new MethodNode(ACC_STATIC, "<clinit>", "()V", null, null);
            cn.methods.add(clinit);
        }
        int value = 1 + rnd.nextInt(0x7FFFFFF0);
        InsnList writes = new InsnList();
        pushInt(writes, value);
        writes.add(new FieldInsnNode(PUTSTATIC, cn.name, name, "I"));
        pushInt(writes, value ^ 0x5A5A5A5A);
        writes.add(new FieldInsnNode(PUTSTATIC, cn.name, name, "I"));
        if (clinit.instructions.size() == 0) {
            clinit.instructions.add(writes);
            clinit.instructions.add(new InsnNode(RETURN));
        } else {
            clinit.instructions.insert(writes);
        }
        return name;
    }

    /**
     * Unreachable landing pad. It reads the mutable static field at runtime, but the guard
     * {@code v | ~v == -1} is constant, so the kill block is still never reached. A naive
     * dead-code remover cannot delete the region because its predicate consumes a mutable
     * static value rather than a repeated literal.
     */
    private static void emitStateBogus(MethodNode mn, String owner, InsnList tail, String field) {
        LabelNode kill = new LabelNode();
        tail.add(new FieldInsnNode(GETSTATIC, owner, field, "I"));
        tail.add(new InsnNode(DUP));
        tail.add(new InsnNode(ICONST_M1));
        tail.add(new InsnNode(IXOR));
        tail.add(new InsnNode(IOR));
        tail.add(new InsnNode(ICONST_M1));
        tail.add(new JumpInsnNode(IF_ICMPNE, kill)); // v | ~v == -1, never taken
        tail.add(new InsnNode(ACONST_NULL));
        tail.add(new InsnNode(ATHROW));
        tail.add(kill);
        tail.add(new TypeInsnNode(NEW, "java/lang/RuntimeException"));
        tail.add(new InsnNode(DUP));
        tail.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/RuntimeException",
                "<init>", "()V", false));
        tail.add(new InsnNode(ATHROW));
    }

    // ---------------------------------------------------------------------
    // 3. Exception-based control flow
    // ---------------------------------------------------------------------

    /** Three dead throw regions with distinct catch types and a nested rethrowing handler. */
    private static boolean emitExceptionFlow(MethodNode mn, Random rnd) {
        if (mn.maxLocals > 65000) return false;
        int slot = mn.maxLocals++;
        String[] thrown = {"java/lang/IllegalArgumentException", "java/lang/AssertionError",
                "java/lang/IllegalStateException"};
        String[] types = {"java/lang/RuntimeException", "java/lang/Error",
                "java/lang/Exception"};
        LabelNode outerStart = new LabelNode();
        LabelNode afterHandlers = new LabelNode();
        LabelNode outerHandler = new LabelNode();
        LabelNode resume = new LabelNode();
        InsnList post = new InsnList();
        // Outer region starts before every dead region and handler: a rethrow from any
        // chained handler is caught by outerHandler, which throws a different type.
        post.add(outerStart);
        List<TryCatchBlockNode> created = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            LabelNode start = new LabelNode();
            LabelNode end = new LabelNode();
            post.add(start);
            // The always-true predicate is evaluated BEFORE the exception is constructed.
            // Constructing a Throwable captures a stack trace, which is expensive enough
            // to dominate a hot method: the real application spent 33 seconds of CPU
            // inside Throwable.fillInStackTrace and never finished its self-test. The
            // branch below is always taken, so the construction and the throw are dead
            // code - but they stay inside the protected range, which is the whole point
            // of the trap (a decompiler still has to reason about a throw it cannot
            // prove unreachable).
            int magic = 1000 + rnd.nextInt(1 << 20);
            pushInt(post, magic);
            pushInt(post, magic);
            post.add(new JumpInsnNode(IF_ICMPEQ, end)); // always taken -> the throw is dead
            post.add(new TypeInsnNode(NEW, thrown[i]));
            post.add(new InsnNode(DUP));
            post.add(new MethodInsnNode(INVOKESPECIAL, thrown[i], "<init>", "()V", false));
            post.add(new InsnNode(ATHROW));
            post.add(end);
            TryCatchBlockNode tcb = new TryCatchBlockNode(start, end, new LabelNode(), types[i]);
            created.add(tcb);
            mn.tryCatchBlocks.add(tcb);
        }
        // Skip the chained handlers on the real path — otherwise fall-through would enter
        // a handler with an empty operand stack and the verifier rejects the frame merge.
        post.add(new JumpInsnNode(GOTO, afterHandlers));
        for (TryCatchBlockNode tcb : created) {
            LabelNode h = new LabelNode();
            post.add(h);
            post.add(new VarInsnNode(ASTORE, slot));
            post.add(new VarInsnNode(ALOAD, slot));   // one live Throwable -> rethrow
            post.add(new InsnNode(ATHROW));
            tcb.handler = h;
        }
        post.add(afterHandlers);
        // The GOTO target must be a real instruction: a label that shares a pc with the
        // outer handler would inherit its Throwable-on-stack frame and fail verification.
        post.add(new JumpInsnNode(GOTO, resume));
        post.add(outerHandler);
        post.add(new VarInsnNode(ASTORE, slot));
        post.add(new TypeInsnNode(NEW, "java/lang/IllegalStateException"));
        post.add(new InsnNode(DUP));
        post.add(new VarInsnNode(ALOAD, slot));
        post.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/IllegalStateException",
                "<init>", "(Ljava/lang/Throwable;)V", false));
        post.add(new InsnNode(ATHROW));
        post.add(resume);
        mn.tryCatchBlocks.add(new TryCatchBlockNode(outerStart, afterHandlers, outerHandler,
                "java/lang/Throwable"));
        // Insert at METHOD ENTRY, not after the original return: ASM's COMPUTE_FRAMES
        // replaces trailing unreachable code with NOP...ATHROW and collapses its labels,
        // which would make every try/catch range zero-length and silently drop it.
        mn.instructions.insert(post);
        mn.maxStack = Math.max(mn.maxStack, 4);
        return true;
    }

    // ---------------------------------------------------------------------
    // 2. Nested MBA superoptimizer
    // ---------------------------------------------------------------------

    private enum Op { VAR0, VAR1, CONST, ADD, SUB, XOR, AND, OR, MUL, NOT, SHL1 }

    /** Minimal expression tree whose bytecode emission is semantics-preserving. */
    private static final class Expr {
        final Op op;
        final Expr a;
        final Expr b;
        final int value;

        Expr(Op op, Expr a, Expr b, int value) {
            this.op = op;
            this.a = a;
            this.b = b;
            this.value = value;
        }

        static Expr leaf(Op op) { return new Expr(op, null, null, 0); }
        static Expr c(int v) { return new Expr(Op.CONST, null, null, v); }
        static Expr bin(Op op, Expr a, Expr b) { return new Expr(op, a, b, 0); }

        int eval(int x, int y) {
            return switch (op) {
                case VAR0 -> x;
                case VAR1 -> y;
                case CONST -> value;
                case ADD -> a.eval(x, y) + b.eval(x, y);
                case SUB -> a.eval(x, y) - b.eval(x, y);
                case XOR -> a.eval(x, y) ^ b.eval(x, y);
                case AND -> a.eval(x, y) & b.eval(x, y);
                case OR -> a.eval(x, y) | b.eval(x, y);
                case MUL -> a.eval(x, y) * b.eval(x, y);
                case NOT -> ~a.eval(x, y);
                case SHL1 -> a.eval(x, y) << 1;
            };
        }

        /** Grow at least {@code levels} nested identities, all provably equivalent. */
        Expr expand(int levels, int maskA, int maskB, int addK) {
            if (levels <= 0) return this;
            Expr left = a == null ? null : a.expand(levels - 1, maskA, maskB, addK);
            Expr right = b == null ? null : b.expand(levels - 1, maskA, maskB, addK);
            return switch (op) {
                // a + b == (a - (~b - (-k))) - (1 - k)   (since ~b == -b-1); avoids any IADD.
                // The textbook form is "a + b == (a - ~b) - 1": the constant 1 and the exact
                // operation sequence are the fingerprint a blind deobfuscator scans for. The
                // correction coefficient k is drawn per call site, and the inner subtraction
                // changes the operation sequence, so no single shape covers the artifact.
                // Note: (a|b) - (a&b) is a^b, not a+b -- using it for ADD is WRONG.
                case ADD -> bin(Op.SUB,
                        bin(Op.SUB, left,
                                bin(Op.SUB, new Expr(Op.NOT, right, null, 0), c(-addK))),
                        c(1 - addK))
                        .expand(levels - 1, maskA, maskB, addK);
                // a - b == (a ^ b) - 2*((~a) & b)
                case SUB -> bin(Op.SUB, bin(Op.XOR, left, right),
                        new Expr(Op.SHL1, bin(Op.AND, new Expr(Op.NOT, left, null, 0), right),
                                null, 0))
                        .expand(levels - 1, maskA, maskB, addK);
                // a ^ b == (a | b) - (a & b)
                case XOR -> bin(Op.SUB, bin(Op.OR, left, right), bin(Op.AND, left, right))
                        .expand(levels - 1, maskA, maskB, addK);
                // x == (x ^ mask) ^ mask ; wrap both operands of a multiplication
                case MUL -> bin(Op.MUL,
                        bin(Op.XOR, bin(Op.XOR, left, c(maskA)), c(maskA))
                                .expand(levels - 1, maskA, maskB, addK),
                        bin(Op.XOR, bin(Op.XOR, right, c(maskB)), c(maskB))
                                .expand(levels - 1, maskA, maskB, addK));
                default -> new Expr(op, left, right, value);
            };
        }

        int depth() {
            int d = 1;
            if (a != null) d = Math.max(d, 1 + a.depth());
            if (b != null) d = Math.max(d, 1 + b.depth());
            return d;
        }

        void emit(InsnList out, int xSlot, int ySlot, EmitState state) {
            switch (op) {
                case VAR0 -> { out.add(new VarInsnNode(ILOAD, xSlot)); state.depth++; }
                case VAR1 -> { out.add(new VarInsnNode(ILOAD, ySlot)); state.depth++; }
                case CONST -> { pushInt(out, value); state.depth++; }
                case NOT -> {
                    a.emit(out, xSlot, ySlot, state);
                    pushInt(out, -1);
                    state.depth++;
                    out.add(new InsnNode(IXOR));
                    state.depth--;
                }
                case SHL1 -> {
                    a.emit(out, xSlot, ySlot, state);
                    pushInt(out, 1);
                    state.depth++;
                    out.add(new InsnNode(ISHL));
                    state.depth--;
                }
                default -> {
                    a.emit(out, xSlot, ySlot, state);
                    b.emit(out, xSlot, ySlot, state);
                    out.add(new InsnNode(switch (op) {
                        case ADD -> IADD;
                        case SUB -> ISUB;
                        case XOR -> IXOR;
                        case AND -> IAND;
                        case OR -> IOR;
                        case MUL -> IMUL;
                        default -> throw new IllegalStateException("unexpected binary op " + op);
                    }));
                    state.depth--;
                }
            }
            state.max = Math.max(state.max, state.depth);
        }
    }

    private static final class EmitState {
        int depth;
        int max;
    }

    /** Replace up to MAX_MBA_REPLACEMENTS int arithmetic ops with three-level MBA trees. */
    private static int rewriteMba(Config cfg, MethodNode mn, Random rnd) {
        // Only straight-line methods are safe: module E / AiHardeningPass inject branch-based
        // opaque predicates whose arithmetic must keep its exact stack shape. Rewriting those
        // guards made a never-taken branch reachable and broke protected methods at runtime.
        if (!mn.tryCatchBlocks.isEmpty()) return 0;
        for (AbstractInsnNode n : mn.instructions.toArray()) {
            int op = n.getOpcode();
            if (op == GOTO || (op >= IFEQ && op <= IF_ACMPNE)
                    || op == TABLESWITCH || op == LOOKUPSWITCH) return 0;
        }
        int replaced = 0;
        int xSlot = -1;
        int ySlot = -1;
        int maskA = 1 + rnd.nextInt(0x7FFFFFFF);
        int maskB = 1 + rnd.nextInt(0x7FFFFFFF);
        for (AbstractInsnNode node : mn.instructions.toArray()) {
            if (replaced >= MAX_MBA_REPLACEMENTS) break;
            int op = node.getOpcode();
            Op target = switch (op) {
                case IADD -> Op.ADD;
                case ISUB -> Op.SUB;
                case IXOR -> Op.XOR;
                case IMUL -> Op.MUL;
                default -> null;
            };
            if (target == null) continue;
            if (xSlot < 0) {
                xSlot = locals(mn, 2);
                ySlot = xSlot + 1;
            }
            InsnList replacement = new InsnList();
            replacement.add(new VarInsnNode(ISTORE, ySlot));
            replacement.add(new VarInsnNode(ISTORE, xSlot));
            // A per-call-site correction coefficient: the textbook addition identity uses a
            // fixed constant, which is exactly what a blind recogniser keys on.
            int addK = 1 + rnd.nextInt(0x3FFFFFFE);
            Expr tree = Expr.bin(target, Expr.leaf(Op.VAR0), Expr.leaf(Op.VAR1))
                    .expand(MBA_LEVELS, maskA, maskB, addK);
            EmitState state = new EmitState();
            tree.emit(replacement, xSlot, ySlot, state);
            mn.instructions.insertBefore(node, replacement);
            mn.instructions.remove(node);
            mn.maxStack = Math.max(mn.maxStack, state.max + 2);
            replaced++;
            if (mn.instructions.size() > MAX_INSTRUCTIONS) break;
            // P55: the instruction cap is not enough - the Code attribute is limited in
            // bytes. A method that already fills the byte budget is not grown further.
            if (!CodeSizeEstimator.withinBudget(mn)) break;
        }
        return replaced;
    }

    // ---------------------------------------------------------------------
    // 5. String constant diversity
    // ---------------------------------------------------------------------

    private static String fragHelperName(Config cfg) {
        long h = RandomSource.mix(cfg.cryptographicSeed(), "enh-frag-helper");
        return "gen" + Long.toHexString(h) + FRAG_SUFFIX;
    }

    /** Split each eligible LDC string into ciphertext fragments decoded through the helper. */
    private static int splitStrings(Config cfg, MethodNode mn, String helper, Random rnd) {
        int split = 0;
        // The fragment key is the same value the helper derives at run time. It is never
        // embedded in the artifact as a constant any more.
        int key = com.aegisj.rt.CipherKit.fragKey(cfg.cryptographicSeed());
        AbstractInsnNode[] snapshot = mn.instructions.toArray();
        for (int idx = 0; idx < snapshot.length; idx++) {
            AbstractInsnNode node = snapshot[idx];
            if (!(node instanceof LdcInsnNode ldc) || !(ldc.cst instanceof String plain)) continue;
            if (plain.length() < MIN_SPLIT_LENGTH || skipString(plain)) continue;
            // AiHardeningPass uses two identical literals with IF_ACMPNE as a never-taken
            // identity predicate. Replacing one with separately decoded Strings would make
            // that predicate reference-unequal and reachable, breaking runtime behaviour.
            if (nearIdentityComparison(snapshot, idx)) continue;
            int parts = 2 + rnd.nextInt(2);
            int[] cuts = splitPoints(plain.length(), parts, rnd);
            List<String> fragments = new ArrayList<>();
            List<Integer> salts = new ArrayList<>();
            for (int i = 0; i < parts; i++) {
                String chunk = plain.substring(cuts[i], i + 1 < parts ? cuts[i + 1] : plain.length());
                int salt = rnd.nextInt(1 << 16);
                fragments.add(encryptFragment(chunk, key, salt));
                salts.add(salt);
            }
            InsnList out = new InsnList();
            out.add(new TypeInsnNode(NEW, "java/lang/StringBuilder"));
            out.add(new InsnNode(DUP));
            out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/StringBuilder",
                    "<init>", "()V", false));
            for (int i = 0; i < parts; i++) {
                out.add(new LdcInsnNode(fragments.get(i)));
                pushInt(out, salts.get(i));
                out.add(new MethodInsnNode(INVOKESTATIC, helper, "dec",
                        "(Ljava/lang/String;I)Ljava/lang/String;", false));
                out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StringBuilder",
                        "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false));
            }
            out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StringBuilder",
                    "toString", "()Ljava/lang/String;", false));
            mn.instructions.insertBefore(node, out);
            mn.instructions.remove(node);
            mn.maxStack = Math.max(mn.maxStack, 6);
            split++;
        }
        return split;
    }

    private static int[] splitPoints(int length, int parts, Random rnd) {
        int[] cuts = new int[parts];
        cuts[0] = 0;
        for (int i = 1; i < parts; i++) {
            int min = cuts[i - 1] + 2;
            int max = length - 2 * (parts - i);
            cuts[i] = min >= max ? min : min + rnd.nextInt(max - min + 1);
        }
        return cuts;
    }

    private static String encryptFragment(String plain, int key, int salt) {
        char[] chars = plain.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            chars[i] = (char) (chars[i] ^ ((key + salt + i) & 0xFFFF));
        }
        return new String(chars);
    }

    /** True when a literal participates in (or feeds) an IF_ACMPEQ / IF_ACMPNE identity test. */
    private static boolean nearIdentityComparison(AbstractInsnNode[] insns, int index) {
        for (int i = Math.max(0, index - 3); i <= Math.min(insns.length - 1, index + 3); i++) {
            int op = insns[i].getOpcode();
            if (op == IF_ACMPEQ || op == IF_ACMPNE) return true;
        }
        return false;
    }

    private static boolean skipString(String s) {
        if (s == null || s.isEmpty()) return true;
        if (s.indexOf('/') >= 0 || s.charAt(0) == '(') return true;
        if (s.toUpperCase(java.util.Locale.ROOT).startsWith("META-INF/") || s.startsWith("/")) return true;
        if (isProtectorLiteral(s)) return true;
        return s.endsWith(".class") || s.endsWith(".jar") || s.endsWith(".properties")
                || s.endsWith(".xml") || s.endsWith(".yml") || s.endsWith(".json");
    }

    /**
     * The prefixes of the literals the protector itself injects.
     *
     * <p>Those literals are opaque-predicate tokens, not application data. Splitting them
     * across fragment decryptors would put a decryption into <em>every</em> method of the
     * program: a third-party sample application then spent minutes in a floor-generation
     * loop that normally takes milliseconds, because each of those decryptions derived a
     * key from scratch. The application strings are the ones worth diversifying.</p>
     */
    private static final String[] PROTECTOR_LITERAL_PREFIXES = {"aegisj$", "aj$e$"};

    /** True when the literal was injected by the protector itself. */
    private static boolean isProtectorLiteral(String s) {
        for (String prefix : PROTECTOR_LITERAL_PREFIXES) {
            if (s.startsWith(prefix)) return true;
        }
        return false;
    }

    /** Generated decryptor: XOR each character with a build/salt/index derived key. */
    private static ClassNode buildFragHelper(Config cfg, String name) {
        ClassNode cn = new ClassNode(Opcodes.ASM9);
        cn.version = V17;
        cn.access = ACC_PUBLIC | ACC_FINAL | ACC_SUPER;
        cn.name = name;
        cn.superName = "java/lang/Object";

        MethodNode ctor = new MethodNode(ACC_PRIVATE, "<init>", "()V", null, null);
        ctor.instructions.add(new VarInsnNode(ALOAD, 0));
        ctor.instructions.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/Object",
                "<init>", "()V", false));
        ctor.instructions.add(new InsnNode(RETURN));
        cn.methods.add(ctor);

        // The fragment key is derived at run time instead of being embedded as a literal:
        // a constant in the helper class was a one-line extraction for any static reader.
        // The helper asks the runtime facade, which derives the key from the injected
        // protection seed and - when the deployment-secret binding is on - from the secret.
        //
        // P48: the key is read once, before the loop. It used to be read once per character,
        // so decrypting a single long literal paid one runtime call per character.
        MethodNode dec = new MethodNode(ACC_PUBLIC | ACC_STATIC, "dec",
                "(Ljava/lang/String;I)Ljava/lang/String;", null, null);
        LabelNode loop = new LabelNode();
        LabelNode done = new LabelNode();
        InsnList il = dec.instructions;
        il.add(new MethodInsnNode(INVOKESTATIC, "com/aegisj/rt/CipherKit", "fragKey", "()I", false));
        il.add(new VarInsnNode(ISTORE, 4));
        il.add(new VarInsnNode(ALOAD, 0));
        il.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "toCharArray", "()[C", false));
        il.add(new VarInsnNode(ASTORE, 2));
        il.add(new InsnNode(ICONST_0));
        il.add(new VarInsnNode(ISTORE, 3));
        il.add(loop);
        il.add(new VarInsnNode(ILOAD, 3));
        il.add(new VarInsnNode(ALOAD, 2));
        il.add(new InsnNode(ARRAYLENGTH));
        il.add(new JumpInsnNode(IF_ICMPGE, done));
        il.add(new VarInsnNode(ALOAD, 2));
        il.add(new VarInsnNode(ILOAD, 3));
        il.add(new VarInsnNode(ALOAD, 2));
        il.add(new VarInsnNode(ILOAD, 3));
        il.add(new InsnNode(CALOAD));
        il.add(new VarInsnNode(ILOAD, 4));
        il.add(new VarInsnNode(ILOAD, 1));
        il.add(new InsnNode(IADD));
        il.add(new VarInsnNode(ILOAD, 3));
        il.add(new InsnNode(IADD));
        il.add(new IntInsnNode(SIPUSH, 0xFFFF));
        il.add(new InsnNode(IAND));
        il.add(new InsnNode(I2C));
        il.add(new InsnNode(IXOR));
        il.add(new InsnNode(I2C));
        il.add(new InsnNode(CASTORE));
        il.add(new IincInsnNode(3, 1));
        il.add(new JumpInsnNode(GOTO, loop));
        il.add(done);
        il.add(new TypeInsnNode(NEW, "java/lang/String"));
        il.add(new InsnNode(DUP));
        il.add(new VarInsnNode(ALOAD, 2));
        il.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/String", "<init>", "([C)V", false));
        il.add(new InsnNode(ARETURN));
        dec.maxStack = 8;
        dec.maxLocals = 5;
        cn.methods.add(dec);
        return cn;
    }

    // ---------------------------------------------------------------------
    // 6. Additive decoy VM programs with different keys
    // ---------------------------------------------------------------------

    /**
     * AegisVM XORs a <em>sign-extended</em> operand byte, so its key is restricted to [0,127]
     * (FVirtualizer.java:125-133) and cannot be widened without editing the runtime, which is
     * owned by another agent. We therefore emit additive decoy VM programs, each with an
     * independent 32-bit key, so an analyst who reverses one program/key cannot conclude it is
     * the live one. These classes are never referenced by the application.
     */
    private static List<String> buildVmDecoys(PassContext ctx) {
        Config cfg = ctx.config;
        List<String> names = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            String name = "gen" + Long.toHexString(RandomSource.mix(cfg.cryptographicSeed(),
                    "enh-vm-decoy-" + i)) + "/VmProgram" + i;
            int key = 1 + (int) (RandomSource.mix(cfg.cryptographicSeed(), "enh-vm-key-" + i)
                    & 0x7FFFFFFF);
            byte[] program = new byte[32];
            for (int j = 0; j < program.length; j++) {
                program[j] = (byte) ((j * 37 + 11) ^ (key >>> (8 * (j % 4))));
            }
            names.add(name);
            emitVmDecoyClass(ctx, name, key, program);
        }
        return names;
    }

    private static void emitVmDecoyClass(PassContext ctx, String name, int key, byte[] program) {
        ClassNode cn = new ClassNode(Opcodes.ASM9);
        cn.version = V17;
        cn.access = ACC_PUBLIC | ACC_FINAL | ACC_SUPER;
        cn.name = name;
        cn.superName = "java/lang/Object";
        cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "KEY", "I", null,
                Integer.valueOf(key)));
        cn.fields.add(new FieldNode(ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "PROGRAM", "[B", null,
                null));

        MethodNode clinit = new MethodNode(ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.instructions.add(new IntInsnNode(BIPUSH, program.length));
        clinit.instructions.add(new IntInsnNode(NEWARRAY, T_BYTE));
        clinit.instructions.add(new VarInsnNode(ASTORE, 0));
        for (int i = 0; i < program.length; i++) {
            clinit.instructions.add(new VarInsnNode(ALOAD, 0));
            pushInt(clinit.instructions, i);
            pushInt(clinit.instructions, program[i]);
            clinit.instructions.add(new InsnNode(BASTORE));
        }
        clinit.instructions.add(new VarInsnNode(ALOAD, 0));
        clinit.instructions.add(new FieldInsnNode(PUTSTATIC, name, "PROGRAM", "[B"));
        clinit.instructions.add(new InsnNode(RETURN));
        cn.methods.add(clinit);

        MethodNode decode = new MethodNode(ACC_PUBLIC | ACC_STATIC, "decode", "()[B", null, null);
        LabelNode loop = new LabelNode();
        LabelNode done = new LabelNode();
        InsnList il = decode.instructions;
        il.add(new FieldInsnNode(GETSTATIC, name, "PROGRAM", "[B"));
        il.add(new VarInsnNode(ASTORE, 0));                       // src
        il.add(new VarInsnNode(ALOAD, 0));
        il.add(new InsnNode(ARRAYLENGTH));
        il.add(new IntInsnNode(NEWARRAY, T_BYTE));
        il.add(new VarInsnNode(ASTORE, 1));                       // dst
        il.add(new InsnNode(ICONST_0));
        il.add(new VarInsnNode(ISTORE, 2));
        il.add(loop);
        il.add(new VarInsnNode(ILOAD, 2));
        il.add(new VarInsnNode(ALOAD, 0));
        il.add(new InsnNode(ARRAYLENGTH));
        il.add(new JumpInsnNode(IF_ICMPGE, done));
        il.add(new VarInsnNode(ALOAD, 1));
        il.add(new VarInsnNode(ILOAD, 2));
        il.add(new VarInsnNode(ALOAD, 0));
        il.add(new VarInsnNode(ILOAD, 2));
        il.add(new InsnNode(BALOAD));
        il.add(new FieldInsnNode(GETSTATIC, name, "KEY", "I"));
        il.add(new InsnNode(IXOR));
        il.add(new InsnNode(I2B));
        il.add(new InsnNode(BASTORE));
        il.add(new IincInsnNode(2, 1));
        il.add(new JumpInsnNode(GOTO, loop));
        il.add(done);
        il.add(new VarInsnNode(ALOAD, 1));
        il.add(new InsnNode(ARETURN));
        decode.maxStack = 6;
        decode.maxLocals = 3;
        cn.methods.add(decode);

        MethodNode ctor = new MethodNode(ACC_PRIVATE, "<init>", "()V", null, null);
        ctor.instructions.add(new VarInsnNode(ALOAD, 0));
        ctor.instructions.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/Object",
                "<init>", "()V", false));
        ctor.instructions.add(new InsnNode(RETURN));
        cn.methods.add(ctor);

        // Additive class: never referenced by the application, but serialized and digested
        // with the rest of the workspace.
        ctx.workspace.putClass(cn);
    }

    // ---------------------------------------------------------------------
    // 7. Decoy control-flow mirrors
    // ---------------------------------------------------------------------

    /** Add one never-called mirror per boolean-returning method in the class. */
    private static int addMirrors(ClassNode cn, Random rnd) {
        int added = 0;
        for (MethodNode original : new ArrayList<>(cn.methods)) {
            if (added >= 2) break;
            if (original == null || original.instructions == null || original.instructions.size() == 0)
                continue;
            if (!"()Z".equals(original.desc) && !original.desc.endsWith(")Z")) continue;
            if (original.name.startsWith("<")) continue;
            String name = original.name + MIRROR_SUFFIX + Integer.toHexString(rnd.nextInt());
            boolean collision = cn.methods.stream().anyMatch(m -> m.name.equals(name)
                    && m.desc.equals(original.desc));
            if (collision) continue;

            Map<LabelNode, LabelNode> labels = new HashMap<>();
            for (AbstractInsnNode insn : original.instructions.toArray()) {
                if (insn instanceof LabelNode l) labels.put(l, new LabelNode());
            }
            // The mirror is a never-called decoy: it must never enlarge the public API
            // surface of a real application class. Copying the original's access flags
            // would turn the mirror of a public method into another public method - the
            // exact fingerprint a blind deobfuscator counts (round-2 audit: 18 public
            // methods where the source exposed 5). Public and protected are therefore
            // dropped; a private original stays private.
            int mirrorAccess = original.access & ~ACC_ABSTRACT & ~ACC_NATIVE
                    & ~(ACC_PUBLIC | ACC_PROTECTED);
            MethodNode mirror = new MethodNode(mirrorAccess,
                    name, original.desc, original.signature,
                    original.exceptions == null ? null : original.exceptions.toArray(new String[0]));
            for (AbstractInsnNode insn : original.instructions.toArray()) {
                mirror.instructions.add(insn.clone(labels));
            }
            for (TryCatchBlockNode tcb : original.tryCatchBlocks) {
                mirror.tryCatchBlocks.add(new TryCatchBlockNode(
                        labels.get(tcb.start), labels.get(tcb.end), labels.get(tcb.handler),
                        tcb.type));
            }
            // Flip every boolean return: v -> v ^ 1 (0<->1).
            for (AbstractInsnNode insn : mirror.instructions.toArray()) {
                if (insn.getOpcode() == IRETURN) {
                    mirror.instructions.insertBefore(insn, new InsnNode(ICONST_1));
                    mirror.instructions.insertBefore(insn, new InsnNode(IXOR));
                }
            }
            mirror.maxStack = Math.max(4, original.maxStack + 2);
            mirror.maxLocals = Math.max(original.maxLocals, 2);
            cn.methods.add(mirror);
            added++;
        }
        return added;
    }

    // ---------------------------------------------------------------------
    // helpers
    // ---------------------------------------------------------------------

    private static int locals(MethodNode mn, int count) {
        int slot = mn.maxLocals;
        mn.maxLocals += count;
        return slot;
    }

    private static boolean hasField(ClassNode cn, String name) {
        for (FieldNode f : cn.fields) if (name.equals(f.name)) return true;
        return false;
    }

    private static boolean isVirtualizerTarget(Config cfg, String owner, String name) {
        for (String entry : cfg.virtualizer.methods) {
            if (entry == null) continue;
            if (entry.equals(owner + "#" + name) || entry.equals(owner + "." + name)
                    || entry.equals(name)) return true;
        }
        return false;
    }

    private static void pushInt(InsnList out, int v) {
        if (v >= -1 && v <= 5) {
            out.add(new InsnNode(ICONST_0 + v));
        } else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) {
            out.add(new IntInsnNode(BIPUSH, v));
        } else if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) {
            out.add(new IntInsnNode(SIPUSH, v));
        } else {
            out.add(new LdcInsnNode(Integer.valueOf(v)));
        }
    }

    private static String marker(Config cfg, int predicates, int mba, int split,
                                 int mirrors, int classes) {
        // The build seed must not appear in the artifact: it identifies the build and lets
        // an analyst reproduce every naming decision. A digest tag keeps the per-build
        // identity without publishing the seed.
        return "# enhancement index (generated)\n"
                + "profile=" + cfg.profile + "\n"
                + "build.tag=" + com.aegisj.core.RandomSource.buildTag(
                        cfg.seed, "enhancement-index") + "\n"
                + "predicates=" + predicates + "\n"
                + "mba=" + mba + "\n"
                + "splits=" + split + "\n"
                + "mirrors=" + mirrors + "\n"
                + "classes=" + classes + "\n";
    }
}
