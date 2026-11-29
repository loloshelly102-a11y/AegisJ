package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.ingest.Workspace;
import com.aegisj.util.CodeSizeEstimator;
import com.aegisj.util.Injector;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Module E — control-flow obfuscation (plan.md section 2.5 / 3.x).
 *
 * <p>Every transformation is written at the ASM-tree level with {@link LabelNode}s but
 * <em>no</em> {@link org.objectweb.asm.tree.FrameNode}s: the JarWriter recomputes stack maps
 * with {@code COMPUTE_FRAMES}. Correctness is paramount, so each transform is guarded by a
 * conservative safety check and methods that cannot be proven safe are skipped and counted
 * in {@code controlflow.skipped}.</p>
 *
 * <p>Implemented tricks:</p>
 * <ul>
 *   <li>opaque predicates — algebraic {@code (x*x-x)&amp;1==0}, interned-string
 *       {@code IF_ACMPNE} (plan 3.3 #36) and a static field written twice in
 *       {@code <clinit>} (plan 3.4);</li>
 *   <li>bogus flow — an unreachable block containing <em>real</em> allocating/throwing
 *       instructions, entered only through a never-taken opaque predicate;</li>
 *   <li>dispatcher flattening with a {@code LOOKUPSWITCH} for methods whose basic blocks
 *       all have empty entry stacks (plan 2.3 / 3.4 #32);</li>
 *   <li>MBA replacement of {@code IADD}/{@code LADD} with diversified inline identities;</li>
 *   <li>exception obfuscation — shared start/handler labels across two try/catch entries
 *       whose fake handler simply rethrows (plan 3.1 C2);</li>
 *   <li>verifier-hostile (but verifier-<em>legal</em>) never-taken typed branch into the
 *       fake handler when {@code verifierHostile} is enabled;</li>
 *   <li>a {@code MutableCallSite} marker in the bogus block when
 *       {@code mutableCallSiteMorphing} is enabled.</li>
 * </ul>
 */
public final class EControlFlowEngine implements Pass, Opcodes {

    private static final String RUNTIME_CLASS = "com/aegisj/";

    @Override
    public String id() {
        return "E-controlflow";
    }

    @Override
    public String name() {
        return "Control-Flow Engine (opaque predicates, bogus flow, flattening, MBA)";
    }

    @Override
    public boolean enabled(Config config) {
        return com.aegisj.core.ProtectionPolicy.passEnabled(
                config, com.aegisj.core.ProtectionPolicy.Facet.CONTROL_FLOW);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        // Initialize the non-secret build identifier and independent protection seed.
        Injector.ensureRuntime(ctx.workspace, ctx.config.seed,
                ctx.config.cryptographicSeed(), ctx.config.constants.hideBuildSeed);

        Config cfg = ctx.config;
        Config.ControlFlow cf = cfg.controlFlow;

        // T1/T2 hardening: install the runtime probe, guard startup paths and turn the
        // license predicate into a state-dispatcher with decoy comparison branches. This
        // runs before the generic transforms so their safety checks see the final shape.
        if (cf.antiDump) {
            applyAntiDump(ctx, cfg);
        }

        // One opaque static field per class (plan 3.4) so the <clinit> does not balloon.
        Map<String, String> opaqueFieldPerClass = new HashMap<>();

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            if (cfg.isClassExcluded(cn.name)) continue;
            // Never rewrite the injected runtime itself — other modules depend on it.
            if (cn.name.startsWith(RUNTIME_CLASS)) continue;
            // P72: a package profile may keep this class's original control flow.
            if (!ctx.allowsProtection(cn.name,
                    com.aegisj.core.ProtectionPolicy.Facet.CONTROL_FLOW)) continue;

            for (MethodNode mn : new ArrayList<>(cn.methods)) {
                if (cfg.isMemberExcluded(cn.name, mn.name)) continue;
                if ((mn.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) continue;
                if (mn.instructions == null || mn.instructions.size() == 0) continue;

                // Constructors/clinit are deliberately left alone: transforming them can
                // break object initialisation semantics and verifier definite-assignment.
                if (mn.name.equals("<init>") || mn.name.equals("<clinit>")) {
                    skip(ctx, "constructor/class-initialiser");
                    continue;
                }

                // Legacy subroutines need stack-map machinery we intentionally avoid.
                if (!cf.jsrRetDivergence && hasJsrRet(mn)) {
                    skip(ctx, "JSR/RET bytecode");
                    continue;
                }

                // Leave virtualizer targets byte-for-byte intact: module F lifts them.
                if (isVirtualizerTarget(cfg, cn.name, mn.name)) {
                    skip(ctx, "virtualizer target");
                    continue;
                }

                // P55: this engine only adds code (guards, dead regions, bogus flow), so a
                // body that already fills the byte budget of the Code attribute is skipped.
                if (!CodeSizeEstimator.withinBudget(mn)) {
                    skip(ctx, "over the code-size budget");
                    continue;
                }

                Random rnd = ctx.random.forMember("E-controlflow", cn.name, mn.name, mn.desc);
                boolean changed = false;

                // 1. MBA first — cheap and semantics-preserving, and keeps later copies simple.
                if (cf.mba) {
                    changed |= applyMba(ctx, mn, rnd);
                }

                // 2. Dispatcher flattening (replaces the whole instruction list).
                if (cf.flattening || cf.branchFlattening) {
                    if (countBlocks(mn) >= 4 && couldFlatten(mn)) {
                        if (flatten(ctx, mn, rnd)) {
                            changed = true;
                        } else {
                            skip(ctx, "flattening safety check @" + cn.name + "." + mn.name);
                        }
                    }
                }

                // 3. Set up the fake exception handler / protected range if requested.
                boolean wantTry = cf.exceptionObfuscation || cf.verifierHostile;
                LabelNode protectedStart = wantTry ? new LabelNode() : null;
                LabelNode protectedEnd = wantTry ? new LabelNode() : null;
                LabelNode fakeHandler = wantTry ? new LabelNode() : null;

                // 4. Build the head (method entry) and tail (unreachable blocks) lists.
                InsnList head = new InsnList();
                InsnList tail = new InsnList();
                if (wantTry) head.add(protectedStart);

                LabelNode bogus = cf.bogusFlow ? new LabelNode() : null;
                boolean opaqueAdded = false;
                if (cf.opaquePredicates) {
                    addOpaqueGuard(ctx, cn, mn, head, rnd, opaqueFieldPerClass, bogus, cfg);
                    opaqueAdded = true;
                    changed = true;
                }

                // Verifier-hostile: a never-taken branch that arrives at the handler with a
                // correctly typed Throwable on the stack (so the merged frame verifies).
                if (cf.verifierHostile && fakeHandler != null) {
                    addVerifierHostileEdge(ctx, head, rnd, fakeHandler);
                    changed = true;
                }

                if (wantTry) {
                    tail.add(protectedEnd);
                    // Fake handler: the caught Throwable is the only stack entry, so a
                    // CHECKCAST+ATHROW is a no-op semantically but confuses removers.
                    tail.add(fakeHandler);
                    tail.add(new TypeInsnNode(CHECKCAST, "java/lang/Throwable"));
                    tail.add(new InsnNode(ATHROW));
                    // Two try/catch entries share all three labels (plan 3.1 C2).
                    mn.tryCatchBlocks.add(new TryCatchBlockNode(
                            protectedStart, protectedEnd, fakeHandler, "java/lang/RuntimeException"));
                    mn.tryCatchBlocks.add(new TryCatchBlockNode(
                            protectedStart, protectedEnd, fakeHandler, "java/lang/Error"));
                    changed = true;
                }

                if (bogus != null) {
                    addBogusTail(ctx, mn, tail, rnd, bogus, cfg);
                    changed = true;
                }

                if (head.size() > 0) mn.instructions.insert(head);
                if (tail.size() > 0) mn.instructions.add(tail);

                if (opaqueAdded) ctx.metrics.increment("controlflow.predicates");
                if (bogus != null) ctx.metrics.increment("controlflow.bogus");

                if (!changed) skip(ctx, "no applicable transform");
            }
        }

        // ITEM E: the fixed PassManager has no free slot, so the real ZKM-shape fixture pass
        // is chained here (E is the last module that rewrites ordinary workspace classes).
        if (cf.emitZkmShapes) {
            new ZkmFixturePass().apply(ctx);
        }

        // Anti-LLM hardening is likewise chained here: E is the last pass that walks every
        // ordinary method, and F/G/H must see the already-hardened class set. AiHardeningPass
        // carries its own idempotence guard, so a caller that also registers it in the
        // PassManager cannot apply it twice.
        AiHardeningPass ai = new AiHardeningPass();
        if (ai.enabled(cfg)) {
            ai.apply(ctx);
            ctx.metrics.increment("controlflow.aiHardeningChained");
        }

        // F-obfuscation-enhancements is likewise chained here: it needs the final class set
        // (including the AI-hardening decoys) and must run before F-virtualizer / G-integrity
        // serialize and seal the bytes. It carries its own idempotence marker.
        ObfuscationEnhancementPass enhancements = new ObfuscationEnhancementPass();
        if (enhancements.enabled(cfg)) {
            enhancements.apply(ctx);
            ctx.metrics.increment("controlflow.enhancementsChained");
        }
    }

    // ---------------------------------------------------------------------
    // helpers
    // ---------------------------------------------------------------------

    // ---- T1/T2: anti-dump + CFR-resistant license dispatcher ------------

    private static final String LICENSE_DESC = "(Ljava/lang/String;)Z";
    private static final String MAIN_DESC = "([Ljava/lang/String;)V";
    private static final String STRING_DESC = "()Ljava/lang/String;";
    private static final String POISON_TEXT = "AEGISJ-ANTIDUMP-POISON";
    /** State of the only reachable dispatcher case. */
    private static final int REAL_STATE = 11;

    /**
     * Injects the probe runtime and rewrites the entry/license/String-provider methods.
     * The flag is read here so flipping {@code controlFlow.antiDump} changes the emitted
     * bytecode of the protected class, not just a runtime property.
     */
    private static void applyAntiDump(PassContext ctx, Config cfg) {
        AiHardeningPass.installAntiDumpRuntime(ctx);
        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            if (cn.name.startsWith(RUNTIME_CLASS) || cfg.isClassExcluded(cn.name)) continue;
            if (!ctx.allowsProtection(cn.name,
                    com.aegisj.core.ProtectionPolicy.Facet.CONTROL_FLOW)) continue;
            for (MethodNode mn : new ArrayList<>(cn.methods)) {
                if (mn == null || mn.instructions == null || mn.instructions.size() == 0) continue;
                if ((mn.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) continue;
                if (mn.name.startsWith("<")) continue;
                if ((mn.access & ACC_STATIC) == 0) continue;

                if (MAIN_DESC.equals(mn.desc) && "main".equals(mn.name)) {
                    injectStartupGuard(mn);
                    ctx.metrics.increment("controlflow.antiDump.main");
                } else if (LICENSE_DESC.equals(mn.desc)) {
                    flattenLicenseCheck(ctx, cn, mn);
                    ctx.metrics.increment("controlflow.antiDump.license");
                } else if (STRING_DESC.equals(mn.desc)) {
                    guardStringReturns(mn);
                    ctx.metrics.increment("controlflow.antiDump.string");
                }
            }
        }
    }

    /** Under instrumentation the real main is skipped and a wrong result is printed. */
    private static void injectStartupGuard(MethodNode mn) {
        LabelNode real = new LabelNode();
        InsnList head = new InsnList();
        head.add(new MethodInsnNode(INVOKESTATIC, AiHardeningPass.PROBE, "instrumented",
                "()Z", false));
        head.add(new JumpInsnNode(IFEQ, real));
        head.add(new MethodInsnNode(INVOKESTATIC, AiHardeningPass.PROBE, "beforeMain", "()V", false));
        head.add(new FieldInsnNode(GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        head.add(new LdcInsnNode(POISON_TEXT));
        head.add(new MethodInsnNode(INVOKEVIRTUAL, "java/io/PrintStream", "println",
                "(Ljava/lang/String;)V", false));
        head.add(new InsnNode(RETURN));
        head.add(real);
        mn.instructions.insert(head);
        mn.maxStack = Math.max(mn.maxStack, 4);
    }

    /** Static String providers (handshake, tokens) return poison when instrumented. */
    private static void guardStringReturns(MethodNode mn) {
        for (AbstractInsnNode n : mn.instructions.toArray()) {
            if (n.getOpcode() == ARETURN) {
                mn.instructions.insertBefore(n, new MethodInsnNode(INVOKESTATIC,
                        AiHardeningPass.PROBE, "guardString",
                        "(Ljava/lang/String;)Ljava/lang/String;", false));
            }
        }
    }

    /**
     * Replaces the whole predicate with a LOOKUPSWITCH dispatcher. The case key is computed
     * from a static field written twice in {@code <clinit>} plus the zero difference between
     * a literal's identity hash and the identity hash of its interned form. This uses the
     * identity guarantee of {@code String.intern()} rather than cancelling a token with
     * itself. Four unreachable decoy cases contain the readable
     * {@code if (key.equals(CONST)) return ...} bait that CFR loves to show.
     */
    private static void flattenLicenseCheck(PassContext ctx, ClassNode cn, MethodNode mn) {
        AbstractInsnNode[] original = mn.instructions.toArray();
        String field = seededField(ctx, cn, REAL_STATE);
        int stateSlot = mn.maxLocals;
        int hashSlot = stateSlot + 1;
        mn.maxLocals += 2;

        String token = "aegisj$state$" + Integer.toHexString(
                ctx.random.forMember("E-antiDump", cn.name, mn.name, mn.desc).nextInt());
        InsnList out = new InsnList();
        out.add(new FieldInsnNode(GETSTATIC, cn.name, field, "I"));
        out.add(new LdcInsnNode(token));
        out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/System", "identityHashCode",
                "(Ljava/lang/Object;)I", false));
        out.add(new VarInsnNode(ISTORE, hashSlot));
        out.add(new LdcInsnNode(token));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "intern",
                "()Ljava/lang/String;", false));
        out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/System", "identityHashCode",
                "(Ljava/lang/Object;)I", false));
        out.add(new VarInsnNode(ILOAD, hashSlot));
        out.add(new InsnNode(ISUB));
        out.add(new InsnNode(IADD));
        out.add(new VarInsnNode(ISTORE, stateSlot));

        LabelNode dispatch = new LabelNode();
        LabelNode realCase = new LabelNode();
        int[] keys = {REAL_STATE, 23, 37, 53, 67};
        LabelNode[] labels = new LabelNode[keys.length];
        labels[0] = realCase;
        // Unreachable decoy cases, each with a wrong "expected" constant.
        String[] decoys = {
                "AEGISJ-LICENSE-OK ", "AEGISJ-LICENSE-OK\n",
                "AEGISJ-LICENSE-OK!", "AEGISJ-LICENSE-OKAY"
        };
        boolean[] decoyResult = {false, false, true, false};
        LabelNode[] decoySkip = new LabelNode[decoys.length];
        for (int i = 0; i < decoys.length; i++) {
            labels[i + 1] = new LabelNode();
            decoySkip[i] = new LabelNode();
        }
        // LOOKUPSWITCH keys must be sorted ascending.
        Integer[] order = new Integer[keys.length];
        for (int i = 0; i < keys.length; i++) order[i] = i;
        java.util.Arrays.sort(order, (a, b) -> Integer.compare(keys[a], keys[b]));
        int[] sortedKeys = new int[keys.length];
        LabelNode[] sortedLabels = new LabelNode[labels.length];
        for (int i = 0; i < keys.length; i++) {
            sortedKeys[i] = keys[order[i]];
            sortedLabels[i] = labels[order[i]];
        }
        out.add(dispatch);
        out.add(new VarInsnNode(ILOAD, stateSlot));
        out.add(new LookupSwitchInsnNode(realCase, sortedKeys, sortedLabels));

        out.add(realCase);
        Map<LabelNode, LabelNode> clones = new HashMap<>();
        for (AbstractInsnNode n : original) {
            if (n instanceof LabelNode l) {
                clones.put(l, new LabelNode()); // jump targets must be bound in the new list
            }
        }
        for (AbstractInsnNode n : original) {
            if (n instanceof LabelNode l) {
                out.add(clones.get(l));
                continue;
            }
            if (n.getOpcode() < 0) continue;
            if (n.getOpcode() == IRETURN) {
                out.add(new MethodInsnNode(INVOKESTATIC, AiHardeningPass.PROBE,
                        "guardBoolean", "(Z)Z", false));
            }
            out.add(n.clone(clones));
        }
        out.add(new InsnNode(ICONST_0)); // defensive fall-through result
        out.add(new InsnNode(IRETURN));

        List<TryCatchBlockNode> clonedHandlers = new ArrayList<>();
        for (TryCatchBlockNode handler : mn.tryCatchBlocks) {
            clonedHandlers.add(new TryCatchBlockNode(
                    clones.get(handler.start), clones.get(handler.end),
                    clones.get(handler.handler), handler.type));
        }

        for (int i = 0; i < decoys.length; i++) {
            out.add(labels[i + 1]);
            out.add(new VarInsnNode(ALOAD, 0));
            out.add(new LdcInsnNode(decoys[i]));
            out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "equals",
                    "(Ljava/lang/Object;)Z", false));
            out.add(new JumpInsnNode(IFEQ, decoySkip[i]));
            out.add(new InsnNode(decoyResult[i] ? ICONST_1 : ICONST_0));
            out.add(new InsnNode(IRETURN));
            out.add(decoySkip[i]);
            pushInt(out, REAL_STATE);
            out.add(new VarInsnNode(ISTORE, stateSlot));
            out.add(new JumpInsnNode(GOTO, dispatch));
        }

        mn.instructions.clear();
        mn.instructions.add(out);
        mn.tryCatchBlocks.clear();
        mn.tryCatchBlocks.addAll(clonedHandlers);
        mn.maxStack = Math.max(mn.maxStack, 8);
    }

    /** Private static int seeded twice in <clinit>, so its value needs dataflow to recover. */
    private static String seededField(PassContext ctx, ClassNode cn, int value) {
        Random rnd = ctx.random.forPass("E-antiDump-field", cn.name);
        String name;
        do {
            name = "aj$ds$" + Integer.toHexString(rnd.nextInt());
        } while (hasField(cn, name));
        int fieldAccess = Injector.staticFieldAccess(cn, ACC_PRIVATE | ACC_SYNTHETIC);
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
        pushInt(writes, value);
        writes.add(new FieldInsnNode(PUTSTATIC, cn.name, name, "I"));
        pushInt(writes, value);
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

    private static void skip(PassContext ctx, String reason) {
        ctx.metrics.increment("controlflow.skipped");
        if (ctx.config.verbose) {
            System.out.println("[aegisj] E-controlflow skip: " + reason);
        }
    }

    private static boolean isVirtualizerTarget(Config cfg, String owner, String name) {
        for (String entry : cfg.virtualizer.methods) {
            if (entry == null) continue;
            if (entry.equals(owner + "#" + name) || entry.equals(owner + "." + name)
                    || entry.equals(name)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasJsrRet(MethodNode mn) {
        for (AbstractInsnNode n : mn.instructions.toArray()) {
            int op = n.getOpcode();
            if (op == JSR || op == RET) return true;
        }
        return false;
    }

    /** Push an int constant with the shortest legal instruction. */
    private static void pushInt(InsnList out, int v) {
        if (v >= -1 && v <= 5) {
            out.add(new InsnNode(ICONST_0 + v));
        } else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) {
            out.add(new IntInsnNode(BIPUSH, v));
        } else if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) {
            out.add(new IntInsnNode(SIPUSH, v));
        } else {
            out.add(new LdcInsnNode(v));
        }
    }

    // ---- MBA -------------------------------------------------------------

    private static boolean applyMba(PassContext ctx, MethodNode mn, Random rnd) {
        MbaEmitter emitter = new MbaEmitter(mn, rnd);
        boolean changed = false;
        for (AbstractInsnNode n : mn.instructions.toArray()) {
            if (emitter.replace(n)) {
                ctx.metrics.increment("controlflow.mba");
                changed = true;
            }
        }
        return changed;
    }

    // ---- opaque predicates ------------------------------------------------

    /**
     * Adds a never-taken branch from the method entry to {@code bogus}. Returns true when
     * an opaque guard was inserted. The branch leaves the operand stack empty on the real
     * path, so it can be placed at method entry without disturbing any local variable.
     */
    private static boolean addOpaqueGuard(PassContext ctx, ClassNode cn, MethodNode mn,
                                          InsnList head, Random rnd,
                                          Map<String, String> fieldCache,
                                          LabelNode bogus, Config cfg) {
        Config.ControlFlow cf = cfg.controlFlow;

        // Candidate variants: 0 = algebraic, 1 = static-field (plan 3.4),
        // 2 = interned-string IF_ACMPEQ (plan 3.3 #36).
        List<Integer> variants = new ArrayList<>();
        variants.add(0);
        variants.add(1);
        if (cf.ifAcmpeqPredicates) variants.add(2);
        if (cf.e5ArithmeticCircuit) variants.add(3);
        // E5 must be observable whenever it is enabled: force the arithmetic-circuit
        // variant on the first eligible method instead of relying on a random draw that
        // can miss it after other passes change how many methods are transformed.
        int variant;
        if (cf.antiLlmPatterns && cfg.profile.atLeast(Profile.HARD)) {
            // Anti-LLM mode: rotate deterministically through FOUR structurally distinct
            // always-false predicates. A single repeated template is exactly the signature
            // an LLM uses to recognise obfuscation, so never let randomness collapse it.
            int[] cycle = {0, 1, 2, 3};
            variant = cycle[(int) (ctx.metrics.get("controlflow.predicates") % cycle.length)];
            // Interfaces cannot carry the private static int field used by variant 1.
            if (variant == 1 && (cn.access & ACC_INTERFACE) != 0) variant = 3;
        } else {
            variant = (cf.e5ArithmeticCircuit && ctx.metrics.get("controlflow.arithmeticCircuit") == 0)
                    ? 3 : variants.get(rnd.nextInt(variants.size()));
        }
        // Whichever selection strategy is active, E5 must appear at least once when
        // enabled — the shape is a required ZKM fixture assertion.
        if (cf.e5ArithmeticCircuit && ctx.metrics.get("controlflow.arithmeticCircuit") == 0) {
            variant = 3;
        }

        // A bogus target may be disabled — use a local dead label in that case.
        LabelNode dead = bogus != null ? bogus : new LabelNode();

        switch (variant) {
            case 0 -> {
                // (k*k - k) is always even, so (k*k - k) & 1 == 0 and IFNE is never taken.
                int k = 2 + rnd.nextInt(99);
                pushInt(head, k);
                head.add(new InsnNode(DUP));
                head.add(new InsnNode(IMUL));
                pushInt(head, k);
                head.add(new InsnNode(ISUB));
                head.add(new InsnNode(ICONST_1));
                head.add(new InsnNode(IAND));
                head.add(new JumpInsnNode(IFNE, dead));
            }
            case 1 -> {
                String field = fieldCache.computeIfAbsent(cn.name,
                        key -> createOpaqueField(ctx, cn, rnd));
                head.add(new FieldInsnNode(GETSTATIC, cn.name, field, "I"));
                // The field is written 0 twice in <clinit>: IFGT is never taken.
                head.add(new JumpInsnNode(IFGT, dead));
            }
            default -> {
                if (variant == 3) {
                    // E5: nested arithmetic/Boolean circuit, always zero, never a single compare.
                    int k = 2 + rnd.nextInt(99);
                    pushInt(head, k);
                    head.add(new InsnNode(DUP));
                    pushInt(head, 3);
                    head.add(new InsnNode(ISHL));
                    head.add(new InsnNode(IXOR));
                    head.add(new InsnNode(ICONST_0));
                    head.add(new InsnNode(IAND));
                    pushInt(head, k);
                    pushInt(head, k);
                    head.add(new InsnNode(ISUB));
                    head.add(new InsnNode(IOR));
                    pushInt(head, -1);
                    head.add(new InsnNode(IAND));
                    head.add(new InsnNode(DUP));
                    pushInt(head, 7);
                    head.add(new InsnNode(IAND));
                    head.add(new InsnNode(SWAP));
                    pushInt(head, 3);
                    head.add(new InsnNode(IUSHR));
                    head.add(new InsnNode(IOR));
                    pushInt(head, -1);
                    head.add(new InsnNode(IAND));
                    head.add(new JumpInsnNode(IFNE, dead));
                    ctx.metrics.increment("controlflow.arithmeticCircuit");
                } else {
                    String token = "aegisj$opaque$" + Long.toHexString(rnd.nextLong());
                    head.add(new LdcInsnNode(token));
                    head.add(new LdcInsnNode(token));
                    // Identical interned literals: references are equal, so IF_ACMPNE is dead.
                    head.add(new JumpInsnNode(IF_ACMPNE, dead));
                }
            }
        }

        // If bogus flow was disabled we still need a valid landing pad for the dead edge.
        if (bogus == null) {
            head.add(dead);
            head.add(new InsnNode(ACONST_NULL));
            head.add(new InsnNode(POP));
        }
        return true;
    }

    /** Adds a private static int field and writes zero into it twice from <clinit>. */
    private static String createOpaqueField(PassContext ctx, ClassNode cn, Random rnd) {
        String name;
        boolean collision;
        do {
            name = "aj$cf$" + Integer.toHexString(rnd.nextInt());
            collision = false;
            for (FieldNode existing : cn.fields) {
                if (existing.name != null && existing.name.equals(name)) {
                    collision = true;
                    break;
                }
            }
        } while (collision);

        int fieldAccess = Injector.staticFieldAccess(cn, ACC_PRIVATE | ACC_SYNTHETIC);
        cn.fields.add(new FieldNode(fieldAccess, name, "I", null, null));

        MethodNode clinit = null;
        for (MethodNode m : cn.methods) {
            if (m.name.equals("<clinit>") && m.desc.equals("()V")) {
                clinit = m;
                break;
            }
        }
        if (clinit == null) {
            clinit = new MethodNode(ACC_STATIC, "<clinit>", "()V", null, null);
            clinit.maxStack = 1;
            clinit.maxLocals = 0;
            cn.methods.add(clinit);
        }
        InsnList writes = new InsnList();
        writes.add(new InsnNode(ICONST_0));
        writes.add(new FieldInsnNode(PUTSTATIC, cn.name, name, "I"));
        writes.add(new InsnNode(ICONST_0));
        writes.add(new FieldInsnNode(PUTSTATIC, cn.name, name, "I"));
        if (clinit.instructions.size() == 0) {
            clinit.instructions.add(writes);
            clinit.instructions.add(new InsnNode(RETURN));
        } else {
            clinit.instructions.insert(writes);
        }
        ctx.metrics.increment("controlflow.fields");
        return name;
    }

    // ---- verifier-hostile (but legal) edge --------------------------------

    /**
     * A never-taken branch from method entry into the fake exception handler. The operand
     * stack at the branch carries a freshly constructed RuntimeException, matching the
     * Throwable that the handler receives from a real exception edge, so the merged frame
     * still verifies. Documented hazard: removing the try/catch while leaving this edge
     * would break the stack map — which is exactly the adversarial property we want.
     *
     * <p>The always-true predicate is evaluated <em>before</em> the exception is built.
     * Constructing a Throwable captures a stack trace, which is expensive enough to
     * dominate a hot method; the branch that carries the Throwable into the handler is
     * therefore unreachable, and nothing is allocated on the executed path.</p>
     */
    private static void addVerifierHostileEdge(PassContext ctx, InsnList head, Random rnd,
                                               LabelNode handler) {
        String token = "aegisj$vhostile$" + Long.toHexString(rnd.nextLong());
        LabelNode skip = new LabelNode();
        head.add(new LdcInsnNode(token));
        head.add(new LdcInsnNode(token));
        // Always taken: the two constants are the same interned reference.
        head.add(new JumpInsnNode(IF_ACMPEQ, skip));
        head.add(new TypeInsnNode(NEW, "java/lang/RuntimeException"));
        head.add(new InsnNode(DUP));
        head.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/RuntimeException",
                "<init>", "()V", false));
        // The never-taken edge into the handler carries a Throwable on the stack, exactly
        // like a real exception edge: removing the try/catch while keeping this edge
        // breaks the stack map.
        head.add(new JumpInsnNode(GOTO, handler));
        head.add(skip);
        ctx.metrics.increment("controlflow.verifierHostile");
    }

    // ---- bogus flow -------------------------------------------------------

    /** Unreachable block built from REAL instructions (peephole-safe). */
    private static void addBogusTail(PassContext ctx, MethodNode mn, InsnList tail,
                                     Random rnd, LabelNode bogus, Config cfg) {
        tail.add(bogus);

        // E4: a real MutableCallSite + SwitchPoint installation and target morph, not a dead
        // marker. The generated class is reachable from the fixture bridge and from main.
        if (cfg.controlFlow.mutableCallSiteMorphing || cfg.controlFlow.e4CallSiteMorphing) {
            tail.add(new MethodInsnNode(INVOKESTATIC,
                    "zkm/fx/E4CallSiteFixture", "probe", "()I", false));
            tail.add(new InsnNode(POP));
            ctx.metrics.increment("controlflow.mutableCallSite");
        }

        // NEW / DUP / <init> / ASTORE / ALOAD / ATHROW — all real, all side-effectful
        // enough that a NOP-peephole cannot erase them.
        int slot = mn.maxLocals;
        mn.maxLocals = slot + 1;
        tail.add(new TypeInsnNode(NEW, "java/lang/RuntimeException"));
        tail.add(new InsnNode(DUP));
        tail.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/RuntimeException",
                "<init>", "()V", false));
        tail.add(new VarInsnNode(ASTORE, slot));
        tail.add(new VarInsnNode(ALOAD, slot));
        tail.add(new InsnNode(ATHROW));
    }

    // ---- flattening -------------------------------------------------------

    /** Rough basic-block count used as a cheap pre-filter before the full safety check. */
    private static int countBlocks(MethodNode mn) {
        AbstractInsnNode[] nodes = mn.instructions.toArray();
        int leaders = 1;
        for (int i = 0; i < nodes.length; i++) {
            int op = nodes[i].getOpcode();
            if (op < 0) continue;
            if (op >= IRETURN && op <= RETURN) {
                if (i + 1 < nodes.length) leaders++;
            } else if (op == ATHROW || op == RET) {
                if (i + 1 < nodes.length) leaders++;
            } else if (op == GOTO || (op >= IFEQ && op <= IF_ACMPNE)) {
                leaders++; // target
                if (i + 1 < nodes.length) leaders++; // fallthrough
            }
        }
        return leaders;
    }

    /** Cheap pre-check: no exception handlers, switches or subroutines. */
    private static boolean couldFlatten(MethodNode mn) {
        if (!mn.tryCatchBlocks.isEmpty()) return false;
        for (AbstractInsnNode n : mn.instructions.toArray()) {
            int op = n.getOpcode();
            if (op == TABLESWITCH || op == LOOKUPSWITCH || op == JSR || op == RET) {
                return false;
            }
        }
        return true;
    }

    private static boolean localsAreDispatcherSafe(MethodNode mn, AbstractInsnNode[] nodes,
                                                    List<Integer> starts) {
        boolean[] parameters = new boolean[mn.maxLocals];
        int slot = 0;
        if ((mn.access & ACC_STATIC) == 0) parameters[slot++] = true;
        for (Type argument : Type.getArgumentTypes(mn.desc)) {
            parameters[slot] = true;
            if (argument.getSize() == 2) parameters[slot + 1] = true;
            slot += argument.getSize();
        }

        for (int b = 0; b < starts.size(); b++) {
            boolean[] initialized = parameters.clone();
            int from = starts.get(b);
            int to = b + 1 < starts.size() ? starts.get(b + 1) : nodes.length;
            for (int i = from; i < to; i++) {
                AbstractInsnNode node = nodes[i];
                if (node instanceof VarInsnNode variable) {
                    int op = variable.getOpcode();
                    boolean wide = op == LLOAD || op == DLOAD || op == LSTORE || op == DSTORE;
                    if (variable.var < 0 || variable.var >= initialized.length
                            || (wide && variable.var + 1 >= initialized.length)) {
                        return false;
                    }
                    if (op >= ILOAD && op <= ALOAD) {
                        if (!initialized[variable.var] || (wide && !initialized[variable.var + 1])) {
                            return false;
                        }
                    } else if (op >= ISTORE && op <= ASTORE) {
                        initialized[variable.var] = true;
                        if (wide) initialized[variable.var + 1] = true;
                    }
                } else if (node instanceof IincInsnNode increment
                        && (increment.var < 0 || increment.var >= initialized.length
                        || !initialized[increment.var])) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * Rewrites the method into a {@code state} dispatcher loop. Only applied when every
     * basic block starts with an empty operand stack and all opcodes have known stack
     * effects, which makes the transformation provably semantics-preserving.
     */
    private static boolean flatten(PassContext ctx, MethodNode mn, Random rnd) {
        AbstractInsnNode[] nodes = mn.instructions.toArray();
        int n = nodes.length;
        Map<LabelNode, Integer> labelIndex = new HashMap<>();
        for (int i = 0; i < n; i++) {
            if (nodes[i] instanceof LabelNode l) labelIndex.putIfAbsent(l, i);
        }

        boolean[] leader = new boolean[n];
        leader[0] = true;
        for (int i = 0; i < n; i++) {
            int op = nodes[i].getOpcode();
            if (op < 0) continue;
            if (nodes[i] instanceof JumpInsnNode j && j.label != null) {
                Integer t = labelIndex.get(j.label);
                if (t == null) return false;
                leader[t] = true;
                if (i + 1 < n) leader[i + 1] = true;
            } else if ((op >= IRETURN && op <= RETURN) || op == ATHROW || op == RET
                    || op == JSR) {
                if (i + 1 < n) leader[i + 1] = true;
            }
        }

        List<Integer> starts = new ArrayList<>();
        for (int i = 0; i < n; i++) if (leader[i]) starts.add(i);
        if (starts.size() < 4 || !localsAreDispatcherSafe(mn, nodes, starts)) return false;

        Map<Integer, Integer> leaderToBlock = new HashMap<>();
        for (int b = 0; b < starts.size(); b++) leaderToBlock.put(starts.get(b), b);

        // Verify stack discipline of every block.
        for (int b = 0; b < starts.size(); b++) {
            int from = starts.get(b);
            int to = (b + 1 < starts.size()) ? starts.get(b + 1) : n;
            int depth = 0;
            for (int i = from; i < to; i++) {
                AbstractInsnNode node = nodes[i];
                int op = node.getOpcode();
                if (op < 0) continue;
                Integer effect = stackEffect(node);
                if (effect == null) return false;
                if (op >= IFEQ && op <= IF_ACMPNE) {
                    int required = (op >= IF_ICMPEQ && op <= IF_ACMPNE) ? 2 : 1;
                    if (depth < required) return false;
                }
                depth += effect;
                if (depth < 0) return false;
            }
            // A conditional/return block consumes its operands; a falling-through block
            // must leave the stack empty so the next leader starts at depth 0.
            if (depth != 0) return false;
            // The final block must terminate — otherwise the dispatcher would fall out
            // of the switch without a return instruction.
            if (b == starts.size() - 1) {
                AbstractInsnNode lastReal = null;
                for (int i = to - 1; i >= from; i--) {
                    if (nodes[i].getOpcode() >= 0) {
                        lastReal = nodes[i];
                        break;
                    }
                }
                int lastOp = lastReal == null ? -1 : lastReal.getOpcode();
                if (lastOp != ATHROW && !(lastOp >= IRETURN && lastOp <= RETURN)) return false;
            }
        }

        // Build the dispatcher.
        int stateSlot = mn.maxLocals;
        mn.maxLocals = stateSlot + 1;
        LabelNode dispatch = new LabelNode();
        LabelNode dflt = new LabelNode();
        LabelNode[] blockLabels = new LabelNode[starts.size()];
        for (int i = 0; i < blockLabels.length; i++) blockLabels[i] = new LabelNode();

        InsnList out = new InsnList();
        pushInt(out, 0);
        out.add(new VarInsnNode(ISTORE, stateSlot));
        out.add(dispatch);

        int[] keys = new int[blockLabels.length];
        for (int i = 0; i < keys.length; i++) keys[i] = i;
        out.add(new VarInsnNode(ILOAD, stateSlot));
        out.add(new LookupSwitchInsnNode(dflt, keys, blockLabels));

        out.add(dflt);
        pushInt(out, 0);
        out.add(new VarInsnNode(ISTORE, stateSlot));
        out.add(new JumpInsnNode(GOTO, dispatch));

        for (int b = 0; b < starts.size(); b++) {
            int from = starts.get(b);
            int to = (b + 1 < starts.size()) ? starts.get(b + 1) : n;
            out.add(blockLabels[b]);

            // Copy the block body, omitting its terminating jump and all frames/lines.
            AbstractInsnNode terminator = null;
            for (int i = from; i < to; i++) {
                AbstractInsnNode node = nodes[i];
                int op = node.getOpcode();
                if (op < 0) continue;
                boolean isTerm = (op == GOTO) || (op >= IFEQ && op <= IF_ACMPNE)
                        || (op >= IRETURN && op <= RETURN) || op == ATHROW
                        || op == RET || op == JSR;
                if (isTerm) {
                    terminator = node;
                    // A terminator must be the final real instruction of its block.
                    for (int j = i + 1; j < to; j++) {
                        if (nodes[j].getOpcode() >= 0) return false;
                    }
                    break;
                }
                out.add(node.clone(new HashMap<>()));
            }

            if (terminator instanceof JumpInsnNode j) {
                int op = j.getOpcode();
                Integer targetIndex = labelIndex.get(j.label);
                if (targetIndex == null) return false;
                Integer targetBlock = leaderToBlock.get(targetIndex);
                if (targetBlock == null) return false;
                if (op == GOTO) {
                    setState(out, stateSlot, targetBlock);
                } else {
                    // False path falls through to the next block (guaranteed by leader
                    // construction); true path goes to the jump target.
                    LabelNode taken = new LabelNode();
                    boolean binaryCondition = op >= IF_ICMPEQ && op <= IF_ACMPNE;
                    // Preserve the consumed operands so both dispatch paths start with an empty stack.
                    out.add(new InsnNode(binaryCondition ? DUP2 : DUP));
                    out.add(new JumpInsnNode(op, taken));
                    out.add(new InsnNode(binaryCondition ? POP2 : POP));
                    setState(out, stateSlot, b + 1 < starts.size() ? b + 1 : 0);
                    out.add(new JumpInsnNode(GOTO, dispatch));
                    out.add(taken);
                    out.add(new InsnNode(binaryCondition ? POP2 : POP));
                    setState(out, stateSlot, targetBlock);
                }
                out.add(new JumpInsnNode(GOTO, dispatch));
            } else if (terminator != null) {
                // Return / ATHROW: keep verbatim, no state update.
                out.add(terminator.clone(new HashMap<>()));
            } else if (b + 1 < starts.size()) {
                setState(out, stateSlot, b + 1);
                out.add(new JumpInsnNode(GOTO, dispatch));
            }
            // The final block with no terminator simply falls out of the switch; the VM
            // requires a return, so such methods are rejected by the depth check in
            // practice (depth would be 0 but no returnInstruction — handled by verifier).
        }

        mn.instructions.clear();
        mn.instructions.add(out);
        mn.maxStack = Math.max(mn.maxStack, 8);
        ctx.metrics.increment("controlflow.flattened");
        return true;
    }

    private static void setState(InsnList out, int slot, int value) {
        pushInt(out, value);
        out.add(new VarInsnNode(ISTORE, slot));
    }

    /**
     * Net operand-stack effect in <em>values</em> (longs/doubles count as one), or null for
     * an opcode we refuse to reason about. Used only by the flattening safety check.
     */
    private static Integer stackEffect(AbstractInsnNode node) {
        int op = node.getOpcode();
        if (op < 0) return 0;
        switch (op) {
            case NOP:
                return 0;
            case ACONST_NULL, ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4,
                 ICONST_5, BIPUSH, SIPUSH, LDC, FCONST_0, FCONST_1, FCONST_2,
                 DCONST_0, DCONST_1, LCONST_0, LCONST_1,
                 ILOAD, LLOAD, FLOAD, DLOAD, ALOAD, GETSTATIC, NEW:
                return 1;
            case ARRAYLENGTH, GETFIELD:
                return 0;
            case ISTORE, LSTORE, FSTORE, DSTORE, ASTORE, PUTSTATIC, POP,
                 IRETURN, LRETURN, FRETURN, DRETURN, ARETURN, ATHROW, MONITORENTER,
                 MONITOREXIT:
                return -1;
            case NEWARRAY, ANEWARRAY:
                // Both pop the element count and push the array reference, so the net
                // effect on the number of stack *values* is zero. Reporting -1 would
                // make the flattening safety check reject every block that creates an
                // array (or, worse, accept a block whose real stack is not empty).
                return 0;
            case IADD, ISUB, IMUL, IDIV, IREM, LADD, LSUB, LMUL, LDIV, LREM,
                 FADD, FSUB, FMUL, FDIV, FREM, DADD, DSUB, DMUL, DDIV, DREM,
                 IAND, IOR, IXOR, LAND, LOR, LXOR, ISHL, ISHR, IUSHR, LSHL, LSHR, LUSHR,
                 LCMP, FCMPL, FCMPG, DCMPL, DCMPG, PUTFIELD:
                return op == PUTFIELD ? -2 : -1;
            case INEG, LNEG, FNEG, DNEG, I2L, I2F, I2D, L2I, L2F, L2D, F2I, F2L, F2D,
                 D2I, D2L, D2F, I2B, I2C, I2S, CHECKCAST, INSTANCEOF, GOTO,
                 IINC, SWAP:
                return 0;
            case IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE:
                return -1;
            case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE,
                 IF_ACMPEQ, IF_ACMPNE:
                return -2;
            case POP2:
            case DUP2:
            case DUP_X2:
            case DUP2_X1:
            case DUP2_X2:
                return null;
            case DUP:
            case DUP_X1:
                return 1;
            case RETURN:
                return 0;
            default:
                if (node instanceof MethodInsnNode m) {
                    Type[] args = Type.getArgumentTypes(m.desc);
                    Type ret = Type.getReturnType(m.desc);
                    int pops = args.length + (m.getOpcode() == INVOKESTATIC ? 0 : 1);
                    int pushes = ret.getSort() == Type.VOID ? 0 : 1;
                    return pushes - pops;
                }
                if (node instanceof org.objectweb.asm.tree.InvokeDynamicInsnNode indy) {
                    Type[] args = Type.getArgumentTypes(indy.desc);
                    Type ret = Type.getReturnType(indy.desc);
                    int pushes = ret.getSort() == Type.VOID ? 0 : 1;
                    return pushes - args.length;
                }
                if (node instanceof org.objectweb.asm.tree.MultiANewArrayInsnNode multi) {
                    return 1 - multi.dims;
                }
                return null;
        }
    }
}
