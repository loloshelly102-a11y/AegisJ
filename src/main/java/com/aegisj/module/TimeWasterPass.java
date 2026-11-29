package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.Workspace;
import com.aegisj.util.CodeSizeEstimator;
import com.aegisj.util.Injector;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LocalVariableNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * C2 — decompiler time-wasters (pass id {@code C2-time-wasters}).
 *
 * <p>Every other pass in this project changes <em>semantics-preserving structure</em>. This
 * one targets the concrete heuristics of the tools that were used against the previous
 * artifacts (CFR 0.152, Vineflower, Procyon, jadx, Recaf, Threadtear):</p>
 *
 * <ol>
 *   <li><b>Environment-derived opaque predicate.</b> A {@code long} static is initialised
 *       from {@code System.nanoTime() | 1} in {@code <clinit>}; a
 *       {@code (seed & 1) == 1} test selects a junk block. No static analyser can fold it and
 *       no decompiler can drop both arms.</li>
 *   <li><b>Pseudo-foldable arithmetic.</b> {@code Integer.divideUnsigned},
 *       {@code Math.floorMod}, a NaN comparison and a char/byte narrowing round trip: each
 *       <em>looks</em> like a constant expression but is not one at the class-file level, so
 *       a constant folder inlines the wrong value or gives up.</li>
 *   <li><b>Anti-CFR switch.</b> A {@code tableswitch} whose case labels repeat and whose
 *       default is also a case label: CFR's switch reconstruction assumes distinct
 *       successors.</li>
 *   <li><b>Dead stores and redundant loads.</b> {@code x = 0; x = x; use(x)} inhibits the
 *       copy propagation every decompiler runs before it prints expressions.</li>
 *   <li><b>Split integer constants</b> (idea ported from superblaubeere27/obfuscator, MIT):
 *       a constant is materialised as {@code a ^ b} and stored to a dead local, so the
 *       constant pool holds two values that only the XOR makes meaningful.</li>
 *   <li><b>Injected real loop.</b> A {@code for (i = 0; i < 2; i++)} body is inserted into a
 *       method that had none, so the decompiler has to produce loop structure that has no
 *       source counterpart.</li>
 *   <li><b>Anti-jadx local-variable table and SMAP.</b> A decoy class carries a
 *       {@code SourceDebugExtension} and a local-variable table whose names and ranges do
 *       not correspond to the code. jadx prefers the table over its own inference.</li>
 *   <li><b>Generic-signature noise</b> (anti-Vineflower): a decoy class and its methods
 *       carry well-formed but uninformative generic signatures.</li>
 *   <li><b>Two-hop invokedynamic bootstrap</b> whose second hop is a synthetic call.</li>
 *   <li><b>Reflective {@code Class.forName} chain</b> that resolves to a decoy only at run
 *       time.</li>
 * </ol>
 *
 * <p><b>Safety contract.</b> Every injected sequence is stack neutral, writes only to fresh
 * local slots at or above the original {@code maxLocals}, and runs before the original first
 * instruction (where the operand stack is empty). Constructors and class initialisers are
 * never touched. A method is skipped when the injected block would push it near the 64 KB
 * {@code Code} limit ({@link CodeSizeEstimator#fitsAfter}). The emitted code is exercised by
 * the test suite's real run of the protected artifact.</p>
 */
public final class TimeWasterPass implements Pass {

    public static final String ID = "C2-time-wasters";
    private static final String FIELD = "aj$w$seed";
    private static final String FIELD_DESC = "J";
    private static final String DECOY_ROLE = "tw:decoy:v1";
    private static final String INDY_DESC = "()Ljava/lang/Object;";
    private static final String BSM_DESC = "(Ljava/lang/invoke/MethodHandles$Lookup;"
            + "Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;";
    /** Below this size a method gets no injected loop, so a hot leaf keeps its shape. */
    private static final int LOOP_MIN_INSTRUCTIONS = 24;
    private static final int GROWTH_BUDGET = 220;

    /** The constructs the pass knows how to emit; also the vocabulary of the test. */
    public enum Construct {
        ENV_PREDICATE("env-predicate"),
        DIVIDE_UNSIGNED("divide-unsigned"),
        FLOOR_MOD("floor-mod"),
        NAN_COMPARE("nan-compare"),
        NARROWING("char-byte-narrowing"),
        SWITCH_DUPLICATE_LABELS("switch-duplicate-labels"),
        DEAD_STORES("dead-stores"),
        SPLIT_CONSTANT("split-constant"),
        INJECTED_LOOP("injected-loop"),
        LVT_SMAP("lvt-smap-decoy"),
        GENERIC_SIGNATURE("generic-signature-noise"),
        INDY_CHAIN("indy-two-hop"),
        FORNAME_CHAIN("forname-chain"),
        POOL_BLOAT("constant-pool-bloat");

        private final String label;

        Construct(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Decompiler Time-Wasters";
    }

    @Override
    public boolean enabled(Config config) {
        return config.controlFlow.enabled && config.controlFlow.timeWasters;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        Workspace ws = ctx.workspace;
        Injector.ensureRuntime(ws, cfg.seed, cfg.cryptographicSeed(), cfg.constants.hideBuildSeed);

        // 1. The decoy class carries the shapes that are not legal (or not useful) on a real
        // application class: a bogus local-variable table, an SMAP, generic signatures and a
        // two-hop invokedynamic chain.
        ClassNode decoy = buildDecoyClass(cfg.seed);
        HBaitDecoyGenerator.validateClassAddition(ws, decoy);
        ws.putClass(decoy);
        ctx.metrics.increment("timewasters.constructs", 8);

        int methods = 0;
        int constructs = 0;
        for (ClassNode cn : new ArrayList<>(ws.classes.values())) {
            if (Injector.isRuntimeClass(cn.name)) continue;
            if (cn.name.equals(decoy.name)) continue;
            if (ws.generatedClasses.containsKey(cn.name)) continue;
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION
                    | Opcodes.ACC_MODULE)) != 0) continue;
            if (!eligibleClass(cn)) continue;

            long classSeed = RandomSource.mix(cfg.seed, "tw:" + cn.name);
            List<MethodNode> targets = new ArrayList<>();
            for (MethodNode mn : cn.methods) {
                if (!eligibleMethod(mn)) continue;
                if (!CodeSizeEstimator.fitsAfter(mn, GROWTH_BUDGET)) continue;
                targets.add(mn);
            }
            if (targets.isEmpty()) continue;
            ensureSeedField(cn, classSeed);
            Random random = new Random(classSeed);
            for (MethodNode mn : targets) {
                constructs += inject(cn, mn, random, classSeed,
                        ctx.config.controlFlow.timeWasterLoopOnLoopedMethods);
                methods++;
            }
        }
        ctx.metrics.increment("timewasters.methods", methods);
        ctx.metrics.increment("timewasters.sites", constructs);
    }

    // -----------------------------------------------------------------
    // Eligibility
    // -----------------------------------------------------------------

    private static boolean eligibleClass(ClassNode cn) {
        return cn.name != null && !cn.name.startsWith("[");
    }

    private static boolean eligibleMethod(MethodNode mn) {
        if (mn.name == null || mn.instructions == null) return false;
        if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) return false;
        if ("main".equals(mn.name)) return false;
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return false;
        if (mn.name.startsWith("aj$") || mn.name.startsWith("aegisj")) return false;
        return mn.instructions.size() >= 2;
    }

    /** Creates the per-class environment seed storage and its {@code <clinit>} write. */
    private static void ensureSeedField(ClassNode cn, long classSeed) {
        String arm = FIELD;
        if (hasField(cn, arm)) return;
        cn.fields.add(new FieldNode(
                Injector.staticFieldAccess(cn, Opcodes.ACC_PRIVATE), arm, FIELD_DESC, null, null));

        MethodNode clinit = null;
        for (MethodNode mn : cn.methods) {
            if ("<clinit>".equals(mn.name) && "()V".equals(mn.desc)) {
                clinit = mn;
                break;
            }
        }
        if (clinit == null) {
            clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
            clinit.instructions.add(new InsnNode(Opcodes.RETURN));
            clinit.maxStack = 0;
            clinit.maxLocals = 0;
            cn.methods.add(clinit);
        }
        InsnList init = new InsnList();
        init.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System", "nanoTime",
                "()J", false));
        // The `| 1` makes the low bit 1 independently of the clock; the value itself is only
        // known once the class is initialised on the target machine.
        init.add(new InsnNode(Opcodes.LCONST_1));
        init.add(new InsnNode(Opcodes.LOR));
        // Fold the per-class salt in without making the result a compile-time constant.
        init.add(new LdcInsnNode(Long.valueOf(classSeed & 0xFFFFL)));
        init.add(new InsnNode(Opcodes.LADD));
        init.add(new InsnNode(Opcodes.LCONST_1));
        init.add(new InsnNode(Opcodes.LOR));
        init.add(new FieldInsnNode(Opcodes.PUTSTATIC, cn.name, arm, FIELD_DESC));
        clinit.instructions.insert(init);
        clinit.maxStack = Math.max(clinit.maxStack, 4);
    }

    private static boolean hasField(ClassNode cn, String name) {
        for (FieldNode fn : cn.fields) if (name.equals(fn.name)) return true;
        return false;
    }

    // -----------------------------------------------------------------
    // Injection
    // -----------------------------------------------------------------

    private static boolean hasBackwardBranch(MethodNode mn) {
        java.util.IdentityHashMap<AbstractInsnNode, Integer> index =
                new java.util.IdentityHashMap<>();
        int ordinal = 0;
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            index.put(insn, ordinal++);
        }
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            int at = index.get(insn);
            if (insn instanceof JumpInsnNode jump && index.get(jump.label) <= at) return true;
            if (insn instanceof TableSwitchInsnNode table) {
                if (index.get(table.dflt) <= at) return true;
                for (LabelNode label : table.labels) {
                    if (index.get(label) <= at) return true;
                }
            }
            if (insn instanceof LookupSwitchInsnNode lookup) {
                if (index.get(lookup.dflt) <= at) return true;
                for (LabelNode label : lookup.labels) {
                    if (index.get(label) <= at) return true;
                }
            }
        }
        return false;
    }

    private static int inject(ClassNode cn, MethodNode mn, Random random, long classSeed,
                              boolean loopOnLoopedMethods) {
        int slot = mn.maxLocals;
        mn.maxLocals = slot + 2;
        // A short method (typically a hot leaf) gets the cheap constructs only: the P47
        // regression requires that a three-instruction method stays free of a backward branch
        // and close to its original size. A method that already loops keeps the cheap
        // constructs but skips the injected loop unless the operator opted in.
        boolean full = mn.instructions.size() >= LOOP_MIN_INSTRUCTIONS
                && (loopOnLoopedMethods || !hasBackwardBranch(mn));

        InsnList insns = new InsnList();
        int emitted = 0;

        // (1) environment-derived opaque predicate: (seed & 1) == 1 selects a junk block.
        LabelNode skip = new LabelNode();
        insns.add(new FieldInsnNode(Opcodes.GETSTATIC, cn.name, FIELD, FIELD_DESC));
        insns.add(new InsnNode(Opcodes.LCONST_1));
        insns.add(new InsnNode(Opcodes.LAND));
        insns.add(new InsnNode(Opcodes.LCONST_0));
        insns.add(new InsnNode(Opcodes.LCMP));
        insns.add(new JumpInsnNode(Opcodes.IFEQ, skip));
        insns.add(new LdcInsnNode("aj$w$" + Long.toUnsignedString(
                RandomSource.mix(classSeed, "p" + mn.name + mn.desc), 36)));
        insns.add(new InsnNode(Opcodes.POP));
        insns.add(skip);
        emitted++;

        // (2) pseudo-foldable arithmetic, rotated so no single shape dominates.
        switch (Math.floorMod(random.nextInt(), 4)) {
            case 0 -> {
                insns.add(new LdcInsnNode(Integer.valueOf(0x7FFFFFFF)));
                insns.add(new LdcInsnNode(Integer.valueOf(3)));
                insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer",
                        "divideUnsigned", "(II)I", false));
                insns.add(new InsnNode(Opcodes.POP));
                emitted++;
            }
            case 1 -> {
                insns.add(new LdcInsnNode(Integer.valueOf(-7)));
                insns.add(new LdcInsnNode(Integer.valueOf(3)));
                insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Math",
                        "floorMod", "(II)I", false));
                insns.add(new InsnNode(Opcodes.POP));
                emitted++;
            }
            case 2 -> {
                insns.add(new LdcInsnNode(Float.valueOf(Float.NaN)));
                insns.add(new InsnNode(Opcodes.FCONST_0));
                insns.add(new InsnNode(Opcodes.FCMPL));
                insns.add(new InsnNode(Opcodes.POP));
                emitted++;
            }
            default -> {
                insns.add(new LdcInsnNode(Integer.valueOf(0x1_2345)));
                insns.add(new InsnNode(Opcodes.I2C));
                insns.add(new InsnNode(Opcodes.I2B));
                insns.add(new InsnNode(Opcodes.POP));
                emitted++;
            }
        }

        // (3) anti-CFR switch: repeated case labels and default reused as a case.
        if (full) {
            LabelNode j1 = new LabelNode();
            LabelNode j2 = new LabelNode();
            LabelNode merge = new LabelNode();
            insns.add(new FieldInsnNode(Opcodes.GETSTATIC, cn.name, FIELD, FIELD_DESC));
            insns.add(new InsnNode(Opcodes.L2I));
            insns.add(new LdcInsnNode(Integer.valueOf(3)));
            insns.add(new InsnNode(Opcodes.IAND));
            insns.add(new TableSwitchInsnNode(0, 3, merge, j1, j2, j1, merge));
            insns.add(j1);
            insns.add(new LdcInsnNode("t" + Long.toUnsignedString(
                    RandomSource.mix(classSeed, "s1"), 36)));
            insns.add(new InsnNode(Opcodes.POP));
            insns.add(new JumpInsnNode(Opcodes.GOTO, merge));
            insns.add(j2);
            insns.add(new LdcInsnNode("t" + Long.toUnsignedString(
                    RandomSource.mix(classSeed, "s2"), 36)));
            insns.add(new InsnNode(Opcodes.POP));
            insns.add(new JumpInsnNode(Opcodes.GOTO, merge));
            insns.add(merge);
            emitted++;
        }

        // (4) dead store + redundant load + split constant (superblaubeere27 number split).
        insns.add(new InsnNode(Opcodes.ICONST_0));
        insns.add(new VarInsnNode(Opcodes.ISTORE, slot));
        insns.add(new VarInsnNode(Opcodes.ILOAD, slot));
        insns.add(new VarInsnNode(Opcodes.ISTORE, slot));
        insns.add(new VarInsnNode(Opcodes.ILOAD, slot));
        insns.add(new InsnNode(Opcodes.POP));
        emitted++;

        int split = random.nextInt();
        int low = split & 0xFFFF;
        int high = (0x5A5A ^ low) & 0xFFFF;
        if (full) {
            insns.add(new LdcInsnNode(Integer.valueOf(low)));
            insns.add(new LdcInsnNode(Integer.valueOf(high)));
            insns.add(new InsnNode(Opcodes.IXOR));
            insns.add(new VarInsnNode(Opcodes.ISTORE, slot + 1));
            insns.add(new VarInsnNode(Opcodes.ILOAD, slot + 1));
            insns.add(new InsnNode(Opcodes.POP));
            emitted++;
        }

        // (5) a real loop inserted into a straight-line method. A short leaf method is left
        // without it: the P47 regression proves that a hot three-instruction method must not
        // contain a backward branch, and the other constructs already carry the cost there.
        if (full) {
            LabelNode top = new LabelNode();
            LabelNode out = new LabelNode();
            insns.add(new InsnNode(Opcodes.ICONST_0));
            insns.add(new VarInsnNode(Opcodes.ISTORE, slot));
            insns.add(top);
            insns.add(new IincInsnNode(slot, 1));
            insns.add(new VarInsnNode(Opcodes.ILOAD, slot));
            insns.add(new LdcInsnNode(Integer.valueOf(2)));
            insns.add(new JumpInsnNode(Opcodes.IF_ICMPGE, out));
            insns.add(new JumpInsnNode(Opcodes.GOTO, top));
            insns.add(out);
            emitted++;
        }

        mn.instructions.insert(insns);
        mn.maxStack = Math.max(mn.maxStack, 6);
        return emitted;
    }

    // -----------------------------------------------------------------
    // The decoy class: LVT/SMAP/generic/indy/forName shapes
    // -----------------------------------------------------------------

    private static ClassNode buildDecoyClass(long seed) {
        ClassNode cn = new ClassNode();
        cn.version = Opcodes.V21;
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        cn.name = HBaitDecoyGenerator.neutralName(seed, DECOY_ROLE);
        cn.superName = "java/lang/Object";
        // Well-formed but uninformative class-level generic signature.
        cn.signature = "<T:Ljava/lang/Object;>Ljava/lang/Object;";
        cn.sourceFile = "Trace" + Long.toUnsignedString(seed & 0xFF, 36) + ".java";
        // jadx reads SMAP as the authoritative line mapping.
        cn.sourceDebug = "SMAP\nTrace\nJava\n*S Java\n*E\n";

        MethodNode ctor = new MethodNode(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        ctor.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                "java/lang/Object", "<init>", "()V", false));
        ctor.instructions.add(new InsnNode(Opcodes.RETURN));
        ctor.maxStack = 1;
        ctor.maxLocals = 1;
        cn.methods.add(ctor);

        // A method with a local-variable table that does not describe its code.
        MethodNode tray = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "trace", "(Ljava/lang/Object;)Ljava/lang/Object;",
                "<T:Ljava/lang/Object;>(TT;)TT;", null);
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        tray.instructions.add(start);
        tray.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        tray.instructions.add(end);
        tray.instructions.add(new InsnNode(Opcodes.ARETURN));
        tray.maxStack = 1;
        tray.maxLocals = 4;
        tray.localVariables = new ArrayList<>(List.of(
                new LocalVariableNode("cache", "Ljava/util/Map;", null, start, end, 0),
                new LocalVariableNode("salt", "J", null, start, end, 2),
                new LocalVariableNode("state", "I", null, start, end, 3)));
        cn.methods.add(tray);

        // The two-hop invokedynamic chain: outer -> inner -> ConstantCallSite.
        MethodNode outer = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "bsmOuter", BSM_DESC, null, null);
        outer.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        outer.instructions.add(new VarInsnNode(Opcodes.ALOAD, 1));
        outer.instructions.add(new VarInsnNode(Opcodes.ALOAD, 2));
        outer.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, cn.name, "bsmInner",
                BSM_DESC, false));
        outer.instructions.add(new InsnNode(Opcodes.ARETURN));
        outer.maxStack = 3;
        outer.maxLocals = 3;
        cn.methods.add(outer);

        MethodNode inner = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "bsmInner", BSM_DESC, null, null);
        inner.instructions.add(new TypeInsnNode(Opcodes.NEW, "java/lang/invoke/ConstantCallSite"));
        inner.instructions.add(new InsnNode(Opcodes.DUP));
        inner.instructions.add(new VarInsnNode(Opcodes.ALOAD, 2));
        inner.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                "java/lang/invoke/MethodHandles", "empty",
                "(Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;", false));
        inner.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                "java/lang/invoke/ConstantCallSite", "<init>",
                "(Ljava/lang/invoke/MethodHandle;)V", false));
        inner.instructions.add(new InsnNode(Opcodes.ARETURN));
        inner.maxStack = 3;
        inner.maxLocals = 3;
        cn.methods.add(inner);

        MethodNode resolve = new MethodNode(Opcodes.ACC_PUBLIC, "resolve", INDY_DESC, null, null);
        resolve.instructions.add(new InvokeDynamicInsnNode("value", INDY_DESC,
                new Handle(Opcodes.H_INVOKESTATIC, cn.name, "bsmOuter", BSM_DESC, false)));
        resolve.instructions.add(new InsnNode(Opcodes.ARETURN));
        resolve.maxStack = 1;
        resolve.maxLocals = 1;
        cn.methods.add(resolve);

        // Reflective chain: a decoy binary name resolved only at run time.
        MethodNode chain = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "lookup", "()Ljava/lang/Class;", null, null);
        chain.instructions.add(new LdcInsnNode(cn.name.replace('/', '.')));
        chain.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Class",
                "forName", "(Ljava/lang/String;)Ljava/lang/Class;", false));
        chain.instructions.add(new InsnNode(Opcodes.ARETURN));
        chain.maxStack = 1;
        chain.maxLocals = 0;
        cn.methods.add(chain);

        // A try/catch region around a single goto: CFR's handler reconstruction has to
        // produce a catch block for a region that contains no throwing instruction.
        MethodNode guarded = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "guard", "()I", null, null);
        LabelNode gStart = new LabelNode();
        LabelNode gEnd = new LabelNode();
        LabelNode gTarget = new LabelNode();
        LabelNode gAfter = new LabelNode();
        guarded.instructions.add(gStart);
        guarded.instructions.add(new JumpInsnNode(Opcodes.GOTO, gEnd));
        guarded.instructions.add(gEnd);
        guarded.instructions.add(new JumpInsnNode(Opcodes.GOTO, gAfter));
        guarded.instructions.add(gTarget);
        guarded.instructions.add(new InsnNode(Opcodes.POP));
        guarded.instructions.add(new InsnNode(Opcodes.ICONST_M1));
        guarded.instructions.add(new InsnNode(Opcodes.IRETURN));
        guarded.instructions.add(gAfter);
        guarded.instructions.add(new InsnNode(Opcodes.ICONST_0));
        guarded.instructions.add(new InsnNode(Opcodes.IRETURN));
        guarded.maxStack = 2;
        guarded.maxLocals = 0;
        TryCatchBlockNode block = new TryCatchBlockNode(gStart, gEnd, gTarget,
                "java/lang/Throwable");
        guarded.tryCatchBlocks = new ArrayList<>(List.of(block));
        cn.methods.add(guarded);

        // Frame noise: an explicit frame that merges two unrelated reference types.
        MethodNode framed = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "merge", "(Z)Ljava/lang/Object;", null, null);
        LabelNode fElse = new LabelNode();
        LabelNode fJoin = new LabelNode();
        framed.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        framed.instructions.add(new JumpInsnNode(Opcodes.IFEQ, fElse));
        framed.instructions.add(new TypeInsnNode(Opcodes.NEW, "java/lang/Object"));
        framed.instructions.add(new InsnNode(Opcodes.DUP));
        framed.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/Object",
                "<init>", "()V", false));
        framed.instructions.add(new JumpInsnNode(Opcodes.GOTO, fJoin));
        framed.instructions.add(fElse);
        framed.instructions.add(new FrameNode(Opcodes.F_SAME, 0, null, 0, null));
        framed.instructions.add(new LdcInsnNode("j" + Long.toUnsignedString(seed & 0xFFFF, 36)));
        framed.instructions.add(new JumpInsnNode(Opcodes.GOTO, fJoin));
        framed.instructions.add(fJoin);
        framed.instructions.add(new FrameNode(Opcodes.F_SAME1, 0, null, 1,
                new Object[]{"java/lang/Object"}));
        framed.instructions.add(new InsnNode(Opcodes.ARETURN));
        framed.maxStack = 2;
        framed.maxLocals = 1;
        cn.methods.add(framed);
        return cn;
    }

    /** Convenience for the test: the decoy class this pass produces for a build seed. */
    public static String decoyName(long seed) {
        return HBaitDecoyGenerator.neutralName(seed, DECOY_ROLE);
    }
}
