package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.util.CodeSizeEstimator;
import com.aegisj.util.Injector;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

/**
 * Decompiler-hostile bytecode shapes, ported from JavaShroud and nullfuscator.
 *
 * <p>Every transform in this pass is <strong>semantics preserving</strong>. The inserted
 * sequences are stack neutral, use only freshly allocated local slots or values that are
 * provably initialised, and either compute the identity function or a no-op. The JVM runs
 * the original program; a static reader has to reconstruct control flow and types through
 * constructs it cannot resolve.</p>
 *
 * <p>The pass is the home of the following ports:</p>
 * <ul>
 *   <li>JavaShroud {@code GhostLocalTransforms} - an invokedynamic identity round trip on
 *       int locals. The round trip is inserted <em>after</em> the store, because JavaShroud
 *       inserts it before and reads an uninitialised slot.</li>
 *   <li>JavaShroud {@code StackMapTypePoisonTransforms} - two divergent paths store
 *       incompatible reference types into one fresh local slot, so the verifier has to
 *       merge the slot to {@code java/lang/Object}.</li>
 *   <li>JavaShroud {@code CheckcastNarrowingTransforms} - a DUP / identity / CHECKCAST / POP
 *       sequence after a reference load. Again the ordering bug of the original is fixed:
 *       the block goes <em>after</em> the load.</li>
 *   <li>JavaShroud {@code ComparisonManglingTransforms} - LCMP, FCMPL, FCMPG, DCMPL and
 *       DCMPG become helper calls with exactly the original NaN and signed-zero rules.</li>
 *   <li>JavaShroud {@code FinallyDepthBombTransforms} - N nested catch-all layers. The
 *       original emits partially overlapping exception ranges, which ASM cannot compute
 *       frames for; this port emits strictly nested ranges instead.</li>
 *   <li>JavaShroud {@code WideInstructionTransforms} - a genuinely wide encoded IINC pair,
 *       which requires a local slot above 255.</li>
 *   <li>JavaShroud {@code MethodDescriptorPaddingTransforms} - a trailing dummy parameter
 *       on private static methods, with every direct call site updated.</li>
 *   <li>JavaShroud {@code StringArrayPoolTransforms} - the string constants of a class are
 *       collected into one private array.</li>
 *   <li>nullfuscator {@code AntiDecompilerTransformer} - members whose names are Java
 *       keywords (legal in a class file, illegal in Java source), methods that differ only
 *       in their return type, and fields that differ only in their descriptor.</li>
 *   <li>nullfuscator {@code AntiDeobfuscatorTransformer} - malformed generic signatures and
 *       ghost annotations, applied to synthetic decoy members only.</li>
 *   <li>skidfuscator {@code InstanceOfHashTransformer} and
 *       {@code StringEqualsHashTransformer} - INSTANCEOF and String.equals become helper
 *       calls. The port keeps the result exact: the hash is a fast path, never the answer.</li>
 *   <li>skidfuscator {@code SwitchSeedLoaderRenderer} - the opaque seed of a predicate is
 *       produced by a switch instead of a field read.</li>
 *   <li>skidfuscator {@code AhegaoTransformer} - a per-class array of decoy strings.</li>
 * </ul>
 *
 * <p>All invokedynamic sites use the shared {@code com/aegisj/rt/AegisBSM} bootstrap, so
 * the call site cannot be resolved without the protector's runtime and its protection seed.
 * The helpers live in {@code com/aegisj/rt/AegisTraps}.</p>
 */
public final class DecompilerTrapPass implements Pass {

    private static final String ID = "L-decompiler-traps";

    /** The runtime class that holds every helper the trap sites call. */
    private static final String TRAPS = "com/aegisj/rt/AegisTraps";

    /** Helper names inside {@link #TRAPS}. */
    private static final String H_ID_INT = "aegisj$idInt";
    private static final String H_ID_OBJECT = "aegisj$idObject";
    private static final String H_NOOP = "aegisj$noop";
    private static final String H_CMP_LONG = "aegisj$cmpLong";
    private static final String H_CMP_FLOAT_L = "aegisj$cmpFloatL";
    private static final String H_CMP_FLOAT_G = "aegisj$cmpFloatG";
    private static final String H_CMP_DOUBLE_L = "aegisj$cmpDoubleL";
    private static final String H_CMP_DOUBLE_G = "aegisj$cmpDoubleG";
    private static final String H_INSTANCE_OF = "aegisj$instanceOf";
    private static final String H_STR_EQUALS = "aegisj$strEquals";
    private static final String H_SWITCH_SEED = "aegisj$switchSeed";

    /** Java keywords: legal as a JVM unqualified name, illegal as a Java source name. */
    private static final String[] BAD_NAMES = {
            "class", "int", "long", "float", "double", "char", "byte", "short", "boolean",
            "void", "new", "null", "true", "false", "this", "super", "final", "static",
            "public", "private", "protected", "package", "import", "instanceof", "interface",
            "enum", "extends", "implements", "abstract", "native", "synchronized", "transient",
            "volatile", "strictfp", "throws", "catch", "finally", "try", "else", "do", "while",
            "for", "switch", "case", "default", "break", "continue", "return", "goto", "if",
            "const", "record", "sealed", "permits", "yield", "var"
    };

    private static final String[] FIELD_DESCS = {
            "I", "J", "Z", "Ljava/lang/String;", "[B", "Ljava/lang/Object;"
    };

    private static final String[] RETURN_DESCS = {
            "V", "I", "J", "Z", "Ljava/lang/String;", "Ljava/lang/Object;"
    };

    /** Malformed generic signatures. The JVM ignores them; a strict parser does not. */
    private static final String[] BAD_FIELD_SIGS = {
            "Ljava/util/List<;",
            "Ljava/util/Map<TK;TV;",
            "L<>;",
            "TV;;;",
            "[LK",
            "Ljava/util/List<**>;",
            "L;",
            "Ljava/lang/Object<*>;",
            "Ljava/lang/Object<+*>;"
    };

    private static final String[] BAD_METHOD_SIGS = {
            "<T::::>()V",
            "()L;",
            "<>()V",
            "(TX;)TY",
            "()Ljava/util/List<;",
            "(L;)V",
            "(L<>;)V",
            "<A:Ljava/lang/Object;>(!)V",
            "(Ljava/util/Map<**>;)V",
            "<T:Ljava/lang/Object<*>;>Ljava/lang/Object;",
            "<T::Ljava/lang/Comparable<TT;>;:Ljava/lang/Cloneable;>(TT;)TT;",
            "<X:TT;T:TX;>()V",
            "(Ljava/util/List<Ljava/util/List<Ljava/util/List<Ljava/util/List<*>;>;>;>;)V"
    };

    /** Annotations whose type does not exist. Only attached to synthetic decoys. */
    private static final String[] GHOST_ANNOTATIONS = {
            "Lez/poison/$Ghost;",
            "Ljava/lang/$NoSuchAnno;",
            "Lsun/misc/$Removed;",
            "Ljava/lang/annotation/$Invalid;",
            "Lio/github/hht0rro/javashroud/$Absent;"
    };

    /** Names whose reflective lookup would break when a second member shares them. */
    private static final Set<String> SERIALIZATION_HOOKS = Set.of(
            "readObject", "writeObject", "readObjectNoData", "readResolve", "writeReplace",
            "toString", "equals", "hashCode", "clone", "finalize", "compareTo", "compare",
            "iterator", "next", "hasNext", "size", "get", "set", "run", "call", "accept",
            "apply", "test", "getMessage", "getCause", "fillInStackTrace", "main",
            "serialVersionUID");

    // -----------------------------------------------------------------
    // Per-build state
    // -----------------------------------------------------------------

    private Config.DecompilerTraps cfg;
    private Config.Reflection reflectionConfig;
    private Handle bsm;
    private long protectionSeed;
    private int indyCounter;

    /**
     * Namespace of the dedicated classes that carry the malformed generic signatures.
     *
     * <p>These classes are protector-owned, so the structure-hiding remapper turns them into
     * neutral names before the artifact is written.</p>
     */
    private static final String TRAP_PACKAGE = "com/aegisj/decoy/";
    /** Upper bound on the number of dedicated signature-trap classes per build. */
    private static final int MAX_SIGNATURE_TRAPS = 8;

    /** The dedicated classes that carry the malformed generic signatures of this build. */
    private final List<ClassNode> signatureTraps = new ArrayList<>();
    /** Round-robin cursor over {@link #signatureTraps}. */
    private int signatureTrapCursor;
    /** Counter that keeps the members of a trap class unique. */
    private int signatureTrapMember;

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Decompiler trap / AST shatter shapes";
    }

    @Override
    public boolean enabled(Config config) {
        return com.aegisj.core.ProtectionPolicy.passEnabled(
                config, com.aegisj.core.ProtectionPolicy.Facet.TRAPS);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        cfg = ctx.config.decompilerTraps;
        reflectionConfig = ctx.config.reflection;
        protectionSeed = ctx.config.cryptographicSeed();
        indyCounter = 0;

        // The trap sites need the shared bootstrap and the helper class.
        Injector.ensureRuntime(ctx.workspace, ctx.config.seed, protectionSeed,
                ctx.config.constants.hideBuildSeed);
        DReflectionRewriter.ensureBootstrap(ctx.workspace, ctx.config.reflection);
        bsm = DReflectionRewriter.sharedBootstrapHandle(ctx.config.reflection);

        int ghostLocals = 0;
        int checkcasts = 0;
        int comparisons = 0;
        int poisonSlots = 0;
        int finallyLayers = 0;
        int wideSites = 0;
        int illegalMembers = 0;
        int poisonedMembers = 0;
        int pooledClasses = 0;
        int decoyArrays = 0;
        int hashOperators = 0;

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            if (Injector.isRuntimeClass(cn.name)) continue;
            if (cn.name.startsWith("com/aegisj/") || cn.name.startsWith("zkm/fx/")) continue;
            if (ctx.config.isClassExcluded(cn.name)) continue;
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION
                    | Opcodes.ACC_MODULE)) != 0) {
                continue;
            }
            if (cn.recordComponents != null && !cn.recordComponents.isEmpty()) continue;
            if (!ctx.allowsProtection(cn.name,
                    com.aegisj.core.ProtectionPolicy.Facet.TRAPS)) continue;

            Random rnd = ctx.random.forPass(ID, cn.name);

            if (cfg.ghostLocals) {
                ghostLocals += applyGhostLocals(ctx, cn, rnd);
            }
            if (cfg.checkcastNarrowing) {
                checkcasts += applyCheckcastNarrowing(ctx, cn, rnd);
            }
            if (cfg.comparisonMangling) {
                comparisons += applyComparisonMangling(ctx, cn, rnd);
            }
            if (cfg.hashOperators) {
                hashOperators += applyHashOperators(ctx, cn, rnd);
            }
            if (cfg.stackMapPoison) {
                poisonSlots += applyStackMapPoison(ctx, cn, rnd);
            }
            if (cfg.wideInstructions) {
                wideSites += applyWideInstructions(ctx, cn, rnd);
            }
            if (cfg.finallyDepth > 0) {
                finallyLayers += applyFinallyDepth(ctx, cn, rnd);
            }
            if (cfg.stringPool) {
                pooledClasses += applyStringPool(ctx, cn, rnd);
            }
            if (cfg.ahegao) {
                decoyArrays += applyAhegao(ctx, cn, rnd);
            }
            int[] poison = applyMemberPoison(ctx, cn, rnd);
            illegalMembers += poison[0];
            poisonedMembers += poison[1];
        }

        int padded = 0;
        if (cfg.descriptorPadding) {
            padded = applyDescriptorPadding(ctx);
        }

        ctx.metrics.increment("traps.ghostLocals", ghostLocals);
        ctx.metrics.increment("traps.checkcastNarrowing", checkcasts);
        ctx.metrics.increment("traps.comparisonMangling", comparisons);
        ctx.metrics.increment("traps.stackMapPoison", poisonSlots);
        ctx.metrics.increment("traps.finallyLayers", finallyLayers);
        ctx.metrics.increment("traps.wideInstructions", wideSites);
        ctx.metrics.increment("traps.illegalMembers", illegalMembers);
        ctx.metrics.increment("traps.poisonedMembers", poisonedMembers);
        ctx.metrics.increment("traps.stringPoolClasses", pooledClasses);
        ctx.metrics.increment("traps.decoyStringArrays", decoyArrays);
        ctx.metrics.increment("traps.hashOperators", hashOperators);
        ctx.metrics.increment("traps.paddedMethods", padded);

        if (ctx.config.verbose) {
            System.out.println("[aegisj] " + ID + ": ghostLocals=" + ghostLocals
                    + " checkcast=" + checkcasts + " comparisons=" + comparisons
                    + " poisonSlots=" + poisonSlots + " finallyLayers=" + finallyLayers
                    + " wide=" + wideSites + " illegalMembers=" + illegalMembers
                    + " poisonedMembers=" + poisonedMembers
                    + " pooledClasses=" + pooledClasses
                    + " hashOperators=" + hashOperators
                    + " paddedMethods=" + padded);
        }
    }

    // =================================================================
    // invokedynamic helpers
    // =================================================================

    /** Builds a trap call site that resolves to {@code helperName} of {@link #TRAPS}. */
    private InvokeDynamicInsnNode trapSite(String descriptor, String helperName) {
        String indyName = "x" + Integer.toHexString(0x51a7 + (indyCounter++ * 0x9e37));
        return DReflectionRewriter.sharedIndy(indyName, descriptor, TRAPS, helperName,
                bsm, reflectionConfig, protectionSeed);
    }

    // =================================================================
    // JavaShroud: GhostLocalTransforms
    // =================================================================

    /**
     * Inserts an identity round trip on int locals.
     *
     * <p>JavaShroud inserts the block <em>before</em> the store it follows, which reads a
     * local slot that the verifier still considers uninitialised. The port inserts it
     * <em>after</em> the store.</p>
     */
    private int applyGhostLocals(PassContext ctx, ClassNode cn, Random rnd) {
        int count = 0;
        for (MethodNode mn : cn.methods) {
            if (!eligibleForBodyEdits(mn)) continue;
            if (mn.instructions.size() < 6) continue;
            List<VarInsnNode> stores = new ArrayList<>();
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (insn instanceof VarInsnNode var && var.getOpcode() == Opcodes.ISTORE) {
                    stores.add(var);
                }
            }
            if (stores.isEmpty()) continue;
            int budget = Math.max(1, cfg.maxSitesPerMethod);
            int used = 0;
            for (VarInsnNode store : stores) {
                if (used >= budget) break;
                InsnList block = new InsnList();
                block.add(new VarInsnNode(Opcodes.ILOAD, store.var));
                block.add(trapSite("(I)I", H_ID_INT));
                block.add(new VarInsnNode(Opcodes.ISTORE, store.var));
                // The block goes directly behind the store, so the slot it reads is
                // already initialised.
                mn.instructions.insert(store, block);
                used++;
                count++;
            }
            if (used > 0) dropLocalDebugInfo(mn);
        }
        return count;
    }

    // =================================================================
    // JavaShroud: CheckcastNarrowingTransforms
    // =================================================================

    /**
     * Inserts DUP / identity / CHECKCAST / POP after a reference load.
     *
     * <p>JavaShroud places the block before the load it belongs to, which duplicates the
     * wrong value and can even duplicate an uninitialised {@code this}. The port places it
     * after the load.</p>
     */
    private int applyCheckcastNarrowing(PassContext ctx, ClassNode cn, Random rnd) {
        int count = 0;
        for (MethodNode mn : cn.methods) {
            if (!eligibleForBodyEdits(mn)) continue;
            if ("<init>".equals(mn.name)) continue;
            if (mn.instructions.size() < 6) continue;
            List<VarInsnNode> loads = new ArrayList<>();
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (insn instanceof VarInsnNode var && var.getOpcode() == Opcodes.ALOAD) {
                    loads.add(var);
                }
            }
            int budget = Math.max(1, cfg.maxSitesPerMethod);
            int used = 0;
            for (VarInsnNode load : loads) {
                if (used >= budget) break;
                InsnList block = new InsnList();
                block.add(new InsnNode(Opcodes.DUP));
                block.add(trapSite("(Ljava/lang/Object;)Ljava/lang/Object;", H_ID_OBJECT));
                block.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Object"));
                block.add(new InsnNode(Opcodes.POP));
                // The block goes directly behind the load, so it duplicates the value the
                // load produced - never the value of the instruction that follows it.
                mn.instructions.insert(load, block);
                used++;
                count++;
            }
            if (used > 0) dropLocalDebugInfo(mn);
        }
        return count;
    }

    // =================================================================
    // JavaShroud: ComparisonManglingTransforms
    // =================================================================

    /** Replaces the five comparison instructions with helper calls of identical meaning. */
    private int applyComparisonMangling(PassContext ctx, ClassNode cn, Random rnd) {
        int count = 0;
        for (MethodNode mn : cn.methods) {
            if (!eligibleForBodyEdits(mn)) continue;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                InvokeDynamicInsnNode replacement = null;
                switch (insn.getOpcode()) {
                    case Opcodes.LCMP -> replacement = trapSite("(JJ)I", H_CMP_LONG);
                    case Opcodes.FCMPL -> replacement = trapSite("(FF)I", H_CMP_FLOAT_L);
                    case Opcodes.FCMPG -> replacement = trapSite("(FF)I", H_CMP_FLOAT_G);
                    case Opcodes.DCMPL -> replacement = trapSite("(DD)I", H_CMP_DOUBLE_L);
                    case Opcodes.DCMPG -> replacement = trapSite("(DD)I", H_CMP_DOUBLE_G);
                    default -> {
                        // not a comparison
                    }
                }
                if (replacement == null) continue;
                mn.instructions.set(insn, replacement);
                count++;
            }
        }
        return count;
    }

    // =================================================================
    // skidfuscator: InstanceOfHashTransformer / StringEqualsHashTransformer
    // =================================================================

    /**
     * Replaces INSTANCEOF and {@code String.equals} with helper calls.
     *
     * <p>skidfuscator derives the answer from the hash alone, which is unsound (two
     * different strings can share a hash). The port keeps the result exact: the helper
     * performs the real check and the hash is only a fast path, so the program behaves
     * identically while the call site no longer contains the recognisable operator.</p>
     */
    private int applyHashOperators(PassContext ctx, ClassNode cn, Random rnd) {
        int count = 0;
        for (MethodNode mn : cn.methods) {
            if (!eligibleForBodyEdits(mn)) continue;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (insn.getOpcode() == Opcodes.INSTANCEOF) {
                    TypeInsnNode type = (TypeInsnNode) insn;
                    InsnList replacement = new InsnList();
                    replacement.add(new LdcInsnNode(Type.getObjectType(type.desc)));
                    replacement.add(trapSite("(Ljava/lang/Object;Ljava/lang/Class;)Z",
                            H_INSTANCE_OF));
                    mn.instructions.insertBefore(insn, replacement);
                    mn.instructions.remove(insn);
                    count++;
                    continue;
                }
                if (insn instanceof MethodInsnNode call
                        && call.getOpcode() == Opcodes.INVOKEVIRTUAL
                        && "java/lang/String".equals(call.owner)
                        && "equals".equals(call.name)
                        && "(Ljava/lang/Object;)Z".equals(call.desc)) {
                    InvokeDynamicInsnNode replacement = trapSite(
                            "(Ljava/lang/String;Ljava/lang/Object;)Z", H_STR_EQUALS);
                    mn.instructions.set(call, replacement);
                    count++;
                }
            }
        }
        return count;
    }

    // =================================================================
    // JavaShroud: StackMapTypePoisonTransforms
    // =================================================================

    /**
     * Forces the verifier to merge a local slot to {@code java/lang/Object}.
     *
     * <p>Two divergent paths store incompatible reference types into the same fresh slot.
     * The slot is never read again, so the merge cannot change the behaviour, but a
     * decompiler that recovers variable types from the stack map frames now sees
     * {@code Object}.</p>
     */
    private int applyStackMapPoison(PassContext ctx, ClassNode cn, Random rnd) {
        int count = 0;
        for (MethodNode mn : cn.methods) {
            if (!eligibleForBodyEdits(mn)) continue;
            if ("<init>".equals(mn.name)) continue;
            if (mn.instructions.size() < 8) continue;

            int slot = nextFreeLocal(mn);
            if (slot < 0) continue;

            AbstractInsnNode first = firstRealInstruction(mn);
            if (first == null) continue;

            LabelNode taken = new LabelNode();
            LabelNode merge = new LabelNode();

            InsnList block = new InsnList();
            if (cfg.switchSeeds) {
                // The seed comes out of a switch, so a reader that only understands
                // constants and field loads cannot fold the predicate.
                block.add(new LdcInsnNode(Integer.valueOf(rnd.nextInt(4))));
                block.add(trapSite("(I)I", H_SWITCH_SEED));
            } else {
                block.add(new LdcInsnNode(Integer.valueOf(1)));
            }
            block.add(new JumpInsnNode(Opcodes.IFNE, taken));
            block.add(new InsnNode(Opcodes.ACONST_NULL));
            block.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/String"));
            block.add(new VarInsnNode(Opcodes.ASTORE, slot));
            block.add(new JumpInsnNode(Opcodes.GOTO, merge));
            block.add(taken);
            block.add(new InsnNode(Opcodes.ACONST_NULL));
            block.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Integer"));
            block.add(new VarInsnNode(Opcodes.ASTORE, slot));
            block.add(merge);

            mn.instructions.insertBefore(first, block);
            dropLocalDebugInfo(mn);
            count++;
        }
        return count;
    }

    // =================================================================
    // JavaShroud: WideInstructionTransforms
    // =================================================================

    /**
     * Emits a genuinely wide encoded IINC pair.
     *
     * <p>The {@code wide} prefix is only legal for a local index above 255, so the
     * transform allocates a slot at index 256 or above and increments and decrements it.
     * The pair is net zero, so the slot keeps its value.</p>
     */
    private int applyWideInstructions(PassContext ctx, ClassNode cn, Random rnd) {
        int count = 0;
        for (MethodNode mn : cn.methods) {
            if (!eligibleForBodyEdits(mn)) continue;
            if (mn.instructions.size() < 8) continue;
            VarInsnNode anchor = null;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (insn instanceof VarInsnNode var && var.getOpcode() == Opcodes.ISTORE) {
                    anchor = var;
                    break;
                }
            }
            if (anchor == null) continue;

            int slot = Math.max(256, nextFreeLocal(mn));
            InsnList block = new InsnList();
            block.add(new InsnNode(Opcodes.ICONST_0));
            block.add(new VarInsnNode(Opcodes.ISTORE, slot));
            block.add(new org.objectweb.asm.tree.IincInsnNode(slot, 1));
            block.add(new org.objectweb.asm.tree.IincInsnNode(slot, -1));
            // The pair goes directly behind the anchor instruction.
            mn.instructions.insert(anchor, block);
            dropLocalDebugInfo(mn);
            count++;
        }
        return count;
    }

    // =================================================================
    // JavaShroud: FinallyDepthBombTransforms
    // =================================================================

    /**
     * Wraps the body in N nested catch-all layers.
     *
     * <p>The original transform emits exception ranges that overlap partially. That shape
     * is legal in a class file but ASM cannot compute stack map frames for it, so this port
     * emits strictly nested ranges: every layer starts at the same instruction and ends at
     * a later one, which keeps every range contained in the next.</p>
     *
     * <p>Each handler runs an invokedynamic no-op and rethrows the original exception, so
     * the observable behaviour - including the stack trace - is unchanged.</p>
     */
    private int applyFinallyDepth(PassContext ctx, ClassNode cn, Random rnd) {
        int depth = Math.max(2, Math.min(4, cfg.finallyDepth));
        int count = 0;
        for (MethodNode mn : cn.methods) {
            if (!eligibleForBodyEdits(mn)) continue;
            if ("<clinit>".equals(mn.name)) continue;
            // A constructor cannot carry an exception range that starts before the
            // super() call: the receiver is uninitialized there, and the handler frame
            // cannot be expressed.
            if ("<init>".equals(mn.name)) continue;
            // A method that already owns exception handlers would produce partially
            // overlapping ranges once the layers are added.
            if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) continue;

            List<AbstractInsnNode> real = realInstructions(mn);
            if (real.size() < depth + 2) continue;

            // The start label: the very first instruction of the body.
            AbstractInsnNode first = mn.instructions.getFirst();
            if (first == null) continue;
            LabelNode start = new LabelNode();
            mn.instructions.insertBefore(first, start);

            // Split points: after the i-th real instruction, for i = 0 .. depth - 2. The
            // labels are inserted in place; the instruction list is never rebuilt, because
            // moving a node into another list corrupts the chain of the first one.
            List<LabelNode> splitLabels = new ArrayList<>();
            for (int i = 0; i < depth - 1; i++) {
                LabelNode label = new LabelNode();
                mn.instructions.insert(real.get(i), label);
                splitLabels.add(label);
            }

            // The end of the body and the handler blocks, placed behind the body.
            LabelNode end = new LabelNode();
            mn.instructions.add(end);

            List<TryCatchBlockNode> handlers = new ArrayList<>();
            List<LabelNode> handlerLabels = new ArrayList<>();
            for (int i = 0; i < depth; i++) {
                LabelNode handler = new LabelNode();
                handlerLabels.add(handler);
                mn.instructions.add(handler);
                mn.instructions.add(trapSite("()V", H_NOOP));
                mn.instructions.add(new InsnNode(Opcodes.ATHROW));
            }

            // The range of layer i is [start, end_i). end_i is the i-th split label for
            // i < depth - 1 and the end of the body for the outermost layer, so every
            // range is strictly contained in the next one.
            for (int i = 0; i < depth; i++) {
                LabelNode rangeEnd = (i < depth - 1) ? splitLabels.get(i) : end;
                handlers.add(new TryCatchBlockNode(start, rangeEnd, handlerLabels.get(i),
                        "java/lang/Throwable"));
            }

            if (mn.tryCatchBlocks == null) mn.tryCatchBlocks = new ArrayList<>();
            // The smallest range comes first: the exception table is searched in order.
            mn.tryCatchBlocks.addAll(0, handlers);
            dropLocalDebugInfo(mn);
            count += depth;
        }
        return count;
    }

    // =================================================================
    // JavaShroud: StringArrayPoolTransforms
    // =================================================================

    /** Collects the string constants of a class into one private array. */
    private int applyStringPool(PassContext ctx, ClassNode cn, Random rnd) {
        if ((cn.access & (Opcodes.ACC_ENUM | Opcodes.ACC_RECORD)) != 0) return 0;
        List<String> pool = new ArrayList<>();
        Map<String, Integer> index = new LinkedHashMap<>();
        for (MethodNode mn : cn.methods) {
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String value) {
                    if (!index.containsKey(value)) {
                        index.put(value, pool.size());
                        pool.add(value);
                    }
                }
            }
        }
        if (pool.size() < 2) return 0;

        String fieldName = uniqueFieldName(cn, "aegisj$pool");
        String fieldDesc = "[Ljava/lang/String;";
        if (fieldName == null) return 0;

        FieldNode field = new FieldNode(Opcodes.ASM9,
                Injector.staticFieldAccess(cn,
                        Opcodes.ACC_PRIVATE | Opcodes.ACC_SYNTHETIC),
                fieldName, fieldDesc, null, null);
        cn.fields.add(field);

        MethodNode clinit = findOrCreateClinit(cn);
        InsnList init = new InsnList();
        init.add(pushInt(pool.size()));
        init.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/String"));
        init.add(new FieldInsnNode(Opcodes.PUTSTATIC, cn.name, fieldName, fieldDesc));
        for (int i = 0; i < pool.size(); i++) {
            init.add(new FieldInsnNode(Opcodes.GETSTATIC, cn.name, fieldName, fieldDesc));
            init.add(pushInt(i));
            init.add(new LdcInsnNode(pool.get(i)));
            init.add(new InsnNode(Opcodes.AASTORE));
        }
        AbstractInsnNode first = clinit.instructions.getFirst();
        if (first == null) {
            clinit.instructions.add(init);
        } else {
            clinit.instructions.insertBefore(first, init);
        }

        for (MethodNode mn : cn.methods) {
            if ("<clinit>".equals(mn.name)) continue;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (!(insn instanceof LdcInsnNode ldc) || !(ldc.cst instanceof String value)) {
                    continue;
                }
                Integer position = index.get(value);
                if (position == null) continue;
                InsnList replacement = new InsnList();
                replacement.add(new FieldInsnNode(Opcodes.GETSTATIC, cn.name, fieldName, fieldDesc));
                replacement.add(pushInt(position));
                replacement.add(new InsnNode(Opcodes.AALOAD));
                mn.instructions.insertBefore(insn, replacement);
                mn.instructions.remove(insn);
            }
        }
        return 1;
    }

    // =================================================================
    // skidfuscator: AhegaoTransformer
    // =================================================================

    /** Adds a per-class array of decorative decoy strings. */
    private int applyAhegao(PassContext ctx, ClassNode cn, Random rnd) {
        if ((cn.access & (Opcodes.ACC_ENUM | Opcodes.ACC_RECORD | Opcodes.ACC_INTERFACE)) != 0) {
            return 0;
        }
        String fieldName = uniqueFieldName(cn, "aegisj$art");
        if (fieldName == null) return 0;
        String fieldDesc = "[Ljava/lang/String;";
        cn.fields.add(new FieldNode(Opcodes.ASM9,
                Injector.staticFieldAccess(cn,
                        Opcodes.ACC_PRIVATE | Opcodes.ACC_SYNTHETIC),
                fieldName, fieldDesc, null, null));

        List<String> art = brailleArt(rnd);
        MethodNode clinit = findOrCreateClinit(cn);
        InsnList init = new InsnList();
        init.add(pushInt(art.size()));
        init.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/String"));
        init.add(new FieldInsnNode(Opcodes.PUTSTATIC, cn.name, fieldName, fieldDesc));
        for (int i = 0; i < art.size(); i++) {
            init.add(new FieldInsnNode(Opcodes.GETSTATIC, cn.name, fieldName, fieldDesc));
            init.add(pushInt(i));
            init.add(new LdcInsnNode(art.get(i)));
            init.add(new InsnNode(Opcodes.AASTORE));
        }
        AbstractInsnNode first = clinit.instructions.getFirst();
        if (first == null) {
            clinit.instructions.add(init);
        } else {
            clinit.instructions.insertBefore(first, init);
        }
        return 1;
    }

    /** Builds a small block of braille art, used as inert decoy content. */
    private static List<String> brailleArt(Random rnd) {
        String[] rows = {
                "⠿⠿⠿⠿⠿⠿⠿⠿⠿⠿",
                "⠿⠿⠿⠿⠿⠿⠿⠿⠿⠿",
                "⠿⠿⠿⠿⠿⠿⠿⠿⠿⠿",
                "⠿⠿⠿⠿⠿⠿⠿⠿⠿⠿"
        };
        List<String> out = new ArrayList<>(rows.length);
        for (String row : rows) {
            out.add("/* " + row + " */");
        }
        if (rnd.nextBoolean()) {
            out.add("// " + "aeiou".repeat(1 + rnd.nextInt(3)));
        }
        return out;
    }

    // =================================================================
    // nullfuscator: AntiDecompilerTransformer / AntiDeobfuscatorTransformer
    // =================================================================

    /**
     * Adds members whose shape is legal in a class file but illegal in Java source.
     *
     * @return {@code [illegalMembers, poisonedMembers]}
     */
    private int[] applyMemberPoison(PassContext ctx, ClassNode cn, Random rnd) {
        int illegal = 0;
        int poisoned = 0;
        int level = Math.max(0, Math.min(3, cfg.antiDecompilerLevel));
        int deobfLevel = Math.max(0, Math.min(3, cfg.antiDeobfuscatorLevel));
        if (level == 0 && deobfLevel == 0) return new int[]{0, 0};

        Set<String> fieldKeys = new LinkedHashSet<>();
        for (FieldNode f : cn.fields) {
            fieldKeys.add(f.name + " " + f.desc);
        }
        Set<String> methodKeys = new LinkedHashSet<>();
        for (MethodNode m : cn.methods) {
            methodKeys.add(m.name + m.desc);
        }

        List<MethodNode> decoyMethods = new ArrayList<>();
        List<FieldNode> decoyFields = new ArrayList<>();

        if (level >= 1) {
            // (1) Fields whose name is a Java keyword.
            int fields = level;
            for (int i = 0; i < fields; i++) {
                String name = BAD_NAMES[rnd.nextInt(BAD_NAMES.length)];
                String desc = FIELD_DESCS[rnd.nextInt(FIELD_DESCS.length)];
                if (!fieldKeys.add(name + " " + desc)) continue;
                FieldNode fn = new FieldNode(Opcodes.ASM9,
                        Injector.staticFieldAccess(cn,
                                Opcodes.ACC_PRIVATE | Opcodes.ACC_SYNTHETIC),
                        name, desc, null, null);
                cn.fields.add(fn);
                decoyFields.add(fn);
                illegal++;
            }
            // (2) A method whose name is a Java keyword.
            String methodName = BAD_NAMES[rnd.nextInt(BAD_NAMES.length)];
            if (methodKeys.add(methodName + "()V")) {
                MethodNode mn = new MethodNode(Opcodes.ASM9,
                        Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                        methodName, "()V", null, null);
                mn.instructions.add(new InsnNode(Opcodes.RETURN));
                mn.maxStack = 0;
                mn.maxLocals = 0;
                cn.methods.add(mn);
                decoyMethods.add(mn);
                illegal++;
            }
        }

        if (level >= 2) {
            // (3) A method that differs from an existing one only in its return type.
            illegal += addReturnTypeCollision(ctx, cn, rnd, methodKeys, decoyMethods);
            // (4) A field that differs from an existing one only in its descriptor.
            illegal += addFieldDescriptorCollision(ctx, cn, rnd, fieldKeys, decoyFields);
        }

        if (deobfLevel >= 1) {
            // Malformed generic signatures and ghost annotations on the synthetic decoys
            // only. A real member keeps a valid signature, because a malformed one can make
            // a generic reflection call throw MalformedParameterizedTypeException.
            //
            // The malformed signatures themselves now live on a DEDICATED trap class, never
            // on a real application class. A malformed Signature attribute is a fingerprint:
            // it tells a static reader "this class was touched by the protector", and it
            // makes javap and CFR abort on the application classes instead of on the
            // decoys. Keeping the landmine and removing the fingerprint are separate
            // concerns, so the landmine stays in the artifact - on a class whose whole
            // purpose is to be hostile.
            ClassNode trap = signatureTrap(ctx);
            for (MethodNode mn : decoyMethods) {
                if (deobfLevel >= 2 && reflectionSafeClass(ctx, cn)) {
                    poisonAnnotations(mn, rnd, deobfLevel);
                }
                trapMethod(trap, mn.name, mn.desc,
                        BAD_METHOD_SIGS[rnd.nextInt(BAD_METHOD_SIGS.length)]);
                poisoned++;
            }
            for (FieldNode fn : decoyFields) {
                if (deobfLevel >= 2 && reflectionSafeClass(ctx, cn)) {
                    poisonFieldAnnotations(fn, rnd);
                }
                trapField(trap, fn.name, fn.desc,
                        BAD_FIELD_SIGS[rnd.nextInt(BAD_FIELD_SIGS.length)]);
                poisoned++;
            }
            if (deobfLevel >= 1) {
                // A couple of additional decoys so the poisoned members are not the only
                // synthetic members of the trap class.
                for (int i = 0; i < deobfLevel; i++) {
                    String name = uniqueMemberName(cn, methodKeys, fieldKeys);
                    if (name == null) continue;
                    String desc = "(" + "I".repeat(1 + i) + ")V";
                    trapMethod(trap, name, desc,
                            BAD_METHOD_SIGS[rnd.nextInt(BAD_METHOD_SIGS.length)]);
                    poisoned++;
                }
            }
        }
        return new int[]{illegal, poisoned};
    }

    /**
     * Returns one of the dedicated classes that carry the malformed generic signatures.
     *
     * <p>The pool is bounded so a large application cannot inflate the class count without
     * limit. The class is registered in the workspace immediately, so it is written to the
     * artifact like any other class.</p>
     */
    private ClassNode signatureTrap(PassContext ctx) {
        if (signatureTraps.isEmpty()
                || signatureTraps.size() < MAX_SIGNATURE_TRAPS) {
            ClassNode cn = new ClassNode(Opcodes.ASM9);
            cn.version = Opcodes.V17;
            cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER;
            String simple = "SigTrap" + signatureTraps.size();
            cn.name = TRAP_PACKAGE + simple;
            cn.superName = "java/lang/Object";
            MethodNode ctor = new MethodNode(Opcodes.ASM9, Opcodes.ACC_PUBLIC,
                    "<init>", "()V", null, null);
            ctor.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
            ctor.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                    "java/lang/Object", "<init>", "()V", false));
            ctor.instructions.add(new InsnNode(Opcodes.RETURN));
            ctor.maxStack = 1;
            ctor.maxLocals = 1;
            cn.methods.add(ctor);
            signatureTraps.add(cn);
            ctx.workspace.classes.put(cn.name, cn);
        }
        ClassNode trap = signatureTraps.get(signatureTrapCursor % signatureTraps.size());
        signatureTrapCursor++;
        return trap;
    }

    /**
     * Adds a method with a malformed generic signature to a trap class.
     *
     * <p>The member name is unique inside the trap class; the original name is not reused
     * because two application classes may contribute the same decoy name.</p>
     */
    private void trapMethod(ClassNode trap, String originalName, String originalDesc,
                            String signature) {
        String name = "m" + Integer.toHexString(signatureTrapMember++);
        MethodNode mn = new MethodNode(Opcodes.ASM9,
                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                name, "()V", signature, null);
        mn.instructions.add(new InsnNode(Opcodes.RETURN));
        mn.maxStack = 0;
        mn.maxLocals = 0;
        trap.methods.add(mn);
    }

    /** Adds a field with a malformed generic signature to a trap class. */
    private void trapField(ClassNode trap, String originalName, String originalDesc,
                           String signature) {
        String name = "f" + Integer.toHexString(signatureTrapMember++);
        trap.fields.add(new FieldNode(Opcodes.ASM9,
                Injector.staticFieldAccess(trap,
                        Opcodes.ACC_PRIVATE | Opcodes.ACC_SYNTHETIC),
                name, "I", signature, null));
    }

    /**
     * Adds a method that has the same name and parameters as an existing method but a
     * different return type. Such a pair cannot be expressed in Java source, but the class
     * file format allows it because the return type is part of the descriptor.
     */
    private int addReturnTypeCollision(PassContext ctx, ClassNode cn, Random rnd,
                                       Set<String> methodKeys, List<MethodNode> decoys) {
        List<MethodNode> candidates = new ArrayList<>();
        for (MethodNode m : cn.methods) {
            if (m == null) continue;
            if ("<init>".equals(m.name) || "<clinit>".equals(m.name)) continue;
            if (SERIALIZATION_HOOKS.contains(m.name)) continue;
            if (reflectivelyUsed(ctx, m.name)) continue;
            if ((m.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
            candidates.add(m);
        }
        if (candidates.isEmpty()) return 0;
        MethodNode source = candidates.get(rnd.nextInt(candidates.size()));
        String params = source.desc.substring(0, source.desc.indexOf(')') + 1);
        String returnDesc = pickUnusedReturn(source.name, params, methodKeys, rnd);
        if (returnDesc == null) return 0;
        String desc = params + returnDesc;
        MethodNode mn = new MethodNode(Opcodes.ASM9,
                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                source.name, desc, null, null);
        emitReturnStub(mn.instructions, returnDesc);
        mn.maxStack = 2;
        mn.maxLocals = Math.max(1, Type.getArgumentTypes(params).length);
        cn.methods.add(mn);
        methodKeys.add(source.name + desc);
        decoys.add(mn);
        return 1;
    }

    /**
     * Adds a field that has the same name as an existing field but a different descriptor.
     *
     * <p>Only private static fields are used as the source, because {@code getDeclaredField}
     * returns the first match and the new field is appended, so the original stays
     * reachable.</p>
     */
    private int addFieldDescriptorCollision(PassContext ctx, ClassNode cn, Random rnd,
                                            Set<String> fieldKeys, List<FieldNode> decoys) {
        List<FieldNode> candidates = new ArrayList<>();
        for (FieldNode f : cn.fields) {
            if (f == null) continue;
            if ((f.access & Opcodes.ACC_PRIVATE) == 0) continue;
            if ((f.access & Opcodes.ACC_STATIC) == 0) continue;
            if ("serialVersionUID".equals(f.name)) continue;
            if (reflectivelyUsed(ctx, f.name)) continue;
            candidates.add(f);
        }
        if (candidates.isEmpty()) return 0;
        FieldNode source = candidates.get(rnd.nextInt(candidates.size()));
        String desc = pickUnusedFieldDesc(source.name, fieldKeys, rnd);
        if (desc == null) return 0;
        FieldNode fn = new FieldNode(Opcodes.ASM9,
                Injector.staticFieldAccess(cn,
                        Opcodes.ACC_PRIVATE | Opcodes.ACC_SYNTHETIC),
                source.name, desc, null, null);
        cn.fields.add(fn);
        fieldKeys.add(source.name + " " + desc);
        decoys.add(fn);
        return 1;
    }

    // =================================================================
    // JavaShroud: MethodDescriptorPaddingTransforms
    // =================================================================

    /**
     * Adds a trailing dummy parameter to private static methods.
     *
     * <p>Only methods that are private, static and not referenced by a method handle or a
     * constant dynamic are padded, because changing a descriptor also changes the type of
     * every method handle that points at the method, and those call sites cannot be
     * rewritten safely.</p>
     */
    private int applyDescriptorPadding(PassContext ctx) {
        Set<String> handleTargets = new HashSet<>();
        for (ClassNode cn : ctx.workspace.classes.values()) {
            for (MethodNode mn : cn.methods) {
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Handle handle) {
                        handleTargets.add(handle.getOwner() + "#" + handle.getName()
                                + handle.getDesc());
                    }
                    if (insn instanceof org.objectweb.asm.tree.InvokeDynamicInsnNode indy
                            && indy.bsmArgs != null) {
                        for (Object arg : indy.bsmArgs) {
                            if (arg instanceof Handle handle) {
                                handleTargets.add(handle.getOwner() + "#" + handle.getName()
                                        + handle.getDesc());
                            }
                        }
                    }
                }
            }
        }

        int padded = 0;
        List<ClassNode> classes = new ArrayList<>(ctx.workspace.classes.values());
        for (ClassNode cn : classes) {
            if (cn == null || cn.name == null) continue;
            if (Injector.isRuntimeClass(cn.name)) continue;
            if (ctx.config.isClassExcluded(cn.name)) continue;
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0) continue;
            if (!ctx.allowsProtection(cn.name,
                    com.aegisj.core.ProtectionPolicy.Facet.TRAPS)) continue;

            for (MethodNode mn : new ArrayList<>(cn.methods)) {
                if (mn == null) continue;
                if ((mn.access & Opcodes.ACC_PRIVATE) == 0) continue;
                if ((mn.access & Opcodes.ACC_STATIC) == 0) continue;
                if ((mn.access & (Opcodes.ACC_SYNTHETIC | Opcodes.ACC_BRIDGE)) != 0) continue;
                if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) continue;
                if (mn.instructions == null || mn.instructions.size() == 0) continue;
                if (handleTargets.contains(cn.name + "#" + mn.name + mn.desc)) continue;
                if (reflectivelyUsed(ctx, mn.name)) continue;

                // The dummy parameter goes behind the existing parameters; the return type
                // stays where it is. appendParameter also shifts every local reference, so
                // the dummy slot cannot overwrite the method's first local.
                String oldDesc = mn.desc;
                Injector.appendParameter(mn, org.objectweb.asm.Type.INT_TYPE);
                padded++;

                // Update every direct call site in the whole workspace.
                for (ClassNode target : ctx.workspace.classes.values()) {
                    for (MethodNode caller : target.methods) {
                        for (AbstractInsnNode insn : caller.instructions.toArray()) {
                            if (!(insn instanceof MethodInsnNode call)) continue;
                            if (!cn.name.equals(call.owner)) continue;
                            if (!mn.name.equals(call.name)) continue;
                            if (!oldDesc.equals(call.desc)) continue;
                            InsnList prefix = new InsnList();
                            prefix.add(new InsnNode(Opcodes.ICONST_0));
                            caller.instructions.insertBefore(call, prefix);
                            call.desc = mn.desc;
                        }
                    }
                }
            }
        }
        return padded;
    }

    // =================================================================
    // shared helpers
    // =================================================================

    /** True when the method may receive body edits. */
    private static boolean eligibleForBodyEdits(MethodNode mn) {
        if (mn == null || mn.instructions == null) return false;
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return false;
        if ("<clinit>".equals(mn.name)) return false;
        // P55: every body edit in this pass adds instructions, so a method that already
        // fills the byte budget of the Code attribute is left alone.
        if (!CodeSizeEstimator.withinBudget(mn)) return false;
        return true;
    }

    /** The real instructions of a method, in order (labels and line numbers excluded). */
    private static List<AbstractInsnNode> realInstructions(MethodNode mn) {
        List<AbstractInsnNode> out = new ArrayList<>();
        for (AbstractInsnNode insn : mn.instructions.toArray()) {
            if (insn.getOpcode() >= 0) out.add(insn);
        }
        return out;
    }

    /** The first real instruction of a method, or null. */
    private static AbstractInsnNode firstRealInstruction(MethodNode mn) {
        for (AbstractInsnNode insn : mn.instructions.toArray()) {
            if (insn.getOpcode() >= 0) return insn;
        }
        return null;
    }

    /**
     * The next free local slot of a method.
     *
     * <p>The slot is placed behind every slot the method uses, and behind the second half
     * of a wide value, so it can never overlap an existing local.</p>
     */
    private static int nextFreeLocal(MethodNode mn) {
        int end = 0;
        for (AbstractInsnNode insn : mn.instructions.toArray()) {
            if (insn instanceof VarInsnNode var) {
                int size = (var.getOpcode() == Opcodes.LLOAD || var.getOpcode() == Opcodes.DLOAD)
                        ? 2 : 1;
                end = Math.max(end, var.var + size);
            }
        }
        int minimum = (mn.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1;
        return Math.max(end, minimum);
    }

    /** Drops the local variable tables, which no longer match the rewritten code. */
    private static void dropLocalDebugInfo(MethodNode mn) {
        mn.localVariables = null;
        mn.visibleLocalVariableAnnotations = null;
        mn.invisibleLocalVariableAnnotations = null;
    }

    /** A constant integer push that works for every value. */
    private static AbstractInsnNode pushInt(int value) {
        if (value >= -1 && value <= 5) {
            return new InsnNode(Opcodes.ICONST_0 + value);
        }
        if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            return new IntInsnNode(Opcodes.BIPUSH, value);
        }
        if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            return new IntInsnNode(Opcodes.SIPUSH, value);
        }
        return new LdcInsnNode(Integer.valueOf(value));
    }

    /** Picks a return type that is not used yet for the given name and parameters. */
    private static String pickUnusedReturn(String name, String params, Set<String> present,
                                           Random rnd) {
        int start = rnd.nextInt(RETURN_DESCS.length);
        for (int i = 0; i < RETURN_DESCS.length; i++) {
            String candidate = RETURN_DESCS[(start + i) % RETURN_DESCS.length];
            if (!present.contains(name + params + candidate)) return candidate;
        }
        return null;
    }

    /** Picks a descriptor that is not used yet for the given field name. */
    private static String pickUnusedFieldDesc(String name, Set<String> present, Random rnd) {
        int start = rnd.nextInt(FIELD_DESCS.length);
        for (int i = 0; i < FIELD_DESCS.length; i++) {
            String candidate = FIELD_DESCS[(start + i) % FIELD_DESCS.length];
            if (!present.contains(name + " " + candidate)) return candidate;
        }
        return null;
    }

    /** Emits the body of a method that returns a default value. */
    private static void emitReturnStub(InsnList il, String returnDesc) {
        switch (returnDesc.charAt(0)) {
            case 'V' -> il.add(new InsnNode(Opcodes.RETURN));
            case 'J' -> {
                il.add(new InsnNode(Opcodes.LCONST_0));
                il.add(new InsnNode(Opcodes.LRETURN));
            }
            case 'F' -> {
                il.add(new InsnNode(Opcodes.FCONST_0));
                il.add(new InsnNode(Opcodes.FRETURN));
            }
            case 'D' -> {
                il.add(new InsnNode(Opcodes.DCONST_0));
                il.add(new InsnNode(Opcodes.DRETURN));
            }
            case 'L', '[' -> {
                il.add(new InsnNode(Opcodes.ACONST_NULL));
                il.add(new InsnNode(Opcodes.ARETURN));
            }
            default -> {
                il.add(new InsnNode(Opcodes.ICONST_0));
                il.add(new InsnNode(Opcodes.IRETURN));
            }
        }
    }

    /** A field name that is not used in the class yet. */
    private static String uniqueFieldName(ClassNode cn, String base) {
        Set<String> used = new HashSet<>();
        for (FieldNode f : cn.fields) {
            used.add(f.name);
        }
        for (int i = 0; i < 64; i++) {
            String candidate = i == 0 ? base : base + i;
            if (!used.contains(candidate)) return candidate;
        }
        return null;
    }

    /** A member name that is not used in the class yet. */
    private static String uniqueMemberName(ClassNode cn, Set<String> methodKeys,
                                            Set<String> fieldKeys) {
        Set<String> used = new HashSet<>();
        for (MethodNode m : cn.methods) {
            used.add(m.name);
        }
        for (FieldNode f : cn.fields) {
            used.add(f.name);
        }
        for (int i = 0; i < 64; i++) {
            String candidate = "aegisj$decoy$" + i;
            if (used.contains(candidate)) continue;
            boolean clash = false;
            for (String key : methodKeys) {
                if (key.startsWith(candidate)) {
                    clash = true;
                    break;
                }
            }
            if (!clash) {
                for (String key : fieldKeys) {
                    if (key.startsWith(candidate + " ")) {
                        clash = true;
                        break;
                    }
                }
            }
            if (!clash) return candidate;
        }
        return null;
    }

    /** Finds the static initialiser of a class or creates one. */
    private static MethodNode findOrCreateClinit(ClassNode cn) {
        for (MethodNode mn : cn.methods) {
            if ("<clinit>".equals(mn.name)) return mn;
        }
        MethodNode clinit = new MethodNode(Opcodes.ASM9, Opcodes.ACC_STATIC,
                "<clinit>", "()V", null, null);
        clinit.instructions.add(new InsnNode(Opcodes.RETURN));
        clinit.maxStack = 0;
        clinit.maxLocals = 0;
        cn.methods.add(clinit);
        return clinit;
    }

    /** True when the analysis pass saw the name in a reflective string. */
    private static boolean reflectivelyUsed(PassContext ctx, String name) {
        if (ctx.analysis == null || name == null) return false;
        return ctx.analysis.reflectionStrings.contains(name);
    }

    /**
     * True when the class is safe to carry annotations whose type does not exist.
     *
     * <p>A framework that resolves the annotations of every member would fail with a
     * {@code TypeNotPresentException}, so annotated and serialisable classes are skipped.</p>
     */
    private static boolean reflectionSafeClass(PassContext ctx, ClassNode cn) {
        if (ctx.analysis == null) return true;
        if (ctx.analysis.annotatedClasses.contains(cn.name)) return false;
        if (ctx.analysis.serializableClasses.contains(cn.name)) return false;
        return true;
    }

    /** Adds ghost annotations that name annotation classes which do not exist. */
    private static void poisonAnnotations(MethodNode mn, Random rnd, int level) {
        if (mn.invisibleAnnotations == null) mn.invisibleAnnotations = new ArrayList<>();
        mn.invisibleAnnotations.add(ghostAnnotation(rnd, level));
        if (level >= 3) {
            if (mn.visibleAnnotations == null) mn.visibleAnnotations = new ArrayList<>();
            mn.visibleAnnotations.add(ghostAnnotation(rnd, level));
        }
    }

    /** Adds a ghost annotation to a field. */
    private static void poisonFieldAnnotations(FieldNode fn, Random rnd) {
        if (fn.invisibleAnnotations == null) fn.invisibleAnnotations = new ArrayList<>();
        fn.invisibleAnnotations.add(ghostAnnotation(rnd, 2));
    }

    /** Builds an annotation whose type does not exist. */
    private static AnnotationNode ghostAnnotation(Random rnd, int level) {
        AnnotationNode annotation = new AnnotationNode(Opcodes.ASM9,
                GHOST_ANNOTATIONS[rnd.nextInt(GHOST_ANNOTATIONS.length)]);
        annotation.values = new ArrayList<>();
        annotation.values.add("value");
        annotation.values.add(nestedArray(1 + level));
        return annotation;
    }

    /** A nested array constant, used as the value of a ghost annotation. */
    private static Object nestedArray(int depth) {
        List<Object> current = new ArrayList<>(Arrays.asList(0, 1, 2));
        for (int i = 0; i < depth; i++) {
            List<Object> outer = new ArrayList<>();
            outer.add(current);
            current = outer;
        }
        return current;
    }
}
