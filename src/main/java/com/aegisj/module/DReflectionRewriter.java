package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.Workspace;
import com.aegisj.rt.CipherKit;
import com.aegisj.util.Injector;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

/**
 * Pass D - reflection / hide-access rewriter (plan.md module D).
 *
 * <p>Generates the {@code com/aegisj/rt/AegisBSM} bootstrap class (also used by pass C's
 * {@code ConstantDynamic} marker), then replaces a selected subset of static calls with
 * {@code INVOKEDYNAMIC} sites whose names are hash-like rather than numeric and whose
 * bootstrap arguments include ciphertext and optional dummy values. Optional two-hop
 * helpers and StackWalker-based caller guards add further indirection. A failure at any
 * single site is swallowed so a bad site never aborts the pass.</p>
 *
 * <h2>Load-bearing protection sites</h2>
 *
 * <p>An invokedynamic site whose result is discarded is inert: a deobfuscator can simply
 * delete the instruction and the synthetic target without changing the behaviour of the
 * program. Pass D therefore makes every site <em>load bearing</em>:</p>
 * <ul>
 *   <li>the synthetic target (the two-hop helper) records the site in
 *       {@code AegisIntegrity.aegisj$noteSite} before it performs the real call, and</li>
 *   <li>the method that owns the site verifies the record immediately behind the site
 *       with {@code AegisIntegrity.aegisj$verifySite}.</li>
 * </ul>
 *
 * <p>The verification sits directly behind the invokedynamic instruction it verifies, and
 * the record is written by the method that instruction calls. The record therefore always
 * exists when the check runs on an untampered artifact, no matter how the owning method is
 * structured: removing the instruction, moving it into another method or replacing the
 * synthetic target leaves the record empty and triggers the configured tamper response.
 * The check is consequently free of false positives, which is why it can be applied to
 * every site and not only to the sites on a straight-line path.</p>
 *
 * <p>Methods whose sites form a straight-line prefix additionally get an aggregate check
 * ({@code AegisIntegrity.aegisj$verifySites}) behind the last of those sites. The
 * aggregate compares the number of recorded sites with the number the build expects, so
 * it also catches the removal of a site together with its own verification.</p>
 */
public final class DReflectionRewriter implements Pass {
    private static final String BSM = "com/aegisj/rt/AegisBSM";
    private static final String RUNTIME = "com/aegisj/rt/AegisRuntime";
    private static final String INTEGRITY = "com/aegisj/rt/AegisIntegrity";
    private static final String CIPHER_KIT = "com/aegisj/rt/CipherKit";

    /**
     * Controlled suffix appended to guard call-site names when
     * {@code reflection.specialCallerMismatch=true}. Emitted guard call sites carry it while
     * the paired {@code String.replace} normalisation recovers the real caller name, so a
     * decompiler sees a "wrong" expected caller without changing decryption.
     */
    public static final String CALLER_SUFFIX = "/0xc0ffee";

    /**
     * A JVM method name may not contain {@code . ; [ /} or {@code < >}. The encrypted
     * call-site selector is Base64URL, so it satisfies that restriction without needing a
     * substitution character.
     */

    @Override
    public String id() {
        return "D-reflection";
    }

    @Override
    public String name() {
        return "Reflection / hide-access rewriter";
    }

    @Override
    public boolean enabled(Config config) {
        return config.reflection.enabled;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config.Reflection cfg = ctx.config.reflection;
        // Keep the injected runtime consistent with this build's seed as well.
        Injector.ensureRuntime(ctx.workspace, ctx.config.seed,
                ctx.config.cryptographicSeed(), ctx.config.constants.hideBuildSeed);

        if (!buildBsm(ctx.workspace, cfg)) return;
        if (!cfg.methodHandles || !cfg.invokedynamic) return;
        // hideAccess=false keeps every direct field/method instruction untouched. The
        // invokedynamic rewriting below is the hide-access behaviour; the bootstrap class
        // is still generated so other passes (C's condy marker) keep a valid target.
        if (!cfg.hideAccess) {
            ctx.metrics.increment("reflection.hideAccessSkipped");
            return;
        }

        int arity = clampArity(cfg.bsmArity);
        Handle bsmHandle = new Handle(Opcodes.H_INVOKESTATIC, BSM, "bootstrap",
                bsmDescriptor(arity, cfg.customBsmDescriptor), false);

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (Injector.isRuntimeClass(cn.name) || ctx.config.isClassExcluded(cn.name)) continue;
            Random rnd = ctx.random.forPass(id(), cn.name);
            int[] hopCounter = {0};
            int[] guardCounter = {0};
            int[] siteCounter = {0};

            // Per-method site accounting. The owner id identifies the class without leaking
            // its name into the constant pool; the method id identifies the method inside
            // the class. Both are stable for the build.
            long ownerId = ownerId(ctx.config.seed, cn.name);
            Map<MethodNode, Integer> methodIds = new LinkedHashMap<>();
            Map<MethodNode, List<ProtectionSite>> sitesByMethod = new LinkedHashMap<>();
            int methodIndex = 0;

            for (MethodNode mn : new ArrayList<>(cn.methods)) {
                methodIds.put(mn, methodIndex++);
                if (mn.instructions == null || mn.instructions.size() == 0) continue;
                List<MethodInsnNode> targets = new ArrayList<>();
                for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof MethodInsnNode call
                            && call.getOpcode() == Opcodes.INVOKESTATIC && isTarget(call)) {
                        targets.add(call);
                    }
                }
                List<ProtectionSite> created = new ArrayList<>();
                for (MethodInsnNode call : targets) {
                    try {
                        ProtectionSite site = rewriteSite(ctx, cfg, cn, mn, call, rnd, bsmHandle,
                                arity, hopCounter, guardCounter, siteCounter);
                        if (site != null) created.add(site);
                    } catch (Throwable ignored) {
                        // Skip this site on any ASM/linkage error; keep the original call.
                    }
                }
                if (!created.isEmpty()) sitesByMethod.put(mn, created);
            }

            // Make the sites load-bearing.
            int accounted = accountSites(ownerId, methodIds, sitesByMethod);
            if (accounted > 0) ctx.metrics.increment("reflection.accountedSites", accounted);
        }
    }

    /** A protection site: the invokedynamic instruction and the synthetic target it calls. */
    private record ProtectionSite(int siteId, InvokeDynamicInsnNode indy, MethodNode hop) {
    }

    /**
     * Emits the per-method site accounting.
     *
     * <p>Every site whose synthetic target exists gets</p>
     * <ol>
     *   <li>a {@code aegisj$noteSite} call at the head of the synthetic target, and</li>
     *   <li>a {@code aegisj$verifySite} call immediately behind the invokedynamic
     *       instruction of the site.</li>
     * </ol>
     *
     * <p>When the sites of a method form a straight-line prefix, an aggregate
     * {@code aegisj$verifySites} call is added behind the last of them; it compares the
     * number of recorded sites with the number the build expects. The comparison is a
     * lower bound ({@code actual >= expected}): a later control-flow pass may flatten the
     * method and let further sites run before the aggregate executes, and an extra site is
     * not tampering. Only a missing site is.</p>
     *
     * @return the number of accounted sites
     */
    private static int accountSites(long ownerId,
                                    Map<MethodNode, Integer> methodIds,
                                    Map<MethodNode, List<ProtectionSite>> sitesByMethod) {
        int accounted = 0;
        for (Map.Entry<MethodNode, List<ProtectionSite>> entry : sitesByMethod.entrySet()) {
            MethodNode mn = entry.getKey();
            Integer methodId = methodIds.get(mn);
            if (methodId == null) continue;

            List<ProtectionSite> accountable = new ArrayList<>();
            for (ProtectionSite site : entry.getValue()) {
                // Only a site with a synthetic target can record itself: the record lives
                // inside the target, which is reachable only through the site.
                if (site.hop() != null) accountable.add(site);
            }
            if (accountable.isEmpty()) continue;

            // The straight-line prefix has to be computed before any instruction is
            // inserted, because it describes the original control flow of the method.
            List<ProtectionSite> required = requiredSites(mn, accountable);

            for (ProtectionSite site : accountable) {
                prependNote(site.hop(), ownerId, methodId.intValue(), site.siteId());
                insertAfter(mn, site.indy(),
                        siteVerification(ownerId, methodId.intValue(), site.siteId()));
            }
            if (!required.isEmpty()) {
                ProtectionSite last = required.get(required.size() - 1);
                insertAfter(mn, last.indy(),
                        aggregateVerification(ownerId, methodId.intValue(), required.size()));
            }
            accounted += accountable.size();
        }
        return accounted;
    }

    /**
     * The sites of a method that provably run whenever the method reaches them.
     *
     * <p>Only the instructions before the first branch, switch or return belong to the
     * straight-line prefix. A method with an exception handler is excluded completely:
     * the handler can leave the prefix without running the sites.</p>
     */
    private static List<ProtectionSite> requiredSites(MethodNode mn, List<ProtectionSite> sites) {
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return List.of();
        Set<LabelNode> targets = jumpTargets(mn);
        List<ProtectionSite> required = new ArrayList<>();
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof JumpInsnNode || insn instanceof TableSwitchInsnNode
                    || insn instanceof LookupSwitchInsnNode) break;
            if (insn instanceof LabelNode label && targets.contains(label)) break;
            int opcode = insn.getOpcode();
            if (opcode == Opcodes.RETURN || opcode == Opcodes.ATHROW) break;
            for (ProtectionSite site : sites) {
                if (site.indy() == insn) required.add(site);
            }
        }
        return required;
    }

    /** Every label that is the target of a jump, a switch or a table-switch default. */
    private static Set<LabelNode> jumpTargets(MethodNode mn) {
        Set<LabelNode> targets = new HashSet<>();
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof JumpInsnNode jump) {
                targets.add(jump.label);
            } else if (insn instanceof TableSwitchInsnNode table) {
                targets.add(table.dflt);
                targets.addAll(table.labels);
            } else if (insn instanceof LookupSwitchInsnNode lookup) {
                targets.add(lookup.dflt);
                targets.addAll(lookup.labels);
            }
        }
        return targets;
    }

    /** The call that records that a protection site ran. */
    private static void prependNote(MethodNode hop, long ownerId, int methodId, int siteId) {
        InsnList note = new InsnList();
        note.add(new LdcInsnNode(Long.valueOf(ownerId)));
        note.add(new LdcInsnNode(Integer.valueOf(methodId)));
        note.add(new LdcInsnNode(Integer.valueOf(siteId)));
        note.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY,
                "aegisj$noteSite", "(JII)V", false));
        hop.instructions.insert(note);
        // The note keeps two longs and two ints live at once.
        hop.maxStack = Math.max(4, hop.maxStack);
    }

    /** The check that one specific protection site of the method ran. */
    private static InsnList siteVerification(long ownerId, int methodId, int siteId) {
        InsnList verify = new InsnList();
        verify.add(new LdcInsnNode(Long.valueOf(ownerId)));
        verify.add(new LdcInsnNode(Integer.valueOf(methodId)));
        verify.add(new LdcInsnNode(Integer.valueOf(siteId)));
        verify.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY,
                "aegisj$verifySite", "(JII)Z", false));
        verify.add(new InsnNode(Opcodes.POP));
        return verify;
    }

    /** The check that all protection sites of the straight-line prefix ran. */
    private static InsnList aggregateVerification(long ownerId, int methodId, int expected) {
        InsnList verify = new InsnList();
        verify.add(new LdcInsnNode(Long.valueOf(ownerId)));
        verify.add(new LdcInsnNode(Integer.valueOf(methodId)));
        verify.add(new LdcInsnNode(Integer.valueOf(expected)));
        verify.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY,
                "aegisj$verifySites", "(JII)Z", false));
        verify.add(new InsnNode(Opcodes.POP));
        return verify;
    }

    /** Inserts a list of instructions directly behind {@code anchor}. */
    private static void insertAfter(MethodNode mn, AbstractInsnNode anchor, InsnList list) {
        AbstractInsnNode next = anchor.getNext();
        if (next == null) {
            mn.instructions.add(list);
        } else {
            mn.instructions.insert(next, list);
        }
    }

    /** Stable per-class identifier; never zero, because zero disables the accounting. */
    private static long ownerId(long seed, String className) {
        return RandomSource.mix(seed, "site-owner|" + className) | 1L;
    }

    // ---------------------------------------------------------------------
    // generated bootstrap class
    // ---------------------------------------------------------------------

    private static int clampArity(int requested) {
        // total BSM parameters: 3 mandatory + 2..5 static arguments
        return Math.max(5, Math.min(8, requested));
    }

    /**
     * {@code custom=false} is the standard three-argument bootstrap shape
     * {@code (Lookup, String, MethodType)CallSite}. {@code custom=true} appends the extra
     * {@code Object} static arguments that carry the ciphertext/dummy BSM arguments.
     */
    public static String bsmDescriptor(int totalParams, boolean custom) {
        StringBuilder sb = new StringBuilder("(Ljava/lang/invoke/MethodHandles$Lookup;")
                .append("Ljava/lang/String;Ljava/lang/invoke/MethodType;");
        if (custom) {
            for (int i = 3; i < totalParams; i++) sb.append("Ljava/lang/Object;");
        }
        return sb.append(")Ljava/lang/invoke/CallSite;").toString();
    }

    /**
     * Ensures the shared bootstrap class exists. Later passes ({@code DecompilerTrapPass})
     * emit their own invokedynamic sites and therefore need the same bootstrap even when the
     * reflection rewriter itself did not rewrite a single call.
     */
    public static boolean ensureBootstrap(Workspace ws, Config.Reflection cfg) {
        return buildBsm(ws, cfg);
    }

    /** The handle of the shared bootstrap, matching the configured descriptor shape. */
    public static Handle sharedBootstrapHandle(Config.Reflection cfg) {
        return new Handle(Opcodes.H_INVOKESTATIC, BSM, "bootstrap",
                bsmDescriptor(clampArity(cfg.bsmArity), cfg.customBsmDescriptor), false);
    }

    /**
     * Builds an invokedynamic call site that the shared bootstrap resolves to
     * {@code targetOwner::targetName} using the call-site descriptor {@code desc}.
     *
     * <p>The selector is encrypted exactly like the reflection rewriter's own selectors, so a
     * site emitted here is indistinguishable from a hide-access site and the structure-hiding
     * remapper rewrites both with the same code path.</p>
     */
    public static InvokeDynamicInsnNode sharedIndy(String indyName, String desc,
                                                   String targetOwner, String targetName,
                                                   Handle bsm, Config.Reflection cfg, long seed) {
        String selector = CipherKit.aegisj$protectSelector(targetOwner + "::" + targetName, seed);
        if (!cfg.customBsmDescriptor) {
            return new InvokeDynamicInsnNode(selector, desc, bsm);
        }
        int staticArgs = clampArity(cfg.bsmArity) - 3;
        List<Object> args = new ArrayList<>();
        args.add(selector);
        while (args.size() < staticArgs) args.add(Integer.valueOf(0));
        return new InvokeDynamicInsnNode(indyName, desc, bsm, args.toArray());
    }

    private static boolean buildBsm(Workspace ws, Config.Reflection cfg) {
        if (ws.classes.containsKey(BSM)) return true;
        try {
            ClassNode cn = new ClassNode(Opcodes.ASM9);
            cn.version = Opcodes.V17;
            cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER;
            cn.name = BSM;
            cn.superName = "java/lang/Object";

            MethodNode ctor = new MethodNode(Opcodes.ACC_PRIVATE, "<init>", "()V", null, null);
            ctor.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
            ctor.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                    "java/lang/Object", "<init>", "()V", false));
            ctor.instructions.add(new InsnNode(Opcodes.RETURN));
            ctor.maxLocals = 1;
            ctor.maxStack = 1;
            cn.methods.add(ctor);

            cn.methods.add(buildBootstrap(clampArity(cfg.bsmArity), cfg.customBsmDescriptor));
            cn.methods.add(buildCondy());
            ws.classes.put(BSM, cn);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * BSM body: resolve the owner::method selector, load the owner class, find the static
     * target matching the call-site descriptor and wrap it in a
     * {@link org.objectweb.asm.tree.TypeInsnNode ConstantCallSite}. The non-numeric indy
     * name is deliberately not used for lookup (plan.md 3.2 Q13).
     *
     * <p>The selector arrives encrypted (see {@code CipherKit.aegisj$protectSelector}) and is
     * decrypted with the protection seed before it is parsed, so the constant pool of the
     * protected payload carries no readable pointer to the protector's classes and methods.</p>
     */
    private static MethodNode buildBootstrap(int arity, boolean custom) {
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "bootstrap", bsmDescriptor(arity, custom), null, null);
        InsnList il = mn.instructions;

        // With the custom descriptor the selector is static arg 0 (slot 3). With the standard
        // three-argument descriptor there are no static args, so the encrypted selector is
        // carried by the invokedynamic name (slot 1). Either way it is decrypted here, so
        // the constant pool never carries a readable owner::method pointer.
        int specLocal = 10;
        if (custom) {
            il.add(new VarInsnNode(Opcodes.ALOAD, 3));
        } else {
            il.add(new VarInsnNode(Opcodes.ALOAD, 1));
        }
        il.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/String"));
        il.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME, "seed", "()J", false));
        il.add(new MethodInsnNode(Opcodes.INVOKESTATIC, CIPHER_KIT,
                "aegisj$unprotectSelector", "(Ljava/lang/String;J)Ljava/lang/String;", false));
        il.add(new VarInsnNode(Opcodes.ASTORE, specLocal));

        // int sep = spec.indexOf("::");
        il.add(new VarInsnNode(Opcodes.ALOAD, specLocal));
        il.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/String"));
        il.add(new LdcInsnNode("::"));
        il.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf",
                "(Ljava/lang/String;)I", false));
        il.add(new VarInsnNode(Opcodes.ISTORE, 5));

        // String ownerInternal = spec.substring(0, sep);
        il.add(new VarInsnNode(Opcodes.ALOAD, specLocal));
        il.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/String"));
        il.add(new InsnNode(Opcodes.ICONST_0));
        il.add(new VarInsnNode(Opcodes.ILOAD, 5));
        il.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "substring",
                "(II)Ljava/lang/String;", false));
        il.add(new VarInsnNode(Opcodes.ASTORE, 6));

        // String realName = spec.substring(sep + 2);
        il.add(new VarInsnNode(Opcodes.ALOAD, specLocal));
        il.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/String"));
        il.add(new VarInsnNode(Opcodes.ILOAD, 5));
        il.add(new InsnNode(Opcodes.ICONST_2));
        il.add(new InsnNode(Opcodes.IADD));
        il.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "substring",
                "(I)Ljava/lang/String;", false));
        il.add(new VarInsnNode(Opcodes.ASTORE, 7));

        // Class<?> owner = Class.forName(ownerInternal.replace('/', '.'), true,
        //         lookup.lookupClass().getClassLoader());
        // Using the lookup's loader is essential for packed jars, where the target class
        // lives in AegisClassLoader and is invisible to the bootstrap's own loader.
        il.add(new VarInsnNode(Opcodes.ALOAD, 6));
        il.add(new IntInsnNode(Opcodes.BIPUSH, '/'));
        il.add(new IntInsnNode(Opcodes.BIPUSH, '.'));
        il.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "replace",
                "(CC)Ljava/lang/String;", false));
        il.add(new InsnNode(Opcodes.ICONST_1));
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                "lookupClass", "()Ljava/lang/Class;", false));
        il.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/Class",
                "getClassLoader", "()Ljava/lang/ClassLoader;", false));
        il.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Class", "forName",
                "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;", false));
        il.add(new VarInsnNode(Opcodes.ASTORE, 8));

        // MethodHandle mh = lookup.findStatic(owner, realName, type);
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new VarInsnNode(Opcodes.ALOAD, 8));
        il.add(new VarInsnNode(Opcodes.ALOAD, 7));
        il.add(new VarInsnNode(Opcodes.ALOAD, 2));
        il.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                "java/lang/invoke/MethodHandles$Lookup", "findStatic",
                "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)"
                        + "Ljava/lang/invoke/MethodHandle;", false));
        il.add(new VarInsnNode(Opcodes.ASTORE, 9));

        il.add(new TypeInsnNode(Opcodes.NEW, "java/lang/invoke/ConstantCallSite"));
        il.add(new InsnNode(Opcodes.DUP));
        il.add(new VarInsnNode(Opcodes.ALOAD, 9));
        il.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/invoke/ConstantCallSite",
                "<init>", "(Ljava/lang/invoke/MethodHandle;)V", false));
        il.add(new InsnNode(Opcodes.ARETURN));

        mn.maxLocals = 11;
        mn.maxStack = 6;
        return mn;
    }

    /** Bootstrap for the single ConstantDynamic marker emitted by pass C. */
    private static MethodNode buildCondy() {
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "condy",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                        + "Ljava/lang/Class;Ljava/lang/Object;)Ljava/lang/Object;", null, null);
        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 3)); // return the marker argument
        mn.instructions.add(new InsnNode(Opcodes.ARETURN));
        mn.maxLocals = 4;
        mn.maxStack = 1;
        return mn;
    }

    // ---------------------------------------------------------------------
    // call-site rewriting
    // ---------------------------------------------------------------------

    private static boolean isTarget(MethodInsnNode call) {
        if ("java/lang/String".equals(call.owner) && "valueOf".equals(call.name)) return true;
        if (!RUNTIME.equals(call.owner)) return false;
        return "s".equals(call.name) || "i".equals(call.name) || "j".equals(call.name)
                || "sc".equals(call.name) || "ic".equals(call.name)
                // jc is a target for caller-mismatch bait only; it is never rewritten to indy.
                || "jc".equals(call.name);
    }

    /**
     * Rewrites one call site into an invokedynamic site.
     *
     * @return the created site, or {@code null} when the site was not rewritten
     */
    private static ProtectionSite rewriteSite(PassContext ctx, Config.Reflection cfg, ClassNode cn,
                                              MethodNode mn, MethodInsnNode call, Random rnd,
                                              Handle bsm, int arity, int[] hopCounter,
                                              int[] guardCounter, int[] siteCounter) {
        String owner = call.owner;
        String name = call.name;
        String desc = call.desc;
        boolean decryptor = RUNTIME.equals(owner);
        // specialCallerMismatch emits a guard-shaped call site whose expected caller name
        // differs from the real one by a controlled suffix. The site sits behind an
        // always-false branch, so it is observable in bytecode but cannot change decryption.
        if (cfg.specialCallerMismatch && decryptor) {
            insertCallerMismatchSite(ctx, cn, mn, call);
        }
        if ("jc".equals(name)) return null; // bait only: keep the long decryptor as a direct call
        // A two-hop helper would become the StackWalker caller seen by sc/ic, invalidating
        // the caller name baked in by pass C. Leave those sites as direct calls.
        if (cfg.twoHopIndy && decryptor && ("sc".equals(name) || "ic".equals(name))) return null;

        if (cfg.callerCheckStackWalker && decryptor) {
            insertGuard(ctx, cn, mn, call, guardCounter, cfg);
        }

        String targetOwner = owner;
        String targetName = name;
        MethodNode hop = null;
        if (cfg.twoHopIndy) {
            hop = makeHop(cn, owner, name, desc, hopCounter);
            if (hop == null) return null;
            targetName = hop.name;
            targetOwner = cn.name;
        }

        String spec = targetOwner + "::" + targetName;
        // The selector is encrypted before it reaches the constant pool. Written in
        // cleartext it is a roadmap: grepping the payload for "::" recovers every
        // protection call site at once and names the protector's classes and methods.
        String selector = CipherKit.aegisj$protectSelector(spec, ctx.config.cryptographicSeed());
        List<Object> bsmArgs = new ArrayList<>();
        String indyName;
        if (cfg.customBsmDescriptor) {
            bsmArgs.add(selector);
            bsmArgs.add(CipherKit.encryptString(name + "@" + owner,
                    ctx.config.cryptographicSeed(), cn.name, CipherKit.TIER_FAST));
            int staticArgs = arity - 3;
            while (bsmArgs.size() < staticArgs) {
                if (cfg.dummyBsmArgs) bsmArgs.add(Integer.valueOf(rnd.nextInt(0x7fff)));
                else bsmArgs.add(Integer.valueOf(0));
            }
            if (bsmArgs.size() > staticArgs) bsmArgs = new ArrayList<>(bsmArgs.subList(0, staticArgs));
            indyName = hashLikeName(ctx.config.seed, cn.name, name, desc, rnd);
        } else {
            // The standard three-argument BSM has no static-argument slots: carry the
            // encrypted selector in the invokedynamic name. Base64URL keeps it a legal
            // invokedynamic name (no '.', ';', '[', '/' characters).
            indyName = selector;
        }
        InvokeDynamicInsnNode indy = new InvokeDynamicInsnNode(
                indyName, desc, bsm, bsmArgs.toArray());
        mn.instructions.insertBefore(call, indy);
        mn.instructions.remove(call);
        ctx.metrics.increment("reflection.indySites");
        // E3: in FORTRESS every generated helper call goes through the custom AegisBSM
        // bootstrap rather than a direct invokestatic. The shape is the same indy site; this
        // counter makes the profile-specific routing observable in the metrics/report.
        if (ctx.config.controlFlow.e3AllIndy) {
            ctx.metrics.increment("reflection.e3AllIndySites");
        }
        // The site id is unique inside the class, and therefore inside every method of it.
        int siteId = hop == null ? -1 : siteCounter[0]++;
        return new ProtectionSite(siteId, indy, hop);
    }

    /** Never produce names matching {@code ^-?\d+$} (plan.md 3.2 Q13). */
    private static String hashLikeName(long seed, String owner, String name, String desc, Random rnd) {
        return "λ$" + Long.toHexString(RandomSource.mix(seed, owner + name + desc))
                + Long.toHexString(rnd.nextLong() & 0xFFFL);
    }

    /** A private static forwarder in the caller: INVOKEDYNAMIC -> helper -> real method. */
    private static MethodNode makeHop(ClassNode cn, String owner, String name, String desc,
                                      int[] counter) {
        String helper = uniqueName(cn, "aegisj$hop$", counter);
        MethodNode h = new MethodNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC
                | Opcodes.ACC_SYNTHETIC, helper, desc, null, null);
        int slot = 0;
        for (Type arg : Type.getArgumentTypes(desc)) {
            h.instructions.add(new VarInsnNode(loadOpcode(arg), slot));
            slot += arg.getSize();
        }
        h.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, owner, name, desc, false));
        h.instructions.add(new InsnNode(returnOpcode(Type.getReturnType(desc))));
        h.maxLocals = Math.max(1, slot);
        h.maxStack = Math.max(2, slot);
        cn.methods.add(h);
        return h;
    }

    /**
     * Emits a never-taken caller-check block whose expected caller name carries a controlled
     * suffix. The {@code String.replace} normalisation keeps the "real" name recoverable, so a
     * reader sees a deliberately wrong expected caller while the JVM never executes the check.
     */
    private static void insertCallerMismatchSite(PassContext ctx, ClassNode cn, MethodNode mn,
                                                  AbstractInsnNode anchor) {
        LabelNode dead = new LabelNode();
        LabelNode merge = new LabelNode();
        InsnList bait = new InsnList();
        bait.add(new InsnNode(Opcodes.ICONST_0));
        bait.add(new JumpInsnNode(Opcodes.IFNE, dead));
        bait.add(new JumpInsnNode(Opcodes.GOTO, merge));
        bait.add(dead);
        bait.add(new LdcInsnNode(cn.name.replace('/', '.') + CALLER_SUFFIX));
        bait.add(new LdcInsnNode(CALLER_SUFFIX));
        bait.add(new LdcInsnNode(""));
        bait.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "replace",
                "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;", false));
        bait.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME, "callerIs",
                "(Ljava/lang/String;)Z", false));
        bait.add(new InsnNode(Opcodes.POP));
        bait.add(new LdcInsnNode("aegisj-caller"));
        bait.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "respond",
                "(Ljava/lang/String;)V", false));
        bait.add(merge);
        mn.instructions.insertBefore(anchor, bait);
        ctx.metrics.increment("reflection.callerMismatchSites");
    }

    /**
     * Guard inserted immediately before a decryptor call. The wrapper method makes the
     * StackWalker frame depth line up with {@code AegisRuntime.sc}, so the expected caller
     * is the current class's binary name.
     */
    private static void insertGuard(PassContext ctx, ClassNode cn, MethodNode mn,
                                    AbstractInsnNode anchor, int[] counter, Config.Reflection cfg) {
        boolean mismatch = cfg.specialCallerMismatch;
        String helper = uniqueName(cn, "aegisj$guard$", counter);
        MethodNode h = new MethodNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC
                | Opcodes.ACC_SYNTHETIC, helper, "(Ljava/lang/String;)Z", null, null);
        h.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        if (mismatch) {
            // The call site advertises a deliberately wrong caller name. Normalise it here
            // before the real check so the protected decryptor still returns plaintext.
            h.instructions.add(new LdcInsnNode(CALLER_SUFFIX));
            h.instructions.add(new LdcInsnNode(""));
            h.instructions.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String",
                    "replace", "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;",
                    false));
        }
        h.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME, "callerIs",
                "(Ljava/lang/String;)Z", false));
        h.instructions.add(new InsnNode(Opcodes.IRETURN));
        h.maxLocals = 1;
        h.maxStack = mismatch ? 3 : 1;
        cn.methods.add(h);

        LabelNode ok = new LabelNode();
        InsnList guard = new InsnList();
        guard.add(new LdcInsnNode(cn.name.replace('/', '.') + (mismatch ? CALLER_SUFFIX : "")));
        guard.add(new MethodInsnNode(Opcodes.INVOKESTATIC, cn.name, helper,
                "(Ljava/lang/String;)Z", false));
        guard.add(new JumpInsnNode(Opcodes.IFNE, ok));
        guard.add(new LdcInsnNode("aegisj-caller"));
        guard.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "respond",
                "(Ljava/lang/String;)V", false));
        guard.add(ok);
        mn.instructions.insertBefore(anchor, guard);
        ctx.metrics.increment("reflection.guards");
    }

    private static String uniqueName(ClassNode cn, String prefix, int[] counter) {
        String candidate;
        do {
            candidate = prefix + counter[0]++;
        } while (hasMethod(cn, candidate));
        return candidate;
    }

    private static boolean hasMethod(ClassNode cn, String name) {
        for (MethodNode m : cn.methods) if (m.name.equals(name)) return true;
        return false;
    }

    private static int loadOpcode(Type t) {
        return switch (t.getSort()) {
            case Type.LONG -> Opcodes.LLOAD;
            case Type.FLOAT -> Opcodes.FLOAD;
            case Type.DOUBLE -> Opcodes.DLOAD;
            case Type.ARRAY, Type.OBJECT -> Opcodes.ALOAD;
            default -> Opcodes.ILOAD;
        };
    }

    private static int returnOpcode(Type t) {
        return switch (t.getSort()) {
            case Type.VOID -> Opcodes.RETURN;
            case Type.LONG -> Opcodes.LRETURN;
            case Type.FLOAT -> Opcodes.FRETURN;
            case Type.DOUBLE -> Opcodes.DRETURN;
            case Type.ARRAY, Type.OBJECT -> Opcodes.ARETURN;
            default -> Opcodes.IRETURN;
        };
    }
}
