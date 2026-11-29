package com.aegisj.module;

import com.aegisj.analysis.AbiGuards;
import com.aegisj.analysis.AnalysisResult;
import com.aegisj.analysis.StackIntrospection;
import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.ingest.Workspace;
import com.aegisj.rt.CipherKit;
import com.aegisj.util.CodeSizeEstimator;
import com.aegisj.util.Injector;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * P59 — key dispatch, ported from the neko-obfuscator design.
 *
 * <p>Every eligible method receives one extra hidden {@code long} parameter. Every call
 * site pushes that site's key, and the callee starts with a check that refuses to run when
 * the key is zero. The result is cumulative:</p>
 *
 * <ul>
 *   <li>every decompiled call carries an unexplained 64-bit argument, which no source-level
 *       reconstruction produces on its own;</li>
 *   <li>the callee's signature no longer matches any external declaration, so a recompiled
 *       copy of a caller that omits the argument fails at run time instead of silently
 *       working;</li>
 *   <li>the argument is <em>load-bearing</em>: the prologue branches on it, so a peephole
 *       pass cannot delete the parameter without also deleting the check.</li>
 * </ul>
 *
 * <p>The eligibility rules are the safety boundary, and they are deliberately narrow. A
 * descriptor may only change when <strong>every</strong> caller is inside the JAR and can
 * be rewritten with it:</p>
 *
 * <ul>
 *   <li>private methods, and static methods that are neither public nor protected;</li>
 *   <li>never a constructor, a class initialiser, {@code main}, a lambda target, an
 *       interface method, a bridge, a synthetic member, an abstract or native method;</li>
 *   <li>never a method whose name is resolved reflectively (P49), a method of a class whose
 *       declared shape is observed (P50), a serialization magic method (P51), a service
 *       provider (P52) or a stack reader (P58);</li>
 *   <li>never a method referenced by a {@code MethodHandle} constant, because the handle can
 *       be invoked through {@code invokeExact} with the original descriptor.</li>
 * </ul>
 */
public final class KeyDispatchPass implements Pass {

    private static final String ID = "N-key-dispatch";
    private static final String KEY_PREFIX = "kd|";
    /** The prologue below is well under twenty bytes; the check is the point. */
    private static final int PROLOGUE_BYTES = 20;

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Key dispatch (hidden long parameter)";
    }

    @Override
    public boolean enabled(Config config) {
        return config.keyDispatch.enabled;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        Set<String> handleBound = handleBoundMethods(ctx.workspace);
        List<Target> targets = collect(ctx, cfg, ctx.analysis, handleBound);
        if (targets.isEmpty()) return;

        int limit = Math.min(targets.size(), Math.max(1, cfg.keyDispatch.maxMethods));
        long protectionSeed = cfg.cryptographicSeed();
        int site = 0;
        int rewrittenMethods = 0;

        for (int index = 0; index < limit; index++) {
            Target target = targets.get(index);
            if (!CodeSizeEstimator.fitsAfter(target.method, PROLOGUE_BYTES)) continue;
            // appendParameter moves every local out of the new parameter's slots; without
            // that shift the body would overwrite the key (and read the argument as a local).
            Injector.appendParameter(target.method, Type.LONG_TYPE);
            target.method.maxStack += 4;
            installPrologue(target.method, target.keySlot);
            rewrittenMethods++;

            site += rewriteCallSites(ctx, target, target.method.desc, protectionSeed, site,
                    cfg.keyDispatch.maxSites);
        }

        ctx.metrics.increment("keydispatch.methods", rewrittenMethods);
        ctx.metrics.increment("keydispatch.sites", site);
        if (cfg.verbose) {
            System.out.println("[aegisj] " + ID + ": " + rewrittenMethods
                    + " descriptors, " + site + " call sites");
        }
    }

    // -----------------------------------------------------------------
    // Prologue
    // -----------------------------------------------------------------

    /**
     * Installs the fail-closed key check.
     *
     * <pre>
     *   lload  key
     *   lconst_0
     *   lcmp
     *   ifne   ok
     *   aconst_null
     *   athrow          // NullPointerException: the key was not supplied
     * ok:
     * </pre>
     *
     * <p>The throwing path is a plain {@code NullPointerException} on purpose: a missing
     * argument then looks like the ordinary null dereference a corrupted caller would
     * produce, so the check does not advertise itself.</p>
     */
    private static void installPrologue(MethodNode method, int keySlot) {
        LabelNode ok = new LabelNode();
        org.objectweb.asm.tree.InsnList prologue = new org.objectweb.asm.tree.InsnList();
        prologue.add(new VarInsnNode(Opcodes.LLOAD, keySlot));
        prologue.add(new InsnNode(Opcodes.LCONST_0));
        prologue.add(new InsnNode(Opcodes.LCMP));
        prologue.add(new JumpInsnNode(Opcodes.IFNE, ok));
        prologue.add(new InsnNode(Opcodes.ACONST_NULL));
        prologue.add(new InsnNode(Opcodes.ATHROW));
        prologue.add(ok);
        method.instructions.insert(prologue);
    }

    // -----------------------------------------------------------------
    // Eligibility
    // -----------------------------------------------------------------

    /** A method that may receive the hidden parameter, with its original coordinates. */
    private record Target(String owner, String name, String oldDescriptor, MethodNode method,
                          int keySlot) {
    }

    private List<Target> collect(PassContext ctx, Config cfg, AnalysisResult analysis,
                                 Set<String> handleBound) {
        List<Target> targets = new ArrayList<>();
        for (ClassNode cn : ctx.workspace.classes.values()) {
            if (cn == null || cn.name == null) continue;
            if (Injector.isRuntimeClass(cn.name)) continue;
            if (cfg.isClassExcluded(cn.name)) continue;
            // An interface method is a contract that every implementor shares; changing its
            // descriptor would break the implementors that live outside the JAR.
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0) continue;
            if (StackIntrospection.isStackReader(analysis, cn.name)) continue;
            for (MethodNode method : cn.methods) {
                if (method == null || method.instructions == null) continue;
                if (!eligible(cfg, analysis, cn, method)) continue;
                if (handleBound.contains(cn.name + "#" + method.name + method.desc)) continue;
                targets.add(new Target(cn.name, method.name, method.desc, method,
                        keySlot(method)));
            }
        }
        return targets;
    }

    private boolean eligible(Config cfg, AnalysisResult analysis, ClassNode owner,
                             MethodNode method) {
        if ("<init>".equals(method.name) || "<clinit>".equals(method.name)) return false;
        if ("main".equals(method.name)) return false;
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE
                | Opcodes.ACC_BRIDGE | Opcodes.ACC_SYNTHETIC)) != 0) {
            return false;
        }
        boolean isPrivate = (method.access & Opcodes.ACC_PRIVATE) != 0;
        boolean isStatic = (method.access & Opcodes.ACC_STATIC) != 0;
        boolean externallyVisible = (method.access & (Opcodes.ACC_PUBLIC
                | Opcodes.ACC_PROTECTED)) != 0;
        // A public or protected method can be called from a class outside the JAR, and that
        // caller cannot be rewritten. A private method cannot, and a package-private static
        // one is only reachable from its own package - which is inside the JAR.
        if (!isPrivate && (!isStatic || externallyVisible)) return false;
        if (method.name.startsWith("lambda$")) return false;
        if (cfg.isMemberExcluded(owner.name, method.name)) return false;
        if (analysis == null) return true;
        if (AbiGuards.isMethodNamePinned(analysis, owner.name, method.name)) return false;
        if (AbiGuards.isShapeSensitive(analysis, owner.name)) return false;
        if (analysis.reflectionStrings.contains(method.name)) return false;
        if (analysis.serializableClasses.contains(owner.name) && isSerializationMagic(method)) {
            return false;
        }
        return true;
    }

    private static boolean isSerializationMagic(MethodNode method) {
        return switch (method.name) {
            case "writeObject" -> "(Ljava/io/ObjectOutputStream;)V".equals(method.desc);
            case "readObject" -> "(Ljava/io/ObjectInputStream;)V".equals(method.desc);
            case "readObjectNoData" -> "()V".equals(method.desc);
            case "writeReplace", "readResolve" -> "()Ljava/lang/Object;".equals(method.desc);
            default -> false;
        };
    }

    /** The local slot the new parameter occupies. */
    private static int keySlot(MethodNode method) {
        int slot = (method.access & Opcodes.ACC_STATIC) == 0 ? 1 : 0;
        for (Type argument : Type.getArgumentTypes(method.desc)) {
            slot += argument.getSize();
        }
        return slot;
    }

    // -----------------------------------------------------------------
    // Rewriting
    // -----------------------------------------------------------------

    /**
     * Pushes the key in front of every call to the target.
     *
     * @return the number of rewritten call sites
     */
    private static int rewriteCallSites(PassContext ctx, Target target, String newDescriptor,
                                        long protectionSeed, int firstSite, int maxSites) {
        int sites = 0;
        for (ClassNode cn : ctx.workspace.classes.values()) {
            if (cn == null || cn.methods == null) continue;
            for (MethodNode caller : cn.methods) {
                if (caller == null || caller.instructions == null) continue;
                for (AbstractInsnNode insn : caller.instructions.toArray()) {
                    if (!(insn instanceof MethodInsnNode call)) continue;
                    if (!target.owner.equals(call.owner)) continue;
                    if (!target.name.equals(call.name)) continue;
                    if (!target.oldDescriptor.equals(call.desc)) continue;
                    if (firstSite + sites >= maxSites) return sites;
                    long key = keyFor(protectionSeed, target.owner, target.name, firstSite + sites);
                    call.desc = newDescriptor;
                    caller.instructions.insertBefore(call, new LdcInsnNode(key));
                    sites++;
                }
            }
        }
        return sites;
    }

    /** A non-zero, per-site key derived from the protection seed. */
    static long keyFor(long protectionSeed, String owner, String name, int site) {
        long key = CipherKit.mix(protectionSeed, KEY_PREFIX + owner + "#" + name + "#" + site);
        return key == 0 ? 0x5DEECE66DL : key;
    }

    // -----------------------------------------------------------------
    // Handles
    // -----------------------------------------------------------------

    /** Every method referenced by a {@code MethodHandle} constant, as {@code owner#name+desc}. */
    private static Set<String> handleBoundMethods(Workspace ws) {
        Set<String> bound = new HashSet<>();
        for (ClassNode cn : ws.classes.values()) {
            if (cn == null || cn.methods == null) continue;
            for (MethodNode method : cn.methods) {
                if (method == null || method.instructions == null) continue;
                for (AbstractInsnNode insn : method.instructions.toArray()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Handle handle) {
                        bound.add(handle.getOwner() + "#" + handle.getName() + handle.getDesc());
                    } else if (insn instanceof InvokeDynamicInsnNode indy
                            && indy.bsmArgs != null) {
                        for (Object argument : indy.bsmArgs) {
                            if (argument instanceof Handle handle) {
                                bound.add(handle.getOwner() + "#" + handle.getName()
                                        + handle.getDesc());
                            }
                        }
                    }
                }
            }
        }
        return bound;
    }
}
