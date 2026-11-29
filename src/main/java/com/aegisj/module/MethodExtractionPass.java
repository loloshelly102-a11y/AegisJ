package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.util.BytecodeNoise;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

/**
 * Whole-method extraction and cross-class operator dispersion.
 *
 * <p>Ported from nullfuscator's {@code MethodExtractionTransformer} and
 * {@code CrossClassDispersionTransformer}.</p>
 *
 * <p><strong>Extraction</strong> moves the <em>body</em> of an eligible method into a
 * synthetic carrier class and rewrites every reference to it, so the original class no
 * longer contains that logic at all. A carrier lives in the package of the class it serves,
 * so package-private access keeps working.</p>
 *
 * <p><strong>Dispersion</strong> lifts individual arithmetic instructions into cross-class
 * static helpers, so no single class holds a coherent computation any more.</p>
 *
 * <p>Both transforms are conservative on purpose. A method is only extracted when</p>
 * <ul>
 *   <li>it is {@code private static} and not synthetic,</li>
 *   <li>it is not reachable through reflection,</li>
 *   <li>its body contains no {@code invokespecial}, because the carrier is not a subclass
 *       of the original owner,</li>
 *   <li>every field and method it touches is accessible from the carrier, which rules out
 *       private members of the owner and of any other class,</li>
 *   <li>its descriptor is not the target of a method handle with {@code invokespecial}
 *       semantics.</li>
 * </ul>
 *
 * <p>Everything that fails one of these tests stays where it was.</p>
 */
public final class MethodExtractionPass implements Pass {

    private static final String ID = "M-method-extraction";

    /** Package the synthetic carriers live in when the owner has no package. */
    private static final String DEFAULT_PACKAGE = "aegisjext";

    /** The int operators that can be lifted into a helper. */
    private static final Map<Integer, String> INT_OPERATORS = Map.of(
            Opcodes.IADD, "aegisj$opIadd",
            Opcodes.ISUB, "aegisj$opIsub",
            Opcodes.IMUL, "aegisj$opImul",
            Opcodes.IXOR, "aegisj$opIxor",
            Opcodes.IAND, "aegisj$opIand",
            Opcodes.IOR, "aegisj$opIor");

    /** The long operators that can be lifted into a helper. */
    private static final Map<Integer, String> LONG_OPERATORS = Map.of(
            Opcodes.LADD, "aegisj$opLadd",
            Opcodes.LSUB, "aegisj$opLsub",
            Opcodes.LMUL, "aegisj$opLmul",
            Opcodes.LXOR, "aegisj$opLxor",
            Opcodes.LAND, "aegisj$opLand",
            Opcodes.LOR, "aegisj$opLor");

    private Config.Extraction cfg;
    private Random rnd;

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Method extraction + cross-class operator dispersion";
    }

    @Override
    public boolean enabled(Config config) {
        return com.aegisj.core.ProtectionPolicy.passEnabled(
                config, com.aegisj.core.ProtectionPolicy.Facet.EXTRACTION);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        cfg = ctx.config.extraction;
        rnd = ctx.random.forPass(ID);

        int extracted = 0;
        int dispersed = 0;
        int carriers = 0;

        if (cfg.percent > 0) {
            ExtractionResult result = extract(ctx);
            extracted = result.extracted;
            carriers = result.carriers;
        }
        if (cfg.dispersionPercent > 0) {
            dispersed = disperse(ctx);
        }

        ctx.metrics.increment("extraction.methodsMoved", extracted);
        ctx.metrics.increment("extraction.carriers", carriers);
        ctx.metrics.increment("extraction.operationsMoved", dispersed);
        if (ctx.config.verbose) {
            System.out.println("[aegisj] " + ID + ": moved=" + extracted
                    + " carriers=" + carriers + " dispersedOps=" + dispersed);
        }
    }

    // =================================================================
    // Extraction
    // =================================================================

    private static final class ExtractionResult {
        int extracted;
        int carriers;
    }

    private ExtractionResult extract(PassContext ctx) {
        ExtractionResult result = new ExtractionResult();
        int maxMethods = Math.max(0, cfg.maxMethods);
        if (maxMethods == 0) return result;

        // One carrier set per package: a carrier must be able to reach the package-private
        // members of the classes it serves.
        Map<String, List<ClassNode>> byPackage = new LinkedHashMap<>();
        for (ClassNode cn : ctx.workspace.classes.values()) {
            if (cn == null || cn.name == null) continue;
            if (cn.name.startsWith("com/aegisj/") || cn.name.startsWith("zkm/fx/")) continue;
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION
                    | Opcodes.ACC_MODULE)) != 0) {
                continue;
            }
            if (cn.recordComponents != null && !cn.recordComponents.isEmpty()) continue;
            if (!ctx.allowsProtection(cn.name,
                    com.aegisj.core.ProtectionPolicy.Facet.EXTRACTION)) continue;
            byPackage.computeIfAbsent(packageOf(cn.name), k -> new ArrayList<>()).add(cn);
        }

        for (Map.Entry<String, List<ClassNode>> entry : byPackage.entrySet()) {
            if (result.extracted >= maxMethods) break;
            String pkg = entry.getKey();
            List<MethodNode> pending = new ArrayList<>();
            Map<MethodNode, ClassNode> owners = new LinkedHashMap<>();

            for (ClassNode cn : entry.getValue()) {
                for (MethodNode mn : cn.methods) {
                    if (!eligibleForExtraction(ctx, cn, mn)) continue;
                    pending.add(mn);
                    owners.put(mn, cn);
                }
            }
            if (pending.isEmpty()) continue;

            int wanted = (int) Math.ceil(pending.size() * (cfg.percent / 100.0));
            wanted = Math.min(wanted, maxMethods - result.extracted);
            if (wanted <= 0) continue;

            // Deterministically pick the candidates.
            List<MethodNode> chosen = new ArrayList<>();
            List<MethodNode> pool = new ArrayList<>(pending);
            java.util.Collections.shuffle(pool, rnd);
            for (MethodNode mn : pool) {
                if (chosen.size() >= wanted) break;
                chosen.add(mn);
            }

            int carrierCount = Math.max(3, Math.min(48, cfg.carriers));
            List<ClassNode> carriers = new ArrayList<>();
            for (int i = 0; i < carrierCount; i++) {
                ClassNode carrier = newCarrier(ctx, pkg, i);
                if (carrier == null) continue;
                carriers.add(carrier);
                ctx.workspace.classes.put(carrier.name, carrier);
                result.carriers++;
            }
            if (carriers.isEmpty()) continue;

            for (MethodNode mn : chosen) {
                ClassNode owner = owners.get(mn);
                ClassNode carrier = carriers.get(rnd.nextInt(carriers.size()));
                if (moveToCarrier(ctx, owner, mn, carrier)) {
                    result.extracted++;
                }
            }
        }
        return result;
    }

    /** True when the method may be moved into a carrier class. */
    private boolean eligibleForExtraction(PassContext ctx, ClassNode owner, MethodNode mn) {
        if (mn == null || mn.instructions == null) return false;
        if ((mn.access & Opcodes.ACC_PRIVATE) == 0) return false;
        if ((mn.access & Opcodes.ACC_STATIC) == 0) return false;
        if ((mn.access & (Opcodes.ACC_SYNTHETIC | Opcodes.ACC_BRIDGE
                | Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
            return false;
        }
        if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) return false;
        if (mn.instructions.size() < Math.max(1, cfg.minInstructions)) return false;
        if (ctx.analysis != null && ctx.analysis.reflectionStrings.contains(mn.name)) return false;
        // P50: moving a method to a carrier class removes it from the owner's declared shape,
        // which a class that enumerates its own methods through reflection observes.
        if (com.aegisj.analysis.AbiGuards.isShapeSensitive(ctx.analysis, owner.name)) return false;
        // P58: moving a method also moves its stack frame, so a class that reads its own
        // stack (or is observed through a stack read) must keep its methods where they are.
        if (com.aegisj.analysis.StackIntrospection.isStackReader(ctx.analysis, owner.name)) {
            return false;
        }
        if (ctx.config.isMemberExcluded(owner.name, mn.name)) return false;

        for (AbstractInsnNode insn : mn.instructions.toArray()) {
            if (insn.getOpcode() == Opcodes.INVOKESPECIAL) return false;
            if (insn instanceof FieldInsnNode field) {
                if (!fieldAccessible(ctx, owner, field.owner, field.name, field.desc)) {
                    return false;
                }
                continue;
            }
            if (insn instanceof MethodInsnNode call) {
                if (!methodAccessible(ctx, owner, call.owner, call.name, call.desc)) {
                    return false;
                }
            }
        }
        return true;
    }

    /** True when the carrier can read the field. */
    private boolean fieldAccessible(PassContext ctx, ClassNode owner, String memberOwner,
                                    String name, String desc) {
        return memberAccessible(ctx, owner, memberOwner, name, desc, false);
    }

    /** True when the carrier can call the method. */
    private boolean methodAccessible(PassContext ctx, ClassNode owner, String memberOwner,
                                     String name, String desc) {
        return memberAccessible(ctx, owner, memberOwner, name, desc, true);
    }

    private boolean memberAccessible(PassContext ctx, ClassNode owner, String memberOwner,
                                     String name, String desc, boolean method) {
        if (memberOwner == null) return false;
        ClassNode target = ctx.workspace.classes.get(memberOwner);
        if (target == null) {
            // A class outside the workspace: only public members can be referenced from a
            // different class in the first place, so the access is fine.
            return true;
        }
        int access;
        if (method) {
            MethodNode mn = findMethod(target, name, desc);
            if (mn == null) return true; // inherited or unknown: assume public
            access = mn.access;
        } else {
            FieldNode fn = findField(target, name, desc);
            if (fn == null) return true;
            access = fn.access;
        }
        if ((access & Opcodes.ACC_PRIVATE) != 0) return false;
        if ((access & Opcodes.ACC_PUBLIC) != 0) return true;
        // Protected and package private: only from the same package.
        return packageOf(memberOwner).equals(packageOf(owner.name));
    }

    private static MethodNode findMethod(ClassNode cn, String name, String desc) {
        for (MethodNode mn : cn.methods) {
            if (mn.name.equals(name) && mn.desc.equals(desc)) return mn;
        }
        return null;
    }

    private static FieldNode findField(ClassNode cn, String name, String desc) {
        for (FieldNode fn : cn.fields) {
            if (fn.name.equals(name) && fn.desc.equals(desc)) return fn;
        }
        return null;
    }

    /** Moves the body of {@code mn} into {@code carrier} and rewrites every reference. */
    private boolean moveToCarrier(PassContext ctx, ClassNode owner, MethodNode mn,
                                  ClassNode carrier) {
        String name = uniqueCarrierMethodName(carrier, mn.name);
        String desc = mn.desc;

        // The relocated method keeps the visibility of the original one, so no caller
        // loses access. A private method becomes package private, which is still enough
        // for the owner class (the carrier lives in the same package).
        // P54: ACC_VARARGS is part of the descriptor contract ("the last parameter is an
        // array"); dropping it silently turns a variable-arity method into a fixed-arity
        // one as far as reflection is concerned.
        int access = Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC
                | (mn.access & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED
                        | Opcodes.ACC_VARARGS));
        MethodNode moved = new MethodNode(Opcodes.ASM9,
                access,
                name, desc, mn.signature, null);
        moved.instructions = mn.instructions;
        moved.tryCatchBlocks = mn.tryCatchBlocks;
        moved.localVariables = null;
        moved.visibleLocalVariableAnnotations = null;
        moved.invisibleLocalVariableAnnotations = null;
        moved.maxStack = 0;
        moved.maxLocals = 0;
        carrier.methods.add(moved);

        // Remove the original declaration.
        owner.methods.remove(mn);

        // Rewrite every reference in the whole workspace.
        for (ClassNode cn : ctx.workspace.classes.values()) {
            for (MethodNode caller : cn.methods) {
                for (AbstractInsnNode insn : caller.instructions.toArray()) {
                    if (insn instanceof MethodInsnNode call) {
                        if (call.getOpcode() == Opcodes.INVOKESTATIC
                                && owner.name.equals(call.owner)
                                && mn.name.equals(call.name)
                                && desc.equals(call.desc)) {
                            call.owner = carrier.name;
                            call.name = name;
                        }
                        continue;
                    }
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Handle handle) {
                        if (handle.getTag() == Opcodes.H_INVOKESTATIC
                                && owner.name.equals(handle.getOwner())
                                && mn.name.equals(handle.getName())
                                && desc.equals(handle.getDesc())) {
                            // ASM handles are immutable, so the constant is replaced.
                            ldc.cst = new Handle(handle.getTag(), carrier.name, name,
                                    desc, handle.isInterface());
                        }
                    }
                }
            }
        }
        return true;
    }

    /** A method name that is free inside the carrier. */
    private static String uniqueCarrierMethodName(ClassNode carrier, String base) {
        Set<String> used = new HashSet<>();
        for (MethodNode mn : carrier.methods) {
            used.add(mn.name);
        }
        if (!used.contains(base)) return base;
        for (int i = 0; i < 64; i++) {
            String candidate = base + "$x" + i;
            if (!used.contains(candidate)) return candidate;
        }
        return base + "$x" + Integer.toHexString(base.hashCode());
    }

    /** Creates a plausible-looking carrier class. */
    private ClassNode newCarrier(PassContext ctx, String pkg, int index) {
        String base = pkg.isEmpty() ? DEFAULT_PACKAGE : pkg;
        for (int attempt = 0; attempt < 64; attempt++) {
            String simple = "Z" + Integer.toHexString(
                    (pkg.hashCode() * 31 + index * 7919 + attempt) & 0x7fffffff);
            String internal = base + "/" + simple;
            if (ctx.workspace.classes.containsKey(internal)) continue;
            ClassNode cn = new ClassNode(Opcodes.ASM9);
            cn.version = Opcodes.V17;
            cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER;
            cn.name = internal;
            cn.superName = "java/lang/Object";
            BytecodeNoise.decorateCarrier(cn, rnd, new BytecodeNoise.NameSupplier() {
                private int counter;

                @Override
                public String next() {
                    return "aegisj$n" + (counter++);
                }
            });
            return cn;
        }
        return null;
    }

    // =================================================================
    // Cross-class dispersion
    // =================================================================

    /**
     * Lifts individual arithmetic instructions into cross-class static helpers.
     *
     * <p>The helper has exactly the stack effect of the instruction it replaces, so the
     * surrounding code is unchanged.</p>
     */
    private int disperse(PassContext ctx) {
        int moved = 0;
        int budget = Math.max(0, cfg.maxDispersionOperations);
        if (budget == 0) return 0;

        for (ClassNode owner : new ArrayList<>(ctx.workspace.classes.values())) {
            if (owner == null || owner.name == null) continue;
            if (owner.name.startsWith("com/aegisj/") || owner.name.startsWith("zkm/fx/")) continue;
            if ((owner.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION
                    | Opcodes.ACC_MODULE)) != 0) {
                continue;
            }
            if (!ctx.allowsProtection(owner.name,
                    com.aegisj.core.ProtectionPolicy.Facet.EXTRACTION)) continue;
            int perClass = 0;
            int perClassLimit = Math.max(0, cfg.maxDispersionPerClass);
            List<AbstractInsnNode> candidates = new ArrayList<>();
            for (MethodNode mn : owner.methods) {
                if (mn == null || mn.instructions == null) continue;
                if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    if (INT_OPERATORS.containsKey(insn.getOpcode())
                            || LONG_OPERATORS.containsKey(insn.getOpcode())) {
                        candidates.add(insn);
                    }
                }
            }
            if (candidates.isEmpty()) continue;

            int wanted = (int) Math.ceil(candidates.size() * (cfg.dispersionPercent / 100.0));
            java.util.Collections.shuffle(candidates, rnd);

            ClassNode carrier = newCarrier(ctx, packageOf(owner.name), 900 + (int) (moved % 7));
            if (carrier == null) continue;
            ctx.workspace.classes.put(carrier.name, carrier);
            ensureOperatorHelpers(carrier);

            for (AbstractInsnNode insn : candidates) {
                if (moved >= budget || perClass >= perClassLimit) break;
                String helper = INT_OPERATORS.get(insn.getOpcode());
                boolean isLong = false;
                if (helper == null) {
                    helper = LONG_OPERATORS.get(insn.getOpcode());
                    isLong = true;
                }
                if (helper == null) continue;
                if (!carrierHas(carrier, helper)) continue;
                MethodNode ownerMethod = findOwningMethod(owner, insn);
                if (ownerMethod == null) continue;
                MethodInsnNode call = new MethodInsnNode(Opcodes.INVOKESTATIC,
                        carrier.name, helper, isLong ? "(JJ)J" : "(II)I", false);
                ownerMethod.instructions.set(insn, call);
                moved++;
                perClass++;
            }
        }
        return moved;
    }

    /** The method of {@code owner} that contains {@code insn}. */
    private static MethodNode findOwningMethod(ClassNode owner, AbstractInsnNode insn) {
        for (MethodNode mn : owner.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode candidate : mn.instructions.toArray()) {
                if (candidate == insn) return mn;
            }
        }
        return null;
    }

    /** True when the carrier already declares the helper. */
    private static boolean carrierHas(ClassNode carrier, String name) {
        for (MethodNode mn : carrier.methods) {
            if (mn.name.equals(name)) return true;
        }
        return false;
    }

    /** Adds the operator helpers to a carrier. */
    private static void ensureOperatorHelpers(ClassNode carrier) {
        for (Map.Entry<Integer, String> entry : INT_OPERATORS.entrySet()) {
            if (carrierHas(carrier, entry.getValue())) continue;
            // Package private: the carrier is a synthetic class, and a public helper would
            // enlarge the public surface of a class an analyst can enumerate.
            MethodNode mn = new MethodNode(Opcodes.ASM9,
                    Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                    entry.getValue(), "(II)I", null, null);
            InsnList il = mn.instructions;
            il.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ILOAD, 0));
            il.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ILOAD, 1));
            switch (entry.getKey()) {
                case Opcodes.IADD -> il.add(new InsnNode(Opcodes.IADD));
                case Opcodes.ISUB -> il.add(new InsnNode(Opcodes.ISUB));
                case Opcodes.IMUL -> il.add(new InsnNode(Opcodes.IMUL));
                case Opcodes.IXOR -> il.add(new InsnNode(Opcodes.IXOR));
                case Opcodes.IAND -> il.add(new InsnNode(Opcodes.IAND));
                default -> il.add(new InsnNode(Opcodes.IOR));
            }
            il.add(new InsnNode(Opcodes.IRETURN));
            mn.maxStack = 2;
            mn.maxLocals = 2;
            carrier.methods.add(mn);
        }
        for (Map.Entry<Integer, String> entry : LONG_OPERATORS.entrySet()) {
            if (carrierHas(carrier, entry.getValue())) continue;
            // Package private, like the integer operators above: the carrier lives in the
            // same package as the classes that call it.
            MethodNode mn = new MethodNode(Opcodes.ASM9,
                    Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                    entry.getValue(), "(JJ)J", null, null);
            InsnList il = mn.instructions;
            il.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.LLOAD, 0));
            il.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.LLOAD, 2));
            switch (entry.getKey()) {
                case Opcodes.LADD -> il.add(new InsnNode(Opcodes.LADD));
                case Opcodes.LSUB -> il.add(new InsnNode(Opcodes.LSUB));
                case Opcodes.LMUL -> il.add(new InsnNode(Opcodes.LMUL));
                case Opcodes.LXOR -> il.add(new InsnNode(Opcodes.LXOR));
                case Opcodes.LAND -> il.add(new InsnNode(Opcodes.LAND));
                default -> il.add(new InsnNode(Opcodes.LOR));
            }
            il.add(new InsnNode(Opcodes.LRETURN));
            mn.maxStack = 4;
            mn.maxLocals = 4;
            carrier.methods.add(mn);
        }
    }

    // =================================================================
    // helpers
    // =================================================================

    /** The package of an internal class name, or the empty string. */
    static String packageOf(String internalName) {
        int slash = internalName.lastIndexOf('/');
        return slash < 0 ? "" : internalName.substring(0, slash);
    }

    /** Unused import guard: keeps the type helper referenced for readability. */
    @SuppressWarnings("unused")
    private static String descriptorOf(String internalName) {
        return Type.getObjectType(internalName).getDescriptor();
    }

    /** Keeps the linked set import meaningful for future filters. */
    @SuppressWarnings("unused")
    private static Set<String> emptyNames() {
        return new LinkedHashSet<>();
    }
}
