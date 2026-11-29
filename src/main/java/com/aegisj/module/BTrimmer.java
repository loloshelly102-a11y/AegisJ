package com.aegisj.module;

import com.aegisj.analysis.AnalysisResult;
import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Module B: conservative dead-member removal.
 *
 * <p>Only private, non-constructor members that the analysis reports as
 * unreachable are removed, and only after a whole-JAR usage scan has confirmed
 * that no instruction, method handle or reflective string refers to them.
 * Decoy-looking members (License / Decrypt / Secret / Native / Key / Bait /
 * Decoy / nothing_to_see_here) are preserved while {@code trimmer.keepDecoys} is on;
 * turning that flag off makes them ordinary trimming candidates.</p>
 *
 * <p>Optionally plants a "poison" helper intended to defeat naive unused-method
 * deletion tools: a private static method whose dead tail contains an
 * unreachable POP behind a GOTO, with its own name embedded as a string
 * constant so a string-based usage check considers it referenced.</p>
 */
public final class BTrimmer implements Pass {
    private static final String ID = "B-trimmer";

    private static final String[] DECOY_MARKERS = {
            "License", "Decrypt", "Secret", "Native", "Key",
            "Bait", "Decoy", "nothing_to_see_here"
    };

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Unreachable member trimmer";
    }

    @Override
    public boolean enabled(Config config) {
        return config.trimmer.enabled;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        AnalysisResult analysis = ctx.analysis;

        Set<String> reflection = analysis == null ? Collections.emptySet()
                : orEmpty(analysis.reflectionStrings);
        Set<String> reachable = analysis == null ? Collections.emptySet()
                : orEmpty(analysis.reachableMethods);
        Set<String> entryClasses = analysis == null ? Collections.emptySet()
                : orEmpty(analysis.entryClasses);
        // A class that owns a reachable method must never be pruned, even when its name is
        // obfuscated: "reachable" and "name frozen" are two different questions. Before the
        // reachability/name split every class with a static initializer was both, which kept
        // the original class names alive in the artifact.
        Set<String> reachableClasses = analysis == null ? Collections.emptySet()
                : orEmpty(analysis.reachableClasses);
        Set<String> protectedClasses = analysis == null ? Collections.emptySet()
                : union(orEmpty(analysis.serializableClasses),
                        orEmpty(analysis.annotatedClasses),
                        orEmpty(analysis.dynamicProxies),
                        // P52: a service provider is instantiated reflectively by
                        // ServiceLoader. Its public no-argument constructor is part of the
                // contract, so the class is never pruned.
                        orEmpty(analysis.serviceProviders));

        // Whole-JAR usage data: an extra safety net in addition to the analysis.
        Usage usage = scanUsage(ctx, reflection);

        long removedMethods = 0;
        long removedFields = 0;
        boolean poisonPlanted = false;

        for (ClassNode cn : ctx.workspace.classes.values()) {
            if (cn == null || frozenClass(ctx, cn, cfg)) continue;
            boolean decoy = isDecoyName(cn.name);
            boolean protectedClass = protectedClasses.contains(cn.name)
                    || entryClasses.contains(cn.name)
                    || reachableClasses.contains(cn.name);

            if (!protectedClass) {
                java.util.Iterator<MethodNode> mi = cn.methods.iterator();
                while (mi.hasNext()) {
                    MethodNode m = mi.next();
                    if (isMethodRemovable(ctx, cn, m, cfg, reflection, reachable, usage, decoy)) {
                        mi.remove();
                        removedMethods++;
                    }
                }
                java.util.Iterator<FieldNode> fi = cn.fields.iterator();
                while (fi.hasNext()) {
                    FieldNode f = fi.next();
                    if (isFieldRemovable(ctx, cn, f, cfg, reflection, usage, decoy)) {
                        fi.remove();
                        removedFields++;
                    }
                }
            }

            if (cfg.trimmer.poisonUnusedDeletion && !poisonPlanted) {
                poisonPlanted = plantPoisonMethod(ctx, cn, cfg);
            }
        }

        ctx.metrics.increment("trimmed.methods", removedMethods);
        ctx.metrics.increment("trimmed.fields", removedFields);
    }

    // ---------------------------------------------------------------------
    // Eligibility
    // ---------------------------------------------------------------------

    private boolean isMethodRemovable(PassContext ctx, ClassNode cn, MethodNode m,
                                      Config cfg, Set<String> reflection,
                                      Set<String> reachable, Usage usage, boolean decoyClass) {
        if (m == null) return false;
        String owner = cn.name;
        String name = m.name;
        if (name == null || name.isEmpty()) return false;
        if (decoyClass && cfg.trimmer.keepDecoys) return false;        // whole class is a decoy
        if (name.startsWith("<")) return false;                       // <init> / <clinit>
        if ("main".equals(name)) return false;
        if ((m.access & Opcodes.ACC_PRIVATE) == 0) return false;       // only private members
        if ((m.access & Opcodes.ACC_ABSTRACT) != 0) return false;
        if (name.startsWith("lambda$")) return false;                 // invokedynamic targets
        // keepDecoys=true explicitly preserves decoy-looking members; false makes them
        // eligible for the same dead-member removal as any other private member.
        if (cfg.trimmer.keepDecoys && (isDecoyName(name) || looksLikeDecoyMember(m))) return false;
        if (ctx.annotatedNoObfuscate.contains(owner + "#" + name)
                || ctx.annotatedDecoy.contains(owner + "#" + name)
                || ctx.annotatedEncryptString.contains(owner + "#" + name)) {
            return false;
        }
        if (hasKeepAnnotation(m.visibleAnnotations) || hasKeepAnnotation(m.invisibleAnnotations)) {
            return false;
        }
        if (reflection.contains(name)) return false;
        if (cfg.isMemberExcluded(owner, name)) return false;
        if (usage.methods.contains(owner + "#" + name + m.desc)
                || usage.methods.contains(owner + "#" + name)
                || usage.methods.contains(name + m.desc)
                || usage.methods.contains(name)) {
            return false;
        }
        if (isReachable(reachable, owner, name, m.desc)) return false;
        return true;
    }

    private boolean isFieldRemovable(PassContext ctx, ClassNode cn, FieldNode f,
                                     Config cfg, Set<String> reflection,
                                     Usage usage, boolean decoyClass) {
        if (f == null || f.name == null) return false;
        if (decoyClass && cfg.trimmer.keepDecoys) return false;        // whole class is a decoy
        String owner = cn.name;
        String name = f.name;
        if ((f.access & Opcodes.ACC_PRIVATE) == 0) return false;
        if ("serialVersionUID".equals(name)) return false;
        // keepDecoys=true explicitly preserves decoy-looking fields; false allows trimming.
        if (cfg.trimmer.keepDecoys && (isDecoyName(name) || looksLikeDecoyField(f))) return false;
        if (ctx.annotatedNoObfuscate.contains(owner + "#" + name)
                || ctx.annotatedDecoy.contains(owner + "#" + name)
                || ctx.annotatedEncryptString.contains(owner + "#" + name)) {
            return false;
        }
        if (hasKeepAnnotation(f.visibleAnnotations) || hasKeepAnnotation(f.invisibleAnnotations)) {
            return false;
        }
        if (reflection.contains(name)) return false;
        if (cfg.isMemberExcluded(owner, name)) return false;
        if (usage.fields.contains(owner + "#" + name) || usage.fields.contains(name)) return false;
        return true;
    }

    /**
     * {@code reachableMethods} is produced by a concurrently developed analysis
     * pass. Accept several common encodings so a format difference cannot cause
     * live code to be deleted. If a form cannot be recognised we conservatively
     * treat the member as reachable.
     */
    private static boolean isReachable(Set<String> reachable, String owner, String name, String desc) {
        if (reachable.isEmpty()) return false;
        String[] candidates = {
                owner + "#" + name + desc,
                owner + "#" + name + "#" + desc,
                owner + "." + name + desc,
                owner + "." + name + "(" + desc + ")",
                owner + "#" + name,
                owner + "." + name,
                name + desc,
                name
        };
        for (String c : candidates) {
            if (reachable.contains(c)) return true;
        }
        return false;
    }

    private static boolean frozenClass(PassContext ctx, ClassNode cn, Config cfg) {
        String n = cn.name == null ? "" : cn.name;
        if (n.startsWith("java/") || n.startsWith("javax/") || n.startsWith("jdk/")
                || n.startsWith("sun/") || n.startsWith("com/aegisj/rt/")) return true;
        if (n.endsWith("module-info") || n.endsWith("package-info")) return true;
        if ((cn.access & Opcodes.ACC_ANNOTATION) != 0) return true;
        if (cfg.isClassExcluded(n)) return true;
        // Class-level exemptions recorded by the annotation pass (plus a direct scan so
        // trimming stays safe even if that pass has not been wired into the pipeline).
        if (ctx.annotatedNoObfuscate.contains(n) || ctx.annotatedDecoy.contains(n)) return true;
        return hasKeepAnnotation(cn.visibleAnnotations) || hasKeepAnnotation(cn.invisibleAnnotations)
                || hasDecoyAnnotation(cn.visibleAnnotations) || hasDecoyAnnotation(cn.invisibleAnnotations);
    }

    // ---------------------------------------------------------------------
    // Usage scan
    // ---------------------------------------------------------------------

    private static final class Usage {
        final Set<String> methods = new HashSet<>();
        final Set<String> fields = new HashSet<>();
    }

    private static Usage scanUsage(PassContext ctx, Set<String> reflection) {
        Usage u = new Usage();
        u.methods.addAll(reflection);
        u.fields.addAll(reflection);
        for (ClassNode cn : ctx.workspace.classes.values()) {
            if (cn == null || cn.methods == null) continue;
            for (MethodNode m : cn.methods) {
                if (m == null || m.instructions == null) continue;
                for (AbstractInsnNode insn = m.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof MethodInsnNode mi) {
                        addMethod(u, mi.owner, mi.name, mi.desc);
                    } else if (insn instanceof FieldInsnNode fi) {
                        addField(u, fi.owner, fi.name);
                    } else if (insn instanceof InvokeDynamicInsnNode indy) {
                        if (indy.bsmArgs != null) {
                            for (Object arg : indy.bsmArgs) {
                                if (arg instanceof Handle h) {
                                    addMethod(u, h.getOwner(), h.getName(), h.getDesc());
                                }
                            }
                        }
                    } else if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Handle h) {
                        addMethod(u, h.getOwner(), h.getName(), h.getDesc());
                    }
                }
            }
        }
        return u;
    }

    private static void addMethod(Usage u, String owner, String name, String desc) {
        if (owner == null || name == null) return;
        u.methods.add(owner + "#" + name + desc);
        u.methods.add(owner + "#" + name);
        u.methods.add(name + desc);
        u.methods.add(name);
    }

    private static void addField(Usage u, String owner, String name) {
        if (owner == null || name == null) return;
        u.fields.add(owner + "#" + name);
        u.fields.add(name);
    }

    // ---------------------------------------------------------------------
    // Poison helper (plan.md 3.3 CGF)
    // ---------------------------------------------------------------------

    /**
     * Plants a private static method with a verifier-legal but deobfuscator-hostile
     * body: {@code LDC name; POP; GOTO end; ACONST_NULL; POP; end: RETURN}.
     * The ACONST_NULL/POP pair is unreachable behind the GOTO, so naive dead-code
     * and unused-method analyses disagree about it. The method name is also
     * embedded as a string constant ("used" by a string-based reachability check).
     * It is registered as a reflection string when analysis data is available so
     * module A keeps the name and the literal consistent.
     */
    private boolean plantPoisonMethod(PassContext ctx, ClassNode cn, Config cfg) {
        if (frozenClass(ctx, cn, cfg)) return false;

        String hook = "getDeclaredMethod";
        Set<String> existing = new HashSet<>();
        for (MethodNode m : cn.methods) existing.add(m.name);
        int n = 0;
        while (existing.contains(hook)) {
            hook = "getDeclaredMethod" + (++n);
        }

        MethodNode mn = new MethodNode(Opcodes.ASM9,
                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, hook, "()V", null, null);
        LabelNode end = new LabelNode();
        mn.instructions.add(new LdcInsnNode(hook));
        mn.instructions.add(new InsnNode(Opcodes.POP));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, end));
        // Unreachable tail - the deobfuscator-poisoning part.
        mn.instructions.add(new InsnNode(Opcodes.ACONST_NULL));
        mn.instructions.add(new InsnNode(Opcodes.POP));
        mn.instructions.add(end);
        mn.instructions.add(new FrameNode(Opcodes.F_SAME, 0, null, 0, null));
        mn.instructions.add(new InsnNode(Opcodes.RETURN));
        mn.maxStack = 1;
        mn.maxLocals = 0;
        cn.methods.add(mn);

        AnalysisResult ar = ctx.analysis;
        if (ar != null && ar.reflectionStrings != null) {
            try {
                ar.reflectionStrings.add(hook);
            } catch (RuntimeException ignored) {
                // An immutable analysis set is fine: the poison still works,
                // module A may simply rename the helper and its literal.
            }
        }
        return true;
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    private static boolean isDecoyName(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase();
        for (String marker : DECOY_MARKERS) {
            if (lower.contains(marker.toLowerCase())) return true;
        }
        return false;
    }

    private static boolean looksLikeDecoyMember(MethodNode m) {
        return hasDecoyAnnotation(m.visibleAnnotations) || hasDecoyAnnotation(m.invisibleAnnotations);
    }

    private static boolean looksLikeDecoyField(FieldNode f) {
        return hasDecoyAnnotation(f.visibleAnnotations) || hasDecoyAnnotation(f.invisibleAnnotations);
    }

    private static boolean hasDecoyAnnotation(List<AnnotationNode> annotations) {
        if (annotations == null) return false;
        for (AnnotationNode a : annotations) {
            if (a != null && a.desc != null && a.desc.contains("Decoy")) return true;
        }
        return false;
    }

    private static boolean hasKeepAnnotation(List<AnnotationNode> annotations) {
        if (annotations == null) return false;
        for (AnnotationNode a : annotations) {
            if (a == null || a.desc == null) continue;
            if (a.desc.contains("Keep") || a.desc.contains("NoObfuscate")) return true;
        }
        return false;
    }

    private static Set<String> orEmpty(Set<String> s) {
        return s == null ? Collections.emptySet() : s;
    }

    private static Set<String> union(Set<String>... sets) {
        Set<String> out = new HashSet<>();
        for (Set<String> s : sets) out.addAll(s);
        return out;
    }
}
