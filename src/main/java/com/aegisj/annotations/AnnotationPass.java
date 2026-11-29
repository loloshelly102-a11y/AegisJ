package com.aegisj.annotations;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.List;

/**
 * Pass {@code 00-annotations}: turns the five marker annotations into concrete pipeline
 * configuration before any transformation pass runs.
 *
 * <p>The annotations have {@code CLASS} retention, so they are invisible (ASM
 * {@code invisibleAnnotations}) at this point. This pass is the single place that reads them;
 * later passes consume {@link PassContext}'s annotation sets and the ordinary exclusion /
 * virtualizer configuration lists, which keeps those passes free of descriptor parsing.</p>
 *
 * <p>Semantics:</p>
 * <ul>
 *   <li>A class-level annotation supplies defaults for every method/field of that class.</li>
 *   <li>A method/field-level annotation overrides the corresponding class-level default. An
 *       explicit "transform this" annotation ({@link Obfuscate}, {@link Virtualize},
 *       {@link EncryptString}) also cancels an inherited {@link NoObfuscate}/{@link Decoy}
 *       default for that member.</li>
 *   <li>Any annotation whose simple name contains {@code Keep} or {@code NoObfuscate} is an
 *       exemption, even when it is not one of AegisJ's own annotations.</li>
 * </ul>
 */
public final class AnnotationPass implements Pass {

    public static final String ID = "00-annotations";

    private static final String PREFIX = "Lcom/aegisj/annotations/";
    private static final String VIRTUALIZE = PREFIX + "Virtualize;";
    private static final String ENCRYPT_STRING = PREFIX + "EncryptString;";
    private static final String NO_OBFUSCATE = PREFIX + "NoObfuscate;";
    private static final String DECOY = PREFIX + "Decoy;";
    private static final String OBFUSCATE = PREFIX + "Obfuscate;";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Annotation-driven configuration";
    }

    /** Annotations must be honoured regardless of profile, so this pass is unconditional. */
    @Override
    public boolean enabled(Config config) {
        return true;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            List<AnnotationNode> classAnns = annotations(cn.visibleAnnotations, cn.invisibleAnnotations);
            Defaults defaults = Defaults.of(classAnns);

            if (defaults.noObfuscate) protectClass(ctx, cfg, cn.name, ctx.annotatedNoObfuscate);
            if (defaults.decoy) protectClass(ctx, cfg, cn.name, ctx.annotatedDecoy);

            for (MethodNode mn : cn.methods) {
                if (mn == null || mn.name == null) continue;
                List<AnnotationNode> anns = annotations(mn.visibleAnnotations, mn.invisibleAnnotations);
                Flags f = Flags.of(defaults, anns);
                String key = member(cn.name, mn.name);
                if (f.noObfuscate) {
                    ctx.annotatedNoObfuscate.add(key);
                    excludeMember(cfg, cn.name, mn.name);
                    ctx.metrics.increment("annotations.noObfuscate");
                }
                if (f.decoy) {
                    ctx.annotatedDecoy.add(key);
                    excludeMember(cfg, cn.name, mn.name);
                    ctx.metrics.increment("annotations.decoy");
                }
                if (f.virtualize) {
                    ctx.annotatedVirtualize.add(key);
                    virtualize(cfg, cn.name, mn.name);
                    ctx.metrics.increment("annotations.virtualize");
                }
                if (f.encrypt) {
                    ctx.annotatedEncryptString.add(key);
                    ctx.metrics.increment("annotations.encryptString");
                }
                if (f.obfuscate) {
                    ctx.metrics.increment("annotations.obfuscate");
                }
            }

            for (FieldNode fn : cn.fields) {
                if (fn == null || fn.name == null) continue;
                List<AnnotationNode> anns = annotations(fn.visibleAnnotations, fn.invisibleAnnotations);
                Flags f = Flags.of(defaults, anns);
                String key = member(cn.name, fn.name);
                if (f.noObfuscate) {
                    ctx.annotatedNoObfuscate.add(key);
                    excludeMember(cfg, cn.name, fn.name);
                    ctx.metrics.increment("annotations.noObfuscate");
                }
                if (f.decoy) {
                    ctx.annotatedDecoy.add(key);
                    excludeMember(cfg, cn.name, fn.name);
                    ctx.metrics.increment("annotations.decoy");
                }
                if (f.encrypt) {
                    ctx.annotatedEncryptString.add(key);
                    ctx.metrics.increment("annotations.encryptString");
                }
                if (f.virtualize) {
                    // @Virtualize targets methods only; a hand-crafted class file may still
                    // carry it on a field. Treat it as a virtualizer target all the same.
                    ctx.annotatedVirtualize.add(key);
                    virtualize(cfg, cn.name, fn.name);
                }
            }
        }

        // An explicit @Virtualize is an opt-in even when the profile leaves F disabled.
        if (!ctx.annotatedVirtualize.isEmpty()) {
            cfg.virtualizer.enabled = true;
        }
    }

    // ---------------------------------------------------------------------
    // Annotation inspection
    // ---------------------------------------------------------------------

    private static List<AnnotationNode> annotations(List<AnnotationNode> visible,
                                                    List<AnnotationNode> invisible) {
        List<AnnotationNode> out = new ArrayList<>();
        if (visible != null) out.addAll(visible);
        if (invisible != null) out.addAll(invisible);
        return out;
    }

    private static boolean has(List<AnnotationNode> anns, String descriptor) {
        for (AnnotationNode a : anns) {
            if (a != null && descriptor.equals(a.desc)) return true;
        }
        return false;
    }

    private static boolean isExemption(List<AnnotationNode> anns) {
        for (AnnotationNode a : anns) {
            if (a == null || a.desc == null) continue;
            String simple = a.desc.substring(a.desc.lastIndexOf('/') + 1).replace(";", "");
            if (simple.contains("Keep") || simple.contains("NoObfuscate")) return true;
        }
        return false;
    }

    /** Class-level defaults; all false when no relevant annotation is present. */
    private static final class Defaults {
        final boolean noObfuscate;
        final boolean decoy;
        final boolean virtualize;
        final boolean encrypt;
        final boolean obfuscate;

        Defaults(boolean noObfuscate, boolean decoy, boolean virtualize,
                 boolean encrypt, boolean obfuscate) {
            this.noObfuscate = noObfuscate;
            this.decoy = decoy;
            this.virtualize = virtualize;
            this.encrypt = encrypt;
            this.obfuscate = obfuscate;
        }

        static Defaults of(List<AnnotationNode> anns) {
            return new Defaults(
                    has(anns, NO_OBFUSCATE) || isExemption(anns),
                    has(anns, DECOY),
                    has(anns, VIRTUALIZE),
                    has(anns, ENCRYPT_STRING),
                    has(anns, OBFUSCATE));
        }
    }

    /** Effective flags for one member: class default + method/field-level override. */
    private static final class Flags {
        final boolean noObfuscate;
        final boolean decoy;
        final boolean virtualize;
        final boolean encrypt;
        final boolean obfuscate;

        Flags(boolean noObfuscate, boolean decoy, boolean virtualize,
              boolean encrypt, boolean obfuscate) {
            this.noObfuscate = noObfuscate;
            this.decoy = decoy;
            this.virtualize = virtualize;
            this.encrypt = encrypt;
            this.obfuscate = obfuscate;
        }

        static Flags of(Defaults d, List<AnnotationNode> anns) {
            boolean noObfuscate = has(anns, NO_OBFUSCATE) || isExemption(anns);
            boolean decoy = has(anns, DECOY);
            boolean virtualize = has(anns, VIRTUALIZE);
            boolean encrypt = has(anns, ENCRYPT_STRING);
            boolean obfuscate = has(anns, OBFUSCATE);
            // An explicit opt-in/protection on the member is more specific than a class
            // default, so it cancels inherited exemptions for that member.
            boolean explicit = virtualize || encrypt || obfuscate || noObfuscate || decoy;
            return new Flags(
                    noObfuscate || (!explicit && d.noObfuscate),
                    decoy || (!explicit && d.decoy),
                    virtualize || (!explicit && d.virtualize),
                    encrypt || (!explicit && d.encrypt),
                    obfuscate || (!explicit && d.obfuscate));
        }
    }

    // ---------------------------------------------------------------------
    // Configuration updates
    // ---------------------------------------------------------------------

    private static String member(String owner, String name) {
        return owner + "#" + name;
    }

    private static void protectClass(PassContext ctx, Config cfg, String owner,
                                     java.util.Set<String> target) {
        target.add(owner);
        if (!cfg.excludedClasses.contains(owner)) {
            cfg.excludedClasses.add(owner);
        }
        // The analysis pass reads excludedClasses before trimming, so class-level
        // exemptions are also rooted there when analysis runs after this pass.
        if (!cfg.entryPoints.contains(owner + "#*")) {
            cfg.entryPoints.add(owner + "#*");
        }
    }

    private static void excludeMember(Config cfg, String owner, String name) {
        String entry = owner + "." + name; // Config.isMemberExcluded uses owner + "." + name
        if (!cfg.excludedMembers.contains(entry)) {
            cfg.excludedMembers.add(entry);
        }
    }

    private static void virtualize(Config cfg, String owner, String name) {
        String entry = member(owner, name);
        if (!cfg.virtualizer.methods.contains(entry)) {
            cfg.virtualizer.methods.add(entry);
        }
        cfg.virtualizer.enabled = true;
    }
}
