package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.ingest.Workspace;
import org.objectweb.asm.Attribute;
import org.objectweb.asm.ByteVector;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InnerClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;

/**
 * Structural layout scrubber: destroys the shape of the original class file.
 *
 * <p>A renamed class still carries three strong fingerprints of its source:</p>
 * <ol>
 *   <li>the <em>declaration order</em> of its fields and methods,</li>
 *   <li>the {@code InnerClasses} attribute, which still names every nested class and its
 *       enclosing class, and</li>
 *   <li>the generic {@code Signature} attributes, which still carry the generic type
 *       arguments of every field, method and superclass.</li>
 * </ol>
 *
 * <p>All three are metadata: the JVM verifier does not need them, but a decompiler uses
 * them heavily, and an analyst who diffs the protected class against the original sees
 * immediately which class it was. This pass removes all three.</p>
 *
 * <p>The three behaviours are independent and individually switchable:</p>
 * <ul>
 *   <li>{@code renamer.reorderMembers} shuffles the field and method lists with a seeded
 *       RNG, so the declaration order carries no information and two builds of the same
 *       input with different seeds produce different orders;</li>
 *   <li>{@code renamer.stripInnerNames} rebuilds the {@code InnerClasses} attribute with
 *       only the nested-class membership entries and without the simple name and the
 *       enclosing-class link, so {@code Class.getSimpleName()} and
 *       {@code Class.getDeclaringClass()} stop answering;</li>
 *   <li>{@code renamer.stripGenericSignatures} removes the generic signature attributes,
 *       so reflection reports raw types instead of the original generic types.</li>
 *   <li>{@code renamer.junkAttributes} attaches an unknown, ignorable class attribute to
 *       every application class (nullfuscator's {@code FileCrasherTransformer}).</li>
 * </ul>
 *
 * <p>The pass runs late (after every pass that adds or rewrites members) so the order it
 * produces is the order the artifact really has.</p>
 */
public final class StructureLayoutPass implements Pass {

    private static final String ID = "K-structure-layout";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Member layout + structural metadata scrubber";
    }

    @Override
    public boolean enabled(Config config) {
        return config.renamer.reorderMembers
                || config.renamer.stripInnerNames
                || config.renamer.stripGenericSignatures
                || config.renamer.scrubMetadata
                || config.renamer.junkAttributes;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        boolean reorder = cfg.renamer.reorderMembers;
        boolean stripInner = cfg.renamer.stripInnerNames;
        boolean stripSignatures = cfg.renamer.stripGenericSignatures || cfg.renamer.scrubMetadata;
        boolean scrubMetadata = cfg.renamer.scrubMetadata;
        boolean junkAttributes = cfg.renamer.junkAttributes;
        if (!reorder && !stripInner && !stripSignatures && !junkAttributes) return;

        // The RNG is seeded from the build seed only: the layout must be reproducible for a
        // given build seed and must differ between two builds with different seeds.
        Random rnd = ctx.random.forPass(ID);
        int reorderedClasses = 0;
        int innerEntries = 0;
        int strippedSignatures = 0;
        int strippedMetadata = 0;
        int junkAttributeClasses = 0;

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            // The protector's own runtime classes are generated with a fixed layout; the
            // boot record and the class loader depend on their contents, not their order.
            if (cn.name.startsWith("com/aegisj/")) continue;

            if (stripInner) {
                innerEntries += stripInnerNames(cn, ctx.workspace);
            }
            if (stripSignatures) {
                strippedSignatures += stripSignatures(cn);
            }
            if (scrubMetadata) {
                strippedMetadata += stripForeignMetadata(cn);
            }
            if (reorder) {
                // P50: a class whose declared members are enumerated through reflection
                // (getDeclaredFields, getDeclaredMethods, …) must keep its member order.
                // Reordering it changes what the program observes at run time.
                if (!com.aegisj.analysis.AbiGuards.isShapeSensitive(ctx.analysis, cn.name)
                        && reorderMembers(cn, rnd)) {
                    reorderedClasses++;
                }
            }
            if (junkAttributes) {
                if (attachJunkAttribute(cn, ctx, rnd)) junkAttributeClasses++;
            }
        }

        if (reorderedClasses > 0) ctx.metrics.increment("structure.reorderedClasses", reorderedClasses);
        if (innerEntries > 0) ctx.metrics.increment("structure.innerEntriesStripped", innerEntries);
        if (strippedSignatures > 0) ctx.metrics.increment("structure.signaturesStripped", strippedSignatures);
        if (strippedMetadata > 0) ctx.metrics.increment("structure.metadataAnnotationsStripped", strippedMetadata);
        if (junkAttributeClasses > 0) {
            ctx.metrics.increment("structure.junkAttributeClasses", junkAttributeClasses);
        }
        if (cfg.verbose) {
            System.out.println("[aegisj] " + ID + ": " + reorderedClasses
                    + " classes reordered, " + innerEntries
                    + " InnerClasses entries stripped, " + strippedSignatures
                    + " generic signatures removed, " + strippedMetadata
                    + " foreign metadata annotations removed, " + junkAttributeClasses
                    + " classes carry a junk attribute");
        }
    }

    /**
     * Attaches an unknown class attribute to a class.
     *
     * <p>The JVMS requires a JVM to silently ignore an attribute it does not recognise, so
     * the artifact stays loadable. Tools that parse the class file with a strict attribute
     * whitelist - several decompilers, older ASM builds and naive re-writers - abort or
     * drop the class instead. The payload is pseudo-random and derived from the build
     * seed, so it doubles as a per-build watermark.</p>
     *
     * @return true when the attribute was attached
     */
    private boolean attachJunkAttribute(ClassNode cn, PassContext ctx, Random rnd) {
        int size = Math.max(0, Math.min(1024, ctx.config.renamer.junkAttributeBytes));
        if (size == 0) return false;
        if (cn.attrs == null) cn.attrs = new ArrayList<>();
        for (Attribute existing : cn.attrs) {
            if (existing != null && JUNK_ATTRIBUTE_NAME.equals(existing.type)) return false;
        }
        byte[] payload = new byte[size];
        long material = com.aegisj.core.RandomSource.mix(ctx.config.seed,
                "junk-attribute|" + cn.name);
        for (int i = 0; i < size; i++) {
            material = material * 6364136223846793005L + 1442695040888963407L;
            payload[i] = (byte) (material >>> 33);
        }
        cn.attrs.add(new JunkAttribute(payload));
        return true;
    }

    /** The name of the unknown attribute; it deliberately carries no vendor prefix. */
    private static final String JUNK_ATTRIBUTE_NAME = "Ez$Junk";

    /** An unknown, ignorable class attribute. */
    private static final class JunkAttribute extends Attribute {
        private final byte[] payload;

        JunkAttribute(byte[] payload) {
            super(JUNK_ATTRIBUTE_NAME);
            this.payload = payload;
        }

        @Override
        protected ByteVector write(ClassWriter cw, byte[] code, int codeLen,
                                    int maxStack, int maxLocals) {
            ByteVector vector = new ByteVector(4 + payload.length);
            vector.putByteArray(payload, 0, payload.length);
            return vector;
        }
    }

    /**
     * Shuffles the field and method lists.
     *
     * <p>Only the order changes; no member is added, removed or renamed, so every call site
     * and every {@code MethodHandle} stays valid.</p>
     *
     * @return true when at least one list was actually reordered
     */
    private static boolean reorderMembers(ClassNode cn, Random rnd) {
        boolean changed = false;
        if (cn.fields != null && cn.fields.size() > 1) {
            Collections.shuffle(cn.fields, rnd);
            changed = true;
        }
        if (cn.methods != null && cn.methods.size() > 1) {
            Collections.shuffle(cn.methods, rnd);
            changed = true;
        }
        return changed;
    }

    /**
     * Rebuilds the {@code InnerClasses} attribute so it no longer names the nested classes.
     *
     * <p>The attribute keeps one entry per nested class (the JVM uses it to resolve the
     * nest and to mark the inner class's access flags), but the entry loses its
     * {@code inner_name} and its {@code outer_class} link. The JVM then reports no simple
     * name and no declaring class for the nested class, which is exactly what a decompiler
     * would otherwise use to rebuild the original source layout.</p>
     *
     * <p><strong>Records are the exception.</strong> The JVM derives the {@code toString}
     * of a record from {@code Class.getSimpleName()}, and {@code getSimpleName()} reads
     * the {@code inner_name} of the {@code InnerClasses} attribute. Dropping that name
     * would change the printed form of every record - {@code Point[x=1]} would become
     * {@code qro38A[x=1]} - so the name of a record is kept. The observable behaviour of
     * the program must not change; the record's name is part of its output.</p>
     *
     * <p>The {@code outer_class} link of a record is kept as well, and for the same
     * reason. A HotSpot-based JVM resolves {@code getDeclaringClass()} from that link: a
     * record without it is a top-level class for the reflection API, and its simple name
     * becomes the obfuscated class name. OpenJ9 resolves the same question through the
     * nest host, so the difference only shows up on some JVMs - which makes it worse, not
     * better. The link names the enclosing class, which the {@code NestHost} and the
     * {@code NestMembers} attributes name anyway, so keeping it leaks nothing new.</p>
     *
     * @param ws the workspace, used to recognise the record classes
     * @return the number of entries that were rewritten
     */
    private static int stripInnerNames(ClassNode cn, Workspace ws) {
        List<InnerClassNode> inner = cn.innerClasses;
        if (inner == null || inner.isEmpty()) return 0;
        List<InnerClassNode> kept = new ArrayList<>(inner.size());
        int changed = 0;
        for (InnerClassNode node : inner) {
            if (node == null) continue;
            // The "outer class" entry (inner == outer) is pure metadata: it exists only to
            // name the enclosing class. It is dropped entirely.
            if (node.outerName != null && node.outerName.equals(node.name)) {
                changed++;
                continue;
            }
            if (isRecordClass(ws, node.name)) {
                // The name and the enclosing link of a record are observable: keep both.
                kept.add(node);
                continue;
            }
            if (node.innerName != null || node.outerName != null) changed++;
            node.innerName = null;
            node.outerName = null;
            kept.add(node);
        }
        cn.innerClasses = kept;
        return changed;
    }

    /** True when the named class is a record. */
    private static boolean isRecordClass(Workspace ws, String internalName) {
        if (ws == null || internalName == null) return false;
        ClassNode target = ws.classes.get(internalName);
        if (target == null) return false;
        if ((target.access & Opcodes.ACC_RECORD) != 0) return true;
        return target.recordComponents != null && !target.recordComponents.isEmpty();
    }

    /**
     * Removes the generic signature attributes of the class, its fields and its methods.
     *
     * <p>The JVM ignores them entirely; only generic reflection reads them. Removing them
     * hides the original generic types (a {@code List<License>} field becomes a raw
     * {@code List}).</p>
     *
     * @return the number of removed attributes
     */
    /** Non-JVM metadata annotations that name the original language and source shape. */
    private static final List<String> FOREIGN_METADATA = List.of(
            "Lkotlin/Metadata;",
            "Lkotlin/jvm/internal/SourceDebugExtension;",
            "Lscala/reflect/ScalaSignature;",
            "Lscala/reflect/ScalaLongSignature;",
            "Lscala/reflect/ScalaSig;");

    private static int stripForeignMetadata(ClassNode cn) {
        int removed = removeMetadata(cn.visibleAnnotations, cn.invisibleAnnotations);
        for (FieldNode field : cn.fields) {
            removed += removeMetadata(field.visibleAnnotations, field.invisibleAnnotations);
        }
        for (MethodNode method : cn.methods) {
            removed += removeMetadata(method.visibleAnnotations, method.invisibleAnnotations);
            // Parameter names are debug metadata, but strip them here too when the caller
            // asked for a metadata scrub without the full debug stripper.
            if (method.parameters != null) {
                method.parameters = null;
                removed++;
            }
        }
        return removed;
    }

    private static int removeMetadata(List<AnnotationNode> visible, List<AnnotationNode> invisible) {
        int removed = 0;
        if (visible != null) {
            int before = visible.size();
            visible.removeIf(annotation -> annotation != null
                    && FOREIGN_METADATA.contains(annotation.desc));
            removed += before - visible.size();
        }
        if (invisible != null) {
            int before = invisible.size();
            invisible.removeIf(annotation -> annotation != null
                    && FOREIGN_METADATA.contains(annotation.desc));
            removed += before - invisible.size();
        }
        return removed;
    }

    private static int stripSignatures(ClassNode cn) {        int removed = 0;
        if (cn.signature != null) {
            cn.signature = null;
            removed++;
        }
        for (FieldNode f : cn.fields) {
            if (f.signature != null) {
                f.signature = null;
                removed++;
            }
        }
        for (MethodNode m : cn.methods) {
            if (m.signature != null) {
                m.signature = null;
                removed++;
            }
        }
        return removed;
    }
}
