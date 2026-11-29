package com.aegisj.core;

import com.aegisj.ingest.Workspace;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.List;

/**
 * Annotation-driven protection scope.
 *
 * <p>Configuration files can only list classes and members by name, which is brittle: a
 * rename in the build script silently changes what is protected. Marking the source is
 * both more precise and more readable, so a build can select the protected surface with
 * two annotation names:</p>
 *
 * <ul>
 *   <li>{@code protect.includeAnnotation} — only classes and methods carrying this
 *       annotation are protected; everything else is excluded. An annotation on the class
 *       protects all of its methods.</li>
 *   <li>{@code protect.excludeAnnotation} — every class and method carrying this
 *       annotation is excluded.</li>
 * </ul>
 *
 * <p>The include annotation wins over the exclude annotation, and both are resolved against
 * <em>visible and invisible</em> annotations (so a retention policy of {@code CLASS} or
 * {@code RUNTIME} both work, and {@code SOURCE}-only annotations are simply not present in
 * the class file and therefore cannot be used).</p>
 *
 * <p>The scan runs once, right after the input JAR is ingested, and translates the
 * annotations into the ordinary {@link Config#excludedClasses} and
 * {@link Config#excludedMembers} lists. Every pass already honours those two lists, so no
 * pass needs to know about annotations at all.</p>
 */
public final class ProtectionScope {

    private ProtectionScope() {
    }

    /**
     * Apply the annotation scope to the configuration.
     *
     * @return the number of classes and members excluded by this scan
     */
    public static int apply(Workspace workspace, Config config) {
        if (workspace == null || config == null) return 0;
        String include = blankToNull(config.protect.includeAnnotation);
        String exclude = blankToNull(config.protect.excludeAnnotation);
        if (include == null && exclude == null) return 0;

        int touched = 0;
        for (ClassNode cn : workspace.classes.values()) {
            if (cn == null || cn.name == null) continue;
            boolean classIncluded = include != null && hasAnnotation(cn, include);
            boolean classExcluded = exclude != null && hasAnnotation(cn, exclude);

            if (classIncluded) {
                // The whole class is protected: nothing in it is excluded.
                continue;
            }
            if (classExcluded) {
                if (!config.excludedClasses.contains(cn.name)) {
                    config.excludedClasses.add(cn.name);
                    touched++;
                }
                continue;
            }
            if (include != null) {
                // Include-only mode and the class is not marked: exclude the class itself.
                if (!config.excludedClasses.contains(cn.name)) {
                    config.excludedClasses.add(cn.name);
                    touched++;
                }
                continue;
            }
            // Exclude-only mode: exclude the marked methods of this class.
            for (MethodNode mn : cn.methods) {
                if (mn == null || mn.name == null) continue;
                if (!hasAnnotation(mn, exclude)) continue;
                String member = cn.name + "." + mn.name;
                if (!config.excludedMembers.contains(member)) {
                    config.excludedMembers.add(member);
                    touched++;
                }
            }
        }
        return touched;
    }

    /** True when the class carries the annotation (visible or invisible). */
    public static boolean hasAnnotation(ClassNode cn, String annotation) {
        if (cn == null || annotation == null || annotation.isEmpty()) return false;
        return hasAnnotation(cn.visibleAnnotations, annotation)
                || hasAnnotation(cn.invisibleAnnotations, annotation);
    }

    /** True when the method carries the annotation (visible or invisible). */
    public static boolean hasAnnotation(MethodNode mn, String annotation) {
        if (mn == null || annotation == null || annotation.isEmpty()) return false;
        return hasAnnotation(mn.visibleAnnotations, annotation)
                || hasAnnotation(mn.invisibleAnnotations, annotation);
    }

    private static boolean hasAnnotation(List<AnnotationNode> annotations, String annotation) {
        if (annotations == null || annotation == null || annotation.isEmpty()) return false;
        // The configured name may be written as a source name ("demo.Keep") or as an
        // internal name ("demo/Keep"); both are accepted.
        String wanted = normalise(annotation);
        for (AnnotationNode node : annotations) {
            if (node == null || node.desc == null) continue;
            if (normalise(node.desc).equals(wanted)) return true;
        }
        return false;
    }

    /** Turn a JVM annotation descriptor into its fully qualified source name. */
    private static String normalise(String descriptor) {
        String name = descriptor.replace('/', '.');
        if (name.length() > 1 && name.charAt(0) == 'L' && name.endsWith(";")) {
            name = name.substring(1, name.length() - 1);
        }
        return name;
    }

    private static String blankToNull(String value) {
        if (value == null) return null;
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
