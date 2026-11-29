package com.aegisj.analysis;

import com.aegisj.core.Config;
import com.aegisj.ingest.Workspace;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Over-approximates everything that might be reached through reflection, serialization,
 * dynamic proxies or framework annotations. False positives are acceptable here — they
 * only cause extra classes/methods to be retained and excluded from renaming.
 */
public final class ReflectionScanner {

    private static final String SERIALIZABLE = "java/io/Serializable";
    private static final String EXTERNALIZABLE = "java/io/Externalizable";

    private ReflectionScanner() {
    }

    /** Scans without configuration; use the 3-arg overload to include excluded classes. */
    public static void scan(Workspace ws, AnalysisResult result) {
        scan(ws, result, null);
    }

    /** Scans all classes and additionally records configured exclusions as roots. */
    public static void scan(Workspace ws, AnalysisResult result, Config config) {
        for (ClassNode owner : ws.classes.values()) {
            scanClass(ws, result, owner);
        }
        if (config != null) {
            for (String excluded : config.excludedClasses) {
                String normalized = normalize(excluded);
                if (normalized != null) {
                    result.entryClasses.add(normalized);
                }
            }
        }
        // P49/P50: derive the reflection ABI contracts from the same bytecode pass, so both
        // analysis backends publish them and every later rename/transform can honour them.
        AbiGuards.scan(ws, result);
        // P52: the same holds for the ServiceLoader contract, whose declaration files name
        // classes by their binary name and therefore have to follow the class rename.
        ServiceProviderAbi.scan(ws, result);
        // P58: a class that reads its own call stack observes both its name and the class
        // that declares each frame, so the call graph has to freeze it.
        StackIntrospection.scan(ws, result);
    }

    private static void scanClass(Workspace ws, AnalysisResult result, ClassNode owner) {
        if (isSerializable(ws, owner, new HashSet<>())) {
            result.serializableClasses.add(owner.name);
        }
        scanAnnotations(result, owner.name, owner.visibleAnnotations);
        scanAnnotations(result, owner.name, owner.invisibleAnnotations);

        for (MethodNode method : owner.methods) {
            scanAnnotations(result, owner.name, method.visibleAnnotations);
            scanAnnotations(result, owner.name, method.invisibleAnnotations);
            AbstractInsnNode[] insns = method.instructions.toArray();
            for (int i = 0; i < insns.length; i++) {
                AbstractInsnNode insn = insns[i];
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String value) {
                    // Only strings actually consumed by a reflective API (or that look
                    // like an internal class name) are reflection targets. Recording
                    // every string literal here would disable string encryption for
                    // the whole jar.
                    if (isReflectionConsumerNearby(insns, i) || looksLikeInternalName(value)) {
                        recordString(result, value);
                    }
                } else if (insn instanceof MethodInsnNode call) {
                    recordCall(result, owner.name, call);
                }
            }
        }
    }

    /** Walks the known hierarchy so inherited Serializable markers are respected. */
    private static boolean isSerializable(Workspace ws, ClassNode owner, Set<String> visited) {
        if (!visited.add(owner.name)) {
            return false;
        }
        if (owner.interfaces != null) {
            for (String iface : owner.interfaces) {
                if (SERIALIZABLE.equals(iface) || EXTERNALIZABLE.equals(iface)) {
                    return true;
                }
                ClassNode parent = ws.classes.get(iface);
                if (parent != null && isSerializable(ws, parent, visited)) {
                    return true;
                }
            }
        }
        if (owner.superName != null) {
            ClassNode parent = ws.classes.get(owner.superName);
            return parent != null && isSerializable(ws, parent, visited);
        }
        return false;
    }

    private static void scanAnnotations(AnalysisResult result, String owner, List<AnnotationNode> annotations) {
        if (annotations == null) {
            return;
        }
        for (AnnotationNode annotation : annotations) {
            if (annotation.desc == null) {
                continue;
            }
            result.reflectionStrings.add(annotation.desc);
            if (isFrameworkAnnotation(annotation.desc)) {
                result.annotatedClasses.add(owner);
            }
        }
    }

    private static boolean isFrameworkAnnotation(String descriptor) {
        return descriptor.startsWith("Lorg/springframework/")
                || descriptor.startsWith("Ljakarta/inject/")
                || descriptor.startsWith("Ljavax/inject/")
                || descriptor.startsWith("Ljakarta/persistence/")
                || descriptor.startsWith("Ljavax/persistence/");
    }

    /** True when a reflective API call appears within the next few instructions. */
    private static boolean isReflectionConsumerNearby(AbstractInsnNode[] insns, int from) {
        for (int j = from + 1; j < insns.length && j <= from + 5; j++) {
            if (insns[j] instanceof MethodInsnNode call) {
                String owner = call.owner;
                if ("java/lang/Class".equals(owner) || "java/lang/ClassLoader".equals(owner)
                        || owner.startsWith("java/lang/reflect/")
                        || "java/lang/invoke/MethodHandles$Lookup".equals(owner)) {
                    return true;
                }
                return false;
            }
        }
        return false;
    }

    /** Class-name-shaped strings (internal names and descriptors) are reflection targets. */
    private static boolean looksLikeInternalName(String value) {
        if (value == null || value.length() < 3) return false;
        if (value.startsWith("(") || value.startsWith("L") && value.endsWith(";")) return true;
        return value.indexOf('/') > 0 || value.endsWith(".class");
    }

    private static void recordString(AnalysisResult result, String value) {
        result.reflectionStrings.add(value);
        // Also store a normalized class-name form so CallGraph can resolve it directly.
        String normalized = normalize(value);
        if (normalized != null && !normalized.equals(value)) {
            result.reflectionStrings.add(normalized);
        }
    }

    private static void recordCall(AnalysisResult result, String owner, MethodInsnNode call) {
        String target = call.owner;
        String name = call.name;

        if ("java/lang/Class".equals(target)) {
            if ("forName".equals(name) || "getDeclaredMethod".equals(name)
                    || "getDeclaredField".equals(name) || "getMethod".equals(name)
                    || "getField".equals(name) || "getDeclaredConstructor".equals(name)
                    || "getConstructor".equals(name) || "newInstance".equals(name)) {
                result.reflectionStrings.add(target + "#" + name);
            }
            return;
        }
        if ("java/lang/reflect/Proxy".equals(target) || target.startsWith("java/lang/reflect/Proxy$")) {
            result.dynamicProxies.add(owner);
            result.reflectionStrings.add(target + "#" + name);
            return;
        }
        if (target.startsWith("java/lang/reflect/")) {
            // Method/Field/Constructor reflection: record it, but it is not a proxy.
            result.reflectionStrings.add(target + "#" + name);
            return;
        }
        if ("java/io/ObjectStreamClass".equals(target)
                || "java/io/ObjectInputStream".equals(target)
                || "java/io/ObjectOutputStream".equals(target)) {
            result.serializableClasses.add(owner);
            result.reflectionStrings.add(target + "#" + name);
            return;
        }
        if (target.startsWith("java/lang/invoke/MethodHandle")
                || "java/lang/invoke/MethodHandles$Lookup".equals(target)
                || "java/lang/invoke/MethodHandles".equals(target)) {
            result.reflectionStrings.add(target + "#" + name);
        }
    }

    /** Converts a reflective string constant into a plausible JVM internal name. */
    static String normalize(String raw) {
        if (raw == null) {
            return null;
        }
        String value = raw.trim();
        if (value.length() > 2 && value.charAt(0) == 'L' && value.endsWith(";")) {
            value = value.substring(1, value.length() - 1);
        }
        if (value.endsWith(".class")) {
            value = value.substring(0, value.length() - 6);
        }
        value = value.replace('.', '/');
        if (value.isEmpty() || value.indexOf(' ') >= 0 || value.indexOf('#') >= 0
                || value.indexOf('(') >= 0 || value.indexOf(')') >= 0
                || value.indexOf(';') >= 0 || value.indexOf('[') >= 0) {
            return null;
        }
        for (String part : value.split("/", -1)) {
            if (part.isEmpty()) {
                return null;
            }
        }
        return value;
    }
}
