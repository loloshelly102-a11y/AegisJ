package com.aegisj.analysis;

import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.lang.reflect.Method;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * The methods a class inherits from supertypes that live <em>outside</em> the JAR being
 * obfuscated.
 *
 * <p>A method that implements or overrides such a declaration must keep its name. The
 * external declaration cannot be renamed, so renaming the override silently removes the
 * implementation: a {@code Runnable.run()} became an
 * {@code java.lang.AbstractMethodError: java/lang/Runnable.run()V} as soon as the thread
 * was started, and the application died before its first line of output.</p>
 *
 * <p>The external supertypes are resolved with plain reflection against the build-time
 * class path, which always covers the JDK. A third-party type that the build cannot load
 * is treated as opaque: every virtual method of the affected class then keeps its name.
 * That is conservative, but it is the safe direction - an unrenamed method only weakens
 * the obfuscation, while a renamed contract method breaks the program.</p>
 */
public final class ExternalContracts {

    /** Marker used when an external supertype could not be resolved. */
    private static final String OPAQUE = "*";

    /** The contract signatures of every class of the JAR, keyed by its internal name. */
    private final Map<String, Set<String>> byOwner;

    private ExternalContracts(Map<String, Set<String>> byOwner) {
        this.byOwner = byOwner;
    }

    /**
     * Computes the external contracts of every class of the JAR.
     *
     * @param jarClasses the classes of the JAR, keyed by their internal name
     */
    public static ExternalContracts of(Map<String, ClassNode> jarClasses) {
        Map<String, Set<String>> byOwner = new HashMap<>();
        for (String owner : jarClasses.keySet()) {
            byOwner.put(owner, collect(jarClasses, owner));
        }
        return new ExternalContracts(byOwner);
    }

    /**
     * True when the method must keep its name because it implements or overrides a
     * declaration that lives outside the JAR.
     *
     * <p>Private methods can never override anything and static methods only hide, so
     * neither of them is a contract.</p>
     *
     * @param owner the internal name of the declaring class
     * @param method the declaration
     */
    public boolean isContract(String owner, MethodNode method) {
        if (method == null) return false;
        if ((method.access & org.objectweb.asm.Opcodes.ACC_PRIVATE) != 0) return false;
        if ((method.access & org.objectweb.asm.Opcodes.ACC_STATIC) != 0) return false;
        Set<String> contracts = byOwner.get(owner);
        if (contracts == null || contracts.isEmpty()) return false;
        if (contracts.contains(OPAQUE)) return true;
        return contracts.contains(signature(method.name, method.desc));
    }

    /** The contract signatures of one class, for diagnostics and tests. */
    public Set<String> contractsOf(String owner) {
        Set<String> contracts = byOwner.get(owner);
        return contracts == null ? Collections.emptySet() : contracts;
    }

    // -----------------------------------------------------------------
    // resolution
    // -----------------------------------------------------------------

    private static Set<String> collect(Map<String, ClassNode> jarClasses, String owner) {
        Set<String> contracts = new LinkedHashSet<>();
        for (String external : externalSupertypes(jarClasses, owner)) {
            Set<String> declared = declaredContracts(external);
            if (declared == null) {
                // The type could not be loaded: every virtual method of the class has to
                // keep its name.
                contracts.add(OPAQUE);
                continue;
            }
            contracts.addAll(declared);
        }
        return contracts;
    }

    /**
     * The direct and indirect supertypes of {@code owner} that are not part of the JAR.
     *
     * <p>A supertype that is part of the JAR is not walked any further: its own
     * contribution to the contract set is resolved through the JAR's own declarations,
     * and renaming it is possible because both declarations can be renamed together.</p>
     */
    private static Set<String> externalSupertypes(Map<String, ClassNode> jarClasses, String owner) {
        Set<String> external = new LinkedHashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.add(owner);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            if (current == null || !visited.add(current)) continue;
            ClassNode cn = jarClasses.get(current);
            if (cn == null) continue;
            if (cn.superName != null) {
                if (jarClasses.containsKey(cn.superName)) queue.add(cn.superName);
                else external.add(cn.superName);
            }
            if (cn.interfaces != null) {
                for (String itf : cn.interfaces) {
                    if (itf == null) continue;
                    if (jarClasses.containsKey(itf)) queue.add(itf);
                    else external.add(itf);
                }
            }
        }
        return external;
    }

    /**
     * The signatures declared by an external type, or {@code null} when the type cannot
     * be loaded.
     */
    private static Set<String> declaredContracts(String internalName) {
        Class<?> type;
        try {
            type = Class.forName(internalName.replace('/', '.'), false,
                    ExternalContracts.class.getClassLoader());
        } catch (Throwable t) {
            return null;
        }
        Set<String> out = new LinkedHashSet<>();
        try {
            collectDeclared(type, out, new HashSet<>());
        } catch (Throwable t) {
            return null;
        }
        return out;
    }

    private static void collectDeclared(Class<?> type, Set<String> out, Set<Class<?>> seen) {
        if (type == null || !seen.add(type)) return;
        for (Method method : type.getDeclaredMethods()) {
            out.add(signature(method.getName(), descriptor(method.getParameterTypes())));
        }
        collectDeclared(type.getSuperclass(), out, seen);
        for (Class<?> itf : type.getInterfaces()) {
            collectDeclared(itf, out, seen);
        }
    }

    // -----------------------------------------------------------------
    // descriptors
    // -----------------------------------------------------------------

    /**
     * The override key of a method: its name and its parameter types.
     *
     * <p>The return type is deliberately left out. A covariant override
     * ({@code compareTo(String)I} for {@code compareTo(Object)I}) has a different return
     * type but implements the very same contract.</p>
     */
    private static String signature(String name, String descriptor) {
        int close = descriptor.indexOf(')');
        if (close < 0) return name + descriptor;
        return name + descriptor.substring(0, close + 1);
    }

    private static String signature(String name, String[] parameterDescriptors) {
        StringBuilder sb = new StringBuilder(name).append('(');
        for (String p : parameterDescriptors) sb.append(p);
        return sb.append(')').toString();
    }

    private static String[] descriptor(Class<?>[] parameters) {
        String[] out = new String[parameters.length];
        for (int i = 0; i < parameters.length; i++) {
            out[i] = typeDescriptor(parameters[i]);
        }
        return out;
    }

    private static String typeDescriptor(Class<?> type) {
        if (type.isPrimitive()) {
            if (type == int.class) return "I";
            if (type == long.class) return "J";
            if (type == double.class) return "D";
            if (type == float.class) return "F";
            if (type == boolean.class) return "Z";
            if (type == byte.class) return "B";
            if (type == char.class) return "C";
            if (type == short.class) return "S";
            if (type == void.class) return "V";
        }
        if (type.isArray()) return "[" + typeDescriptor(type.getComponentType());
        return "L" + type.getName().replace('.', '/') + ";";
    }
}
