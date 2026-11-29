package com.aegisj.util;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.MethodNode;

import java.util.Collection;

/**
 * P54 — keeps the {@code ACC_VARARGS} flag consistent with the method descriptor.
 *
 * <p>{@code ACC_VARARGS} is a promise: "the last parameter of this method is an array and
 * the caller may pass a variable number of arguments". The JVM checks that promise when
 * the class is loaded: HotSpot rejects a method whose last parameter is not an array with
 * {@code java.lang.ClassFormatError: Inconsistent ACC_VARARGS flag on method}.</p>
 *
 * <p>Any pass that rewrites a descriptor can break the promise. Renaming a parameter type
 * never does, but the descriptor-changing passes planned for the port round (method
 * parameter packing, key dispatch) do. Normalising the flag after every descriptor
 * rewrite keeps the class loadable and keeps {@code Method.isVarArgs()} truthful.</p>
 */
public final class VarargsMetadata {

    private VarargsMetadata() {
    }

    /**
     * True when the flag and the descriptor agree.
     *
     * <p>The flag may only be set when the last parameter is an array type. A method whose
     * last parameter is an array but whose flag is clear is <em>consistent</em> too: such a
     * method simply is not variable arity.</p>
     */
    public static boolean isConsistent(MethodNode method) {
        if (method == null) return true;
        boolean flagged = (method.access & Opcodes.ACC_VARARGS) != 0;
        if (!flagged) return true;
        return lastParameterIsArray(method.desc);
    }

    /**
     * Removes an inconsistent {@code ACC_VARARGS} flag.
     *
     * @return {@code true} when the flag was changed
     */
    public static boolean normalize(MethodNode method) {
        if (method == null) return false;
        if (isConsistent(method)) return false;
        method.access &= ~Opcodes.ACC_VARARGS;
        return true;
    }

    /**
     * Normalises every method of every class.
     *
     * @return the number of methods whose flag was corrected
     */
    public static int normalizeAll(Collection<org.objectweb.asm.tree.ClassNode> classes) {
        if (classes == null) return 0;
        int fixed = 0;
        for (org.objectweb.asm.tree.ClassNode owner : classes) {
            if (owner == null || owner.methods == null) continue;
            for (MethodNode method : owner.methods) {
                if (normalize(method)) fixed++;
            }
        }
        return fixed;
    }

    /** True when the last parameter of the descriptor is an array type. */
    public static boolean lastParameterIsArray(String descriptor) {
        if (descriptor == null || descriptor.isEmpty() || descriptor.charAt(0) != '(') {
            return false;
        }
        Type[] arguments = Type.getArgumentTypes(descriptor);
        if (arguments.length == 0) return false;
        return arguments[arguments.length - 1].getSort() == Type.ARRAY;
    }
}
