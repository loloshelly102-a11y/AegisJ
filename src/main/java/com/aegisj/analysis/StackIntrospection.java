package com.aegisj.analysis;

import com.aegisj.ingest.Workspace;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.HashSet;
import java.util.Set;

/**
 * P58 — classes that observe their own call stack are shape-sensitive.
 *
 * <p>A method that reads its frames sees three things the protector changes:</p>
 * <ul>
 *   <li>the <strong>binary name</strong> of every class on the stack - renaming a class
 *       changes what {@code StackTraceElement.getClassName()} reports;</li>
 *   <li>the <strong>declaring class</strong> of every frame - moving a method to another
 *       class (the extraction pass) moves the frame with it;</li>
 *   <li>the <strong>set of frames</strong> - a body replaced by a virtual-machine
 *       interpreter call loses the frames of the original body.</li>
 * </ul>
 *
 * <p>The scanner records the owners of the methods that read the stack, plus their direct
 * in-JAR callers (whose class name is the one the callee observes). The call graph then
 * treats them as roots, which freezes their names, and the extraction pass leaves them
 * alone.</p>
 *
 * <p>The propagation is deliberately one hop: an unbounded propagation would freeze every
 * class that ever reaches a logger, which costs far more than it protects. A program that
 * matches stack frames several frames up is out of scope - see
 * {@code docs/LIMITATIONS.md}.</p>
 */
public final class StackIntrospection {

    /** Receiver types whose stack-reading methods reveal the caller. */
    private static final String THROWABLE = "java/lang/Throwable";
    private static final String THREAD = "java/lang/Thread";
    private static final String STACK_WALKER = "java/lang/StackWalker";
    private static final String STACK_WALKER_OPTION = "java/lang/StackWalker$Option";

    private StackIntrospection() {
    }

    /** Records the stack-introspective classes of the workspace. */
    public static void scan(Workspace ws, AnalysisResult result) {
        if (ws == null || result == null) return;
        Set<String> readers = new HashSet<>();
        for (ClassNode owner : ws.classes.values()) {
            if (owner == null || owner.methods == null) continue;
            for (MethodNode method : owner.methods) {
                if (method == null || method.instructions == null) continue;
                if (readsTheStack(method)) {
                    readers.add(owner.name);
                    result.stackIntrospectiveClasses.add(owner.name);
                }
            }
        }
        if (readers.isEmpty()) return;
        // One hop: a caller's class name is what the callee's stack read observes.
        for (ClassNode owner : ws.classes.values()) {
            if (owner == null || owner.methods == null) continue;
            if (readers.contains(owner.name)) continue;
            if (callsAny(owner, readers)) {
                result.stackIntrospectiveCallers.add(owner.name);
            }
        }
    }

    /** True when the class reads the stack (or calls a class that does). */
    public static boolean isStackIntrospective(AnalysisResult analysis, String internalName) {
        if (analysis == null || internalName == null) return false;
        if (analysis.stackIntrospectiveClasses.contains(internalName)) return true;
        return analysis.stackIntrospectiveCallers.contains(internalName);
    }

    /**
     * True when the class is only a <em>caller</em> of a stack reader.
     *
     * <p>Those classes keep their name but may still be moved as a whole; only the reader
     * itself must never move.</p>
     */
    public static boolean isStackReader(AnalysisResult analysis, String internalName) {
        return analysis != null && internalName != null
                && analysis.stackIntrospectiveClasses.contains(internalName);
    }

    // -----------------------------------------------------------------
    // Detection
    // -----------------------------------------------------------------

    private static boolean readsTheStack(MethodNode method) {
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            if (!(insn instanceof MethodInsnNode call)) continue;
            if (call.getOpcode() == Opcodes.INVOKESTATIC && STACK_WALKER.equals(call.owner)
                    && "getInstance".equals(call.name)) {
                return true;
            }
            if (call.getOpcode() != Opcodes.INVOKEVIRTUAL
                    && call.getOpcode() != Opcodes.INVOKEINTERFACE) {
                continue;
            }
            if (THROWABLE.equals(call.owner) && "getStackTrace".equals(call.name)
                    && "()[Ljava/lang/StackTraceElement;".equals(call.desc)) {
                return true;
            }
            if (THREAD.equals(call.owner) && "getStackTrace".equals(call.name)
                    && "()[Ljava/lang/StackTraceElement;".equals(call.desc)) {
                return true;
            }
            if (STACK_WALKER.equals(call.owner)
                    && ("getCallerClass".equals(call.name) || "walk".equals(call.name)
                            || "forEach".equals(call.name))) {
                return true;
            }
        }
        return false;
    }

    private static boolean callsAny(ClassNode owner, Set<String> targets) {
        for (MethodNode method : owner.methods) {
            if (method == null || method.instructions == null) continue;
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn instanceof MethodInsnNode call && targets.contains(call.owner)) {
                    return true;
                }
            }
        }
        return false;
    }
}
