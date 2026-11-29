package com.aegisj.analysis;

import com.aegisj.ingest.Workspace;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * ABI guards derived from how the application uses reflection.
 *
 * <p>Two distinct contracts are computed here, and both are consumed by the passes that
 * change member names or member order:</p>
 *
 * <ol>
 *   <li><strong>Reflected method names.</strong> {@code Class.getDeclaredMethod("foo", …)}
 *       and {@code Class.getMethod("foo", …)} resolve a method <em>by the spelling of its
 *       name in a string literal</em>. Renaming {@code foo} therefore turns a working call
 *       into a {@code NoSuchMethodException}. The scanner records the name together with the
 *       class it was resolved against, and {@code getMethod} additionally pins the name on
 *       every supertype, because it searches the hierarchy while
 *       {@code getDeclaredMethod} does not.</li>
 *
 *   <li><strong>Shape-sensitive classes.</strong> {@code getDeclaredFields()},
 *       {@code getDeclaredMethods()}, {@code getFields()}, {@code getMethods()},
 *       {@code getConstructors()}, {@code getDeclaredConstructors()},
 *       {@code getClasses()} and {@code getDeclaredClasses()} expose the <em>declared
 *       shape</em> of a class. Code that indexes the returned array, or that diffs it
 *       between builds, breaks when members are reordered or moved to a carrier class.
 *       The scanner marks the class whose literal is the receiver of such a call.</li>
 * </ol>
 *
 * <p>Both analyses are deliberately over-approximate: a false positive only keeps a name or
 * a member order that could have been changed, while a false negative produces an artifact
 * that throws at run time.</p>
 */
public final class AbiGuards {

    /** Key used when the class a reflective call resolves against cannot be determined. */
    public static final String UNKNOWN_OWNER = "*";

    private static final String CLASS = "java/lang/Class";
    private static final String GET_METHOD_DESC =
            "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;";

    /** How far back a literal may sit from the call it belongs to. */
    private static final int LOOKBACK = 64;

    private AbiGuards() {
    }

    /**
     * Fills {@link AnalysisResult#reflectedMethodNames} and
     * {@link AnalysisResult#shapeSensitiveClasses}.
     *
     * <p>Idempotent: the sets are cleared first, so the method can run again after a pass
     * has rewritten bytecode.</p>
     */
    public static void scan(Workspace ws, AnalysisResult result) {
        result.reflectedMethodNames.clear();
        result.shapeSensitiveClasses.clear();
        result.unknownShapeObservation = false;
        if (ws == null || result == null) {
            return;
        }
        for (ClassNode owner : ws.classes.values()) {
            scanClass(ws, result, owner);
        }
    }

    private static void scanClass(Workspace ws, AnalysisResult result, ClassNode owner) {
        for (MethodNode method : owner.methods) {
            Type lastClassLiteral = null;
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Type type
                        && type.getSort() == Type.OBJECT) {
                    lastClassLiteral = type;
                    continue;
                }
                if (!(insn instanceof MethodInsnNode call)) {
                    if (insn.getOpcode() >= 0) lastClassLiteral = null;
                    continue;
                }
                if (CLASS.equals(call.owner)) {
                    scanMethodLookup(ws, result, call, lastClassLiteral);
                    scanShapeObservation(result, call, lastClassLiteral);
                    // getName() is transparent: `Foo.class.getName().length()` must not
                    // discard the literal that follows the call chain.
                    if (!"getName".equals(call.name)) {
                        lastClassLiteral = null;
                    }
                } else if (call.getOpcode() >= 0) {
                    lastClassLiteral = null;
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // method-name pins
    // ------------------------------------------------------------------

    private static void scanMethodLookup(Workspace ws, AnalysisResult result,
                                         MethodInsnNode call, Type lastClassLiteral) {
        boolean declared = "getDeclaredMethod".equals(call.name);
        boolean inherited = "getMethod".equals(call.name);
        if ((!declared && !inherited) || call.getOpcode() != Opcodes.INVOKEVIRTUAL
                || !GET_METHOD_DESC.equals(call.desc)) {
            return;
        }
        String name = previousStringLiteral(call);
        if (name == null || name.isEmpty()) {
            return;
        }
        String owner = lastClassLiteral == null ? null : lastClassLiteral.getInternalName();
        if (owner == null) {
            pin(result, UNKNOWN_OWNER, name);
            return;
        }
        pin(result, owner, name);
        if (inherited) {
            // getMethod searches superclasses and superinterfaces, so the same spelling
            // must survive on every type above the receiver as well.
            for (String supertype : supertypes(ws, owner)) {
                pin(result, supertype, name);
            }
        }
    }

    private static void pin(AnalysisResult result, String owner, String name) {
        result.reflectedMethodNames
                .computeIfAbsent(owner, ignored -> new LinkedHashSet<>())
                .add(name);
    }

    /** Every in-JAR supertype of {@code internalName}, breadth first. */
    private static Set<String> supertypes(Workspace ws, String internalName) {
        Set<String> out = new LinkedHashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(internalName);
        while (!queue.isEmpty()) {
            ClassNode node = ws.classes.get(queue.poll());
            if (node == null) continue;
            if (node.superName != null && out.add(node.superName)) {
                queue.add(node.superName);
            }
            if (node.interfaces != null) {
                for (String iface : node.interfaces) {
                    if (out.add(iface)) queue.add(iface);
                }
            }
        }
        out.remove(internalName);
        return out;
    }

    // ------------------------------------------------------------------
    // shape-sensitive classes
    // ------------------------------------------------------------------

    private static void scanShapeObservation(AnalysisResult result, MethodInsnNode call,
                                             Type lastClassLiteral) {
        if (call.getOpcode() != Opcodes.INVOKEVIRTUAL || !observesDeclaredShape(call.name, call.desc)) {
            return;
        }
        if (lastClassLiteral == null) {
            // The receiver is not a class literal, so the target cannot be named. Refusing
            // to reorder *any* class is the only behaviour that cannot break it.
            result.unknownShapeObservation = true;
            return;
        }
        result.shapeSensitiveClasses.add(lastClassLiteral.getInternalName());
    }

    private static boolean observesDeclaredShape(String name, String desc) {
        return switch (name) {
            case "getFields", "getDeclaredFields" -> "()[Ljava/lang/reflect/Field;".equals(desc);
            case "getMethods", "getDeclaredMethods" -> "()[Ljava/lang/reflect/Method;".equals(desc);
            case "getConstructors", "getDeclaredConstructors" ->
                    "()[Ljava/lang/reflect/Constructor;".equals(desc);
            case "getClasses", "getDeclaredClasses" -> "()[Ljava/lang/Class;".equals(desc);
            case "getRecordComponents" -> "()[Ljava/lang/reflect/RecordComponent;".equals(desc);
            default -> false;
        };
    }

    // ------------------------------------------------------------------
    // literal look-back
    // ------------------------------------------------------------------

    /**
     * The string literal that is the argument of a reflective lookup.
     *
     * <p>The literal sits immediately before the call, after the receiver:
     * {@code Foo.class.getDeclaredMethod("bar", …)} compiles to
     * {@code LDC Foo.class; LDC "bar"; ICONST_0; ANEWARRAY Class; INVOKEVIRTUAL getDeclaredMethod}.
     * The scan therefore walks back over the array construction to the last string push.</p>
     */
    private static String previousStringLiteral(MethodInsnNode call) {
        int seen = 0;
        for (AbstractInsnNode scan = call.getPrevious(); scan != null && seen++ < LOOKBACK;
             scan = scan.getPrevious()) {
            if (scan instanceof LdcInsnNode ldc && ldc.cst instanceof String value) {
                return value;
            }
            // Stop at the previous call: an earlier, unrelated literal must not be picked up.
            if (scan instanceof MethodInsnNode) break;
        }
        return null;
    }

    /** True when {@code owner} declares a method named {@code name} that must keep its name. */
    public static boolean isMethodNamePinned(AnalysisResult result, String owner, String name) {
        if (result == null || name == null) return false;
        Set<String> global = result.reflectedMethodNames.get(UNKNOWN_OWNER);
        if (global != null && global.contains(name)) return true;
        Set<String> local = result.reflectedMethodNames.get(owner);
        return local != null && local.contains(name);
    }

    /** True when member order and member placement of {@code owner} must not change. */
    public static boolean isShapeSensitive(AnalysisResult result, String owner) {
        if (result == null) return false;
        return result.unknownShapeObservation
                || result.shapeSensitiveClasses.contains(owner);
    }
}
