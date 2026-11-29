package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.ingest.Workspace;
import com.aegisj.util.Injector;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.List;

/**
 * P57 — hides the protector's own members from the application's reflective enumeration.
 *
 * <p>The protector adds real fields and methods to application classes: the opaque-predicate
 * state of {@code ObfuscationEnhancementPass}, the control-flow seeds of
 * {@code EControlFlowEngine}, the identity field of {@code AiHardeningPass}, the traps of
 * {@code DecompilerTrapPass} and the null-caller factory of {@code GIntegrityInjector}.
 * They are legitimate bytecode, but they are not part of the application's shape. Two
 * things go wrong when they leak:</p>
 *
 * <ul>
 *   <li>a framework that enumerates the declared fields of a class, or that serialises it
 *       by field reflection, trips over a member it does not understand;</li>
 *   <li>a deobfuscator only has to list the declared members and sort them by name prefix
 *       to find the protector's whole bookkeeping - which is exactly what the round-2
 *       attack did.</li>
 * </ul>
 *
 * <p>The fix has two halves. Every planted member carries the per-build name suffix that
 * {@code JarWriter.mapIdentifier} appends (derived from the protection seed), and every call
 * to one of the six member-enumerating {@code Class} methods is followed by a call to the
 * matching filter in {@code AegisTraps}. The filter returns the input array unchanged when
 * nothing is marked, so an application without injected members sees no difference at all.</p>
 *
 * <p>A name suffix rather than a runtime annotation: an annotation attribute names the
 * protector in every class that carries it, while a seed-derived suffix is indistinguishable
 * from an ordinary renamed member and differs between builds.</p>
 *
 * <p>Only <em>enumeration</em> is filtered. A direct {@code getDeclaredField("x")} of a
 * planted name is not rewritten: the name is not known to the application in the first
 * place, and rewriting it would be dead code.</p>
 */
public final class ReflectionMemberFilter implements com.aegisj.core.Pass {

    private static final String ID = "P-member-filter";
    private static final String TRAILS = "com/aegisj/rt/AegisTraps";

    private ReflectionMemberFilter() {
    }

    /** Public no-arg constructor so the pass manager can instantiate it. */
    public static ReflectionMemberFilter create() {
        return new ReflectionMemberFilter();
    }

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Reflective member filter (hides the protector's members)";
    }

    @Override
    public boolean enabled(Config config) {
        return true;
    }

    @Override
    public void apply(com.aegisj.core.PassContext ctx) throws AegisException {
        int rewritten = apply(ctx.workspace, ctx.config);
        ctx.metrics.increment("memberFilter.sites", rewritten);
        if (rewritten > 0 && ctx.config.verbose) {
            System.out.println("[aegisj] " + ID + ": filtered " + rewritten
                    + " reflective member enumeration(s)");
        }
    }

    /** One enumerating accessor and the filter that cleans up its result. */
    private record Accessor(String name, String descriptor, String filter) {
    }

    private static final List<Accessor> ACCESSORS = List.of(
            new Accessor("getDeclaredFields", "()[Ljava/lang/reflect/Field;", "filterFields"),
            new Accessor("getFields", "()[Ljava/lang/reflect/Field;", "filterFields"),
            new Accessor("getDeclaredMethods", "()[Ljava/lang/reflect/Method;", "filterMethods"),
            new Accessor("getMethods", "()[Ljava/lang/reflect/Method;", "filterMethods"),
            new Accessor("getDeclaredConstructors", "()[Ljava/lang/reflect/Constructor;",
                    "filterConstructors"),
            new Accessor("getConstructors", "()[Ljava/lang/reflect/Constructor;",
                    "filterConstructors"));

    /**
     * Marks the planted members and rewrites the enumerating call sites.
     *
     * @param ws     the final workspace
     * @param config the build configuration
     * @return the number of rewritten enumeration call sites
     */
    public static int apply(Workspace ws, Config config) throws AegisException {        if (ws == null) return 0;
        Injector.ensureRuntime(ws, config.seed, config.cryptographicSeed(),
                config.constants.hideBuildSeed);
        return rewriteEnumerations(ws);
    }

    // -----------------------------------------------------------------
    // Rewrite the enumerating call sites
    // -----------------------------------------------------------------

    /** Inserts the matching filter directly behind every member enumeration. */
    private static int rewriteEnumerations(Workspace ws) {
        int rewritten = 0;
        for (ClassNode cn : ws.classes.values()) {
            if (cn == null || cn.methods == null) continue;
            if (Injector.isRuntimeClass(cn.name)) continue;
            for (MethodNode method : cn.methods) {
                if (method == null || method.instructions == null) continue;
                for (AbstractInsnNode insn : method.instructions.toArray()) {
                    if (!(insn instanceof MethodInsnNode call)) continue;
                    if (call.getOpcode() != Opcodes.INVOKEVIRTUAL) continue;
                    if (!"java/lang/Class".equals(call.owner)) continue;
                    Accessor accessor = find(call);
                    if (accessor == null) continue;
                    if (alreadyFiltered(call, accessor)) continue;
                    method.instructions.insert(call, new MethodInsnNode(Opcodes.INVOKESTATIC,
                            TRAILS, accessor.filter(), filterDescriptor(accessor), false));
                    rewritten++;
                }
            }
        }
        return rewritten;
    }

    private static Accessor find(MethodInsnNode call) {
        for (Accessor accessor : ACCESSORS) {
            if (accessor.name().equals(call.name) && accessor.descriptor().equals(call.desc)) {
                return accessor;
            }
        }
        return null;
    }

    /**
     * The descriptor of the filter: it takes the array the accessor returns and returns a
     * filtered array of the same type.
     */
    private static String filterDescriptor(Accessor accessor) {
        String type = accessor.descriptor().substring(accessor.descriptor().indexOf(')') + 1);
        return "(" + type + ")" + type;
    }

    /** True when the very next instruction is already the matching filter call. */
    private static boolean alreadyFiltered(MethodInsnNode call, Accessor accessor) {
        AbstractInsnNode next = call.getNext();
        while (next != null && next.getOpcode() < 0) next = next.getNext();
        return next instanceof MethodInsnNode filter
                && filter.getOpcode() == Opcodes.INVOKESTATIC
                && TRAILS.equals(filter.owner)
                && accessor.filter().equals(filter.name);
    }
}
