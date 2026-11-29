package com.aegisj.analysis;

import com.aegisj.core.Config;
import com.aegisj.ingest.Workspace;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Builds a conservative whole-program call graph and computes the set of reachable
 * methods. Reflection/serialization/annotation roots are deliberately over-approximated:
 * it is far safer to keep an unused method than to delete one reached dynamically.
 */
public final class CallGraph {

    private static final String MAIN_DESC = "([Ljava/lang/String;)V";

    private final Workspace ws;
    private final Config config;
    private final AnalysisResult result;
    private final Deque<String> worklist = new ArrayDeque<>();

    /** Creates a graph with a fresh result; callers may populate it via {@link #result()}. */
    public CallGraph(Workspace ws, Config config) {
        this(ws, config, new AnalysisResult());
    }

    /** Constructor that reuses a result already filled by {@link ReflectionScanner}. */
    public CallGraph(Workspace ws, Config config, AnalysisResult result) {
        this.ws = ws;
        this.config = config;
        this.result = result == null ? new AnalysisResult() : result;
    }

    public AnalysisResult result() {
        return result;
    }

    /** Live view of the reachable method-key set. */
    public Set<String> reachable() {
        return result.reachableMethods;
    }

    /** (Re)builds edges, seeds roots and runs worklist reachability. */
    public void build() {
        result.callGraphEdges.clear();
        result.callers.clear();
        result.reachableMethods.clear();
        result.reachableClasses.clear();
        worklist.clear();

        buildEdges();
        seedRoots();
        propagate();
    }

    /**
     * Seeds roots and propagates over edges that a whole-program backend has already
     * installed in the result. Unlike {@link #build()} this never rebuilds the graph
     * from the hand-written ASM scan, so Soot CHA and taint-resolved edges survive.
     */
    public void propagateExisting() {
        seedRoots();
        propagate();
    }

    /** Re-runs worklist propagation after extra edges (e.g. reflective targets) were added. */
    public void propagateAgain() {
        worklist.addAll(result.reachableMethods);
        propagate();
    }

    private void buildEdges() {
        for (ClassNode owner : ws.classes.values()) {
            for (MethodNode method : owner.methods) {
                String caller = key(owner.name, method.name, method.desc);
                for (AbstractInsnNode insn : method.instructions) {
                    if (insn instanceof MethodInsnNode call) {
                        addEdge(caller, key(call.owner, call.name, call.desc));
                    } else if (insn instanceof InvokeDynamicInsnNode indy && indy.bsm != null) {
                        // Attribute the call to the bootstrap method's declaring class.
                        addEdge(caller, key(indy.bsm.getOwner(), indy.bsm.getName(), indy.bsm.getDesc()));
                    }
                }
            }
        }
    }

    private void addEdge(String caller, String callee) {
        result.callGraphEdges.computeIfAbsent(caller, k -> new LinkedHashSet<>()).add(callee);
        result.callers.computeIfAbsent(callee, k -> new LinkedHashSet<>()).add(caller);
    }

    private void seedRoots() {
        // 1. Conventional entry points: main(String[]), static initializers, *Test/*Main.
        //    These seed REACHABILITY only. The owning class keeps its original name only
        //    when something resolves it by name at run time (see markClass).
        for (ClassNode owner : ws.classes.values()) {
            boolean namedEntry = owner.name.endsWith("Test") || owner.name.endsWith("Main");
            for (MethodNode method : owner.methods) {
                boolean isMain = "main".equals(method.name) && MAIN_DESC.equals(method.desc);
                if (isMain || "<clinit>".equals(method.name) || namedEntry) {
                    markRoot(key(owner.name, method.name, method.desc));
                }
            }
        }

        // 2. Explicit entry points in "owner#name" form (dots accepted for the owner).
        if (config != null) {
            for (String entryPoint : config.entryPoints) {
                int hash = entryPoint.indexOf('#');
                if (hash <= 0 || hash == entryPoint.length() - 1) {
                    continue;
                }
                String ownerName = entryPoint.substring(0, hash).replace('.', '/');
                String methodName = entryPoint.substring(hash + 1).trim();
                ClassNode owner = ws.classes.get(ownerName);
                if (owner == null) {
                    markRoot(ownerName + "#" + methodName);
                    continue;
                }
                boolean found = false;
                for (MethodNode method : owner.methods) {
                    if (method.name.equals(methodName)) {
                        markRoot(key(ownerName, method.name, method.desc));
                        found = true;
                    }
                }
                if (!found) {
                    markRoot(ownerName + "#" + methodName);
                }
            }
        }

        // 3. Reflection-named targets: whole classes or bare method names.
        for (String reflected : result.reflectionStrings) {
            String internalName = normalize(reflected);
            ClassNode target = internalName == null ? null : ws.classes.get(internalName);
            if (target != null) {
                markClass(target);
                continue;
            }
            for (ClassNode owner : ws.classes.values()) {
                for (MethodNode method : owner.methods) {
                    if (method.name.equals(reflected)) {
                        markRoot(key(owner.name, method.name, method.desc));
                    }
                }
            }
            if (internalName != null) {
                result.entryClasses.add(internalName);
            }
        }

        // 4. Conservative roots discovered by the reflection scanner.
        for (String name : result.serializableClasses) {
            markClass(name);
        }
        for (String name : result.annotatedClasses) {
            markClass(name);
        }
        for (String name : result.dynamicProxies) {
            markClass(name);
        }
        // P58: a stack-introspective class observes its own binary name in every frame, and
        // its direct callers observe theirs through it.
        for (String name : result.stackIntrospectiveClasses) {
            markClass(name);
        }
        for (String name : result.stackIntrospectiveCallers) {
            markClass(name);
        }
        for (String name : new ArrayList<>(result.entryClasses)) {
            markClass(name);
        }
        // 5. Configured exclusions must never be pruned either.
        if (config != null) {
            for (String excluded : config.excludedClasses) {
                markClass(normalize(excluded));
            }
        }
    }

    private void propagate() {
        while (!worklist.isEmpty()) {
            String caller = worklist.poll();
            Set<String> callees = result.callGraphEdges.get(caller);
            if (callees == null) {
                continue;
            }
            for (String callee : callees) {
                if (markReachable(callee)) {
                    worklist.add(callee);
                }
            }
        }
    }

    private void markClass(String internalName) {
        if (internalName != null) {
            markClass(ws.classes.get(internalName));
        }
    }

    /**
     * Marks a whole class as a root.
     *
     * <p>Unlike {@link #markRoot(String)} this pins the <em>class name</em>: the class is
     * added to {@code entryClasses}, which freezes the name against renaming. Only classes
     * that are resolved by name at run time may use this path - reflective targets,
     * serializable classes, framework-annotated classes, dynamic proxies and configured
     * exclusions.</p>
     */
    private void markClass(ClassNode owner) {
        if (owner == null) {
            return;
        }
        result.entryClasses.add(owner.name);
        result.reachableClasses.add(owner.name);
        for (MethodNode method : owner.methods) {
            markRoot(key(owner.name, method.name, method.desc));
        }
    }

    /**
     * Marks a single method as a root.
     *
     * <p>The method becomes reachable, but the owning class is <em>not</em> frozen: a static
     * initializer or a {@code main} method must not keep the original class name alive.
     * The class only joins {@code reachableClasses}, which is the reachability view used by
     * the trimmer.</p>
     */
    private void markRoot(String methodKey) {
        if (markReachable(methodKey)) {
            worklist.add(methodKey);
        }
    }

    /** Records a method as reachable and returns true when it was new. */
    private boolean markReachable(String methodKey) {
        boolean added = result.reachableMethods.add(methodKey);
        int hash = methodKey.indexOf('#');
        if (hash > 0) {
            result.reachableClasses.add(methodKey.substring(0, hash));
        }
        return added;
    }

    private static String key(String owner, String name, String desc) {
        return owner + "#" + name + desc;
    }

    /** Converts a reflective string constant into a plausible JVM internal name. */
    private static String normalize(String raw) {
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
