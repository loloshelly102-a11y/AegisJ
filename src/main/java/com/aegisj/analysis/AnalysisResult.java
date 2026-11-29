package com.aegisj.analysis;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Immutable-by-convention data holder produced by the analysis pass.
 *
 * <p>Method keys use the form {@code owner.internal.Name#name(desc)}, e.g.
 * {@code com/acme/Foo#main([Ljava/lang/String;)V}. Class names are JVM internal
 * names (slash separated).</p>
 */
public final class AnalysisResult {

    /** Methods proven reachable from the configured roots, as method keys. */
    public final Set<String> reachableMethods = new LinkedHashSet<>();

    /** Raw string constants and reflective names discovered in bytecode. */
    public final Set<String> reflectionStrings = new LinkedHashSet<>();

    /**
     * Root classes: reflection targets, framework/injected classes and configured exclusions.
     *
     * <p>A class belongs here only when its <em>name</em> must survive obfuscation - because
     * something resolves it by name at run time. A class that merely happens to own a
     * {@code main} method or a static initializer does <strong>not</strong> belong here: such
     * a class is renamed like every other application class, and only the entry point it
     * declares is kept reachable.</p>
     */
    public final Set<String> entryClasses = new LinkedHashSet<>();

    /**
     * Classes that own at least one reachable method.
     *
     * <p>This is the reachability view of the program: a class whose static initializer or
     * entry method is reachable is listed here even when its name is obfuscated. The trimmer
     * uses it to decide that a class must not be pruned.</p>
     */
    public final Set<String> reachableClasses = new LinkedHashSet<>();

    /** Classes that implement Serializable/Externalizable or use object streams. */
    public final Set<String> serializableClasses = new LinkedHashSet<>();

    /** Classes carrying framework/Spring-like annotations. */
    public final Set<String> annotatedClasses = new LinkedHashSet<>();

    /** Classes that reference {@code java.lang.reflect.Proxy}. */
    public final Set<String> dynamicProxies = new LinkedHashSet<>();

    /**
     * Method names that must survive obfuscation because the application resolves them by
     * string, keyed by the internal name of the class they are resolved against.
     *
     * <p>The key {@link AbiGuards#UNKNOWN_OWNER} means "the receiver could not be
     * determined", so the name is pinned for every class.</p>
     */
    public final Map<String, Set<String>> reflectedMethodNames = new LinkedHashMap<>();

    /**
     * Classes whose declared shape is observed through reflection
     * ({@code getDeclaredFields}, {@code getDeclaredMethods}, …).
     *
     * <p>Their member order and member placement must not change: code that indexes the
     * returned arrays, or that compares them between builds, is sensitive to both.</p>
     */
    public final Set<String> shapeSensitiveClasses = new LinkedHashSet<>();

    /**
     * True when a declared-shape observation exists whose receiver is not a class literal.
     *
     * <p>In that case the target class cannot be named, so member reordering is disabled
     * for the whole build. Correctness wins over the cosmetic property.</p>
     */
    public boolean unknownShapeObservation;

    /**
     * Service types declared by the application in {@code META-INF/services/**}.
     *
     * <p>The declaration file is named after the binary name of the service type, so the
     * file name has to follow the class when the class is renamed.</p>
     */
    public final Set<String> serviceInterfaces = new LinkedHashSet<>();

    /**
     * Provider implementations listed in a {@code META-INF/services/**} declaration.
     *
     * <p>A provider is instantiated reflectively by {@code ServiceLoader}, so it must stay
     * public and keep a public no-argument constructor.</p>
     */
    public final Set<String> serviceProviders = new LinkedHashSet<>();

    /**
     * Classes that read their own call stack ({@code StackWalker}, {@code Throwable.getStackTrace}).
     *
     * <p>Their names and their method placement are observable: a rename changes the name in
     * every frame, and moving a method to another class moves its frame with it. The call
     * graph freezes these classes and the extraction pass leaves them alone.</p>
     */
    public final Set<String> stackIntrospectiveClasses = new LinkedHashSet<>();

    /**
     * Classes that call a stack reader directly.
     *
     * <p>Their <em>name</em> is what the reader observes, so they are frozen too, but they
     * may still be moved as a whole.</p>
     */
    public final Set<String> stackIntrospectiveCallers = new LinkedHashSet<>();

    /** Forward edges: caller method key -> set of callee method keys. */
    public final Map<String, Set<String>> callGraphEdges = new LinkedHashMap<>();

    /** Reverse edges: callee method key -> set of caller method keys. */
    public final Map<String, Set<String>> callers = new LinkedHashMap<>();

    public AnalysisResult() {
    }

    /** Records a directed call and keeps the reverse index in sync. */
    public void addEdge(String caller, String callee) {
        callGraphEdges.computeIfAbsent(caller, key -> new LinkedHashSet<>()).add(callee);
        callers.computeIfAbsent(callee, key -> new LinkedHashSet<>()).add(caller);
    }

    /** Compact, deterministic human-readable summary for logging. */
    public String summary() {
        return "AnalysisResult{"
                + "classes=" + entryClasses.size()
                + ", reachableClasses=" + reachableClasses.size()
                + ", reachableMethods=" + reachableMethods.size()
                + ", edges=" + callGraphEdges.size()
                + ", reflectionStrings=" + reflectionStrings.size()
                + ", serializableClasses=" + serializableClasses.size()
                + ", annotatedClasses=" + annotatedClasses.size()
                + ", dynamicProxies=" + dynamicProxies.size()
                + '}';
    }
}
