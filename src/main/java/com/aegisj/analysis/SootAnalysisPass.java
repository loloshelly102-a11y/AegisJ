package com.aegisj.analysis;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.ingest.Workspace;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import soot.G;
import soot.MethodOrMethodContext;
import soot.PackManager;
import soot.Scene;
import soot.SootClass;
import soot.SootMethod;
import soot.jimple.toolkits.callgraph.Edge;
import soot.jimple.toolkits.callgraph.ReachableMethods;
import soot.options.Options;
import soot.util.queue.QueueReader;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

/**
 * ITEM B — the default whole-program analysis backend.
 *
 * <p>Soot loads the workspace classes from a temporary class directory and builds a
 * CHA call graph over the full JDK hierarchy. Every Soot edge whose caller and callee
 * belong to the workspace is translated into the {@link AnalysisResult} key format,
 * then reachability is propagated exactly as the legacy backend does. On top of Soot,
 * {@link ReflectiveDispatchResolver} runs interprocedural string-taint analysis to
 * resolve reflective/MethodHandle dispatch that neither CHA nor the legacy scanner
 * can see (assembled class names, indirect {@code Method.invoke}, etc.).</p>
 *
 * <p>The legacy {@link AnalysisPass} remains selectable with
 * {@code analysis.backend: LEGACY}; pass order is unchanged.</p>
 */
public final class SootAnalysisPass implements Pass {

    @Override
    public String id() {
        return "00-analysis";
    }

    @Override
    public String name() {
        return "Soot whole-program call graph + string-taint reflection analysis";
    }

    @Override
    public boolean enabled(Config config) {
        return config.analysis.backend == Config.AnalysisBackend.SOOT;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Workspace ws = ctx.workspace;
        AnalysisResult result = new AnalysisResult();
        ReflectionScanner.scan(ws, result, ctx.config);

        Path classDir = null;
        Path stubDir = null;
        try {
            G.reset(); // Soot singletons are global; make repeated runs independent.
            classDir = materialize(ws);
            stubDir = JdkStubClasspath.create();
            runSoot(ws, result, ctx, classDir, stubDir);
        } catch (IOException | RuntimeException e) {
            // Fail closed: a whole-program analysis that could not run must not silently
            // downgrade to the hand-written graph — use the legacy backend deliberately.
            throw new AegisException("Soot analysis failed (choose analysis.backend: LEGACY to bypass): "
                    + e, e);
        } finally {
            deleteRecursively(classDir);
            deleteRecursively(stubDir);
        }

        CallGraph graph = new CallGraph(ws, ctx.config, result);
        graph.propagateExisting();

        int reflectiveEdges = ReflectiveDispatchResolver.resolve(ws, result, ctx.config);
        graph.propagateAgain();

        ctx.analysis = result;
        ctx.metrics.increment("analysis.backend.soot");
        ctx.metrics.increment("analysis.classes", ws.classes.size());
        ctx.metrics.increment("analysis.reachableMethods", result.reachableMethods.size());
        ctx.metrics.increment("analysis.edges", result.callGraphEdges.size());
        ctx.metrics.increment("analysis.soot.reflectiveEdges", reflectiveEdges);
        ctx.metrics.increment("analysis.reflectionStrings", result.reflectionStrings.size());
        if (ctx.config.verbose) {
            System.out.printf("[aegisj] soot: %d classes, %d edges, %d reachable, %d reflective edges%n",
                    ws.classes.size(), result.callGraphEdges.size(),
                    result.reachableMethods.size(), reflectiveEdges);
        }
    }

    // ------------------------------------------------------------------
    // Soot scene setup
    // ------------------------------------------------------------------

    private static void runSoot(Workspace ws, AnalysisResult result, PassContext ctx,
                                Path classDir, Path stubDir) {
        Options options = Options.v();
        options.set_whole_program(true);
        options.set_output_format(Options.output_format_none);
        options.set_src_prec(Options.src_prec_class);
        options.set_allow_phantom_refs(true);
        options.set_process_dir(List.of(classDir.toString()));
        // Stub JDK hierarchy + workspace classes; Soot never reads the JDK 25 module image.
        options.set_soot_classpath(stubDir + java.io.File.pathSeparator + classDir);
        options.set_verbose(false);
        options.set_main_class(mainClass(ws, ctx.config));

        Scene scene = Scene.v();
        scene.loadNecessaryClasses();

        List<SootMethod> entryPoints = new ArrayList<>();
        SootMethod main = scene.getMainMethod();
        if (main != null) {
            entryPoints.add(main);
        } else {
            for (String name : ws.classes.keySet()) {
                SootClass sc = scene.tryLoadClass(name.replace('/', '.'), SootClass.BODIES);
                if (sc == null) continue;
                for (SootMethod m : sc.getMethods()) {
                    if ("main".equals(m.getName()) && m.getParameterCount() == 1) entryPoints.add(m);
                }
            }
        }
        if (!entryPoints.isEmpty()) scene.setEntryPoints(entryPoints);

        PackManager.v().getPack("wjpp").apply();
        PackManager.v().getPack("cg").apply();

        int sootEdges = 0;
        for (Iterator<Edge> it = scene.getCallGraph().iterator(); it.hasNext(); ) {
            Edge edge = it.next();
            if (edge.src() == null || edge.tgt() == null) continue;
            String caller = key(edge.src());
            String callee = key(edge.tgt());
            if (caller == null || callee == null) continue;
            result.addEdge(caller, callee);
            sootEdges++;
        }
        ReachableMethods reachable = scene.getReachableMethods();
        reachable.update();
        for (QueueReader<MethodOrMethodContext> reader = reachable.listener(); reader.hasNext(); ) {
            String key = key(reader.next().method());
            if (key != null) result.reachableMethods.add(key);
        }
        ctx.metrics.increment("analysis.soot.rawEdges", sootEdges);
    }

    /** Soot method key -> the AegisJ method key used by every later pass. */
    private static String key(SootMethod method) {
        if (method == null || method.getDeclaringClass() == null) return null;
        String owner = method.getDeclaringClass().getName().replace('.', '/');
        String bytecodeSignature = method.getBytecodeSignature();
        int paren = bytecodeSignature.indexOf('(');
        if (paren < 0) return null;
        String descriptor = bytecodeSignature.substring(paren);
        // Soot's bytecode signature is <owner: name(desc)>; drop the closing '>'.
        if (descriptor.endsWith(">")) descriptor = descriptor.substring(0, descriptor.length() - 1);
        return owner + "#" + method.getName() + descriptor;
    }

    private static String mainClass(Workspace ws, Config config) {
        if (config != null) {
            for (String entry : config.entryPoints) {
                int hash = entry.indexOf('#');
                String owner = (hash < 0 ? entry : entry.substring(0, hash)).trim();
                String name = owner.replace('.', '/');
                if (!name.isEmpty() && ws.classes.containsKey(name)) return name.replace('/', '.');
            }
        }
        for (ClassNode cn : ws.classes.values()) {
            for (MethodNode m : cn.methods) {
                if ("main".equals(m.name) && "([Ljava/lang/String;)V".equals(m.desc)
                        && (m.access & Opcodes.ACC_STATIC) != 0) {
                    return cn.name.replace('/', '.');
                }
            }
        }
        return ws.classes.keySet().iterator().next().replace('/', '.');
    }

    /** Writes the in-memory workspaces classes as real .class files for Soot to read. */
    private static Path materialize(Workspace ws) throws IOException {
        Path dir = Files.createTempDirectory("aegisj-soot-").toAbsolutePath().normalize();
        try {
            for (ClassNode node : ws.classes.values()) {
                if (node.name == null || node.name.isBlank() || node.name.startsWith("/")
                        || node.name.contains("\\")) {
                    throw new IOException("Invalid class internal name: " + node.name);
                }
                Path file = dir.resolve(node.name + ".class").normalize();
                if (!file.startsWith(dir)) {
                    throw new IOException("Class internal name escapes Soot workspace: " + node.name);
                }
                Files.createDirectories(file.getParent());
                ClassWriter writer = new ClassWriter(0);
                node.accept(writer);
                Files.write(file, writer.toByteArray());
            }
            return dir;
        } catch (IOException | RuntimeException e) {
            deleteRecursively(dir);
            throw e;
        }
    }

    private static void deleteRecursively(Path dir) {
        if (dir == null) return;
        try (var paths = Files.walk(dir)) {
            paths.sorted(java.util.Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // best-effort cleanup of a temp directory
                }
            });
        } catch (IOException ignored) {
            // best-effort cleanup of a temp directory
        }
    }
}
