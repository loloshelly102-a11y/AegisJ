package com.aegisj.analysis;

import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;

/**
 * Pipeline stage {@code 00-analysis}: discovers reflective/framework boundaries,
 * builds the call graph, and publishes the result for every later pass.
 */
public final class AnalysisPass implements Pass {

    @Override
    public String id() {
        return "00-analysis";
    }

    @Override
    public String name() {
        return "Call graph / reflection analysis";
    }

    /** Analysis is mandatory for safe trimming/renaming, so it always runs. */
    @Override
    public boolean enabled(Config config) {
        return true;
    }

    @Override
    public void apply(PassContext ctx) {
        // The graph owns a fresh result; the scanner fills the reflection/annotation
        // sets in it before reachability is computed from those very roots.
        CallGraph graph = new CallGraph(ctx.workspace, ctx.config);
        ReflectionScanner.scan(ctx.workspace, graph.result(), ctx.config);
        graph.build();

        ctx.analysis = graph.result();
        ctx.metrics.increment("analysis.backend.legacy");
        ctx.metrics.increment("analysis.classes", ctx.workspace.classes.size());
        ctx.metrics.increment("analysis.reachableMethods", ctx.analysis.reachableMethods.size());
        ctx.metrics.increment("analysis.edges", ctx.analysis.callGraphEdges.size());
        ctx.metrics.increment("analysis.reflectionStrings", ctx.analysis.reflectionStrings.size());
    }
}
