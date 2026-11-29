package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.util.Injector;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.Random;

/**
 * P60 — keyed control-flow flattening.
 *
 * <p>Runs late, after every pass that rewrites bodies, so the blocks it moves are the blocks
 * the artifact really has. The heavy lifting is in {@link ControlFlowFlattener}; this pass
 * only decides which methods to offer it and reports what happened.</p>
 *
 * <p>Eligibility is deliberately conservative: only application classes (not the injected
 * runtime, not excluded classes, not decoys), only methods with a body, and never a method
 * whose declared shape or name is observed (P50/P58). Inside the flattener, a method is
 * skipped unless every block boundary has an empty operand stack, every local slot has one
 * verifier type, there is no exception handler and no {@code jsr}/{@code ret}.</p>
 */
public final class KeyedCffPass implements Pass {

    private static final String ID = "O-keyed-cff";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Keyed control-flow flattening";
    }

    @Override
    public boolean enabled(Config config) {
        return config.keyedCff.enabled;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        int flattened = 0;
        int skipped = 0;
        int limit = Math.max(1, cfg.keyedCff.maxMethods);

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            if (Injector.isRuntimeClass(cn.name)) continue;
            if (cfg.isClassExcluded(cn.name)) continue;
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0) continue;
            if (ctx.analysis != null
                    && com.aegisj.analysis.AbiGuards.isShapeSensitive(ctx.analysis, cn.name)) {
                continue;
            }
            for (MethodNode method : new ArrayList<>(cn.methods)) {
                if (flattened >= limit) break;
                if (method == null || method.instructions == null) continue;
                if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                if (cfg.isMemberExcluded(cn.name, method.name)) continue;
                Random rnd = ctx.random.forMember(ID, cn.name, method.name, method.desc);
                ControlFlowFlattener.Result result = ControlFlowFlattener.flatten(cn, method, rnd);
                if (result.outcome() == ControlFlowFlattener.Outcome.FLATTENED) {
                    flattened++;
                } else {
                    skipped++;
                    if (cfg.verbose && skipped <= 40) {
                        System.out.println("[aegisj] " + ID + " skip " + cn.name + "#"
                                + method.name + method.desc + ": " + result.reason());
                    }
                }
            }
        }

        ctx.metrics.increment("keyedCff.methods", flattened);
        ctx.metrics.increment("keyedCff.skipped", skipped);
        if (cfg.verbose) {
            System.out.println("[aegisj] " + ID + ": flattened " + flattened
                    + " method(s), skipped " + skipped);
        }
    }
}
