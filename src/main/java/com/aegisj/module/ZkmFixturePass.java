package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.zkm.DesEmitter;
import com.aegisj.zkm.E3Emitter;
import com.aegisj.zkm.E4Emitter;
import com.aegisj.zkm.E5Emitter;
import com.aegisj.zkm.FixtureBootstrapEmitter;
import com.aegisj.zkm.LongKeyEmitter;
import com.aegisj.zkm.MemberIndyEmitter;
import com.aegisj.zkm.ZkmAsm;
import org.objectweb.asm.tree.ClassNode;

/**
 * Pass F-zkm-fixtures — adds real, executable ZKM-shaped classes to the workspace.
 *
 * <p>The classes are written through {@code Workspace.generatedClasses}, which JarWriter emits
 * as cleartext class files even when module I encrypts the rest of the archive. That preserves
 * the exact detector shapes in the output artifact. A real invokestatic is inserted into the
 * application's {@code main} so the fixture is reachable at runtime.</p>
 *
 * <p>The pass is chained from E (which is the last module before virtualization in the fixed
 * PassManager order) to keep its bytecode free of earlier control-flow rewrites.</p>
 */
public final class ZkmFixturePass implements Pass, org.objectweb.asm.Opcodes {

    private static final String MARKER = "zkm/fx/ZkmFixtureBootstrap";

    @Override
    public String id() {
        return "F-zkm-fixtures";
    }

    @Override
    public String name() {
        return "ZKM-27 real shape fixtures (member indy, DES, long key, E3/E4/E5)";
    }

    @Override
    public boolean enabled(Config config) {
        return config.controlFlow.emitZkmShapes;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        if (!enabled(ctx.config)) return;
        if (ctx.workspace.generatedClasses.containsKey(MARKER)) return; // idempotent

        long seed = ctx.config.seed;
        ClassNode memberIndy = MemberIndyEmitter.emit(seed);
        ClassNode des = DesEmitter.emit();
        ClassNode[] longKey = LongKeyEmitter.emit(seed);
        ClassNode e3 = E3Emitter.emit();
        ClassNode e4 = E4Emitter.emit();
        ClassNode e5 = E5Emitter.emit();
        ClassNode bridge = FixtureBootstrapEmitter.emit();

        emit(ctx, memberIndy);
        emit(ctx, des);
        for (ClassNode cn : longKey) emit(ctx, cn);
        emit(ctx, e3);
        emit(ctx, e4);
        emit(ctx, e5);
        emit(ctx, bridge);

        int wired = 0;
        for (ClassNode cn : ctx.workspace.classes.values()) {
            if (cn == null || cn.name == null) continue;
            if (FixtureBootstrapEmitter.wireMain(cn)) wired++;
        }
        ctx.metrics.increment("zkm.fixtureClasses", 9);
        ctx.metrics.increment("zkm.fixtureWiredMains", wired);
        if (ctx.config.verbose) {
            System.out.println("[aegisj] F-zkm-fixtures: emitted 9 real shape classes"
                    + " (wired " + wired + " main method(s))");
        }
    }

    private static void emit(PassContext ctx, ClassNode cn) {
        ctx.workspace.generatedClasses.put(cn.name, ZkmAsm.serialize(cn));
    }
}
