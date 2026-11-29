package com.aegisj.core;

import com.aegisj.analysis.AnalysisPass;
import com.aegisj.analysis.SootAnalysisPass;
import com.aegisj.annotations.AnnotationPass;
import com.aegisj.codegen.RuntimeHelperGenerator;
import com.aegisj.module.*;

import java.util.ArrayList;
import java.util.List;

/**
 * Ordered pipeline exactly as specified in plan.md sections 2.2 and 2.5:
 *
 * <pre>
 *  Trimmer -> Renamer -> Constant Encryptor -> Reflection/Hide-Access
 *  -> Control-Flow Engine -> Virtualizer -> Integrity/Anti-Tamper
 *  -> Bait/Decoy -> Structure Layout -> (Packager) -> Verify
 * </pre>
 *
 * <p>Renaming runs before encryption so decryptor signatures are themselves renamed;
 * encryption runs before CFO so decryptor logic is flow-obfuscated; integrity is injected
 * late; decoys before packaging; the structure-layout scrubber runs after every pass that
 * adds or rewrites members so the layout it produces is the layout the artifact really has;
 * verification last. ITEM B only swaps the analysis implementation at slot 0 based on
 * {@code config.analysis.backend}; no other pass order changes.</p>
 *
 * <p>The decompiler-trap and method-extraction passes run directly behind the virtualizer:
 * the trap pass needs the shared bootstrap that module D already created, and the
 * extraction pass moves whole method bodies around, so both have to run before the
 * integrity injector stamps its sites into the final method bodies.</p>
 */
public final class PassManager {
    private final List<Pass> pipeline;
    private final SootAnalysisPass sootAnalysis = new SootAnalysisPass();

    public PassManager() {
        pipeline = List.of(
                new AnalysisPass(),
                new AnnotationPass(),
                new BTrimmer(),
                new ARenamer(),
                new J2cPass(),
                new LocalSlotSplittingPass(),
                // P60 runs directly behind the renamer: the flattening guard requires an
                // empty operand stack at every block boundary and no exception handler, and
                // the exception-region emitters of module E add handlers to every method.
                new KeyedCffPass(),
                new CConstantEncryptor(),
                // P71 runs immediately behind C so it sees (and re-encrypts) the encrypted
                // form of annotated field constants, and before the integrity injector so
                // the seal is computed over the final initialisers.
                new ConstantFieldStripper(),
                new StatefulDecoderPass(),
                new DReflectionRewriter(),
                // C2: decompiler time-wasters. Placed before the control-flow engine so the
                // size gate sees the *original* method shape: a three-instruction leaf must
                // not receive a backward branch, and the engine inflates every body heavily.
                new TimeWasterPass(),
                new EControlFlowEngine(),
                new FVirtualizer(),
                new DecompilerTrapPass(),
                new MethodExtractionPass(),
                // P70: the wrappers are ordinary methods, so they must exist before key
                // dispatch decides which descriptors may change. Extraction has already
                // moved bodies, so the pass does not spend sites in code that will vanish.
                new AccessIndirectionPass(),
                new KeyDispatchPass(),
                // P57 has to run before the integrity injector: it mutates the application
                // classes, and the seal is computed over their final bytes.
                ReflectionMemberFilter.create(),
                new ParameterPackingPass(),
                new RuntimeStringScrubPass(),
                new GIntegrityInjector(),
                new HBaitDecoyGenerator(),
                // H2: the decoy call graph runs behind H so the bait it references exists,
                // behind the key-dispatch pass so its extra members are not treated as call
                // sites, and before the structure scrubber so the final names are analysed.
                new DecoyCallGraphPass(),
                new NewToolPatchPass(),
                new StructureLayoutPass(),
                // G2: plant the round-5 tamper guards (canary, loader attestation, index
                // configuration). The indices themselves are written after the archive exists.
                new TamperSealPass(),
                new IPackager()
        );
    }

    public List<Pass> passes() {
        return new ArrayList<>(pipeline);
    }

    public void run(PassContext ctx) throws AegisException {
        // Byte Buddy generates a self-contained helper class for every build; JarWriter
        // injects the bytes into the output JAR. This is build-time codegen only.
        RuntimeHelperGenerator.install(ctx);

        Pass analysis = ctx.config.analysis.backend == Config.AnalysisBackend.SOOT
                ? sootAnalysis : pipeline.get(0);
        runPass(analysis, ctx);
        for (int i = 1; i < pipeline.size(); i++) {
            runPass(pipeline.get(i), ctx);
        }
    }

    private static void runPass(Pass pass, PassContext ctx) throws AegisException {
        if (!pass.enabled(ctx.config)) {
            if (ctx.config.verbose) System.out.printf("[aegisj] skip %-22s (%s)%n", pass.id(), pass.name());
            return;
        }
        long t0 = System.nanoTime();
        if (ctx.config.verbose) System.out.printf("[aegisj] run  %-22s (%s)%n", pass.id(), pass.name());
        pass.apply(ctx);
        long ms = (System.nanoTime() - t0) / 1_000_000;
        ctx.metrics.increment("pass." + pass.id() + ".ms", ms);
        ctx.metrics.increment("passes.executed");
    }
}
