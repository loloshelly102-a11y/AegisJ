package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.patches.PatchCatalog;
import com.aegisj.patches.PatchSettings;
import com.aegisj.patches.VendorPatch;
import com.aegisj.patchemit.EmitterRegistry;

/**
 * Materializes every emitted {@link VendorPatch} as real bytecode in the workspace.
 *
 * <p>Shapes are added AFTER the normal pipeline so their exact detection-signatures survive
 * renaming, constant folding and peephole cleanup. Emitted classes are inert decoys: they are
 * never loaded by the protected application, only parsed by adversary deobfuscators.</p>
 */
public final class PatchEmitterPass implements Pass {

    @Override
    public String id() {
        return "P-emitted";
    }

    @Override
    public String name() {
        return "Adversarial Patch Emitters";
    }

    @Override
    public boolean enabled(Config config) {
        return PatchSettings.isEnabled(config);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        EmitterRegistry.verifyCoverage();
        for (VendorPatch patch : PatchCatalog.ALL) {
            if (!patch.emitted()) continue;
            if (!EmitterRegistry.emit(patch.id(), ctx)) {
                throw new AegisException("Emitter missing for catalogue entry " + patch.id());
            }
        }
        int emitted = (int) PatchCatalog.emittedCount();
        int blocked = (int) PatchCatalog.blockedCount();
        ctx.metrics.increment("patches.emitted.total", emitted);
        ctx.metrics.increment("patches.blocked.total", blocked);
        if (ctx.config.verbose) {
            System.out.printf("[aegisj] emitted %d adversarial patch shapes (%d documented blockers)%n",
                    emitted, blocked);
        }
    }
}
