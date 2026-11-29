package com.aegisj.patchemit;

import com.aegisj.core.PassContext;
import com.aegisj.patches.PatchCatalog;
import com.aegisj.patches.VendorPatch;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Maps each emitted catalogue id to the emitter that produces its bytecode. */
public final class EmitterRegistry {

    private static final List<PatchEmitter> EMITTERS = List.of(
            new SkidEmitters(),
            new ZelixQprotectEmitters(),
            new UniversalEmitters(),
            new GeneralEmitters(),
            new ZkmEmitters(),
            new NewToolEmitters());

    private static final Map<String, PatchEmitter> BY_ID = buildIndex();

    private EmitterRegistry() {
    }

    private static Map<String, PatchEmitter> buildIndex() {
        Map<String, PatchEmitter> index = new LinkedHashMap<>();
        for (PatchEmitter emitter : EMITTERS) {
            for (String id : emitter.ids()) {
                PatchEmitter previous = index.putIfAbsent(id, emitter);
                if (previous != null) {
                    throw new IllegalStateException("Duplicate emitter for " + id + ": "
                            + previous.getClass().getSimpleName() + " and " + emitter.getClass().getSimpleName());
                }
            }
        }
        return Map.copyOf(index);
    }

    /** Ids with a registered emitter. */
    public static Set<String> implementedIds() {
        return BY_ID.keySet();
    }

    /** Emit one id; returns false when no emitter is registered. */
    public static boolean emit(String id, PassContext ctx) {
        PatchEmitter emitter = BY_ID.get(id);
        if (emitter == null) return false;
        emitter.emit(id, ctx);
        ctx.metrics.increment("patches.emitted.entries");
        return true;
    }

    /** Validates that the catalogue and the registry agree; called at pass start. */
    public static void verifyCoverage() {
        for (VendorPatch patch : PatchCatalog.ALL) {
            if (patch.emitted() && !BY_ID.containsKey(patch.id())) {
                throw new IllegalStateException("Catalogue marks " + patch.id()
                        + " emitted but no emitter is registered");
            }
            if (!patch.emitted() && !patch.blocked()) {
                throw new IllegalStateException("Catalogue entry " + patch.id()
                        + " is neither emitted nor blocked (silent no-op)");
            }
        }
        for (String id : BY_ID.keySet()) {
            boolean listed = PatchCatalog.ALL.stream().anyMatch(p -> p.emitted() && p.id().equals(id));
            if (!listed) throw new IllegalStateException("Emitter registered for non-emitted id " + id);
        }
    }
}
