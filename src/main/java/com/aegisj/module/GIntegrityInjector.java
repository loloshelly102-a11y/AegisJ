package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.util.Injector;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Module G — integrity / anti-tamper injector (plan.md 2.3/G and 3.1 C18).
 *
 * <p>Phase 1 ({@link #apply(PassContext)}) plants <em>placeholder</em> string constants in
 * every non-runtime class' {@code <clinit>}. Each placeholder is a marker of the form
 * {@code @@AEGISJ_HASH@@<internalName>} (plus, in multi-hash mode, a
 * {@code @@AEGISJ_NAMEHASH@@<internalName>} marker). Placeholders are used instead of real
 * digests because the bytes to hash do not exist until <em>all</em> later passes — notably
 * module H, which adds decoy classes — have finished.</p>
 *
 * <p>Phase 2 ({@link #seal(Workspace)}) is invoked by module I (or the driver) after the
 * whole pipeline. It serializes every final class with {@link JarWriter#serialize(ClassNode)},
 * computes the SHA-256 digest, and rewrites the placeholder constants in place. Re-running
 * {@code seal} is a no-op once the markers are gone, which makes it idempotent.</p>
 *
 * <p><strong>Known limitation of the marker scheme:</strong> replacing a placeholder changes
 * the class bytes, so a strict {@code AegisIntegrity.verifyAll()} over the final bytes could
 * observe a digest different from the one registered. In packaged builds the classes are
 * moved to {@code aegisj-payload/} and AegisClassLoader re-registers them with a skip token,
 * so the runtime verifier does not compare those bytes; unpackaged builds should treat the
 * registered value as an install-time watermark rather than a self-hash. This is a property
 * of the required two-phase design, not an implementation defect.</p>
 */
public final class GIntegrityInjector implements Pass {

    /** Prefix of the build-time placeholder that is replaced with a class-byte SHA-256. */
    public static final String HASH_MARKER = "@@AEGISJ_HASH@@";
    /** Prefix of the placeholder replaced with the SHA-256 of the class name itself. */
    public static final String NAME_HASH_MARKER = "@@AEGISJ_NAMEHASH@@";

    private static final String RT = "com/aegisj/rt/";
    private static final String INTEGRITY = RT + "AegisIntegrity";
    private static final String RUNTIME = RT + "AegisRuntime";
    private static final long POISON_LONG = 0x0BADF00DDEADBEEFL;

    @Override
    public String id() {
        return "G-integrity";
    }

    @Override
    public String name() {
        return "Integrity / Anti-Tamper Injector";
    }

    @Override
    public boolean enabled(Config config) {
        return com.aegisj.core.ProtectionPolicy.passEnabled(
                config, com.aegisj.core.ProtectionPolicy.Facet.INTEGRITY);
    }

    // -----------------------------------------------------------------
    // Phase 1 — plant markers and guards
    // -----------------------------------------------------------------

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        Workspace ws = ctx.workspace;

        // Keep build markers deterministic while initializing the independent crypto root.
        Injector.ensureRuntime(ws, cfg.seed, cfg.cryptographicSeed(),
                cfg.constants.hideBuildSeed);

        List<ClassNode> targets = new ArrayList<>();
        int ordinal = 0;
        String sharedRoot = orderRoot(cfg);
        for (ClassNode cn : new ArrayList<>(ws.classes.values())) {
            if (isRuntime(cn)) {
                continue; // the bootstrap runtime must stay cleartext and self-contained
            }
            if (!ctx.allowsProtection(cn.name,
                    com.aegisj.core.ProtectionPolicy.Facet.INTEGRITY)) {
                continue;   // P72: this package keeps its original <clinit>
            }
            targets.add(cn);
            MethodNode clinit = ensureClinit(cn);

            // HARDENING 2: plant a load-order attestation guard. Ordinals follow the
            // deterministic workspace order; the token commits owner + ordinal to the root.
            if (cfg.integrity.nullCallerGuard) {
                insertOrder(clinit, cn.name, ordinal, orderToken(sharedRoot, "G", ordinal, cn.name));
                ctx.metrics.increment("integrity.order.guards");
            }
            ordinal++;

            // register(internalName, "<placeholder>") — sealed in phase 2. Guarded so a
            // repeated apply() cannot plant the same marker twice.
            String hashMarker = HASH_MARKER + cn.name;
            if (!hasLdcString(clinit, hashMarker)) {
                insertRegister(clinit, cn.name, hashMarker);
                ctx.metrics.increment("integrity.registered");
            }

            if (cfg.integrity.multiHashRegistry) {
                String nameMarker = NAME_HASH_MARKER + cn.name;
                if (!hasLdcString(clinit, nameMarker)) {
                    // Distinct registry key: the byte digest above already occupies cn.name.
                    insertRegister(clinit, cn.name + "#name", nameMarker);
                    ctx.metrics.increment("integrity.registered");
                }
            }
        }

        if (targets.isEmpty()) {
            return;
        }

        // Startup guards go in main() when present, otherwise into the first <clinit>.
        MethodNode startup = findMain(targets);
        if (startup == null) {
            startup = ensureClinit(targets.get(0));
        }

        if (!hasInvoke(startup, RUNTIME, "markStarted", "()V")) {
            InsnList startupInsns = new InsnList();
            if (cfg.integrity.agentDebugDetection) {
                // if (!AegisRuntime.realJvm()) AegisIntegrity.respond("env");
                LabelNode realJvm = new LabelNode();
                startupInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME, "realJvm", "()Z", false));
                startupInsns.add(new JumpInsnNode(Opcodes.IFNE, realJvm));
                startupInsns.add(new LdcInsnNode("env"));
                startupInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "respond",
                        "(Ljava/lang/String;)V", false));
                startupInsns.add(realJvm);
                ctx.metrics.increment("integrity.guards");
            }
            if (cfg.integrity.rawByteChecksums) {
                // HARDENING 4: record the strict three-layer attestation once startup is live.
                startupInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY,
                        "attestCrossLayerFromCodeSource", "()Ljava/lang/String;", false));
                startupInsns.add(new InsnNode(Opcodes.POP));
                ctx.metrics.increment("integrity.guards");
            }
            startupInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "startWatchdog", "()V", false));
            startupInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME, "markStarted", "()V", false));
            startupInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "watchdog", "()V", false));
            startup.instructions.insert(startupInsns);
            ctx.metrics.increment("integrity.guards", 3);
        }

        // Response policy must be installed before any tamper response can fire, so it leads
        // the very first <clinit> (which is where the first register call also lives).
        if (cfg.integrity.responsePolicy != null) {
            MethodNode firstClinit = ensureClinit(targets.get(0));
            if (!hasInvoke(firstClinit, INTEGRITY, "setPolicy", "(I)V")) {
                InsnList policyInsns = new InsnList();
                policyInsns.add(new LdcInsnNode(Integer.valueOf(policyInt(cfg.integrity.responsePolicy))));
                policyInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "setPolicy", "(I)V", false));
                firstClinit.instructions.insert(policyInsns);
                ctx.metrics.increment("integrity.guards");
            }
        }

        if (cfg.integrity.nullCallerGuard) {
            if (addNullCallerFactory(targets.get(0))) {
                ctx.metrics.increment("integrity.guards");
            }
        }

        // HARDENING configuration — planted at the front of the first <clinit> so it is
        // live before any decoder call site can consult these attestations.
        MethodNode firstClinit = ensureClinit(targets.get(0));
        InsnList configInsns = new InsnList();
        if (cfg.integrity.nullCallerGuard
                && !hasInvoke(firstClinit, INTEGRITY, "configureOrderRoot", "(Ljava/lang/String;)V")) {
            configInsns.add(new LdcInsnNode(sharedRoot));
            configInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY,
                    "configureOrderRoot", "(Ljava/lang/String;)V", false));
            ctx.metrics.increment("integrity.guards");
        }
        if (cfg.integrity.agentDebugDetection) {
            if (!hasInvoke(firstClinit, INTEGRITY, "configureTiming", "(Z)V")) {
                configInsns.add(new InsnNode(Opcodes.ICONST_1));
                configInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY,
                        "configureTiming", "(Z)V", false));
                ctx.metrics.increment("integrity.guards");
            }
            if (!hasInvoke(firstClinit, RUNTIME, "configureStackShape", "(Ljava/lang/Class;)V")) {
                configInsns.add(new LdcInsnNode(Type.getObjectType("com/aegisj/rt/AegisBootstrap")));
                configInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                        "configureStackShape", "(Ljava/lang/Class;)V", false));
                ctx.metrics.increment("integrity.guards");
            }
            if (!hasInvoke(firstClinit, INTEGRITY, "attestNativeRoot", "()Ljava/lang/String;")) {
                configInsns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY,
                        "attestNativeRoot", "()Ljava/lang/String;", false));
                configInsns.add(new InsnNode(Opcodes.POP));
                ctx.metrics.increment("integrity.guards");
            }
        }
        if (configInsns.size() > 0) firstClinit.instructions.insert(configInsns);
    }

    /**
     * Deterministic, non-secret order root shared by the G and I passes.
     *
     * <p>The root is a digest of the build seed, not the seed itself: the token is embedded
     * in the artifact, and a published seed would tell an analyst which build produced it
     * and let them reproduce every naming decision of that build.</p>
     */
    public static String orderRoot(Config cfg) {
        return "aegisj-order-" + com.aegisj.core.RandomSource.buildTag(cfg.seed, "order-root");
    }

    private static String orderToken(String root, String namespace, int ordinal, String owner) {
        try {
            return sha256Hex((root + "|" + namespace + "|" + ordinal + "|" + owner)
                    .getBytes(StandardCharsets.UTF_8));
        } catch (AegisException e) {
            return "0".repeat(64);
        }
    }

    private static void insertOrder(MethodNode clinit, String owner, int ordinal, String token) {
        InsnList insns = new InsnList();
        insns.add(new LdcInsnNode("G"));
        insns.add(new LdcInsnNode(owner));
        insns.add(new LdcInsnNode(Integer.valueOf(ordinal)));
        insns.add(new LdcInsnNode(token));
        insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "registerOrder",
                "(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;)V", false));
        clinit.instructions.insert(insns);
    }

    private static boolean isRuntime(ClassNode cn) {
        return cn.name.startsWith(RT);
    }

    private static MethodNode ensureClinit(ClassNode cn) {
        for (MethodNode m : cn.methods) {
            if ("<clinit>".equals(m.name) && "()V".equals(m.desc)) {
                return m;
            }
        }
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.instructions.add(new InsnNode(Opcodes.RETURN));
        clinit.maxStack = 0;
        clinit.maxLocals = 0;
        cn.methods.add(clinit);
        return clinit;
    }

    private static void insertRegister(MethodNode clinit, String internalName, String marker) {
        InsnList insns = new InsnList();
        insns.add(new LdcInsnNode(internalName));
        insns.add(new LdcInsnNode(marker));
        insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "register",
                "(Ljava/lang/String;Ljava/lang/String;)V", false));
        // insert() prepends, keeping the registration ahead of user static initializers.
        clinit.instructions.insert(insns);
    }

    private static MethodNode findMain(List<ClassNode> classes) {
        for (ClassNode cn : classes) {
            for (MethodNode m : cn.methods) {
                if ("main".equals(m.name) && "([Ljava/lang/String;)V".equals(m.desc)
                        && (m.access & Opcodes.ACC_STATIC) != 0
                        && (m.access & Opcodes.ACC_PUBLIC) != 0) {
                    return m;
                }
            }
        }
        return null;
    }

    private static int policyInt(Config.ResponsePolicy policy) {
        return switch (policy) {
            case SILENT_WRONG -> 0;
            case CORRUPT_STATE -> 1;
            case DELAYED -> 2;
            case CRASH -> 3;
        };
    }

    /**
     * Plants the null-caller factory from plan.md 3.1 C18 / 3.4 Z6: descriptor prefix
     * {@code (JJLjava/lang/Object;)}. A sandbox always supplies {@code null} as the third
     * argument, so the method returns a poison long instead of a real long constant.
     *
     * <p>The factory is a shape decoy: nothing in the protected program calls it, so it is
     * planted package-private. A <em>public</em> member would enlarge the public API surface
     * of a real application class, which is exactly the fingerprint a blind deobfuscator
     * counts (round-2 audit: 18 public methods where the source exposed 5).</p>
     */
    private static boolean addNullCallerFactory(ClassNode host) {
        // An interface cannot carry a package-private static method (JVMS 4.4.3), and a
        // public one would enlarge the public API surface of the interface. The factory
        // is a shape decoy that nothing calls, so an interface simply does without it.
        if (host != null && (host.access & Opcodes.ACC_INTERFACE) != 0) {
            return false;
        }
        for (MethodNode m : host.methods) {
            if ("create".equals(m.name) && "(JJLjava/lang/Object;)J".equals(m.desc)) {
                return false; // already planted by an earlier invocation
            }
        }
        MethodNode factory = new MethodNode(
                Injector.methodAccess(host, Opcodes.ACC_STATIC),
                "create", "(JJLjava/lang/Object;)J", null, null);
        InsnList insns = new InsnList();
        LabelNode callerOk = new LabelNode();
        LabelNode realJvm = new LabelNode();

        insns.add(new VarInsnNode(Opcodes.ALOAD, 4)); // lookupClass
        insns.add(new JumpInsnNode(Opcodes.IFNONNULL, callerOk));
        insns.add(longConstant(POISON_LONG));
        insns.add(new InsnNode(Opcodes.LRETURN));

        insns.add(callerOk);
        insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME, "realJvm", "()Z", false));
        insns.add(new JumpInsnNode(Opcodes.IFNE, realJvm));
        insns.add(longConstant(POISON_LONG));
        insns.add(new InsnNode(Opcodes.LRETURN));

        insns.add(realJvm);
        insns.add(new VarInsnNode(Opcodes.LLOAD, 0));
        insns.add(new VarInsnNode(Opcodes.LLOAD, 2));
        insns.add(new InsnNode(Opcodes.LXOR)); // plausible real result: k1 ^ k2
        insns.add(new InsnNode(Opcodes.LRETURN));

        factory.instructions.add(insns);
        factory.maxStack = 4;  // LLOAD + LLOAD occupy four slots at the LXOR peak
        factory.maxLocals = 5; // JJ (slots 0-3) + Object (slot 4)
        host.methods.add(factory);
        return true;
    }

    private static LdcInsnNode longConstant(long value) {
        return new LdcInsnNode(Long.valueOf(value));
    }

    /** True when {@code method} already contains an LDC of the given string. */
    private static boolean hasLdcString(MethodNode method, String value) {
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            if (insn instanceof LdcInsnNode ldc && value.equals(ldc.cst)) {
                return true;
            }
        }
        return false;
    }

    /** True when {@code method} already invokes the given static method. */
    private static boolean hasInvoke(MethodNode method, String owner, String name, String desc) {
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            if (insn instanceof MethodInsnNode call && Opcodes.INVOKESTATIC == call.getOpcode()
                    && owner.equals(call.owner) && name.equals(call.name) && desc.equals(call.desc)) {
                return true;
            }
        }
        return false;
    }

    // -----------------------------------------------------------------
    // Phase 2 — seal real hashes into the placeholders
    // -----------------------------------------------------------------

    /**
     * Finalizes the integrity registry. Must run after every pass that adds or rewrites
     * classes (module H in particular) and before {@link JarWriter#write}.
     *
     * <p>Idempotent: once all markers have been substituted a second invocation finds no
     * marker and returns without touching any class.</p>
     */
    public static void seal(Workspace ws) throws AegisException {
        if (!hasMarkers(ws)) {
            return;
        }

        Map<String, String> nameHashes = new java.util.LinkedHashMap<>();
        for (ClassNode cn : ws.classes.values()) {
            nameHashes.put(cn.name, sha256Hex(cn.name.getBytes(StandardCharsets.UTF_8)));
        }

        // Self-hash scheme: the digest is embedded in the very class it protects. We
        // temporarily replace each digest slot with 64 zero characters, hash that
        // normalized byte stream, then store the resulting digest in the slot. At
        // runtime AegisIntegrity.verifyAll() performs the inverse normalization, so a
        // genuine byte change is detected instead of yielding a permanent mismatch.
        // Distinct fill strings matter: identical placeholders would be deduplicated into
        // one UTF-8 constant-pool entry at build time, while the runtime sees two distinct
        // digests and therefore two entries. Use different fills so the normalized byte
        // streams (and thus the hashes) match exactly.
        final String ZERO64 = "0".repeat(64);
        final String ONE64 = "1".repeat(64);
        Map<LdcInsnNode, String> byteSlots = new java.util.IdentityHashMap<>();
        Map<LdcInsnNode, String> nameSlots = new java.util.IdentityHashMap<>();
        for (ClassNode cn : ws.classes.values()) {
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode insn : m.instructions.toArray()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s) {
                        if (s.startsWith(HASH_MARKER)) {
                            byteSlots.put(ldc, s.substring(HASH_MARKER.length()));
                            ldc.cst = ZERO64;
                        } else if (s.startsWith(NAME_HASH_MARKER)) {
                            nameSlots.put(ldc, s.substring(NAME_HASH_MARKER.length()));
                            ldc.cst = ONE64;
                        }
                    }
                }
            }
        }

        // Hash with BOTH digest slots zeroed — the runtime performs the same inverse
        // normalization for the byte digest and for the companion name digest.
        Map<String, String> byteHashes = new java.util.LinkedHashMap<>();
        for (ClassNode cn : ws.classes.values()) {
            byteHashes.put(cn.name, sha256Hex(JarWriter.serialize(cn, ws)));
        }
        for (Map.Entry<LdcInsnNode, String> slot : byteSlots.entrySet()) {
            String hash = byteHashes.get(slot.getValue());
            slot.getKey().cst = hash != null ? hash : ZERO64;
        }
        for (Map.Entry<LdcInsnNode, String> slot : nameSlots.entrySet()) {
            String hash = nameHashes.get(slot.getValue());
            slot.getKey().cst = hash != null ? hash : ZERO64;
        }
    }

    private static boolean hasMarkers(Workspace ws) {
        for (ClassNode cn : ws.classes.values()) {
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode insn : m.instructions.toArray()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                            && (s.startsWith(HASH_MARKER) || s.startsWith(NAME_HASH_MARKER))) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static String sha256Hex(byte[] data) throws AegisException {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new AegisException("SHA-256 message digest is unavailable", e);
        }
    }
}
