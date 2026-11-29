package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.rt.CipherKit;
import com.aegisj.rt.StatefulDecoder;
import com.aegisj.util.Injector;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * ITEM I — build-time half of the stateful/order-dependent decoder defense.
 *
 * <p>{@link #apply(PassContext)} injects real bytecode into three application classes: a
 * startup arming call, a cross-class checksum registration, and a {@code decodeSeq(int)}
 * call site that invokes {@link StatefulDecoder#decode(String, String)} on ciphertexts
 * authored for a specific ordinal sequence. {@link #seal(Workspace)} replaces the chain
 * placeholders with digests of the final class bytes (mirroring module G's two-phase
 * design), and {@link #sealJar(Path)} computes and embeds the whole-JAR digest after the
 * final JAR has been written.</p>
 *
 * <p>The pass is gated by {@code constants.statefulDecoders}: with the flag off no bytecode is injected, and with the flag on the token mode, chain domains, keystream and authentication bytes differ.</p>
 */
public final class StatefulDecoderPass implements Pass {

    private static final String RT = "com/aegisj/rt/";
    private static final String DECODER = RT + "StatefulDecoder";
    private static final String INTEGRITY = RT + "AegisIntegrity";
    private static final String CHAIN_MARKER = "@@AEGISJ_CHAIN@@";
    private static final int CHAIN_LENGTH = 3;
    /** Name of the injected decoder call site. */
    public static final String DECODE_METHOD = "aegisjDecodeSeq";

    @Override
    public String id() {
        return "I-stateful";
    }

    @Override
    public String name() {
        return "Stateful Decoder / Cross-Class Chain / Whole-JAR Digest";
    }

    @Override
    public boolean enabled(Config config) {
        return config.constants.statefulDecoders;
    }

    // -----------------------------------------------------------------
    // Phase 1 — inject state, chain registrations and decoder call sites
    // -----------------------------------------------------------------

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Workspace ws = ctx.workspace;
        Config cfg = ctx.config;
        Injector.ensureRuntime(ws, cfg.seed, cfg.cryptographicSeed(),
                cfg.constants.hideBuildSeed);

        List<ClassNode> targets = targets(ws);
        if (targets.size() < CHAIN_LENGTH) {
            ctx.metrics.increment("stateful.skipped");
            return; // a real chain needs three application classes
        }

        long seed = cfg.cryptographicSeed();
        boolean noSeedCalls = cfg.protectionSeed != null;
        boolean stateful = cfg.constants.statefulDecoders;
        for (int i = 0; i < CHAIN_LENGTH; i++) {
            ClassNode host = targets.get(i);
            String owner = host.name;
            String next = targets.get((i + 1) % CHAIN_LENGTH).name;
            MethodNode clinit = ensureClinit(host);

            InsnList insns = new InsnList();
            // Production call sites carry no seed operand. Direct-pass legacy callers that
            // never initialized protectionSeed retain the explicit-seed API.
            if (!noSeedCalls) insns.add(new LdcInsnNode(Long.valueOf(seed)));
            insns.add(new InsnNode(stateful ? Opcodes.ICONST_1 : Opcodes.ICONST_0));
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, DECODER, "configure",
                    noSeedCalls ? "(Z)V" : "(JZ)V", false));

            if (i == 0) {
                // The first class of the startup sequence is the only one allowed to arm.
                if (!noSeedCalls) insns.add(new LdcInsnNode(Long.valueOf(seed)));
                insns.add(new LdcInsnNode(owner));
                insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, DECODER, "armSequence",
                        noSeedCalls ? "(Ljava/lang/String;)V" : "(JLjava/lang/String;)V", false));
            } else {
                insns.add(new LdcInsnNode(owner));
                insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, DECODER, "activate",
                        "(Ljava/lang/String;)V", false));
            }

            // This class holds the digest of the NEXT class in the cycle. The literal is
            // replaced by seal() once all final class bytes are known.
            insns.add(new LdcInsnNode(next));
            insns.add(new LdcInsnNode(CHAIN_MARKER + next));
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, DECODER, "chain",
                    "(Ljava/lang/String;Ljava/lang/String;)V", false));

            // HARDENING 2: order guard for the same class. Stripping this <clinit> guard
            // leaves the surviving decoder methods unable to satisfy hardenedDecodeGuard.
            if (cfg.integrity.nullCallerGuard) {
                String root = GIntegrityInjector.orderRoot(cfg);
                String token = sha256Hex((root + "|I|" + i + "|" + owner)
                        .getBytes(StandardCharsets.UTF_8));
                insns.add(new LdcInsnNode("I"));
                insns.add(new LdcInsnNode(owner));
                insns.add(new LdcInsnNode(Integer.valueOf(i)));
                insns.add(new LdcInsnNode(token));
                insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "registerOrder",
                        "(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;)V", false));
            }

            clinit.instructions.insert(insns);
            addDecodeSeq(host, owner, seed, stateful, i);
            ctx.metrics.increment("stateful.injected");
        }
        ctx.metrics.increment("stateful.chains", 1);
    }

    /** Deterministic, workspace-free target selection (no class is ever loaded). */
    private static List<ClassNode> targets(Workspace ws) {
        List<ClassNode> candidates = new ArrayList<>();
        for (ClassNode cn : ws.classes.values()) {
            if (cn.name.startsWith("com/aegisj/")) continue;
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) != 0) continue;
            candidates.add(cn);
        }
        candidates.sort(Comparator.comparing(cn -> cn.name));
        return candidates;
    }

    private static MethodNode ensureClinit(ClassNode cn) {
        for (MethodNode m : cn.methods) {
            if ("<clinit>".equals(m.name) && "()V".equals(m.desc)) return m;
        }
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.instructions.add(new InsnNode(Opcodes.RETURN));
        cn.methods.add(clinit);
        return clinit;
    }

    /**
     * Inject three real decoder call sites; calling them out of order commits to the wrong chain state and returns POISON.
     *
     * <p>The probe is package private on purpose. A {@code public} synthetic probe injected
     * into a real application class enlarges that class's public API surface, and an
     * analyst can tell a protected class from its original by counting the extra public
     * members. The probe is only ever called from inside the class it is injected into, so
     * package visibility is sufficient.</p>
     */
    private static void addDecodeSeq(ClassNode host, String owner, long seed, boolean stateful,
                                     int ordinal) throws AegisException {
        String descriptor = "(I)Ljava/lang/String;";
        int injectedAccess = Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC;
        for (MethodNode m : host.methods) {
            if (!DECODE_METHOD.equals(m.name) || !descriptor.equals(m.desc)) continue;
            if ((m.access & Opcodes.ACC_SYNTHETIC) != 0) return;
            throw new AegisException("Method name collision in " + host.name + ": " + DECODE_METHOD);
        }
        MethodNode mn = new MethodNode(injectedAccess, DECODE_METHOD, descriptor, null, null);
        InsnList insns = new InsnList();

        // HARDENING: every decode call site consults timing, stack shape, native root and
        // load-order attestations before decrypting. Offline or stripped contexts get poison.
        LabelNode guardPassed = new LabelNode();
        insns.add(new LdcInsnNode("I"));
        insns.add(new LdcInsnNode(owner));
        insns.add(new LdcInsnNode(Integer.valueOf(ordinal)));
        insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "hardenedDecodeGuard",
                "(Ljava/lang/String;Ljava/lang/String;I)Z", false));
        insns.add(new JumpInsnNode(Opcodes.IFNE, guardPassed));
        insns.add(new LdcInsnNode(StatefulDecoder.POISON));
        insns.add(new InsnNode(Opcodes.ARETURN));
        insns.add(guardPassed);

        LabelNode[] cases = {new LabelNode(), new LabelNode(), new LabelNode()};
        insns.add(new VarInsnNode(Opcodes.ILOAD, 0));
        insns.add(new JumpInsnNode(Opcodes.IFEQ, cases[0]));
        insns.add(new VarInsnNode(Opcodes.ILOAD, 0));
        insns.add(new InsnNode(Opcodes.ICONST_1));
        insns.add(new JumpInsnNode(Opcodes.IF_ICMPEQ, cases[1]));
        insns.add(new VarInsnNode(Opcodes.ILOAD, 0));
        insns.add(new InsnNode(Opcodes.ICONST_2));
        insns.add(new JumpInsnNode(Opcodes.IF_ICMPEQ, cases[2]));
        insns.add(new LdcInsnNode(StatefulDecoder.POISON));
        insns.add(new InsnNode(Opcodes.ARETURN));
        for (int i = 0; i < cases.length; i++) {
            insns.add(cases[i]);
            String plain = "AEGISJ-STATEFUL-" + i;
            String token = CipherKit.encodeStateful(plain, owner, i, seed, stateful);
            insns.add(new LdcInsnNode(token));
            insns.add(new LdcInsnNode(owner));
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, DECODER, "decode",
                    "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false));
            insns.add(new InsnNode(Opcodes.ARETURN));
        }
        mn.instructions.add(insns);
        mn.maxStack = 4;
        mn.maxLocals = 1;
        host.methods.add(mn);
    }

    // -----------------------------------------------------------------
    // Phase 2 — seal cross-class digests into the placeholders
    // -----------------------------------------------------------------

    /**
     * Replace {@code @@AEGISJ_CHAIN@@<owner>} literals with the SHA-256 of the normalized
     * final bytes of {@code owner}. Digests are computed with every chain slot set to the
     * canonical zero fill so the cycle is not circular; the runtime verifier normalizes
     * the same way before hashing. Idempotent once no markers remain.
     */
    public static void seal(Workspace ws) throws AegisException {
        Map<LdcInsnNode, String> slots = new IdentityHashMap<>();
        for (ClassNode cn : ws.classes.values()) {
            for (MethodNode m : cn.methods) {
                if (m.instructions == null) continue;
                for (AbstractInsnNode insn : m.instructions.toArray()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                            && s.startsWith(CHAIN_MARKER)) {
                        slots.put(ldc, s.substring(CHAIN_MARKER.length()));
                        ldc.cst = StatefulDecoder.CHAIN_PLACEHOLDER;
                    }
                }
            }
        }
        if (slots.isEmpty()) return;

        Map<String, String> digests = new HashMap<>();
        for (String owner : slots.values()) {
            ClassNode cn = ws.classes.get(owner);
            if (cn != null) digests.put(owner, sha256Hex(JarWriter.serialize(cn, ws)));
        }
        for (Map.Entry<LdcInsnNode, String> slot : slots.entrySet()) {
            String digest = digests.get(slot.getValue());
            slot.getKey().cst = digest != null ? digest : StatefulDecoder.CHAIN_PLACEHOLDER;
        }
    }

    // -----------------------------------------------------------------
    // Phase 3 — whole-JAR digest, embedded after the final JAR is written
    // -----------------------------------------------------------------

    /**
     * Compute the digest of the final JAR, embed it as a resource and in a generated
     * installer class, verify the completed candidate, and only then atomically replace the
     * target. Must be called after {@code JarWriter.write}. Re-sealing is stable because
     * both exact embedded entries are excluded from the digest input.
     */
    public static String sealJar(Path jar) throws AegisException {
        return sealJar(jar, StatefulDecoder::computeJarDigest);
    }

    /** Narrow package-private seam for exercising post-write verification failures. */
    static String sealJar(Path jar, JarDigestSource digestSource) throws AegisException {
        Path target = jar.toAbsolutePath().normalize();
        String digest = computeDigest(target, digestSource, "Cannot digest JAR " + jar);
        String resourceName = StatefulDecoder.JAR_DIGEST_RESOURCE;
        String classEntryName = StatefulDecoder.JAR_DIGEST_CLASS + ".class";
        byte[] installer = digestInstaller(digest, StatefulDecoder.JAR_DIGEST_CLASS);
        byte[] resource = digest.getBytes(StandardCharsets.US_ASCII);

        Path tmp;
        try {
            tmp = Files.createTempFile(target.getParent(), target.getFileName() + ".itemi-", ".tmp");
        } catch (IOException e) {
            throw new AegisException("Cannot create sealed JAR candidate for " + jar, e);
        }
        try {
            try (ZipFile in = new ZipFile(target.toFile());
                 JarOutputStream out = new JarOutputStream(Files.newOutputStream(tmp))) {
                var entries = in.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    if (entry.isDirectory()) continue;
                    String name = entry.getName();
                    if (resourceName.equals(name) || classEntryName.equals(name)) continue;
                    try (var input = in.getInputStream(entry)) {
                        writeEntry(out, name, input.readAllBytes());
                    }
                }
                writeEntry(out, resourceName, resource);
                writeEntry(out, classEntryName, installer);
            }

            String candidateDigest = computeDigest(tmp, digestSource,
                    "Cannot verify sealed JAR candidate for " + jar);
            if (candidateDigest == null || !MessageDigest.isEqual(
                    digest.getBytes(StandardCharsets.US_ASCII),
                    candidateDigest.getBytes(StandardCharsets.US_ASCII))) {
                throw new AegisException("Whole-JAR digest mismatch after sealing " + jar);
            }
            Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            removeTemp(tmp, e);
            throw new AegisException("Cannot seal whole-JAR digest into " + jar, e);
        } catch (AegisException e) {
            removeTemp(tmp, e);
            throw e;
        }
        return digest;
    }

    @FunctionalInterface
    interface JarDigestSource {
        String compute(Path jar) throws IOException;
    }

    private static String computeDigest(Path jar, JarDigestSource source, String message)
            throws AegisException {
        try {
            return source.compute(jar);
        } catch (IOException e) {
            throw new AegisException(message, e);
        }
    }

    private static void removeTemp(Path tmp, Exception failure) {
        try {
            Files.deleteIfExists(tmp);
        } catch (IOException cleanupFailure) {
            failure.addSuppressed(cleanupFailure);
        }
    }

    private static void writeEntry(JarOutputStream out, String name, byte[] bytes) throws IOException {
        JarEntry entry = new JarEntry(name);
        entry.setTime(315532800000L); // fixed timestamp for deterministic output
        entry.setMethod(ZipEntry.DEFLATED);
        out.putNextEntry(entry);
        out.write(bytes);
        out.closeEntry();
    }

    /** Generated class whose {@code <clinit>} installs the digest at runtime. */
    private static byte[] digestInstaller(String digest, String className) {
        String internal = className;
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER,
                internal, null, "java/lang/Object", null);

        MethodVisitor ctor = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(Opcodes.ALOAD, 0);
        ctor.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(Opcodes.RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();

        MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitLdcInsn(digest);
        clinit.visitMethodInsn(Opcodes.INVOKESTATIC, DECODER, "setExpectedJarDigest",
                "(Ljava/lang/String;)V", false);
        clinit.visitInsn(Opcodes.RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();

        MethodVisitor expected = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "expected", "()Ljava/lang/String;", null, null);
        expected.visitCode();
        expected.visitLdcInsn(digest);
        expected.visitInsn(Opcodes.ARETURN);
        expected.visitMaxs(0, 0);
        expected.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    /**
     * Serialize a class with recomputed frames. Deliberately local rather than going
     * through the shared JarWriter: ITEM I's digests must be reproducible from this pass
     * alone, independent of other build-time modules that may rewrite JarWriter.
     */
    private static byte[] serialize(ClassNode cn) {        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        return cw.toByteArray();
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
            throw new AegisException("SHA-256 unavailable", e);
        }
    }
}
