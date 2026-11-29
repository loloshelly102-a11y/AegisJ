package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.Workspace;
import com.aegisj.rt.CipherKit;
import com.aegisj.rt.ClassShape;
import com.aegisj.util.Injector;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * G2 — round-5 tamper layers: build-side wiring and post-write sealing.
 *
 * <p>The existing integrity work registers a self-hash inside each class and verifies it by
 * reading the class resource. That mechanism has three structural weaknesses this pass closes
 * without touching it:</p>
 *
 * <ol>
 *   <li>It hashes <em>one</em> function of the bytes, so an attacker who finds the function and
 *       its normalisation rule has found the only check.</li>
 *   <li>It is computed before the archive is written, so it only covers what the pipeline
 *       produced, not the file that is deployed.</li>
 *   <li>It is skipped entirely in packaged builds, where the classes are loaded from
 *       content-addressed payload entries.</li>
 * </ol>
 *
 * <p>The pass therefore emits, and {@link #sealJar(Path)} writes, three indices over the
 * <b>final archive</b>:</p>
 *
 * <table border="1">
 *   <caption>Round-5 indices</caption>
 *   <tr><th>Index</th><th>Content</th><th>Layer</th></tr>
 *   <tr><td>{@code .i1}</td><td>{@code altDigest entry} for every class entry, under a domain
 *       and salt that differ from the self-hash</td><td>independent byte digest</td></tr>
 *   <tr><td>{@code .i2}</td><td>{@code shapeDigest entry} from {@link ClassShape}: member
 *       signatures, real code lengths, exception-table and StackMapTable counts</td>
 *       <td>structural shape, not a byte comparison</td></tr>
 *   <tr><td>{@code .i3}</td><td>one digest over the normalised manifest and text
 *       resources</td><td>resource/manifest integrity that survives re-zipping</td></tr>
 * </table>
 *
 * <p>It also plants the canary tripwire (a synthetic method whose value the injected startup
 * block compares with the build-time constant) and the runtime configuration call that turns
 * the layers on. All of it is opt-in through {@code integrity.*} and off for a build that sets
 * {@code integrity.byteLayerIndex=false}.</p>
 */
public final class TamperSealPass implements Pass {

    public static final String ID = "G2-tamper-seal";

    private static final String INTEGRITY = "com/aegisj/rt/AegisIntegrity";
    private static final String CANARY_NAME = "aj$canary";
    private static final String CANARY_DESC = "()I";
    private static final String MAIN_DESC = "([Ljava/lang/String;)V";

    /** Build-time state shared with {@link #sealJar(Path)} (same JVM, same build). */
    private static String altIndex;
    private static String shapeIndex;
    private static String resourceIndex;
    private static String keyedIndex;
    private static byte[] keyedKey;
    private static String altSalt;
    private static String tolerated;
    private static boolean sealing;

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Tamper Layers: archive digests, shape index, canary";
    }

    @Override
    public boolean enabled(Config config) {
        return config.integrity.enabled && (config.integrity.byteLayerIndex
                || config.integrity.shapeIndex
                || config.integrity.resourceIndex
                || config.integrity.canaryTripwire
                || config.integrity.loaderAttestation);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        Workspace ws = ctx.workspace;
        Injector.ensureRuntime(ws, cfg.seed, cfg.cryptographicSeed(), cfg.constants.hideBuildSeed);

        List<ClassNode> targets = new ArrayList<>();
        for (ClassNode cn : new ArrayList<>(ws.classes.values())) {
            if (Injector.isRuntimeClass(cn.name)) continue;
            if (ws.generatedClasses.containsKey(cn.name)) continue;
            if ("module-info".equals(cn.name)) continue;
            targets.add(cn);
        }
        if (targets.isEmpty()) {
            ctx.metrics.increment("tamper.seal.skipped");
            sealing = false;
            return;
        }

        long seed = cfg.seed;
        altIndex = cfg.integrity.byteLayerIndex ? indexName(seed, "byte") : null;
        shapeIndex = cfg.integrity.shapeIndex ? indexName(seed, "shape") : null;
        resourceIndex = cfg.integrity.resourceIndex ? indexName(seed, "res") : null;
        keyedIndex = cfg.integrity.keyedIndex && altIndex != null ? indexName(seed, "mac") : null;
        keyedKey = keyedIndex != null
                ? CipherKit.integrityKey(cfg.cryptographicSeed(), CipherKit.payloadSecret())
                : null;
        altSalt = Long.toHexString(CipherKit.mix(cfg.cryptographicSeed(), "round5-alt-salt"));
        tolerated = com.aegisj.rt.StatefulDecoder.JAR_DIGEST_RESOURCE
                + "\n" + com.aegisj.rt.StatefulDecoder.JAR_DIGEST_CLASS + ".class";
        sealing = altIndex != null || shapeIndex != null || resourceIndex != null;

        ClassNode host = canaryHost(targets);
        int canary = (int) RandomSource.mix(cfg.cryptographicSeed(), "round5-canary");
        if (cfg.integrity.canaryTripwire) {
            plantCanary(host, canary);
            ctx.metrics.increment("tamper.canary");
        }

        MethodNode startup = findMain(targets);
        if (startup == null) startup = ensureClinit(host);

        InsnList insns = new InsnList();
        // (0) The response policy has to be live before any attestation below can fail.
        // GIntegrityInjector plants setPolicy() in the first <clinit>, but a class that is
        // not initialised before main runs would leave the default policy in place; the
        // startup block is the first thing main executes, so install it here as well.
        insns.add(new LdcInsnNode(Integer.valueOf(policyInt(cfg.integrity.responsePolicy))));
        insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "setPolicy", "(I)V", false));
        // (a) configure the layers before anything can consult them.
        insns.add(new LdcInsnNode(nullSafe(altIndex)));
        insns.add(new LdcInsnNode(nullSafe(shapeIndex)));
        insns.add(new LdcInsnNode(nullSafe(resourceIndex)));
        insns.add(new LdcInsnNode(altSalt));
        insns.add(new LdcInsnNode(cfg.integrity.loaderAttestation ? probeName(targets) : ""));
        insns.add(new LdcInsnNode(tolerated));
        insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "configureTamperIndex",
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
                        + "Ljava/lang/String;Ljava/lang/String;)V", false));
        // The keyed index is a MAC over the three plain indices, so repairing a class and
        // recomputing them is not enough without the deployment secret.
        insns.add(new LdcInsnNode(keyedIndex == null ? "" : keyedIndex));
        insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "configureKeyedIndex",
                "(Ljava/lang/String;)V", false));
        ctx.metrics.increment("tamper.guards");

        // (b) the archive layers first: an edit that was not repaired is caught here, before
        // any application code runs. (The canary below is what catches a repaired edit.)
        if (cfg.integrity.loaderAttestation) {
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "attestLoader", "()Z",
                    false));
            insns.add(new InsnNode(Opcodes.POP));
            ctx.metrics.increment("tamper.guards");
        }
        if (sealing) {
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY,
                    "attestByteLayers", "()Z", false));
            insns.add(new InsnNode(Opcodes.POP));
            ctx.metrics.increment("tamper.guards");
        }

        // (c) the canary tripwire: install the expected value, then compare what the
        // generated method returns. Deleting the method fails the startup with
        // NoSuchMethodError; changing its body fails the comparison.
        if (cfg.integrity.canaryTripwire) {
            insns.add(new LdcInsnNode(Integer.valueOf(canary)));
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "canary", "(I)V", false));
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, host.name, CANARY_NAME,
                    CANARY_DESC, (host.access & Opcodes.ACC_INTERFACE) != 0));
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "canaryCheck", "(I)Z",
                    false));
            insns.add(new InsnNode(Opcodes.POP));
            ctx.metrics.increment("tamper.guards");
        }
        if (cfg.integrity.decoderSelfCheck) {
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY,
                    "decoderSelfCheck", "()Z", false));
            insns.add(new InsnNode(Opcodes.POP));
        }
        if (cfg.integrity.counterEscalation) {
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "tick", "()V", false));
            insns.add(new LdcInsnNode(Integer.valueOf(
                    Math.max(1, cfg.integrity.counterEscalationAfter))));
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, INTEGRITY, "attestProgress",
                    "(I)Z", false));
            insns.add(new InsnNode(Opcodes.POP));
            ctx.metrics.increment("tamper.guards");
        }

        startup.instructions.insert(insns);
        startup.maxStack = Math.max(startup.maxStack, 8);
        ctx.metrics.increment("tamper.seal.layers", sealing ? 3 : 0);
    }

    // -----------------------------------------------------------------
    // Post-write sealing
    // -----------------------------------------------------------------

    /**
     * Computes the three indices over the written archive and stores them in it.
     *
     * <p>Must run after {@code JarWriter.write} and before any later sealing step, because the
     * indices are part of the archive those steps authenticate.</p>
     */
    public static void sealJar(Path jar) throws AegisException {
        if (!sealing) return;
        Path target = jar.toAbsolutePath().normalize();
        Map<String, String> alt = new LinkedHashMap<>();
        Map<String, String> shape = new LinkedHashMap<>();
        String resources;
        try (ZipFile zip = new ZipFile(target.toFile())) {
            var entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                String name = entry.getName();
                if (!name.endsWith(".class")) continue;
                byte[] bytes;
                try (InputStream in = zip.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                alt.put(name, ClassShape.altDigest(altSalt, name, bytes));
                if (shapeIndex != null) shape.put(name, ClassShape.digest(bytes));
            }
            resources = ClassShape.resourceDigest(zip);
        } catch (IOException e) {
            throw new AegisException("Cannot seal the tamper indices into " + jar, e);
        }
        if (alt.isEmpty()) return;

        byte[] altBytes = altIndex != null ? index(alt) : new byte[0];
        byte[] shapeBytes = shapeIndex != null ? index(shape) : new byte[0];
        byte[] resourceBytes = resourceIndex != null
                ? (resources + " resources\n").getBytes(StandardCharsets.US_ASCII)
                : new byte[0];
        byte[] keyedBytes = null;
        if (keyedIndex != null && keyedKey != null) {
            String mac = CipherKit.hmacHex(
                    CipherKit.keyedIndexInput(altBytes, shapeBytes, resourceBytes), keyedKey);
            keyedBytes = (mac + "\n").getBytes(StandardCharsets.US_ASCII);
        }

        Path tmp;
        try {
            tmp = Files.createTempFile(target.getParent(), target.getFileName() + ".seal-", ".tmp");
        } catch (IOException e) {
            throw new AegisException("Cannot create the sealed artifact candidate for " + jar, e);
        }
        try {
            try (ZipFile in = new ZipFile(target.toFile());
                 ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(tmp))) {
                var entries = in.entries();
                while (entries.hasMoreElements()) {
                    ZipEntry entry = entries.nextElement();
                    if (entry.isDirectory()) continue;
                    String name = entry.getName();
                    if (name.equals(altIndex) || name.equals(shapeIndex)
                            || name.equals(resourceIndex) || name.equals(keyedIndex)) {
                        continue;
                    }
                    try (InputStream input = in.getInputStream(entry)) {
                        writeEntry(out, name, input.readAllBytes());
                    }
                }
                if (altIndex != null) writeEntry(out, altIndex, altBytes);
                if (shapeIndex != null) writeEntry(out, shapeIndex, shapeBytes);
                if (resourceIndex != null) writeEntry(out, resourceIndex, resourceBytes);
                if (keyedIndex != null && keyedBytes != null) {
                    writeEntry(out, keyedIndex, keyedBytes);
                }
            }
            Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw new AegisException("Cannot write the tamper indices into " + jar, e);
        }
    }

    private static byte[] index(Map<String, String> entries) {
        StringBuilder sb = new StringBuilder("# aegisj index\n");
        for (Map.Entry<String, String> entry : entries.entrySet()) {
            sb.append(entry.getValue()).append(' ').append(entry.getKey()).append('\n');
        }
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static void writeEntry(ZipOutputStream out, String name, byte[] bytes)
            throws IOException {
        ZipEntry entry = new ZipEntry(name);
        entry.setTime(315532800000L);
        entry.setMethod(ZipEntry.DEFLATED);
        out.putNextEntry(entry);
        out.write(bytes);
        out.closeEntry();
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    /** A neutral, seed-derived resource name; it never names the protector. */
    static String indexName(long seed, String domain) {
        return "META-INF/" + RandomSource.buildTag(seed, "round5-index-" + domain) + ".i"
                + switch (domain) {
                    case "byte" -> "1";
                    case "shape" -> "2";
                    case "mac" -> "4";
                    default -> "3";
                };
    }

    private static String nullSafe(String value) {
        return value == null ? "" : value;
    }

    private static int policyInt(Config.ResponsePolicy policy) {
        return switch (policy) {
            case SILENT_WRONG -> 0;
            case CORRUPT_STATE -> 1;
            case DELAYED -> 2;
            case CRASH -> 3;
        };
    }

    /** Prefers an ordinary class: a static interface method needs the {@code itf} flag. */
    private static ClassNode canaryHost(List<ClassNode> targets) {
        for (ClassNode cn : targets) {
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION)) == 0) return cn;
        }
        return targets.get(0);
    }

    private static String probeName(List<ClassNode> targets) {
        for (ClassNode cn : targets) {
            if ((cn.access & Opcodes.ACC_INTERFACE) == 0) return cn.name;
        }
        return targets.get(0).name;
    }

    private static void plantCanary(ClassNode host, int value) {
        MethodNode existing = null;
        for (MethodNode mn : host.methods) {
            if (CANARY_NAME.equals(mn.name) && CANARY_DESC.equals(mn.desc)) existing = mn;
        }
        if (existing != null) return;
        MethodNode canary = new MethodNode(
                Injector.methodAccess(host, Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC),
                CANARY_NAME, CANARY_DESC, null, null);
        // Opaque enough not to be a bare compile-time constant in the pool: x ^ 0 pattern.
        canary.instructions.add(new LdcInsnNode(Integer.valueOf(value ^ 0x5A5A5A5A)));
        canary.instructions.add(new LdcInsnNode(Integer.valueOf(0x5A5A5A5A)));
        canary.instructions.add(new InsnNode(Opcodes.IXOR));
        canary.instructions.add(new InsnNode(Opcodes.IRETURN));
        canary.maxStack = 2;
        canary.maxLocals = 0;
        host.methods.add(canary);
    }

    private static MethodNode findMain(List<ClassNode> targets) {
        for (ClassNode cn : targets) {
            for (MethodNode mn : cn.methods) {
                if ("main".equals(mn.name) && MAIN_DESC.equals(mn.desc)
                        && (mn.access & Opcodes.ACC_STATIC) != 0
                        && (mn.access & Opcodes.ACC_PUBLIC) != 0) {
                    return mn;
                }
            }
        }
        return null;
    }

    private static MethodNode ensureClinit(ClassNode cn) {
        for (MethodNode mn : cn.methods) {
            if ("<clinit>".equals(mn.name) && "()V".equals(mn.desc)) return mn;
        }
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.instructions.add(new InsnNode(Opcodes.RETURN));
        clinit.maxStack = 0;
        clinit.maxLocals = 0;
        cn.methods.add(clinit);
        return clinit;
    }

    /** Test seam: the canary value for a build. */
    public static int canaryValue(long protectionSeed) {
        return (int) RandomSource.mix(protectionSeed, "round5-canary");
    }
}
