package com.aegisj.governor;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.ingest.Workspace;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.Manifest;

/**
 * ITEM H — turns the reserved integrity flags into real, observable build/runtime behaviour.
 *
 * <p>Every injection performed here targets the injected runtime class
 * {@code com/aegisj/rt/AegisIntegrity}, which module G deliberately excludes from its hash
 * registry. The wiring can therefore run in {@code JarWriter} (after the integrity seal) without
 * invalidating any registered digest.</p>
 */
public final class FlagWiring implements Opcodes {

    private static final String INTEGRITY = "com/aegisj/rt/AegisIntegrity";
    /** Resource holding SHA-256 digests of the final raw JAR entries. */
    public static final String RAW_DIGEST_RESOURCE = "META-INF/aegisj-raw.sha256";
    /** Default watchdog sampling interval injected when integrity.watchdogSampling is true. */
    public static final int DEFAULT_WATCHDOG_INTERVAL = 32;

    private FlagWiring() {
    }

    /**
     * Inject the runtime configuration constant pool into {@code AegisIntegrity.<clinit>}.
     * Must be called before the workspace classes are serialized.
     */
    public static void apply(Workspace ws, Config cfg) throws AegisException {
        if (!cfg.integrity.enabled) return;
        ClassNode cn = ws.classes.get(INTEGRITY);
        if (cn == null) return; // no injected runtime: nothing to configure

        MethodNode clinit = null;
        for (MethodNode m : cn.methods) {
            if ("<clinit>".equals(m.name) && "()V".equals(m.desc)) {
                clinit = m;
                break;
            }
        }
        if (clinit == null) {
            clinit = new MethodNode(ACC_STATIC, "<clinit>", "()V", null, null);
            clinit.instructions.add(new InsnNode(RETURN));
            cn.methods.add(clinit);
        }
        if (alreadyConfigured(clinit)) return;

        int interval = cfg.integrity.watchdogSampling ? DEFAULT_WATCHDOG_INTERVAL : 0;
        InsnList pre = new InsnList();
        // AegisIntegrity.configureWatchdog(<literal from YAML>); 0 disables sampling.
        pre.add(new LdcInsnNode(Integer.valueOf(interval)));
        pre.add(new MethodInsnNode(INVOKESTATIC, INTEGRITY, "configureWatchdog", "(I)V", false));
        // AegisIntegrity.configureItemH(jarSignatureChecks, jarSealing, rawByteChecksums);
        pre.add(new LdcInsnNode(Integer.valueOf(cfg.integrity.jarSignatureChecks ? 1 : 0)));
        pre.add(new LdcInsnNode(Integer.valueOf(cfg.integrity.jarSealing ? 1 : 0)));
        pre.add(new LdcInsnNode(Integer.valueOf(cfg.integrity.rawByteChecksums ? 1 : 0)));
        pre.add(new MethodInsnNode(INVOKESTATIC, INTEGRITY, "configureItemH", "(III)V", false));
        pre.add(new LdcInsnNode(RAW_DIGEST_RESOURCE));
        pre.add(new MethodInsnNode(INVOKESTATIC, INTEGRITY, "configureRawDigestResource",
                "(Ljava/lang/String;)V", false));
        // Record signature/sealing/raw-byte results once, on class initialization.
        pre.add(new MethodInsnNode(INVOKESTATIC, INTEGRITY, "checkEnvironment", "()V", false));

        AbstractInsnNode last = clinit.instructions.getLast();
        if (last != null && last.getOpcode() == RETURN) {
            clinit.instructions.insertBefore(last, pre);
        } else {
            clinit.instructions.add(pre);
        }
    }

    private static boolean alreadyConfigured(MethodNode clinit) {
        for (AbstractInsnNode insn : clinit.instructions.toArray()) {
            if (insn instanceof MethodInsnNode call
                    && INTEGRITY.equals(call.owner)
                    && "configureWatchdog".equals(call.name)) {
                return true;
            }
        }
        return false;
    }

    public static void applyRawDigestResource(Workspace ws, Config cfg, String resourceName)
            throws AegisException {
        if (!cfg.integrity.enabled || !cfg.integrity.rawByteChecksums) return;
        ClassNode cn = ws.classes.get(INTEGRITY);
        if (cn == null) return;

        for (AbstractInsnNode insn : clinit(cn).instructions.toArray()) {
            if (!(insn instanceof MethodInsnNode call)
                    || !INTEGRITY.equals(call.owner)
                    || !"configureRawDigestResource".equals(call.name)
                    || !"(Ljava/lang/String;)V".equals(call.desc)) continue;
            AbstractInsnNode previous = call.getPrevious();
            while (previous != null && previous.getOpcode() < 0) previous = previous.getPrevious();
            if (!(previous instanceof LdcInsnNode ldc) || !(ldc.cst instanceof String)) {
                throw new AegisException("Invalid raw digest resource wiring in " + INTEGRITY);
            }
            ldc.cst = resourceName;
            return;
        }

        MethodNode clinit = clinit(cn);
        InsnList wiring = new InsnList();
        wiring.add(new LdcInsnNode(resourceName));
        wiring.add(new MethodInsnNode(INVOKESTATIC, INTEGRITY, "configureRawDigestResource",
                "(Ljava/lang/String;)V", false));
        for (AbstractInsnNode insn : clinit.instructions.toArray()) {
            if (insn instanceof MethodInsnNode call
                    && INTEGRITY.equals(call.owner)
                    && "checkEnvironment".equals(call.name)) {
                clinit.instructions.insertBefore(call, wiring);
                return;
            }
        }
        AbstractInsnNode last = clinit.instructions.getLast();
        if (last != null && last.getOpcode() == RETURN) {
            clinit.instructions.insertBefore(last, wiring);
        } else {
            clinit.instructions.add(wiring);
        }
    }

    private static MethodNode clinit(ClassNode cn) {
        for (MethodNode method : cn.methods) {
            if ("<clinit>".equals(method.name) && "()V".equals(method.desc)) return method;
        }
        MethodNode created = new MethodNode(ACC_STATIC, "<clinit>", "()V", null, null);
        created.instructions.add(new InsnNode(RETURN));
        cn.methods.add(created);
        return created;
    }

    /** Add {@code Sealed: true} named manifest sections for every protected package. */
    public static byte[] applySealing(byte[] manifestBytes, Workspace ws, Config cfg)
            throws AegisException {
        if (!cfg.integrity.enabled || !cfg.integrity.jarSealing) return manifestBytes;
        try {
            Manifest manifest = new Manifest(new ByteArrayInputStream(manifestBytes));
            for (String pkg : packages(ws)) {
                Attributes section = manifest.getAttributes(pkg);
                if (section == null) {
                    section = new Attributes();
                    manifest.getEntries().put(pkg, section);
                }
                section.put(Attributes.Name.SEALED, "true");
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            manifest.write(out);
            return out.toByteArray();
        } catch (IOException e) {
            throw new AegisException("Cannot add JAR sealing sections", e);
        }
    }

    private static Set<String> packages(Workspace ws) {
        Set<String> out = new LinkedHashSet<>();
        for (String name : ws.classes.keySet()) addPackage(out, name);
        for (String name : ws.resources.keySet()) {
            String rel = null;
            if (name.startsWith("META-INF/versions/") && name.endsWith(".class")) {
                rel = name.substring("META-INF/versions/".length());
            } else if (name.startsWith("aegisj-payload/mr/") && name.endsWith(".class")) {
                rel = name.substring("aegisj-payload/mr/".length());
            }
            if (rel == null) continue;
            int slash = rel.lastIndexOf('/');
            if (slash < 0) continue;
            int versionEnd = rel.indexOf('/');
            if (versionEnd >= 0 && versionEnd + 1 <= slash) {
                addPackage(out, rel.substring(versionEnd + 1, slash + 1));
            }
        }
        return out;
    }

    private static void addPackage(Set<String> out, String internalName) {
        int slash = internalName.lastIndexOf('/');
        if (slash <= 0) return; // default package cannot be sealed via a named section
        out.add(internalName.substring(0, slash + 1));
    }

    /**
     * Add raw JAR-entry digests. Called after all entries (including the governor resources)
     * have been assembled, so the checksums cover the exact bytes written to disk.
     */
    public static void addRawDigests(Map<String, byte[]> entries, Config cfg) throws AegisException {
        addRawDigests(entries, cfg, RAW_DIGEST_RESOURCE);
    }

    public static void addRawDigests(Map<String, byte[]> entries, Config cfg, String resourceName)
            throws AegisException {
        if (!cfg.integrity.enabled || !cfg.integrity.rawByteChecksums) return;
        StringBuilder sb = new StringBuilder();
        sb.append("# raw JAR-entry digests (SHA-256 of the stored bytes)\n");
        for (Map.Entry<String, byte[]> e : entries.entrySet()) {
            if (resourceName.equals(e.getKey())) continue;
            sb.append(sha256Hex(e.getValue())).append("  ").append(e.getKey()).append('\n');
        }
        entries.put(resourceName, sb.toString().getBytes(StandardCharsets.UTF_8));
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
            throw new AegisException("SHA-256 is unavailable", e);
        }
    }
}
