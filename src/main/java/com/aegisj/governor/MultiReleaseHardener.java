package com.aegisj.governor;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.CConstantEncryptor;
import com.aegisj.module.MbaEmitter;
import com.aegisj.rt.AegisClassLoader;
import com.aegisj.rt.CipherKit;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * ITEM H — harden multi-release JAR payloads instead of copying them verbatim.
 *
 * <p>{@code JarIngestor} deliberately keeps {@code META-INF/versions/**} entries as opaque
 * resources (plan.md §3.4 gap #6). This class parses every versioned class, applies the same
 * protection primitives used by the ordinary pipeline — string-literal encryption, MBA
 * substitution and an opaque predicate — and re-emits the serialized bytes at the original
 * path. The JVM still sees a valid class and the method result is unchanged.</p>
 */
public final class MultiReleaseHardener implements Opcodes {

    private static final String RUNTIME = "com/aegisj/rt/AegisRuntime";
    private static final String S_DESC = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    private static final Pattern VERSIONED = Pattern.compile(
            "^META-INF/versions/(\\d+)/(.+\\.class)$");
    /** IPackager moves versioned classes here, AES-GCM encrypted, in packaged builds. */
    private static final Pattern PACKED_VERSIONED = Pattern.compile(
            "^aegisj-payload/mr/(\\d+)/(.+\\.class)$");
    private static final String PAYLOAD_OWNER = "app";

    private MultiReleaseHardener() {
    }

    /** Returns the number of versioned classes that were re-emitted. */
    public static int harden(Workspace ws, Config cfg) throws AegisException {
        if (!cfg.packager.multiReleaseHardening) return 0;

        List<VersionedEntry> versioned = new ArrayList<>();
        for (String key : ws.resources.keySet()) {
            VersionedEntry entry = versionedEntry(key);
            if (entry != null) versioned.add(entry);
        }
        if (versioned.isEmpty()) return 0;
        versioned.sort(Comparator.comparingInt((VersionedEntry entry) -> entry.version)
                .thenComparing(entry -> entry.path));

        // Keep one ClassNode per resource identity. A binary name may legitimately occur in
        // several release directories, and those variants must never share mutable state.
        Map<String, ClassNode> nodes = new HashMap<>();
        for (VersionedEntry entry : versioned) {
            byte[] plain = decode(ws.resources.get(entry.path), entry.path, cfg);
            ClassNode parsed = new ClassNode(ASM9);
            try {
                new ClassReader(plain).accept(parsed, ClassReader.EXPAND_FRAMES);
            } catch (RuntimeException e) {
                throw new AegisException("Cannot parse multi-release class " + entry.path, e);
            }
            nodes.put(entry.path, parsed);
        }

        Map<String, ClassNode> hierarchy = new HashMap<>(ws.classes);
        int hardened = 0;
        for (int start = 0; start < versioned.size(); ) {
            int release = versioned.get(start).version;
            int end = start + 1;
            while (end < versioned.size() && versioned.get(end).version == release) end++;

            // The hierarchy for release N contains the base classes and the deterministically
            // selected highest variant at or below N for each binary name.
            for (int i = start; i < end; i++) {
                ClassNode node = nodes.get(versioned.get(i).path);
                hierarchy.put(node.name, node);
            }
            for (int i = start; i < end; i++) {
                VersionedEntry entry = versioned.get(i);
                byte[] original = ws.resources.get(entry.path);
                ClassNode cn = nodes.get(entry.path);
                if (cfg.isClassExcluded(cn.name) || !apply(cn, cfg)) continue;

                byte[] rewritten = serialize(cn, hierarchy);
                if (rewritten.length == 0) {
                    throw new AegisException("Cannot serialize multi-release class " + entry.path);
                }
                ws.resources.put(entry.path, encode(rewritten, entry.path, cfg));
                if (!java.util.Arrays.equals(original, ws.resources.get(entry.path))) hardened++;
            }
            start = end;
        }
        return hardened;
    }

    /** Encrypted packed payloads are decoded before ASM sees them. */
    private static byte[] decode(byte[] stored, String path, Config cfg) throws AegisException {
        if (!PACKED_VERSIONED.matcher(path).matches()) return stored;
        try {
            return AegisClassLoader.decryptToken(stored, cfg.cryptographicSeed(), PAYLOAD_OWNER);
        } catch (RuntimeException e) {
            throw new AegisException("Cannot decrypt multi-release payload " + path, e);
        }
    }

    /** Re-encrypt packed payloads so they stay encrypted at rest after hardening. */
    private static byte[] encode(byte[] plain, String path, Config cfg) {
        if (!PACKED_VERSIONED.matcher(path).matches()) return plain;
        return AegisClassLoader.encryptClassBytes(plain, cfg.cryptographicSeed(), PAYLOAD_OWNER)
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    private static VersionedEntry versionedEntry(String path) throws AegisException {
        Matcher matcher = VERSIONED.matcher(path);
        if (!matcher.matches()) matcher = PACKED_VERSIONED.matcher(path);
        if (!matcher.matches()) return null;
        try {
            return new VersionedEntry(path, Integer.parseInt(matcher.group(1)));
        } catch (NumberFormatException e) {
            throw new AegisException("Invalid multi-release version in " + path, e);
        }
    }

    private static final class VersionedEntry {
        final String path;
        final int version;

        VersionedEntry(String path, int version) {
            this.path = path;
            this.version = version;
        }
    }

    private static boolean apply(ClassNode cn, Config cfg) {
        Config.Constants cc = cfg.constants;
        int tier = cc.tier == Config.ConstantTier.FAST ? CipherKit.TIER_FAST
                : cc.tier == Config.ConstantTier.MAXIMUM ? CipherKit.TIER_MAXIMUM
                : CipherKit.TIER_STRONG;
        String decryptor = CConstantEncryptor.nameFor(cfg, 0); // alias of AegisRuntime.s
        RandomSource random = new RandomSource(cfg.seed);
        boolean changed = false;

        for (MethodNode mn : new ArrayList<>(cn.methods)) {
            if (mn.instructions == null || mn.instructions.size() == 0) continue;
            if ((mn.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) continue;
            if (cfg.isExplicitlyExcludedMember(cn.name, mn.name)) continue;

            if (cc.enabled && cc.encryptStrings) {
                List<LdcInsnNode> literals = new ArrayList<>();
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                            && !skipString(s)
                            && !isHardenedStringSite(ldc, cn.name, decryptor)
                            && !isHardenedStringOwnerSite(ldc, cn.name, decryptor)) {
                        literals.add(ldc);
                    }
                }
                for (LdcInsnNode site : literals) {
                    try {
                        String plain = (String) site.cst;
                        String owner = cn.name;
                        String token = CipherKit.encryptString(plain, cfg.cryptographicSeed(), owner, tier);
                        mn.instructions.insertBefore(site, new LdcInsnNode(token));
                        mn.instructions.insertBefore(site, new LdcInsnNode(owner));
                        mn.instructions.insertBefore(site,
                                new MethodInsnNode(INVOKESTATIC, RUNTIME, decryptor, S_DESC, false));
                        mn.instructions.remove(site);
                        changed = true;
                    } catch (RuntimeException ignored) {
                        // One bad literal must not corrupt the whole class.
                    }
                }
            }

            // E-style inline MBA substitution: same value, more work for a deobfuscator.
            if (cfg.controlFlow.enabled && cfg.controlFlow.mba) {
                Random rnd = random.forMember("MR-hardener", cn.name, mn.name, mn.desc);
                MbaEmitter emitter = new MbaEmitter(mn, rnd);
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    changed |= emitter.replace(insn);
                }
            }

            // E-style opaque predicate at method entry (skip constructors: definite assignment).
            if (cfg.controlFlow.enabled && cfg.controlFlow.opaquePredicates
                    && !"<init>".equals(mn.name) && !"<clinit>".equals(mn.name)
                    && !hasOpaqueGuard(mn)) {
                InsnList guard = new InsnList();
                org.objectweb.asm.tree.LabelNode dead = new org.objectweb.asm.tree.LabelNode();
                guard.add(new InsnNode(ICONST_3));
                guard.add(new InsnNode(ICONST_3));
                guard.add(new InsnNode(IMUL));
                guard.add(new InsnNode(ICONST_3));
                guard.add(new InsnNode(ISUB)); // 3*3-3 = 6, even
                guard.add(new InsnNode(ICONST_1));
                guard.add(new InsnNode(IAND));
                guard.add(new org.objectweb.asm.tree.JumpInsnNode(IFNE, dead));
                guard.add(dead);
                mn.instructions.insert(guard);
                changed = true;
            }
        }
        return changed;
    }

    /** True for the exact token/owner/decrypt sequence emitted by this hardener. */
    private static boolean isHardenedStringSite(LdcInsnNode token, String owner, String decryptor) {
        AbstractInsnNode ownerNode = nextRealInstruction(token);
        if (!(ownerNode instanceof LdcInsnNode ldc) || !owner.equals(ldc.cst)) return false;
        AbstractInsnNode call = nextRealInstruction(ownerNode);
        return call instanceof MethodInsnNode method
                && method.getOpcode() == INVOKESTATIC
                && RUNTIME.equals(method.owner)
                && decryptor.equals(method.name)
                && S_DESC.equals(method.desc);
    }

    /** The owner operand is part of the same hardened site, including default-package classes. */
    private static boolean isHardenedStringOwnerSite(
            LdcInsnNode site, String owner, String decryptor) {
        if (!owner.equals(site.cst)) return false;
        AbstractInsnNode token = previousRealInstruction(site);
        return token instanceof LdcInsnNode ldc
                && isHardenedStringSite(ldc, owner, decryptor);
    }

    /** The entry guard is deliberately recognizable so repeated hardening cannot stack it. */
    private static boolean hasOpaqueGuard(MethodNode method) {
        int[] opcodes = {ICONST_3, ICONST_3, IMUL, ICONST_3, ISUB, ICONST_1, IAND, IFNE};
        AbstractInsnNode current = method.instructions.getFirst();
        for (int i = 0; i < opcodes.length; i++) {
            while (current != null && current.getOpcode() < 0) current = current.getNext();
            if (current == null || current.getOpcode() != opcodes[i]) return false;
            if (i == opcodes.length - 1) {
                if (!(current instanceof org.objectweb.asm.tree.JumpInsnNode jump)) return false;
                AbstractInsnNode next = jump.getNext();
                while (next != null && next.getOpcode() < 0) {
                    if (next == jump.label) return true;
                    next = next.getNext();
                }
                return false;
            }
            current = current.getNext();
        }
        return false;
    }

    private static AbstractInsnNode nextRealInstruction(AbstractInsnNode anchor) {
        AbstractInsnNode current = anchor.getNext();
        while (current != null && current.getOpcode() < 0) current = current.getNext();
        return current;
    }

    private static AbstractInsnNode previousRealInstruction(AbstractInsnNode anchor) {
        AbstractInsnNode current = anchor.getPrevious();
        while (current != null && current.getOpcode() < 0) current = current.getPrevious();
        return current;
    }

    /** Names/descriptors/resource paths must stay readable for the JVM and framework code. */
    private static boolean skipString(String s) {
        if (s.isEmpty()) return true;
        if (s.indexOf('/') >= 0) return true;
        if (s.charAt(0) == '(') return true;
        String upper = s.toUpperCase(Locale.ROOT);
        if (upper.startsWith("META-INF/")) return true;
        if (s.startsWith("/")) return true;
        return s.endsWith(".class") || s.endsWith(".jar") || s.endsWith(".properties")
                || s.endsWith(".xml") || s.endsWith(".yml") || s.endsWith(".yaml")
                || s.endsWith(".json");
    }

    private static byte[] serialize(ClassNode cn, Map<String, ClassNode> hierarchy) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS) {
            @Override
            protected String getCommonSuperClass(String type1, String type2) {
                if (isAssignable(type1, type2)) return type1;
                if (isAssignable(type2, type1)) return type2;
                if (isInterface(type1) || isInterface(type2)) return "java/lang/Object";
                String current = type1;
                Set<String> seen = new HashSet<>();
                while (current != null && seen.add(current)) {
                    ClassNode n = hierarchy.get(current);
                    if (n == null) break;
                    current = n.superName;
                    if (current != null && isAssignable(current, type2)) return current;
                }
                return "java/lang/Object";
            }

            private boolean isAssignable(String supertype, String subtype) {
                if ("java/lang/Object".equals(supertype) || supertype.equals(subtype)) return true;
                Set<String> seen = new HashSet<>();
                List<String> queue = new ArrayList<>();
                queue.add(subtype);
                while (!queue.isEmpty()) {
                    String cur = queue.remove(0);
                    if (!seen.add(cur)) continue;
                    ClassNode n = hierarchy.get(cur);
                    if (n == null) continue;
                    if (n.superName != null) {
                        if (n.superName.equals(supertype)) return true;
                        queue.add(n.superName);
                    }
                    if (n.interfaces != null) queue.addAll(n.interfaces);
                }
                return false;
            }

            private boolean isInterface(String name) {
                ClassNode n = hierarchy.get(name);
                return n != null && (n.access & ACC_INTERFACE) != 0;
            }
        };
        cn.accept(cw);
        return cw.toByteArray();
    }
}
