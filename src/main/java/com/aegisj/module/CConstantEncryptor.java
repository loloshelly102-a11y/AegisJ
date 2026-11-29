package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.rt.CipherKit;
import com.aegisj.rt.PolymorphicDecoder;
import com.aegisj.util.Injector;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pass C - multi-tier string/integer/long encryption (plan.md sections 2.3, 3.1, 3.2).
 *
 * <p>Replaces scalar {@code LDC} constants with a {@code LDC ciphertext, LDC owner,
 * INVOKESTATIC AegisRuntime.*} triad. Stack effects are preserved; stack-map frames are
 * recomputed later by the writer. A handful of adversarial patches are also applied here:
 * decoy real instructions at decryptor call sites, double {@code PUTSTATIC} writes to
 * disqualify constant-inlining, diversified inline MBA substitution of {@code IADD}/{@code LADD},
 * a single {@code ConstantDynamic} marker and a note field for encrypted statics.</p>
 */
public final class CConstantEncryptor implements Pass {
    private static final String RUNTIME = "com/aegisj/rt/AegisRuntime";
    private static final String POLY = "com/aegisj/rt/PolymorphicDecoder";
    private static final String S_DESC = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    private static final String SC_DESC = "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    private static final String I_DESC = "(ILjava/lang/String;)I";
    private static final String IC_DESC = "(ILjava/lang/String;Ljava/lang/String;)I";
    private static final String J_DESC = "(JLjava/lang/String;)J";
    private static final String JC_DESC =
            "(JLjava/lang/String;Ljava/lang/String;Ljava/lang/Object;)J";

    /** Decryptor slot order shared with the injected AegisRuntime aliases and the MR hardener. */
    private static final String[] DECRYPTOR_NAMES = {"s", "sc", "i", "ic", "j", "jc"};
    private static final String[] DECRYPTOR_DESCS =
            {S_DESC, SC_DESC, I_DESC, IC_DESC, J_DESC, JC_DESC};

    @Override
    public String id() {
        return "C-constants";
    }

    @Override
    public String name() {
        return "Constant encryptor (strings/ints/longs)";
    }

    @Override
    public boolean enabled(Config config) {
        return com.aegisj.core.ProtectionPolicy.passEnabled(
                config, com.aegisj.core.ProtectionPolicy.Facet.CONSTANTS);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        // Initialize both the non-secret build identifier and the independent crypto root.
        Injector.ensureRuntime(ctx.workspace, ctx.config.seed,
                ctx.config.cryptographicSeed(), ctx.config.constants.hideBuildSeed);
        ensureDecryptorAliases(ctx);

        Config.Constants cfg = ctx.config.constants;
        int tier = tierInt(cfg.tier);
        Set<String> reflectionStrings = reflectionStrings(ctx);
        boolean condyAllowed = ctx.config.reflection.enabled && ctx.config.reflection.invokedynamic;
        boolean condyPlaced = false;

        // Anti-AI polymorphism state. Ordinals are per class so route metadata remains
        // deterministic while every emitted call has the same opaque invokedynamic shape.
        // With the flag off none of this state is used at all.
        PolyState poly = null;
        if (cfg.polymorphicDecryptors) {
            ensurePolymorphicRuntime(ctx);
            poly = new PolyState(ctx.config.cryptographicSeed());
        }

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (Injector.isRuntimeClass(cn.name) || ctx.config.isClassExcluded(cn.name)) continue;
            // P72: a package profile may keep this class's literals readable.
            if (!ctx.allowsProtection(cn.name,
                    com.aegisj.core.ProtectionPolicy.Facet.CONSTANTS)) continue;
            Random rnd = ctx.random.forPass(id(), cn.name);
            Set<String> protectedMethods = new HashSet<>();

            // String concatenation compiles to an invokedynamic whose bootstrap argument is
            // the plaintext recipe (round 3 recovered a licence checksum from it). Lowering
            // the call site turns the literal parts into ordinary LDCs, which the loop below
            // encrypts like any other string.
            ConcatLowering.lower(cn);

            for (MethodNode mn : new ArrayList<>(cn.methods)) {
                // Snapshot the original LDCs: newly emitted ciphertext/owner nodes must not
                // be fed back through the encryptor.
                List<LdcInsnNode> originals = new ArrayList<>();
                for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof LdcInsnNode ldc) originals.add(ldc);
                }
                boolean annotatedMethod = ctx.annotatedEncryptString.contains(cn.name + "#" + mn.name);
                for (LdcInsnNode ldc : originals) {
                    Object cst = ldc.cst;
                    if (cst instanceof String s) {
                        // @EncryptString is an explicit opt-in and works even when the
                        // global constants.encryptStrings switch is off.
                        if ((!cfg.encryptStrings && !annotatedMethod)
                                || skipString(s, reflectionStrings)) continue;
                        try {
                            if (poly != null && !isVirtualizerTarget(ctx, cn.name, mn.name)) {
                                try {
                                    encryptStringPolymorphic(ctx, cn, mn, ldc, s, cfg, tier, rnd, poly);
                                    protectedMethods.add(mn.name);
                                } catch (RuntimeException encodingFailure) {
                                    encryptString(ctx, cn, mn, ldc, s, cfg, tier, rnd);
                                }
                            } else {
                                encryptString(ctx, cn, mn, ldc, s, cfg, tier, rnd);
                            }
                        } catch (RuntimeException ignored) {
                            // Never abort the whole pass for a single site.
                        }
                    } else if (cst instanceof Integer v) {
                        if (!cfg.encryptInts) continue;
                        try {
                            encryptInt(ctx, cn, mn, ldc, v.intValue(), cfg, tier, rnd);
                        } catch (RuntimeException ignored) {
                        }
                    } else if (cst instanceof Long v) {
                        if (!cfg.encryptLongs) continue;
                        try {
                            encryptLong(ctx, cn, mn, ldc, v.longValue(), cfg, rnd);
                        } catch (RuntimeException ignored) {
                        }
                    } else if (cst instanceof Float v) {
                        if (!cfg.encryptFloats) continue;
                        try {
                            encryptFloat(ctx, cn, mn, ldc, v.floatValue(), cfg, tier, rnd);
                        } catch (RuntimeException ignored) {
                        }
                    } else if (cst instanceof Double v) {
                        if (!cfg.encryptDoubles) continue;
                        try {
                            encryptDouble(ctx, cn, mn, ldc, v.doubleValue(), cfg, tier, rnd);
                        } catch (RuntimeException ignored) {
                        }
                    } else if (cst instanceof Type t && cfg.encryptClassLiterals
                            && (t.getSort() == Type.OBJECT || t.getSort() == Type.ARRAY)) {
                        try {
                            encryptClassLiteral(ctx, cn, mn, ldc, t, cfg, tier, rnd);
                        } catch (RuntimeException ignored) {
                        }
                    }
                }

                if (cfg.integerLongMbaBlending && !isVirtualizerTarget(ctx, cn.name, mn.name)) {
                    blendAdds(ctx, mn, rnd);
                }
                if (cfg.writeFieldsTwice && "<clinit>".equals(mn.name)) duplicateStaticWrites(cn, mn);
            }

            // Generated flow guards must not masquerade as explicit exclusions during later hardening.
            if (!protectedMethods.isEmpty()) {
                for (String methodName : protectedMethods) {
                    ctx.config.excludePolymorphicMember(cn.name, methodName);
                }
                ctx.metrics.increment("constants.polymorphicMethods", protectedMethods.size());
            }

            // @EncryptString on a compile-time String constant: replace the ConstantValue
            // itself. Such fields have no LDC in <clinit>, so the method loop above never
            // sees their value.
            for (FieldNode fn : new ArrayList<>(cn.fields)) {
                if (fn == null || !"Ljava/lang/String;".equals(fn.desc)
                        || !(fn.value instanceof String plain) || plain.isEmpty()) continue;
                if ((fn.access & (Opcodes.ACC_STATIC | Opcodes.ACC_FINAL))
                        != (Opcodes.ACC_STATIC | Opcodes.ACC_FINAL)) continue;
                if (!ctx.annotatedEncryptString.contains(cn.name + "#" + fn.name)) continue;
                try {
                    String keyOwner = cn.name + "#field:" + fn.name;
                    fn.value = com.aegisj.rt.CipherKit.encryptString(
                            plain, ctx.config.cryptographicSeed(), keyOwner, tier);
                    ctx.metrics.increment("constants.annotatedFields");
                } catch (RuntimeException ignored) {
                    // A single malformed constant must not abort the pass.
                }
            }

            if (cfg.encryptedStatics) {
                Injector.setStaticString(cn, "aegisj$enc$note", "aegisj:statics-protected");
            }
            if (cfg.constantDynamic && condyAllowed && !condyPlaced) {
                if (addCondyMarker(ctx, cn)) condyPlaced = true;
            }
        }
    }

    // ---------------------------------------------------------------------
    // ITEM H — configurable decryptor method names
    // ---------------------------------------------------------------------

    /**
     * Resolve the emitted decryptor name for a slot. {@code constants.decryptorNames} maps, in
     * order, to s, sc, i, ic, j, jc; missing/invalid entries fall back to the built-in names.
     */
    public static String nameFor(Config cfg, int index) {
        return nameFor(cfg.constants, index);
    }

    /** Constant-section overload used by call sites that only hold {@code Config.Constants}. */
    public static String nameFor(Config.Constants cfg, int index) {
        if (index >= 0 && index < DECRYPTOR_NAMES.length
                && cfg.decryptorNames != null
                && index < cfg.decryptorNames.size()) {
            String configured = cfg.decryptorNames.get(index);
            if (configured != null && !configured.isBlank() && validMethodName(configured)) {
                return configured.trim();
            }
        }
        return DECRYPTOR_NAMES[Math.max(0, Math.min(index, DECRYPTOR_NAMES.length - 1))];
    }

    private static boolean validMethodName(String name) {
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isWhitespace(c) || c == '.' || c == ';' || c == '['
                    || c == '/' || c == '<' || c == '>') return false;
        }
        return !name.isBlank();
    }

    /**
     * Add delegating aliases with the configured names to the injected AegisRuntime class.
     * Build-time call sites and the runtime class therefore always agree, and existing direct
     * references to the original names keep working unchanged.
     */
    private static void ensureDecryptorAliases(PassContext ctx) {
        ClassNode rt = ctx.workspace.classes.get(RUNTIME);
        if (rt == null) return;
        for (int slot = 0; slot < DECRYPTOR_NAMES.length; slot++) {
            String desired = nameFor(ctx.config, slot);
            if (desired.equals(DECRYPTOR_NAMES[slot])) continue;
            boolean exists = false;
            for (MethodNode m : rt.methods) {
                if (desired.equals(m.name) && DECRYPTOR_DESCS[slot].equals(m.desc)) {
                    exists = true;
                    break;
                }
            }
            if (exists) continue;
            rt.methods.add(aliasMethod(desired, DECRYPTOR_NAMES[slot], DECRYPTOR_DESCS[slot]));
            ctx.metrics.increment("constants.decryptorAliases");
        }
    }

    private static MethodNode aliasMethod(String alias, String target, String desc) {
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC
                | Opcodes.ACC_SYNTHETIC, alias, desc, null, null);
        org.objectweb.asm.Type[] args = org.objectweb.asm.Type.getArgumentTypes(desc);
        int slot = 0;
        for (org.objectweb.asm.Type arg : args) {
            mn.instructions.add(new org.objectweb.asm.tree.VarInsnNode(arg.getOpcode(Opcodes.ILOAD), slot));
            slot += arg.getSize();
        }
        mn.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME, target, desc, false));
        org.objectweb.asm.Type ret = org.objectweb.asm.Type.getReturnType(desc);
        mn.instructions.add(new InsnNode(ret.getOpcode(Opcodes.IRETURN)));
        mn.maxLocals = slot;
        mn.maxStack = slot + 2;
        return mn;
    }

    // ---------------------------------------------------------------------
    // tier / reflection filtering
    // ---------------------------------------------------------------------

    private static int tierInt(Config.ConstantTier tier) {
        if (tier == Config.ConstantTier.FAST) return CipherKit.TIER_FAST;
        if (tier == Config.ConstantTier.MAXIMUM) return CipherKit.TIER_MAXIMUM;
        return CipherKit.TIER_STRONG;
    }

    private static Set<String> reflectionStrings(PassContext ctx) {
        Set<String> out = new HashSet<>();
        if (ctx.analysis != null && ctx.analysis.reflectionStrings != null) {
            out.addAll(ctx.analysis.reflectionStrings);
        }
        return out;
    }

    /** Structural literals (names, descriptors, resource paths) must remain readable. */
    private static boolean skipString(String s, Set<String> reflectionStrings) {
        if (s == null || s.isEmpty()) return true;
        if (s.indexOf('/') >= 0) return true;                  // internal names, descriptors, paths
        if (s.charAt(0) == '(') return true;                    // method descriptor
        if (reflectionStrings.contains(s)) return true;         // reflection member names
        String upper = s.toUpperCase(Locale.ROOT);
        if (upper.startsWith("META-INF/")) return true;         // manifest / service paths
        if (s.startsWith("/")) return true;                     // absolute resource path
        return s.endsWith(".class") || s.endsWith(".jar")
                || s.endsWith(".properties") || s.endsWith(".xml")
                || s.endsWith(".yml") || s.endsWith(".yaml") || s.endsWith(".json");
    }

    // ---------------------------------------------------------------------
    // constant replacement
    // ---------------------------------------------------------------------

    private static void encryptString(PassContext ctx, ClassNode cn, MethodNode mn,
                                      LdcInsnNode site, String plain, Config.Constants cfg,
                                      int tier, Random rnd) {
        String owner = cn.name;
        // Caller-derived keys require the caller-checked decryptor at runtime; enabling
        // either option turns on the guarded call shape so build and runtime agree.
        boolean checked = cfg.callerCheck || cfg.callerDerivedKey;
        String expectedCaller = owner.replace('/', '.');
        // Caller-derived key (plan 3.2 Q9 / cross-cutting strategy #4): when caller
        // checking is enabled the caller identity is mixed into the build-time key,
        // so an offline reimplementation that simply replaces the call gets garbage.
        String keyOwner = checked ? owner + "#caller:" + expectedCaller : owner;
        String token = CipherKit.encryptString(plain, ctx.config.cryptographicSeed(), keyOwner, tier);
        // CipherKit stores its (key-and-plaintext-derived, nonzero) GCM IV in the token,
        // so build-time encryption and injected decryption are exact inverses.
        if (cfg.decoyConstants) insertDecoys(mn, site, rnd);
        mn.instructions.insertBefore(site, new LdcInsnNode(token));
        mn.instructions.insertBefore(site, new LdcInsnNode(owner));
        if (checked) mn.instructions.insertBefore(site, new LdcInsnNode(expectedCaller));
        mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                nameFor(cfg, checked ? 1 : 0), checked ? SC_DESC : S_DESC, false));
        mn.instructions.remove(site);
        ctx.metrics.increment("constants.strings");
    }

    // ---------------------------------------------------------------------
    // Anti-AI — per-call-site polymorphic string decryptors
    // ---------------------------------------------------------------------

    /** Mutable per-build state for deterministic shape selection and key-salt derivation. */
    private static final class PolyState {
        final long seed;
        final int shapeOffset;
        final Map<String, Integer> ordinal = new HashMap<>();
        final Map<String, Integer> sequenceRank = new HashMap<>();

        PolyState(long seed) {
            this.seed = seed;
            // Protection-seed-derived rotation: the same fixture produces different shapes
            // for a different protection seed, while remaining stable when that seed is pinned.
            this.shapeOffset = (int) (CipherKit.mix(seed, "#poly-shape-offset") & Integer.MAX_VALUE) % 5;
        }

        int nextOrdinal(String owner) {
            return ordinal.merge(owner, Integer.valueOf(1), Integer::sum).intValue() - 1;
        }

        int nextSequenceRank(String owner) {
            return sequenceRank.merge(owner, Integer.valueOf(1), Integer::sum).intValue() - 1;
        }
    }

    /** Copy the compiled runtime decoder and its nested helper types into the protected JAR. */
    private static void ensurePolymorphicRuntime(PassContext ctx) throws AegisException {
        for (String internalName : List.of(POLY, POLY + "$SiteEnvelope", POLY + "$SiteBinding")) {
            if (ctx.workspace.classes.containsKey(internalName)) continue;
            String resource = "/" + internalName + ".class";
            try (InputStream in = CConstantEncryptor.class.getResourceAsStream(resource)) {
                if (in == null) throw new AegisException("Missing injected runtime " + resource);
                ClassNode cn = new ClassNode(Opcodes.ASM9);
                new ClassReader(in).accept(cn, ClassReader.EXPAND_FRAMES);
                ctx.workspace.classes.put(internalName, cn);
            } catch (IOException e) {
                throw new AegisException("Cannot inject " + internalName, e);
            }
        }
    }

    /** Virtualizer-lifted methods keep the legacy shape so module F can replay them. */
    private static boolean isVirtualizerTarget(PassContext ctx, String owner, String method) {
        if (!ctx.config.virtualizer.enabled) return false;
        for (String entry : ctx.config.virtualizer.methods) {
            if (entry != null && (entry.equals(owner + "#" + method)
                    || entry.equals(owner + "." + method)
                    || entry.equals(method))) return true;
        }
        return false;
    }

    /** Deterministic, seed-derived shape for one call site. Ordinals rotate through all five. */
    private static int shapeFor(PolyState poly, String owner, int ordinal) {
        // The seed-derived rotation decides *which* shape a given ordinal receives, while the
        // ordinal itself guarantees five consecutive sites in one class cover every shape.
        // (The owner is mixed into the rotation seed so different classes do not line up.)
        int rotation = (int) (CipherKit.mix(poly.seed, owner + "#poly-shape") & Integer.MAX_VALUE);
        return Math.floorMod(poly.shapeOffset + rotation + ordinal, 5);
    }

    private static void encryptStringPolymorphic(PassContext ctx, ClassNode cn, MethodNode mn,
                                                  LdcInsnNode site, String plain,
                                                  Config.Constants cfg, int tier, Random rnd,
                                                  PolyState poly) {
        String owner = cn.name;
        int ordinal = poly.nextOrdinal(owner);
        int shape = shapeFor(poly, owner, ordinal);

        String variant;
        int keyOrdinal = ordinal;
        int dummy = 0;
        int dv = ordinal & 1;
        if (shape == 2) {
            variant = "C";
            dummy = CipherKit.polymorphicDummy(poly.seed, owner, ordinal);
            keyOrdinal = ordinal ^ (dummy * 0x9E3779B1);
        } else if (shape == 3) {
            variant = "D" + dv;
        } else if (shape == 4) {
            variant = "E";
            keyOrdinal = poly.nextSequenceRank(owner);
        } else {
            variant = shape == 0 ? "A" : "B";
        }

        // Per-call-site key owner: derived, never a plain LDC next to the call.
        String keyOwner = CipherKit.polymorphicOwner(owner, keyOrdinal, variant, poly.seed);
        String token = CipherKit.encryptString(plain, ctx.config.cryptographicSeed(), keyOwner, tier);

        InsnList pre = new InsnList();
        LabelNode decoyBranch = null;
        LabelNode join = null;
        String decoy = null;
        if (cfg.decoyConstants) {
            // A never-taken opaque branch: null != null is impossible, so the decoy never
            // executes, but ASM's COMPUTE_FRAMES keeps it (a genuine jump target) instead of
            // rewriting unreachable code to NOP/ATHROW. Both arms leave one String on the
            // stack so the merge at `join` verifies.
            decoyBranch = new LabelNode();
            join = new LabelNode();
            decoy = pickDecoy(rnd);
            pre.add(new InsnNode(Opcodes.ACONST_NULL));
            pre.add(new InsnNode(Opcodes.ACONST_NULL));
            pre.add(new JumpInsnNode(Opcodes.IF_ACMPNE, decoyBranch));
        }
        int siteOrdinal = shape == 4 ? keyOrdinal : ordinal;
        String envelope = PolymorphicDecoder.encodeSite(
                token, owner, siteOrdinal, variant, dummy, poly.seed);
        if (envelope == null) throw new IllegalArgumentException("Cannot encode decoder site");
        Handle bsm = new Handle(Opcodes.H_INVOKESTATIC, POLY, "siteBootstrap",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                        + "Ljava/lang/invoke/MethodType;Ljava/lang/String;)"
                        + "Ljava/lang/invoke/CallSite;", false);
        String indyName = "x" + Long.toUnsignedString(
                CipherKit.mix(poly.seed, owner + "#site-name|" + ordinal), 36);
        pre.add(new InvokeDynamicInsnNode(indyName, "()Ljava/lang/String;", bsm, envelope));

        if (cfg.decoyConstants) {
            pre.add(new JumpInsnNode(Opcodes.GOTO, join));
            pre.add(decoyBranch);
            pre.add(new LdcInsnNode(decoy));
            pre.add(new MethodInsnNode(Opcodes.INVOKESTATIC, POLY, "decoy",
                    "(Ljava/lang/String;)Ljava/lang/String;", false));
            pre.add(join);
        }

        mn.instructions.insertBefore(site, pre);
        mn.instructions.remove(site);
        ctx.metrics.increment("constants.polymorphic.strings");
        ctx.metrics.increment("constants.polymorphic.shape" + shape);
    }

    /** Plausible-but-wrong plaintext exposed to a reader of the decompiled output. */
    private static String pickDecoy(Random rnd) {
        String[] decoys = {"license accepted", "debug mode", "admin",
                "feature unlocked", "root granted", "trial active"};
        return decoys[rnd.nextInt(decoys.length)];
    }

    private static byte[] sha256(String value) throws Exception {
        return MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8));
    }

    private static void encryptInt(PassContext ctx, ClassNode cn, MethodNode mn,
                                   LdcInsnNode site, int value, Config.Constants cfg,
                                   int tier, Random rnd) {
        String owner = cn.name;
        // Caller-derived keys require the caller-checked decryptor at runtime; enabling
        // either option turns on the guarded call shape so build and runtime agree.
        boolean checked = cfg.callerCheck || cfg.callerDerivedKey;
        String expectedCaller = owner.replace('/', '.');
        String keyOwner = checked ? owner + "#caller:" + expectedCaller : owner;
        int token = CipherKit.encryptInt(value, ctx.config.cryptographicSeed(), keyOwner);
        if (cfg.decoyConstants) insertDecoys(mn, site, rnd);
        mn.instructions.insertBefore(site, new LdcInsnNode(Integer.valueOf(token)));
        mn.instructions.insertBefore(site, new LdcInsnNode(owner));
        if (checked) mn.instructions.insertBefore(site, new LdcInsnNode(expectedCaller));
        mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                nameFor(cfg, checked ? 3 : 2), checked ? IC_DESC : I_DESC, false));
        mn.instructions.remove(site);
        ctx.metrics.increment("constants.ints");
    }

    private static void encryptLong(PassContext ctx, ClassNode cn, MethodNode mn,
                                    LdcInsnNode site, long value, Config.Constants cfg,
                                    Random rnd) {
        String owner = cn.name;
        // Caller-derived keys require the caller-checked decryptor at runtime; enabling
        // either option turns on the guarded call shape so build and runtime agree.
        boolean checked = cfg.callerCheck || cfg.callerDerivedKey;
        String expectedCaller = owner.replace('/', '.');
        String keyOwner = checked ? owner + "#caller:" + expectedCaller : owner;
        long token = CipherKit.encryptLong(value, ctx.config.cryptographicSeed(), keyOwner);
        if (cfg.decoyConstants) insertDecoys(mn, site, rnd);
        mn.instructions.insertBefore(site, new LdcInsnNode(Long.valueOf(token)));
        mn.instructions.insertBefore(site, new LdcInsnNode(owner));
        if (checked) {
            mn.instructions.insertBefore(site, new LdcInsnNode(expectedCaller));
            // Real lookup().lookupClass() supplies a non-null caller marker; the SSVM
            // sandbox always supplies null and therefore receives a poison long.
            mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/invoke/MethodHandles", "lookup",
                    "()Ljava/lang/invoke/MethodHandles$Lookup;", false));
            mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                    "java/lang/invoke/MethodHandles$Lookup", "lookupClass",
                    "()Ljava/lang/Class;", false));
            mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC,
                    RUNTIME, nameFor(cfg, 5), JC_DESC, false));
        } else {
            mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                    nameFor(cfg, 4), J_DESC, false));
        }
        mn.instructions.remove(site);
        ctx.metrics.increment("constants.longs");
    }

    /**
     * Encrypt a {@code float} as its raw bit pattern (not {@code Float.floatToIntBits}, so
     * NaN payloads and signed zero survive exactly) and rebuild it with
     * {@code Float.intBitsToFloat}.
     */
    private static void encryptFloat(PassContext ctx, ClassNode cn, MethodNode mn,
                                     LdcInsnNode site, float value, Config.Constants cfg,
                                     int tier, Random rnd) {
        String owner = cn.name;
        boolean checked = cfg.callerCheck || cfg.callerDerivedKey;
        String expectedCaller = owner.replace('/', '.');
        String keyOwner = checked ? owner + "#caller:" + expectedCaller : owner;
        int token = CipherKit.encryptInt(Float.floatToRawIntBits(value),
                ctx.config.cryptographicSeed(), keyOwner);
        if (cfg.decoyConstants) insertDecoys(mn, site, rnd);
        mn.instructions.insertBefore(site, new LdcInsnNode(Integer.valueOf(token)));
        mn.instructions.insertBefore(site, new LdcInsnNode(owner));
        if (checked) mn.instructions.insertBefore(site, new LdcInsnNode(expectedCaller));
        mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                nameFor(cfg, checked ? 3 : 2), checked ? IC_DESC : I_DESC, false));
        mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC,
                "java/lang/Float", "intBitsToFloat", "(I)F", false));
        mn.instructions.remove(site);
        ctx.metrics.increment("constants.floats");
    }

    /** Encrypt a {@code double} as its raw 64-bit pattern and rebuild it exactly. */
    private static void encryptDouble(PassContext ctx, ClassNode cn, MethodNode mn,
                                      LdcInsnNode site, double value, Config.Constants cfg,
                                      int tier, Random rnd) {
        String owner = cn.name;
        boolean checked = cfg.callerCheck || cfg.callerDerivedKey;
        String expectedCaller = owner.replace('/', '.');
        String keyOwner = checked ? owner + "#caller:" + expectedCaller : owner;
        long token = CipherKit.encryptLong(Double.doubleToRawLongBits(value),
                ctx.config.cryptographicSeed(), keyOwner);
        if (cfg.decoyConstants) insertDecoys(mn, site, rnd);
        mn.instructions.insertBefore(site, new LdcInsnNode(Long.valueOf(token)));
        mn.instructions.insertBefore(site, new LdcInsnNode(owner));
        if (checked) {
            mn.instructions.insertBefore(site, new LdcInsnNode(expectedCaller));
            mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/invoke/MethodHandles", "lookup",
                    "()Ljava/lang/invoke/MethodHandles$Lookup;", false));
            mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                    "java/lang/invoke/MethodHandles$Lookup", "lookupClass",
                    "()Ljava/lang/Class;", false));
            mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC,
                    RUNTIME, nameFor(cfg, 5), JC_DESC, false));
        } else {
            mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                    nameFor(cfg, 4), J_DESC, false));
        }
        mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC,
                "java/lang/Double", "longBitsToDouble", "(J)D", false));
        mn.instructions.remove(site);
        ctx.metrics.increment("constants.doubles");
    }

    /**
     * Replace an object/array {@code Class} constant with a decrypted name resolved against
     * the caller's loader. The anchor literal is the declaring class itself, which the class
     * file already names in {@code this_class}; no additional type is revealed.
     */
    private static void encryptClassLiteral(PassContext ctx, ClassNode cn, MethodNode mn,
                                            LdcInsnNode site, Type type, Config.Constants cfg,
                                            int tier, Random rnd) {
        String owner = cn.name;
        String internal = type.getSort() == Type.OBJECT
                ? type.getInternalName() : type.getDescriptor();
        boolean checked = cfg.callerCheck || cfg.callerDerivedKey;
        String expectedCaller = owner.replace('/', '.');
        String keyOwner = checked ? owner + "#caller:" + expectedCaller : owner;
        String token = CipherKit.encryptString(internal, ctx.config.cryptographicSeed(),
                keyOwner, tier);
        if (cfg.decoyConstants) insertDecoys(mn, site, rnd);
        mn.instructions.insertBefore(site, new LdcInsnNode(token));
        mn.instructions.insertBefore(site, new LdcInsnNode(owner));
        if (checked) mn.instructions.insertBefore(site, new LdcInsnNode(expectedCaller));
        mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                nameFor(cfg, checked ? 1 : 0), checked ? SC_DESC : S_DESC, false));
        mn.instructions.insertBefore(site, new LdcInsnNode(Type.getObjectType(owner)));
        mn.instructions.insertBefore(site, new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                "classFor", "(Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/Class;", false));
        mn.instructions.remove(site);
        ctx.metrics.increment("constants.classLiterals");
    }

    /** Real, stack-neutral instructions - never bare NOP (NopClean would strip it). */
    private static void insertDecoys(MethodNode mn, AbstractInsnNode anchor, Random rnd) {
        mn.instructions.insertBefore(anchor,
                new IntInsnNode(Opcodes.BIPUSH, rnd.nextInt(256)));
        mn.instructions.insertBefore(anchor, new InsnNode(Opcodes.POP));
        if (rnd.nextBoolean()) {
            mn.instructions.insertBefore(anchor,
                    new IntInsnNode(Opcodes.BIPUSH, rnd.nextInt(120) + 1));
            mn.instructions.insertBefore(anchor, new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/String", "valueOf", "(I)Ljava/lang/String;", false));
            mn.instructions.insertBefore(anchor, new InsnNode(Opcodes.POP));
        }
    }

    /** Replace a few additions with diversified, mathematically identical inline MBA. */
    private static void blendAdds(PassContext ctx, MethodNode mn, Random rnd) {
        int budget = 2 + rnd.nextInt(2);
        MbaEmitter emitter = new MbaEmitter(mn, rnd);
        AbstractInsnNode insn = mn.instructions.getFirst();
        while (insn != null && budget > 0) {
            AbstractInsnNode next = insn.getNext();
            int op = insn.getOpcode();
            if ((op == Opcodes.IADD || op == Opcodes.LADD) && rnd.nextInt(3) == 0
                    && emitter.replace(insn)) {
                budget--;
                ctx.metrics.increment("constants.mba");
            }
            insn = next;
        }
    }

    /** Write each static-final constant field twice in &lt;clinit&gt;. */
    private static void duplicateStaticWrites(ClassNode cn, MethodNode clinit) {
        // The writes are collected first: the transformation inserts a second PUTSTATIC
        // after the original one, and a live iteration would otherwise visit the inserted
        // instruction and duplicate it again.
        List<FieldInsnNode> writes = new ArrayList<>();
        for (AbstractInsnNode insn = clinit.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (!(insn instanceof FieldInsnNode put) || put.getOpcode() != Opcodes.PUTSTATIC) continue;
            for (FieldNode f : cn.fields) {
                if (f.name.equals(put.name) && f.desc.equals(put.desc)
                        && (f.access & Opcodes.ACC_STATIC) != 0
                        && (f.access & Opcodes.ACC_FINAL) != 0) {
                    writes.add(put);
                    break;
                }
            }
        }
        for (FieldInsnNode put : writes) {
            int size = Type.getType(put.desc).getSize();
            clinit.instructions.insertBefore(put,
                    new InsnNode(size == 2 ? Opcodes.DUP2 : Opcodes.DUP));
            // Keeping ACC_FINAL is legal: the JVM permits multiple PUTSTATIC to a final
            // field from <clinit>. What matters is that constant-inlining passes now see
            // two writes and refuse to inline.
            clinit.instructions.insert(put, new FieldInsnNode(Opcodes.PUTSTATIC,
                    put.owner, put.name, put.desc));
        }
    }

    /**
     * Clones the instruction that produced the value of a {@code PUTSTATIC}.
     *
     * <p>Only instructions that push their value <em>without consuming anything from the
     * operand stack</em> may be cloned. {@code NEWARRAY} and {@code MULTIANEWARRAY} look
     * like ordinary {@link IntInsnNode}s, but they take their element count from the
     * stack: duplicating them without the count leaves the second array creation with
     * nothing to pop, and the method's frames can no longer be computed (ASM reports
     * {@code NegativeArraySizeException} while merging).</p>
     *
     * <p>{@code GETSTATIC} is excluded on purpose as well: re-reading the field that the
     * very same {@code <clinit>} is about to write would store the *default* value
     * ({@code null} / {@code 0}) instead of the computed one and silently change the
     * program's behaviour.</p>
     *
     * @return the clone, or {@code null} when the producer must not be duplicated
     */
    private static AbstractInsnNode cloneProducer(AbstractInsnNode insn) {
        if (insn == null) return null;
        if (insn instanceof LdcInsnNode ldc) return new LdcInsnNode(ldc.cst);
        if (insn instanceof IntInsnNode i) {
            int op = i.getOpcode();
            // BIPUSH / SIPUSH push a constant. NEWARRAY and MULTIANEWARRAY consume the
            // element count from the stack and must never be cloned on their own.
            if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) {
                return new IntInsnNode(op, i.operand);
            }
            return null;
        }
        if (insn instanceof InsnNode) {
            int op = insn.getOpcode();
            if ((op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5)
                    || op == Opcodes.LCONST_0 || op == Opcodes.LCONST_1
                    || op == Opcodes.FCONST_0 || op == Opcodes.FCONST_1 || op == Opcodes.FCONST_2
                    || op == Opcodes.DCONST_0 || op == Opcodes.DCONST_1
                    || op == Opcodes.ACONST_NULL) {
                return new InsnNode(op);
            }
        }
        return null;
    }

    /** One demonstrated ConstantDynamic marker, assigned to a static field in &lt;clinit&gt;. */
    private static boolean addCondyMarker(PassContext ctx, ClassNode cn) {
        try {
            Handle bsm = new Handle(Opcodes.H_INVOKESTATIC,
                    "com/aegisj/rt/AegisBSM", "condy",
                    "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                            + "Ljava/lang/Class;Ljava/lang/Object;)Ljava/lang/Object;", false);
            ConstantDynamic marker = new ConstantDynamic(
                    "aegisjMarker", "Ljava/lang/String;", bsm,
                    "AEGISJ-" + com.aegisj.core.RandomSource.buildTag(
                            ctx.config.seed, "condy-marker"));
            String fieldName = "aegisj$condy$marker";
            // JVMS 4.5: an interface field must be public static final, so the access
            // flags are derived from the owner kind instead of being hard-coded.
            cn.fields.add(new FieldNode(
                    Injector.staticFieldAccess(cn, Opcodes.ACC_PRIVATE | Opcodes.ACC_FINAL),
                    fieldName, "Ljava/lang/String;", null, null));

            MethodNode clinit = null;
            for (MethodNode m : cn.methods) {
                if ("<clinit>".equals(m.name) && "()V".equals(m.desc)) {
                    clinit = m;
                    break;
                }
            }
            if (clinit == null) {
                clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
                clinit.instructions.add(new InsnNode(Opcodes.RETURN));
                cn.methods.add(clinit);
            }
            InsnList il = clinit.instructions;
            il.insert(new FieldInsnNode(Opcodes.PUTSTATIC, cn.name, fieldName, "Ljava/lang/String;"));
            il.insert(new LdcInsnNode(marker));
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }
}
