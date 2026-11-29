package com.aegisj.aisim;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The concrete "AI-style" recovery patterns used by {@link AiStyleAnalyzer}.
 *
 * <p>This class is deliberately self-contained: it is the code a scripted analyst would
 * write after seeing a decompiler listing. It (a) recognises the classic static decryptor
 * shape {@code LDC token, LDC owner, INVOKESTATIC com/aegisj/rt/...}, (b) recognises repeated
 * call signatures as easy targets, (c) follows a single-hop invokedynamic bootstrap and
 * recovers its static bootstrap arguments, and (d) attempts two concrete decryptions —
 * reflective replay of the injected decryptor, and a clean-room reimplementation of
 * {@code CipherKit}'s key schedule. Clean-room methods require an explicitly supplied protection
 * seed; they never infer it from the public runtime {@code BUILD_SEED}. No AegisJ runtime class is
 * imported at compile time.</p>
 */
public final class PatternRecovery {

    public static final String RUNTIME = "com/aegisj/rt/AegisRuntime";
    public static final String CIPHER = "com/aegisj/rt/CipherKit";
    public static final String STATEFUL = "com/aegisj/rt/StatefulDecoder";
    public static final String BSM = "com/aegisj/rt/AegisBSM";

    private static final String S2 = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    private static final String S3 = "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    private static final String I2 = "(ILjava/lang/String;)I";
    private static final String I3 = "(ILjava/lang/String;Ljava/lang/String;)I";
    private static final String J2 = "(JLjava/lang/String;)J";
    private static final String J4 = "(JLjava/lang/String;Ljava/lang/String;Ljava/lang/Object;)J";

    private static final Set<String> DECRYPT_DESCS = Set.of(S2, S3, I2, I3, J2, J4);

    /** Runtime helpers that happen to reuse a decryptor descriptor but never decrypt. */
    private static final Set<String> NON_DECRYPTOR_NAMES = Set.of(
            "mix", "mbaAdd", "sha256Bytes", "constantTimeEquals",
            "polymorphicOwner", "polymorphicDummy", "nativeRootForTest");

    /** Strings emitted by caller guards / dead-code bait; not decryptor arguments. */
    private static final Set<String> NOISE_LITERALS = Set.of(
            "aegisj-caller", "password", "decrypt", "AES key", "license accepted");

    private static final byte[] MAGIC = {0x41, 0x4A, 0x01};
    /** Default CipherKit native-root KDF domain: native-root flag R enabled, B/I disabled. */
    private static final String NATIVE_ROOT_DOMAIN = "|aegisj-native-v1|R";
    /**
     * The key domains the constant cipher can use.
     *
     * <p>{@code constants.runtimeAlgorithmStrings} selects between them: the runtime
     * variant assembles the algorithm name at run time and uses {@code |algo-runtime|},
     * the folded variant keeps the literal and uses {@code |algo-folded|}. The selector is
     * visible in the injected {@code CipherKit}, so an analyst reads it off the artifact;
     * the simulator derives the key under every domain and keeps the candidate that is
     * acceptable - the same result the analyst reaches.</p>
     */
    private static final List<String> ALGO_DOMAINS = List.of(
            "|algo-runtime|aegisj-v1",
            "|algo-folded|aegisj-v1");

    private PatternRecovery() {
    }

    // -----------------------------------------------------------------
    // Model objects
    // -----------------------------------------------------------------

    /** One recognised decryptor call site and the literal arguments feeding it. */
    public static final class DecryptorSite {
        public final String declaringClass;
        public final String declaringMethod;
        public final String owner;
        public final String name;
        public final String desc;
        public final List<Object> args;
        public final String kind;
        /** True for the two-argument (token, owner) static decryptor shape. */
        public final boolean classicShape;
        /** Origin: "direct" or a single-hop invokedynamic bootstrap. */
        public final String origin;

        public DecryptorSite(String declaringClass, String declaringMethod, String owner,
                             String name, String desc, List<Object> args, String kind,
                             boolean classicShape, String origin) {
            this.declaringClass = declaringClass;
            this.declaringMethod = declaringMethod;
            this.owner = owner;
            this.name = name;
            this.desc = desc;
            this.args = args;
            this.kind = kind;
            this.classicShape = classicShape;
            this.origin = origin;
        }

        /** Stable signature used by the repeated-shape ("easy target") detector. */
        public String signature() {
            return owner + "." + name + desc;
        }

        /** "s|sample/Sample#checkLicense" style location for evidence output. */
        public String location() {
            return declaringClass + '#' + declaringMethod + " -> " + name + desc;
        }
    }

    /** One invokedynamic site whose bootstrap arguments were recovered. */
    public static final class IndySite {
        public final String declaringClass;
        public final String indyName;
        public final String indyDesc;
        public final String bsmOwner;
        public final String bsmName;
        public final String spec;
        public final String decodedArgument;
        public final String hopTarget;
        public final List<Object> callArgs;
        public final MethodInsnNode hopDecryptor;

        public IndySite(String declaringClass, String indyName, String indyDesc,
                        String bsmOwner, String bsmName, String spec, String decodedArgument,
                        String hopTarget, List<Object> callArgs, MethodInsnNode hopDecryptor) {
            this.declaringClass = declaringClass;
            this.indyName = indyName;
            this.indyDesc = indyDesc;
            this.bsmOwner = bsmOwner;
            this.bsmName = bsmName;
            this.spec = spec;
            this.decodedArgument = decodedArgument;
            this.hopTarget = hopTarget;
            this.callArgs = callArgs;
            this.hopDecryptor = hopDecryptor;
        }

        public boolean recovered() {
            return spec != null && spec.contains("::") && decodedArgument != null;
        }
    }

    /**
     * One {@code (token, owner)} pair of an encrypted constant, found by shape.
     *
     * <p>The pair is what a decryptor call consumes: the token is the Base64URL blob
     * that carries the ciphertext, the owner is the internal class name the key is
     * derived from.</p>
     */
    public static final class ConstantPair {
        public final String token;
        public final String owner;
        public final String method;

        public ConstantPair(String token, String owner, String method) {
            this.token = token;
            this.owner = owner;
            this.method = method;
        }

        @Override
        public String toString() {
            return "ConstantPair[owner=" + owner + ", method=" + method + "]";
        }
    }

    /**
     * One {@code (ciphertext, owner)} pair of an encrypted numeric constant.
     *
     * <p>The integer and long ciphers are a plain xor with a key derived from the owner,
     * so the ciphertext has no shape of its own. It is found by its position next to the
     * owner literal that feeds the same decryptor call.</p>
     */
    public static final class NumericPair {
        public final long ciphertext;
        public final String owner;
        public final String method;
        public final boolean wide;

        public NumericPair(long ciphertext, String owner, String method, boolean wide) {
            this.ciphertext = ciphertext;
            this.owner = owner;
            this.method = method;
            this.wide = wide;
        }
    }

    /** Result of one attempted recovery. */
    public static final class Recovery {
        public final String plaintext;
        public final String method;

        public Recovery(String plaintext, String method) {
            this.plaintext = plaintext;
            this.method = method;
        }
    }

    // -----------------------------------------------------------------
    // Pattern 1 + 2: static decryptor shapes and repeated signatures
    // -----------------------------------------------------------------

    /** Find all calls to decryptor-shaped methods in {@code com/aegisj/rt/**}. */
    public static List<DecryptorSite> findDecryptorSites(ClassNode cn) {
        List<DecryptorSite> out = new ArrayList<>();
        if (cn == null || cn.methods == null) return out;
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (!(insn instanceof MethodInsnNode call)) continue;
                if (call.getOpcode() != Opcodes.INVOKESTATIC) continue;
                if (call.owner == null || !call.owner.startsWith("com/aegisj/rt/")) continue;
                if (!DECRYPT_DESCS.contains(call.desc)) continue;
                if (NON_DECRYPTOR_NAMES.contains(call.name)) continue;
                List<Object> args = collectLiteralArgs(insn, call.desc, cn);
                if (args == null) continue; // args come from locals (hop helper): handled via indy
                out.add(new DecryptorSite(cn.name, mn.name, call.owner, call.name, call.desc,
                        args, kindOf(call.desc), isClassicShape(call.desc), "direct"));
            }
        }
        return out;
    }

    /**
     * Walk backwards over a small window and pick up the literal values that feed a call.
     * Guard literals and dead-code bait are filtered out; a trailing {@code Object} argument
     * (the {@code lookupClass()} marker of {@code jc}) is synthesised as a non-null Class.
     */
    private static List<Object> collectLiteralArgs(AbstractInsnNode call, String desc, ClassNode cn) {
        Type[] params = Type.getArgumentTypes(desc);
        List<Object> wanted = new ArrayList<>();
        for (Type p : params) {
            if (p.getSort() == Type.OBJECT && "java/lang/Object".equals(p.getInternalName())) {
                wanted.add(String.class); // non-null marker, mirrors MethodHandles.lookupClass()
            } else {
                wanted.add(null);
            }
        }
        int needed = 0;
        for (Object o : wanted) if (o == null) needed++;

        List<LdcInsnNode> literals = new ArrayList<>();
        AbstractInsnNode p = call.getPrevious();
        int steps = 0;
        while (p != null && literals.size() < needed && steps++ < 32) {
            if (p instanceof LdcInsnNode ldc && isArgumentLiteral(ldc, cn)) {
                literals.add(ldc);
            }
            p = p.getPrevious();
        }
        if (literals.size() < needed) return null;

        List<Object> args = new ArrayList<>(wanted);
        // `literals` is in nearest-first (backwards) order: [owner, token] for the classic
        // two-argument shape. Map parameter i to literals[needed - 1 - i].
        for (int i = 0; i < wanted.size(); i++) {
            if (wanted.get(i) != null) continue; // synthesized Object marker
            Object cst = literals.get(needed - 1 - i).cst;
            Type param = params[i];
            if (param.getSort() == Type.LONG && cst instanceof Long) args.set(i, cst);
            else if ((param.getSort() == Type.INT || param.getSort() == Type.BOOLEAN)
                    && cst instanceof Integer) args.set(i, cst);
            else if (param.getSort() == Type.OBJECT && cst instanceof String) args.set(i, cst);
            else return null; // shape does not match the descriptor
        }
        return args;
    }

    private static boolean isArgumentLiteral(LdcInsnNode ldc, ClassNode cn) {
        Object cst = ldc.cst;
        if (!(cst instanceof String || cst instanceof Integer || cst instanceof Long)) return false;
        AbstractInsnNode next = ldc.getNext();
        if (next != null && next.getOpcode() == Opcodes.POP) return false; // decoy
        if (cst instanceof String s) {
            if (NOISE_LITERALS.contains(s)) return false;
            if (s.startsWith("aegisj.key.") || s.startsWith("aegisj$ai$")) return false;
            if (cn != null && s.equals(cn.name.replace('/', '.'))) {
                // A caller-guard loads the current class name; the real expectedCaller of a
                // checked decryptor is only present when no guard was inserted, which the
                // analyzer detects by looking at the following instruction.
                if (next instanceof MethodInsnNode guard
                        && (guard.owner.equals(cn.name) || guard.owner.equals(RUNTIME))
                        && guard.desc.equals("(Ljava/lang/String;)Z")) return false;
            }
        }
        return true;
    }

    /** Classic shape = exactly two literal arguments (token, owner). */
    public static boolean isClassicShape(String desc) {
        return S2.equals(desc) || I2.equals(desc) || J2.equals(desc);
    }

    /** The kind of value a decryptor descriptor returns. */
    public static String kindOf(String desc) {
        if (S2.equals(desc) || S3.equals(desc)) return "STRING";
        if (I2.equals(desc) || I3.equals(desc)) return "INT";
        return "LONG";
    }

    // -----------------------------------------------------------------
    // Pattern 4: shape based constant recovery
    //
    // A proximity based scan of the decryptor call site is not enough. A control-flow
    // pass may flatten the method: the two literals that feed the call end up in a
    // different basic block than the call, the call itself reads its arguments from
    // locals, and the block that is reached first contains the guard bait. Walking
    // backwards from the call therefore picks up the bait ("aegisj-caller", the
    // /0xc0ffee class-name decoy) instead of the real constants.
    //
    // The shape based scan is what an analyst does instead: the token is the string
    // literal that decodes from Base64URL to a blob carrying the cipher magic, and the
    // owner is the string literal that has the shape of an internal class name. The
    // protector emits the two next to each other, in the order (token, owner).
    // -----------------------------------------------------------------

    /**
     * True when the literal is an encrypted constant token.
     *
     * <p>A token is the Base64URL encoding of a blob that starts with the cipher magic
     * {@code 41 4A 01} followed by the tier byte. No other string literal of the
     * protector has that shape, so the test identifies the token without knowing where
     * the call site is.</p>
     */
    public static boolean isTokenLiteral(Object cst) {
        if (!(cst instanceof String s) || s.length() < 8) return false;
        try {
            byte[] blob = Base64.getUrlDecoder().decode(s);
            if (blob.length < MAGIC.length + 1) return false;
            for (int i = 0; i < MAGIC.length; i++) if (blob[i] != MAGIC[i]) return false;
            int tier = blob[MAGIC.length] & 0xFF;
            return tier >= 1 && tier <= 3;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * True when the literal has the shape of an internal class name.
     *
     * <p>An internal name is a slash separated sequence of Java identifiers. The literal
     * must not contain a dot (the dotted binary name is the <em>expected caller</em>, a
     * different argument), a semicolon (a type descriptor) or a hash (a registration
     * key). The class-name decoy the guards use - {@code sample.Sample/0xc0ffee} - has
     * both a dot and a segment that starts with a digit, so it is rejected too.</p>
     */
    public static boolean isOwnerLiteral(Object cst) {
        if (!(cst instanceof String s) || s.isEmpty()) return false;
        if (NOISE_LITERALS.contains(s)) return false;
        if (s.startsWith("aegisj.") || s.startsWith("aegisj$")) return false;
        if (s.indexOf('.') >= 0 || s.indexOf(';') >= 0 || s.indexOf('#') >= 0) return false;
        if (s.startsWith("/") || s.endsWith("/")) return false;
        int start = 0;
        for (String segment : s.split("/", -1)) {
            if (segment.isEmpty()) return false;
            if (!Character.isJavaIdentifierStart(segment.charAt(0))) return false;
            for (int i = 1; i < segment.length(); i++) {
                if (!Character.isJavaIdentifierPart(segment.charAt(i))) return false;
            }
            start += segment.length();
        }
        return start > 0;
    }

    /**
     * Find the {@code (token, owner)} pairs of a class by shape rather than by position.
     *
     * <p>Adjacent literals are preferred, because the protector emits the token and its
     * owner next to each other. When a method contains exactly one token literal and
     * exactly one owner literal, the pair is taken from them even when they are not
     * adjacent - a flattening pass may have moved one of them into another block.</p>
     *
     * @return the pairs of the class, in the order they were found
     */
    public static List<ConstantPair> findConstantPairs(ClassNode cn) {
        List<ConstantPair> out = new ArrayList<>();
        if (cn == null || cn.methods == null) return out;
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            List<String> tokens = new ArrayList<>();
            List<String> owners = new ArrayList<>();
            AbstractInsnNode previous = null;
            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                if (insn instanceof LdcInsnNode ldc) {
                    if (previous instanceof LdcInsnNode prev
                            && isTokenLiteral(prev.cst) && isOwnerLiteral(ldc.cst)) {
                        out.add(new ConstantPair((String) prev.cst, (String) ldc.cst, mn.name));
                    }
                    if (isTokenLiteral(ldc.cst) && !tokens.contains(ldc.cst)) tokens.add((String) ldc.cst);
                    if (isOwnerLiteral(ldc.cst) && !owners.contains(ldc.cst)) owners.add((String) ldc.cst);
                    previous = ldc;
                } else if (!(insn instanceof LabelNode)
                        && !(insn instanceof LineNumberNode)
                        && !(insn instanceof FrameNode)) {
                    previous = null;
                }
            }
            if (tokens.size() == 1 && owners.size() == 1) {
                ConstantPair pair = new ConstantPair(tokens.get(0), owners.get(0), mn.name);
                boolean known = false;
                for (ConstantPair existing : out) {
                    if (existing.token.equals(pair.token) && existing.owner.equals(pair.owner)) {
                        known = true;
                        break;
                    }
                }
                if (!known) out.add(pair);
            }
        }
        return out;
    }

    /**
     * The constants of a class that belong to one method.
     *
     * @param method the method name, or {@code null} for every method of the class
     */
    public static List<ConstantPair> constantPairsOf(ClassNode cn, String method) {
        List<ConstantPair> out = new ArrayList<>();
        for (ConstantPair pair : findConstantPairs(cn)) {
            if (method == null || method.equals(pair.method)) out.add(pair);
        }
        return out;
    }

    /**
     * Find the {@code (ciphertext, owner)} pairs of the numeric ciphers.
     *
     * <p>The integer and long ciphers xor the value with a key derived from the owner,
     * so the ciphertext has no shape that identifies it. What identifies it is its
     * position: the protector emits the ciphertext literal directly in front of the
     * owner literal that feeds the same decryptor call. A flattening pass may move the
     * two apart, so a method that contains exactly one owner literal and exactly one
     * numeric literal is paired as well.</p>
     *
     * @return the pairs of the class, in the order they were found
     */
    public static List<NumericPair> findNumericPairs(ClassNode cn) {
        List<NumericPair> out = new ArrayList<>();
        if (cn == null || cn.methods == null) return out;
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            List<String> owners = new ArrayList<>();
            List<Long> numbers = new ArrayList<>();
            List<Boolean> wides = new ArrayList<>();
            AbstractInsnNode previous = null;
            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                if (insn instanceof LdcInsnNode ldc) {
                    if (previous instanceof LdcInsnNode prev
                            && (prev.cst instanceof Long || prev.cst instanceof Integer)
                            && isOwnerLiteral(ldc.cst)) {
                        out.add(new NumericPair(((Number) prev.cst).longValue(),
                                (String) ldc.cst, mn.name, prev.cst instanceof Long));
                    }
                    if (isOwnerLiteral(ldc.cst) && !owners.contains(ldc.cst)) owners.add((String) ldc.cst);
                    if (ldc.cst instanceof Long value) {
                        numbers.add(value);
                        wides.add(Boolean.TRUE);
                    } else if (ldc.cst instanceof Integer value) {
                        numbers.add(value.longValue());
                        wides.add(Boolean.FALSE);
                    }
                    previous = ldc;
                } else if (!(insn instanceof LabelNode)
                        && !(insn instanceof LineNumberNode)
                        && !(insn instanceof FrameNode)) {
                    previous = null;
                }
            }
            if (numbers.size() == 1 && owners.size() == 1) {
                NumericPair pair = new NumericPair(numbers.get(0), owners.get(0), mn.name, wides.get(0));
                boolean known = false;
                for (NumericPair existing : out) {
                    if (existing.ciphertext == pair.ciphertext && existing.owner.equals(pair.owner)) {
                        known = true;
                        break;
                    }
                }
                if (!known) out.add(pair);
            }
        }
        return out;
    }

    // -----------------------------------------------------------------
    // Pattern 3: single-hop invokedynamic bootstrap
    // -----------------------------------------------------------------

    /**
     * Deliberate legacy fallback for direct callers of historical default-seed fixtures.
     * This does not inspect {@code BUILD_SEED} and is not suitable for current production
     * artifacts; use {@link #findIndySites(ClassNode, long)} with their protection seed.
     */
    public static List<IndySite> findIndySites(ClassNode cn) {
        return findIndySites(cn, DEFAULT_SEED);
    }

    /** Find invokedynamic sites and decrypt the bootstrap's static argument. */
    public static List<IndySite> findIndySites(ClassNode cn, long protectionSeed) {
        List<IndySite> out = new ArrayList<>();
        if (cn == null || cn.methods == null) return out;
        // The shape based constants of the class. They are the fallback for a flattened
        // method, where the literals that feed the decryptor call are no longer next to
        // the call but can still be recognised by their shape.
        List<ConstantPair> pairs = findConstantPairs(cn);
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (!(insn instanceof InvokeDynamicInsnNode indy)) continue;
                if (indy.bsm == null || !BSM.equals(indy.bsm.getOwner())) continue;
                Object[] bsmArgs = indy.bsmArgs;
                String rawSelector = bsmArgs != null && bsmArgs.length > 0 && bsmArgs[0] instanceof String s
                        ? s : null;
                // The selector is encrypted in the protected artifact (see
                // CipherKit.aegisj$protectSelector); decrypt it with the protection seed so
                // the simulator can still follow the hop target.
                String spec = rawSelector == null ? null
                        : com.aegisj.rt.CipherKit.aegisj$unprotectSelector(rawSelector, protectionSeed);
                if (spec != null && spec.isEmpty()) spec = null;
                String hopTarget = null;
                MethodInsnNode hopDecryptor = null;
                if (spec != null && spec.contains("::")) {
                    hopTarget = spec.substring(spec.indexOf("::") + 2);
                    for (MethodNode candidate : cn.methods) {
                        if (!candidate.name.equals(hopTarget) || candidate.instructions == null) continue;
                        for (AbstractInsnNode inner : candidate.instructions.toArray()) {
                            if (inner instanceof MethodInsnNode m
                                    && m.getOpcode() == Opcodes.INVOKESTATIC
                                    && m.owner != null && m.owner.startsWith("com/aegisj/rt/")
                                    && DECRYPT_DESCS.contains(m.desc)
                                    && !NON_DECRYPTOR_NAMES.contains(m.name)) {
                                hopDecryptor = m;
                                break;
                            }
                        }
                        if (hopDecryptor != null) break;
                    }
                }
                String decoded = null;
                if (bsmArgs != null && bsmArgs.length > 1 && bsmArgs[1] instanceof String token) {
                    decoded = reimplementedFastString(token, protectionSeed, cn.name);
                }
                List<Object> callArgs = hopDecryptor == null ? null
                        : resolveCallArgs(insn, indy.desc, cn, mn, pairs);
                out.add(new IndySite(cn.name, indy.name, indy.desc,
                        indy.bsm.getOwner(), indy.bsm.getName(), spec, decoded,
                        hopTarget, callArgs, hopDecryptor));
            }
        }
        return out;
    }

    /**
     * The arguments that feed the hop helper of an invokedynamic site.
     *
     * <p>Two strategies are used, in this order:</p>
     * <ol>
     *   <li>the proximity scan, which works on a method that was not flattened - the
     *       literals sit right in front of the call;</li>
     *   <li>the shape based scan, which recognises the token and the owner by their
     *       shape wherever the control-flow pass moved them.</li>
     * </ol>
     *
     * <p>The proximity result is only accepted when it really looks like a constant
     * pair: a flattened method puts the guard bait in front of the call, and the bait
     * would otherwise be mistaken for the token.</p>
     */
    private static List<Object> resolveCallArgs(AbstractInsnNode indy, String indyDesc,
                                                ClassNode cn, MethodNode mn,
                                                List<ConstantPair> pairs) {
        List<Object> nearby = collectLiteralArgs(indy, indyDesc, cn);
        Type[] params = Type.getArgumentTypes(indyDesc);
        boolean numeric = params.length > 0
                && (params[0].getSort() == Type.LONG || params[0].getSort() == Type.INT);
        if (!numeric && nearby != null && nearby.size() >= 2
                && isTokenLiteral(nearby.get(0)) && isOwnerLiteral(nearby.get(1))) {
            return nearby;
        }
        // The shape based fallback: the pair of the method that contains the site, and
        // then the pair of the class.
        if (numeric) {
            NumericPair chosen = numericPairOf(cn, mn);
            if (chosen == null) return nearby;
            return List.of(Long.valueOf(chosen.ciphertext), chosen.owner);
        }
        List<ConstantPair> local = constantPairsOf(cn, mn == null ? null : mn.name);
        ConstantPair chosen = local.isEmpty() ? null : local.get(0);
        if (chosen == null && !pairs.isEmpty()) chosen = pairs.get(0);
        if (chosen == null) return nearby;
        return List.of(chosen.token, chosen.owner);
    }

    /** The numeric constant pair of a method, or of the class when the method has none. */
    private static NumericPair numericPairOf(ClassNode cn, MethodNode mn) {
        String method = mn == null ? null : mn.name;
        for (NumericPair pair : findNumericPairs(cn)) {
            if (method == null || method.equals(pair.method)) return pair;
        }
        return null;
    }

    // -----------------------------------------------------------------
    // Recovery: reflective replay + clean-room CipherKit reimplementation
    // -----------------------------------------------------------------

    /**
     * Historical default for deliberately legacy direct callers only. This is not a production
     * protection seed and is never substituted when an explicit recovery seed is required.
     */
    public static final long DEFAULT_SEED = 0x5DEECE66DL;

    /**
     * Try to reconstruct one plaintext. {@code protectionSeed} is the artifact's explicit
     * cryptographic root (normally {@code Config.protectionSeed}), not its public build identifier.
     * {@code expected} is optional ground truth used only to validate a candidate, never to locate
     * a constant.
     */
    public static Recovery recover(DecryptorSite site, ClassLoader loader, long protectionSeed,
                                   Set<String> expected) {
        Recovery r = reflectiveReplay(site, loader);
        if (r != null && acceptable(r.plaintext, expected)) return r;

        String reimplemented = reimplementedReplay(site, protectionSeed, expected);
        if (reimplemented != null) {
            return new Recovery(reimplemented, "cipherkit-reimplementation");
        }
        return null;
    }

    /** Replay the recognised call against the decryptor injected in the protected JAR. */
    private static Recovery reflectiveReplay(DecryptorSite site, ClassLoader loader) {
        try {
            Class<?> owner = loader.loadClass(site.owner.replace('/', '.'));
            Type[] params = Type.getArgumentTypes(site.desc);
            Class<?>[] types = new Class<?>[params.length];
            for (int i = 0; i < params.length; i++) types[i] = javaClass(params[i], loader);
            Method m = owner.getDeclaredMethod(site.name, types);
            m.setAccessible(true);
            Object result = m.invoke(null, site.args.toArray());
            String text = String.valueOf(result);
            if (result == null) return null;
            return new Recovery(text, "reflective-replay");
        } catch (Throwable t) {
            return null;
        }
    }

    /** Clean-room reconstruction of CipherKit's stateless primitives. */
    private static String reimplementedReplay(DecryptorSite site, long protectionSeed,
                                             Set<String> expected) {
        try {
            switch (site.kind) {
                case "STRING" -> {
                    if (site.args.isEmpty() || !(site.args.get(0) instanceof String token)) return null;
                    String owner = site.args.size() > 1 && site.args.get(1) instanceof String o ? o : site.owner;
                    for (String candidate : reimplementedStrings(token, protectionSeed,
                            keyOwnerFor(site, owner))) {
                        if (acceptable(candidate, expected)) return candidate;
                    }
                    return null;
                }
                case "INT" -> {
                    if (site.args.isEmpty() || !(site.args.get(0) instanceof Integer ct)) return null;
                    String owner = site.args.size() > 1 && site.args.get(1) instanceof String o ? o : site.owner;
                    String candidate = Integer.toString(reimplementedInt(ct, protectionSeed,
                            keyOwnerFor(site, owner)));
                    return acceptable(candidate, expected) ? candidate : null;
                }
                case "LONG" -> {
                    if (site.args.isEmpty() || !(site.args.get(0) instanceof Long ct)) return null;
                    String owner = site.args.size() > 1 && site.args.get(1) instanceof String o ? o : site.owner;
                    String candidate = Long.toString(reimplementedLong(ct, protectionSeed,
                            keyOwnerFor(site, owner)));
                    return acceptable(candidate, expected) ? candidate : null;
                }
                default -> {
                    return null;
                }
            }
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * The key owner a decryptor really uses.
     *
     * <p>The caller-checked decryptors ({@code sc}, {@code ic}, {@code jc}) mix the
     * expected caller into the key owner, exactly as the runtime does:
     * {@code owner + "#caller:" + expectedCaller}. The plain decryptors use the owner
     * unchanged. An analyst reads the suffix out of the injected runtime, so the
     * simulator derives it instead of guessing.</p>
     */
    private static String keyOwnerFor(DecryptorSite site, String owner) {
        String name = site.name;
        boolean checked = "sc".equals(name) || "ic".equals(name) || "jc".equals(name);
        if (!checked) return owner;
        String expectedCaller = null;
        if (site.args.size() > 2 && site.args.get(2) instanceof String s) expectedCaller = s;
        if (expectedCaller == null) expectedCaller = owner.replace('/', '.');
        return owner + "#caller:" + expectedCaller;
    }

    /** A recovered value must be printable and (when supplied) match the known plaintext. */
    private static boolean acceptable(String text, Set<String> expected) {
        if (text == null || text.isEmpty()) return false;
        if (text.contains("\u0000") || text.contains("aegisj")) return false;
        int printable = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 0x20 && c < 0x7f) printable++;
        }
        if ((double) printable / text.length() < 0.95) return false;
        return expected == null || expected.isEmpty() || expected.contains(text);
    }

    private static Class<?> javaClass(Type t, ClassLoader loader) throws ClassNotFoundException {
        return switch (t.getSort()) {
            case Type.BOOLEAN -> boolean.class;
            case Type.BYTE -> byte.class;
            case Type.CHAR -> char.class;
            case Type.SHORT -> short.class;
            case Type.INT -> int.class;
            case Type.LONG -> long.class;
            case Type.FLOAT -> float.class;
            case Type.DOUBLE -> double.class;
            case Type.VOID -> void.class;
            case Type.ARRAY -> Class.forName(t.getDescriptor().replace('/', '.'), false, loader);
            default -> loader.loadClass(t.getClassName());
        };
    }

    // -----------------------------------------------------------------
    // Clean-room CipherKit primitives (no dependency on com.aegisj.rt)
    // -----------------------------------------------------------------

    /** Stateless integer replay using an explicitly supplied protection seed. */
    public static int reimplementedInt(int ct, long protectionSeed, String owner) {
        return ct ^ (int) mix(protectionSeed, owner);
    }

    /** Stateless long replay using an explicitly supplied protection seed. */
    public static long reimplementedLong(long ct, long protectionSeed, String owner) {
        return ct ^ mix(protectionSeed, owner + "#long");
    }

    /**
     * Fast-tier rolling decrypt, used for the indy bootstrap's static argument. The supplied
     * protection seed and owner are explicit; no public build-seed lookup or fallback occurs.
     */
    public static String reimplementedFastString(String token, long protectionSeed, String owner) {
        List<String> candidates = reimplementedStrings(token, protectionSeed, owner);
        for (String candidate : candidates) {
            if (acceptable(candidate, null)) return candidate;
        }
        return candidates.isEmpty() ? null : candidates.get(0);
    }

    /**
     * The candidate plaintexts of a token under every key domain the protector can use.
     *
     * <p>Exactly one of them is the real plaintext; the others are noise. The caller keeps
     * the acceptable one, which is what an analyst does after reading the domain selector
     * out of the injected {@code CipherKit}.</p>
     */
    private static List<String> reimplementedStrings(String token, long protectionSeed, String owner) {
        List<String> out = new ArrayList<>();
        try {
            byte[] blob = Base64.getUrlDecoder().decode(token);
            if (blob.length < MAGIC.length + 1) return out;
            for (int i = 0; i < MAGIC.length; i++) if (blob[i] != MAGIC[i]) return out;
            int tier = blob[MAGIC.length] & 0xFF;
            int ivLen = tier == 1 ? 0 : 12;
            if (blob.length < MAGIC.length + 1 + ivLen) return out;
            byte[] iv = Arrays.copyOfRange(blob, MAGIC.length + 1, MAGIC.length + 1 + ivLen);
            byte[] ct = Arrays.copyOfRange(blob, MAGIC.length + 1 + ivLen, blob.length);
            for (String algoDomain : ALGO_DOMAINS) {
                byte[] key = derivedKey(protectionSeed, owner, tier, algoDomain);
                byte[] pt = tier == 1 ? rolling(ct, key) : aesGcm(ct, key, iv);
                out.add(new String(pt, StandardCharsets.UTF_8));
            }
        } catch (Throwable ignored) {
            // A malformed token simply yields no candidate.
        }
        return out;
    }

    /**
     * Reconstructs the default native-root KDF domain. The domain constant is independent of the
     * supplied protection seed; non-default native bootstrap/interpreter flags need a matching
     * clean-room implementation and are not inferred here.
     */
    private static byte[] derivedKey(long protectionSeed, String owner, int tier, String algoDomain) {
        byte[] base = sha256Bytes((protectionSeed + "|" + owner + "|" + tier + algoDomain)
                .getBytes(StandardCharsets.UTF_8));
        byte[] root = nativeRoot(protectionSeed, owner, tier);
        return sha256Bytes(concat(base, NATIVE_ROOT_DOMAIN.getBytes(StandardCharsets.US_ASCII), root));
    }

    private static byte[] nativeRoot(long protectionSeed, String owner, int tier) {
        byte[] key = sha256Bytes((protectionSeed + "|aegisj-native-key|" + owner + "|" + tier)
                .getBytes(StandardCharsets.UTF_8));
        byte[] nonce = Arrays.copyOf(sha256Bytes((protectionSeed + "|aegisj-native-nonce|" + owner + "|" + tier)
                .getBytes(StandardCharsets.UTF_8)), 12);
        byte[] input = sha256Bytes((protectionSeed + "|aegisj-native-input|" + owner + "|" + tier)
                .getBytes(StandardCharsets.UTF_8));
        return chaCha20(key, nonce, input);
    }

    private static byte[] rolling(byte[] data, byte[] key) {
        byte[] out = data.clone();
        int s = 0;
        for (byte k : key) s = (s + (k & 0xFF)) & 0xFF;
        for (int i = 0; i < out.length; i++) {
            int k = ((key[i % key.length] & 0xFF) + s + i * 31) & 0xFF;
            int v = out[i] & 0xFF;
            out[i] = (byte) ((((v >>> 3) | (v << 5)) & 0xFF) ^ k);
        }
        return out;
    }

    private static byte[] aesGcm(byte[] ct, byte[] key, byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        return c.doFinal(ct);
    }

    public static long mix(long seed, String value) {
        long h = seed ^ 0x9E3779B97F4A7C15L;
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            h ^= b & 0xFFL;
            h *= 0xFF51AFD7ED558CCDL;
            h ^= h >>> 33;
        }
        h ^= h >>> 33;
        h *= 0xC4CEB9FE1A85EC53L;
        h ^= h >>> 33;
        return h;
    }

    private static byte[] sha256Bytes(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] concat(byte[] a, byte[] b, byte[] c) {
        byte[] out = new byte[a.length + b.length + c.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        System.arraycopy(c, 0, out, a.length + b.length, c.length);
        return out;
    }

    /** Minimal ChaCha20 block function, byte-identical to AegisJ's native-root fallback. */
    private static byte[] chaCha20(byte[] key, byte[] nonce, byte[] input) {
        final int[] tau = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
        int[] state = new int[16];
        System.arraycopy(tau, 0, state, 0, 4);
        for (int i = 0; i < 8; i++) {
            state[4 + i] = (key[4 * i] & 0xFF) | ((key[4 * i + 1] & 0xFF) << 8)
                    | ((key[4 * i + 2] & 0xFF) << 16) | ((key[4 * i + 3] & 0xFF) << 24);
        }
        state[12] = 0;
        for (int i = 0; i < 3; i++) {
            state[13 + i] = (nonce[4 * i] & 0xFF) | ((nonce[4 * i + 1] & 0xFF) << 8)
                    | ((nonce[4 * i + 2] & 0xFF) << 16) | ((nonce[4 * i + 3] & 0xFF) << 24);
        }
        byte[] out = new byte[input.length];
        byte[] block = new byte[64];
        int counter = 0;
        for (int offset = 0; offset < input.length; offset += 64) {
            state[12] = counter++;
            int[] w = state.clone();
            for (int round = 0; round < 10; round++) {
                qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13);
                qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15);
                qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12);
                qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) {
                int v = w[i] + state[i];
                block[4 * i] = (byte) v;
                block[4 * i + 1] = (byte) (v >>> 8);
                block[4 * i + 2] = (byte) (v >>> 16);
                block[4 * i + 3] = (byte) (v >>> 24);
            }
            int n = Math.min(64, input.length - offset);
            for (int i = 0; i < n; i++) out[offset + i] = (byte) (input[offset + i] ^ block[i]);
        }
        return out;
    }

    private static void qr(int[] w, int a, int b, int c, int d) {
        w[a] += w[b]; w[d] ^= w[a]; w[d] = rotl(w[d], 16);
        w[c] += w[d]; w[b] ^= w[c]; w[b] = rotl(w[b], 12);
        w[a] += w[b]; w[d] ^= w[a]; w[d] = rotl(w[d], 8);
        w[c] += w[d]; w[b] ^= w[c]; w[b] = rotl(w[b], 7);
    }

    private static int rotl(int x, int n) {
        return (x << n) | (x >>> (32 - n));
    }

    /**
     * Count anti-AI polymorphic decryptor call sites. These shapes derive the key owner from
     * an ordinal/variant rather than a literal next to the call, so the classic pattern
     * cannot replay them; they are recorded as evidence that hardening is active.
     */
    public static int countPolymorphicSites(ClassNode cn) {
        int count = 0;
        if (cn == null || cn.methods == null) return 0;
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (insn instanceof MethodInsnNode m
                        && m.owner != null && m.owner.startsWith("com/aegisj/rt/")
                        && (m.name.equals("direct") || m.name.equals("reflective")
                            || m.name.equals("sequence") || m.name.equals("decode"))) {
                    count++;
                }
                if (insn instanceof InvokeDynamicInsnNode indy && indy.bsm != null
                        && indy.bsm.getOwner().startsWith("com/aegisj/rt/")
                        && indy.bsm.getName().equals("indyBootstrap")) {
                    count++;
                }
            }
        }
        return count;
    }

    /** Helper used by the analyzer to build a frequency map of repeated signatures. */
    public static Map<String, Integer> signatureCounts(List<DecryptorSite> sites) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (DecryptorSite s : sites) counts.merge(s.signature(), 1, Integer::sum);
        return counts;
    }

    /** A small vocabulary used for the "name meaningfulness" part of readability scoring. */
    private static final Set<String> MEANINGFUL_WORDS = Set.of(
            "sample", "main", "check", "license", "secret", "handshake", "hello",
            "reflective", "greetings", "expected", "magic", "big", "value", "key",
            "string", "format", "print", "validate", "verify", "runtime", "decode",
            "decrypt", "get", "set", "is", "run", "apply", "call", "method", "class");

    public static boolean meaningfulName(String name) {
        if (name == null || name.length() < 3) return false;
        if (name.startsWith("aegisj$") || name.startsWith("\u03bb$")) return false;
        String lower = name.toLowerCase(java.util.Locale.ROOT).replace('$', ' ').replace('_', ' ');
        for (String part : lower.split("[^a-z]+")) {
            if (MEANINGFUL_WORDS.contains(part)) return true;
        }
        // English-looking identifiers that are not a single hex blob are treated as readable.
        if (name.matches("[A-Za-z][A-Za-z0-9]{3,}") && !name.matches("[0-9a-fA-F]{6,}")) return true;
        return false;
    }

    /** Set of bait/artifact markers that a decompiler-style view exposes to an LLM. */
    public static int countDecoyArtifacts(List<ClassNode> classes, Set<String> resources) {
        int count = 0;
        for (String r : resources) {
            String lower = r.toLowerCase(java.util.Locale.ROOT);
            if (lower.contains("source-map") || lower.contains("decoy") || lower.contains("changelog")) count++;
        }
        Set<String> seen = new HashSet<>();
        for (ClassNode cn : classes) {
            if (cn == null || cn.name == null || !seen.add(cn.name)) continue;
            String lower = cn.name.toLowerCase(java.util.Locale.ROOT);
            if (lower.contains("decoy") || lower.contains("bait") || lower.contains("fake")) count++;
            if (cn.fields != null) {
                for (var f : cn.fields) {
                    if (f.value instanceof String s
                            && (s.equals("hunter2") || s.toLowerCase(java.util.Locale.ROOT).contains("password"))) {
                        count++;
                        break;
                    }
                }
            }
        }
        return count;
    }
}
