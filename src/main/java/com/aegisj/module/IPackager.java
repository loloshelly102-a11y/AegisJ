package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.rt.AegisClassLoader;
import com.aegisj.rt.AegisHiddenLoader;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Module I — packager and integrity sealer (plan.md 2.3/I).
 *
 * <p>This pass is ALWAYS enabled: even when archive packing is off it must call
 * {@link GIntegrityInjector#seal} so the placeholders planted by module G are finalized after
 * every class-changing pass (notably module H) has run.</p>
 *
 * <p>The runtime package {@code com/aegisj/rt/**} is deliberately kept as cleartext classes —
 * {@code AegisBootstrap} must be loadable by the stock JVM to bootstrap the custom loader.
 * Every other class is serialized, AES-GCM-encrypted with the independent protection seed and
 * stored as a Base64 token under {@code aegisj-payload/}. When {@code customClassLoader} is enabled the cleartext
 * copies are removed; otherwise they are retained so the JAR still runs on a normal loader.</p>
 */
public final class IPackager implements Pass {

    /** ITEM G: owner domain for the encrypted hidden entry-point payload. */
    private static final String HIDDEN_OWNER = "app-hidden";
    private static final String HIDDEN_DEFINE = "aegisj$hiddenDefine";
    /** Nested runtime helpers that the fixed Injector class list may not yet include. */
    private static final String[] NESTED_RUNTIME_CLASSES = {
            "com/aegisj/rt/CipherKit$InlinedChaCha"
    };
    private static final String RT = "com/aegisj/rt/";
    private static final String CIPHER_KIT = "com/aegisj/rt/CipherKit";
    private static final String BOOTSTRAP = "com.aegisj.rt.AegisBootstrap";
    private static final String HIDDEN_LOADER = "com/aegisj/rt/AegisHiddenLoader";
    private static final String PAYLOAD_OWNER = "app";
    /** Runtime facade class that carries the first half of the payload KDF salt. */
    private static final String RUNTIME_FACADE = "com/aegisj/rt/AegisRuntime";
    /** Custom loader class that carries the second half of the payload KDF salt. */
    private static final String CLASS_LOADER = "com/aegisj/rt/AegisClassLoader";
    /** Field names of the two salt halves inside each of the two classes above. */
    private static final String FACADE_SALT_A = "aegisj$payloadSaltA";
    private static final String FACADE_SALT_B = "aegisj$payloadSaltB";
    private static final String LOADER_SALT_A = "aegisj$loaderSaltA";
    private static final String LOADER_SALT_B = "aegisj$loaderSaltB";
    /** META-INF/versions/&lt;n&gt;/...class */
    private static final Pattern MULTI_RELEASE = Pattern.compile(
            "^(META-INF/versions/(\\d+)/(.+\\.class))$");

    /**
     * Derive one 16-byte half of the per-build salt used by the payload key derivation.
     *
     * <p>Deterministic in the protection seed, so a build stays reproducible when the
     * protection seed is pinned, and different for every different domain so the two
     * halves are independent values.</p>
     */
    public static byte[] payloadSaltHalf(long seed, String domain) throws AegisException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(("aegisj-payload-salt|" + domain + "|").getBytes(StandardCharsets.UTF_8));
            byte[] seedBytes = new byte[8];
            for (int i = 0; i < 8; i++) {
                seedBytes[i] = (byte) (seed >>> (8 * (7 - i)));
            }
            md.update(seedBytes);
            // The runtime facades store their half as two longs, so the half is exactly
            // 16 bytes long. The digest is longer, so it is truncated - a truncation of a
            // SHA-256 output still carries 128 bits of entropy.
            byte[] digest = md.digest();
            byte[] half = new byte[16];
            System.arraycopy(digest, 0, half, 0, 16);
            return half;
        } catch (Exception e) {
            throw new AegisException("cannot derive the payload salt", e);
        }
    }

    /**
     * Configure the build JVM's payload salt halves.
     *
     * <p>Called before the pass pipeline runs, because the virtualizer and the multi-release
     * hardener encrypt payload fragments before the packager gets a chance to touch
     * anything. The build JVM must derive exactly the same key as the emitted runtime.</p>
     */
    public static void configureBuildSaltHalves(long seed) throws AegisException {
        com.aegisj.rt.AegisRuntime.aegisj$configurePayloadSaltHalf(payloadSaltHalf(seed, "runtime"));
        AegisClassLoader.aegisj$configureLoaderSaltHalf(payloadSaltHalf(seed, "loader"));
    }

    /**
     * Bake the two salt halves into the two emitted protector classes.
     *
     * <p>Each half lives in a different class, so reading a single protector class does not
     * reveal the complete salt. The values are written as two {@code long} constants rather
     * than as a string, so the structure-hiding pass cannot mangle them.</p>
     */
    private static void bakePayloadSalt(Workspace ws, Config cfg) throws AegisException {
        long seed = cfg.cryptographicSeed();
        bakeSaltHalf(ws, RUNTIME_FACADE, FACADE_SALT_A, FACADE_SALT_B,
                payloadSaltHalf(seed, "runtime"));
        bakeSaltHalf(ws, CLASS_LOADER, LOADER_SALT_A, LOADER_SALT_B,
                payloadSaltHalf(seed, "loader"));
    }

    private static void bakeSaltHalf(Workspace ws, String internalName, String fieldA,
                                     String fieldB, byte[] half) throws AegisException {
        ClassNode cn = ws.classes.get(internalName);
        if (cn == null) return; // no injected runtime: nothing to bake into
        MethodNode clinit = ensureClinit(cn);
        removeSaltBaking(clinit, internalName, fieldA, fieldB);
        InsnList init = new InsnList();
        init.add(new LdcInsnNode(longValue(half, 0)));
        init.add(new FieldInsnNode(Opcodes.PUTSTATIC, internalName, fieldA, "J"));
        init.add(new LdcInsnNode(longValue(half, 8)));
        init.add(new FieldInsnNode(Opcodes.PUTSTATIC, internalName, fieldB, "J"));
        insertBeforeReturn(clinit, init);
    }

    /** Drop a previously baked salt pair so repeated packaging does not stack them. */
    private static void removeSaltBaking(MethodNode clinit, String owner, String fieldA,
                                         String fieldB) {
        for (AbstractInsnNode insn = clinit.instructions.getFirst(); insn != null; ) {
            AbstractInsnNode next = insn.getNext();
            if (insn instanceof FieldInsnNode field
                    && field.getOpcode() == Opcodes.PUTSTATIC
                    && owner.equals(field.owner)
                    && (fieldA.equals(field.name) || fieldB.equals(field.name))) {
                AbstractInsnNode value = insn.getPrevious();
                clinit.instructions.remove(insn);
                if (value instanceof LdcInsnNode ldc && ldc.cst instanceof Long) {
                    clinit.instructions.remove(value);
                }
            }
            insn = next;
        }
    }

    /** Little-endian 8-byte value starting at {@code offset}. */
    private static long longValue(byte[] bytes, int offset) {
        long value = 0L;
        for (int i = 0; i < 8; i++) {
            value |= (bytes[offset + i] & 0xFFL) << (8 * i);
        }
        return value;
    }

    @Override
    public String id() {
        return "I-packager";
    }

    @Override
    public String name() {
        return "Packager / integrity sealer";
    }

    @Override
    public boolean enabled(Config config) {
        return true; // sealing is mandatory regardless of the archive setting
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Workspace ws = ctx.workspace;
        Config cfg = ctx.config;

        // Defensive: the injected runtime class list is maintained by another module; nested
        // helper classes it has not learned about yet must still be present in a packaged JAR,
        // otherwise decryption fails at runtime with NoClassDefFoundError.
        ensureNestedRuntimeClasses(ws);

        // Resolve the original entry point before any class is removed from the workspace.
        // On a repeated invocation the cleartext classes are already gone, so keep the
        // previously recorded value instead of falling back to a guessed name.
        String originalMain = ws.manifestAttributes.get("AegisJ-Main");
        if (originalMain == null || originalMain.isBlank()) {
            originalMain = findMainClass(ctx);
        }
        String mainInternal = originalMain.replace('.', '/');

        // ITEM G: the hidden class must be a nestmate of the *real* main class (private
        // members referenced by indy call sites live there). Inject a static helper into
        // that class before integrity seals it; the helper returns a full-privilege Lookup
        // on the main class, used at runtime to define the hidden copy.
        if (cfg.packager.enabled && cfg.packager.hiddenClass) {
            ClassNode mainNode = ws.classes.get(mainInternal);
            if (mainNode == null) {
                throw new AegisException("hiddenClass: missing main class " + originalMain);
            }
            addHiddenDefineMethod(mainNode);
            patchHiddenCallerChecks(ws);
        }

        // Fail closed when the payload is bound to a deployment secret that is not present:
        // producing an artifact nobody can decrypt is never the right answer.
        if (cfg.packager.enabled && cfg.packager.payloadSecret
                && com.aegisj.rt.CipherKit.payloadSecret() == null) {
            throw new AegisException("packager.payloadSecret is enabled but no deployment secret "
                    + "is available: set the '" + com.aegisj.rt.CipherKit.ENV_PROPERTY
                    + "' system property or the '" + com.aegisj.rt.CipherKit.ENV_VARIABLE
                    + "' environment variable");
        }

        // The emitted runtime must derive exactly the same payload key as this build, and no
        // single protector class may reveal the whole salt.
        bakePayloadSalt(ws, cfg);

        // ITEM A wiring: carry the native-root switches into the injected runtime itself so
        // build-time and runtime key/opcode derivation stay in the same domain. CipherKit's
        // initializer covers unpackaged application mains as well as the packaged bootstrap.
        configureNativeRuntime(ws, cfg);

        // Phase 2 of integrity: hashes are final only now.
        GIntegrityInjector.seal(ws);
        StatefulDecoderPass.seal(ws);
        ctx.metrics.increment("packager.sealed");

        if (!cfg.packager.enabled) {
            return;
        }

        int encrypted = 0;
        byte[] mainPlain = null;

        List<String> toRemove = new ArrayList<>();
        for (Map.Entry<String, ClassNode> entry : ws.classes.entrySet()) {
            String internalName = entry.getKey();
            if (internalName.startsWith(RT)
                    || internalName.startsWith("com/aegisj/j2c/")) {
                continue; // bootstrap runtime and the J2C loader stay cleartext
            }
            byte[] plain = JarWriter.serialize(entry.getValue(), ws);
            if (internalName.equals(mainInternal)) mainPlain = plain;
            String token = AegisClassLoader.encryptClassBytes(plain, cfg.cryptographicSeed(), PAYLOAD_OWNER);
            // The resource name is content-addressed: the JAR layout must not disclose the
            // application's package structure.
            ws.resources.put(AegisClassLoader.payloadResourceName(internalName),
                    token.getBytes(StandardCharsets.UTF_8));
            encrypted++;
            if (cfg.packager.customClassLoader) {
                toRemove.add(internalName);
            }
        }
        // Note: with archiveEncryption enabled but customClassLoader disabled we still write
        // the encrypted payload (as requested) but retain the cleartext classes so the JAR
        // remains runnable without the AegisJ loader. The bootstrap is always cleartext.
        for (String name : toRemove) {
            ws.classes.remove(name);
        }

        if (cfg.packager.multiReleaseHardening) {
            encrypted += encryptMultiRelease(ws, cfg);
        }

        // Manifest rewiring.
        ws.manifestAttributes.put("Main-Class", BOOTSTRAP);
        ws.manifestAttributes.put("AegisJ-Main", originalMain);
        if (cfg.integrity.neutralFailure) {
            ws.manifestAttributes.put("AegisJ-Neutral-Failure", "true");
        } else {
            ws.manifestAttributes.remove("AegisJ-Neutral-Failure");
        }

        if (cfg.packager.nativeBootstrap) {
            // Native bootstrap requires a real JNI agent. Advertising the Phase-3 placeholder
            // makes java -jar fail before AegisBootstrap can run, so only emit the manifest
            // hint when an implementation is actually present; otherwise keep the stock JVM
            // bootstrap and retain the descriptive resource.
            String nativeAgent = "com/aegisj/rt/AegisNativeAgent";
            if (ws.classes.containsKey(nativeAgent)) {
                ws.manifestAttributes.put("Launcher-Agent-Class", "com.aegisj.rt.AegisNativeAgent");
            } else {
                ws.manifestAttributes.remove("Launcher-Agent-Class");
            }
            ws.resources.put("aegisj-native-stub.md", NATIVE_STUB_NOTE.getBytes(StandardCharsets.UTF_8));
        }

        if (cfg.packager.hiddenClass) {
            // ITEM G: real hidden-class path. The entry point is serialized and encrypted
            // under a distinct resource namespace; AegisBootstrap detects the manifest flag
            // and asks AegisHiddenLoader to define it with Lookup.defineHiddenClass.
            ensureHiddenLoader(ws);
            if (mainPlain == null) {
                throw new AegisException("hiddenClass: cannot serialize main class " + originalMain);
            }
            String hiddenToken = AegisClassLoader.encryptClassBytes(mainPlain, cfg.cryptographicSeed(), HIDDEN_OWNER);
            ws.resources.put(AegisHiddenLoader.hiddenResourceName(mainInternal),
                    hiddenToken.getBytes(StandardCharsets.UTF_8));

            ws.manifestAttributes.put("AegisJ-HiddenClass", "true");
            ws.manifestAttributes.put("AegisJ-HiddenMain", originalMain);
            ctx.metrics.increment("packager.hiddenClass", 1);
        }

        ctx.metrics.increment("packager.encryptedClasses", encrypted);
    }

    /**
     * ITEM A: make CipherKit the single authority for runtime native flags. Its initializer
     * runs before every key/opcode operation, including unpackaged application execution.
     * The bootstrap only receives launcher properties; both injection points are updated in
     * place on repeated packaging.
     */
    private static void configureNativeRuntime(Workspace ws, Config cfg) throws AegisException {
        configureCipherKit(ws, cfg);
        configureBootstrapProperties(ws, cfg);
    }

    /** Append or update the single configuration call at the end of CipherKit's initializer. */
    private static void configureCipherKit(Workspace ws, Config cfg) throws AegisException {
        ClassNode cn = ws.classes.get(CIPHER_KIT);
        if (cn == null) return; // no injected runtime: no runtime key domain to configure
        MethodNode clinit = ensureClinit(cn);
        MethodInsnNode configure = null;
        for (AbstractInsnNode insn : clinit.instructions) {
            if (insn instanceof MethodInsnNode call
                    && CIPHER_KIT.equals(call.owner)
                    && "configureNativeFeatures".equals(call.name)
                    && "(ZZZ)V".equals(call.desc)) {
                configure = call;
                break;
            }
        }
        if (configure == null) {
            InsnList init = nativeFlagArguments(cfg);
            init.add(new MethodInsnNode(Opcodes.INVOKESTATIC, CIPHER_KIT,
                    "configureNativeFeatures", "(ZZZ)V", false));
            insertBeforeReturn(clinit, init);
        } else {
            AbstractInsnNode[] args = previousRealInstructions(configure, 3);
            setBooleanArgument(clinit, args[0], cfg.constants.chachaNativeRoot);
            setBooleanArgument(clinit, args[1], cfg.packager.nativeBootstrap);
            setBooleanArgument(clinit, args[2], cfg.virtualizer.nativeInterpreter);
        }

        // Wire constants.keyFromEnvironment / nonzeroDerivedIv / runtimeAlgorithmStrings and
        // packager.archiveEncryption into the injected CipherKit initializer. The build JVM
        // is configured by AegisJ.obfuscate with the identical four values.
        upsertBuildModes(clinit, cfg);
    }

    private static final String BUILD_MODES_DESC = "(ZZZZZ)V";

    private static void upsertBuildModes(MethodNode clinit, Config cfg) throws AegisException {
        boolean[] values = {
                cfg.constants.keyFromEnvironment,
                cfg.constants.nonzeroDerivedIv,
                cfg.constants.runtimeAlgorithmStrings,
                cfg.packager.archiveEncryption,
                cfg.packager.payloadSecret
        };
        MethodInsnNode call = null;
        for (AbstractInsnNode insn : clinit.instructions) {
            if (insn instanceof MethodInsnNode method
                    && CIPHER_KIT.equals(method.owner)
                    && "configureBuildModes".equals(method.name)
                    && BUILD_MODES_DESC.equals(method.desc)) {
                call = method;
                break;
            }
        }
        if (call == null) {
            InsnList init = booleanArguments(values);
            init.add(new MethodInsnNode(Opcodes.INVOKESTATIC, CIPHER_KIT,
                    "configureBuildModes", BUILD_MODES_DESC, false));
            insertBeforeReturn(clinit, init);
            return;
        }
        AbstractInsnNode[] args = previousRealInstructions(call, values.length);
        for (int i = 0; i < values.length; i++) {
            setBooleanArgument(clinit, args[i], values[i]);
        }
    }

    private static InsnList booleanArguments(boolean[] values) {
        InsnList args = new InsnList();
        for (boolean value : values) {
            args.add(new InsnNode(value ? Opcodes.ICONST_1 : Opcodes.ICONST_0));
        }
        return args;
    }

    /** Keep the packaged launcher's profile and FORTRESS properties in sync. */
    private static void configureBootstrapProperties(Workspace ws, Config cfg) {
        ClassNode cn = ws.classes.get("com/aegisj/rt/AegisBootstrap");
        if (cn == null) return;
        MethodNode clinit = ensureClinit(cn);
        upsertSystemProperty(clinit, "aegisj.profile", cfg.profile.name());
        upsertSystemProperty(clinit, "aegisj.native.requireForFortress",
                String.valueOf(cfg.nativeCfg.requireForFortress));
        upsertSystemProperty(clinit, "aegisj.neutralFailure",
                String.valueOf(cfg.integrity.neutralFailure));
    }

    private static InsnList nativeFlagArguments(Config cfg) {
        InsnList args = new InsnList();
        args.add(new InsnNode(cfg.constants.chachaNativeRoot ? Opcodes.ICONST_1 : Opcodes.ICONST_0));
        args.add(new InsnNode(cfg.packager.nativeBootstrap ? Opcodes.ICONST_1 : Opcodes.ICONST_0));
        args.add(new InsnNode(cfg.virtualizer.nativeInterpreter ? Opcodes.ICONST_1 : Opcodes.ICONST_0));
        return args;
    }

    private static MethodNode ensureClinit(ClassNode cn) {
        for (MethodNode method : cn.methods) {
            if ("<clinit>".equals(method.name) && "()V".equals(method.desc)) return method;
        }
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.instructions.add(new InsnNode(Opcodes.RETURN));
        cn.methods.add(clinit);
        return clinit;
    }

    private static void insertBeforeReturn(MethodNode method, InsnList instructions) {
        for (AbstractInsnNode insn : method.instructions) {
            if (insn.getOpcode() == Opcodes.RETURN) {
                method.instructions.insertBefore(insn, instructions);
                return;
            }
        }
        method.instructions.add(instructions);
        method.instructions.add(new InsnNode(Opcodes.RETURN));
    }

    private static AbstractInsnNode[] previousRealInstructions(AbstractInsnNode anchor, int count) {
        AbstractInsnNode[] result = new AbstractInsnNode[count];
        AbstractInsnNode current = anchor.getPrevious();
        for (int i = count - 1; i >= 0; i--) {
            while (current != null && current.getOpcode() < 0) current = current.getPrevious();
            if (current == null) {
                throw new IllegalStateException("missing native configuration argument");
            }
            result[i] = current;
            current = current.getPrevious();
        }
        return result;
    }

    private static void setBooleanArgument(MethodNode method, AbstractInsnNode argument, boolean value)
            throws AegisException {
        int opcode = value ? Opcodes.ICONST_1 : Opcodes.ICONST_0;
        if (argument instanceof InsnNode
                && (argument.getOpcode() == Opcodes.ICONST_0 || argument.getOpcode() == Opcodes.ICONST_1)) {
            method.instructions.set(argument, new InsnNode(opcode));
            return;
        }
        if (argument instanceof LdcInsnNode ldc && ldc.cst instanceof Integer
                && (ldc.cst.equals(Integer.valueOf(0)) || ldc.cst.equals(Integer.valueOf(1)))) {
            ldc.cst = Integer.valueOf(value ? 1 : 0);
            return;
        }
        throw new AegisException("invalid injected native configuration argument");
    }

    private static void upsertSystemProperty(MethodNode clinit, String key, String value) {
        for (AbstractInsnNode insn : clinit.instructions) {
            if (!(insn instanceof LdcInsnNode ldc) || !key.equals(ldc.cst)) continue;
            AbstractInsnNode valueNode = nextRealInstruction(ldc);
            AbstractInsnNode call = valueNode == null ? null : nextRealInstruction(valueNode);
            AbstractInsnNode pop = call == null ? null : nextRealInstruction(call);
            if (valueNode instanceof LdcInsnNode
                    && call instanceof MethodInsnNode method
                    && "java/lang/System".equals(method.owner)
                    && "setProperty".equals(method.name)
                    && "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;".equals(method.desc)
                    && pop != null && pop.getOpcode() == Opcodes.POP) {
                clinit.instructions.set(valueNode, new LdcInsnNode(value));
                return;
            }
        }
        InsnList property = new InsnList();
        property.add(new LdcInsnNode(key));
        property.add(new LdcInsnNode(value));
        property.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System",
                "setProperty", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false));
        property.add(new InsnNode(Opcodes.POP));
        insertBeforeReturn(clinit, property);
    }

    private static AbstractInsnNode nextRealInstruction(AbstractInsnNode anchor) {
        AbstractInsnNode current = anchor.getNext();
        while (current != null && current.getOpcode() < 0) current = current.getNext();
        return current;
    }

    /** Encrypts versioned class resources and moves them under the payload namespace. */
    private static int encryptMultiRelease(Workspace ws, Config cfg) {
        List<String> versioned = new ArrayList<>();
        for (String key : ws.resources.keySet()) {
            if (MULTI_RELEASE.matcher(key).matches()) {
                versioned.add(key);
            }
        }
        int count = 0;
        for (String key : versioned) {
            Matcher m = MULTI_RELEASE.matcher(key);
            if (!m.matches()) continue; // defensive: key set is stable here
            byte[] plain = ws.resources.get(key);
            String token = AegisClassLoader.encryptClassBytes(plain, cfg.cryptographicSeed(), PAYLOAD_OWNER);
            // The version prefix stays distinct, the class name becomes a neutral digest.
            String internal = m.group(3).substring(0, m.group(3).length() - ".class".length());
            String dest = AegisClassLoader.multiReleaseResourceName(
                    Integer.parseInt(m.group(2)), internal);
            ws.resources.put(dest, token.getBytes(StandardCharsets.UTF_8));
            ws.resources.remove(key);
            count++;
        }
        return count;
    }

    /**
     * Locates the application entry point after the renamer has run.
     *
     * <p>The renamer obfuscates the main class like every other application class, so the
     * name the input JAR declared has to be mapped through the renamer's class map. The
     * manifest attribute is authoritative: when the input declares {@code Main-Class}, that
     * is the entry point, and scanning for "a class with a main method" would be ambiguous
     * as soon as the application ships more than one.</p>
     */
    private static String findMainClass(PassContext ctx) {
        Workspace ws = ctx.workspace;
        Config cfg = ctx.config;

        // 1. Explicitly configured entry points.
        for (String entry : cfg.entryPoints) {
            if (entry == null || entry.isBlank()) continue;
            String binary = entry.replace('/', '.');
            if (binary.endsWith(".class")) {
                binary = binary.substring(0, binary.length() - 6);
            }
            String internal = ctx.resolveClassName(binary.replace('.', '/'));
            if (ws.classes.containsKey(internal)) {
                return internal.replace('/', '.');
            }
        }

        // 2. The entry point the input JAR declared, mapped through the renamer.
        String manifestMain = ws.manifestAttributes.get("Main-Class");
        if (manifestMain != null && !manifestMain.isBlank()) {
            String internal = ctx.resolveClassName(manifestMain.trim().replace('.', '/'));
            if (ws.classes.containsKey(internal)) {
                return internal.replace('/', '.');
            }
        }

        // 3. Fall back to the first class with a public static main method.
        for (ClassNode cn : ws.classes.values()) {
            for (MethodNode m : cn.methods) {
                if ("main".equals(m.name) && "([Ljava/lang/String;)V".equals(m.desc)
                        && (m.access & Opcodes.ACC_STATIC) != 0
                        && (m.access & Opcodes.ACC_PUBLIC) != 0) {
                    return cn.name.replace('/', '.');
                }
            }
        }
        return "com.aegisj.user.Main";
    }

    private static final String NATIVE_STUB_NOTE = String.join(System.lineSeparator(),
            "# AegisJ native bootstrap stub (Phase-3 deliverable)",
            "",
            "When a real agent class is present, Launcher-Agent-Class points at it. It must:",
            "  1. export Java_com_aegisj_rt_AegisNativeAgent_Attach",
            "  2. obtain the JNIEnv and locate aegisj-payload/<name>.class resources",
            "  3. AES-GCM-decrypt each token with the runtime protection seed and define it via DefineClass",
            "  4. invoke the class named by the AegisJ-Main manifest attribute",
            "",
            "No native bytes are shipped by AegisJ; supply your own compiled stub if you enable",
            "packager.nativeBootstrap. Without it the cleartext AegisBootstrap is used instead."
    );

    /**
     * Hidden classes carry a {@code /0x...} suffix in {@code Class.getName()}, so the
     * caller-derived decryptors in AegisRuntime can no longer match their expected caller
     * name. In hidden mode, short-circuit the caller check when the bootstrap has signalled
     * that the hidden-class path is active; decryption keys are unaffected (they use the
     * static owner strings compiled into the call sites).
     */
    private static void patchHiddenCallerChecks(Workspace ws) {
        ClassNode rt = ws.classes.get("com/aegisj/rt/AegisRuntime");
        if (rt == null) return;
        for (MethodNode mn : rt.methods) {
            if (!"callerIs".equals(mn.name) || mn.instructions == null
                    || mn.instructions.getFirst() == null) continue;
            InsnList pre = new InsnList();
            LabelNode normal = new LabelNode();
            pre.add(new LdcInsnNode("aegisj.hiddenClass"));
            pre.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System", "getProperty",
                    "(Ljava/lang/String;)Ljava/lang/String;", false));
            pre.add(new JumpInsnNode(Opcodes.IFNULL, normal));
            pre.add(new InsnNode(Opcodes.ICONST_1));
            pre.add(new InsnNode(Opcodes.IRETURN));
            pre.add(normal);
            mn.instructions.insertBefore(mn.instructions.getFirst(), pre);
        }
    }

    /**
     * Inject {@code public static Class<?> aegisj$hiddenDefine(byte[])} into the main class.
     * Called reflectively at runtime, its {@code MethodHandles.lookup()} resolves to a
     * full-privilege Lookup on the main class itself, so the hidden copy defined from the
     * supplied bytes becomes a NESTMATE of the main class and can access its private members.
     */
    private static void addHiddenDefineMethod(ClassNode cn) {
        for (MethodNode existing : cn.methods) {
            if (HIDDEN_DEFINE.equals(existing.name)) return;
        }
        String option = "java/lang/invoke/MethodHandles$Lookup$ClassOption";
        String lookup = "java/lang/invoke/MethodHandles$Lookup";
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                HIDDEN_DEFINE, "([B)Ljava/lang/Class;", null, null);
        org.objectweb.asm.tree.InsnList il = mn.instructions;
        il.add(new org.objectweb.asm.tree.MethodInsnNode(Opcodes.INVOKESTATIC,
                "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", false));
        il.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new org.objectweb.asm.tree.InsnNode(Opcodes.ICONST_1)); // initialize
        il.add(new org.objectweb.asm.tree.InsnNode(Opcodes.ICONST_1)); // array length
        il.add(new org.objectweb.asm.tree.TypeInsnNode(Opcodes.ANEWARRAY, option));
        il.add(new org.objectweb.asm.tree.InsnNode(Opcodes.DUP));
        il.add(new org.objectweb.asm.tree.InsnNode(Opcodes.ICONST_0));
        il.add(new org.objectweb.asm.tree.FieldInsnNode(Opcodes.GETSTATIC, option,
                "NESTMATE", "L" + option + ";"));
        il.add(new org.objectweb.asm.tree.InsnNode(Opcodes.AASTORE));
        il.add(new org.objectweb.asm.tree.MethodInsnNode(Opcodes.INVOKEVIRTUAL, lookup,
                "defineHiddenClass", "([BZ[L" + option + ";)Ljava/lang/invoke/MethodHandles$Lookup;",
                false));
        il.add(new org.objectweb.asm.tree.MethodInsnNode(Opcodes.INVOKEVIRTUAL, lookup,
                "lookupClass", "()Ljava/lang/Class;", false));
        il.add(new org.objectweb.asm.tree.InsnNode(Opcodes.ARETURN));
        mn.maxStack = 6;
        mn.maxLocals = 1;
        cn.methods.add(mn);
    }

    /** Copy any nested runtime classes missing from the workspace into it (idempotent). */
    private static void ensureNestedRuntimeClasses(Workspace ws) {
        for (String name : NESTED_RUNTIME_CLASSES) {
            if (ws.classes.containsKey(name)) continue;
            try (InputStream in = IPackager.class.getResourceAsStream("/" + name + ".class")) {
                if (in == null) continue;
                ClassNode cn = new ClassNode();
                new ClassReader(in).accept(cn, ClassReader.EXPAND_FRAMES);
                cn.name = name;
                ws.classes.put(name, cn);
            } catch (Exception ignored) {
                // A missing optional helper is not fatal; the original class stays untouched.
            }
        }
    }

    /**
     * Add the hidden-class runtime helper to the workspace from this tool's own classpath.
     * {@code Injector.ensureRuntime} has a fixed class list that predates ITEM G, so the new
     * helper is injected explicitly by whichever pass needs it (I for the packager path, F
     * for the virtualizer VM-holder path).
     */
    public static void ensureHiddenLoader(Workspace ws) throws AegisException {
        if (ws.classes.containsKey(HIDDEN_LOADER)) return;
        try (InputStream in = IPackager.class.getResourceAsStream("/" + HIDDEN_LOADER + ".class")) {
            if (in == null) throw new AegisException("Cannot find " + HIDDEN_LOADER + " on classpath");
            ClassNode cn = new ClassNode();
            new ClassReader(in).accept(cn, ClassReader.EXPAND_FRAMES);
            cn.name = HIDDEN_LOADER;
            ws.classes.put(cn.name, cn);
        } catch (AegisException e) {
            throw e;
        } catch (Exception e) {
            throw new AegisException("Cannot inject " + HIDDEN_LOADER, e);
        }
    }
}
