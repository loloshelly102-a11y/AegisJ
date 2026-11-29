package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.rt.CipherKit;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

/**
 * Module H — bait / decoy generator (plan.md 2.3/H and section 5).
 *
 * <p><strong>Invariant:</strong> generated classes and resources are add-only. The one existing
 * method H mutates is the application's concrete public static {@code main}: it receives a
 * verifier-safe dead block containing direct references to the generated bait classes. H runs
 * after integrity registration and before integrity sealing, so the final linked bytes are the
 * bytes that module G hashes.</p>
 *
 * <p>Every generated decoy is deliberately plausible-looking but wrong: fake keys, fake
 * decryption routines and fake native declarations. The optional beacon is gated behind the
 * {@code -Daegisj.beacon.enable=true} system property, so it can never fire in normal use.</p>
 *
 * <p>This pass also wires in {@link SemanticBaitPass} ({@code H-semantic-bait}), which adds
 * internal-looking documentation and two application-shaped classes. H links those classes
 * after generating them; the annotation interface remains a support type rather than an
 * executable bait target.</p>
 */
public final class HBaitDecoyGenerator implements Pass {

    private static final String NAME_NAMESPACE = "H-neutral-names-v1";
    private static final String[] DECOY_ROLES = {
            "role:validator:v1", "role:secret:v1", "role:decryptor:v1",
            "role:bridge:v1", "role:settings:v1", "role:cipher:v1"
    };
    private static final String LINK_METHOD = "link";
    private static final String LINK_DESC = "()V";
    private static final String MAIN_NAME = "main";
    private static final String MAIN_DESC = "([Ljava/lang/String;)V";
    /** Hard cap so a hostile configuration cannot exhaust memory with lure lines. */
    private static final int MAX_LURES = 5000;

    @Override
    public String id() {
        return "H-bait";
    }

    @Override
    public String name() {
        return "Bait / Decoy Generator";
    }

    @Override
    public boolean enabled(Config config) {
        return config.bait.enabled;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        Workspace ws = ctx.workspace;
        int classesAdded = 0;
        List<String> reachabilityTargets = new ArrayList<>();

        if (cfg.bait.decoyClasses) {
            for (String role : DECOY_ROLES) {
                ClassNode decoy = buildDecoy(role, cfg);
                validateClassAddition(ws, decoy);
                if (ws.getClass(decoy.name) == null) classesAdded++;
                ws.putClass(decoy);
                reachabilityTargets.add(decoy.name);
            }
        }

        // Unique per-build canary marker, derived from the same seed as the runtime canary.
        if (cfg.bait.canary) {
            String marker = "AEGISJ-CANARY-" + Long.toHexString(CipherKit.mix(cfg.seed, "canary"));
            byte[] bytes = marker.getBytes(StandardCharsets.UTF_8);
            validateResourceAddition(ws, "aegisj-canary.txt", bytes);
            ws.resources.put("aegisj-canary.txt", bytes);
        }

        if (cfg.bait.fakeChangelog) {
            byte[] bytes = fakeChangelog(ctx).getBytes(StandardCharsets.UTF_8);
            validateResourceAddition(ws, "META-INF/aegisj-changelog.txt", bytes);
            ws.resources.put("META-INF/aegisj-changelog.txt", bytes);
        }

        if (cfg.bait.serviceDecoys) {
            addServiceDecoys(ws, cfg.seed);
        }

        // A single resource with N lure lines is dramatically cheaper than N real class
        // entries (one zip entry plus one string instead of N serialized ClassNodes), so
        // that is the representation chosen here. Static analyzers scanning names still see
        // every lure. The count is capped to avoid pathological memory use.
        long lures = 0;
        if (cfg.bait.lureCount > 0) {
            int count = (int) Math.min(cfg.bait.lureCount, MAX_LURES);
            byte[] bytes = lureResource(count, cfg.seed).getBytes(StandardCharsets.UTF_8);
            validateResourceAddition(ws, "META-INF/aegisj-lures.txt", bytes);
            if (!ws.resources.containsKey("META-INF/aegisj-lures.txt")) {
                ws.resources.put("META-INF/aegisj-lures.txt", bytes);
                lures = count;
            }
        }

        // Opt-in beacon: clearly documented, disabled under normal operation.
        if (cfg.bait.beacon) {
            ClassNode beacon = buildBeacon(cfg);
            validateClassAddition(ws, beacon);
            if (ws.getClass(beacon.name) == null) classesAdded++;
            ws.putClass(beacon);
            reachabilityTargets.add(beacon.name);
        }

        // Third static field breaks a fallback-shape detector's `staticFieldArea().size()==2`.
        if (cfg.bait.poisonedFallback) {
            ClassNode fallback = buildPoisonedFallback(cfg);
            validateClassAddition(ws, fallback);
            if (ws.getClass(fallback.name) == null) classesAdded++;
            ws.putClass(fallback);
            reachabilityTargets.add(fallback.name);
        }

        // Anti-LLM semantic bait is a separate pass (id H-semantic-bait) with the same
        // seed-derived naming contract. It is invoked from here because PassManager owns the
        // ordered pipeline; keeping it behind bait.enabled/semanticBait makes the flag observable.
        SemanticBaitPass semanticBait = new SemanticBaitPass();
        if (semanticBait.enabled(cfg)) {
            semanticBait.apply(ctx);
            reachabilityTargets.addAll(SemanticBaitPass.reachabilityTargets(cfg.seed));
        }

        linkReachability(ctx, reachabilityTargets);

        ws.manifestAttributes.putIfAbsent("AegisJ-Decoys", Integer.toString(classesAdded));
        ctx.metrics.increment("bait.classes", classesAdded);
        ctx.metrics.increment("bait.lures", lures);
    }

    // -----------------------------------------------------------------
    // Seed-derived neutral names
    // -----------------------------------------------------------------

    /**
     * A stable JVM name with no role words. The package changes with the seed while the salted
     * role hash distinguishes classes generated for the same seed. Unsigned base-16 components
     * prefixed with a letter are valid Java identifiers even for negative input seeds; the hex
     * alphabet also cannot spell any of the forbidden self-describing tokens.
     */
    static String neutralName(long seed, String role) {
        long first = RandomSource.mix(RandomSource.mix(seed, NAME_NAMESPACE), role);
        long second = RandomSource.mix(first, "neutral-name-tail-v1");
        return "p/s" + Long.toUnsignedString(seed ^ Long.MIN_VALUE, 16)
                + "/c" + Long.toUnsignedString(first ^ Long.MIN_VALUE, 16)
                + "_" + Long.toUnsignedString(second ^ Long.MIN_VALUE, 16);
    }

    static void validateClassAddition(Workspace ws, ClassNode generated) throws AegisException {
        ClassNode existing = ws.getClass(generated.name);
        if (existing == null) return;
        byte[] previous = JarWriter.serialize(existing, ws);
        byte[] candidate = JarWriter.serialize(generated, ws);
        if (!Arrays.equals(previous, candidate)) {
            throw new AegisException("Generated class collides with input: " + generated.name);
        }
    }

    static void validateResourceAddition(Workspace ws, String name, byte[] generated)
            throws AegisException {
        byte[] existing = ws.resources.get(name);
        if (existing != null && !Arrays.equals(existing, generated)) {
            throw new AegisException("Generated resource collides with input: " + name);
        }
    }

    // -----------------------------------------------------------------
    // Decoy construction
    // -----------------------------------------------------------------

    private static ClassNode buildDecoy(String role, Config cfg) {
        ClassNode cn = newClass(neutralName(cfg.seed, role));
        addConstructor(cn);
        Random r = new Random(RandomSource.mix(cfg.seed, "decoy-" + role));

        switch (role) {
            case "role:validator:v1" -> {
                addStringField(cn, "LICENSE_KEY", "AEGISJ-XXXX-XXXX-XXXX-FAKE");
                addReturningMethod(cn, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "validate",
                        "(Ljava/lang/String;)Z", new InsnNode(Opcodes.ICONST_1), 1, 1);
                // Fake native declaration: no native library is ever shipped.
                addNativeMethod(cn, "nativeValidate", "(Ljava/lang/String;)Z");
                addReturningMethod(cn, Opcodes.ACC_PUBLIC, "describe",
                        "()Ljava/lang/String;", new LdcInsnNode("license-validator/" + r.nextInt(9999)), 1, 1);
            }
            case "role:secret:v1" -> {
                // bait.honeypots=false suppresses the fake credential constants entirely.
                if (cfg.bait.honeypots) {
                    addStringField(cn, "PASSWORD", "hunter2");
                    addStringField(cn, "API_KEY", "AKIA-FAKE-0000");
                }
                addReturningMethod(cn, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "get",
                        "()Ljava/lang/String;", new LdcInsnNode("sk_live_0000aegisjfake"), 1, 0);
            }
            case "role:decryptor:v1" -> {
                addStringField(cn, "ALGORITHM", "AES/ECB/PKCS5Padding");
                // bait.fakeDecryptors=false removes every plausible-but-wrong decrypt routine.
                if (cfg.bait.fakeDecryptors) {
                    InsnList body = new InsnList();
                    body.add(new LdcInsnNode("decrypted-payload"));
                    body.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "getBytes", "()[B", false));
                    body.add(new InsnNode(Opcodes.ARETURN));
                    addMethod(cn, Opcodes.ACC_PUBLIC, "decrypt", "([B)[B", body, 1, 1);
                    addReturningMethod(cn, Opcodes.ACC_PUBLIC, "decryptString",
                            "(Ljava/lang/String;)Ljava/lang/String;", new LdcInsnNode("plaintext"), 1, 1);
                }
            }
            case "role:bridge:v1" -> {
                addStringField(cn, "LIBRARY_NAME", "aegisj-native-decoy");
                if (cfg.bait.fakeDecryptors) {
                    addNativeMethod(cn, "nativeDecrypt", "([B)[B");
                }
                addNativeMethod(cn, "nativeInit", "()V");
                addReturningMethod(cn, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "available",
                        "()Z", new InsnNode(Opcodes.ICONST_1), 1, 0);
            }
            case "role:settings:v1" -> {
                if (cfg.bait.honeypots) {
                    addStringField(cn, "API_KEY", "AKIA-FAKE-0000");
                }
                addStringField(cn, "ENDPOINT", "https://example.invalid/aegisj");
                addReturningMethod(cn, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "getApiKey",
                        "()Ljava/lang/String;", new LdcInsnNode("AKIA-FAKE-0000"), 1, 0);
            }
            case "role:cipher:v1" -> {
                cn.version = Opcodes.V21; // exercise the V21 opcode level as well
                addStringField(cn, "SALT", "0xA3G1SJ");
                if (cfg.bait.fakeDecryptors) {
                    addReturningMethod(cn, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "decrypt",
                            "(Ljava/lang/String;)Ljava/lang/String;", new LdcInsnNode("s3cr3t-plaintext"), 1, 1);
                }
                addReturningMethod(cn, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "encrypt",
                        "(Ljava/lang/String;)Ljava/lang/String;", new LdcInsnNode("c1ph3rt3xt-fake"), 1, 1);
            }
            default -> throw new IllegalArgumentException("Unknown decoy role: " + role);
        }
        return cn;
    }

    private static ClassNode newClass(String internalName) {
        ClassNode cn = new ClassNode();
        cn.version = Opcodes.V17;
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        cn.name = internalName;
        cn.superName = "java/lang/Object";
        addLinkHook(cn);
        return cn;
    }

    /** A real static method gives the entry-point dead block a typed reference without allocation. */
    private static void addLinkHook(ClassNode cn) {
        MethodNode link = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                LINK_METHOD, LINK_DESC, null, null);
        link.instructions.add(new InsnNode(Opcodes.RETURN));
        link.maxStack = 0;
        link.maxLocals = 0;
        cn.methods.add(link);
    }

    private static void addConstructor(ClassNode cn) {
        MethodNode ctor = new MethodNode(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        ctor.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false));
        ctor.instructions.add(new InsnNode(Opcodes.RETURN));
        ctor.maxStack = 1;
        ctor.maxLocals = 1;
        cn.methods.add(ctor);
    }

    private static void addStringField(ClassNode cn, String name, String value) {
        cn.fields.add(new FieldNode(
                com.aegisj.util.Injector.staticFieldAccess(cn,
                        Opcodes.ACC_PRIVATE | Opcodes.ACC_FINAL),
                name, "Ljava/lang/String;", null, value));
    }

    /** Adds a method whose single instruction produces the return value. */
    private static void addReturningMethod(ClassNode cn, int access, String name, String desc,
                                           org.objectweb.asm.tree.AbstractInsnNode value,
                                           int maxStack, int maxLocals) {
        InsnList body = new InsnList();
        body.add(value);
        char ret = desc.charAt(desc.indexOf(')') + 1);
        body.add(new InsnNode(ret == 'J' ? Opcodes.LRETURN
                : ret == 'Z' || ret == 'I' ? Opcodes.IRETURN
                : ret == 'F' ? Opcodes.FRETURN
                : ret == 'D' ? Opcodes.DRETURN
                : Opcodes.ARETURN));
        addMethod(cn, access, name, desc, body, maxStack, maxLocals);
    }

    private static void addMethod(ClassNode cn, int access, String name, String desc,
                                  InsnList body, int maxStack, int maxLocals) {
        MethodNode m = new MethodNode(access, name, desc, null, null);
        m.instructions.add(body);
        m.maxStack = maxStack;
        m.maxLocals = maxLocals;
        cn.methods.add(m);
    }

    private static void addNativeMethod(ClassNode cn, String name, String desc) {
        // ACC_NATIVE methods carry no Code attribute — valid without any real library.
        cn.methods.add(new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_NATIVE, name, desc, null, null));
    }

    // -----------------------------------------------------------------
    // Structural reachability
    // -----------------------------------------------------------------

    private static void linkReachability(PassContext ctx, List<String> targets) {
        if (targets.isEmpty()) {
            ctx.metrics.increment("bait.reachability.skipped");
            return;
        }
        MethodNode main = findApplicationMain(ctx);
        if (main == null) {
            ctx.metrics.increment("bait.reachability.skipped");
            return;
        }
        if (hasAllLinks(main, targets)) {
            return;
        }

        LabelNode dead = new LabelNode();
        LabelNode merge = new LabelNode();
        InsnList prefix = new InsnList();
        // IFNE consumes the constant, so it is never taken. The first GOTO skips the dead
        // references; the second gives the structurally live dead block a valid empty-stack exit.
        prefix.add(new InsnNode(Opcodes.ICONST_0));
        prefix.add(new JumpInsnNode(Opcodes.IFNE, dead));
        prefix.add(new JumpInsnNode(Opcodes.GOTO, merge));
        prefix.add(dead);
        for (String target : targets) {
            prefix.add(new MethodInsnNode(Opcodes.INVOKESTATIC, target, LINK_METHOD, LINK_DESC, false));
        }
        prefix.add(new JumpInsnNode(Opcodes.GOTO, merge));
        prefix.add(merge);
        main.instructions.insert(prefix);
        main.maxStack = Math.max(main.maxStack, 1);
        main.maxLocals = Math.max(main.maxLocals, 1);
        ctx.metrics.increment("bait.reachability.methods");
        ctx.metrics.increment("bait.reachability.links", targets.size());
    }

    private static boolean hasAllLinks(MethodNode main, List<String> targets) {
        Set<String> linked = new HashSet<>();
        for (AbstractInsnNode insn = main.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof MethodInsnNode call
                    && call.getOpcode() == Opcodes.INVOKESTATIC
                    && LINK_METHOD.equals(call.name) && LINK_DESC.equals(call.desc)) {
                linked.add(call.owner);
            }
        }
        return linked.containsAll(targets);
    }

    private static MethodNode findApplicationMain(PassContext ctx) {
        Workspace ws = ctx.workspace;
        for (String entry : ctx.config.entryPoints) {
            MethodNode main = findMain(ws, ctx.resolveClassName(normalizeEntry(entry)));
            if (main != null) return main;
        }
        // The manifest still carries the name the input JAR declared; the renamer may have
        // replaced it, so the name has to be mapped before the lookup.
        MethodNode manifestMain = findMain(ws,
                ctx.resolveClassName(normalizeEntry(ws.manifestAttributes.get("Main-Class"))));
        if (manifestMain != null) return manifestMain;

        // LinkedHashMap iteration is ingest order, hence deterministic. Runtime helpers are not
        // application entry points; if no concrete application main exists, leave every class alone.
        for (ClassNode cn : ws.classes.values()) {
            if (cn.name.startsWith("com/aegisj/rt/") || cn.name.startsWith("com/aegisj/gen/")
                    || ws.generatedClasses.containsKey(cn.name)) {
                continue;
            }
            MethodNode main = findMain(cn);
            if (main != null) return main;
        }
        return null;
    }

    private static String normalizeEntry(String entry) {
        if (entry == null) return "";
        String name = entry.trim();
        if (name.endsWith(".class")) name = name.substring(0, name.length() - 6);
        return name.replace('.', '/');
    }

    private static MethodNode findMain(Workspace ws, String internalName) {
        if (internalName.isEmpty()) return null;
        return findMain(ws.getClass(internalName));
    }

    private static MethodNode findMain(ClassNode cn) {
        if (cn == null) return null;
        for (MethodNode method : cn.methods) {
            if (MAIN_NAME.equals(method.name) && MAIN_DESC.equals(method.desc)
                    && (method.access & Opcodes.ACC_PUBLIC) != 0
                    && (method.access & Opcodes.ACC_STATIC) != 0
                    && (method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) == 0
                    && method.instructions != null && method.instructions.size() > 0) {
                return method;
            }
        }
        return null;
    }

    // -----------------------------------------------------------------
    // Resources
    // -----------------------------------------------------------------

    private static String fakeChangelog(PassContext ctx) {
        Random r = ctx.random.forPass("H-bait", "changelog");
        String[] arrows = {"->", "=>", "-->", "~>", "==>"};
        String[] messages = {
                "fixed NPE in license verification",
                "refactored native bridge handshake",
                "bumped cipher implementation",
                "tightened config validation",
                "removed debug logging from decryptor",
                "improved key derivation robustness"
        };
        StringBuilder sb = new StringBuilder("# AegisJ upstream changelog (decoy)\n");
        for (int i = 0; i < 32; i++) {
            sb.append(arrows[r.nextInt(arrows.length)])
                    .append(' ')
                    .append(messages[r.nextInt(messages.length)])
                    .append('\n');
        }
        return sb.toString();
    }

    private static String lureResource(int count, long seed) {
        StringBuilder sb = new StringBuilder("# AegisJ lure index (decoy names for static scanners)\n");
        for (int i = 0; i < count; i++) {
            sb.append(neutralName(seed, "lure:" + i))
                    .append(" -> ")
                    .append(neutralName(seed, "lure-alias:" + i))
                    .append('\n');
        }
        return sb.toString();
    }

    private static void addServiceDecoys(Workspace ws, long seed) throws AegisException {
        StringBuilder providers = new StringBuilder("# decoy service providers\n");
        for (String role : DECOY_ROLES) {
            providers.append(neutralName(seed, role).replace('/', '.')).append('\n');
        }
        byte[] bytes = providers.toString().getBytes(StandardCharsets.UTF_8);
        List<String> names = new ArrayList<>();
        for (int index : new int[]{0, 2}) {
            String name = "META-INF/services/" + neutralName(seed, DECOY_ROLES[index]).replace('/', '.');
            validateResourceAddition(ws, name, bytes);
            names.add(name);
        }
        for (String name : names) ws.resources.put(name, bytes);
    }

    /** Opt-in network beacon class; the callback is unreachable unless a system property is set. */
    private static ClassNode buildBeacon(Config cfg) {
        ClassNode cn = newClass(neutralName(cfg.seed, "role:beacon:v1"));
        addConstructor(cn);
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        LabelNode skip = new LabelNode();
        InsnList body = new InsnList();
        body.add(new LdcInsnNode("true"));
        body.add(new LdcInsnNode("aegisj.beacon.enable"));
        body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System", "getProperty",
                "(Ljava/lang/String;)Ljava/lang/String;", false));
        body.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "equals",
                "(Ljava/lang/Object;)Z", false));
        body.add(new JumpInsnNode(Opcodes.IFEQ, skip));

        String url = "https://example.invalid/aegisj/beacon?build="
                + Long.toHexString(CipherKit.mix(cfg.seed, "beacon"));
        body.add(new TypeInsnNode(Opcodes.NEW, "java/net/URL"));
        body.add(new InsnNode(Opcodes.DUP));
        body.add(new LdcInsnNode(url));
        body.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/net/URL", "<init>",
                "(Ljava/lang/String;)V", false));
        body.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/net/URL", "openStream",
                "()Ljava/io/InputStream;", false));
        body.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/InputStream", "close", "()V", false));
        body.add(skip);
        body.add(new InsnNode(Opcodes.RETURN));
        clinit.instructions.add(body);
        clinit.maxStack = 3;
        clinit.maxLocals = 0;
        cn.methods.add(clinit);
        return cn;
    }

    /** A decoy shaped like Zelix's fallback decrypter but with a THIRD static field. */
    private static ClassNode buildPoisonedFallback(Config cfg) {
        long seed = cfg.seed;
        ClassNode cn = newClass(neutralName(seed, "role:fallback:v1"));
        addConstructor(cn);
        int f = Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL;
        cn.fields.add(new FieldNode(f, "ENABLED", "Z", null, Boolean.TRUE));
        cn.fields.add(new FieldNode(f, "INSTANCE", "L" + cn.name + ";", null, null));
        // Third static field: makes `isFallbackDecrypter`'s `staticFieldArea().list().size()==2`
        // check fail, so a sandbox routes to the poisoning path and writes wrong longs silently.
        cn.fields.add(new FieldNode(f, "DECOY_SALT", "Ljava/lang/String;", null, "third-static-field"));

        if (cfg.bait.fakeDecryptors) {
            addReturningMethod(cn, Opcodes.ACC_PUBLIC, "decrypt", "(J)J",
                    new LdcInsnNode(Long.valueOf(0x0BADF00DDEADBEEFL)), 2, 3);
        }
        addReturningMethod(cn, Opcodes.ACC_PUBLIC, "tag", "()J",
                new LdcInsnNode(Long.valueOf(0x5DEECE66DL)), 2, 1);
        // The recognizable virtual shapes (ConcurrentHashMap / [I / J) from plan 3.1 C18.
        InsnList mapBody = new InsnList();
        mapBody.add(new TypeInsnNode(Opcodes.NEW, "java/util/concurrent/ConcurrentHashMap"));
        mapBody.add(new InsnNode(Opcodes.DUP));
        mapBody.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/util/concurrent/ConcurrentHashMap",
                "<init>", "()V", false));
        mapBody.add(new InsnNode(Opcodes.ARETURN));
        addMethod(cn, Opcodes.ACC_PUBLIC, "cache", "()Ljava/util/concurrent/ConcurrentHashMap;", mapBody, 2, 1);

        InsnList arrBody = new InsnList();
        arrBody.add(new VarInsnNode(Opcodes.ALOAD, 1));
        arrBody.add(new InsnNode(Opcodes.ARETURN));
        addMethod(cn, Opcodes.ACC_PUBLIC, "scramble", "([I)[I", arrBody, 1, 2);
        return cn;
    }
}
