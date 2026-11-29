package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.Workspace;
import com.aegisj.util.Injector;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;

/**
 * H2 — decoy call graph and mirror world (pass id {@code H2-decoy-graph}).
 *
 * <p>The round-2/round-3 audits did not have to reason about bait at all: the decoy classes
 * were an <em>island</em>. Nothing in the real program referenced them, so a call-graph tool
 * (or a human) could discard the whole island in one step and lose nothing. This pass makes
 * the decoy surface part of the graph:</p>
 *
 * <ol>
 *   <li><b>Referenced bait.</b> Every application class receives one dead but structurally
 *       live block in its {@code <clinit>}. The block contains an ordinary-looking
 *       {@code INVOKESTATIC}, a reflective {@code Class.forName}, a {@code ServiceLoader}
 *       lookup, a synthetic accessor call, a static field read, and an
 *       {@code invokedynamic} site. Nothing in the block is reachable at run time (it sits
 *       behind a private static {@code int} that the same block sets to {@code 0}), but a
 *       call-graph builder has to analyse every referenced <em>class</em>, including the
 *       decoys.</li>
 *   <li><b>Fake service providers.</b> A generated service interface plus a
 *       {@code META-INF/services} declaration naming decoy implementations, so a scanner
 *       that follows service edges follows bait.</li>
 *   <li><b>Decoy {@code main} classes.</b> Several decoys expose a real
 *       {@code public static void main(String[])} body, so "the entry point" is no longer
 *       unique and a {@code -jar}-unaware analyser has to pick between them.</li>
 *   <li><b>Two-hop bootstrap chain.</b> The {@code invokedynamic} sites are legal and
 *       resolvable, but their bootstrap is a two-hop call
 *       ({@code outer -> inner -> ConstantCallSite}), so a tool that resolves bootstraps
 *       statically has to follow an indirection whose target only exists at run time.</li>
 *   <li><b>Mirror world.</b> For a handful of real application classes, a class with the
 *       <em>same simple name</em> is generated in a different neutral package, with the same
 *       member names and descriptors but different behaviour. Its index entry collides with
 *       the real class's simple name in every decompiler that shows simple names, and the
 *       real class keeps a structural edge to it.</li>
 *   <li><b>Trash-class cycle</b> (idea ported from superblaubeere27/obfuscator, MIT): the
 *       decoys reference each other in a ring, so every decoy has both an in-edge and an
 *       out-edge and none of them looks like a leaf planted by a tool.</li>
 *   <li><b>Duplicate member surface</b> (idea ported from skidfuscator, MIT): each
 *       application class receives up to three extra static members whose descriptors look
 *       like an overload of a real method. The names are planted ({@code aj$fwd$...}), so the
 *       structure remapper gives them the same distribution as real members and the
 *       reflective member filter hides them from the application; a decompiler still has to
 *       resolve them.</li>
 * </ol>
 *
 * <p>Every generated class is add-only, every injected block is stack neutral and
 * unreachable, and no application member is renamed or removed. The pass runs after module H
 * (so the bait it references already exists) and before the structure scrubber, so the final
 * names are the names a tool sees.</p>
 */
public final class DecoyCallGraphPass implements Pass {

    public static final String ID = "H2-decoy-graph";

    /** Role prefix for the generated decoy bodies. */
    private static final String ROLE_DECOY = "dg:decoy:";
    private static final String ROLE_RING = "dg:ring:";
    private static final String ROLE_BSM = "dg:bsm:v1";
    private static final String ROLE_SERVICE = "dg:service:v1";
    private static final String ROLE_SERVICE_IMPL = "dg:service-impl:v1";
    private static final String ROLE_MIRROR_PKG = "dg:mirror-pkg:";

    private static final String LINK = "link";
    private static final String LINK_DESC = "()V";
    private static final String ARM_FIELD = "aj$dg";
    private static final String ARM_DESC = "I";
    private static final String BSM_DESC = "(Ljava/lang/invoke/MethodHandles$Lookup;"
            + "Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;";
    private static final String INDY_DESC = "()Ljava/lang/Object;";
    private static final int MAX_DECOYS = 192;

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Decoy Call Graph / Mirror World";
    }

    @Override
    public boolean enabled(Config config) {
        return config.bait.enabled && config.bait.decoyCallGraph;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        Workspace ws = ctx.workspace;
        long seed = cfg.seed;

        List<ClassNode> real = applicationClasses(ws);
        if (real.isEmpty()) {
            ctx.metrics.increment("bait.graph.skipped");
            return;
        }

        // 1. Bootstrap host: two static hops, both legal, both resolvable at run time.
        ClassNode bsm = buildBootstrapHost(seed);
        put(ws, bsm);
        String bsmInner = bsm.name;
        String bsmOuter = HBaitDecoyGenerator.neutralName(seed, ROLE_RING);
        ClassNode bsmOuterClass = buildBootstrapOuter(seed, bsmInner, bsmOuter);
        put(ws, bsmOuterClass);

        // 2. Service interface + implementation + declaration.
        ClassNode service = buildService(seed);
        ClassNode serviceImpl = buildServiceImpl(seed, service.name);
        put(ws, service);
        put(ws, serviceImpl);
        String serviceFile = "META-INF/services/" + service.name.replace('/', '.');
        ws.resources.put(serviceFile, serviceImpl.name.replace('/', '.')
                .concat("\n").getBytes(StandardCharsets.UTF_8));

        // 3. Decoy bodies. Each is referenced by at least one real class.
        int requested = Math.max(0, Math.min(cfg.bait.decoyCallGraphClasses, MAX_DECOYS));
        List<ClassNode> decoys = new ArrayList<>();
        for (int i = 0; i < requested; i++) {
            ClassNode decoy = buildDecoy(seed, i, bsmOuter);
            put(ws, decoy);
            decoys.add(decoy);
        }
        // Ring edges (superblaubeere27/obfuscator's trash-class idea): every decoy references
        // the next one, so no decoy is a leaf and the whole surface has in- and out-edges.
        for (int i = 0; i < decoys.size(); i++) {
            ClassNode decoy = decoys.get(i);
            ClassNode next = decoys.get((i + 1) % decoys.size());
            addRingEdge(decoy, next, serviceImpl, bsmOuter);
        }

        // 4. Mirror world: same simple name, different package, same member shape.
        int mirrors = Math.max(0, Math.min(cfg.bait.mirrorClasses, 24));
        List<ClassNode> mirrorHosts = real.subList(0, Math.min(mirrors, real.size()));
        List<String> mirrorNames = new ArrayList<>();
        for (int i = 0; i < mirrorHosts.size(); i++) {
            ClassNode host = mirrorHosts.get(i);
            ClassNode mirror = buildMirror(seed, i, host);
            if (mirror == null) continue;
            put(ws, mirror);
            mirrorNames.add(mirror.name);
        }

        // 4b. Fake forwarding overloads on real classes (skidfuscator's duplicate-member
        //     surface, re-implemented for static methods): a plausible overload of a real
        //     method that a decompiler has to resolve and a call-graph tool has to visit.
        int overloads = addForwardingOverloads(real, cfg.seed);

        // 4c. Method-id table and native bridge (radioegor146/native-obfuscator's
        //     RegisterNatives indirection, re-implemented as bait): a neutral resource that
        //     maps ids to names, and a bridge class whose dead initialiser tries to load the
        //     library. Nothing is redirected: the real program never calls the bridge.
        ClassNode bridge = buildNativeBridge(seed);
        put(ws, bridge);
        String methodTable = "META-INF/" + RandomSource.buildTag(seed, "round5-method-ids")
                + ".mid";
        ws.resources.put(methodTable, methodIdTable(seed, decoys));

        List<ClassNode> aux = new ArrayList<>();
        aux.add(bsm);
        aux.add(bsmOuterClass);
        aux.add(service);
        aux.add(serviceImpl);
        aux.add(bridge);
        // Everything else the pipeline generated (the bait pass's role decoys, the semantic
        // bait, their annotation interface) is referenced by a class literal too, so the
        // whole generated surface has an in-edge from a real class and there is no island to
        // discard in one step.
        java.util.Set<String> alreadyLinked = new java.util.HashSet<>(mirrorNames);
        for (ClassNode decoy : decoys) alreadyLinked.add(decoy.name);
        for (ClassNode helper : aux) alreadyLinked.add(helper.name);
        for (ClassNode cn : new ArrayList<>(ws.classes.values())) {
            if (!isGenerated(cn.name)) continue;
            if (alreadyLinked.contains(cn.name)) continue;
            aux.add(cn);
            alreadyLinked.add(cn.name);
        }

        // 5. Referenced bait: one dead block per application class.
        String serviceBinary = service.name.replace('/', '.');
        int perClass = decoys.isEmpty() ? 0
                : Math.max(1, (decoys.size() + real.size() - 1) / real.size());
        int linkedClasses = 0;
        int links = 0;
        for (int i = 0; i < real.size(); i++) {
            ClassNode cn = real.get(i);
            List<ClassNode> mine = new ArrayList<>();
            for (int j = 0; j < perClass && !decoys.isEmpty(); j++) {
                mine.add(decoys.get((i * perClass + j) % decoys.size()));
            }
            ClassNode mirror = mirrorNames.isEmpty() ? null
                    : nearestMirror(ws, mirrorNames, i);
            links += injectDeadBlock(cn, mine, mirror, aux, bsmOuter, serviceBinary, cfg.seed, i);
            linkedClasses++;
        }

        ctx.metrics.increment("bait.graph.classes", decoys.size() + mirrorNames.size() + 4);
        ctx.metrics.increment("bait.graph.linkedClasses", linkedClasses);
        ctx.metrics.increment("bait.graph.edges", links);
        ctx.metrics.increment("bait.graph.overloads", overloads);
        ws.manifestAttributes.putIfAbsent("AegisJ-Graph", Integer.toString(links));
    }

    // -----------------------------------------------------------------
    // Fake forwarding overloads
    // -----------------------------------------------------------------

    /**
     * Adds up to three plausible static overloads per class: the same parameter list as a
     * real member plus one extra reference parameter, and a body with the member's result
     * type. They are planted names ({@code aj$fwd$...}), so the structure remapper renames
     * them like any other member and the reflection filter hides them from the application;
     * a static reader still has three more members to resolve.
     */
    private static int addForwardingOverloads(List<ClassNode> real, long seed) {
        int added = 0;
        for (ClassNode cn : real) {
            if ((cn.access & Opcodes.ACC_INTERFACE) != 0) continue;
            int perClass = 0;
            for (MethodNode src : new ArrayList<>(cn.methods)) {
                if (perClass >= 3) break;
                if ((src.access & Opcodes.ACC_STATIC) == 0) continue;
                if ((src.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                if (src.name.startsWith("<") || src.name.startsWith("aj$")
                        || src.name.startsWith("aegisj")) continue;
                String name = overloadName(src.name, seed);
                if (hasMethod(cn, name)) continue;
                MethodNode overload = forwardingOverload(cn, src, name);
                if (overload == null) continue;
                cn.methods.add(overload);
                perClass++;
                added++;
            }
        }
        return added;
    }

    /** Planted name: the structure remapper renames it and the reflection filter hides it. */
    private static String overloadName(String source, long seed) {
        return "aj$fwd$" + source + "$"
                + Long.toUnsignedString(RandomSource.mix(seed, "dg:overload:" + source), 36);
    }

    private static boolean hasMethod(ClassNode cn, String name) {
        for (MethodNode mn : cn.methods) if (mn.name.equals(name)) return true;
        return false;
    }

    private static MethodNode forwardingOverload(ClassNode cn, MethodNode src, String name) {
        Type[] args;
        Type ret;
        try {
            args = Type.getArgumentTypes(src.desc);
            ret = Type.getReturnType(src.desc);
        } catch (RuntimeException e) {
            return null;
        }
        StringBuilder desc = new StringBuilder("(Ljava/lang/Object;");
        int slot = 1;
        for (Type arg : args) {
            desc.append(arg.getDescriptor());
            slot += arg.getSize();
        }
        desc.append(')').append(ret.getDescriptor());

        MethodNode overload = new MethodNode(
                // Package-private: the overload must not grow the class's public surface,
                // which is a fingerprint the round-2 audit counted.
                Injector.methodAccess(cn, Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC),
                name, desc.toString(), null, null);
        // A plausible body with the same result type as the member it shadows. It does not
        // call the original: a call site here would be rewritten by the key-dispatch pass and
        // then inflate the call-site accounting that pass is proved by.
        if (ret.getSort() != Type.VOID) {
            overload.instructions.add(defaultValue(ret));
        }
        overload.instructions.add(new InsnNode(returnOpcode(ret)));
        overload.maxStack = 2;
        overload.maxLocals = slot;
        return overload;
    }

    private static int loadOpcode(Type type) {
        return switch (type.getSort()) {
            case Type.LONG -> Opcodes.LLOAD;
            case Type.FLOAT -> Opcodes.FLOAD;
            case Type.DOUBLE -> Opcodes.DLOAD;
            case Type.BOOLEAN, Type.BYTE, Type.CHAR, Type.SHORT, Type.INT -> Opcodes.ILOAD;
            default -> Opcodes.ALOAD;
        };
    }


    // -----------------------------------------------------------------
    // Method-id table and native bridge (native-obfuscator idea, bait only)
    // -----------------------------------------------------------------

    private static ClassNode buildNativeBridge(long seed) {
        ClassNode cn = skeleton(HBaitDecoyGenerator.neutralName(seed, "dg:bridge:v1"));
        // Fake native declarations: a bridge that a native-backed obfuscator would use.
        cn.methods.add(new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_NATIVE,
                "aegisjNativeInit", "(I)J", null, null));
        cn.methods.add(new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_NATIVE,
                "aegisjNativeInvoke", "(JI[Ljava/lang/Object;)Ljava/lang/Object;", null, null));

        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        LabelNode skip = new LabelNode();
        InsnList body = new InsnList();
        // The load never happens: the branch is guarded by a system property.
        body.add(new LdcInsnNode("aegisj.bridge.enable"));
        body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System", "getProperty",
                "(Ljava/lang/String;)Ljava/lang/String;", false));
        body.add(new JumpInsnNode(Opcodes.IFNULL, skip));
        body.add(new LdcInsnNode("aegisj-bridge"));
        body.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System", "loadLibrary",
                "(Ljava/lang/String;)V", false));
        body.add(skip);
        body.add(new InsnNode(Opcodes.RETURN));
        clinit.instructions.add(body);
        clinit.maxStack = 1;
        clinit.maxLocals = 0;
        cn.methods.add(clinit);
        return cn;
    }

    private static byte[] methodIdTable(long seed, List<ClassNode> decoys) {
        StringBuilder sb = new StringBuilder("# method ids\n");
        int index = 0;
        for (ClassNode decoy : decoys) {
            for (MethodNode mn : decoy.methods) {
                if (index++ > 256) break;
                sb.append(Long.toHexString(RandomSource.mix(seed, "mid:" + index)))
                        .append(' ')
                        .append(decoy.name.replace('/', '.'))
                        .append('.')
                        .append(mn.name)
                        .append('\n');
            }
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    // -----------------------------------------------------------------
    // Application-class selection
    // -----------------------------------------------------------------

    private static List<ClassNode> applicationClasses(Workspace ws) {
        List<ClassNode> out = new ArrayList<>();
        for (ClassNode cn : ws.classes.values()) {
            if (cn == null || cn.name == null) continue;
            if (Injector.isRuntimeClass(cn.name)) continue;
            if ("module-info".equals(cn.name)) continue;
            if ((cn.access & (Opcodes.ACC_ANNOTATION | Opcodes.ACC_MODULE)) != 0) continue;
            if (!ws.generatedClasses.containsKey(cn.name) && !isGenerated(cn.name)) {
                out.add(cn);
            }
        }
        return out;
    }

    /** Generated names live under a seed-derived {@code p/s<hex>/} package. */
    static boolean isGenerated(String internalName) {
        if (internalName == null || !internalName.startsWith("p/s")) return false;
        int slash = internalName.indexOf('/', 3);
        if (slash < 0 || slash == 3) return false;
        for (int i = 3; i < slash; i++) {
            if (Character.digit(internalName.charAt(i), 16) < 0) return false;
        }
        return true;
    }

    private static void put(Workspace ws, ClassNode cn) throws AegisException {
        HBaitDecoyGenerator.validateClassAddition(ws, cn);
        ws.putClass(cn);
    }

    private static ClassNode nearestMirror(Workspace ws, List<String> mirrors, int index) {
        return ws.getClass(mirrors.get(index % mirrors.size()));
    }

    // -----------------------------------------------------------------
    // Bootstrap chain
    // -----------------------------------------------------------------

    private static ClassNode buildBootstrapHost(long seed) {
        ClassNode cn = skeleton(HBaitDecoyGenerator.neutralName(seed, ROLE_BSM));
        // inner: ConstantCallSite(MethodHandles.empty(type)) — a real, legal call site.
        MethodNode inner = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "inner", BSM_DESC, null, null);
        InsnList a = new InsnList();
        a.add(new TypeInsnNode(Opcodes.NEW, "java/lang/invoke/ConstantCallSite"));
        a.add(new InsnNode(Opcodes.DUP));
        a.add(new VarInsnNode(Opcodes.ALOAD, 2));
        a.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles",
                "empty", "(Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;", false));
        a.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/invoke/ConstantCallSite",
                "<init>", "(Ljava/lang/invoke/MethodHandle;)V", false));
        a.add(new InsnNode(Opcodes.ARETURN));
        inner.instructions.add(a);
        inner.maxStack = 3;
        inner.maxLocals = 3;
        cn.methods.add(inner);
        return cn;
    }

    private static ClassNode buildBootstrapOuter(long seed, String innerOwner, String name) {
        ClassNode cn = skeleton(name);
        MethodNode outer = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "outer", BSM_DESC, null, null);
        InsnList a = new InsnList();
        a.add(new VarInsnNode(Opcodes.ALOAD, 0));
        a.add(new VarInsnNode(Opcodes.ALOAD, 1));
        a.add(new VarInsnNode(Opcodes.ALOAD, 2));
        a.add(new MethodInsnNode(Opcodes.INVOKESTATIC, innerOwner, "inner", BSM_DESC, false));
        a.add(new InsnNode(Opcodes.ARETURN));
        outer.instructions.add(a);
        outer.maxStack = 3;
        outer.maxLocals = 3;
        cn.methods.add(outer);
        return cn;
    }

    // -----------------------------------------------------------------
    // Service provider decoys
    // -----------------------------------------------------------------

    private static ClassNode buildService(long seed) {
        ClassNode cn = skeleton(HBaitDecoyGenerator.neutralName(seed, ROLE_SERVICE), false);
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_INTERFACE;
        cn.superName = "java/lang/Object";
        MethodNode probe = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT,
                "probe", "(Ljava/lang/String;)I", null, null);
        cn.methods.add(probe);
        return cn;
    }

    private static ClassNode buildServiceImpl(long seed, String serviceName) {
        ClassNode cn = skeleton(HBaitDecoyGenerator.neutralName(seed, ROLE_SERVICE_IMPL));
        cn.interfaces.add(serviceName);
        MethodNode probe = new MethodNode(Opcodes.ACC_PUBLIC, "probe",
                "(Ljava/lang/String;)I", null, null);
        probe.instructions.add(new InsnNode(Opcodes.ICONST_M1));
        probe.instructions.add(new InsnNode(Opcodes.IRETURN));
        probe.maxStack = 1;
        probe.maxLocals = 2;
        cn.methods.add(probe);
        return cn;
    }

    // -----------------------------------------------------------------
    // Decoy bodies
    // -----------------------------------------------------------------

    private static ClassNode buildDecoy(long seed, int index, String bsmOwner) {
        ClassNode cn = skeleton(HBaitDecoyGenerator.neutralName(seed, ROLE_DECOY + index));
        cn.superName = "java/lang/Object";
        cn.fields.add(new FieldNode(
                Injector.staticFieldAccess(cn, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL),
                "TAG", "Ljava/lang/String;", null,
                "dg-" + Long.toUnsignedString(RandomSource.mix(seed, "tag:" + index), 36)));

        // Ordinary instance methods with plausible names.
        addReturner(cn, Opcodes.ACC_PUBLIC, "tag", "()Ljava/lang/String;",
                new LdcInsnNode(HBaitDecoyGenerator.neutralName(seed, "dg:value:" + index)), 'L');
        addReturner(cn, Opcodes.ACC_PUBLIC, "size", "()I",
                new LdcInsnNode(Integer.valueOf(index + 3)), 'I');

        // A synthetic accessor that looks like javac's nest-mate bridge.
        MethodNode accessor = new MethodNode(
                Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC, "access$000",
                "(L" + cn.name + ";)I", null, null);
        InsnList acc = new InsnList();
        acc.add(new VarInsnNode(Opcodes.ALOAD, 0));
        acc.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, cn.name, "size", "()I", false));
        acc.add(new InsnNode(Opcodes.IRETURN));
        accessor.instructions.add(acc);
        accessor.maxStack = 1;
        accessor.maxLocals = 1;
        cn.methods.add(accessor);

        // Fake native declaration, resolved by no library.
        cn.methods.add(new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_NATIVE,
                "nativeFetch", "(J)J", null, null));

        // Plausible invokedynamic into the two-hop bootstrap chain.
        MethodNode dispatch = new MethodNode(Opcodes.ACC_PUBLIC, "dispatch", INDY_DESC, null, null);
        InsnList d = new InsnList();
        d.add(new InvokeDynamicInsnNode("call", INDY_DESC,
                new Handle(Opcodes.H_INVOKESTATIC, bsmOwner, "outer", BSM_DESC, false)));
        d.add(new InsnNode(Opcodes.ARETURN));
        dispatch.instructions.add(d);
        dispatch.maxStack = 1;
        dispatch.maxLocals = 1;
        cn.methods.add(dispatch);

        // Decoy entry point: every third decoy looks like a runnable application.
        if (index % 3 == 0) {
            MethodNode main = new MethodNode(
                    Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "main", "([Ljava/lang/String;)V",
                    null, null);
            main.instructions.add(new InsnNode(Opcodes.RETURN));
            main.maxStack = 0;
            main.maxLocals = 1;
            cn.methods.add(main);
        }
        return cn;
    }

    /** Ring edge: decoy -> next decoy, an ordinary static call plus a reflective probe. */
    private static void addRingEdge(ClassNode from, ClassNode to, ClassNode serviceImpl,
                                    String bsmOwner) {
        MethodNode link = findOrCreateLink(from);
        InsnList insns = new InsnList();
        LabelNode merge = new LabelNode();
        insns.add(new InsnNode(Opcodes.ICONST_0));
        insns.add(new JumpInsnNode(Opcodes.IFEQ, merge));
        insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, to.name, LINK, LINK_DESC, false));
        insns.add(new LdcInsnNode(to.name.replace('/', '.')));
        insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Class", "forName",
                "(Ljava/lang/String;)Ljava/lang/Class;", false));
        insns.add(new InsnNode(Opcodes.POP));
        addServiceLookup(insns, serviceImpl);
        insns.add(new InvokeDynamicInsnNode("call", INDY_DESC,
                new Handle(Opcodes.H_INVOKESTATIC, bsmOwner, "outer", BSM_DESC, false)));
        insns.add(new InsnNode(Opcodes.POP));
        insns.add(merge);
        insertBeforeReturn(link, insns);
    }

    private static void addServiceLookup(InsnList target, ClassNode impl) {
        // ServiceLoader.load(impl.class).iterator() — consumes the loader instance.
        target.add(new LdcInsnNode(Type.getObjectType(impl.name)));
        target.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/util/ServiceLoader", "load",
                "(Ljava/lang/Class;)Ljava/util/ServiceLoader;", false));
        target.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/util/ServiceLoader", "iterator",
                "()Ljava/util/Iterator;", false));
        target.add(new InsnNode(Opcodes.POP));
    }

    // -----------------------------------------------------------------
    // The dead block that makes a decoy part of the call graph
    // -----------------------------------------------------------------

    private static int injectDeadBlock(ClassNode cn, List<ClassNode> decoys, ClassNode mirror,
                                       List<ClassNode> aux, String bsmOwner, String serviceBinary,
                                       long seed, int index) {
        MethodNode clinit = findOrCreateClinit(cn);
        if (clinit.instructions == null) return 0;

        String arm = uniqueName(cn, ARM_FIELD);
        cn.fields.add(new FieldNode(
                Injector.staticFieldAccess(cn, Opcodes.ACC_PRIVATE), arm, ARM_DESC, null, null));

        InsnList insns = new InsnList();
        // The arm is 0, so the block below is never entered at run time. A static analyser
        // cannot fold the read because the field is written in this very initialiser and is
        // also read by the injected decoy bodies.
        insns.add(new InsnNode(Opcodes.ICONST_0));
        insns.add(new FieldInsnNode(Opcodes.PUTSTATIC, cn.name, arm, ARM_DESC));

        LabelNode dead = new LabelNode();
        LabelNode merge = new LabelNode();
        insns.add(new FieldInsnNode(Opcodes.GETSTATIC, cn.name, arm, ARM_DESC));
        insns.add(new JumpInsnNode(Opcodes.IFNE, dead));
        insns.add(new JumpInsnNode(Opcodes.GOTO, merge));
        insns.add(dead);

        int edges = 0;
        for (ClassNode decoy : decoys) {
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, decoy.name, LINK, LINK_DESC, false));
            insns.add(new FieldInsnNode(Opcodes.GETSTATIC, decoy.name, "TAG",
                    "Ljava/lang/String;"));
            insns.add(new InsnNode(Opcodes.POP));
            insns.add(new InsnNode(Opcodes.ACONST_NULL));
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, decoy.name, "access$000",
                    "(L" + decoy.name + ";)I", false));
            insns.add(new InsnNode(Opcodes.POP));
            edges += 3;
        }
        if (mirror != null) {
            insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, mirror.name, LINK, LINK_DESC, false));
            edges++;
        }
        // The pass's auxiliary classes (bootstrap host, service interface and provider,
        // native bridge) are referenced by their class literal, so no generated class is an
        // island even when it has no callable member to link to.
        for (ClassNode helper : aux) {
            insns.add(new LdcInsnNode(Type.getObjectType(helper.name)));
            insns.add(new InsnNode(Opcodes.POP));
            edges++;
        }
        // Reflective lookup of a decoy binary name.
        insns.add(new LdcInsnNode(serviceBinary));
        insns.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Class", "forName",
                "(Ljava/lang/String;)Ljava/lang/Class;", false));
        insns.add(new InsnNode(Opcodes.POP));
        edges++;
        // A plausible invokedynamic site with a two-hop bootstrap.
        insns.add(new InvokeDynamicInsnNode("apply", INDY_DESC,
                new Handle(Opcodes.H_INVOKESTATIC, bsmOwner, "outer", BSM_DESC, false)));
        insns.add(new InsnNode(Opcodes.POP));
        edges++;
        // A junk constant so the site is not the only thing the block adds to the pool.
        insns.add(new LdcInsnNode("dg:" + Long.toUnsignedString(
                RandomSource.mix(seed, "junk:" + index), 36)));
        insns.add(new InsnNode(Opcodes.POP));
        insns.add(merge);

        clinit.instructions.insert(insns);
        return edges;
    }

    private static void addReturner(ClassNode cn, int access, String name, String desc,
                                    AbstractInsnNode value, char ret) {
        MethodNode m = new MethodNode(access, name, desc, null, null);
        m.instructions.add(value);
        m.instructions.add(new InsnNode(ret == 'J' ? Opcodes.LRETURN
                : ret == 'I' ? Opcodes.IRETURN
                : ret == 'F' ? Opcodes.FRETURN
                : ret == 'D' ? Opcodes.DRETURN
                : Opcodes.ARETURN));
        m.maxStack = 2;
        m.maxLocals = 1;
        cn.methods.add(m);
    }

    // -----------------------------------------------------------------
    // Mirror world
    // -----------------------------------------------------------------

    /**
     * A class with the same simple name as {@code host} in a different neutral package, with
     * the same member names and descriptors and different bodies.
     */
    private static ClassNode buildMirror(long seed, int index, ClassNode host) {
        String simple = host.name.substring(host.name.lastIndexOf('/') + 1);
        if (simple.isEmpty()) return null;
        String pkg = HBaitDecoyGenerator.neutralName(seed, ROLE_MIRROR_PKG + index);
        String pkgDir = pkg.substring(0, pkg.lastIndexOf('/'));
        String name = pkgDir + "/" + simple;
        if (name.equals(host.name)) return null;

        ClassNode cn = skeleton(name);
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        cn.superName = "java/lang/Object";
        cn.fields.add(new FieldNode(Injector.staticFieldAccess(cn, Opcodes.ACC_PRIVATE),
                "peer", "L" + host.name + ";", null, null));
        for (var fn : host.fields) {
            if ((fn.access & (Opcodes.ACC_STATIC | Opcodes.ACC_PRIVATE)) != 0) continue;
            if (fn.name == null || fn.name.equals("peer")) continue;
            try {
                Type.getType(fn.desc);
            } catch (RuntimeException e) {
                continue;
            }
            cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC, fn.name, fn.desc, null, null));
        }
        for (MethodNode mn : host.methods) {
            if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) continue;
            if (mn.name.startsWith("aj$") || mn.name.startsWith("aegisj")) continue;
            if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
            MethodNode copy = new MethodNode(Opcodes.ACC_PUBLIC, mn.name, mn.desc, null, null);
            Type ret = Type.getReturnType(mn.desc);
            if (ret.getSort() != Type.VOID) {
                copy.instructions.add(defaultValue(ret));
            }
            copy.instructions.add(new InsnNode(returnOpcode(ret)));
            copy.maxStack = 2;
            copy.maxLocals = 1 + Injector.parameterSlots(mn);
            cn.methods.add(copy);
            if (cn.methods.size() > 48) break;
        }
        // `link` is the structural edge the real class and the ring target.
        findOrCreateLink(cn);
        return cn;
    }

    private static AbstractInsnNode defaultValue(Type t) {
        return switch (t.getSort()) {
            case Type.BOOLEAN, Type.BYTE, Type.CHAR, Type.SHORT, Type.INT -> new InsnNode(Opcodes.ICONST_0);
            case Type.LONG -> new InsnNode(Opcodes.LCONST_0);
            case Type.FLOAT -> new InsnNode(Opcodes.FCONST_0);
            case Type.DOUBLE -> new InsnNode(Opcodes.DCONST_0);
            default -> new InsnNode(Opcodes.ACONST_NULL);
        };
    }

    private static int returnOpcode(Type t) {
        return switch (t.getSort()) {
            case Type.VOID -> Opcodes.RETURN;
            case Type.BOOLEAN, Type.BYTE, Type.CHAR, Type.SHORT, Type.INT -> Opcodes.IRETURN;
            case Type.LONG -> Opcodes.LRETURN;
            case Type.FLOAT -> Opcodes.FRETURN;
            case Type.DOUBLE -> Opcodes.DRETURN;
            default -> Opcodes.ARETURN;
        };
    }

    // -----------------------------------------------------------------
    // Small helpers
    // -----------------------------------------------------------------

    private static ClassNode skeleton(String name) {
        return skeleton(name, true);
    }

    private static ClassNode skeleton(String name, boolean withConstructor) {
        ClassNode cn = new ClassNode();
        cn.version = Opcodes.V21;
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        cn.name = name;
        cn.superName = "java/lang/Object";
        if (withConstructor) {
            MethodNode ctor = new MethodNode(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
            ctor.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
            ctor.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                    "java/lang/Object", "<init>", "()V", false));
            ctor.instructions.add(new InsnNode(Opcodes.RETURN));
            ctor.maxStack = 1;
            ctor.maxLocals = 1;
            cn.methods.add(ctor);
        }
        findOrCreateLink(cn);
        return cn;
    }

    private static MethodNode findOrCreateLink(ClassNode cn) {
        for (MethodNode mn : cn.methods) {
            if (LINK.equals(mn.name) && LINK_DESC.equals(mn.desc)) return mn;
        }
        MethodNode link = new MethodNode(
                Injector.methodAccess(cn, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC),
                LINK, LINK_DESC, null, null);
        link.instructions.add(new InsnNode(Opcodes.RETURN));
        link.maxStack = 0;
        link.maxLocals = 0;
        cn.methods.add(link);
        return link;
    }

    private static MethodNode findOrCreateClinit(ClassNode cn) {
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

    private static void insertBeforeReturn(MethodNode mn, InsnList insns) {
        AbstractInsnNode last = mn.instructions.getLast();
        while (last != null && last.getOpcode() != Opcodes.RETURN) last = last.getPrevious();
        if (last == null) {
            mn.instructions.add(insns);
        } else {
            mn.instructions.insertBefore(last, insns);
        }
        mn.maxStack = Math.max(mn.maxStack, 2);
    }

    private static String uniqueName(ClassNode cn, String base) {
        Set<String> used = new LinkedHashSet<>();
        for (FieldNode fn : cn.fields) used.add(fn.name);
        for (MethodNode mn : cn.methods) used.add(mn.name);
        if (!used.contains(base)) return base;
        int i = 1;
        while (used.contains(base + "$" + i)) i++;
        return base + "$" + i;
    }

    /** Deterministic per-build role names, exposed for the test and for diagnostics. */
    public static String decoyName(long seed, int index) {
        return HBaitDecoyGenerator.neutralName(seed, ROLE_DECOY + index);
    }

    public static String bsmOuterName(long seed) {
        return HBaitDecoyGenerator.neutralName(seed, ROLE_RING);
    }

    /** Unused by the pipeline; kept so a test can construct the same random stream. */
    static Random random(long seed, int index) {
        return new Random(RandomSource.mix(seed, "dg:" + index));
    }
}
