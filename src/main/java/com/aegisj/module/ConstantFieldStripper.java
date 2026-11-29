package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.ProtectionPolicy;
import com.aegisj.rt.CipherKit;
import com.aegisj.util.CodeSizeEstimator;
import com.aegisj.util.Injector;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * P71 — {@code ConstantValue} elimination for fields.
 *
 * <p>The constant encryptor rewrites {@code LDC} literals. A {@code static final String FOO =
 * "…"} is not an {@code LDC}, however: javac stores it in the {@code ConstantValue} attribute,
 * where a reader finds it in one line without running anything. This pass removes every
 * eligible {@code ConstantValue} and re-creates the value through the same decryptor the
 * constant encryptor uses:</p>
 *
 * <ul>
 *   <li>a static field is assigned at the <strong>head of {@code <clinit>}</strong>, before any
 *       user initializer can read it - exactly when the JVM would have installed the
 *       {@code ConstantValue};</li>
 *   <li>an instance field is assigned immediately after the {@code super()}/{@code this()}
 *       call of every constructor, before any user code in that constructor runs;</li>
 *   <li>the value is encrypted at rest with {@code CipherKit} and decoded by
 *       {@code AegisRuntime.s/i/j} (or the caller-checked {@code sc/ic/jc} variants);</li>
 *   <li>fields already encrypted by the annotated-field path of
 *       {@code CConstantEncryptor} are decrypted at build time and re-encrypted with the
 *       standard owner key, so only one decoder shape reaches the artifact.</li>
 * </ul>
 *
 * <p>The field itself keeps its name, descriptor and access flags. Skipped: interface
 * fields, enum constants and enum classes, records, annotation types, {@code serialVersionUID},
 * members carrying an {@code @AegisInjected}-shaped annotation, and any method whose
 * {@code Code} attribute would leave the byte budget.</p>
 */
public final class ConstantFieldStripper implements Pass {

    private static final String ID = "R-constant-fields";
    private static final String RUNTIME = "com/aegisj/rt/AegisRuntime";
    private static final String S_DESC = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    private static final String SC_DESC =
            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    private static final String I_DESC = "(ILjava/lang/String;)I";
    private static final String IC_DESC = "(ILjava/lang/String;Ljava/lang/String;)I";
    private static final String J_DESC = "(JLjava/lang/String;)J";
    private static final String JC_DESC =
            "(JLjava/lang/String;Ljava/lang/String;Ljava/lang/Object;)J";

    /** A field value that has been removed from the attribute and is ready to be recreated. */
    private record Planned(FieldNode field, String kind, Object token) {
    }

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "ConstantValue elimination (encrypted field initialisers)";
    }

    @Override
    public boolean enabled(Config config) {
        return config.constants.stripFieldValues
                && ProtectionPolicy.passEnabled(config, ProtectionPolicy.Facet.CONSTANTS);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config.Constants cfg = ctx.config.constants;
        if (!cfg.stripFieldValues) return;
        Injector.ensureRuntime(ctx.workspace, ctx.config.seed,
                ctx.config.cryptographicSeed(), cfg.hideBuildSeed);

        Set<String> kinds = kinds(cfg.stripFieldValuesKinds);
        if (kinds.isEmpty()) return;
        int tier = tierInt(cfg.tier);
        boolean checked = cfg.callerCheck || cfg.callerDerivedKey;
        long seed = ctx.config.cryptographicSeed();
        int stripped = 0;

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (!eligible(ctx, cn)) continue;
            List<Planned> statics = new ArrayList<>();
            List<Planned> instances = new ArrayList<>();

            for (FieldNode fn : new ArrayList<>(cn.fields)) {
                if (fn == null || fn.value == null) continue;
                if ("serialVersionUID".equals(fn.name)) continue;
                if ((fn.access & Opcodes.ACC_ENUM) != 0) continue;
                if (hasAegisInjectedAnnotation(fn)) continue;
                if (ctx.annotatedNoObfuscate.contains(cn.name + "#" + fn.name)) continue;
                String kind = kindOf(fn.value);
                if (kind == null || !kinds.contains(kind)) continue;

                Object value = fn.value;
                if (kind.equals("string") && ctx.annotatedEncryptString.contains(
                        cn.name + "#" + fn.name)) {
                    // CConstantEncryptor already replaced the literal with a token keyed to
                    // this field. Turn it back into the plaintext before re-encrypting it
                    // with the standard owner key, or the artifact would decrypt twice.
                    String token = String.valueOf(value);
                    try {
                        value = CipherKit.decryptString(token, seed,
                                cn.name + "#field:" + fn.name, tier);
                    } catch (RuntimeException cannotDecode) {
                        continue;
                    }
                }

                boolean isStatic = (fn.access & Opcodes.ACC_STATIC) != 0;
                if (!isStatic && constructors(cn).isEmpty()) continue;
                String keyOwner = checked
                        ? cn.name + "#caller:" + cn.name.replace('/', '.')
                        : cn.name;
                Object token;
                try {
                    token = switch (kind) {
                        case "string" -> CipherKit.encryptString(
                                String.valueOf(value), seed, keyOwner, tier);
                        case "int" -> Integer.valueOf(CipherKit.encryptInt(
                                ((Integer) value).intValue(), seed, keyOwner));
                        default -> Long.valueOf(CipherKit.encryptLong(
                                ((Long) value).longValue(), seed, keyOwner));
                    };
                } catch (RuntimeException cannotEncode) {
                    continue;   // leave the attribute in place rather than ship a bad token
                }
                List<Planned> target = isStatic ? statics : instances;
                if (target.size() >= 512) continue;   // pathological class, keep the rest
                target.add(new Planned(fn, kind, token));
            }

            if (!statics.isEmpty()) {
                MethodNode clinit = findClinit(cn);
                int remaining = clinit == null ? CodeSizeEstimator.SAFE_CODE_BUDGET
                        : CodeSizeEstimator.SAFE_CODE_BUDGET
                                - CodeSizeEstimator.estimateUpperBound(clinit);
                InsnList init = new InsnList();
                for (Planned planned : statics) {
                    if (remaining < 28) break;
                    init.add(initialise(ctx, cn, planned, true, checked));
                    remaining -= 28;
                    planned.field().value = null;
                    stripped++;
                }
                if (init.size() > 0) {
                    if (clinit == null) clinit = createClinit(cn);
                    clinit.instructions.insert(init);
                }
            }
            if (!instances.isEmpty()) {
                List<MethodNode> constructors = constructors(cn);
                if (constructors.stream().anyMatch(m -> firstConstructorCall(m) == null)) {
                    continue;
                }
                int remaining = Integer.MAX_VALUE;
                for (MethodNode constructor : constructors) {
                    remaining = Math.min(remaining,
                            CodeSizeEstimator.SAFE_CODE_BUDGET
                                    - CodeSizeEstimator.estimateUpperBound(constructor));
                }
                List<Planned> accepted = new ArrayList<>();
                for (Planned planned : instances) {
                    if (remaining < 36) break;
                    accepted.add(planned);
                    remaining -= 36;
                }
                if (accepted.isEmpty()) continue;
                for (MethodNode constructor : constructors) {
                    AbstractInsnNode superCall = firstConstructorCall(constructor);
                    InsnList init = new InsnList();
                    for (Planned planned : accepted) {
                        init.add(new VarInsnNode(Opcodes.ALOAD, 0));
                        init.add(initialise(ctx, cn, planned, false, checked));
                    }
                    constructor.instructions.insert(superCall, init);
                }
                for (Planned planned : accepted) {
                    planned.field().value = null;
                    stripped++;
                }
            }
        }

        ctx.metrics.increment("constants.fieldsStripped", stripped);
        if (ctx.config.verbose && stripped > 0) {
            System.out.println("[aegisj] " + ID + ": stripped " + stripped
                    + " ConstantValue field(s)");
        }
    }

    // -----------------------------------------------------------------
    // eligibility
    // -----------------------------------------------------------------

    private static boolean eligible(PassContext ctx, ClassNode cn) {
        if (cn == null || cn.name == null || cn.fields == null) return false;
        if (Injector.isRuntimeClass(cn.name)) return false;
        if (cn.name.startsWith("zkm/fx/")) return false;
        if (cn.name.endsWith("module-info") || cn.name.endsWith("package-info")) return false;
        if ((cn.access & (Opcodes.ACC_MODULE | Opcodes.ACC_ANNOTATION)) != 0) return false;
        // An interface field must be public static final and assigned in <clinit>; moving it
        // is legal, but the constants of a published interface are an ABI surface and the
        // gain is small. Leave interfaces untouched.
        if ((cn.access & Opcodes.ACC_INTERFACE) != 0) return false;
        if ((cn.access & Opcodes.ACC_ENUM) != 0) return false;
        if ((cn.access & Opcodes.ACC_RECORD) != 0
                || (cn.recordComponents != null && !cn.recordComponents.isEmpty())) {
            return false;
        }
        if (ctx.config.isClassExcluded(cn.name)) return false;
        if (!ctx.allowsProtection(cn.name, ProtectionPolicy.Facet.CONSTANTS)) return false;
        return !ctx.annotatedNoObfuscate.contains(cn.name);
    }

    private static boolean hasAegisInjectedAnnotation(FieldNode fn) {
        return named(fn.visibleAnnotations) || named(fn.invisibleAnnotations);
    }

    private static boolean named(List<AnnotationNode> annotations) {
        if (annotations == null) return false;
        for (AnnotationNode node : annotations) {
            if (node != null && node.desc != null && node.desc.contains("AegisInjected")) {
                return true;
            }
        }
        return false;
    }

    private static String kindOf(Object value) {
        if (value instanceof String) return "string";
        if (value instanceof Integer) return "int";
        if (value instanceof Long) return "long";
        return null;
    }

    private static Set<String> kinds(List<String> configured) {
        Set<String> out = new HashSet<>();
        if (configured == null) return out;
        for (String kind : configured) {
            if (kind == null) continue;
            String normalised = kind.trim().toLowerCase(Locale.ROOT);
            if (normalised.equals("string") || normalised.equals("strings")) out.add("string");
            else if (normalised.equals("int") || normalised.equals("integer")
                    || normalised.equals("ints")) out.add("int");
            else if (normalised.equals("long") || normalised.equals("longs")) out.add("long");
        }
        return out;
    }

    private static int tierInt(Config.ConstantTier tier) {
        if (tier == Config.ConstantTier.FAST) return CipherKit.TIER_FAST;
        if (tier == Config.ConstantTier.MAXIMUM) return CipherKit.TIER_MAXIMUM;
        return CipherKit.TIER_STRONG;
    }

    // -----------------------------------------------------------------
    // initialisers
    // -----------------------------------------------------------------

    /**
     * Builds the instruction sequence that recreates one field value.
     *
     * <p>For an instance field the {@code ALOAD 0} receiver is already on the stack; the
     * returned list therefore only pushes the value. For a static field the list is the whole
     * {@code PUTSTATIC} statement.</p>
     */
    private static InsnList initialise(PassContext ctx, ClassNode cn, Planned planned,
                                       boolean isStatic, boolean checked) {
        Config.Constants cfg = ctx.config.constants;
        InsnList out = new InsnList();
        String owner = cn.name;
        String expectedCaller = owner.replace('/', '.');
        out.add(new LdcInsnNode(planned.token()));
        out.add(new LdcInsnNode(owner));
        switch (planned.kind()) {
            case "string" -> {
                if (checked) out.add(new LdcInsnNode(expectedCaller));
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                        CConstantEncryptor.nameFor(cfg, checked ? 1 : 0),
                        checked ? SC_DESC : S_DESC, false));
            }
            case "int" -> {
                if (checked) out.add(new LdcInsnNode(expectedCaller));
                out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                        CConstantEncryptor.nameFor(cfg, checked ? 3 : 2),
                        checked ? IC_DESC : I_DESC, false));
            }
            default -> {
                if (checked) {
                    out.add(new LdcInsnNode(expectedCaller));
                    out.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                            "java/lang/invoke/MethodHandles", "lookup",
                            "()Ljava/lang/invoke/MethodHandles$Lookup;", false));
                    out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                            "java/lang/invoke/MethodHandles$Lookup", "lookupClass",
                            "()Ljava/lang/Class;", false));
                    out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                            CConstantEncryptor.nameFor(cfg, 5), JC_DESC, false));
                } else {
                    out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME,
                            CConstantEncryptor.nameFor(cfg, 4), J_DESC, false));
                }
            }
        }
        out.add(new FieldInsnNode(isStatic ? Opcodes.PUTSTATIC : Opcodes.PUTFIELD,
                owner, planned.field().name, planned.field().desc));
        return out;
    }

    private static MethodNode findClinit(ClassNode cn) {
        for (MethodNode mn : cn.methods) {
            if ("<clinit>".equals(mn.name) && "()V".equals(mn.desc)) return mn;
        }
        return null;
    }

    private static MethodNode createClinit(ClassNode cn) {
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.instructions.add(new InsnNode(Opcodes.RETURN));
        clinit.maxStack = 0;
        clinit.maxLocals = 0;
        cn.methods.add(clinit);
        return clinit;
    }

    private static List<MethodNode> constructors(ClassNode cn) {
        List<MethodNode> out = new ArrayList<>();
        for (MethodNode mn : cn.methods) {
            if ("<init>".equals(mn.name) && mn.instructions != null) out.add(mn);
        }
        return out;
    }

    /** The first {@code <init>} call of a constructor: the super()/this() invocation. */
    private static AbstractInsnNode firstConstructorCall(MethodNode constructor) {
        for (AbstractInsnNode insn : constructor.instructions.toArray()) {
            if (insn instanceof MethodInsnNode call
                    && call.getOpcode() == Opcodes.INVOKESPECIAL
                    && "<init>".equals(call.name)) {
                return insn;
            }
        }
        return null;
    }
}
