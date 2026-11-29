package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.util.Injector;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Opt-in parameter packing (P63, safe subset).
 *
 * <p>Selected <strong>private static</strong> methods stop taking their declared arguments
 * and take one {@code Object[]} instead. Every call site boxes the arguments into a fresh
 * array, and the method prologue unboxes them into the original local slots before the body
 * runs. The body itself is unchanged, so the verifier sees the same code after the prologue.
 *
 * <p>This is intentionally ABI-breaking and is never enabled by a profile. Constructors,
 * overrides, public/protected methods, natives, synthetic and bridge methods, methods that
 * are targets of a {@code MethodHandle} / {@code invokedynamic} constant, and classes whose
 * shape is observed through reflection are excluded. A method with no parameters is left
 * alone because packing it changes the descriptor for no benefit.</p>
 */
public final class ParameterPackingPass implements Pass {

    public static final String ID = "P-pack-params";
    private static final String PACKED_DESC_PREFIX = "([Ljava/lang/Object;)";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Parameter packing (opt-in, private static subset)";
    }

    @Override
    public boolean enabled(Config config) {
        return config.packing.enabled;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        List<ClassNode> classes = new ArrayList<>(ctx.workspace.classes.values());
        Set<String> handles = handleTargets(classes);
        Map<String, String> packed = new LinkedHashMap<>();
        Map<String, MethodNode> methods = new LinkedHashMap<>();

        for (ClassNode cn : classes) {
            if (cn == null || cn.name == null) continue;
            if (Injector.isRuntimeClass(cn.name)) continue;
            if (ctx.workspace.generatedClasses.containsKey(cn.name)) continue;
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ANNOTATION
                    | Opcodes.ACC_MODULE)) != 0) continue;
            if (ctx.config.isClassExcluded(cn.name)) continue;
            if (com.aegisj.analysis.AbiGuards.isShapeSensitive(ctx.analysis, cn.name)) continue;

            for (MethodNode mn : cn.methods) {
                if (!eligible(ctx, ctx.config, cn, mn, handles)) continue;
                Type[] args = Type.getArgumentTypes(mn.desc);
                String newDesc = PACKED_DESC_PREFIX + Type.getReturnType(mn.desc).getDescriptor();
                String key = key(cn.name, mn.name, mn.desc);
                packed.put(key, newDesc);
                methods.put(key, mn);
            }
        }

        if (packed.isEmpty()) {
            ctx.metrics.increment("packing.skipped");
            return;
        }

        for (Map.Entry<String, MethodNode> entry : methods.entrySet()) {
            MethodNode mn = entry.getValue();
            packMethod(mn, entry.getKey());
            ctx.metrics.increment("packing.methods");
        }

        int sites = 0;
        for (ClassNode cn : classes) {
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null) continue;
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    if (!(insn instanceof MethodInsnNode call)
                            || call.getOpcode() != Opcodes.INVOKESTATIC) continue;
                    String newDesc = packed.get(key(call.owner, call.name, call.desc));
                    if (newDesc == null) continue;
                    rewriteCall(mn, call, newDesc);
                    sites++;
                }
            }
        }
        ctx.metrics.increment("packing.sites", sites);
    }

    private static boolean eligible(PassContext ctx, Config cfg, ClassNode cn, MethodNode mn,
                                    Set<String> handles) {
        if ((mn.access & Opcodes.ACC_PRIVATE) == 0) return false;
        if ((mn.access & Opcodes.ACC_STATIC) == 0) return false;
        if ((mn.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT
                | Opcodes.ACC_SYNTHETIC | Opcodes.ACC_BRIDGE)) != 0) return false;
        if (mn.name == null || mn.name.startsWith("<") || "main".equals(mn.name)) return false;
        if (cfg.packing.safe) {
            if ((mn.access & Opcodes.ACC_VARARGS) != 0) return false;
            if (ctx.analysis != null && ctx.analysis.reflectionStrings != null
                    && ctx.analysis.reflectionStrings.contains(mn.name)) return false;
            for (String packageName : cfg.packing.excludePackages) {
                if (packageName == null || packageName.isBlank()) continue;
                String prefix = packageName.trim().replace('.', '/');
                if (cn.name.equals(prefix) || cn.name.startsWith(prefix + "/")) return false;
            }
        }
        Type[] args = Type.getArgumentTypes(mn.desc);
        if (args.length == 0 || args.length > Math.max(1, cfg.packing.maxParameters)) return false;
        if (handles.contains(key(cn.name, mn.name, mn.desc))) return false;
        for (String target : cfg.virtualizer.methods) {
            if (target == null) continue;
            if (target.equals(cn.name + "#" + mn.name)
                    || target.equals(cn.name + "." + mn.name)
                    || target.equals(mn.name)) return false;
        }
        return true;
    }

    private static void packMethod(MethodNode mn, String key) {
        Type[] args = Type.getArgumentTypes(mn.desc);
        Type result = Type.getReturnType(mn.desc);
        int arraySlot = mn.maxLocals;
        mn.maxLocals = arraySlot + 1;

        InsnList prologue = new InsnList();
        prologue.add(new VarInsnNode(Opcodes.ALOAD, 0));
        prologue.add(new VarInsnNode(Opcodes.ASTORE, arraySlot));
        int slot = 0;
        for (int i = 0; i < args.length; i++) {
            prologue.add(new VarInsnNode(Opcodes.ALOAD, arraySlot));
            prologue.add(push(i));
            prologue.add(new InsnNode(Opcodes.AALOAD));
            prologue.add(unbox(args[i]));
            prologue.add(new VarInsnNode(args[i].getOpcode(Opcodes.ISTORE), slot));
            slot += args[i].getSize();
        }
        mn.instructions.insert(prologue);
        mn.desc = PACKED_DESC_PREFIX + result.getDescriptor();
        mn.signature = null;
        mn.parameters = null;
        mn.maxStack = Math.max(mn.maxStack, args.length + 4);
    }

    private static void rewriteCall(MethodNode caller, MethodInsnNode call, String newDesc) {
        Type[] args = Type.getArgumentTypes(call.desc);
        int base = caller.maxLocals;
        int[] slots = new int[args.length];
        int cursor = base;
        for (int i = 0; i < args.length; i++) {
            slots[i] = cursor;
            cursor += args[i].getSize();
        }
        int arraySlot = cursor;
        caller.maxLocals = cursor + 1;

        InsnList pre = new InsnList();
        for (int i = args.length - 1; i >= 0; i--) {
            pre.add(new VarInsnNode(args[i].getOpcode(Opcodes.ISTORE), slots[i]));
        }
        pre.add(push(args.length));
        pre.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/Object"));
        pre.add(new VarInsnNode(Opcodes.ASTORE, arraySlot));
        for (int i = 0; i < args.length; i++) {
            pre.add(new VarInsnNode(Opcodes.ALOAD, arraySlot));
            pre.add(push(i));
            pre.add(new VarInsnNode(args[i].getOpcode(Opcodes.ILOAD), slots[i]));
            pre.add(box(args[i]));
            pre.add(new InsnNode(Opcodes.AASTORE));
        }
        pre.add(new VarInsnNode(Opcodes.ALOAD, arraySlot));
        caller.instructions.insertBefore(call, pre);
        caller.instructions.set(call, new MethodInsnNode(Opcodes.INVOKESTATIC,
                call.owner, call.name, newDesc, call.itf));
        caller.maxStack = Math.max(caller.maxStack, args.length + 6);
    }

    /** Unbox a value already on the stack; object/array values only need a cast. */
    private static InsnList unbox(Type type) {
        InsnList out = new InsnList();
        if (type.getSort() == Type.OBJECT) {
            out.add(new TypeInsnNode(Opcodes.CHECKCAST, type.getInternalName()));
            return out;
        }
        if (type.getSort() == Type.ARRAY) {
            out.add(new TypeInsnNode(Opcodes.CHECKCAST, type.getDescriptor()));
            return out;
        }
        switch (type.getSort()) {
            case Type.BOOLEAN -> {
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Boolean"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                        "java/lang/Boolean", "booleanValue", "()Z", false));
            }
            case Type.BYTE -> {
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Byte"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                        "java/lang/Byte", "byteValue", "()B", false));
            }
            case Type.CHAR -> {
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Character"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                        "java/lang/Character", "charValue", "()C", false));
            }
            case Type.SHORT -> {
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Short"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                        "java/lang/Short", "shortValue", "()S", false));
            }
            case Type.INT -> {
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Integer"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                        "java/lang/Integer", "intValue", "()I", false));
            }
            case Type.LONG -> {
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Long"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                        "java/lang/Long", "longValue", "()J", false));
            }
            case Type.FLOAT -> {
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Float"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                        "java/lang/Float", "floatValue", "()F", false));
            }
            case Type.DOUBLE -> {
                out.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/Double"));
                out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                        "java/lang/Double", "doubleValue", "()D", false));
            }
            default -> throw new IllegalArgumentException("unsupported parameter type " + type);
        }
        return out;
    }

    /** Box a value already on the stack; object/array values are already boxed. */
    private static InsnList box(Type type) {
        InsnList out = new InsnList();
        if (type.getSort() == Type.OBJECT || type.getSort() == Type.ARRAY) return out;
        switch (type.getSort()) {
            case Type.BOOLEAN -> out.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/Boolean", "valueOf", "(Z)Ljava/lang/Boolean;", false));
            case Type.BYTE -> out.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/Byte", "valueOf", "(B)Ljava/lang/Byte;", false));
            case Type.CHAR -> out.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/Character", "valueOf", "(C)Ljava/lang/Character;", false));
            case Type.SHORT -> out.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/Short", "valueOf", "(S)Ljava/lang/Short;", false));
            case Type.INT -> out.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false));
            case Type.LONG -> out.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", false));
            case Type.FLOAT -> out.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false));
            case Type.DOUBLE -> out.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                    "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", false));
            default -> throw new IllegalArgumentException("unsupported parameter type " + type);
        }
        return out;
    }

    private static AbstractInsnNode push(int value) {
        if (value >= -1 && value <= 5) {
            return new InsnNode(Opcodes.ICONST_0 + value);
        }
        if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            return new IntInsnNode(Opcodes.BIPUSH, value);
        }
        if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            return new IntInsnNode(Opcodes.SIPUSH, value);
        }
        return new LdcInsnNode(Integer.valueOf(value));
    }

    private static Set<String> handleTargets(List<ClassNode> classes) {
        Set<String> out = new HashSet<>();
        for (ClassNode cn : classes) {
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null) continue;
                for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
                     insn = insn.getNext()) {
                    if (insn instanceof LdcInsnNode ldc) {
                        addHandle(out, ldc.cst);
                    } else if (insn instanceof InvokeDynamicInsnNode indy) {
                        for (Object arg : indy.bsmArgs) addHandle(out, arg);
                    }
                }
            }
        }
        return out;
    }

    private static void addHandle(Set<String> out, Object value) {
        if (value instanceof Handle handle) {
            out.add(key(handle.getOwner(), handle.getName(), handle.getDesc()));
        }
    }

    private static String key(String owner, String name, String desc) {
        return owner + "#" + name + "#" + desc;
    }
}
