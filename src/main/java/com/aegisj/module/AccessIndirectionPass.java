package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.ProtectionPolicy;
import com.aegisj.core.RandomSource;
import com.aegisj.analysis.StackIntrospection;
import com.aegisj.util.BytecodeNoise;
import com.aegisj.util.CodeSizeEstimator;
import com.aegisj.util.Injector;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * P70 — external access indirection.
 *
 * <p>The rewriter walks every instruction and, for a <strong>public member of a class outside
 * the archive</strong>, replaces the access with a call to a generated static wrapper in a
 * carrier class:</p>
 *
 * <ul>
 *   <li>{@code GETSTATIC}/{@code PUTSTATIC}/{@code GETFIELD}/{@code PUTFIELD} become an
 *       {@code INVOKESTATIC} whose descriptor takes the receiver (instance access) plus the
 *       value and returns the value for a read;</li>
 *   <li>{@code INVOKEVIRTUAL}/{@code INVOKESTATIC}/{@code INVOKEINTERFACE} become an
 *       {@code INVOKESTATIC} with the receiver prepended for instance calls.</li>
 * </ul>
 *
 * <p>The wrapper carries exactly the original instruction, so the stack shape at the call
 * site is unchanged: the receiver and arguments are already on the operand stack, and the
 * wrapper's descriptor declares them as its parameters. No extra instruction is emitted at
 * the site, and therefore no caller can exceed its code budget because of this pass.</p>
 *
 * <p>Why it matters:</p>
 * <ol>
 *   <li>the caller's constant pool no longer names the external owner or member, which is
 *       exactly the cleartext edge a decompiler prints and a call-graph tool follows;</li>
 *   <li>the call graph gains generated nodes that all resolve to thin, plausible bodies;</li>
 *   <li>the wrappers are ordinary package-private static methods, so {@code KeyDispatchPass}
 *       may extend them like any application method;</li>
 *   <li>the original owner/member moves into a generated class that structure hiding
 *       already treats like every other carrier.</li>
 * </ol>
 *
 * <p>The pass is deliberately conservative:</p>
 * <ul>
 *   <li>{@code <init>}, {@code INVOKESPECIAL}, array owners and every owner inside the
 *       workspace are skipped ({@code new X()} cannot be turned into a static call);</li>
 *   <li>a class that reads its own stack, or calls a class that does, is skipped: an extra
 *       wrapper frame changes what a stack read observes;</li>
 *   <li>caller-sensitive platform APIs ({@code MethodHandles.lookup}, {@code System.load},
 *       {@code Class.forName}, the {@code Module} mutators) are never wrapped, because their
 *       answer depends on the immediate caller;</li>
 *   <li>a member that appears as a {@code MethodHandle} constant is skipped: the handle would
 *       bypass the wrapper;</li>
 *   <li>loadable owners have to declare the member {@code public}; unloadable owners are
 *       accepted only when they are neither a supertype nor a nestmate of the caller, so the
 *       access was not protected or nest-private.</li>
 * </ul>
 */
public final class AccessIndirectionPass implements Pass {

    private static final String ID = "Q-access-indirection";
    private static final String NAME_SALT = "access|";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "External access indirection (generated static wrappers)";
    }

    @Override
    public boolean enabled(Config config) {
        return ProtectionPolicy.passEnabled(config, ProtectionPolicy.Facet.INDIRECTION);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config.Indirection cfg = ctx.config.indirection;
        int maxSites = Math.max(0, cfg.maxSites);
        if (maxSites == 0 || (!cfg.includeFields && !cfg.includeMethods)) return;

        long seed = ctx.config.cryptographicSeed();
        Set<String> handleBound = handleBoundMembers(ctx);
        Map<String, CarrierPool> pools = new LinkedHashMap<>();
        List<ClassNode> originals = new ArrayList<>(ctx.workspace.classes.values());
        int sites = 0;
        int fields = 0;
        int methods = 0;

        for (ClassNode cn : originals) {
            if (!writable(ctx, cn)) continue;
            for (MethodNode mn : cn.methods) {
                if (mn == null || mn.instructions == null) continue;
                if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                // The polymorphic member list is the constant encryptor's "do not rewrite
                // this decryptor site" bookkeeping, not a user exclusion. Only the explicit
                // excludedMembers list may suppress the indirection.
                if (ctx.config.isExplicitlyExcludedMember(cn.name, mn.name)) continue;
                if (ctx.annotatedNoObfuscate.contains(cn.name + "#" + mn.name)
                        || ctx.annotatedNoObfuscate.contains(cn.name)) {
                    continue;
                }
                if (!CodeSizeEstimator.withinBudget(mn)) continue;

                boolean constructor = "<init>".equals(mn.name);
                boolean initialised = !constructor;
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    if (sites >= maxSites) break;
                    if (constructor && !initialised) {
                        // Only accesses after the super()/this() call are legal and safe: the
                        // receiver of an earlier access would be uninitialised `this`.
                        if (insn instanceof MethodInsnNode call
                                && call.getOpcode() == Opcodes.INVOKESPECIAL
                                && "<init>".equals(call.name)) {
                            initialised = true;
                        }
                        continue;
                    }
                    if (insn instanceof FieldInsnNode field && cfg.includeFields) {
                        if (!fieldEligible(ctx, cn, field, handleBound)) continue;
                        CarrierPool pool = pool(ctx, pools, cn.name, cfg.carriers);
                        if (pool == null) continue;
                        MethodInsnNode wrapper = pool.wrapperFor(field, seed);
                        if (wrapper == null) continue;
                        mn.instructions.set(field, wrapper);
                        sites++;
                        fields++;
                    } else if (insn instanceof MethodInsnNode call && cfg.includeMethods) {
                        if (!methodEligible(ctx, cn, call, handleBound)) continue;
                        CarrierPool pool = pool(ctx, pools, cn.name, cfg.carriers);
                        if (pool == null) continue;
                        MethodInsnNode wrapper = pool.wrapperFor(call, seed);
                        if (wrapper == null) continue;
                        mn.instructions.set(call, wrapper);
                        sites++;
                        methods++;
                    }
                }
            }
        }

        int carriers = 0;
        for (CarrierPool pool : pools.values()) carriers += pool.created;
        ctx.metrics.increment("indirection.sites", sites);
        ctx.metrics.increment("indirection.fields", fields);
        ctx.metrics.increment("indirection.methods", methods);
        ctx.metrics.increment("indirection.carriers", carriers);
        if (ctx.config.verbose) {
            System.out.println("[aegisj] " + ID + ": " + sites + " access sites ("
                    + fields + " fields, " + methods + " methods), " + carriers
                    + " carrier classes");
        }
    }

    // -----------------------------------------------------------------
    // Eligibility
    // -----------------------------------------------------------------

    /** True when the class may be rewritten at all. */
    private static boolean writable(PassContext ctx, ClassNode cn) {
        if (cn == null || cn.name == null || cn.methods == null) return false;
        if (Injector.isRuntimeClass(cn.name)) return false;
        if (cn.name.startsWith("zkm/fx/")) return false;
        if (cn.name.endsWith("module-info") || cn.name.endsWith("package-info")) return false;
        if ((cn.access & (Opcodes.ACC_MODULE | Opcodes.ACC_ANNOTATION)) != 0) return false;
        if (ctx.config.isClassExcluded(cn.name)) return false;
        if (ctx.annotatedNoObfuscate.contains(cn.name)) return false;
        if (!ctx.allowsProtection(cn.name, ProtectionPolicy.Facet.INDIRECTION)) return false;
        // A wrapper inserts one stack frame between the caller and the platform call. Any
        // program that observes its own frames must keep the original call shape.
        return !StackIntrospection.isStackIntrospective(ctx.analysis, cn.name);
    }

    /** True when an external member access may be moved to a wrapper. */
    private static boolean commonEligible(PassContext ctx, ClassNode caller, String owner,
                                          String name, String desc, int opcode,
                                          Set<String> handleBound) {
        if (owner == null || name == null || desc == null) return false;
        if (owner.startsWith("[")) return false;
        if (caller.name.equals(owner)) return false;
        if (ctx.workspace.classes.containsKey(owner)) return false;
        if (Injector.isRuntimeClass(owner)) return false;
        if (ctx.config.isClassExcluded(owner)) return false;
        if (name.startsWith("<")) return false;
        if (opcode == Opcodes.INVOKESPECIAL) return false;
        if (handleBound.contains(owner + "#" + name + desc)) return false;
        if (callerSensitive(owner, name)) return false;
        return !isSupertypeOrNestmate(ctx, caller, owner);
    }

    private static boolean fieldEligible(PassContext ctx, ClassNode caller, FieldInsnNode field,
                                         Set<String> handleBound) {
        int opcode = field.getOpcode();
        if (opcode != Opcodes.GETSTATIC && opcode != Opcodes.PUTSTATIC
                && opcode != Opcodes.GETFIELD && opcode != Opcodes.PUTFIELD) {
            return false;
        }
        if (!commonEligible(ctx, caller, field.owner, field.name, field.desc, opcode,
                handleBound)) {
            return false;
        }
        return accessible(ctx, caller, field.owner, field.name, field.desc,
                opcode == Opcodes.GETSTATIC || opcode == Opcodes.PUTSTATIC, true);
    }

    private static boolean methodEligible(PassContext ctx, ClassNode caller, MethodInsnNode call,
                                          Set<String> handleBound) {
        int opcode = call.getOpcode();
        if (opcode != Opcodes.INVOKEVIRTUAL && opcode != Opcodes.INVOKESTATIC
                && opcode != Opcodes.INVOKEINTERFACE) {
            return false;
        }
        if (!commonEligible(ctx, caller, call.owner, call.name, call.desc, opcode,
                handleBound)) {
            return false;
        }
        return accessible(ctx, caller, call.owner, call.name, call.desc,
                opcode == Opcodes.INVOKESTATIC, false);
    }

    /**
     * True when the carrier (which lives in the caller's package) can perform the access.
     *
     * <p>A loadable owner is resolved with plain reflection and the member must be public.
     * An owner that the build cannot load is trusted only because the original caller could
     * already perform the same access: the carrier shares the caller's package, so a
     * package-private or same-package-protected member stays reachable. Protected members of
     * a supertype and nest-private members are excluded separately
     * ({@link #isSupertypeOrNestmate}), because the carrier is neither a subclass nor a
     * nestmate of the caller.</p>
     */
    private static boolean accessible(PassContext ctx, ClassNode caller, String owner,
                                      String name, String desc, boolean wantStatic,
                                      boolean field) {
        Class<?> type = load(owner);
        if (type == null) return true;
        try {
            if (!Modifier.isPublic(type.getModifiers()) && !samePackage(caller.name, owner)) {
                return false;
            }
            if (field) {
                Field member = type.getField(name);
                if (!Modifier.isPublic(member.getModifiers())) return false;
                if (Modifier.isStatic(member.getModifiers()) != wantStatic) return false;
                return Type.getType(member.getType()).getDescriptor().equals(desc);
            }
            Class<?>[] parameters = parameterTypes(desc);
            if (parameters == null) return false;
            Method member = type.getMethod(name, parameters);
            if (!Modifier.isPublic(member.getModifiers())) return false;
            // Covariant return types are legal: the reflective declaration may report a
            // supertype of the descriptor's return type. Matching parameters is enough.
            return Modifier.isStatic(member.getModifiers()) == wantStatic;
        } catch (NoSuchFieldException | NoSuchMethodException | LinkageError
                 | SecurityException e) {
            return false;
        }
    }

    private static Class<?>[] parameterTypes(String descriptor) {
        Type[] arguments = Type.getArgumentTypes(descriptor);
        Class<?>[] out = new Class<?>[arguments.length];
        for (int i = 0; i < arguments.length; i++) {
            Class<?> resolved = load(arguments[i]);
            if (resolved == null) return null;
            out[i] = resolved;
        }
        return out;
    }

    private static Class<?> load(String internalName) {
        if (internalName == null || internalName.isEmpty()) return null;
        try {
            return Class.forName(internalName.replace('/', '.'), false,
                    AccessIndirectionPass.class.getClassLoader());
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Class<?> load(Type type) {
        if (type == null) return null;
        return switch (type.getSort()) {
            case Type.VOID -> void.class;
            case Type.BOOLEAN -> boolean.class;
            case Type.CHAR -> char.class;
            case Type.BYTE -> byte.class;
            case Type.SHORT -> short.class;
            case Type.INT -> int.class;
            case Type.FLOAT -> float.class;
            case Type.LONG -> long.class;
            case Type.DOUBLE -> double.class;
            case Type.ARRAY -> load(type.getDescriptor());
            case Type.OBJECT -> load(type.getInternalName());
            default -> null;
        };
    }

    private static boolean samePackage(String left, String right) {
        return MethodExtractionPass.packageOf(left).equals(MethodExtractionPass.packageOf(right));
    }

    /**
     * True when the owner is an (external) supertype of the caller or shares its nest.
     *
     * <p>The in-JAR ancestry is walked; an external class node cannot be inspected, so a
     * direct external supertype/interfaces entry is compared as well. A nest host is named
     * directly in the {@code NestHost} attribute.</p>
     */
    private static boolean isSupertypeOrNestmate(PassContext ctx, ClassNode caller, String owner) {
        if (owner.equals(caller.nestHostClass)) return true;
        if (caller.nestHostClass != null
                && (owner.equals(caller.nestHostClass)
                        || owner.startsWith(caller.nestHostClass + "$"))) {
            // A nest sibling can reach a private member directly (JVMS 5.4.4); the carrier is
            // not a nestmate of the caller, so it cannot.
            return true;
        }
        if (caller.nestMembers != null && caller.nestMembers.contains(owner)) return true;
        if (owner.equals(caller.superName)) return true;
        if (caller.interfaces != null && caller.interfaces.contains(owner)) return true;
        Deque<String> queue = new ArrayDeque<>();
        if (caller.superName != null) queue.add(caller.superName);
        if (caller.interfaces != null) queue.addAll(caller.interfaces);
        Set<String> visited = new HashSet<>();
        while (!queue.isEmpty()) {
            String current = queue.poll();
            if (current == null || !visited.add(current)) continue;
            if (current.equals(owner)) return true;
            ClassNode node = ctx.workspace.classes.get(current);
            if (node == null) continue;
            if (owner.equals(node.superName)
                    || (node.interfaces != null && node.interfaces.contains(owner))) {
                return true;
            }
            if (node.superName != null) queue.add(node.superName);
            if (node.interfaces != null) queue.addAll(node.interfaces);
        }
        return false;
    }

    /** APIs whose result depends on the immediate caller, so a wrapper would break them. */
    private static boolean callerSensitive(String owner, String name) {
        if ("java/lang/invoke/MethodHandles".equals(owner)) {
            return "lookup".equals(name) || "privateLookupIn".equals(name);
        }
        if ("java/lang/System".equals(owner)) {
            return "load".equals(name) || "loadLibrary".equals(name)
                    || "getSecurityManager".equals(name) || "setSecurityManager".equals(name);
        }
        if ("java/lang/Module".equals(owner)) {
            return "addExports".equals(name) || "addOpens".equals(name)
                    || "addReads".equals(name) || "addUses".equals(name);
        }
        if ("java/lang/StackWalker".equals(owner)
                || "java/lang/StackWalker$StackFrame".equals(owner)) {
            return true;
        }
        if ("java/lang/Class".equals(owner) && "forName".equals(name)) return true;
        // A reflective access check uses the immediate caller class. The carrier may be in
        // the same package but is neither the caller's subclass nor a nestmate, so moving
        // the call can turn a legal access into an IllegalAccessException.
        if ("java/lang/reflect/Method".equals(owner) && "invoke".equals(name)) return true;
        if ("java/lang/reflect/Constructor".equals(owner) && "newInstance".equals(name)) {
            return true;
        }
        if (owner.startsWith("java/lang/reflect/Field") && name.startsWith("get")) return true;
        if (owner.startsWith("java/lang/reflect/Field") && name.startsWith("set")) return true;
        if ("java/lang/Class".equals(owner) && "newInstance".equals(name)) return true;
        return false;
    }

    // -----------------------------------------------------------------
    // Wrapper generation
    // -----------------------------------------------------------------

    /** One deduplicated wrapper: its carrier, name and descriptor. */
    private record Wrapper(String owner, String name, String descriptor) {
    }

    /** Carrier classes of one package, plus the deduplicated wrapper methods. */
    private static final class CarrierPool {
        final String pkg;
        final List<ClassNode> carriers = new ArrayList<>();
        final Map<String, Wrapper> wrappers = new HashMap<>();
        int created;

        CarrierPool(String pkg) {
            this.pkg = pkg;
        }

        MethodInsnNode wrapperFor(FieldInsnNode field, long seed) {
            return wrapperFor(kindOf(field.getOpcode()), field.owner, field.name, field.desc,
                    field.getOpcode(), seed);
        }

        MethodInsnNode wrapperFor(MethodInsnNode call, long seed) {
            return wrapperFor(kindOf(call.getOpcode()), call.owner, call.name, call.desc,
                    call.getOpcode(), seed);
        }

        private MethodInsnNode wrapperFor(String kind, String owner, String name, String desc,
                                          int opcode, long seed) {
            String key = kind + "|" + owner + "|" + name + "|" + desc;
            Wrapper existing = wrappers.get(key);
            if (existing != null) {
                return new MethodInsnNode(Opcodes.INVOKESTATIC, existing.owner(),
                        existing.name(), existing.descriptor(), false);
            }
            if (carriers.isEmpty()) return null;
            String descriptor = fullDescriptor(opcode, owner, desc);
            ClassNode carrier = carriers.get(Math.floorMod(key.hashCode(), carriers.size()));
            Set<String> used = new HashSet<>();
            for (MethodNode method : carrier.methods) {
                used.add(method.name + method.desc);
            }
            String base = "m" + Long.toUnsignedString(RandomSource.mix(seed, NAME_SALT + key), 36);
            String wrapperName = base;
            for (int suffix = 1; used.contains(wrapperName + descriptor); suffix++) {
                wrapperName = base + "$" + Integer.toHexString(suffix);
            }
            carrier.methods.add(buildWrapper(wrapperName, descriptor, opcode, owner, name, desc));
            Wrapper created = new Wrapper(carrier.name, wrapperName, descriptor);
            wrappers.put(key, created);
            return new MethodInsnNode(Opcodes.INVOKESTATIC, created.owner(), created.name(),
                    created.descriptor(), false);
        }
    }

    private static String kindOf(int opcode) {
        return switch (opcode) {
            case Opcodes.GETSTATIC -> "GS";
            case Opcodes.PUTSTATIC -> "PS";
            case Opcodes.GETFIELD -> "GF";
            case Opcodes.PUTFIELD -> "PF";
            case Opcodes.INVOKESTATIC -> "S";
            case Opcodes.INVOKEINTERFACE -> "I";
            default -> "V";
        };
    }

    private static String fullDescriptor(int opcode, String owner, String desc) {
        return switch (opcode) {
            case Opcodes.GETSTATIC -> "()" + desc;
            case Opcodes.PUTSTATIC -> "(" + desc + ")V";
            case Opcodes.GETFIELD -> "(L" + owner + ";)" + desc;
            case Opcodes.PUTFIELD -> "(L" + owner + ";" + desc + ")V";
            case Opcodes.INVOKEVIRTUAL, Opcodes.INVOKEINTERFACE ->
                    "(L" + owner + ";" + desc.substring(1);
            default -> desc;
        };
    }

    private static MethodNode buildWrapper(String name, String descriptor, int opcode,
                                           String owner, String memberName, String memberDesc) {
        MethodNode wrapper = new MethodNode(Opcodes.ASM9,
                Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC, name, descriptor, null, null);
        InsnList instructions = wrapper.instructions;
        int slot = 0;
        for (Type argument : Type.getArgumentTypes(descriptor)) {
            instructions.add(new VarInsnNode(argument.getOpcode(Opcodes.ILOAD), slot));
            slot += argument.getSize();
        }
        if (opcode == Opcodes.GETSTATIC || opcode == Opcodes.PUTSTATIC
                || opcode == Opcodes.GETFIELD || opcode == Opcodes.PUTFIELD) {
            instructions.add(new FieldInsnNode(opcode, owner, memberName, memberDesc));
        } else {
            instructions.add(new MethodInsnNode(opcode, owner, memberName, memberDesc,
                    opcode == Opcodes.INVOKEINTERFACE));
        }
        Type result = Type.getReturnType(descriptor);
        instructions.add(new InsnNode(result.getOpcode(Opcodes.IRETURN)));
        wrapper.maxLocals = slot;
        wrapper.maxStack = slot + 4;
        return wrapper;
    }

    /** Lazily creates the carrier set of a package and returns the pool for the caller. */
    private static CarrierPool pool(PassContext ctx, Map<String, CarrierPool> pools,
                                    String callerName, int configuredCarriers) {
        String pkg = MethodExtractionPass.packageOf(callerName);
        CarrierPool pool = pools.get(pkg);
        if (pool != null) return pool;
        pool = new CarrierPool(pkg);
        int count = Math.max(1, Math.min(64, configuredCarriers));
        for (int index = 0; index < count; index++) {
            ClassNode carrier = newCarrier(ctx, pkg, index);
            if (carrier == null) continue;
            ctx.workspace.classes.put(carrier.name, carrier);
            pool.carriers.add(carrier);
            pool.created++;
        }
        if (pool.carriers.isEmpty()) return null;
        pools.put(pkg, pool);
        return pool;
    }

    /** A plausible carrier class with a seed-derived name, exactly like extraction's. */
    private static ClassNode newCarrier(PassContext ctx, String pkg, int index) {
        String base = pkg.isEmpty() ? "aegisjext" : pkg;
        for (int attempt = 0; attempt < 64; attempt++) {
            String simple = "Z" + Integer.toHexString(
                    (pkg.hashCode() * 31 + (1000 + index) * 7919 + attempt) & 0x7fffffff);
            String internal = base + "/" + simple;
            if (ctx.workspace.classes.containsKey(internal)) continue;
            ClassNode cn = new ClassNode(Opcodes.ASM9);
            cn.version = Opcodes.V17;
            cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER;
            cn.name = internal;
            cn.superName = "java/lang/Object";
            BytecodeNoise.decorateCarrier(cn, ctx.random.forPass(ID, internal),
                    new BytecodeNoise.NameSupplier() {
                        private int counter;

                        @Override
                        public String next() {
                            return "n" + Integer.toHexString(counter++);
                        }
                    });
            return cn;
        }
        return null;
    }

    // -----------------------------------------------------------------
    // Handles
    // -----------------------------------------------------------------

    /** Every member referenced by a {@code MethodHandle} constant, as {@code owner#name+desc}. */
    private static Set<String> handleBoundMembers(PassContext ctx) {
        Set<String> bound = new HashSet<>();
        for (ClassNode cn : ctx.workspace.classes.values()) {
            if (cn == null || cn.methods == null) continue;
            for (MethodNode method : cn.methods) {
                if (method == null || method.instructions == null) continue;
                for (AbstractInsnNode insn : method.instructions.toArray()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Handle handle) {
                        bound.add(handle.getOwner() + "#" + handle.getName() + handle.getDesc());
                    } else if (insn instanceof InvokeDynamicInsnNode indy
                            && indy.bsmArgs != null) {
                        for (Object argument : indy.bsmArgs) {
                            if (argument instanceof Handle handle) {
                                bound.add(handle.getOwner() + "#" + handle.getName()
                                        + handle.getDesc());
                            }
                        }
                    }
                }
            }
        }
        return bound;
    }
}
