package com.aegisj.patchemit;

import com.aegisj.core.PassContext;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;

import static com.aegisj.patchemit.EmitSupport.*;
import static org.objectweb.asm.Opcodes.*;

/**
 * Real bytecode countermeasures for the "new" deobfuscators researched in
 * {@code docs/research/MORE_DEOBFUSCATORS.md}: Threadtear's executing VM, Recaf's static evaluator
 * and flow transformers, opastorello's sandbox string transformer, JMD's one-hop constant
 * deobfuscators and the legacy zelixkiller ZKM detectors.
 *
 * <p>Every id produces a concrete, loadable class in {@code ctx.workspace}. The classes are
 * inert decoys from the protected application's point of view, but {@code NewToolPatchTest}
 * loads them and checks that poison/plaintext is returned in the correct caller context.</p>
 */
public final class NewToolEmitters implements PatchEmitter {

    /** Catalogue ids implemented by this emitter (all added to {@code PatchCatalog} as emitted). */
    public static final List<String> IDS = List.of(
            "NT-TTVM", "NT-REC-INL", "NT-REC-FLOW", "NT-OPA-SBX", "NT-JMD-STR", "NT-ZKM-DEC");

    /** Value returned when a guard rejects the calling context. */
    public static final String POISON = "AEGISJ-NEWTOOL-POISON";

    /** Tool identifier used by Threadtear's sandboxed VM — not a self-label of our bait. */
    private static final String THREADTEAR_VM = "me.nov.threadtear.asm.vm.VM";

    @Override
    public List<String> ids() {
        return IDS;
    }

    /**
     * Neutral internal name for one emitted class. Only hash-derived letters/digits are used, so
     * the result cannot inherit tool, project or purpose vocabulary from the emitter id.
     */
    public static String internalName(PassContext ctx, String emitterId, int variant) {
        String material = Long.toUnsignedString(ctx.config.seed) + "\0" + emitterId + "\0" + variant;
        byte[] hash = sha256(material.getBytes(StandardCharsets.UTF_8));
        return "p/" + hex(hash, 16) + "/c" + hex(hash, 16, 16);
    }

    /** Name of the first (or only) class emitted for an id. */
    public static String internalName(PassContext ctx, String emitterId) {
        return internalName(ctx, emitterId, 0);
    }

    /** All concrete class names emitted by this family, in stable emitter/variant order. */
    public static List<String> emittedNames(PassContext ctx) {
        List<String> names = new ArrayList<>();
        for (String id : IDS) {
            int variants = "NT-OPA-SBX".equals(id) || "NT-ZKM-DEC".equals(id) ? 2 : 1;
            for (int variant = 0; variant < variants; variant++) {
                names.add(internalName(ctx, id, variant));
            }
        }
        return List.copyOf(names);
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static String hex(byte[] bytes, int length) {
        return hex(bytes, 0, length);
    }

    private static String hex(byte[] bytes, int offset, int length) {
        char[] out = new char[length * 2];
        for (int i = 0; i < length; i++) {
            int value = bytes[offset + i] & 0xFF;
            out[i * 2] = Character.forDigit(value >>> 4, 16);
            out[i * 2 + 1] = Character.forDigit(value & 0xF, 16);
        }
        return new String(out);
    }

    @Override
    public void emit(String id, PassContext ctx) {
        switch (id) {
            case "NT-TTVM" -> threadtearVm(ctx);
            case "NT-REC-INL" -> recafCallResult(ctx);
            case "NT-REC-FLOW" -> recafFlow(ctx);
            case "NT-OPA-SBX" -> opastorelloLookup(ctx);
            case "NT-JMD-STR" -> jmdRuntimeKey(ctx);
            case "NT-ZKM-DEC" -> zelixDecoy(ctx);
            default -> throw new IllegalArgumentException("Unknown new-tool patch: " + id);
        }
    }

    private static ClassNode cls(PassContext ctx, String emitterId, int variant) {
        ClassNode cn = newClass(internalName(ctx, emitterId, variant));
        addConstructor(cn);
        addTo(ctx, cn);
        return cn;
    }

    /**
     * The name of the static field that holds the shared stack walker.
     *
     * <p>Neutral on purpose: the generated class must not label itself.</p>
     */
    private static final String WALKER_FIELD = "w";

    /**
     * Installs one shared {@link StackWalker} instance in the generated class.
     *
     * <p>P48: the guarded decryptors used to call {@code StackWalker.getInstance(...)} on
     * <em>every</em> invocation. That allocates a fresh walker - and a fresh traversal
     * buffer - per call, and the guard sits on the hot path of every encrypted constant:
     * one million literal reads cost about eight seconds. The walker is now a static field
     * that is created once in {@code <clinit>}.</p>
     *
     * <p>Only the <em>walker</em> moves; the {@code getCallerClass()} call stays in the
     * guarded method, because it has to report the caller of that method.</p>
     */
    private static void ensureWalker(ClassNode cn) {
        for (org.objectweb.asm.tree.FieldNode f : cn.fields) {
            if (WALKER_FIELD.equals(f.name)) return;
        }
        addField(cn, ACC_PRIVATE | ACC_STATIC, WALKER_FIELD, "Ljava/lang/StackWalker;", null);
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                field(GETSTATIC, "java/lang/StackWalker$Option", "RETAIN_CLASS_REFERENCE",
                        "Ljava/lang/StackWalker$Option;"),
                invoke(INVOKESTATIC, "java/lang/StackWalker", "getInstance",
                        "(Ljava/lang/StackWalker$Option;)Ljava/lang/StackWalker;"),
                field(PUTSTATIC, cn.name, WALKER_FIELD, "Ljava/lang/StackWalker;"),
                insn(RETURN)));
    }

    /**
     * Caller class name using {@code StackWalker.getCallerClass()}.
     * This must be inlined in the guarded method: {@code getCallerClass()} returns the caller of
     * the method that invokes it, so delegating to a helper would return the helper's caller.
     */
    private static InsnList callerName(ClassNode owner) {
        ensureWalker(owner);
        return list(
                field(GETSTATIC, owner.name, WALKER_FIELD, "Ljava/lang/StackWalker;"),
                invoke(INVOKEVIRTUAL, "java/lang/StackWalker", "getCallerClass", "()Ljava/lang/Class;"),
                invoke(INVOKEVIRTUAL, "java/lang/Class", "getName", "()Ljava/lang/String;"));
    }

    /** {@code String.equals(Object)} — identity compares on {@code Class.getName()} are fragile. */
    private static InsnList stringEquals() {
        return list(invoke(INVOKEVIRTUAL, "java/lang/String", "equals", "(Ljava/lang/Object;)Z"));
    }

    /** XOR every char of the string in {@code stringSlot} with the int in {@code keySlot}. */
    private static InsnList xorBody(int stringSlot, int keySlot, int arrSlot, int idxSlot) {
        LabelNode loop = label();
        LabelNode done = label();
        return list(
                var(ALOAD, stringSlot),
                invoke(INVOKEVIRTUAL, "java/lang/String", "toCharArray", "()[C"),
                var(ASTORE, arrSlot),
                iconst(0), var(ISTORE, idxSlot),
                loop,
                var(ILOAD, idxSlot), var(ALOAD, arrSlot), insn(ARRAYLENGTH),
                jump(IF_ICMPGE, done),
                var(ALOAD, arrSlot), var(ILOAD, idxSlot),
                var(ALOAD, arrSlot), var(ILOAD, idxSlot), insn(CALOAD),
                var(ILOAD, keySlot), insn(IXOR), insn(I2C), insn(CASTORE),
                iinc(idxSlot, 1),
                jump(GOTO, loop),
                done,
                type(NEW, "java/lang/String"), insn(DUP),
                var(ALOAD, arrSlot),
                invoke(INVOKESPECIAL, "java/lang/String", "<init>", "([C)V"),
                insn(ARETURN));
    }

    // ------------------------------------------------------------------ NT-TTVM

    /** A decryptor that Threadtear's {@code VM}/{@code Sandbox} cannot execute faithfully. */
    private static void threadtearVm(PassContext ctx) {
        ClassNode cn = cls(ctx, "NT-TTVM", 0);
        LabelNode notVm = label();
        LabelNode poison = label();

        InsnList body = list();
        // 1. Caller-frame check (the exact class Threadtear's VM uses to run decryptors).
        body.add(callerName(cn));
        body.add(var(ASTORE, 1));
        body.add(ldc(THREADTEAR_VM));
        body.add(var(ALOAD, 1));
        body.add(stringEquals());
        body.add(jump(IFEQ, notVm));
        body.add(ldc(POISON));
        body.add(insn(ARETURN));

        // 2. MethodHandles.lookup().lookupClass() self-identity check.
        body.add(notVm);
        body.add(invoke(INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;"));
        body.add(invoke(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "lookupClass",
                "()Ljava/lang/Class;"));
        body.add(invoke(INVOKEVIRTUAL, "java/lang/Class", "getName", "()Ljava/lang/String;"));
        body.add(var(ASTORE, 2));
        body.add(ldc(cn.name.replace('/', '.')));
        body.add(var(ALOAD, 2));
        body.add(stringEquals());
        body.add(jump(IFEQ, poison));

        // 3. CodeSource check: classes defined by a throw-away sandbox loader have no CodeSource.
        body.add(ldc(Type.getObjectType(cn.name)));
        body.add(invoke(INVOKEVIRTUAL, "java/lang/Class", "getProtectionDomain",
                "()Ljava/security/ProtectionDomain;"));
        body.add(invoke(INVOKEVIRTUAL, "java/security/ProtectionDomain", "getCodeSource",
                "()Ljava/security/CodeSource;"));
        body.add(var(ASTORE, 3));
        body.add(var(ALOAD, 3));
        body.add(type(INSTANCEOF, "java/security/CodeSource"));
        body.add(jump(IFEQ, poison));

        body.add(var(ALOAD, 0));
        body.add(insn(ARETURN));
        body.add(poison);
        body.add(ldc(POISON));
        body.add(insn(ARETURN));

        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decrypt",
                "(Ljava/lang/String;)Ljava/lang/String;", body);
    }

    // ---------------------------------------------------------------- NT-REC-INL

    /** Static state + nanoTime + IdentityHashMap: Recaf's evaluator cannot emulate the helper. */
    private static void recafCallResult(PassContext ctx) {
        ClassNode cn = cls(ctx, "NT-REC-INL", 0);
        addField(cn, ACC_PRIVATE | ACC_STATIC, "STATE", "I", null);

        // No ConstantValue attribute: STATE is written in <clinit> and again from an ordinary
        // method (bump), so static-value inlining cannot treat it as a literal.
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", list(
                iconst(1), field(PUTSTATIC, cn.name, "STATE", "I"),
                insn(RETURN)));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "bump", "()V", list(
                pushInt(11), field(PUTSTATIC, cn.name, "STATE", "I"), insn(RETURN)));

        // dynamicFloor() = max(5, STATE + (nanoTime & 4)). Non-constant for an emulator.
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "dynamicFloor", "()I", list(
                field(GETSTATIC, cn.name, "STATE", "I"),
                invoke(INVOKESTATIC, "java/lang/System", "nanoTime", "()J"),
                ldc(4L), insn(LAND), insn(L2I), insn(IADD),
                iconst(5),
                invoke(INVOKESTATIC, "java/lang/Math", "max", "(II)I"),
                insn(IRETURN)));

        // identitySalt(): IdentityHashMap.put(size grows); emulators have no model for it.
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "identitySalt", "()I", list(
                type(NEW, "java/util/IdentityHashMap"), insn(DUP),
                invoke(INVOKESPECIAL, "java/util/IdentityHashMap", "<init>", "()V"),
                var(ASTORE, 0),
                type(NEW, "java/lang/Object"), insn(DUP),
                invoke(INVOKESPECIAL, "java/lang/Object", "<init>", "()V"),
                var(ASTORE, 1),
                var(ALOAD, 0), var(ALOAD, 1), var(ALOAD, 1),
                invoke(INVOKEVIRTUAL, "java/util/IdentityHashMap", "put",
                        "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"),
                insn(POP),
                var(ALOAD, 0),
                invoke(INVOKEVIRTUAL, "java/util/IdentityHashMap", "size", "()I"),
                insn(IRETURN)));

        // The decryptor calls both helpers. The guard is never provably constant, so Recaf's
        // "Math.max(5,10)" style folding cannot inline the call result or delete the branch.
        LabelNode ok = label();
        LabelNode poison = label();
        InsnList body = list(
                invoke(INVOKESTATIC, cn.name, "dynamicFloor", "()I"), var(ISTORE, 1),
                invoke(INVOKESTATIC, cn.name, "identitySalt", "()I"), var(ISTORE, 2),
                var(ILOAD, 1), var(ILOAD, 2), insn(IADD), iconst(5), jump(IF_ICMPGE, ok),
                ldc(POISON), insn(ARETURN),
                ok,
                field(GETSTATIC, cn.name, "STATE", "I"), var(ISTORE, 3));
        body.add(xorBody(0, 3, 4, 5));
        body.add(poison);
        body.add(ldc(POISON));
        body.add(insn(ARETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decrypt",
                "(Ljava/lang/String;)Ljava/lang/String;", body);
    }

    // ---------------------------------------------------------------- NT-REC-FLOW

    /** A real LOOKUPSWITCH with cross-jumping edges and a shared handler label. */
    private static void recafFlow(PassContext ctx) {
        ClassNode cn = cls(ctx, "NT-REC-FLOW", 0);
        LabelNode retry = label();
        LabelNode k11 = label();
        LabelNode k22 = label();
        LabelNode k33 = label();
        LabelNode dflt = label();
        LabelNode shared = label();
        LabelNode done = label();

        InsnList body = list(
                iconst(0), var(ISTORE, 1),
                retry,
                var(ILOAD, 0),
                lookupSwitch(dflt, new int[]{11, 22, 33},
                        new LabelNode[]{k11, k22, k33}),
                k11, iconst(1), var(ISTORE, 1), jump(GOTO, shared),
                k22, iconst(2), var(ISTORE, 1), jump(GOTO, shared),
                k33, iconst(3), var(ISTORE, 1), jump(GOTO, shared),
                dflt, pushInt(9), var(ISTORE, 1), jump(GOTO, shared),
                shared, var(ILOAD, 1), var(ISTORE, 2),
                var(ILOAD, 2), jump(IFGT, done),
                jump(GOTO, retry), // backward edge: a goto-inliner that drops it changes flow
                done,
                var(ILOAD, 2), var(ILOAD, 0), insn(IADD), insn(IRETURN));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "dispatch", "(I)I", body);
    }

    // ---------------------------------------------------------------- NT-OPA-SBX

    /** Lookup must come from the caller; a sandbox trampoline supplies a null/foreign lookup. */
    private static void opastorelloLookup(PassContext ctx) {
        ClassNode guard = cls(ctx, "NT-OPA-SBX", 0);
        LabelNode hasLookup = label();
        LabelNode live = label();
        LabelNode poison = label();

        InsnList body = list(
                var(ALOAD, 0), jump(IFNONNULL, hasLookup),
                jump(GOTO, poison),
                hasLookup,
                var(ALOAD, 0),
                invoke(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "lookupClass",
                        "()Ljava/lang/Class;"),
                invoke(INVOKEVIRTUAL, "java/lang/Class", "getName", "()Ljava/lang/String;"),
                var(ASTORE, 2));
        body.add(callerName(guard));
        body.add(var(ASTORE, 3));
        body.add(var(ALOAD, 2));
        body.add(var(ALOAD, 3));
        body.add(stringEquals());
        body.add(jump(IFEQ, poison));
        body.add(live);
        // Caller-class name is also a key component (JMD/opastorello cannot supply it offline).
        body.add(var(ALOAD, 3));
        body.add(invoke(INVOKEVIRTUAL, "java/lang/String", "hashCode", "()I"));
        body.add(pushInt(15));
        body.add(insn(IAND));
        body.add(iconst(1));
        body.add(insn(IADD));
        body.add(var(ISTORE, 4));
        body.add(xorBody(1, 4, 5, 6));
        body.add(poison);
        body.add(ldc(POISON));
        body.add(insn(ARETURN));
        addMethod(guard, ACC_PUBLIC | ACC_STATIC, "decrypt",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;)Ljava/lang/String;", body);

        // The legitimate caller class owns the lookup; the decryptor never calls MethodHandles.lookup().
        ClassNode caller = cls(ctx, "NT-OPA-SBX", 1);
        addMethod(caller, ACC_PUBLIC | ACC_STATIC, "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", list(
                        invoke(INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                                "()Ljava/lang/invoke/MethodHandles$Lookup;"),
                        insn(ARETURN)));
        addMethod(caller, ACC_PUBLIC | ACC_STATIC, "read",
                "(Ljava/lang/String;)Ljava/lang/String;", list(
                        invoke(INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                                "()Ljava/lang/invoke/MethodHandles$Lookup;"),
                        var(ALOAD, 0),
                        invoke(INVOKESTATIC, guard.name, "decrypt",
                                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;)Ljava/lang/String;"),
                        insn(ARETURN)));
    }

    // ---------------------------------------------------------------- NT-JMD-STR

    /** Runtime-derived key, an int[] table and computed indices — JMD ignores field accesses. */
    private static void jmdRuntimeKey(PassContext ctx) {
        ClassNode cn = cls(ctx, "NT-JMD-STR", 0);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "ROOT_KEY", "I", null);
        addField(cn, ACC_PRIVATE | ACC_STATIC | ACC_FINAL, "MIX", "[I", null);

        LabelNode loop = label();
        LabelNode done = label();
        InsnList clinit = list(
                ldc("aegisj"),
                invoke(INVOKEVIRTUAL, "java/lang/String", "length", "()I"),
                invoke(INVOKESTATIC, "java/lang/Runtime", "version", "()Ljava/lang/Runtime$Version;"),
                invoke(INVOKEVIRTUAL, "java/lang/Runtime$Version", "feature", "()I"),
                insn(IXOR),
                field(PUTSTATIC, cn.name, "ROOT_KEY", "I"),
                pushInt(8), intInsn(NEWARRAY, T_INT),
                field(PUTSTATIC, cn.name, "MIX", "[I"),
                iconst(0), var(ISTORE, 0),
                loop,
                var(ILOAD, 0), pushInt(8), jump(IF_ICMPGE, done),
                field(GETSTATIC, cn.name, "MIX", "[I"),
                // computed index (i * 3 + 1) & 7
                var(ILOAD, 0), iconst(3), insn(IMUL), iconst(1), insn(IADD), pushInt(7), insn(IAND),
                // runtime-derived value (i * 31 + ROOT_KEY) & 15
                var(ILOAD, 0), pushInt(31), insn(IMUL),
                field(GETSTATIC, cn.name, "ROOT_KEY", "I"), insn(IADD), pushInt(15), insn(IAND),
                insn(IASTORE),
                iinc(0, 1), jump(GOTO, loop),
                done,
                insn(RETURN));
        addMethod(cn, ACC_STATIC, "<clinit>", "()V", clinit);

        InsnList body = list(
                var(ILOAD, 0), iconst(3), insn(IMUL), iconst(1), insn(IADD), pushInt(7), insn(IAND),
                var(ISTORE, 2),
                field(GETSTATIC, cn.name, "MIX", "[I"),
                var(ILOAD, 2), insn(IALOAD),
                field(GETSTATIC, cn.name, "ROOT_KEY", "I"), insn(IXOR),
                var(ISTORE, 3));
        body.add(xorBody(1, 3, 4, 5));
        addMethod(cn, ACC_PUBLIC | ACC_STATIC, "decrypt", "(ILjava/lang/String;)Ljava/lang/String;", body);
    }

    // ---------------------------------------------------------------- NT-ZKM-DEC

    /** A ZKM-11 look-alike that executes to poison, plus a real decryptor with no ZKM shape. */
    private static void zelixDecoy(PassContext ctx) {
        ClassNode decoy = cls(ctx, "NT-ZKM-DEC", 0);

        // Legacy ZKM/DES shape: zero IV, fixed algorithm LDC and a static-BSM invokedynamic.
        MethodNode legacy = addMethod(decoy, ACC_PUBLIC | ACC_STATIC, "decrypt",
                "(Ljava/lang/String;)Ljava/lang/String;", list(
                        ldc("DES/CBC/PKCS5Padding"),
                        invoke(INVOKESTATIC, "javax/crypto/Cipher", "getInstance",
                                "(Ljava/lang/String;)Ljavax/crypto/Cipher;"),
                        var(ASTORE, 1),
                        type(NEW, "javax/crypto/spec/IvParameterSpec"), insn(DUP),
                        pushInt(8), intInsn(NEWARRAY, T_BYTE),
                        invoke(INVOKESPECIAL, "javax/crypto/spec/IvParameterSpec", "<init>", "([B)V"),
                        var(ASTORE, 2),
                        ldc(POISON), insn(ARETURN)));
        legacy.exceptions.add("java/lang/Exception");

        addMethod(decoy, ACC_PUBLIC | ACC_STATIC, "target",
                "(Ljava/lang/String;)Ljava/lang/String;", list(var(ALOAD, 0), insn(ARETURN)));

        String bsmDesc = "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                + "Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;";
        addMethod(decoy, ACC_PUBLIC | ACC_STATIC, "bootstrap", bsmDesc, list(
                type(NEW, "java/lang/invoke/ConstantCallSite"), insn(DUP),
                var(ALOAD, 0), ldc(Type.getObjectType(decoy.name)), ldc("target"), var(ALOAD, 2),
                invoke(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup", "findStatic",
                        "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)"
                                + "Ljava/lang/invoke/MethodHandle;"),
                invoke(INVOKESPECIAL, "java/lang/invoke/ConstantCallSite", "<init>",
                        "(Ljava/lang/invoke/MethodHandle;)V"),
                insn(ARETURN)));

        Handle bsm = new Handle(H_INVOKESTATIC, decoy.name, "bootstrap", bsmDesc, false);
        addMethod(decoy, ACC_PUBLIC | ACC_STATIC, "indy",
                "(Ljava/lang/String;)Ljava/lang/String;", list(
                        var(ALOAD, 0),
                        new InvokeDynamicInsnNode("legacyString",
                                "(Ljava/lang/String;)Ljava/lang/String;", bsm),
                        insn(ARETURN)));

        // Real decryptor: no DES, no fixed Cipher algorithm, runtime-composed key instead.
        ClassNode real = cls(ctx, "NT-ZKM-DEC", 1);
        InsnList body = list(
                ldc("aegisj"),
                invoke(INVOKEVIRTUAL, "java/lang/String", "length", "()I"),
                pushInt(7), insn(IMUL), iconst(3), insn(IXOR),
                var(ISTORE, 1));
        body.add(xorBody(0, 1, 3, 4));
        addMethod(real, ACC_PUBLIC | ACC_STATIC, "decrypt",
                "(Ljava/lang/String;)Ljava/lang/String;", body);
    }
}
