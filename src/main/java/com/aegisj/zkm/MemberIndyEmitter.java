package com.aegisj.zkm;

import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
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
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.List;

import static com.aegisj.zkm.ZkmAsm.*;

/**
 * Emits the exact member-indy shape that
 * {@code unlegit.zkm.ZkmMemberIndyDeobfuscator.ResolverModel.build} recognises:
 * a static {@code (JJ)I} index method containing a genuine 63-case TABLESWITCH
 * ({@code min=0, max=62}), a {@code [Ljava/lang/Object;} and a {@code [Ljava/lang/String;}
 * table populated with AASTORE, a member resolver with all seven MethodHandles lookup
 * factories, and a no-bsmArgs standard bootstrap owned by the same class.
 */
public final class MemberIndyEmitter implements Opcodes {

    public static final String OWNER = "zkm/fx/MemberIndyFixture";
    private static final String BSM_DESC =
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                    + "Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;";

    private MemberIndyEmitter() {
    }

    public static ClassNode emit(long seed) {
        ClassNode cn = clazz(OWNER, "java/lang/Object");
        cn.fields.add(new FieldNode(ACC_PUBLIC | ACC_STATIC, "O", "[Ljava/lang/Object;", null, null));
        cn.fields.add(new FieldNode(ACC_PUBLIC | ACC_STATIC, "S", "[Ljava/lang/String;", null, null));
        cn.methods.add(privateCtor(cn));
        cn.methods.add(clinit());
        cn.methods.add(bootstrap());
        cn.methods.add(target());
        cn.methods.add(probe());
        cn.methods.add(index(seed));
        cn.methods.add(populate(seed));
        cn.methods.add(resolve());
        cn.methods.add(field());
        return cn;
    }

    private static MethodNode clinit() {
        MethodNode mn = method(ACC_STATIC, "<clinit>", "()V");
        InsnList out = mn.instructions;
        pushInt(out, 64);
        out.add(new org.objectweb.asm.tree.TypeInsnNode(ANEWARRAY, "java/lang/Object"));
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "O", "[Ljava/lang/Object;"));
        pushInt(out, 64);
        out.add(new org.objectweb.asm.tree.TypeInsnNode(ANEWARRAY, "java/lang/String"));
        out.add(new FieldInsnNode(PUTSTATIC, OWNER, "S", "[Ljava/lang/String;"));
        out.add(new MethodInsnNode(INVOKESTATIC, OWNER, "populate", "()V", false));
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 0;
        mn.maxStack = 2;
        return mn;
    }

    /** Standard three-argument BSM returning a ConstantCallSite for {@code target(JJ)Object}. */
    private static MethodNode bootstrap() {
        MethodNode mn = method(ACC_PRIVATE | ACC_STATIC, "bsm", BSM_DESC);
        InsnList out = mn.instructions;
        out.add(new TypeInsnNode(NEW, "java/lang/invoke/ConstantCallSite"));
        out.add(new InsnNode(DUP));
        out.add(new VarInsnNode(ALOAD, 0));
        out.add(new LdcInsnNode(Type.getObjectType(OWNER)));
        pushString(out, "target");
        out.add(new VarInsnNode(ALOAD, 2));
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                "findStatic", "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)"
                        + "Ljava/lang/invoke/MethodHandle;", false));
        out.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/invoke/ConstantCallSite",
                "<init>", "(Ljava/lang/invoke/MethodHandle;)V", false));
        out.add(new InsnNode(ARETURN));
        mn.maxLocals = 3;
        mn.maxStack = 6;
        return mn;
    }

    private static MethodNode target() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "target", "(JJ)Ljava/lang/Object;");
        mn.instructions.add(new VarInsnNode(LLOAD, 0));
        mn.instructions.add(new VarInsnNode(LLOAD, 2));
        mn.instructions.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Long", "valueOf",
                "(J)Ljava/lang/Long;", false));
        mn.instructions.add(new InsnNode(ARETURN));
        mn.maxLocals = 4;
        mn.maxStack = 3;
        return mn;
    }

    /** Reachable member-indy call site: the two long keys sit immediately before the indy. */
    private static MethodNode probe() {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "probe", "()Ljava/lang/Object;");
        InsnList out = mn.instructions;
        pushLong(out, 0L);
        pushLong(out, 0L);
        Handle bsm = new Handle(H_INVOKESTATIC, OWNER, "bsm", BSM_DESC, false);
        out.add(new InvokeDynamicInsnNode("Gprobe", "(JJ)Ljava/lang/Object;", bsm));
        out.add(new InsnNode(ARETURN));
        mn.maxLocals = 0;
        mn.maxStack = 4;
        return mn;
    }

    /** Static (JJ)I accessor whose TABLESWITCH is min=0,max=62 with exactly 63 labels. */
    private static MethodNode index(long seed) {
        MethodNode mn = method(ACC_PUBLIC | ACC_STATIC, "index", "(JJ)I");
        InsnList out = mn.instructions;
        // Both tables must be read by this method for ResolverModel.build() to accept it.
        out.add(new FieldInsnNode(GETSTATIC, OWNER, "O", "[Ljava/lang/Object;"));
        out.add(new InsnNode(POP));
        out.add(new FieldInsnNode(GETSTATIC, OWNER, "S", "[Ljava/lang/String;"));
        out.add(new InsnNode(POP));

        // value = first ^ (second << 48 | second); slot = (int)(value >>> 46) & 63
        out.add(new VarInsnNode(LLOAD, 0));
        out.add(new VarInsnNode(LLOAD, 2));
        pushInt(out, 48);
        out.add(new InsnNode(LSHL));
        out.add(new VarInsnNode(LLOAD, 2));
        out.add(new InsnNode(LOR));
        out.add(new InsnNode(LXOR));
        pushInt(out, 46);
        out.add(new InsnNode(LUSHR));
        out.add(new InsnNode(L2I));
        pushInt(out, 63);
        out.add(new InsnNode(IAND));

        int[] perm = permutation(seed ^ 0x4D454D42L);
        List<LabelNode> labels = new ArrayList<>();
        for (int i = 0; i < 63; i++) labels.add(new LabelNode());
        LabelNode dflt = new LabelNode();
        out.add(new TableSwitchInsnNode(0, 62, dflt, labels.toArray(new LabelNode[0])));
        for (int i = 0; i < 63; i++) {
            out.add(labels.get(i));
            pushInt(out, perm[i]);
            out.add(new InsnNode(IRETURN));
        }
        out.add(dflt);
        pushInt(out, perm[63]);
        out.add(new InsnNode(IRETURN));
        mn.maxLocals = 4;
        mn.maxStack = 6;
        return mn;
    }

    /** ()V populator using only the opcodes interpretTableMethod() models. */
    private static MethodNode populate(long seed) {
        MethodNode mn = method(ACC_PRIVATE | ACC_STATIC, "populate", "()V");
        InsnList out = mn.instructions;
        int[] perm = permutation(seed ^ 0x4D454D42L);
        for (int i = 0; i < 64; i++) {
            out.add(new FieldInsnNode(GETSTATIC, OWNER, "O", "[Ljava/lang/Object;"));
            out.add(new VarInsnNode(ASTORE, 0));
            out.add(new VarInsnNode(ALOAD, 0));
            pushInt(out, i);
            // Encoded member symbol: '\b' separated owner / name / return token.
            pushString(out, memberSymbol(i, perm[0]));
            out.add(new InsnNode(AASTORE));

            out.add(new FieldInsnNode(GETSTATIC, OWNER, "S", "[Ljava/lang/String;"));
            out.add(new VarInsnNode(ASTORE, 0));
            out.add(new VarInsnNode(ALOAD, 0));
            pushInt(out, i);
            pushString(out, "decoded-" + i + "-zkm");
            out.add(new InsnNode(AASTORE));
        }
        out.add(new InsnNode(RETURN));
        mn.maxLocals = 1;
        mn.maxStack = 8;
        return mn;
    }

    /**
     * Raw symbol for slot 0 is XOR-masked with the single key the evaluator derives from the
     * all-zero key pair, so the decoder actually has work to undo; other slots are generic.
     */
    private static String memberSymbol(int slot, int base) {
        String plain = "java/lang/Object\bprobe\bI";
        if (slot != 0 || base == 0) return plain;
        int key = 128 - base;
        char[] chars = plain.toCharArray();
        for (int i = 0; i < chars.length; i++) chars[i] = (char) (chars[i] ^ key);
        return new String(chars);
    }

    /**
     * Member resolver with exactly four field selectors before the (JJ)Field call and seven
     * MethodHandles lookup factories, as required by SelectorModel.extract().
     */
    private static MethodNode resolve() {
        MethodNode mn = method(ACC_PRIVATE | ACC_STATIC, "resolve",
                "(Ljava/lang/String;JJ)Ljava/lang/Object;");
        InsnList out = mn.instructions;
        out.add(new VarInsnNode(ALOAD, 0));
        pushInt(out, 0);
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/String", "charAt", "(I)C", false));
        out.add(new VarInsnNode(ISTORE, 6)); // selectorVar = 6 (longs occupy 1-2 and 3-4)
        out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", false));
        out.add(new VarInsnNode(ASTORE, 7));

        labelCall(out, 'A', "findGetter", "GET", false);
        labelCall(out, 'B', "findSetter", "GET", false);
        labelCall(out, 'C', "findStaticGetter", "GET", false);
        labelCall(out, 'D', null, null, false); // unmapped field selector -> PUTSTATIC

        // The (JJ)Field call terminates field-selector collection in the evaluator.
        out.add(new VarInsnNode(LLOAD, 1));
        out.add(new VarInsnNode(LLOAD, 3));
        out.add(new MethodInsnNode(INVOKESTATIC, OWNER, "field",
                "(JJ)Ljava/lang/reflect/Field;", false));
        out.add(new InsnNode(POP));

        labelCall(out, 'E', "findVirtual", "MT", false);
        labelCall(out, 'F', "findStatic", "MT", false);
        labelCall(out, 'G', "findSpecial", "MT", true);
        labelCall(out, 'H', "findStaticSetter", "GET", false);

        out.add(new InsnNode(ACONST_NULL));
        out.add(new InsnNode(ARETURN));
        mn.maxLocals = 9;
        mn.maxStack = 6;
        return mn;
    }

    /** Emit `if (selector == ch) { lookup.findXxx(...); ... }` with the comparison adjacent. */
    private static void labelCall(InsnList out, char selector, String find, String args,
                                  boolean special) {
        LabelNode label = new LabelNode();
        out.add(new VarInsnNode(ILOAD, 6));
        pushInt(out, selector);
        out.add(new JumpInsnNode(IF_ICMPEQ, label));
        out.add(label);
        if (find == null) {
            out.add(new InsnNode(NOP));
            return;
        }
        if ("MT".equals(args)) {
            // Build the MethodType into a local first so the invocation stack stays
            // [lookup, refc, name, MethodType(, specialCaller)].
            out.add(new FieldInsnNode(GETSTATIC, "java/lang/Integer", "TYPE", "Ljava/lang/Class;"));
            pushInt(out, 0);
            out.add(new org.objectweb.asm.tree.TypeInsnNode(ANEWARRAY, "java/lang/Class"));
            out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/invoke/MethodType",
                    "methodType", "(Ljava/lang/Class;[Ljava/lang/Class;)Ljava/lang/invoke/MethodType;",
                    false));
            out.add(new VarInsnNode(ASTORE, 8));
        }
        out.add(new VarInsnNode(ALOAD, 7)); // lookup receiver
        out.add(new LdcInsnNode(Type.getObjectType("java/lang/String"))); // refc
        pushString(out, "f" + selector);           // name
        if ("MT".equals(args)) {
            out.add(new VarInsnNode(ALOAD, 8));
        } else {
            out.add(new LdcInsnNode(Type.getObjectType("java/lang/String"))); // return Class
        }
        if (special) {
            out.add(new LdcInsnNode(Type.getObjectType(OWNER)));
        }
        String desc;
        if ("MT".equals(args)) {
            desc = special
                    ? "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
                            + "Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;"
                    : "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodType;)"
                            + "Ljava/lang/invoke/MethodHandle;";
        } else {
            desc = "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/MethodHandle;";
        }
        out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/invoke/MethodHandles$Lookup",
                find, desc, false));
        out.add(new InsnNode(POP));
    }

    private static MethodNode field() {
        MethodNode mn = method(ACC_PRIVATE | ACC_STATIC, "field", "(JJ)Ljava/lang/reflect/Field;");
        mn.instructions.add(new InsnNode(ACONST_NULL));
        mn.instructions.add(new InsnNode(ARETURN));
        mn.maxLocals = 4;
        mn.maxStack = 1;
        return mn;
    }

    /** Called by the fixture bootstrap so the member-indy site is genuinely reachable. */
    public static void addReachableCall(InsnList out, String bootstrapOwner) {
        out.add(new MethodInsnNode(INVOKESTATIC, OWNER, "probe", "()Ljava/lang/Object;", false));
        out.add(new InsnNode(POP));
    }
}

