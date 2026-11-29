package com.aegisj.module;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.List;

/**
 * Replaces {@code StringConcatFactory.makeConcatWithConstants} call sites with an explicit
 * {@code StringBuilder} chain.
 *
 * <p>Java compiles string concatenation to an {@code invokedynamic} whose bootstrap argument
 * is a <strong>recipe</strong>: a plain UTF-8 string in the constant pool such as
 * {@code "orchid-lantern-4711|\u0001|\u0001|\u0001"}. Renaming the method, hiding the format
 * string behind a cipher or flattening the control flow does nothing about it — the recipe
 * sits next to the code and hands an analyst the exact format. Round 3 recovered a licence
 * checksum from exactly this constant.</p>
 *
 * <p>Lowering the call site removes the recipe from the pool entirely: the literal parts
 * become ordinary {@code LDC} instructions, which the constant encryptor already rewrites.
 * The optimisation {@code StringConcatFactory} performs (one buffer sized for the result)
 * is lost; the semantics are not.</p>
 */
final class ConcatLowering {

    private static final String FACTORY = "java/lang/invoke/StringConcatFactory";
    private static final String CONCAT = "makeConcatWithConstants";
    private static final char ARG = '\u0001';
    private static final char CONSTANT = '\u0002';

    private ConcatLowering() {
    }

    /** One piece of the recipe: a literal, a dynamic argument or a bootstrap constant. */
    private record Piece(Kind kind, String text, Object constant) {
    }

    private enum Kind { LITERAL, ARGUMENT, CONSTANT }

    /**
     * Rewrites every concat call site in the class.
     *
     * @return the number of rewritten call sites
     */
    static int lower(ClassNode owner) {
        int rewritten = 0;
        for (MethodNode method : owner.methods) {
            if (method == null || method.instructions == null) continue;
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (!(insn instanceof InvokeDynamicInsnNode indy)) continue;
                if (!FACTORY.equals(indy.bsm.getOwner()) || !CONCAT.equals(indy.bsm.getName())) {
                    continue;
                }
                if (indy.bsmArgs == null || indy.bsmArgs.length == 0
                        || !(indy.bsmArgs[0] instanceof String recipe)) {
                    continue;
                }
                List<Piece> pieces = parse(recipe, indy.bsmArgs);
                if (pieces == null) continue;                 // malformed: leave it alone
                InsnList replacement = build(indy, pieces, method);
                if (replacement == null) continue;
                method.instructions.insertBefore(indy, replacement);
                method.instructions.remove(indy);
                rewritten++;
            }
        }
        return rewritten;
    }

    /**
     * Parses a recipe into pieces.
     *
     * <p>{@code \u0001} consumes the next call-site argument in order, {@code \u0002}
     * consumes the next bootstrap argument after the recipe. A recipe whose placeholder
     * counts do not match the descriptor or the bootstrap arguments is rejected rather than
     * guessed at.</p>
     *
     * @return the pieces, or {@code null} when the recipe is not consistent
     */
    private static List<Piece> parse(String recipe, Object[] bsmArgs) {
        List<Piece> pieces = new ArrayList<>();
        StringBuilder literal = new StringBuilder();
        int arguments = 0;
        int constants = 0;
        for (int i = 0; i < recipe.length(); i++) {
            char c = recipe.charAt(i);
            if (c == ARG || c == CONSTANT) {
                if (literal.length() > 0) {
                    pieces.add(new Piece(Kind.LITERAL, literal.toString(), null));
                    literal.setLength(0);
                }
                if (c == ARG) {
                    pieces.add(new Piece(Kind.ARGUMENT, null, null));
                    arguments++;
                } else {
                    int index = 1 + constants;
                    if (index >= bsmArgs.length) return null;
                    pieces.add(new Piece(Kind.CONSTANT, null, bsmArgs[index]));
                    constants++;
                }
            } else {
                literal.append(c);
            }
        }
        if (literal.length() > 0) {
            pieces.add(new Piece(Kind.LITERAL, literal.toString(), null));
        }
        return arguments == 0 && constants == 0 ? null : pieces;
    }

    /**
     * Emits the {@code StringBuilder} chain.
     *
     * <p>The call-site arguments are on the operand stack. They are stored into fresh local
     * slots in reverse order and reloaded in source order, so the chain can be emitted with
     * an empty stack between appends.</p>
     */
    private static InsnList build(InvokeDynamicInsnNode indy, List<Piece> pieces,
                                  MethodNode method) {
        Type[] argumentTypes = Type.getArgumentTypes(indy.desc);
        int arguments = 0;
        for (Piece piece : pieces) {
            if (piece.kind() == Kind.ARGUMENT) arguments++;
        }
        if (arguments != argumentTypes.length) return null;

        int[] slots = new int[arguments];
        int slot = method.maxLocals;
        for (int i = 0; i < arguments; i++) {
            slots[i] = slot;
            slot += argumentTypes[i].getSize();
        }
        method.maxLocals = slot;

        InsnList out = new InsnList();
        for (int i = arguments - 1; i >= 0; i--) {
            out.add(new VarInsnNode(storeOpcode(argumentTypes[i]), slots[i]));
        }
        out.add(new TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"));
        out.add(new InsnNode(Opcodes.DUP));
        out.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder",
                "<init>", "()V", false));

        int next = 0;
        for (Piece piece : pieces) {
            switch (piece.kind()) {
                case LITERAL -> append(out, new LdcInsnNode(piece.text()),
                        "Ljava/lang/String;");
                case CONSTANT -> {
                    Object constant = piece.constant();
                    if (constant instanceof String text) {
                        append(out, new LdcInsnNode(text), "Ljava/lang/String;");
                    } else if (constant instanceof Integer value) {
                        append(out, new LdcInsnNode(value), "I");
                    } else if (constant instanceof Long value) {
                        append(out, new LdcInsnNode(value), "J");
                    } else if (constant instanceof Float value) {
                        append(out, new LdcInsnNode(value), "F");
                    } else if (constant instanceof Double value) {
                        append(out, new LdcInsnNode(value), "D");
                    } else if (constant instanceof Character value) {
                        append(out, new LdcInsnNode((int) value.charValue()), "C");
                    } else if (constant instanceof Boolean value) {
                        append(out, new LdcInsnNode(value ? 1 : 0), "Z");
                    } else {
                        return null;
                    }
                }
                case ARGUMENT -> {
                    Type type = argumentTypes[next];
                    out.add(new VarInsnNode(loadOpcode(type), slots[next]));
                    next++;
                    append(out, null, appendDescriptor(type));
                }
            }
        }
        out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder",
                "toString", "()Ljava/lang/String;", false));
        return out;
    }

    /** Appends a value already on the stack (or a value loaded from {@code value}). */
    private static void append(InsnList out, AbstractInsnNode value, String descriptor) {
        if (value != null) out.add(value);
        out.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder",
                "append", "(" + descriptor + ")Ljava/lang/StringBuilder;", false));
    }

    /** The {@code StringBuilder.append} descriptor for a call-site argument type. */
    private static String appendDescriptor(Type type) {
        return switch (type.getSort()) {
            case Type.BOOLEAN -> "Z";
            case Type.CHAR -> "C";
            case Type.BYTE, Type.SHORT, Type.INT -> "I";
            case Type.LONG -> "J";
            case Type.FLOAT -> "F";
            case Type.DOUBLE -> "D";
            case Type.ARRAY -> "Ljava/lang/Object;";
            case Type.OBJECT -> "Ljava/lang/Object;";
            default -> "Ljava/lang/Object;";
        };
    }

    private static int loadOpcode(Type type) {
        return switch (type.getSort()) {
            case Type.LONG -> Opcodes.LLOAD;
            case Type.FLOAT -> Opcodes.FLOAD;
            case Type.DOUBLE -> Opcodes.DLOAD;
            case Type.OBJECT, Type.ARRAY -> Opcodes.ALOAD;
            default -> Opcodes.ILOAD;
        };
    }

    private static int storeOpcode(Type type) {
        return switch (type.getSort()) {
            case Type.LONG -> Opcodes.LSTORE;
            case Type.FLOAT -> Opcodes.FSTORE;
            case Type.DOUBLE -> Opcodes.DSTORE;
            case Type.OBJECT, Type.ARRAY -> Opcodes.ASTORE;
            default -> Opcodes.ISTORE;
        };
    }
}
