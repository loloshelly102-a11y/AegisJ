package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.rt.AegisClassLoader;
import com.aegisj.rt.AegisVM;
import com.aegisj.rt.CipherKit;
import com.aegisj.util.Injector;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Module F — selective bytecode virtualization (plan.md section 2.5 / 6).
 *
 * <p><b>Supported subset.</b> A method is lifted only when it is {@code static}, returns
 * {@code int}, {@code long} or {@code boolean}, takes only {@code int}/{@code long}/
 * {@code boolean}/{@code String} parameters, has no exception handlers, and its body uses
 * only: integer/long constants and parameter loads; {@code IADD ISUB IMUL IXOR IAND IOR
 * ISHL ISHR INEG I2L L2I DUP POP}; {@code LADD LSUB LMUL LXOR LCMP}; simple string
 * constants; and straight-line control flow with {@code IF_ICMPEQ/NE/LT/GT},
 * {@code IFEQ/NE/LT/GT}, {@code GOTO}, {@code IRETURN/LRETURN/ARETURN}. Anything else is
 * skipped (counted in {@code virtualizer.skipped}) rather than risking a broken method.</p>
 *
 * <p>The lifted program is a private {@link AegisVM} byte stream whose opcode map is XOR
 * randomized per build and whose operands are encrypted by {@link AegisVM.Builder} when
 * {@code virtualizer.encryptedOperands} is true; otherwise plain literals are emitted. String
 * operands are encrypted with {@link CipherKit#encryptString} using the per-build key as
 * owner in the encrypted mode. When {@code virtualizer.statefulDecode} is true, an additional
 * synthetic probe method exercises call-order-dependent opcode decode. When
 * {@code superinstructions} is enabled, neutral constant/arithmetic pairs
 * (e.g. {@code +0}, {@code *1}, {@code ^0}) are fused away as algebraic identities — one
 * concrete superinstruction pattern.</p>
 *
 * <p><b>Why not full virtualization?</b> Faithfully lifting arbitrary JVM bytecode needs a
 * complete verifier-compatible abstract interpreter (all switch forms, wide locals,
 * monitorenter/exit, invokedynamic, exception edges, subroutines, float/double semantics and
 * precise stack-map reconstruction). Building that interpreter + compiler is a Phase-3
 * research goal; a partial lifter that silently miscompiles is worse than no virtualization.
 * This pass therefore deliberately virtualizes only the narrow, provably-safe subset above.</p>
 */
public final class FVirtualizer implements Pass, Opcodes {

    private static final String VM_CLASS = "com/aegisj/rt/AegisVM";
    private static final String VM_RUN_DESC = "([B[Ljava/lang/Object;)Ljava/lang/Object;";
    private static final String HIDDEN_LOADER = "com/aegisj/rt/AegisHiddenLoader";
    /** Encrypted-at-rest VM holder payloads use a key owner distinct from classes/main. */
    private static final String VM_HOLDER_OWNER = "vm-holder";
    private static final String VM_NS = "aegisj-vm/";
    private static final String HOLDER_PACKAGE = "com/aegisj/rt/";

    @Override
    public String id() {
        return "F-virtualizer";
    }

    @Override
    public String name() {
        return "Selective Method Virtualizer";
    }

    @Override
    public boolean enabled(Config config) {
        return com.aegisj.core.ProtectionPolicy.passEnabled(
                config, com.aegisj.core.ProtectionPolicy.Facet.VIRTUALIZER);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        // Keep the public build identifier deterministic while initializing the independent
        // protection seed used by VM operands and encrypted holder payloads.
        Injector.ensureRuntime(ctx.workspace, ctx.config.seed,
                ctx.config.cryptographicSeed(), ctx.config.constants.hideBuildSeed);

        Config cfg = ctx.config;
        if (cfg.virtualizer.methods.isEmpty()) return;

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            if (cfg.isClassExcluded(cn.name)) continue;
            if (cn.name.startsWith("com/aegisj/")) continue;
            if (!ctx.allowsProtection(cn.name,
                    com.aegisj.core.ProtectionPolicy.Facet.VIRTUALIZER)) continue;

            for (MethodNode mn : new ArrayList<>(cn.methods)) {
                if (cfg.isMemberExcluded(cn.name, mn.name)) continue;
                if (!isTarget(cfg, cn.name, mn.name)) continue;
                if ((mn.access & ACC_STATIC) == 0) {
                    skip(ctx, cn, mn, "not static");
                    continue;
                }
                if ((mn.access & (ACC_ABSTRACT | ACC_NATIVE)) != 0) {
                    skip(ctx, cn, mn, "abstract/native");
                    continue;
                }

                MethodShape shape = describe(mn);
                if (shape == null) {
                    skip(ctx, cn, mn, "unsupported signature");
                    continue;
                }
                String reason = validateBody(mn, shape);
                if (reason != null) {
                    skip(ctx, cn, mn, reason);
                    continue;
                }

                // Per-build opcode XOR key (plan 6, randomized ISA). AegisVM.LOAD_ARG
                // XORs a *sign-extended* operand byte with the key, so the key's high 24
                // bits must be zero and bit 7 must be clear for small argument indices to
                // round-trip. Restricting the key to [0,127] is the price of that runtime
                // design (rt files may not be modified here).
                long protectionSeed = cfg.cryptographicSeed();
                int key = cfg.virtualizer.randomizedIsaPerBuild
                        ? ctx.random.forPass("F-virtualizer", cn.name).nextInt(128)
                        : ((int) protectionSeed) & 0x7F;
                // Derive the program root so even a zero ISA key never places the raw
                // protection seed directly in the program header.
                long vmSeed = CipherKit.mix(protectionSeed, "vm-program") ^ (long) key;

                byte[] program;
                try {
                    program = buildProgram(mn, shape, key, vmSeed, cfg);
                } catch (RuntimeException ex) {
                    skip(ctx, cn, mn, "lift failed: " + ex.getClass().getSimpleName());
                    continue;
                }
                if (program == null) {
                    skip(ctx, cn, mn, "unsupported instruction / branch");
                    continue;
                }

                // ITEM G: hiddenClassPayload stores the program inside an encrypted,
                // generated holder class instead of inlining a byte[] in the method. At
                // runtime AegisHiddenLoader defines that holder as a hidden class and reads
                // the program back through reflection.
                String holderPath = null;
                if (cfg.virtualizer.hiddenClassPayload) {
                    IPackager.ensureHiddenLoader(ctx.workspace);
                    String holderName = holderClassName(cn.name, mn.name);
                    byte[] holderBytes = buildHolderClass(holderName, program);
                    String token = AegisClassLoader.encryptClassBytes(
                            holderBytes, protectionSeed, VM_HOLDER_OWNER);
                    holderPath = VM_NS + cn.name + "." + mn.name + ".holder.bin";
                    ctx.workspace.resources.put(holderPath, token.getBytes(StandardCharsets.UTF_8));
                }

                rewriteBody(ctx, mn, shape, program, holderPath);
                ctx.metrics.increment("virtualizer.methods");
                if (cfg.virtualizer.statefulDecode && addVmSeqMethod(cn, key, vmSeed)) {
                    ctx.metrics.increment("virtualizer.statefulProbes");
                }
            }
        }
    }

    // ---------------------------------------------------------------------
    // configuration / shape
    // ---------------------------------------------------------------------

    private static boolean isTarget(Config cfg, String owner, String name) {
        for (String entry : cfg.virtualizer.methods) {
            if (entry == null) continue;
            if (entry.equals(owner + "#" + name) || entry.equals(owner + "." + name)
                    || entry.equals(name)) {
                return true;
            }
        }
        return false;
    }

    private static void skip(PassContext ctx, ClassNode cn, MethodNode mn, String reason) {
        ctx.metrics.increment("virtualizer.skipped");
        if (ctx.config.verbose) {
            System.out.println("[aegisj] F-virtualizer skip " + cn.name + "." + mn.name
                    + ": " + reason);
        }
    }

    /** Descriptor information needed by both the lifter and the body rewriter. */
    private static final class MethodShape {
        final Type returnType;
        final Type[] argTypes;
        final int[] argSlots;
        final int slotCount;

        MethodShape(Type returnType, Type[] argTypes, int[] argSlots, int slotCount) {
            this.returnType = returnType;
            this.argTypes = argTypes;
            this.argSlots = argSlots;
            this.slotCount = slotCount;
        }
    }

    private static MethodShape describe(MethodNode mn) {
        Type ret = Type.getReturnType(mn.desc);
        int retSort = ret.getSort();
        if (retSort != Type.INT && retSort != Type.LONG && retSort != Type.BOOLEAN) {
            return null;
        }
        Type[] args = Type.getArgumentTypes(mn.desc);
        int[] slots = new int[args.length];
        int slot = 0;
        for (int i = 0; i < args.length; i++) {
            int s = args[i].getSort();
            boolean primitiveOk = s == Type.INT || s == Type.LONG || s == Type.BOOLEAN;
            boolean stringOk = s == Type.OBJECT
                    && args[i].getDescriptor().equals("Ljava/lang/String;");
            if (!primitiveOk && !stringOk) return null;
            slots[i] = slot;
            slot += (s == Type.LONG || s == Type.DOUBLE) ? 2 : 1;
        }
        return new MethodShape(ret, args, slots, slot);
    }

    private static int argIndexForSlot(MethodShape shape, int local) {
        for (int i = 0; i < shape.argSlots.length; i++) {
            if (shape.argSlots[i] == local) return i;
        }
        return -1;
    }

    /** Conservative whitelist; returns null when the method can be lifted. */
    private static String validateBody(MethodNode mn, MethodShape shape) {
        if (!mn.tryCatchBlocks.isEmpty()) return "has exception handlers";
        if (shape.argTypes.length > 128) return "too many arguments for LOAD_ARG encoding";
        AbstractInsnNode[] nodes = mn.instructions.toArray();
        if (nodes.length > 512) return "too large";

        Map<LabelNode, Boolean> labels = new HashMap<>();
        for (AbstractInsnNode n : nodes) {
            if (n instanceof LabelNode l) labels.put(l, Boolean.TRUE);
        }

        boolean sawReturn = false;
        for (AbstractInsnNode n : nodes) {
            int op = n.getOpcode();
            if (op < 0) continue;
            if (op == TABLESWITCH || op == LOOKUPSWITCH) return "switch bytecode";
            if (op == JSR || op == RET) return "subroutine bytecode";
            if (op == IINC) return "IINC";

            if (n instanceof JumpInsnNode j) {
                if (!labels.containsKey(j.label)) return "unresolved branch target";
                if (op == IF_ICMPLE || op == IF_ICMPGE || op == IFLE || op == IFGE) {
                    return "unsupported comparison (LE/GE)";
                }
            }

            switch (op) {
                case ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4, ICONST_5,
                     BIPUSH, SIPUSH, LCONST_0, LCONST_1,
                     ILOAD, LLOAD, ALOAD,
                     IADD, ISUB, IMUL, IXOR, IAND, IOR, ISHL, ISHR, INEG, I2L, L2I,
                     LADD, LSUB, LMUL, LXOR, LCMP, DUP, POP,
                     IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGT,
                     IFEQ, IFNE, IFLT, IFGT, GOTO,
                     IRETURN, LRETURN, ARETURN:
                    break;
                case LDC: {
                    Object cst = ((LdcInsnNode) n).cst;
                    if (!(cst instanceof Integer || cst instanceof Long
                            || cst instanceof String)) return "unsupported LDC constant";
                    break;
                }
                default:
                    return "unsupported opcode " + op;
            }

            if (op == ILOAD || op == LLOAD || op == ALOAD) {
                int local = ((VarInsnNode) n).var;
                if (argIndexForSlot(shape, local) < 0) return "non-parameter local load";
            }
            if (op == IRETURN || op == LRETURN || op == ARETURN) sawReturn = true;
        }
        if (!sawReturn) return "no return instruction";
        return null;
    }

    // ---------------------------------------------------------------------
    // VM program lifting
    // ---------------------------------------------------------------------

    /** One deferred branch fix-up: patch position, operand-end position and target label. */
    private record Fixup(int patchPos, int afterOperand, LabelNode target) {
    }

    private static byte[] buildProgram(MethodNode mn, MethodShape shape, int key,
                                       long vmSeed, Config cfg) {
        Map<AbstractInsnNode, String> strTokens = new HashMap<>();
        boolean encryptedOperands = cfg.virtualizer.encryptedOperands;
        String vmOwner = "vm@" + Integer.toHexString(key);
        for (AbstractInsnNode n : mn.instructions.toArray()) {
            if (n.getOpcode() == LDC && ((LdcInsnNode) n).cst instanceof String s) {
                // encryptedOperands=false emits the plain literal and the VM pushes it with
                // PUSH_STR_PLAIN (no CipherKit decryption); true keeps the encrypted token.
                strTokens.put(n, encryptedOperands
                        ? CipherKit.encryptString(s, vmSeed, vmOwner, CipherKit.TIER_STRONG)
                        : s);
            }
        }

        int estimated = estimateSize(mn, strTokens);
        AegisVM.Builder b = new AegisVM.Builder(key, vmSeed, estimated, encryptedOperands);
        Map<LabelNode, Integer> labelPos = new HashMap<>();
        List<Fixup> fixups = new ArrayList<>();
        AbstractInsnNode[] nodes = mn.instructions.toArray();
        boolean superInstr = cfg.virtualizer.superinstructions;
        int fusedOpIndex = -1;

        for (int i = 0; i < nodes.length; i++) {
            AbstractInsnNode n = nodes[i];
            if (n instanceof LabelNode l) {
                labelPos.put(l, b.mark());
                continue;
            }
            int op = n.getOpcode();
            if (op < 0) continue;

            // Superinstruction fusion: a neutral constant and the immediately following
            // commutative operator are both skipped (their net effect is the identity).
            if (i == fusedOpIndex) {
                fusedOpIndex = -1;
                continue;
            }
            int constantValue = Integer.MIN_VALUE;
            if (op >= ICONST_M1 && op <= ICONST_5) {
                constantValue = op - ICONST_0;
            } else if (op == BIPUSH || op == SIPUSH) {
                constantValue = ((IntInsnNode) n).operand;
            }
            if (superInstr && constantValue != Integer.MIN_VALUE && i + 1 < nodes.length) {
                // Only fuse when the operator is *directly* adjacent — a label between
                // them could be a jump target, which would invalidate the fusion.
                int next = nodes[i + 1].getOpcode();
                if (isNeutralPair(constantValue, next)) {
                    fusedOpIndex = i + 1;
                    continue;
                }
            }

            switch (op) {
                case ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4, ICONST_5 ->
                        b.op(AegisVM.PUSH_INT).i32(op - ICONST_0);
                case BIPUSH, SIPUSH -> b.op(AegisVM.PUSH_INT).i32(((IntInsnNode) n).operand);
                case LCONST_0, LCONST_1 -> b.op(AegisVM.PUSH_LONG).i64(op == LCONST_0 ? 0L : 1L);
                case LDC -> {
                    Object cst = ((LdcInsnNode) n).cst;
                    if (cst instanceof Integer iv) {
                        b.op(AegisVM.PUSH_INT).i32(iv);
                    } else if (cst instanceof Long lv) {
                        b.op(AegisVM.PUSH_LONG).i64(lv);
                    } else if (cst instanceof String) {
                        b.str(strTokens.get(n));
                    } else {
                        return null;
                    }
                }
                case ILOAD, LLOAD, ALOAD -> {
                    int idx = argIndexForSlot(shape, ((VarInsnNode) n).var);
                    if (idx < 0 || idx > 127) return null;
                    b.op(AegisVM.LOAD_ARG).u8(idx);
                }
                case IADD -> b.op(AegisVM.IADD);
                case ISUB -> b.op(AegisVM.ISUB);
                case IMUL -> b.op(AegisVM.IMUL);
                case IXOR -> b.op(AegisVM.IXOR);
                case IAND -> b.op(AegisVM.IAND);
                case IOR -> b.op(AegisVM.IOR);
                case ISHL -> b.op(AegisVM.ISHL);
                case ISHR -> b.op(AegisVM.ISHR);
                case INEG -> b.op(AegisVM.INEG);
                case I2L -> b.op(AegisVM.I2L);
                case L2I -> b.op(AegisVM.L2I);
                case LADD -> b.op(AegisVM.LADD);
                case LSUB -> b.op(AegisVM.LSUB);
                case LMUL -> b.op(AegisVM.LMUL);
                case LXOR -> b.op(AegisVM.LXOR);
                case LCMP -> b.op(AegisVM.LCMP);
                case DUP -> b.op(AegisVM.DUP);
                case POP -> b.op(AegisVM.POP);
                case IRETURN -> b.op(AegisVM.IRETURN);
                case LRETURN -> b.op(AegisVM.LRETURN);
                case ARETURN -> b.op(AegisVM.ARETURN);
                case GOTO -> emitBranch(b, AegisVM.GOTO, (JumpInsnNode) n, fixups);
                case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGT -> {
                    int vop = switch (op) {
                        case IF_ICMPEQ -> AegisVM.IF_ICMPEQ;
                        case IF_ICMPNE -> AegisVM.IF_ICMPNE;
                        case IF_ICMPLT -> AegisVM.IF_ICMPLT;
                        default -> AegisVM.IF_ICMPGT;
                    };
                    emitBranch(b, vop, (JumpInsnNode) n, fixups);
                }
                case IFEQ, IFNE, IFLT, IFGT -> {
                    // The VM compares two ints; synthesize the implicit zero operand.
                    b.op(AegisVM.PUSH_INT).i32(0);
                    int vop = switch (op) {
                        case IFEQ -> AegisVM.IF_ICMPEQ;
                        case IFNE -> AegisVM.IF_ICMPNE;
                        case IFLT -> AegisVM.IF_ICMPLT;
                        default -> AegisVM.IF_ICMPGT;
                    };
                    emitBranch(b, vop, (JumpInsnNode) n, fixups);
                }
                default -> {
                    return null;
                }
            }
        }
        b.op(AegisVM.HALT);

        for (Fixup f : fixups) {
            Integer target = labelPos.get(f.target());
            if (target == null) return null;
            int off = target - f.afterOperand();
            if (off < Short.MIN_VALUE || off > Short.MAX_VALUE) return null;
            b.patch16(f.patchPos(), off);
        }
        return b.build();
    }

    /**
     * Emits one branch: opcode byte then two placeholder operand bytes. The VM consumes
     * those two bytes before applying the signed 16-bit offset, so the offset is measured
     * from the byte immediately after them.
     */
    private static void emitBranch(AegisVM.Builder b, int vop, JumpInsnNode j,
                                   List<Fixup> fixups) {
        b.op(vop);
        int patchPos = b.mark();
        b.u8(0);
        b.u8(0);
        fixups.add(new Fixup(patchPos, patchPos + 2, j.label));
    }

    private static int nextRealOpcode(AbstractInsnNode[] nodes, int from) {
        for (int i = from; i < nodes.length; i++) {
            int op = nodes[i].getOpcode();
            if (op >= 0) return op;
        }
        return -1;
    }

    /** Algebraic identity: v is neutral for the following commutative operator. */
    private static boolean isNeutralPair(int value, int nextOp) {
        return (value == 0 && (nextOp == IADD || nextOp == IXOR || nextOp == IOR))
                || (value == 1 && nextOp == IMUL);
    }

    private static int estimateSize(MethodNode mn, Map<AbstractInsnNode, String> strTokens) {
        int size = 40; // header (16), trailing HALT and slack
        for (AbstractInsnNode n : mn.instructions.toArray()) {
            int op = n.getOpcode();
            if (op < 0) continue;
            switch (op) {
                case LDC -> {
                    String token = strTokens.get(n);
                    if (token != null) {
                        size += 2 + token.getBytes(StandardCharsets.UTF_8).length;
                    } else {
                        size += 5;
                    }
                }
                case LCONST_0, LCONST_1 -> size += 9;
                case ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4,
                     ICONST_5, BIPUSH, SIPUSH -> size += 5;
                case ILOAD, LLOAD, ALOAD -> size += 2;
                case IFEQ, IFNE, IFLT, IFGT, IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT,
                     IF_ICMPGT, GOTO -> size += 8;
                default -> size += 1;
            }
        }
        return size;
    }

    // ---------------------------------------------------------------------
    // Java method body rewriting
    // ---------------------------------------------------------------------

    private static void rewriteBody(PassContext ctx, MethodNode mn, MethodShape shape,
                                    byte[] program, String holderPath) {
        InsnList out = new InsnList();

        if (holderPath == null) {
            // hiddenClassPayload=false: unchanged inline byte[] path.
            emitInlineBytes(out, program);
        } else {
            // hiddenClassPayload=true: no inline byte[] — the program is fetched through a
            // generated holder class that AegisHiddenLoader defines as a hidden class.
            out.add(new LdcInsnNode(holderPath));
            out.add(new MethodInsnNode(INVOKESTATIC, HIDDEN_LOADER, "vmProgramFromHolder",
                    "(Ljava/lang/String;)[B", false));
        }

        // Box the arguments into Object[] (booleans become Integer 0/1 so the VM's
        // numeric argument reader sees them correctly).
        pushInt(out, shape.argTypes.length);
        out.add(new TypeInsnNode(ANEWARRAY, "java/lang/Object"));
        for (int i = 0; i < shape.argTypes.length; i++) {
            Type t = shape.argTypes[i];
            out.add(new InsnNode(DUP));
            pushInt(out, i);
            int load = switch (t.getSort()) {
                case Type.LONG -> LLOAD;
                case Type.OBJECT -> ALOAD;
                default -> ILOAD;
            };
            out.add(new VarInsnNode(load, shape.argSlots[i]));
            switch (t.getSort()) {
                case Type.LONG -> out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Long",
                        "valueOf", "(J)Ljava/lang/Long;", false));
                case Type.OBJECT -> { /* already an Object (String) */ }
                case Type.BOOLEAN -> {
                    LabelNode zero = new LabelNode();
                    LabelNode done = new LabelNode();
                    out.add(new JumpInsnNode(IFEQ, zero));
                    out.add(new InsnNode(ICONST_1));
                    out.add(new JumpInsnNode(GOTO, done));
                    out.add(zero);
                    out.add(new InsnNode(ICONST_0));
                    out.add(done);
                    out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Integer",
                            "valueOf", "(I)Ljava/lang/Integer;", false));
                }
                default -> out.add(new MethodInsnNode(INVOKESTATIC, "java/lang/Integer",
                        "valueOf", "(I)Ljava/lang/Integer;", false));
            }
            out.add(new InsnNode(AASTORE));
        }

        out.add(new MethodInsnNode(INVOKESTATIC, VM_CLASS, "run", VM_RUN_DESC, false));

        // Defensive null guard: if the payload is missing/poisoned, return a neutral value
        // rather than throwing a ClassCastException in the unboxing sequence.
        LabelNode bad = new LabelNode();
        out.add(new InsnNode(DUP));
        out.add(new JumpInsnNode(IFNULL, bad));
        int sort = shape.returnType.getSort();
        if (sort == Type.LONG) {
            out.add(new TypeInsnNode(CHECKCAST, "java/lang/Long"));
            out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Long",
                    "longValue", "()J", false));
            out.add(new InsnNode(LRETURN));
        } else {
            out.add(new TypeInsnNode(CHECKCAST, "java/lang/Integer"));
            out.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Integer",
                    "intValue", "()I", false));
            out.add(new InsnNode(IRETURN));
        }
        out.add(bad);
        out.add(new InsnNode(POP));
        if (sort == Type.LONG) {
            out.add(new InsnNode(LCONST_0));
            out.add(new InsnNode(LRETURN));
        } else {
            out.add(new InsnNode(ICONST_0));
            out.add(new InsnNode(IRETURN));
        }

        mn.instructions.clear();
        mn.instructions.add(out);
        mn.tryCatchBlocks.clear();
        mn.maxStack = Math.max(mn.maxStack, Math.max(16, shape.argTypes.length * 2 + 8));
        mn.maxLocals = Math.max(mn.maxLocals, shape.slotCount);
    }

    /**
     * {@code virtualizer.statefulDecode=true} emits a real, call-order-dependent VM decode
     * probe. The synthetic method builds three programs (ordinals 0/1/2) through
     * {@link AegisVM#statefulProbe} and runs them; in-order calls return 100/101/102 while an
     * out-of-order call returns the VM poison value. It is not called by user code, so normal
     * repeated invocations of the lifted method stay functional.
     *
     * @return true when the method was added, false when it already existed
     */
    private static boolean addVmSeqMethod(ClassNode cn, int key, long seed) {
        String name = "aegisjVmSeq";
        String desc = "(I)I";
        for (MethodNode existing : cn.methods) {
            if (name.equals(existing.name) && desc.equals(existing.desc)) return false;
        }
        // Package private: a protector-generated member must never enlarge the public API
        // surface of a real application class (a blind deobfuscator counts exactly that).
        // An interface is the exception: a package-private static method is illegal there
        // (JVMS 4.4.3), so the helper becomes public static on an interface.
        MethodNode mn = new MethodNode(
                Injector.methodAccess(cn, ACC_STATIC | ACC_SYNTHETIC),
                name, desc, null, null);
        InsnList il = mn.instructions;
        il.add(new LdcInsnNode(Integer.valueOf(key)));
        il.add(new LdcInsnNode(Long.valueOf(seed)));
        il.add(new VarInsnNode(ILOAD, 0));
        il.add(new MethodInsnNode(INVOKESTATIC, VM_CLASS, "statefulProbe", "(IJI)[B", false));
        il.add(new InsnNode(ICONST_0));
        il.add(new TypeInsnNode(ANEWARRAY, "java/lang/Object"));
        il.add(new MethodInsnNode(INVOKESTATIC, VM_CLASS, "run", VM_RUN_DESC, false));
        il.add(new TypeInsnNode(CHECKCAST, "java/lang/Integer"));
        il.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/Integer", "intValue", "()I", false));
        il.add(new InsnNode(IRETURN));
        mn.maxStack = 6;
        mn.maxLocals = 1;
        cn.methods.add(mn);
        return true;
    }

    private static void emitInlineBytes(InsnList out, byte[] program) {
        pushInt(out, program.length);
        out.add(new IntInsnNode(NEWARRAY, T_BYTE));
        for (int i = 0; i < program.length; i++) {
            out.add(new InsnNode(DUP));
            pushInt(out, i);
            pushInt(out, program[i]); // signed byte: BIPUSH sign-extends, BASTORE truncates
            out.add(new InsnNode(BASTORE));
        }
    }

    /** Stable, unique internal name for a per-method hidden VM holder class. */
    private static String holderClassName(String owner, String method) {
        String raw = (owner + "." + method).replaceAll("[^A-Za-z0-9_$]", "_");
        return HOLDER_PACKAGE + "VmHolder_" + raw + "_"
                + Integer.toHexString((owner + "#" + method).hashCode());
    }

    /**
     * Generate a tiny class in {@code com/aegisj/rt} whose {@code public static byte[] data()}
     * returns the VM program. It is stored encrypted-at-rest in {@code aegisj-vm/...} and
     * defined as a hidden class at runtime by {@code AegisHiddenLoader}. The bytes therefore
     * live in the holder (not in the virtualized method), and the holder itself never exists
     * as a normal class file in the output JAR.
     */
    private static byte[] buildHolderClass(String internalName, byte[] program) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cw.visit(Opcodes.V21, ACC_PUBLIC | ACC_FINAL | ACC_SUPER, internalName,
                null, "java/lang/Object", null);

        MethodVisitor ctor = cw.visitMethod(ACC_PRIVATE, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(ALOAD, 0);
        ctor.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();

        MethodVisitor data = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, "data", "()[B", null, null);
        data.visitCode();
        pushInt(data, program.length);
        data.visitIntInsn(NEWARRAY, T_BYTE);
        for (int i = 0; i < program.length; i++) {
            data.visitInsn(DUP);
            pushInt(data, i);
            pushInt(data, program[i]); // signed byte: BIPUSH sign-extends, BASTORE truncates
            data.visitInsn(BASTORE);
        }
        data.visitInsn(ARETURN);
        data.visitMaxs(0, 0);
        data.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void pushInt(MethodVisitor mv, int v) {
        if (v >= -1 && v <= 5) {
            mv.visitInsn(ICONST_0 + v);
        } else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) {
            mv.visitIntInsn(BIPUSH, v);
        } else if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) {
            mv.visitIntInsn(SIPUSH, v);
        } else {
            mv.visitLdcInsn(v);
        }
    }

    private static void pushInt(InsnList out, int v) {
        if (v >= -1 && v <= 5) {
            out.add(new InsnNode(ICONST_0 + v));
        } else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) {
            out.add(new IntInsnNode(BIPUSH, v));
        } else if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) {
            out.add(new IntInsnNode(SIPUSH, v));
        } else {
            out.add(new LdcInsnNode(v));
        }
    }
}
