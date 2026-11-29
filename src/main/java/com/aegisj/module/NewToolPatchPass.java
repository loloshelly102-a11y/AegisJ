package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import com.aegisj.patchemit.EmitterRegistry;
import com.aegisj.patchemit.NewToolEmitters;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Materializes the countermeasures for the newly researched deobfuscators (Threadtear, Recaf,
 * opastorello's sandbox fork, JMD and zelixkiller) as real bytecode.
 *
 * <p>Gated on the existing {@code ctx.config.profile} knob: HARD and FORTRESS builds emit the
 * shapes, BALANCED builds stay small. No new configuration flag is introduced.</p>
 */
public final class NewToolPatchPass implements Pass, Opcodes {

    private static final String MAIN_DESC = "([Ljava/lang/String;)V";
    private static final String LOOKUP = "Ljava/lang/invoke/MethodHandles$Lookup;";
    private static final String STRING = "Ljava/lang/String;";

    /** Safe static call sites: no guard construction and no wide result requires a POP2. */
    private static final List<Reference> REFERENCES = List.of(
            new Reference("NT-TTVM", 0, "decrypt", "(Ljava/lang/String;)Ljava/lang/String;", Arguments.STRING),
            new Reference("NT-REC-INL", 0, "dynamicFloor", "()I", Arguments.NONE),
            new Reference("NT-REC-FLOW", 0, "dispatch", "(I)I", Arguments.INT),
            new Reference("NT-OPA-SBX", 0, "decrypt",
                    "(" + LOOKUP + STRING + ")" + STRING, Arguments.LOOKUP_STRING),
            new Reference("NT-OPA-SBX", 1, "lookup", "()" + LOOKUP, Arguments.NONE),
            new Reference("NT-JMD-STR", 0, "decrypt", "(I" + STRING + ")" + STRING,
                    Arguments.INT_STRING),
            new Reference("NT-ZKM-DEC", 0, "target", "(" + STRING + ")" + STRING, Arguments.STRING),
            new Reference("NT-ZKM-DEC", 1, "decrypt", "(" + STRING + ")" + STRING, Arguments.STRING));

    private enum Arguments { NONE, INT, STRING, INT_STRING, LOOKUP_STRING }

    private record Reference(String emitterId, int variant, String method, String descriptor,
                             Arguments arguments) {
    }

    @Override
    public String id() {
        return "F-newtool-patches";
    }

    @Override
    public String name() {
        return "New-Tool Deobfuscation Patches";
    }

    @Override
    public boolean enabled(Config config) {
        return config.profile.atLeast(Profile.HARD);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        for (String id : NewToolEmitters.IDS) {
            if (!EmitterRegistry.emit(id, ctx)) {
                throw new AegisException("Emitter missing for new-tool patch " + id);
            }
        }
        ctx.metrics.increment("patches.newtool.emitted", NewToolEmitters.IDS.size());
        linkApplicationMains(ctx);
        if (ctx.config.verbose) {
            System.out.printf("[aegisj] emitted %d new-tool deobfuscation patches%n",
                    NewToolEmitters.IDS.size());
        }
    }

    /** Adds one constant-false structural edge block to each public static application main. */
    private static void linkApplicationMains(PassContext ctx) throws AegisException {
        int linked = 0;
        int alreadyLinked = 0;
        List<String> owners = new ArrayList<>();
        for (Reference reference : REFERENCES) {
            owners.add(NewToolEmitters.internalName(ctx, reference.emitterId, reference.variant));
        }

        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            for (MethodNode main : cn.methods) {
                if (!isApplicationMain(main)) continue;
                if (alreadyLinked(main, owners)) {
                    alreadyLinked++;
                } else if (linkMain(ctx, main, owners)) {
                    linked++;
                }
            }
        }
        if (linked == 0 && alreadyLinked == 0) {
            ctx.metrics.increment("patches.newtool.linkSkippedNoMain");
        }
        if (linked > 0) {
            ctx.metrics.increment("patches.newtool.linkedMains", linked);
            ctx.metrics.increment("patches.newtool.reachabilityEdges",
                    (long) linked * REFERENCES.size());
        }
        if (alreadyLinked > 0) {
            ctx.metrics.increment("patches.newtool.alreadyLinkedMains", alreadyLinked);
        }
    }

    private static boolean isApplicationMain(MethodNode method) {
        return method != null && "main".equals(method.name) && MAIN_DESC.equals(method.desc)
                && (method.access & (ACC_PUBLIC | ACC_STATIC | ACC_ABSTRACT | ACC_NATIVE))
                == (ACC_PUBLIC | ACC_STATIC);
    }

    /**
     * The exact generated-owner invoke set inside a constant-false IFNE block is this pass's
     * marker. It remains recognizable when another pass has prepended its own entry block.
     */
    private static boolean alreadyLinked(MethodNode main, List<String> owners) {
        Set<String> expected = new HashSet<>(owners);
        Set<String> direct = new HashSet<>();
        for (AbstractInsnNode insn : main.instructions) {
            if (insn instanceof MethodInsnNode call && call.getOpcode() == INVOKESTATIC
                    && expected.contains(call.owner)) {
                direct.add(call.owner);
            }
        }
        if (!direct.containsAll(expected)) return false;

        for (AbstractInsnNode insn : main.instructions) {
            if (!(insn instanceof JumpInsnNode branch) || branch.getOpcode() != IFNE) continue;
            AbstractInsnNode previous = branch.getPrevious();
            while (previous != null && previous.getOpcode() < 0) previous = previous.getPrevious();
            if (previous == null || previous.getOpcode() != ICONST_0) continue;

            Set<String> blockCalls = new HashSet<>();
            boolean hasMerge = false;
            for (AbstractInsnNode n = branch.label.getNext(); n != null; n = n.getNext()) {
                if (n instanceof MethodInsnNode call && call.getOpcode() == INVOKESTATIC
                        && expected.contains(call.owner)) {
                    blockCalls.add(call.owner);
                }
                if (n instanceof JumpInsnNode merge && merge.getOpcode() == GOTO) {
                    hasMerge = true;
                    break;
                }
            }
            if (hasMerge && blockCalls.containsAll(expected)) return true;
        }
        return false;
    }

    private static boolean linkMain(PassContext ctx, MethodNode main, List<String> owners)
            throws AegisException {
        AbstractInsnNode originalEntry = main.instructions.getFirst();
        if (originalEntry == null) return false;

        LabelNode dead = new LabelNode();
        LabelNode live = new LabelNode();
        InsnList prologue = new InsnList();
        prologue.add(new InsnNode(ICONST_0));
        prologue.add(new JumpInsnNode(IFNE, dead)); // statically never taken
        prologue.add(new JumpInsnNode(GOTO, live));
        prologue.add(dead);
        for (int i = 0; i < REFERENCES.size(); i++) {
            addReference(ctx, prologue, REFERENCES.get(i), owners.get(i));
        }
        prologue.add(new JumpInsnNode(GOTO, live));
        prologue.add(live); // every path arrives here with an empty operand stack
        main.instructions.insertBefore(originalEntry, prologue);
        main.maxStack = Math.max(main.maxStack, 2);
        return true;
    }

    private static void addReference(PassContext ctx, InsnList dead, Reference reference,
                                     String owner) throws AegisException {
        ClassNode generated = ctx.workspace.getClass(owner);
        MethodNode target = generated == null ? null : generated.methods.stream()
                .filter(m -> reference.method.equals(m.name) && reference.descriptor.equals(m.desc))
                .findFirst().orElse(null);
        if (target == null || (target.access & (ACC_PUBLIC | ACC_STATIC))
                != (ACC_PUBLIC | ACC_STATIC)) {
            throw new AegisException("Missing public static reachability target " + owner + "."
                    + reference.method + reference.descriptor);
        }

        switch (reference.arguments) {
            case NONE -> { }
            case INT -> dead.add(new InsnNode(ICONST_0));
            case STRING -> dead.add(new LdcInsnNode(""));
            case INT_STRING -> {
                dead.add(new InsnNode(ICONST_0));
                dead.add(new LdcInsnNode(""));
            }
            case LOOKUP_STRING -> {
                dead.add(new InsnNode(ACONST_NULL));
                dead.add(new LdcInsnNode(""));
            }
        }
        dead.add(new MethodInsnNode(INVOKESTATIC, owner, reference.method,
                reference.descriptor, false));
        int result = Type.getReturnType(reference.descriptor).getSort();
        if (result != Type.VOID) {
            dead.add(new InsnNode(result == Type.LONG || result == Type.DOUBLE ? POP2 : POP));
        }
    }
}
