package com.aegisj.module;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

/**
 * P60 — keyed control-flow flattening, ported from the neko-obfuscator design.
 *
 * <p>The method body is cut into basic blocks and rebuilt as a <em>dispatcher loop</em>:</p>
 *
 * <pre>
 *   state = token(entry)
 * loop:
 *   switch (state) { case token(block_i): goto block_i; ... default: poison }
 * block_i:
 *   ...original block...
 *   state = token(next)
 *   goto loop
 * </pre>
 *
 * <p>Each block has its own randomly-derived token, so the switch labels do not describe
 * the program order, and an unmatched token reaches a poison path instead of falling
 * through. A decompiler that does not resolve the dispatcher sees a single loop with an
 * opaque switch and no readable structure.</p>
 *
 * <h2>Why the guard is strict</h2>
 *
 * <p>Flattening moves code across a merge point, and the JVM verifier merges the local
 * variable types of <em>every</em> predecessor at that point. The transform is only
 * correct when the merge cannot lose a type:</p>
 *
 * <ul>
 *   <li>every <em>ordinary</em> basic block must start and end with an <strong>empty operand
 *       stack</strong>, so no value has to be spilled across a block boundary;</li>
 *   <li>every local slot must have <strong>one</strong> verifier type for the whole method
 *       (a slot reused as an {@code int} in one block and a reference in another merges to
 *       {@code TOP} and the read would be rejected);</li>
 *   <li>a <strong>handler</strong> block is kept outside the dispatcher and only has to start
 *       with an {@code astore}, which consumes the thrown object immediately;</li>
 *   <li>the method must not use {@code jsr}/{@code ret}.</li>
 * </ul>
 *
 * <p>When any precondition fails the method is left byte-for-byte intact. That is the
 * difference between an obfuscator and a bug: a transform that cannot prove itself
 * correct must decline.</p>
 */
public final class ControlFlowFlattener {

    /** The result of one attempt. */
    public record Result(Outcome outcome, String reason) {
    }

    public enum Outcome {
        FLATTENED,
        NOT_ELIGIBLE,
        TOO_LARGE
    }

    private static final int MAX_BLOCKS = 96;
    private static final int MAX_INSTRUCTIONS = 1200;

    private ControlFlowFlattener() {
    }

    /**
     * Attempts to flatten one method.
     *
     * @param owner  the class that declares the method
     * @param method the method to flatten
     * @param rnd    the per-method random source
     * @return what happened
     */
    public static Result flatten(ClassNode owner, MethodNode method, Random rnd) {
        if (method == null || method.instructions == null) return no("no body");
        if (method.instructions.size() == 0) return no("empty body");
        if (method.instructions.size() > MAX_INSTRUCTIONS) {
            return new Result(Outcome.TOO_LARGE, "too many instructions");
        }
        if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
            return no("abstract/native");
        }
        // A constructor tracks `this` as uninitialised until the superclass call. Rebuilding
        // its control flow moves that call across a merge point, where the verifier cannot
        // keep the uninitialised-this state consistent (JVMVRFY012 on OpenJ9). A class
        // initialiser is skipped for the same reason of caution: it buys almost nothing and
        // runs under the JVM's own locking rules.
        if ("<init>".equals(method.name) || "<clinit>".equals(method.name)) {
            return no("constructor/class-initialiser");
        }
        if (hasSubroutine(method)) return no("jsr/ret");

        Frame<BasicValue>[] frames;
        try {
            frames = new Analyzer<>(new BasicInterpreter()).analyze(owner.name, method);
        } catch (AnalyzerException | RuntimeException failure) {
            return no("analysis: " + failure.getClass().getSimpleName());
        }
        if (frames == null || frames.length == 0) return no("no frames");

        Map<Integer, BasicValue> slotTypes = new LinkedHashMap<>();
        if (!singleTypePerSlot(frames, method.maxLocals, slotTypes)) {
            return no("conflicting local types");
        }

        List<Block> blocks = split(method);
        // A trailing label (the end of the line-number range) forms an empty block with no
        // terminator. It executes nothing, so it is not part of the layout.
        blocks.removeIf(block -> block.terminator == null && block.body.stream()
                .allMatch(insn -> insn.getOpcode() < 0));
        for (int i = 0; i < blocks.size(); i++) blocks.get(i).index = i;
        if (blocks.size() < 2) return no("single block");
        if (blocks.size() > MAX_BLOCKS) {
            return new Result(Outcome.TOO_LARGE, "too many blocks");
        }
        Set<LabelNode> handlerLabels = new java.util.HashSet<>();
        if (method.tryCatchBlocks != null) {
            for (org.objectweb.asm.tree.TryCatchBlockNode block : method.tryCatchBlocks) {
                if (block != null && block.handler != null) handlerLabels.add(block.handler);
            }
        }
        for (Block block : blocks) {
            // The analyzer only records a frame for a real instruction, so the frame of a
            // block that starts with a label or a line number is the frame of the first
            // instruction it actually executes.
            block.startFrame = firstFrame(frames, block.startIndex);
            block.handler = block.startLabel != null && handlerLabels.contains(block.startLabel);
            if (block.handler) {
                // Handler blocks stay outside the dispatcher; the exception table still
                // reaches them. They only need to consume the throwable immediately.
                if (!handlerConsumesThrowable(block)) {
                    return no("handler block does not start with astore");
                }
                continue;
            }
            if (!endsCleanly(block)) {
                return no("non-empty stack at a block boundary (block=" + block.index
                        + " start=" + block.startIndex + " size=" + block.body.size()
                        + " stack=" + (block.startFrame == null ? "null"
                                : block.startFrame.getStackSize()) + ")");
            }
        }

        rebuild(method, blocks, slotTypes, rnd);
        return new Result(Outcome.FLATTENED, blocks.size() + " blocks");
    }

    private static Result no(String reason) {
        return new Result(Outcome.NOT_ELIGIBLE, reason);
    }

    // -----------------------------------------------------------------
    // Preconditions
    // -----------------------------------------------------------------

    /** True when every slot has a single verifier type across the whole method. */
    private static boolean singleTypePerSlot(Frame<BasicValue>[] frames, int maxLocals,
                                             Map<Integer, BasicValue> slotTypes) {
        for (Frame<BasicValue> frame : frames) {
            if (frame == null) continue;
            int locals = Math.min(frame.getLocals(), maxLocals);
            for (int slot = 0; slot < locals; slot++) {
                BasicValue value = frame.getLocal(slot);
                if (value == null || value == BasicValue.UNINITIALIZED_VALUE) continue;
                BasicValue previous = slotTypes.putIfAbsent(slot, value);
                if (previous != null && !previous.equals(value)) return false;
            }
        }
        return true;
    }

    private static boolean hasSubroutine(MethodNode method) {
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            int opcode = insn.getOpcode();
            if (opcode == Opcodes.JSR || opcode == 200 || opcode == 201
                    || opcode == Opcodes.RET) {
                return true;
            }
        }
        return false;
    }

    /** True when the block's stack is empty where it ends. */
    private static boolean endsCleanly(Block block) {
        return block.startFrame != null && block.startFrame.getStackSize() == 0;
    }

    /**
     * True when a handler block is usable.
     *
     * <p>A handler is entered with the thrown object on the stack, so it is not stack-neutral
     * at its first instruction. It is safe to keep it outside the dispatcher exactly when its
     * first real instruction consumes that value ({@code astore}), after which the block is
     * stack-neutral like any other.</p>
     */
    private static boolean handlerConsumesThrowable(Block block) {
        if (block.startFrame == null || block.startFrame.getStackSize() != 1) return false;
        for (AbstractInsnNode insn : block.body) {
            if (insn.getOpcode() < 0) continue;
            return insn.getOpcode() == Opcodes.ASTORE;
        }
        return false;
    }

    // -----------------------------------------------------------------
    // Block splitting
    // -----------------------------------------------------------------

    /** One basic block: the instructions between two leaders. */
    private static final class Block {
        final List<AbstractInsnNode> body = new ArrayList<>();
        AbstractInsnNode terminator;
        Frame<BasicValue> startFrame;
        LabelNode startLabel;
        boolean handler;
        int startIndex;
        int index;
    }

    /** The first non-null frame at or behind {@code index}. */
    private static Frame<BasicValue> firstFrame(Frame<BasicValue>[] frames, int index) {
        for (int i = Math.max(0, index); i < frames.length; i++) {
            if (frames[i] != null) return frames[i];
        }
        return null;
    }

    private static List<Block> split(MethodNode method) {
        AbstractInsnNode[] insns = method.instructions.toArray();
        Set<AbstractInsnNode> leaders = new LinkedHashSet<>();
        if (insns.length == 0) return List.of();
        leaders.add(insns[0]);
        for (int i = 0; i < insns.length; i++) {
            AbstractInsnNode insn = insns[i];
            if (insn instanceof JumpInsnNode jump) {
                leaders.add(jump.label);
                if (i + 1 < insns.length) leaders.add(insns[i + 1]);
            } else if (insn instanceof TableSwitchInsnNode table) {
                leaders.add(table.dflt);
                leaders.addAll(table.labels);
                if (i + 1 < insns.length) leaders.add(insns[i + 1]);
            } else if (insn instanceof LookupSwitchInsnNode lookup) {
                leaders.add(lookup.dflt);
                leaders.addAll(lookup.labels);
                if (i + 1 < insns.length) leaders.add(insns[i + 1]);
            } else if (isTerminal(insn) && i + 1 < insns.length) {
                leaders.add(insns[i + 1]);
            }
        }

        List<Block> blocks = new ArrayList<>();
        Block current = null;
        for (int i = 0; i < insns.length; i++) {
            AbstractInsnNode insn = insns[i];
            if (leaders.contains(insn) || current == null) {
                if (current != null) blocks.add(current);
                current = new Block();
                current.index = blocks.size();
                current.startIndex = i;
                if (insn instanceof LabelNode label) current.startLabel = label;
            }
            if (insn instanceof FrameNode) continue;
            if (isTerminal(insn)) {
                current.terminator = insn;
                blocks.add(current);
                current = null;
                continue;
            }
            current.body.add(insn);
        }
        if (current != null) blocks.add(current);
        for (int i = 0; i < blocks.size(); i++) blocks.get(i).index = i;
        return blocks;
    }

    private static boolean isTerminal(AbstractInsnNode insn) {
        int opcode = insn.getOpcode();
        return insn instanceof JumpInsnNode
                || insn instanceof TableSwitchInsnNode
                || insn instanceof LookupSwitchInsnNode
                || (opcode >= Opcodes.IRETURN && opcode <= Opcodes.RETURN)
                || opcode == Opcodes.ATHROW;
    }

    // -----------------------------------------------------------------
    // Rebuild
    // -----------------------------------------------------------------

    private static void rebuild(MethodNode method, List<Block> blocks,
                                Map<Integer, BasicValue> slotTypes, Random rnd) {
        Map<AbstractInsnNode, Integer> blockOfLeader = new LinkedHashMap<>();
        for (Block block : blocks) {
            if (!block.body.isEmpty()) blockOfLeader.put(block.body.get(0), block.index);
        }
        Map<LabelNode, Integer> blockOfLabel = new LinkedHashMap<>();
        for (int i = 0; i < blocks.size(); i++) {
            AbstractInsnNode first = blocks.get(i).body.isEmpty() ? null : blocks.get(i).body.get(0);
            if (first instanceof LabelNode label) blockOfLabel.put(label, i);
        }

        int[] tokens = new int[blocks.size()];
        Set<Integer> used = new LinkedHashSet<>();
        int[] keys = new int[0];
        LabelNode[] labels = new LabelNode[blocks.size()];
        for (int i = 0; i < tokens.length; i++) {
            Block block = blocks.get(i);
            if (block.handler) continue; // handlers are reached through the exception table
            int token;
            do {
                token = rnd.nextInt() & 0x7FFFFFFF;
            } while (token == 0 || !used.add(token));
            tokens[i] = token;
        }
        // A lookupswitch requires its match keys in ascending order.
        java.util.Arrays.sort(tokens);

        int stateSlot = Math.max(method.maxLocals, 0);
        method.maxLocals = stateSlot + 1;
        method.maxStack = Math.max(method.maxStack, 2);

        InsnList out = new InsnList();
        // The instructions are moved into a new list. Reusing the nodes directly would keep
        // their old next/previous links, so ASM would walk into a list that no longer exists;
        // cloning with a label map produces a self-consistent list and remaps every branch.
        Map<LabelNode, LabelNode> labelMap = new LinkedHashMap<>();
        for (AbstractInsnNode insn : method.instructions) {
            if (insn instanceof LabelNode label) labelMap.put(label, new LabelNode());
        }

        // 1. Initialise every local slot that the method uses and that is not a parameter.
        //    Without this the merge at the loop head would turn the slot into TOP on the
        //    entry path and every read would be rejected.
        int parameterSlots = parameterSlots(method);
        for (Map.Entry<Integer, BasicValue> entry : slotTypes.entrySet()) {
            int slot = entry.getKey();
            if (slot < parameterSlots) continue;
            pushDefault(out, entry.getValue());
            out.add(new VarInsnNode(storeOpcode(entry.getValue()), slot));
        }

        LabelNode loop = new LabelNode();
        out.add(new LdcInsnNode(tokens[0]));
        out.add(new VarInsnNode(Opcodes.ISTORE, stateSlot));
        out.add(loop);

        // 2. The dispatcher. Handler blocks are not dispatched: the exception table reaches
        //    them directly, so the switch only carries the ordinary blocks.
        LabelNode poison = new LabelNode();
        int dispatched = 0;
        for (Block block : blocks) {
            if (!block.handler) dispatched++;
        }
        keys = new int[dispatched];
        LabelNode[] caseLabels = new LabelNode[dispatched];
        int at = 0;
        for (Block block : blocks) {
            if (block.handler) continue;
            keys[at] = tokens[block.index];
            caseLabels[at] = new LabelNode();
            at++;
        }
        out.add(new VarInsnNode(Opcodes.ILOAD, stateSlot));
        out.add(new LookupSwitchInsnNode(poison, keys, caseLabels));

        // 3. The poison path: an unmatched token never executes a block.
        out.add(poison);
        out.add(new InsnNode(Opcodes.ACONST_NULL));
        out.add(new InsnNode(Opcodes.ATHROW));

        // 4. The blocks, in their original order. An ordinary block is entered through its
        //    dispatcher case; a handler block is entered only through the exception table and
        //    therefore keeps its own (cloned) entry label.
        at = 0;
        for (Block block : blocks) {
            if (!block.handler) out.add(caseLabels[at++]);
            for (AbstractInsnNode insn : block.body) out.add(insn.clone(labelMap));
            emitTransition(out, block, blocks, blockOfLeader, blockOfLabel, tokens, stateSlot,
                    loop, labelMap);
        }

        // 5. The exception table must point at the cloned labels of the code it protects.
        if (method.tryCatchBlocks != null && !method.tryCatchBlocks.isEmpty()) {
            List<org.objectweb.asm.tree.TryCatchBlockNode> cloned = new ArrayList<>();
            for (org.objectweb.asm.tree.TryCatchBlockNode block : method.tryCatchBlocks) {
                LabelNode start = labelMap.get(block.start);
                LabelNode end = labelMap.get(block.end);
                LabelNode handler = labelMap.get(block.handler);
                if (start == null || end == null || handler == null) continue;
                cloned.add(new org.objectweb.asm.tree.TryCatchBlockNode(start, end, handler,
                        block.type));
            }
            method.tryCatchBlocks = cloned;
        }

        method.instructions = out;
        method.localVariables = null;
        method.visibleLocalVariableAnnotations = null;
        method.invisibleLocalVariableAnnotations = null;
    }

    /** Emits the terminator as a state assignment plus a jump back to the dispatcher. */
    private static void emitTransition(InsnList out, Block block, List<Block> blocks,
                                       Map<AbstractInsnNode, Integer> blockOfLeader,
                                       Map<LabelNode, Integer> blockOfLabel, int[] tokens,
                                       int stateSlot, LabelNode loop,
                                       Map<LabelNode, LabelNode> labelMap) {
        AbstractInsnNode terminator = block.terminator;
        if (terminator == null) {
            // A fall-through block: the next block in the original order is the target. A
            // handler block is never a fall-through target in valid bytecode, so it is not
            // wired into the dispatcher.
            Integer next = block.index + 1 < blocks.size()
                    && !blocks.get(block.index + 1).handler ? block.index + 1 : null;
            if (next == null) {
                out.add(new InsnNode(Opcodes.ACONST_NULL));
                out.add(new InsnNode(Opcodes.ATHROW));
            } else {
                assign(out, tokens[next], stateSlot);
                out.add(new JumpInsnNode(Opcodes.GOTO, loop));
            }
            return;
        }
        int opcode = terminator.getOpcode();
        if (opcode >= Opcodes.IRETURN && opcode <= Opcodes.RETURN || opcode == Opcodes.ATHROW) {
            out.add(terminator.clone(labelMap));
            return;
        }
        if (terminator instanceof JumpInsnNode jump) {
            Integer target = resolve(jump.label, blockOfLeader, blockOfLabel);
            if (target == null) {
                out.add(terminator.clone(labelMap));
                return;
            }
            if (opcode == Opcodes.GOTO) {
                assign(out, tokens[target], stateSlot);
                out.add(new JumpInsnNode(Opcodes.GOTO, loop));
                return;
            }
            LabelNode taken = new LabelNode();
            out.add(new JumpInsnNode(opcode, taken));
            Integer fallthrough = block.index + 1 < blocks.size()
                    && !blocks.get(block.index + 1).handler ? block.index + 1 : null;
            if (fallthrough == null) {
                out.add(new InsnNode(Opcodes.ACONST_NULL));
                out.add(new InsnNode(Opcodes.ATHROW));
            } else {
                assign(out, tokens[fallthrough], stateSlot);
                out.add(new JumpInsnNode(Opcodes.GOTO, loop));
            }
            out.add(taken);
            assign(out, tokens[target], stateSlot);
            out.add(new JumpInsnNode(Opcodes.GOTO, loop));
            return;
        }
        if (terminator instanceof TableSwitchInsnNode table) {
            List<Integer> keys = new ArrayList<>();
            for (int key = table.min; key <= table.max; key++) keys.add(key);
            emitSwitch(out, table.dflt, table.labels, keys, blockOfLeader, blockOfLabel,
                    tokens, stateSlot, loop);
            return;
        }
        if (terminator instanceof LookupSwitchInsnNode lookup) {
            emitSwitch(out, lookup.dflt, lookup.labels, lookup.keys, blockOfLeader, blockOfLabel,
                    tokens, stateSlot, loop);
        }
    }

    /**
     * Rewrites one switch terminator.
     *
     * <p>The shape is always a {@code lookupswitch}, because the dispatcher needs arbitrary
     * 31-bit tokens and a {@code tableswitch} would have to span the whole range. The keys
     * are sorted ascending, which the JVM requires.</p>
     */
    private static void emitSwitch(InsnList out, LabelNode dflt, List<LabelNode> targets,
                                   List<Integer> rawKeys,
                                   Map<AbstractInsnNode, Integer> blockOfLeader,
                                   Map<LabelNode, Integer> blockOfLabel, int[] tokens,
                                   int stateSlot, LabelNode loop) {
        Map<Integer, Integer> byKey = new java.util.TreeMap<>();
        for (int i = 0; i < targets.size() && i < rawKeys.size(); i++) {
            Integer target = resolve(targets.get(i), blockOfLeader, blockOfLabel);
            if (target == null) return;
            byKey.putIfAbsent(rawKeys.get(i), target);
        }
        Integer defaultBlock = resolve(dflt, blockOfLeader, blockOfLabel);
        if (defaultBlock == null) return;

        LabelNode[] cases = new LabelNode[byKey.size()];
        for (int i = 0; i < cases.length; i++) cases[i] = new LabelNode();
        int[] keys = new int[byKey.size()];
        int at = 0;
        for (int key : byKey.keySet()) keys[at++] = key;

        LabelNode fallback = new LabelNode();
        out.add(new LookupSwitchInsnNode(fallback, keys, cases));
        out.add(fallback);
        assign(out, tokens[defaultBlock], stateSlot);
        out.add(new JumpInsnNode(Opcodes.GOTO, loop));
        at = 0;
        for (int target : byKey.values()) {
            out.add(cases[at++]);
            assign(out, tokens[target], stateSlot);
            out.add(new JumpInsnNode(Opcodes.GOTO, loop));
        }
    }

    private static Integer resolve(LabelNode label, Map<AbstractInsnNode, Integer> blockOfLeader,
                                   Map<LabelNode, Integer> blockOfLabel) {
        Integer direct = blockOfLabel.get(label);
        if (direct != null) return direct;
        return blockOfLeader.get(label);
    }

    private static void assign(InsnList out, int token, int stateSlot) {
        out.add(new LdcInsnNode(token));
        out.add(new VarInsnNode(Opcodes.ISTORE, stateSlot));
    }

    // -----------------------------------------------------------------
    // Locals
    // -----------------------------------------------------------------

    private static int parameterSlots(MethodNode method) {
        int slot = (method.access & Opcodes.ACC_STATIC) == 0 ? 1 : 0;
        for (org.objectweb.asm.Type argument : org.objectweb.asm.Type.getArgumentTypes(method.desc)) {
            slot += argument.getSize();
        }
        return slot;
    }

    private static void pushDefault(InsnList out, BasicValue value) {
        org.objectweb.asm.Type type = value.getType();
        if (type == null) {
            out.add(new InsnNode(Opcodes.ACONST_NULL));
            return;
        }
        switch (type.getSort()) {
            case org.objectweb.asm.Type.LONG -> {
                out.add(new InsnNode(Opcodes.LCONST_0));
            }
            case org.objectweb.asm.Type.FLOAT -> {
                out.add(new InsnNode(Opcodes.FCONST_0));
            }
            case org.objectweb.asm.Type.DOUBLE -> {
                out.add(new InsnNode(Opcodes.DCONST_0));
            }
            case org.objectweb.asm.Type.ARRAY, org.objectweb.asm.Type.OBJECT -> {
                out.add(new InsnNode(Opcodes.ACONST_NULL));
            }
            default -> out.add(new InsnNode(Opcodes.ICONST_0));
        }
    }

    private static int storeOpcode(BasicValue value) {
        org.objectweb.asm.Type type = value.getType();
        if (type == null) return Opcodes.ASTORE;
        return switch (type.getSort()) {
            case org.objectweb.asm.Type.LONG -> Opcodes.LSTORE;
            case org.objectweb.asm.Type.FLOAT -> Opcodes.FSTORE;
            case org.objectweb.asm.Type.DOUBLE -> Opcodes.DSTORE;
            case org.objectweb.asm.Type.ARRAY, org.objectweb.asm.Type.OBJECT -> Opcodes.ASTORE;
            default -> Opcodes.ISTORE;
        };
    }
}
