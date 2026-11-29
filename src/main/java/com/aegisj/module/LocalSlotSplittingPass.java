package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.util.Injector;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Opt-in SSA-style local slot splitting.
 *
 * <p>{@link ControlFlowFlattener} declines a method when one local slot carries more than one
 * verifier type: the dispatcher merge would turn the slot into TOP and the verifier would
 * reject the read. This pass uses ASM's data-flow frames to give each distinct type its own
 * slot. Parameters and single-type slots keep their original number; only the extra types
 * move. If any load, store or {@code iinc} cannot be mapped unambiguously, the method is left
 * byte-for-byte untouched.</p>
 */
public final class LocalSlotSplittingPass implements Pass {

    public static final String ID = "P-ssa-slots";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "SSA local slot splitting (opt-in)";
    }

    @Override
    public boolean enabled(Config config) {
        return config.ssa.enabled;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        int methods = 0;
        int slots = 0;
        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            if (Injector.isRuntimeClass(cn.name)) continue;
            if (ctx.workspace.generatedClasses.containsKey(cn.name)) continue;
            if (ctx.config.isClassExcluded(cn.name)) continue;
            for (MethodNode mn : cn.methods) {
                int split = split(cn, mn);
                if (split > 0) {
                    methods++;
                    slots += split;
                }
            }
        }
        if (methods > 0) {
            ctx.metrics.increment("ssa.methods", methods);
            ctx.metrics.increment("ssa.slots", slots);
        } else {
            ctx.metrics.increment("ssa.skipped");
        }
    }

    /** Returns the number of extra slots allocated, or 0 when the method is unchanged. */
    private static int split(ClassNode cn, MethodNode mn) {
        if (mn.instructions == null || mn.instructions.size() == 0) return 0;
        if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) return 0;
        if (mn.name == null || mn.name.startsWith("<")) return 0;

        Frame<BasicValue>[] frames;
        try {
            frames = new Analyzer<>(new BasicInterpreter()).analyze(cn.name, mn);
        } catch (AnalyzerException | RuntimeException failure) {
            return 0;
        }
        if (frames == null || frames.length == 0) return 0;

        int maxLocals = Math.max(0, mn.maxLocals);
        List<Set<String>> types = new ArrayList<>(maxLocals);
        for (int i = 0; i < maxLocals; i++) types.add(new TreeSet<>());
        Frame<BasicValue> entry = null;
        for (Frame<BasicValue> frame : frames) {
            if (frame == null) continue;
            if (entry == null) entry = frame;
            for (int slot = 0; slot < maxLocals && slot < frame.getLocals(); slot++) {
                String type = typeOf(frame.getLocal(slot));
                if (type != null) types.get(slot).add(type);
            }
        }
        if (entry == null) return 0;

        // Store values are not necessarily present in a later local frame (a dead store at
        // the end of a block), so collect the stack top at every store as well.
        int index = 0;
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
             insn = insn.getNext(), index++) {
            if (!(insn instanceof VarInsnNode var)) continue;
            Frame<BasicValue> frame = index < frames.length ? frames[index] : null;
            if (frame == null) continue;
            if (var.getOpcode() >= Opcodes.ISTORE && var.getOpcode() <= Opcodes.ASTORE) {
                String type = typeOf(frame.getStack(frame.getStackSize() - 1));
                if (type != null && var.var < maxLocals) types.get(var.var).add(type);
            } else {
                String type = typeOf(frame.getLocal(var.var));
                if (type != null && var.var < maxLocals) types.get(var.var).add(type);
            }
        }

        Map<Integer, Map<String, Integer>> mapping = new HashMap<>();
        int next = maxLocals;
        int allocated = 0;
        for (int slot = 0; slot < maxLocals; slot++) {
            Set<String> slotTypes = types.get(slot);
            if (slotTypes.size() <= 1) continue;
            Map<String, Integer> byType = new HashMap<>();
            String entryType = typeOf(entry.getLocal(slot));
            String originalType = entryType != null && slotTypes.contains(entryType)
                    ? entryType : slotTypes.iterator().next();
            for (String type : slotTypes) {
                int target;
                if (type.equals(originalType)) {
                    target = slot;
                } else {
                    target = next;
                    next += sizeOf(type);
                    allocated++;
                }
                byType.put(type, target);
            }
            mapping.put(slot, byType);
        }
        if (mapping.isEmpty()) return 0;
        if (next > 65_535) return 0;

        List<Edit> edits = new ArrayList<>();
        index = 0;
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
             insn = insn.getNext(), index++) {
            Frame<BasicValue> frame = index < frames.length ? frames[index] : null;
            if (frame == null) continue;
            if (insn instanceof VarInsnNode var) {
                Map<String, Integer> byType = mapping.get(var.var);
                if (byType == null) continue;
                String type;
                if (var.getOpcode() >= Opcodes.ISTORE && var.getOpcode() <= Opcodes.ASTORE) {
                    if (frame.getStackSize() == 0) return 0;
                    type = typeOf(frame.getStack(frame.getStackSize() - 1));
                } else {
                    type = typeOf(frame.getLocal(var.var));
                }
                Integer target = type == null ? null : byType.get(type);
                if (target == null) return 0;
                edits.add(new Edit(var, target));
            } else if (insn instanceof IincInsnNode inc) {
                Map<String, Integer> byType = mapping.get(inc.var);
                if (byType == null) continue;
                Integer target = byType.get(Type.INT_TYPE.getDescriptor());
                if (target == null) return 0;
                edits.add(new Edit(inc, target));
            }
        }

        for (Edit edit : edits) {
            if (edit.var != null) edit.var.var = edit.slot;
            else edit.iinc.var = edit.slot;
        }
        mn.maxLocals = next;
        return allocated;
    }

    private static String typeOf(BasicValue value) {
        if (value == null || value.getType() == null) return null;
        Type type = value.getType();
        if (type.getSort() == Type.VOID) return null;
        return type.getDescriptor();
    }

    private static int sizeOf(String descriptor) {
        return Type.getType(descriptor).getSize();
    }

    private static final class Edit {
        final VarInsnNode var;
        final IincInsnNode iinc;
        final int slot;

        Edit(VarInsnNode var, int slot) {
            this.var = var;
            this.iinc = null;
            this.slot = slot;
        }

        Edit(IincInsnNode iinc, int slot) {
            this.var = null;
            this.iinc = iinc;
            this.slot = slot;
        }
    }
}
