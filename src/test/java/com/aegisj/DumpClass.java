package com.aegisj;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.nio.file.Path;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/** Dumps the instruction list of one class of a JAR; a debugging aid, not a test. */
public final class DumpClass {

    public static void main(String[] args) throws Exception {
        Path jar = Path.of(args[0]);
        String filter = args.length > 1 ? args[1] : "";
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                if (!entry.getName().contains(filter)) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode cn = new ClassNode();
                try {
                    new ClassReader(bytes).accept(cn, 0);
                } catch (Throwable t) {
                    System.out.println("== " + entry.getName() + " (unreadable: " + t + ")");
                    continue;
                }
                System.out.println("== " + entry.getName() + " super=" + cn.superName);
                for (MethodNode mn : cn.methods) {
                    System.out.println("-- " + mn.name + mn.desc + " access=" + mn.access);
                    int index = 0;
                    for (AbstractInsnNode insn : mn.instructions.toArray()) {
                        System.out.println("   " + (index++) + ": " + describe(insn));
                    }
                    if (mn.tryCatchBlocks != null) {
                        for (TryCatchBlockNode t : mn.tryCatchBlocks) {
                            System.out.println("   try [" + t.start + ", " + t.end + ") -> "
                                    + t.handler + " type=" + t.type);
                        }
                    }
                }
            }
        }
    }

    private static String describe(AbstractInsnNode insn) {
        if (insn == null) return "null";
        int op = insn.getOpcode();
        String name = op < 0 ? insn.getClass().getSimpleName()
                : org.objectweb.asm.util.Printer.OPCODES[op];
        StringBuilder sb = new StringBuilder(name == null ? "?" : name);
        if (insn instanceof VarInsnNode v) {
            sb.append(" var=").append(v.var);
        } else if (insn instanceof IincInsnNode v) {
            sb.append(" var=").append(v.var).append(" incr=").append(v.incr);
        } else if (insn instanceof MethodInsnNode m) {
            sb.append(" ").append(m.owner).append(".").append(m.name).append(m.desc)
                    .append(" itf=").append(m.itf);
        } else if (insn instanceof FieldInsnNode f) {
            sb.append(" ").append(f.owner).append(".").append(f.name).append(":").append(f.desc);
        } else if (insn instanceof TypeInsnNode t) {
            sb.append(" ").append(t.desc);
        } else if (insn instanceof LdcInsnNode l) {
            sb.append(" ").append(String.valueOf(l.cst));
        } else if (insn instanceof InvokeDynamicInsnNode d) {
            sb.append(" ").append(d.name).append(d.desc).append(" bsm=").append(d.bsm.getOwner())
                    .append(".").append(d.bsm.getName()).append(d.bsm.getDesc())
                    .append(" args=").append(d.bsmArgs == null ? 0 : d.bsmArgs.length);
            if (d.bsmArgs != null) {
                for (Object arg : d.bsmArgs) {
                    sb.append(" | ").append(String.valueOf(arg));
                }
            }
        }
        return sb.toString();
    }
}
