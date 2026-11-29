package com.aegisj.adversary;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.InputStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Finds the methods that a decompiler would have to recover for the artifact to count as
 * "readable": methods calling AegisJ decryptors / the VM, or carrying CFO goto-label density.
 */
final class ProtectedMethodFinder {
    record MethodRef(String owner, String name, String desc) {
        String key() { return owner + "#" + name + desc; }
        String binaryName() { return owner.replace('/', '.'); }
        @Override public String toString() { return binaryName() + "." + name + desc; }
    }

    private ProtectedMethodFinder() {
    }

    static List<MethodRef> find(Path jar) {
        Set<MethodRef> out = new LinkedHashSet<>();
        String override = System.getProperty("aegisj.adversary.protectedMethods", "");
        if (!override.isBlank()) {
            for (String token : override.split(",")) {
                String t = token.trim();
                int hash = t.indexOf('#');
                if (hash <= 0) continue;
                String owner = t.substring(0, hash).replace('.', '/');
                String rest = t.substring(hash + 1);
                int paren = rest.indexOf('(');
                String name = paren < 0 ? rest : rest.substring(0, paren);
                String desc = paren < 0 ? "()V" : rest.substring(paren);
                out.add(new MethodRef(owner, name, desc));
            }
            return new ArrayList<>(out);
        }
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                if (entry.getName().startsWith("aegisj-payload/")) continue;
                // AegisJ's own runtime and bait classes are support code, not the user's
                // protected application methods. Counting them made the decompiler gate
                // fail on code we ship in cleartext by design (CipherKit, AegisIntegrity).
                String entryName = entry.getName();
                if (entryName.startsWith("com/aegisj/rt/")
                        || entryName.startsWith("com/aegisj/decoy/")
                        || entryName.startsWith("com/aegisj/gen/")
                        || entryName.startsWith("com/aegisj/zkm/")) continue;
                byte[] bytes;
                try (InputStream in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode node = new ClassNode();
                try {
                    new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES | ClassReader.SKIP_DEBUG);
                } catch (RuntimeException ignored) {
                    continue; // malformed/encrypted payload: no readable method to find
                }
                for (MethodNode method : node.methods) {
                    if (method.instructions == null || method.instructions.size() == 0) continue;
                    if ((method.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                    int gotos = 0;
                    int labels = 0;
                    boolean protectedCall = false;
                    for (AbstractInsnNode insn : method.instructions) {
                        if (insn instanceof JumpInsnNode jump && jump.getOpcode() == Opcodes.GOTO) gotos++;
                        else if (insn instanceof LabelNode) labels++;
                        else if (insn instanceof MethodInsnNode call) {
                            if ("com/aegisj/rt/AegisRuntime".equals(call.owner)
                                    && ("s".equals(call.name) || "i".equals(call.name)
                                    || "j".equals(call.name) || "sc".equals(call.name))) {
                                protectedCall = true;
                            }
                            if ("com/aegisj/rt/AegisVM".equals(call.owner) && "run".equals(call.name)) {
                                protectedCall = true;
                            }
                        } else if (insn instanceof LdcInsnNode ldc
                                && ldc.cst instanceof String text && text.startsWith("AJV")) {
                            protectedCall = true;
                        }
                    }
                    if (protectedCall || (gotos >= 3 && labels >= 3)) {
                        out.add(new MethodRef(node.name, method.name, method.desc));
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("[aegisj-adversary] protected-method scan failed: " + e.getMessage());
        }
        return new ArrayList<>(out);
    }
}
