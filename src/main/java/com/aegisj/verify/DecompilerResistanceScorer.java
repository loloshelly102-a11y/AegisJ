package com.aegisj.verify;

import com.aegisj.core.AegisException;
import com.aegisj.rt.StatefulDecoder;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Pure-static heuristic that estimates how hostile an output JAR is to decompilers.
 *
 * <p>No decompiler or deobfuscator is executed. Five signals are collected from application classes:</p>
 * <ol>
 *   <li>methods with high GOTO/label density (plan 3.1 CFO, 3.4 #32);</li>
 *   <li>methods using legacy, stateful or opaque authenticated constant decryptors;</li>
 *   <li>state-machine dispatchers (TABLESWITCH/LOOKUPSWITCH plus many labels);</li>
 *   <li>absence of LineNumberTable/LocalVariableTable debug information;</li>
 *   <li>embedded VM programs ({@code AegisVM.run} calls or the AJV magic).</li>
 * </ol>
 */
public final class DecompilerResistanceScorer {

    /** Big-endian encoding of the AegisVM program magic bytes 'A','J','V',1. */
    private static final int VM_MAGIC = 0x414A5601;
    private static final String RUNTIME_OWNER = "com/aegisj/rt/AegisRuntime";
    private static final String POLY_OWNER = "com/aegisj/rt/PolymorphicDecoder";
    private static final String STATEFUL_OWNER = "com/aegisj/rt/StatefulDecoder";
    private static final String VM_OWNER = "com/aegisj/rt/AegisVM";
    private static final Set<String> DECRYPTORS = Set.of("s", "i", "j", "sc");
    private static final Set<String> SUPPORT_PREFIXES = Set.of(
            "com/aegisj/rt/", "com/aegisj/gen/", "com/aegisj/decoy/",
            "com/aegisj/emitted/", "com/aegisj/zkm/", "com/acme/runtime/", "p/");
    private static final String DIGEST_INSTALLER = StatefulDecoder.JAR_DIGEST_CLASS.replace('.', '/');

    private DecompilerResistanceScorer() {
    }

    /** Per-class signal bundle. */
    private record Signals(String name, int methods, int gotoHeavy, int decryptor,
                           int dispatcher, boolean stripped, boolean vm) {
    }

    /**
     * Compute a 0-100 resistance score for the given JAR.
     *
     * @throws AegisException if the JAR cannot be opened or parsed
     */
    public static int score(Path jar) throws AegisException {
        try {
            return score(jar, payloadFraction(jar));
        } catch (IOException e) {
            throw new AegisException("Cannot score JAR: " + jar, e);
        }
    }

    static int score(Path jar, double packedFraction) throws AegisException {
        try {
            return blend(score(scan(jar)), packedFraction);
        } catch (IOException e) {
            throw new AegisException("Cannot score JAR: " + jar, e);
        }
    }

    /** Fraction of classes that are encrypted-at-rest payloads rather than bytecode. */
    private static double payloadFraction(Path jar) throws IOException {
        int payload = 0;
        int plain = 0;
        try (JarFile jarFile = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = jarFile.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                if (entry.getName().startsWith("aegisj-payload/")) payload++;
                else if (entry.getName().endsWith(".class")) plain++;
            }
        }
        int total = payload + plain;
        return total == 0 ? 0.0 : (double) payload / total;
    }

    /** Packed classes cannot be decompiled statically, so credit their fraction fully. */
    private static int blend(int base, double packed) {
        return Math.max(0, Math.min(100, (int) Math.round(base * (1.0 - packed) + 100.0 * packed)));
    }

    /** Per-class breakdown plus the aggregate score. Never throws a checked exception. */
    public static String details(Path jar) {
        try {
            List<Signals> signals = scan(jar);
            StringBuilder sb = new StringBuilder("Decompiler resistance breakdown for ")
                    .append(jar).append('\n');
            for (Signals s : signals) {
                sb.append(String.format(
                        "  %-58s methods=%3d goto=%2d decrypt=%2d dispatch=%2d stripped=%-5s vm=%-5s%n",
                        abbreviate(s.name(), 58), s.methods(), s.gotoHeavy(), s.decryptor(),
                        s.dispatcher(), s.stripped(), s.vm()));
            }
            double packed;
            try {
                packed = payloadFraction(jar);
            } catch (IOException ignored) {
                packed = 0.0;
            }
            sb.append(String.format("  encrypted-at-rest fraction = %.0f%%%n", packed * 100));
            sb.append("  aggregate score = ").append(blend(score(signals), packed)).append("/100\n");
            return sb.toString();
        } catch (IOException e) {
            return "Decompiler resistance details unavailable for " + jar + ": " + e.getMessage();
        }
    }

    // --- internals --------------------------------------------------------

    private static List<Signals> scan(Path jar) throws IOException {
        List<Signals> out = new ArrayList<>();
        try (JarFile jarFile = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = jarFile.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                if (entry.getName().startsWith("aegisj-payload/")) continue; // encrypted Base64, not bytecode
                byte[] bytes;
                try (InputStream in = jarFile.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                try {
                    ClassNode node = new ClassNode();
                    new ClassReader(bytes).accept(node, 0);
                    if (!isSupportClass(node.name)) out.add(analyze(node));
                } catch (RuntimeException malformed) {
                    // A corrupt/unsupported class cannot contribute resistance signals;
                    // skip it so one bad entry does not abort the whole scoring pass.
                    continue;
                }
            }
        }
        return out;
    }

    private static boolean isSupportClass(String name) {
        if (DIGEST_INSTALLER.equals(name)) return true;
        for (String prefix : SUPPORT_PREFIXES) {
            if (name.startsWith(prefix)) return true;
        }
        return false;
    }

    private static Signals analyze(ClassNode node) {
        int methods = 0;
        int gotoHeavy = 0;
        int decryptor = 0;
        int dispatcher = 0;
        boolean anyDebug = false;
        boolean vm = false;

        for (MethodNode method : node.methods) {
            if (method.instructions == null || method.instructions.size() == 0) continue;
            methods++;
            int gotos = 0;
            int labels = 0;
            int switches = 0;
            int decryptCalls = 0;
            boolean hasLine = false;
            boolean hasLvt = method.localVariables != null && !method.localVariables.isEmpty();

            for (AbstractInsnNode insn : method.instructions) {
                if (insn instanceof LabelNode) {
                    labels++;
                } else if (insn instanceof LineNumberNode) {
                    hasLine = true;
                } else if (insn instanceof JumpInsnNode jump) {
                    // ASM normalizes GOTO_W to GOTO while reading class files.
                    if (jump.getOpcode() == Opcodes.GOTO) gotos++;
                } else if (insn instanceof TableSwitchInsnNode || insn instanceof LookupSwitchInsnNode) {
                    switches++;
                } else if (insn instanceof MethodInsnNode call) {
                    if (RUNTIME_OWNER.equals(call.owner) && DECRYPTORS.contains(call.name)) decryptCalls++;
                    if (STATEFUL_OWNER.equals(call.owner) && "decode".equals(call.name)) decryptCalls++;
                    if (VM_OWNER.equals(call.owner) && "run".equals(call.name)) vm = true;
                } else if (insn instanceof InvokeDynamicInsnNode indy) {
                    if (POLY_OWNER.equals(indy.bsm.getOwner()) && "siteBootstrap".equals(indy.bsm.getName())) {
                        decryptCalls++;
                    }
                } else if (insn instanceof LdcInsnNode ldc) {
                    Object constant = ldc.cst;
                    if (constant instanceof Integer value && value == VM_MAGIC) vm = true;
                    if (constant instanceof String text && text.startsWith("AJV")) vm = true;
                }
            }

            if (hasLine || hasLvt) anyDebug = true;
            if (gotos >= 3 && labels >= 3) gotoHeavy++;
            if (decryptCalls > 0) decryptor++;
            if (switches > 0 && labels >= 8) dispatcher++;
        }

        boolean stripped = !anyDebug;
        return new Signals(node.name, methods, gotoHeavy, decryptor, dispatcher, stripped, vm);
    }

    private static int score(List<Signals> signals) {
        if (signals.isEmpty()) return 0;
        int totalMethods = 0;
        int gotoHeavy = 0;
        int decryptor = 0;
        int dispatcher = 0;
        int stripped = 0;
        int vm = 0;
        for (Signals s : signals) {
            totalMethods += s.methods();
            gotoHeavy += s.gotoHeavy();
            decryptor += s.decryptor();
            dispatcher += s.dispatcher();
            if (s.stripped()) stripped++;
            if (s.vm()) vm++;
        }
        int score = (totalMethods > 0 && gotoHeavy > 0 ? 30 : 0)
                + (totalMethods > 0 && decryptor > 0 ? 20 : 0)
                + (totalMethods > 0 && dispatcher > 0 ? 20 : 0)
                + component(20, stripped, signals.size())
                + (totalMethods > 0 && vm > 0 ? 10 : 0);
        return Math.max(0, Math.min(100, score));
    }

    /** Saturating ratio: half of the methods/classes exhibiting a signal earns full credit. */
    private static int component(int max, int count, int total) {
        if (count <= 0 || total <= 0) return 0;
        double ratio = (double) count / total;
        return (int) Math.round(max * Math.min(1.0, ratio * 1.5));
    }

    private static String abbreviate(String value, int max) {
        return value.length() <= max ? value : value.substring(0, max - 3) + "...";
    }
}
