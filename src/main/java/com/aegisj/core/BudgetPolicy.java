package com.aegisj.core;

import com.aegisj.ingest.Workspace;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Build-time growth budgets and coverage floor.
 *
 * <p>Ported from nullfuscator's {@code BudgetPolicy} and {@code Limits}.</p>
 *
 * <p>An obfuscator can always make a program bigger, and a program that grew without a
 * bound is a program nobody can ship: the method limit alone can push a class over the
 * 64&nbsp;K byte limit, and a class over that limit cannot be loaded at all. The budget
 * therefore measures the input and the output and refuses to publish an artifact that left
 * the configured envelope.</p>
 *
 * <p>Three kinds of limits exist:</p>
 * <ul>
 *   <li><strong>growth limits</strong> - the class, method, instruction and JAR size may
 *       grow by at most a percentage plus an absolute allowance;</li>
 *   <li><strong>absolute limits</strong> - no method may hold more than
 *       {@code maxMethodInstructions} instructions and no class may declare more than
 *       {@code maxClassMethods} methods;</li>
 *   <li><strong>coverage floor</strong> - the classes named by
 *       {@code coverageRequired} must have been changed, so a configuration cannot
 *       silently protect nothing.</li>
 * </ul>
 *
 * <p>When {@code failOnExceeded} is off the violations are reported but the build
 * continues.</p>
 */
public final class BudgetPolicy {

    private BudgetPolicy() {
    }

    /** The size of a program, measured in classes, methods and instructions. */
    public record Totals(int classes, int methods, int instructions) {
        public static final Totals EMPTY = new Totals(0, 0, 0);
    }

    /** The outcome of a budget check. */
    public record Result(List<String> violations, boolean fatal) {
        public boolean ok() {
            return violations.isEmpty();
        }
    }

    /** Counts the classes, methods and instructions of a workspace. */
    public static Totals measure(Workspace workspace) {
        int classes = 0;
        int methods = 0;
        int instructions = 0;
        for (ClassNode cn : workspace.classes.values()) {
            if (cn == null) continue;
            classes++;
            for (MethodNode mn : cn.methods) {
                if (mn == null) continue;
                methods++;
                instructions += countInstructions(mn);
            }
        }
        return new Totals(classes, methods, instructions);
    }

    /** Counts the classes, methods and instructions of a JAR on disk. */
    public static Totals measureJar(Path jar) throws AegisException {
        int classes = 0;
        int methods = 0;
        int instructions = 0;
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                byte[] bytes;
                try (InputStream in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                if (!isClass(bytes)) continue;
                classes++;
                ClassNode cn = new ClassNode();
                new org.objectweb.asm.ClassReader(bytes).accept(cn,
                        org.objectweb.asm.ClassReader.SKIP_DEBUG
                                | org.objectweb.asm.ClassReader.SKIP_FRAMES);
                for (MethodNode mn : cn.methods) {
                    methods++;
                    instructions += countInstructions(mn);
                }
            }
        } catch (IOException e) {
            throw new AegisException("Cannot measure " + jar, e);
        }
        return new Totals(classes, methods, instructions);
    }

    private static int countInstructions(MethodNode mn) {
        if (mn.instructions == null) return 0;
        int count = 0;
        for (AbstractInsnNode insn : mn.instructions.toArray()) {
            if (insn.getOpcode() >= 0) count++;
        }
        return count;
    }

    private static boolean isClass(byte[] bytes) {
        return bytes.length >= 4
                && (bytes[0] & 0xff) == 0xca
                && (bytes[1] & 0xff) == 0xfe
                && (bytes[2] & 0xff) == 0xba
                && (bytes[3] & 0xff) == 0xbe;
    }

    /**
     * Compares the baseline with the result and reports every violation.
     *
     * @param before the measured input
     * @param after the measured output
     * @param inputBytes the size of the input JAR, or -1 when unknown
     * @param outputBytes the size of the output JAR, or -1 when unknown
     */
    public static Result verify(Config.Budgets cfg, Totals before, Totals after,
                                long inputBytes, long outputBytes) {
        List<String> violations = new ArrayList<>();
        if (cfg == null) return new Result(violations, false);

        check(violations, "class count", before.classes(), after.classes(),
                cfg.maxClassGrowthPercent, cfg.classGrowthAllowance);
        check(violations, "method count", before.methods(), after.methods(),
                cfg.maxMethodGrowthPercent, cfg.methodGrowthAllowance);
        check(violations, "instruction count", before.instructions(), after.instructions(),
                cfg.maxInstructionGrowthPercent, cfg.instructionGrowthAllowance);
        if (inputBytes >= 0 && outputBytes >= 0) {
            check(violations, "JAR bytes", inputBytes, outputBytes,
                    cfg.maxJarGrowthPercent, 0);
        }
        return new Result(violations, cfg.failOnExceeded && !violations.isEmpty());
    }

    private static void check(List<String> violations, String label, long before, long after,
                              int maximumPercent, int allowance) {
        if (maximumPercent < 0 || after <= before) return;
        long growth = after - before;
        long allowed = allowance + (before * maximumPercent) / 100;
        if (growth > allowed) {
            violations.add(label + " grew by " + growth + "; the allowance is " + allowed
                    + " (" + maximumPercent + "% plus " + allowance + ")");
        }
    }

    /**
     * Checks the absolute limits: the size of the biggest method and of the class with
     * the most methods.
     */
    public static List<String> checkAbsoluteLimits(Config.Budgets cfg, Workspace workspace) {
        List<String> violations = new ArrayList<>();
        if (cfg == null) return violations;
        for (ClassNode cn : workspace.classes.values()) {
            if (cn == null) continue;
            if (cfg.maxClassMethods > 0 && cn.methods.size() > cfg.maxClassMethods) {
                violations.add("class " + cn.name + " declares " + cn.methods.size()
                        + " methods; the limit is " + cfg.maxClassMethods);
            }
            if (cfg.maxMethodInstructions <= 0) continue;
            for (MethodNode mn : cn.methods) {
                int size = countInstructions(mn);
                if (size > cfg.maxMethodInstructions) {
                    violations.add("method " + cn.name + "#" + mn.name + " holds " + size
                            + " instructions; the limit is " + cfg.maxMethodInstructions);
                }
            }
        }
        return violations;
    }

    /**
     * The coverage floor: every class named by {@code required} must have been changed.
     *
     * <p>A class counts as changed when its bytecode differs from the baseline. The
     * comparison uses a digest of every method body, so renaming a method counts as a
     * change as well.</p>
     *
     * @return the violations; empty when the floor is met
     */
    public static List<String> checkCoverage(Config.Budgets cfg,
                                             Map<String, String> baselineDigests,
                                             Map<String, String> resultDigests) {
        List<String> violations = new ArrayList<>();
        if (cfg == null || cfg.coverageRequired == null || cfg.coverageRequired.isEmpty()) {
            return violations;
        }
        int total = 0;
        int changed = 0;
        List<String> untouched = new ArrayList<>();
        for (String selector : cfg.coverageRequired) {
            for (Map.Entry<String, String> entry : baselineDigests.entrySet()) {
                String internal = entry.getKey();
                if (!matches(selector, internal)) continue;
                total++;
                String result = resultDigests.get(internal);
                if (result != null && !result.equals(entry.getValue())) {
                    changed++;
                } else {
                    untouched.add(internal);
                }
            }
        }
        if (total == 0) {
            violations.add("the coverage selectors matched no input class");
            return violations;
        }
        int percent = (int) ((changed * 100L) / total);
        if (percent < cfg.minCoveragePercent) {
            violations.add("coverage is " + percent + "% (" + changed + "/" + total
                    + "), the floor is " + cfg.minCoveragePercent + "%");
            for (String name : untouched) {
                violations.add("  unchanged: " + name);
            }
        }
        return violations;
    }

    /** A selector matches a class when it equals it or is a prefix of it. */
    private static boolean matches(String selector, String internalName) {
        if (selector == null || internalName == null) return false;
        if (internalName.equals(selector)) return true;
        return internalName.startsWith(selector.endsWith("/")
                ? selector : selector + "/");
    }

    /** A digest of the bytecode of every method of a class. */
    public static Map<String, String> digestClasses(Workspace workspace) {
        Map<String, String> digests = new LinkedHashMap<>();
        for (ClassNode cn : workspace.classes.values()) {
            if (cn == null || cn.name == null) continue;
            digests.put(cn.name, digestClass(cn));
        }
        return digests;
    }

    private static String digestClass(ClassNode cn) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (MethodNode mn : cn.methods) {
                digest.update(mn.name.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                digest.update(mn.desc.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                if (mn.instructions == null) continue;
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    digest.update((byte) insn.getType());
                    digest.update((byte) insn.getOpcode());
                    if (insn instanceof org.objectweb.asm.tree.MethodInsnNode call) {
                        digest.update(call.owner.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                        digest.update(call.name.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                        digest.update(call.desc.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    } else if (insn instanceof org.objectweb.asm.tree.FieldInsnNode field) {
                        digest.update(field.owner.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                        digest.update(field.name.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                        digest.update(field.desc.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    } else if (insn instanceof org.objectweb.asm.tree.LdcInsnNode ldc) {
                        digest.update(String.valueOf(ldc.cst)
                                .getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    }
                }
            }
            byte[] hash = digest.digest();
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(Character.forDigit((b >> 4) & 0xf, 16));
                sb.append(Character.forDigit(b & 0xf, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            return cn.name;
        }
    }

    /** An empty digest map. */
    public static Map<String, String> emptyDigests() {
        return new HashMap<>();
    }
}
