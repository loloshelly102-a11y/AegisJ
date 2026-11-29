package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Opt-in J2C — translate selected static int methods to C, compile them with Zig, embed the
 * resulting JNI library, and bind the methods with {@code RegisterNatives}.
 *
 * <p>First slice only. The supported opcode set is deliberately small and every unsupported
 * instruction fails the build at selection time. There is no silent fallback: a method that
 * is selected but cannot be translated is an error, not a Java method left behind. The
 * artifact is a JAR plus one native library for the build platform, so this is non-portable
 * by design and never enabled by a profile.</p>
 */
public final class J2cPass implements Pass {

    public static final String ID = "J2C-native";
    private static final String LOADER = "com/aegisj/j2c/J2cLoader";
    private static final String LOADER_RESOURCE = "/com/aegisj/j2c/J2cLoader.class";
    private static final String ENSURE_DESC = "(Ljava/lang/Class;I)V";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "J2C native translation (opt-in, int subset)";
    }

    @Override
    public boolean enabled(Config config) {
        return config.j2c.enabled;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        if (ctx.config.j2c.methods.isEmpty()) {
            throw new AegisException("j2c.enabled requires j2c.methods");
        }
        ensureLoader(ctx);
        List<Selected> all = new ArrayList<>();
        Map<String, Integer> targets = new LinkedHashMap<>();
        int function = 0;
        for (String spec : ctx.config.j2c.methods) {
            String[] parts = split(spec);
            String originalOwner = parts[0];
            String owner = ctx.resolveClassName(originalOwner);
            ClassNode cn = ctx.workspace.classes.get(owner);
            if (cn == null) throw new AegisException("j2c: no class " + originalOwner);
            String methodName = parts[1];
            String mappedName = ctx.methodMapping.get(originalOwner + "#" + methodName);
            if (mappedName == null) {
                String prefix = originalOwner + "#" + methodName + "#";
                for (Map.Entry<String, String> entry : ctx.methodMapping.entrySet()) {
                    if (entry.getKey().startsWith(prefix)) {
                        mappedName = entry.getValue();
                        break;
                    }
                }
            }
            if (mappedName != null) methodName = mappedName;
            MethodNode mn = find(cn, methodName);
            if (mn == null) throw new AegisException("j2c: no method " + spec);
            Selected selected = new Selected(cn, mn, function++);
            all.add(selected);
            targets.put(cn.name + "#" + mn.name + mn.desc, selected.function);
        }
        for (Selected selected : all) {
            validate(selected.method, selected.owner.name + "#" + selected.method.name, targets);
        }
        Map<String, List<Selected>> byOwner = new LinkedHashMap<>();
        for (Selected selected : all) {
            byOwner.computeIfAbsent(selected.owner.name, k -> new ArrayList<>()).add(selected);
        }

        StringBuilder c = new StringBuilder(4096);
        c.append("#include <jni.h>\n#include <stdint.h>\n\n");
        for (Selected selected : all) {
            c.append(prototype(selected.method, selected.function));
        }
        c.append('\n');
        int table = 0;
        List<String> tables = new ArrayList<>();
        for (Map.Entry<String, List<Selected>> entry : byOwner.entrySet()) {
            ClassNode cn = entry.getValue().get(0).owner;
            List<Selected> methods = entry.getValue();
            for (Selected selected : methods) {
                c.append(emitFunction(selected.method, selected.function, targets));
            }
            String tableName = "t" + table;
            c.append("static JNINativeMethod ").append(tableName).append("[] = {\n");
            for (Selected selected : methods) {
                c.append("  {\"").append(selected.method.name).append("\", \"")
                        .append(selected.method.desc).append("\", (void*)j2c_")
                        .append(selected.function).append("},\n");
            }
            c.append("};\n");
            tables.add(tableName + ":" + methods.size());
            table++;
        }
        c.append("JNIEXPORT void JNICALL Java_com_aegisj_j2c_J2cLoader_register"
                + "(JNIEnv *env, jclass cls, jclass target, jint table) {\n");
        c.append("  switch (table) {\n");
        for (int i = 0; i < tables.size(); i++) {
            String[] parts = tables.get(i).split(":");
            c.append("    case ").append(i).append(": (*env)->RegisterNatives(env, target, ")
                    .append(parts[0]).append(", ").append(parts[1]).append("); break;\n");
        }
        c.append("    default: break;\n  }\n}\n");

        Path library = compile(c.toString());
        String libName = System.getProperty("os.name", "").toLowerCase().contains("win")
                ? "aegisj-j2c.dll" : "libaegisj-j2c.so";
        try {
            byte[] libraryBytes = Files.readAllBytes(library);
            ctx.workspace.resources.put("j2c/" + libName, libraryBytes);
            ctx.workspace.resources.put("j2c/" + libName + ".sha256",
                    (sha256(libraryBytes) + "\n").getBytes(StandardCharsets.US_ASCII));
        } catch (IOException e) {
            throw new AegisException("j2c: cannot read compiled library", e);
        }

        int tableIndex = 0;
        for (Map.Entry<String, List<Selected>> entry : byOwner.entrySet()) {
            ClassNode cn = entry.getValue().get(0).owner;
            for (Selected selected : entry.getValue()) {
                nativize(selected.method);
            }
            injectLoaderCall(cn, tableIndex++);
            ctx.metrics.increment("j2c.methods", entry.getValue().size());
        }
        ctx.metrics.increment("j2c.classes", byOwner.size());
    }

    private static String[] split(String spec) throws AegisException {
        String normalized = spec.trim().replace('.', '/');
        int hash = normalized.indexOf('#');
        if (hash < 0) hash = normalized.lastIndexOf('/');
        if (hash <= 0 || hash + 1 >= normalized.length()) {
            throw new AegisException("j2c: expected owner#method, got " + spec);
        }
        return new String[]{normalized.substring(0, hash), normalized.substring(hash + 1)};
    }

    private static MethodNode find(ClassNode cn, String name) {
        for (MethodNode mn : cn.methods) {
            if (name.equals(mn.name)) return mn;
        }
        return null;
    }

    private static void validate(MethodNode mn, String spec, Map<String, Integer> targets)
            throws AegisException {
        if ((mn.access & Opcodes.ACC_STATIC) == 0
                || (mn.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) != 0) {
            throw new AegisException("j2c: " + spec + " must be a non-native static method");
        }
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) {
            throw new AegisException("j2c: " + spec + " has exception handlers");
        }
        Type result = Type.getReturnType(mn.desc);
        if (result.getSort() != Type.INT) {
            throw new AegisException("j2c: " + spec + " must return int");
        }
        for (Type arg : Type.getArgumentTypes(mn.desc)) {
            if (arg.getSort() != Type.INT) {
                throw new AegisException("j2c: " + spec + " has a non-int parameter");
            }
        }
        if (mn.maxStack > 256 || mn.maxLocals > 256) {
            throw new AegisException("j2c: " + spec + " exceeds the first-slice frame limit");
        }
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            if (insn instanceof LabelNode || insn instanceof org.objectweb.asm.tree.LineNumberNode
                    || insn instanceof org.objectweb.asm.tree.FrameNode) continue;
            if (insn instanceof MethodInsnNode call) {
                if (call.getOpcode() != Opcodes.INVOKESTATIC
                        || !targets.containsKey(call.owner + "#" + call.name + call.desc)) {
                    throw new AegisException("j2c: " + spec
                            + " calls a method that is not in the J2C set: "
                            + call.owner + "#" + call.name);
                }
                continue;
            }
            if (!supported(insn)) {
                throw new AegisException("j2c: " + spec + " has unsupported opcode "
                        + insn.getOpcode());
            }
        }
    }

    private static boolean supported(AbstractInsnNode insn) {
        if (insn instanceof VarInsnNode var) {
            return var.getOpcode() == Opcodes.ILOAD || var.getOpcode() == Opcodes.ISTORE;
        }
        if (insn instanceof IincInsnNode) return true;
        if (insn instanceof IntInsnNode) {
            return insn.getOpcode() == Opcodes.BIPUSH || insn.getOpcode() == Opcodes.SIPUSH;
        }
        if (insn instanceof LdcInsnNode ldc) return ldc.cst instanceof Integer;
        if (insn instanceof JumpInsnNode) {
            int op = insn.getOpcode();
            return op >= Opcodes.IFEQ && op <= Opcodes.IF_ICMPLE || op == Opcodes.GOTO;
        }
        if (!(insn instanceof InsnNode)) return false;
        int op = insn.getOpcode();
        return (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5)
                || op == Opcodes.IADD || op == Opcodes.ISUB || op == Opcodes.IMUL
                || op == Opcodes.IDIV || op == Opcodes.IREM || op == Opcodes.INEG
                || op == Opcodes.IAND || op == Opcodes.IOR || op == Opcodes.IXOR
                || op == Opcodes.ISHL || op == Opcodes.ISHR || op == Opcodes.IUSHR
                || op == Opcodes.I2B || op == Opcodes.I2C || op == Opcodes.I2S
                || op == Opcodes.IRETURN || op == Opcodes.NOP;
    }

    private static String prototype(MethodNode mn, int index) {
        Type[] args = Type.getArgumentTypes(mn.desc);
        StringBuilder c = new StringBuilder();
        c.append("JNIEXPORT jint JNICALL j2c_").append(index)
                .append("(JNIEnv *env, jclass cls");
        for (int i = 0; i < args.length; i++) c.append(", jint a").append(i);
        c.append(");\n");
        return c.toString();
    }

    private static String emitFunction(MethodNode mn, int index,
                                       Map<String, Integer> targets) {
        Type[] args = Type.getArgumentTypes(mn.desc);
        StringBuilder c = new StringBuilder(2048);
        c.append("JNIEXPORT jint JNICALL j2c_").append(index)
                .append("(JNIEnv *env, jclass cls");
        for (int i = 0; i < args.length; i++) c.append(", jint a").append(i);
        c.append(") {\n  uint32_t l[256]; uint32_t s[256]; int sp = 0;\n");
        for (int i = 0; i < args.length; i++) c.append("  l[").append(i)
                .append("] = (uint32_t)a").append(i).append(";\n");

        Map<LabelNode, Integer> labels = new IdentityHashMap<>();
        int label = 0;
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            if (insn instanceof LabelNode labelNode) labels.put(labelNode, label++);
        }

        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            if (insn instanceof LabelNode labelNode) {
                c.append("L").append(labels.get(labelNode)).append(":;\n");
                continue;
            }
            int op = insn.getOpcode();
            if (op < 0) continue;
            switch (op) {
                case Opcodes.NOP -> { }
                case Opcodes.ICONST_M1, Opcodes.ICONST_0, Opcodes.ICONST_1, Opcodes.ICONST_2,
                        Opcodes.ICONST_3, Opcodes.ICONST_4, Opcodes.ICONST_5 ->
                        c.append("  s[sp++] = (uint32_t)(")
                                .append(op - Opcodes.ICONST_0).append(");\n");
                case Opcodes.BIPUSH, Opcodes.SIPUSH ->
                        c.append("  s[sp++] = (uint32_t)(")
                                .append(((IntInsnNode) insn).operand).append(");\n");
                case Opcodes.LDC -> c.append("  s[sp++] = (uint32_t)(")
                        .append(((LdcInsnNode) insn).cst).append(");\n");
                case Opcodes.ILOAD -> c.append("  s[sp++] = l[")
                        .append(((VarInsnNode) insn).var).append("];\n");
                case Opcodes.ISTORE -> c.append("  l[")
                        .append(((VarInsnNode) insn).var).append("] = s[--sp];\n");
                case Opcodes.IINC -> c.append("  l[").append(((IincInsnNode) insn).var)
                        .append("] = (uint32_t)((jint)l[")
                        .append(((IincInsnNode) insn).var).append("] + ")
                        .append(((IincInsnNode) insn).incr).append(");\n");
                case Opcodes.IADD, Opcodes.ISUB, Opcodes.IMUL, Opcodes.IAND,
                        Opcodes.IOR, Opcodes.IXOR -> c.append(
                        "  { uint32_t j2c_b = s[--sp], j2c_a = s[--sp]; s[sp++] = j2c_a ")
                        .append(operator(op)).append(" j2c_b; }\n");
                case Opcodes.ISHL -> c.append(
                        "  { uint32_t j2c_b = s[--sp], j2c_a = s[--sp]; "
                                + "s[sp++] = j2c_a << (j2c_b & 31u); }\n");
                case Opcodes.ISHR -> c.append(
                        "  { uint32_t j2c_b = s[--sp], j2c_a = s[--sp]; "
                                + "s[sp++] = (uint32_t)((int32_t)j2c_a >> (j2c_b & 31u)); }\n");
                case Opcodes.IUSHR -> c.append(
                        "  { uint32_t j2c_b = s[--sp], j2c_a = s[--sp]; "
                                + "s[sp++] = j2c_a >> (j2c_b & 31u); }\n");
                case Opcodes.IDIV, Opcodes.IREM -> c.append(
                        "  { jint j2c_b = (jint)s[--sp], j2c_a = (jint)s[--sp]; "
                                + "if (j2c_b == 0) { (*env)->ThrowNew(env, "
                                + "(*env)->FindClass(env, \"java/lang/ArithmeticException\"), "
                                + "\"/ by zero\"); return 0; } ")
                        .append(op == Opcodes.IDIV
                                ? "if (j2c_a == INT32_MIN && j2c_b == -1) "
                                + "s[sp++] = (uint32_t)INT32_MIN; "
                                + "else s[sp++] = (uint32_t)(j2c_a / j2c_b); }\n"
                                : "if (j2c_a == INT32_MIN && j2c_b == -1) s[sp++] = 0u; "
                                + "else s[sp++] = (uint32_t)(j2c_a % j2c_b); }\n");
                case Opcodes.INEG -> c.append("  s[sp - 1] = 0u - s[sp - 1];\n");
                case Opcodes.I2B -> c.append("  s[sp - 1] = (uint32_t)(jbyte)s[sp - 1];\n");
                case Opcodes.I2C -> c.append("  s[sp - 1] = (uint32_t)(jchar)s[sp - 1];\n");
                case Opcodes.I2S -> c.append("  s[sp - 1] = (uint32_t)(jshort)s[sp - 1];\n");
                case Opcodes.IFEQ, Opcodes.IFNE, Opcodes.IFLT, Opcodes.IFGE, Opcodes.IFGT,
                        Opcodes.IFLE -> c.append("  if ((jint)s[--sp] ").append(compare(op))
                        .append(" 0) goto L")
                        .append(labels.get(((JumpInsnNode) insn).label)).append(";\n");
                case Opcodes.IF_ICMPEQ, Opcodes.IF_ICMPNE, Opcodes.IF_ICMPLT,
                        Opcodes.IF_ICMPGE, Opcodes.IF_ICMPGT, Opcodes.IF_ICMPLE ->
                        c.append("  { jint j2c_b = (jint)s[--sp], j2c_a = (jint)s[--sp]; ")
                                .append("if (j2c_a ").append(compare(op))
                                .append(" j2c_b) goto L")
                                .append(labels.get(((JumpInsnNode) insn).label)).append("; }\n");
                case Opcodes.GOTO -> c.append("  goto L")
                        .append(labels.get(((JumpInsnNode) insn).label)).append(";\n");
                case Opcodes.INVOKESTATIC -> {
                    MethodInsnNode call = (MethodInsnNode) insn;
                    Integer target = targets.get(call.owner + "#" + call.name + call.desc);
                    if (target == null) {
                        throw new IllegalStateException("unvalidated call " + call.owner);
                    }
                    int count = Type.getArgumentTypes(call.desc).length;
                    c.append("  { jint j2c_r = j2c_").append(target).append("(env, cls");
                    for (int i = 0; i < count; i++) {
                        c.append(", (jint)s[sp - ").append(count - i).append("]");
                    }
                    c.append("); sp -= ").append(count)
                            .append("; s[sp++] = (uint32_t)j2c_r; }\n");
                }
                case Opcodes.IRETURN -> c.append("  return (jint)s[--sp];\n");
                default -> throw new IllegalStateException("unsupported opcode " + op);
            }
        }
        c.append("  return 0;\n}\n\n");
        return c.toString();
    }

    private static String operator(int opcode) {
        return switch (opcode) {
            case Opcodes.IADD -> "+";
            case Opcodes.ISUB -> "-";
            case Opcodes.IMUL -> "*";
            case Opcodes.IAND -> "&";
            case Opcodes.IOR -> "|";
            case Opcodes.IXOR -> "^";
            default -> throw new IllegalStateException("operator");
        };
    }

    private static String compare(int opcode) {
        return switch (opcode) {
            case Opcodes.IFEQ, Opcodes.IF_ICMPEQ -> "==";
            case Opcodes.IFNE, Opcodes.IF_ICMPNE -> "!=";
            case Opcodes.IFLT, Opcodes.IF_ICMPLT -> "<";
            case Opcodes.IFGE, Opcodes.IF_ICMPGE -> ">=";
            case Opcodes.IFGT, Opcodes.IF_ICMPGT -> ">";
            case Opcodes.IFLE, Opcodes.IF_ICMPLE -> "<=";
            default -> throw new IllegalStateException("compare");
        };
    }

    private static Path compile(String source) throws AegisException {
        Path dir;
        try {
            dir = Files.createTempDirectory("aegisj-j2c-");
            Path c = dir.resolve("j2c.c");
            Files.writeString(c, source, StandardCharsets.UTF_8);
            boolean windows = System.getProperty("os.name", "").toLowerCase().contains("win");
            String target = windows ? "x86_64-windows-gnu" : "x86_64-linux-gnu";
            String lib = windows ? "aegisj-j2c.dll" : "libaegisj-j2c.so";
            Path out = dir.resolve(lib);
            String jdk = System.getProperty("java.home");
            List<String> command = new ArrayList<>(List.of("zig", "cc", "-target", target,
                    "-shared", "-O2", "-s", "-fno-ident",
                    "-I" + jdk + "/include",
                    "-I" + jdk + "/include/" + (windows ? "win32" : "linux"),
                    c.toString(), "-o", out.toString()));
            if (windows) {
                // Zig's PE linker already emits a deterministic image; lld rejects the
                // GNU --no-insert-timestamp spelling.
            } else {
                command.add(command.size() - 3, "-Wl,--build-id=none");
            }
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String output = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            int exit = process.waitFor();
            if (exit != 0 || !Files.isRegularFile(out)) {
                throw new AegisException("j2c: zig failed (" + exit + "): " + output);
            }
            return out;
        } catch (IOException e) {
            throw new AegisException("j2c: cannot compile the native library", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AegisException("j2c: interrupted", e);
        }
    }

    private static String sha256(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static void nativize(MethodNode mn) {        mn.access |= Opcodes.ACC_NATIVE;
        mn.access &= ~Opcodes.ACC_ABSTRACT;
        mn.instructions = new InsnList();
        mn.tryCatchBlocks = new ArrayList<>();
        mn.localVariables = null;
        mn.maxStack = 0;
        mn.maxLocals = 0;
    }

    private static void injectLoaderCall(ClassNode cn, int table) {
        MethodNode clinit = null;
        for (MethodNode mn : cn.methods) {
            if ("<clinit>".equals(mn.name) && "()V".equals(mn.desc)) {
                clinit = mn;
                break;
            }
        }
        if (clinit == null) {
            clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
            clinit.instructions.add(new InsnNode(Opcodes.RETURN));
            cn.methods.add(clinit);
        }
        InsnList pre = new InsnList();
        pre.add(new LdcInsnNode(Type.getObjectType(cn.name)));
        pre.add(new IntInsnNode(Opcodes.BIPUSH, table));
        pre.add(new MethodInsnNode(Opcodes.INVOKESTATIC, LOADER, "ensure", ENSURE_DESC, false));
        clinit.instructions.insert(pre);
    }

    private static void ensureLoader(PassContext ctx) throws AegisException {
        if (ctx.workspace.classes.containsKey(LOADER)) return;
        try (InputStream in = J2cPass.class.getResourceAsStream(LOADER_RESOURCE)) {
            if (in == null) throw new AegisException("j2c: loader class resource missing");
            ClassNode node = new ClassNode(Opcodes.ASM9);
            new ClassReader(in).accept(node, ClassReader.EXPAND_FRAMES);
            ctx.workspace.classes.put(node.name, node);
        } catch (IOException e) {
            throw new AegisException("j2c: cannot inject the loader", e);
        }
    }

    private record Selected(ClassNode owner, MethodNode method, int function) {
    }
}
