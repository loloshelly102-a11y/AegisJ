package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.rt.RuntimeStrings;
import com.aegisj.util.Injector;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Replaces readable injected-runtime strings with seed-keyed tokens decoded by
 * {@code RuntimeStrings.d}. Only the runtime package is touched: application literals already
 * go through {@code CConstantEncryptor}, and the J2C loader is a fixed native contract.
 *
 * <p>Paths, class names, descriptors, placeholders and already-token-shaped strings are
 * skipped so structure hiding and the runtime protocols stay consistent.</p>
 */
public final class RuntimeStringScrubPass implements Pass {

    public static final String ID = "S-runtime-strings";
    private static final String RUNTIME_STRINGS = "com/aegisj/rt/RuntimeStrings";
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_\\-+/=]{24,}");

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Runtime string scrub (seed-keyed tokens)";
    }

    @Override
    public boolean enabled(Config config) {
        return config.runtimeStringScrub;
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Injector.ensureRuntime(ctx.workspace, ctx.config.seed,
                ctx.config.cryptographicSeed(), ctx.config.constants.hideBuildSeed);
        int sites = 0;
        for (ClassNode cn : new ArrayList<>(ctx.workspace.classes.values())) {
            if (cn == null || cn.name == null) continue;
            if (!Injector.isRuntimeClass(cn.name)) continue;
            if (cn.name.startsWith("com/aegisj/j2c/")) continue;
            if (RUNTIME_STRINGS.equals(cn.name)) continue;
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null) continue;
                List<LdcInsnNode> candidates = new ArrayList<>();
                for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
                     insn = insn.getNext()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String text
                            && eligible(text)) candidates.add(ldc);
                }
                for (LdcInsnNode ldc : candidates) {
                    String token = RuntimeStrings.e((String) ldc.cst,
                            ctx.config.cryptographicSeed());
                    InsnList replace = new InsnList();
                    replace.add(new LdcInsnNode(token));
                    replace.add(new MethodInsnNode(Opcodes.INVOKESTATIC, RUNTIME_STRINGS,
                            "d", "(Ljava/lang/String;)Ljava/lang/String;", false));
                    mn.instructions.insertBefore(ldc, replace);
                    mn.instructions.remove(ldc);
                    sites++;
                }
            }
        }
        if (sites > 0) ctx.metrics.increment("runtime.stringSites", sites);
    }

    private static boolean eligible(String value) {
        if (value == null || value.length() < 4 || value.length() > 4096) return false;
        if (value.startsWith("@") || value.startsWith("(") || value.startsWith("[")
                || value.startsWith("L") || value.startsWith("com.") || value.startsWith("java.")
                || value.startsWith("META-INF/") || value.startsWith("j2c/")) return false;
        if (value.indexOf('/') >= 0 || value.indexOf(';') >= 0
                || value.indexOf('\u0000') >= 0) return false;
        // Identifier-shaped strings are reflective/member names that the structure remapper
        // must still see (for example aegisj$hiddenDefine). Only prose is scrubbed.
        if (value.matches("[A-Za-z_$][A-Za-z0-9_$]*")) return false;
        // An already-encrypted selector/envelope must not be encoded a second time.
        return !TOKEN.matcher(value).matches();
    }
}
