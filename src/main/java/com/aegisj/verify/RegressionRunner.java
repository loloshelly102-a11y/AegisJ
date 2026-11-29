package com.aegisj.verify;

import com.aegisj.core.Config;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Post-obfuscation behavioural check.
 *
 * <p>With no external regression commands configured, every class in the output JAR is parsed
 * with the ASM tree API (structural integrity) and the presence of the injected
 * {@code com/aegisj/rt/**} runtime is verified. Otherwise each configured command is executed
 * with {@code {jar}} replaced by the output path; all must exit with code 0.</p>
 */
public final class RegressionRunner {

    private static final String RT_PREFIX = "com/aegisj/rt/";

    private RegressionRunner() {
    }

    /** Run the configured regression commands, or the built-in smoke test when there are none. */
    public static boolean run(Config config, Path jar) {
        if (config.verify.regressionCommands != null && !config.verify.regressionCommands.isEmpty()) {
            return runCommands(config, jar);
        }
        return smokeTest(jar);
    }

    private static boolean runCommands(Config config, Path jar) {
        boolean allOk = true;
        for (String template : config.verify.regressionCommands) {
            String command = template.replace("{jar}", jar.toString());
            List<String> parts = tokenize(command);
            if (parts.isEmpty()) {
                allOk = false;
                continue;
            }
            try {
                ProcessBuilder builder = new ProcessBuilder(parts).inheritIO();
                int exit = builder.start().waitFor();
                if (exit != 0) {
                    if (config.verbose) {
                        System.err.printf("[aegisj] regression command failed (exit %d): %s%n", exit, command);
                    }
                    allOk = false;
                }
            } catch (Exception e) {
                if (config.verbose) {
                    System.err.printf("[aegisj] regression command error: %s -> %s%n", command, e.getMessage());
                }
                allOk = false;
            }
        }
        return allOk;
    }

    private static boolean smokeTest(Path jar) {
        boolean runtimePresent = false;
        try (JarFile jarFile = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = jarFile.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = jarFile.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                if (!isClassFile(bytes)) continue;
                ClassNode node = new ClassNode();
                new ClassReader(bytes).accept(node, 0);
                if (node.name.startsWith(RT_PREFIX) || isRuntimeCapability(node)) runtimePresent = true;
            }
        } catch (Exception e) {
            System.err.println("[aegisj] regression smoke test failed: " + e.getMessage());
            return false;
        }
        if (!runtimePresent && System.getProperty("aegisj.regression.strictRt", "true")
                .equalsIgnoreCase("true")) {
            System.err.println("[aegisj] regression smoke test: no " + RT_PREFIX + "** classes in " + jar);
            return false;
        }
        return true;
    }

    /**
     * True when the class carries one of the runtime capabilities.
     *
     * <p>Two independent signals are used, because the structure-hiding pass renames every
     * runtime class to a neutral name:</p>
     * <ul>
     *   <li>the historic signal: the simple name is exactly {@code AegisRuntime} or
     *       {@code AegisClassLoader} - a class whose name merely <em>starts</em> with one of
     *       them is a decoy and does not count;</li>
     *   <li>the shape signal: the decoder entry point <em>and</em> the JVM attestation
     *       helper are both present. A single method is not enough: the bait generator
     *       emits classes that look like the runtime.</li>
     * </ul>
     */
    private static boolean isRuntimeCapability(ClassNode node) {
        int slash = node.name.lastIndexOf('/');
        String simpleName = node.name.substring(slash + 1);
        if ("AegisRuntime".equals(simpleName) || "AegisClassLoader".equals(simpleName)) {
            return true;
        }
        // The string-decoder facade plus the JVM attestation helper: only the real
        // runtime carries both.
        boolean decoder = hasMethod(node, "sc",
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
        boolean attestation = hasMethod(node, "realJvm", "()Z");
        if (decoder && attestation) return true;
        // The payload decryptor of the custom class loader.
        return hasMethod(node, "decryptToken", "([BLjava/lang/String;Ljava/lang/String;)[B")
                || hasMethod(node, "decryptToken",
                "(Ljava/lang/String;JLjava/lang/String;)[B");
    }

    private static boolean hasMethod(ClassNode node, String name, String descriptor) {
        for (var method : node.methods) {
            if (name.equals(method.name) && descriptor.equals(method.desc)) return true;
        }
        return false;
    }

    private static boolean isClassFile(byte[] bytes) {
        return bytes.length >= 4
                && (bytes[0] & 0xff) == 0xca
                && (bytes[1] & 0xff) == 0xfe
                && (bytes[2] & 0xff) == 0xba
                && (bytes[3] & 0xff) == 0xbe;
    }

    /** Minimal shell-like tokenization that honours single and double quotes. */
    private static List<String> tokenize(String command) {
        List<String> out = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        char quote = 0;
        boolean started = false;
        for (int i = 0; i < command.length(); i++) {
            char c = command.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                } else {
                    current.append(c);
                }
            } else if (c == '"' || c == '\'') {
                quote = c;
                started = true;
            } else if (Character.isWhitespace(c)) {
                if (started) {
                    out.add(current.toString());
                    current.setLength(0);
                    started = false;
                }
            } else {
                current.append(c);
                started = true;
            }
        }
        if (started) out.add(current.toString());
        return out;
    }
}
