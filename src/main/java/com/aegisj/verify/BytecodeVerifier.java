package com.aegisj.verify;

import com.aegisj.core.AegisException;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public final class BytecodeVerifier {

    private BytecodeVerifier() {
    }

    public static Result verify(Path jar) throws AegisException {
        return verify(jar, -1);
    }

    public static Result verify(Path jar, int expectedClasses) throws AegisException {
        List<String> diagnostics = new ArrayList<>();
        int classes = 0;
        try (JarFile input = new JarFile(jar.toFile());
             URLClassLoader loader = new URLClassLoader(
                     new URL[] {jar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            var entries = input.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                byte[] bytes;
                try (var stream = input.getInputStream(entry)) {
                    bytes = stream.readAllBytes();
                }
                if (!isClass(bytes)) continue;
                classes++;
                StringWriter output = new StringWriter();
                try {
                    CheckClassAdapter.verify(new ClassReader(stripGenericSignatures(bytes)),
                            loader, false, new PrintWriter(output));
                } catch (Throwable failure) {
                    diagnostics.add(entry.getName() + ": " + failure.getClass().getSimpleName()
                            + ": " + failureMessage(failure));
                    continue;
                }
                String diagnostic = firstLine(output.toString());
                if (!diagnostic.isEmpty()) diagnostics.add(entry.getName() + ": " + diagnostic);
            }
        } catch (java.io.IOException e) {
            throw new AegisException("Cannot verify output JAR: " + jar, e);
        }

        if (classes == 0) diagnostics.add("No class files found in " + jar);
        if (expectedClasses >= 0 && classes != expectedClasses) {
            diagnostics.add("Expected " + expectedClasses + " classes, found " + classes);
        }
        return new Result(diagnostics.isEmpty(), classes, List.copyOf(diagnostics));
    }

    private static String failureMessage(Throwable failure) {
        String message = failure.getMessage();
        if (message == null || message.isBlank()) return failure.getClass().getSimpleName();
        return firstLine(message);
    }

    private static String firstLine(String report) {
        for (String line : report.strip().split("\\R")) {
            String candidate = line.strip();
            if (!candidate.isEmpty()) {
                return candidate.length() > 1000 ? candidate.substring(0, 1000) + "..." : candidate;
            }
        }
        return "";
    }

    private static boolean isClass(byte[] bytes) {
        return bytes.length >= 4
                && (bytes[0] & 0xff) == 0xca
                && (bytes[1] & 0xff) == 0xfe
                && (bytes[2] & 0xff) == 0xba
                && (bytes[3] & 0xff) == 0xbe;
    }

    /**
     * Removes the generic signature attributes of a class before it is verified.
     *
     * <p>The JVM ignores a {@code Signature} attribute completely, but
     * {@link CheckClassAdapter} parses it as a generic signature and rejects a malformed
     * one. A protection pass deliberately writes malformed signatures into its synthetic
     * decoy members, so the verifier would otherwise reject the artifact it just built.
     * The signatures carry no runtime meaning, so dropping them for the check loses
     * nothing.</p>
     *
     * <p>The rewrite only happens when the class really carries a signature, so the common
     * case costs one cheap scan.</p>
     */
    static byte[] stripGenericSignatures(byte[] bytes) {
        final boolean[] present = {false};
        try {
            new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9) {
                @Override
                public void visit(int version, int access, String name, String signature,
                                  String superName, String[] interfaces) {
                    if (signature != null) present[0] = true;
                }

                @Override
                public FieldVisitor visitField(int access, String name, String descriptor,
                                               String signature, Object value) {
                    if (signature != null) present[0] = true;
                    return null;
                }

                @Override
                public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                 String signature, String[] exceptions) {
                    if (signature != null) present[0] = true;
                    return null;
                }
            }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        } catch (Throwable ignored) {
            return bytes;
        }
        if (!present[0]) return bytes;

        try {
            ClassNode cn = new ClassNode(Opcodes.ASM9);
            new ClassReader(bytes).accept(cn, 0);
            cn.signature = null;
            for (FieldNode f : cn.fields) {
                f.signature = null;
            }
            for (MethodNode m : cn.methods) {
                m.signature = null;
            }
            ClassWriter writer = new ClassWriter(0);
            cn.accept(writer);
            return writer.toByteArray();
        } catch (Throwable ignored) {
            return bytes;
        }
    }

    public record Result(boolean ok, int classesVerified, List<String> diagnostics) {
        public Result {
            diagnostics = List.copyOf(diagnostics);
        }
    }
}
