package com.aegisj.analysis;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import soot.Scene;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Compatibility shim for running Soot 4.6.0 (ASM 9.7.1) on a JDK 25 host.
 *
 * <p>Soot's default classpath reads the running JDK's module image, whose class files
 * are major version 69. ASM 9.7.1 cannot parse those. We therefore generate tiny
 * hierarchy-only stubs for Soot's basic classes by reflecting on the JDK's public
 * type names (never on user classes). Soot resolves application calls against the
 * workspace classes and treats the remaining JDK members as phantom references,
 * which is exactly what the legacy backend already does implicitly. The stub
 * directory is deleted together with the temporary workspace class directory.</p>
 */
final class JdkStubClasspath {

    /** Types that application bytecode commonly references beyond Soot's basic set. */
    private static final String[] EXTRA_TYPES = {
            "java.lang.invoke.MethodHandle",
            "java.lang.invoke.MethodHandles$Lookup",
            "java.lang.invoke.MethodType",
            "java.lang.reflect.Method",
            "java.lang.reflect.Constructor",
            "java.lang.reflect.Field",
            "java.lang.reflect.Proxy",
            "java.lang.Iterable",
            "java.util.Map",
            "java.util.List",
            "java.util.Set",
            "java.io.PrintStream",
            "java.io.InputStream",
            "java.io.IOException"
    };

    private JdkStubClasspath() {
    }

    static Path create() throws IOException {
        Path dir = Files.createTempDirectory("aegisj-jdk-stubs-");
        Set<String> names = new LinkedHashSet<>(Scene.v().getBasicClasses());
        names.addAll(Arrays.asList(EXTRA_TYPES));
        int written = 0;
        for (String name : names) {
            if (writeStub(dir, name)) written++;
        }
        if (written == 0) throw new IOException("Could not generate any JDK stub classes");
        return dir;
    }

    private static boolean writeStub(Path dir, String binaryName) {
        try {
            Class<?> type = Class.forName(binaryName, false, ClassLoader.getPlatformClassLoader());
            String internal = binaryName.replace('.', '/');
            int access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
            if (type.isInterface()) access |= Opcodes.ACC_INTERFACE | Opcodes.ACC_ABSTRACT;
            if (type.isEnum()) access |= Opcodes.ACC_ENUM;
            Class<?> parent = type.getSuperclass();
            String superName = parent == null ? null : parent.getName().replace('.', '/');
            String[] interfaces = Arrays.stream(type.getInterfaces())
                    .map(i -> i.getName().replace('.', '/'))
                    .toArray(String[]::new);
            ClassWriter writer = new ClassWriter(0);
            writer.visit(Opcodes.V1_8, access, internal, null, superName,
                    interfaces.length == 0 ? null : interfaces);
            writer.visitEnd();
            Path file = dir.resolve(internal + ".class");
            Files.createDirectories(file.getParent());
            Files.write(file, writer.toByteArray());
            return true;
        } catch (ClassNotFoundException | LinkageError | IOException ignored) {
            // Optional JDK type; Soot will model it as phantom.
            return false;
        }
    }
}
