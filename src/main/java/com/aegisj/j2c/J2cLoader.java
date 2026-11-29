package com.aegisj.j2c;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/**
 * Loads the embedded J2C library and registers the translated native methods.
 *
 * <p>This class is intentionally fixed-name and is excluded from the structure remapper:
 * the JNI symbol {@code Java_com_aegisj_j2c_J2cLoader_register} and the embedded resource
 * path are part of the native contract. The artifact is non-portable by design; only the
 * library for the build platform is embedded.</p>
 */
public final class J2cLoader {

    private static boolean loaded;

    private J2cLoader() {
    }

    /** Called from a nativized class initializer with that class and its table index. */
    public static synchronized void ensure(Class<?> target, int table) {
        if (!loaded) {
            try {
                String name = libraryName();
                try (InputStream in = J2cLoader.class.getResourceAsStream("/j2c/" + name)) {
                    if (in == null) throw new IllegalStateException("missing J2C library " + name);
                    Path file = Files.createTempFile("aegisj-j2c-", suffix(name));
                    Files.copy(in, file, StandardCopyOption.REPLACE_EXISTING);
                    file.toFile().deleteOnExit();
                    System.load(file.toAbsolutePath().toString());
                }
                loaded = true;
            } catch (Throwable failure) {
                throw new ExceptionInInitializerError(failure);
            }
        }
        register(target, table);
    }

    private static String libraryName() {
        String os = System.getProperty("os.name", "").toLowerCase();
        return os.contains("win") ? "aegisj-j2c.dll" : "libaegisj-j2c.so";
    }

    private static String suffix(String name) {
        int dot = name.lastIndexOf('.');
        return dot < 0 ? ".bin" : name.substring(dot);
    }

    private static native void register(Class<?> target, int table);
}
