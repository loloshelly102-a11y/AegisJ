package com.aegisj.j2c;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;

/**
 * Loads the embedded J2C library and registers the translated native methods.
 *
 * <p>This class is intentionally fixed-name and is excluded from the structure remapper:
 * the JNI symbol {@code Java_com_aegisj_j2c_J2cLoader_register} and the embedded resource
 * path are part of the native contract. The artifact is non-portable by design; only the
 * library for the build platform is embedded.</p>
 *
 * <p>The library is extracted into a private temporary directory and its SHA-256 is checked
 * against the companion resource before {@code System.load}. A truncated or replaced
 * extraction fails closed.</p>
 */
public final class J2cLoader {

    private static boolean loaded;

    private J2cLoader() {
    }

    /** Called from a nativized class initializer with that class and its table index. */
    public static synchronized void ensure(Class<?> target, int table) {
        if (!loaded) {
            Path directory = null;
            try {
                String name = libraryName();
                String expected = readText("/j2c/" + name + ".sha256");
                if (expected == null || expected.isBlank()) {
                    throw new IllegalStateException("missing J2C library digest");
                }
                Path temp = Files.createTempDirectory("aegisj-j2c-");
                directory = temp;
                try {
                    Files.setPosixFilePermissions(temp,
                            PosixFilePermissions.fromString("rwx------"));
                } catch (UnsupportedOperationException ignored) {
                    // Windows: the per-user temp ACL is the available boundary.
                }
                Path file = temp.resolve(name);
                try (InputStream in = J2cLoader.class.getResourceAsStream("/j2c/" + name)) {
                    if (in == null) throw new IllegalStateException("missing J2C library " + name);
                    Files.copy(in, file, StandardCopyOption.REPLACE_EXISTING);
                }
                String actual = sha256(file);
                if (!expected.trim().equalsIgnoreCase(actual)) {
                    Files.deleteIfExists(file);
                    throw new IllegalStateException("J2C library digest mismatch");
                }
                file.toFile().deleteOnExit();
                directory.toFile().deleteOnExit();
                System.load(file.toAbsolutePath().toString());
                loaded = true;
            } catch (Throwable failure) {
                if (directory != null) {
                    try {
                        Files.deleteIfExists(directory);
                    } catch (Throwable ignored) {
                        // the JVM may still hold the directory
                    }
                }
                throw new ExceptionInInitializerError(failure);
            }
        }
        register(target, table);
    }

    private static String readText(String path) throws Exception {
        try (InputStream in = J2cLoader.class.getResourceAsStream(path)) {
            if (in == null) return null;
            return new String(in.readAllBytes(), java.nio.charset.StandardCharsets.US_ASCII);
        }
    }

    private static String sha256(Path file) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file));
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static String libraryName() {
        String os = System.getProperty("os.name", "").toLowerCase();
        return os.contains("win") ? "aegisj-j2c.dll" : "libaegisj-j2c.so";
    }

    private static native void register(Class<?> target, int table);
}
