package com.aegisj.nativebridge;

import java.io.File;
import java.nio.file.Path;

/**
 * Native root of trust facade (ITEM A).
 *
 * <p>Loads {@code aegisj.dll} / {@code libaegisj.so} from a configurable path via
 * {@link System#load(String)} and delegates ChaCha20 key mixing to the JNI implementation.
 * When the library cannot be loaded, every method transparently falls back to the
 * bit-identical {@link ChaCha20} implementation; {@link #backend()} reports which path is
 * live. Nothing environment-dependent (pid, debugger state, load success) is fed into a
 * key root, so build-time and injected-runtime derivation stay consistent.</p>
 */
public final class NativeRoot {
    private static volatile boolean loaded;
    private static volatile String backend = "JAVA_FALLBACK";
    private static volatile String loadError = null;
    private static volatile String configuredDir = null;
    private static volatile String configuredName = null;

    static {
        load();
    }

    private NativeRoot() {
    }

    /** Library name and directory may be configured before the first successful load. */
    public static synchronized void configure(String libraryDir, String libraryName) {
        configuredDir = libraryDir;
        configuredName = libraryName;
        if (!loaded) load();
    }

    /** True when the JNI library is loaded and usable. */
    public static boolean isAvailable() {
        return loaded;
    }

    /** Either {@code NATIVE} or {@code JAVA_FALLBACK}. */
    public static String backend() {
        return backend;
    }

    /** First load failure, or null when the library was loaded. */
    public static String loadError() {
        return loadError;
    }

    /**
     * Number of times the JNI core performed a mix; always 0 on the Java fallback.
     * Lets a test prove which path a call actually took.
     */
    public static long nativeMixCount() {
        if (loaded) {
            try {
                return nativeMixCountNative();
            } catch (Throwable ignored) {
                // fall through
            }
        }
        return 0L;
    }

    /** Diagnostic platform tag from the native library, or {@code JAVA}. */
    public static String platformTag() {
        if (loaded) {
            try {
                String tag = platformTagNative();
                if (tag != null) return tag;
            } catch (Throwable ignored) {
                // fall through
            }
        }
        return "JAVA";
    }

    /** Diagnostic PID/platform string; never used for key derivation. */
    public static String audit() {
        if (loaded) {
            try {
                String s = nativeAuditNative();
                if (s != null) return s;
            } catch (Throwable ignored) {
                // fall through
            }
        }
        return "JAVA audit (no native library)";
    }

    /**
     * ChaCha20 stream (counter starts at 0). Uses the JNI core when available, otherwise
     * {@link ChaCha20#chachaMix(byte[], byte[], byte[])}. Both produce identical bytes.
     */
    public static byte[] chachaMix(byte[] key, byte[] nonce, byte[] input) {
        if (loaded) {
            try {
                byte[] out = chachaMixNative(key, nonce, input);
                if (out != null) return out;
            } catch (Throwable ignored) {
                // degrade to the exact Java implementation
            }
        }
        return ChaCha20.chachaMix(key, nonce, input);
    }

    /** One 64-byte keystream block with an explicit counter. */
    public static byte[] chachaBlock(byte[] key, int counter, byte[] nonce) {
        if (loaded) {
            try {
                byte[] out = chachaBlockNative(key, counter, nonce);
                if (out != null) return out;
            } catch (Throwable ignored) {
                // degrade to the exact Java implementation
            }
        }
        return ChaCha20.chachaBlock(key, counter, nonce);
    }

    // --- loading -----------------------------------------------------------

    private static synchronized void load() {
        // Test hook: force the pure-Java backend even when a DLL is on disk. Used by the
        // ITEM-A report to prove both paths in a single command line.
        if (Boolean.getBoolean("aegisj.native.disabled")) {
            loaded = false;
            backend = "JAVA_FALLBACK";
            loadError = "disabled by -Daegisj.native.disabled=true";
            return;
        }
        String name = firstNonBlank(
                System.getProperty("aegisj.native.library"),
                configuredName, "aegisj");
        String explicit = System.getProperty("aegisj.native.path");
        String dir = firstNonBlank(System.getProperty("aegisj.native.dir"), configuredDir);

        StringBuilder errors = new StringBuilder();
        for (String candidate : candidates(name, explicit, dir)) {
            try {
                File file = new File(candidate);
                if (!file.isFile()) {
                    append(errors, "missing " + candidate);
                    continue;
                }
                System.load(file.getAbsolutePath());
                loaded = true;
                backend = "NATIVE";
                loadError = null;
                return;
            } catch (Throwable t) {
                append(errors, candidate + " -> " + t.getClass().getSimpleName()
                        + ": " + t.getMessage());
            }
        }
        // Last resort: conventional java.library.path lookup.
        try {
            System.loadLibrary(name);
            loaded = true;
            backend = "NATIVE";
            loadError = null;
            return;
        } catch (Throwable t) {
            append(errors, "loadLibrary(" + name + ") -> " + t.getClass().getSimpleName()
                    + ": " + t.getMessage());
        }
        loaded = false;
        backend = "JAVA_FALLBACK";
        loadError = errors.toString();
    }

    private static String[] candidates(String name, String explicit, String dir) {
        String file = mapFileName(name);
        java.util.List<String> out = new java.util.ArrayList<>();
        if (explicit != null && !explicit.isBlank()) out.add(explicit);
        if (dir != null && !dir.isBlank()) out.add(new File(dir, file).getPath());
        out.add(new File("native", file).getPath());
        out.add(new File("build" + File.separator + "classes" + File.separator + "native", file).getPath());
        // Classpath-relative discovery: NativeRoot.class lives in build/classes (or a
        // JAR), so the project root is two levels up when the class file is on disk.
        try {
            Path location = Path.of(NativeRoot.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI());
            if (java.nio.file.Files.isDirectory(location)) {
                out.add(location.resolve("native").resolve(file).toString());
                out.add(location.getParent().resolve("native").resolve(file).toString());
                out.add(location.getParent().getParent()
                        .resolve("native").resolve(file).toString());
            }
        } catch (Throwable ignored) {
            // no CodeSource / not a file URI: the earlier candidates still apply
        }
        return out.toArray(new String[0]);
    }

    private static String mapFileName(String name) {
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        if (lower.endsWith(".dll") || lower.endsWith(".so") || lower.endsWith(".dylib")) {
            return name;
        }
        String os = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT);
        if (os.contains("win")) return name + ".dll";
        if (os.contains("mac") || os.contains("darwin")) return "lib" + name + ".dylib";
        return "lib" + name + ".so";
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) if (v != null && !v.isBlank()) return v;
        return null;
    }

    private static void append(StringBuilder sb, String text) {
        if (sb.length() > 0) sb.append("; ");
        sb.append(text);
    }

    // --- JNI declarations ---------------------------------------------------

    private static native byte[] chachaMixNative(byte[] key, byte[] nonce, byte[] input);
    private static native byte[] chachaBlockNative(byte[] key, int counter, byte[] nonce);
    private static native String platformTagNative();
    private static native String nativeAuditNative();
    private static native long nativeMixCountNative();

    // --- self-test ----------------------------------------------------------

    /** RFC 8439 section 2.3.2 keystream for key 00..1f, nonce 000000090000004a00000000, counter 1. */
    private static final String RFC_VECTOR_HEX =
            "10f1e7e4d13b5915500fdd1fa32071c4"
          + "c7d1f4c733c068030422aa9ac3d46c4e"
          + "d2826446079faa0914c2d705d98b02a2"
          + "b5129cd1de164eb9cbd083e8a2503c4e";

    public static void main(String[] args) {
        int failures = 0;
        System.out.println("backend=" + backend());
        System.out.println("isAvailable=" + isAvailable());
        System.out.println("platformTag=" + platformTag());
        System.out.println("audit=" + audit());
        System.out.println("loadError=" + loadError());

        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte) i;
        byte[] nonce = {0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0};

        // Independent RFC 8439 test vector (both backends must match it exactly).
        byte[] blockJava = ChaCha20.chachaBlock(key, 1, nonce);
        byte[] blockNative = chachaBlock(key, 1, nonce);
        String javaHex = hex(blockJava);
        String nativeHex = hex(blockNative);
        System.out.println("rfc8439.expected=" + RFC_VECTOR_HEX);
        System.out.println("rfc8439.java     =" + javaHex);
        System.out.println("rfc8439.active   =" + nativeHex);
        boolean rfcOk = RFC_VECTOR_HEX.equals(javaHex) && RFC_VECTOR_HEX.equals(nativeHex);
        System.out.println("rfc8439.vector   =" + (rfcOk ? "PASS" : "FAIL"));
        if (!rfcOk) failures++;

        // Active backend vs pure Java, over multiple lengths (block boundaries).
        int[] lengths = {0, 1, 31, 32, 63, 64, 65, 96, 1000};
        for (int len : lengths) {
            byte[] input = new byte[len];
            for (int i = 0; i < len; i++) input[i] = (byte) (i * 7 + 3);
            byte[] expected = ChaCha20.chachaMix(key, nonce, input);
            byte[] actual = chachaMix(key, nonce, input);
            boolean match = java.util.Arrays.equals(expected, actual);
            System.out.printf("mix.len=%-4d match=%s sha256-ish=%s%n",
                    len, match ? "PASS" : "FAIL", hex(java.util.Arrays.copyOf(expected, Math.min(16, len))));
            if (!match) failures++;
        }

        System.out.println("nativeMixCount=" + nativeMixCount());
        System.out.println("SELFTEST=" + (failures == 0 ? "PASS" : "FAIL"));
        if (failures != 0) System.exit(1);
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xFF));
        return sb.toString();
    }
}
