package com.aegisj.rt;

import java.io.InputStream;
import java.lang.invoke.MethodHandles;
import java.lang.reflect.Method;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Hidden-class loader for the packager and virtualizer tiers (plan.md 3.4
 * "hidden-class/loader redesign", ITEM G).
 *
 * <p>Two distinct payload families are handled here:</p>
 * <ul>
 *   <li><b>hidden main class</b> — {@code aegisj-hidden/<name>.class} holds the AES-GCM
 *       encrypted bytes of the JAR's real entry point. It is decrypted and passed to
 *       {@link MethodHandles.Lookup#defineHiddenClass} with {@code NESTMATE}, cached, and its
 *       {@code main} is invoked reflectively.</li>
 *   <li><b>VM holder class</b> — {@code aegisj-vm/...holder.bin} holds the AES-GCM encrypted
 *       bytes of a generated holder class whose {@code data()} method returns the VM program.
 *       It is defined as a hidden class and queried through reflection, so the virtualized
 *       method carries no inline {@code byte[]} literal.</li>
 * </ul>
 *
 * <p>The lookup for the hidden main class comes from an {@code aegisj$hiddenDefine} helper
 * injected into the real main class by the packager. That full-privilege lookup defines the
 * hidden copy as a NESTMATE of the main class, with {@link AegisClassLoader} as its defining
 * loader — so private members and other application classes resolve correctly.</p>
 *
 * <p>Diagnostics: {@link #hiddenClassUsed()} and the {@code aegisj.hiddenClass} system property
 * report whether a {@code defineHiddenClass} call actually succeeded at runtime.</p>
 */
public final class AegisHiddenLoader {

    public static final String HIDDEN_NS = "aegisj-hidden/";
    public static final String VM_NS = "aegisj-vm/";
    public static final String HIDDEN_OWNER = "app-hidden";
    public static final String VM_OWNER = "vm-holder";
    /** Domain separation string for the neutral hidden-payload resource names. */
    private static final String HIDDEN_NAME_DOMAIN = "aegisj-hidden-name";

    private static final Map<String, Class<?>> HIDDEN_CLASSES = new ConcurrentHashMap<>();
    private static final Map<String, byte[]> VM_PROGRAMS = new ConcurrentHashMap<>();
    private static volatile boolean hiddenClassUsed;

    private AegisHiddenLoader() {
    }

    /** Diagnostic: true once at least one {@code defineHiddenClass} call has succeeded. */
    public static boolean hiddenClassUsed() {
        return hiddenClassUsed;
    }

    /**
     * The resource name that holds the encrypted hidden copy of a class.
     *
     * <p>Like the ordinary payload the name is content-addressed: it reveals neither the
     * package nor the simple name of the entry point, so the JAR layout does not disclose
     * the application's structure.</p>
     *
     * @param internalName the obfuscated internal class name, e.g. {@code x1y2z/AbCdEf}
     * @return the resource path inside the JAR
     */
    public static String hiddenResourceName(String internalName) {
        return HIDDEN_NS + CipherKit.neutralPayloadId(HIDDEN_NAME_DOMAIN, internalName) + ".class";
    }

    /**
     * Decrypt and define the JAR's real main class as a hidden class, then invoke its
     * {@code main}. Called reflectively from {@link AegisBootstrap} only when the manifest
     * attribute {@code AegisJ-HiddenClass} is set.
     */
    public static void invokeHiddenMain(String binaryName, String[] args,
                                        ClassLoader parent, long seed) throws Exception {
        byte[] bytes = readDecrypted(hiddenResourceName(binaryName.replace('.', '/')),
                seed, HIDDEN_OWNER);

        // IPackager injected aegisj$hiddenDefine into the real main class. Its
        // MethodHandles.lookup() is a full-privilege lookup on that class, so the hidden copy
        // is defined in the same runtime package as a NESTMATE of it and can access its
        // private members (e.g. indy-routed helpers). The defining loader is AegisClassLoader.
        AegisClassLoader loader = new AegisClassLoader(parent, seed, "app");
        Class<?> host = Class.forName(binaryName, false, loader);
        Method define = host.getDeclaredMethod("aegisj$hiddenDefine", byte[].class);
        define.setAccessible(true);
        Class<?> hidden = (Class<?>) define.invoke(null, (Object) bytes);
        HIDDEN_CLASSES.put(binaryName, hidden);
        markUsed("hidden main " + binaryName);

        Method main = hidden.getMethod("main", String[].class);
        main.invoke(null, (Object) args);
    }

    /**
     * Load a VM program through a generated hidden holder class. The resource is encrypted
     * at rest; after decryption the holder class is defined with {@code defineHiddenClass}
     * and its {@code public static byte[] data()} method is invoked reflectively.
     *
     * <p>No checked exceptions escape: the virtualized Java method must keep its original
     * descriptor, so a missing/poisoned payload yields {@code null} (which the VM treats as a
     * neutral result) rather than an uncaught exception.</p>
     */
    public static byte[] vmProgramFromHolder(String resourcePath) {
        return vmProgramFromHolder(resourcePath, AegisRuntime.seed());
    }

    public static byte[] vmProgramFromHolder(String resourcePath, long seed) {
        byte[] cached = VM_PROGRAMS.get(resourcePath);
        if (cached != null) return cached;
        try {
            byte[] holderBytes = readDecrypted(resourcePath, seed, VM_OWNER);
            // The holder is generated in package com/aegisj/rt, matching this lookup class,
            // so defineHiddenClass's same-package requirement is satisfied.
            Class<?> holder = MethodHandles.lookup().defineHiddenClass(holderBytes, true,
                    MethodHandles.Lookup.ClassOption.NESTMATE).lookupClass();
            Method data = holder.getDeclaredMethod("data");
            data.setAccessible(true);
            byte[] program = (byte[]) data.invoke(null);
            VM_PROGRAMS.put(resourcePath, program);
            markUsed("VM holder " + resourcePath);
            return program;
        } catch (Throwable t) {
            return null;
        }
    }

    /** Read a JAR resource (leading slash optional) and decrypt it with the supplied seed. */
    private static byte[] readDecrypted(String resource, long seed, String owner)
            throws Exception {
        String path = resource.startsWith("/") ? resource : "/" + resource;
        try (InputStream in = AegisHiddenLoader.class.getResourceAsStream(path)) {
            if (in == null) throw new IllegalStateException("missing AegisJ payload: " + path);
            return AegisClassLoader.decryptToken(in.readAllBytes(), seed, owner);
        }
    }

    private static void markUsed(String what) {
        hiddenClassUsed = true;
        System.setProperty("aegisj.hiddenClass", "true");
        System.out.println("[aegisj] hiddenClass=true (defineHiddenClass invoked: " + what + ")");
    }
}
