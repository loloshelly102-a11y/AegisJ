package com.aegisj;

import com.aegisj.rt.AegisClassLoader;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Proof for the caller gate on the payload API (round-3 correction C2).
 *
 * <p>Round 3 decrypted every payload class with a driver that called
 * {@code AegisClassLoader.decryptToken} directly — the method was public and checked nothing
 * but the deployment secret. The gate now accepts only a caller from the protector's runtime
 * package or the build tool; a foreign caller receives {@code IllegalStateException}.</p>
 *
 * <p>The test is deliberately in {@code com.aegisj} (the build tool's namespace, which the
 * gate must keep working) and compiles a {@code foreign.Caller} for the rejection path.</p>
 */
public final class LoaderApiGateTest {

    private static int checks;
    private static int failures;

    private static final String FOREIGN_SOURCE = """
            package foreign;

            public final class Caller {
                public static String call() {
                    return com.aegisj.rt.AegisClassLoader.payloadResourceName("x/Y");
                }
            }
            """;

    private LoaderApiGateTest() {
    }

    public static void main(String[] args) throws Exception {
        // The build tool's own namespace must keep working.
        String name = AegisClassLoader.payloadResourceName("x/Y");
        check("the build tool can still resolve a payload name",
                name != null && !name.isEmpty() && name.endsWith(".class"), "name=" + name);

        Path work = Files.createTempDirectory("aegisj-gate-");
        Path source = work.resolve("foreign/Caller.java");
        Files.createDirectories(source.getParent());
        Files.writeString(source, FOREIGN_SOURCE, StandardCharsets.UTF_8);
        Path classes = Files.createDirectories(work.resolve("classes"));
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("A JDK is required");
        int compiled = compiler.run(null, null, null,
                "-cp", System.getProperty("java.class.path"),
                "-d", classes.toString(), source.toString());
        check("the foreign caller compiles", compiled == 0);

        URL[] urls = {classes.toUri().toURL()};
        try (URLClassLoader loader = new URLClassLoader(urls,
                LoaderApiGateTest.class.getClassLoader())) {
            Class<?> caller = Class.forName("foreign.Caller", true, loader);
            Method call = caller.getMethod("call");
            Throwable failure = null;
            try {
                call.invoke(null);
            } catch (InvocationTargetException e) {
                failure = e.getCause();
            }
            check("a foreign caller is rejected", failure instanceof IllegalStateException,
                    "failure=" + (failure == null ? "none" : failure.toString()));
            check("the rejection does not disclose the reason",
                    failure instanceof IllegalStateException
                            && "reserved".equals(failure.getMessage()),
                    "message=" + (failure == null ? "none" : failure.getMessage()));
        }

        summary();
    }

    private static void check(String what, boolean ok, String detail) {
        checks++;
        if (ok) {
            System.out.println("[PASS] " + what);
        } else {
            failures++;
            System.out.println("[FAIL] " + what + (detail == null || detail.isEmpty()
                    ? "" : " -- " + detail));
        }
    }

    private static void check(String what, boolean ok) {
        check(what, ok, "");
    }

    private static void summary() {
        System.out.println("[gate] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[gate] FAIL");
            System.exit(1);
        }
        System.out.println("[gate] PASS");
    }
}
