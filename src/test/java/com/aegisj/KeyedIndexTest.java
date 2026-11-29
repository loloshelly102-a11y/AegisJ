package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.CipherKit;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

/**
 * Proof that the archive indices are authenticated with a keyed MAC, not a public digest.
 *
 * <p>The three plain indices (byte, shape, resource) are still readable and repairable; the
 * fourth resource is an HMAC-SHA256 over their canonical bytes. Two builds with the same seed
 * and input but different deployment secrets must produce different MACs, and the MAC must
 * not equal the plain SHA-256 of the same bytes. A repaired index without the key therefore
 * still fails at startup.</p>
 */
public final class KeyedIndexTest {

    private static final String SOURCE = """
            package keyed;

            public final class Main {
                public static void main(String[] args) {
                    System.out.println("keyed-ok");
                }
            }
            """;

    private static final String SECRET_A = "keyed-index-secret-alpha-71c2";
    private static final String SECRET_B = "keyed-index-secret-bravo-93f4";

    private static int checks;
    private static int failures;

    private KeyedIndexTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-keyed-");
        Path input = fixtureJar(work);
        check("the plaintext fixture runs", "keyed-ok".equals(run(input, "keyed.Main")),
                "output=" + run(input, "keyed.Main"));

        Path first = work.resolve("first.jar");
        AegisException firstFailure = build(work, input, first, SECRET_A, "first");
        check("the first keyed build succeeds", firstFailure == null,
                firstFailure == null ? "" : describe(firstFailure));
        if (firstFailure != null) {
            summary();
            return;
        }

        Sealed firstSealed = sealed(first);
        check("the artifact carries a keyed index", firstSealed.mac != null, "");
        check("the keyed index is 64 hex characters",
                firstSealed.mac != null && firstSealed.mac.matches("[0-9a-f]{64}"),
                "mac=" + firstSealed.mac);
        check("the MAC is not the plain SHA-256 of the index bytes",
                firstSealed.mac != null && firstSealed.alt != null
                        && !firstSealed.mac.equalsIgnoreCase(sha256(firstSealed.canonical())),
                "mac=" + firstSealed.mac);

        ProcessResult withSecret = runJar(first, SECRET_A);
        check("the keyed artifact runs with its secret", withSecret.exit == 0,
                "exit=" + withSecret.exit + " output=" + withSecret.output);
        check("the keyed artifact prints the expected line",
                withSecret.output.contains("keyed-ok"), withSecret.output);

        Path second = work.resolve("second.jar");
        AegisException secondFailure = build(work, input, second, SECRET_B, "second");
        check("the second keyed build succeeds", secondFailure == null,
                secondFailure == null ? "" : describe(secondFailure));
        if (secondFailure != null) {
            summary();
            return;
        }
        Sealed secondSealed = sealed(second);
        check("the same indices under a different secret produce a different MAC",
                firstSealed.mac != null && secondSealed.mac != null
                        && !firstSealed.mac.equals(secondSealed.mac),
                "first=" + firstSealed.mac + " second=" + secondSealed.mac);

        summary();
    }

    private record Sealed(byte[] alt, byte[] shape, byte[] resource, String mac) {
        byte[] canonical() {
            return CipherKit.keyedIndexInput(alt, shape, resource);
        }
    }

    private static Sealed sealed(Path jar) throws IOException {
        byte[] alt = null;
        byte[] shape = null;
        byte[] resource = null;
        String mac = null;
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String name = entry.getName();
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                if (name.endsWith(".i1")) alt = bytes;
                else if (name.endsWith(".i2")) shape = bytes;
                else if (name.endsWith(".i3")) resource = bytes;
                else if (name.endsWith(".i4")) mac = new String(bytes, StandardCharsets.US_ASCII).trim();
            }
        }
        return new Sealed(alt, shape, resource, mac);
    }

    private static String sha256(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static AegisException build(Path work, Path input, Path output,
                                        String secret, String label) {
        Path yaml = work.resolve("config-" + label + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.FORTRESS.name() + "\n"
                    + "seed: 0x51E7C0DEAA119922\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "entryPoints:\n"
                    + "  - keyed.Main\n"
                    + "verify:\n"
                    + "  enabled: false\n", StandardCharsets.UTF_8);
        } catch (IOException e) {
            return new AegisException("cannot write the config", e);
        }
        Config cfg;
        try {
            cfg = Config.load(yaml);
        } catch (AegisException e) {
            return e;
        }
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = true;
        cfg.packager.enabled = true;
        cfg.packager.payloadSecret = true;
        cfg.integrity.keyedIndex = true;
        cfg.verify.enabled = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");

        System.setProperty(CipherKit.ENV_PROPERTY, secret);
        try {
            AegisJ.obfuscate(cfg.input, cfg.output, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        } catch (RuntimeException failure) {
            return new AegisException(String.valueOf(failure), failure);
        } finally {
            System.clearProperty(CipherKit.ENV_PROPERTY);
        }
    }

    private record ProcessResult(int exit, String output) {
    }

    private static ProcessResult runJar(Path jar, String secret) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("java",
                "-D" + CipherKit.ENV_PROPERTY + "=" + secret, "-jar", jar.toString());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        String output = new String(process.getInputStream().readAllBytes(),
                StandardCharsets.UTF_8);
        process.waitFor();
        return new ProcessResult(process.exitValue(), output.trim());
    }

    private static Path fixtureJar(Path work) throws IOException {
        Path sourceDir = Files.createDirectories(work.resolve("src/keyed"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Main.java");
        Path jar = work.resolve("keyed.jar");
        Files.writeString(source, SOURCE, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("A JDK is required");
        if (compiler.run(null, null, null, "--release", "17",
                "-d", classesDir.toString(), source.toString()) != 0) {
            throw new IllegalStateException("cannot compile the fixture");
        }
        List<Path> entries = new ArrayList<>();
        try (var stream = Files.walk(classesDir)) {
            stream.filter(p -> p.toString().endsWith(".class")).forEach(entries::add);
        }
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            for (Path entry : entries) {
                out.putNextEntry(new JarEntry(classesDir.relativize(entry).toString()
                        .replace('\\', '/')));
                out.write(Files.readAllBytes(entry));
                out.closeEntry();
            }
        }
        return jar;
    }

    private static String run(Path jar, String mainClass) {
        try {
            ProcessBuilder pb = new ProcessBuilder("java", "-cp", jar.toString(), mainClass);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String output = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return output.trim();
        } catch (Exception e) {
            return null;
        }
    }

    private static String describe(Throwable failure) {
        StringBuilder sb = new StringBuilder(failure.getClass().getName());
        sb.append(": ").append(failure.getMessage());
        Throwable cause = failure.getCause();
        int depth = 0;
        while (cause != null && depth++ < 6) {
            sb.append(" <- ").append(cause.getClass().getName())
                    .append(": ").append(cause.getMessage());
            cause = cause.getCause();
        }
        return sb.toString();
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

    private static void summary() {
        System.out.println("[keyed] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[keyed] FAIL");
            System.exit(1);
        }
        System.out.println("[keyed] PASS");
    }
}
