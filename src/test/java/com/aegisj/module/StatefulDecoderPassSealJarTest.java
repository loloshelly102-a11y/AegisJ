package com.aegisj.module;

import com.aegisj.core.AegisException;
import com.aegisj.rt.StatefulDecoder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.zip.ZipEntry;

/** Plain-Java regressions for sealJar's post-write verification failure paths. */
public final class StatefulDecoderPassSealJarTest {

    private static int checks;
    private static int failures;

    private StatefulDecoderPassSealJarTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-item-i-seal-");
        System.out.println("[item-i-seal] work = " + work.toAbsolutePath());
        testPostWriteMismatch(work);
        testPostWriteIoFailure(work);
        System.out.printf("%n[item-i-seal] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private static void testPostWriteMismatch(Path work) throws Exception {
        Path target = work.resolve("mismatch.jar");
        writeJar(target);
        byte[] previous = Files.readAllBytes(target);
        AtomicInteger computations = new AtomicInteger();

        try {
            StatefulDecoderPass.sealJar(target, candidate -> {
                if (computations.incrementAndGet() == 2) {
                    check("candidate contains both exact artifacts before verification",
                            hasEntry(candidate, StatefulDecoder.JAR_DIGEST_RESOURCE)
                                    && hasEntry(candidate, StatefulDecoder.JAR_DIGEST_CLASS + ".class"));
                    check("target is not replaced before candidate verification",
                            Arrays.equals(previous, Files.readAllBytes(target)));
                    return "0".repeat(64);
                }
                return StatefulDecoder.computeJarDigest(candidate);
            });
            check("forced post-write mismatch is rejected", false);
        } catch (AegisException expected) {
            check("forced post-write mismatch is rejected",
                    expected.getMessage().contains("digest mismatch"));
        }

        check("mismatch path computes source and candidate digests", computations.get() == 2);
        check("mismatch preserves the previous target bytes",
                Arrays.equals(previous, Files.readAllBytes(target)));
        check("mismatch removes its temporary archive", temporaryArchiveCount(target) == 0);
    }

    private static void testPostWriteIoFailure(Path work) throws Exception {
        Path target = work.resolve("io-failure.jar");
        writeJar(target);
        byte[] previous = Files.readAllBytes(target);
        AtomicInteger computations = new AtomicInteger();

        try {
            StatefulDecoderPass.sealJar(target, candidate -> {
                if (computations.incrementAndGet() == 2) {
                    check("I/O failure happens after candidate write", hasEntry(candidate,
                            StatefulDecoder.JAR_DIGEST_CLASS + ".class"));
                    throw new IOException("forced post-write I/O failure");
                }
                return StatefulDecoder.computeJarDigest(candidate);
            });
            check("forced post-write I/O failure is rejected", false);
        } catch (AegisException expected) {
            check("forced post-write I/O failure is rejected",
                    expected.getCause() instanceof IOException
                            && expected.getMessage().contains("Cannot verify sealed JAR candidate"));
        }

        check("I/O failure path computes source and candidate digests", computations.get() == 2);
        check("I/O failure preserves the previous target bytes",
                Arrays.equals(previous, Files.readAllBytes(target)));
        check("I/O failure removes its temporary archive", temporaryArchiveCount(target) == 0);
    }

    private static void writeJar(Path jar) throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("payload.txt", "payload".getBytes(StandardCharsets.UTF_8));
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            for (var entry : entries.entrySet()) {
                JarEntry jarEntry = new JarEntry(entry.getKey());
                jarEntry.setTime(315532800000L);
                jarEntry.setMethod(ZipEntry.DEFLATED);
                out.putNextEntry(jarEntry);
                out.write(entry.getValue());
                out.closeEntry();
            }
        }
    }

    private static boolean hasEntry(Path jar, String name) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            return file.getJarEntry(name) != null;
        }
    }

    private static long temporaryArchiveCount(Path jar) throws IOException {
        String prefix = jar.getFileName().toString() + ".itemi";
        try (var files = Files.list(jar.toAbsolutePath().getParent())) {
            return files.filter(path -> {
                String name = path.getFileName().toString();
                return name.startsWith(prefix) && name.endsWith(".tmp");
            }).count();
        }
    }

    private static void check(String description, boolean passed) {
        checks++;
        if (passed) {
            System.out.println("[PASS] " + description);
        } else {
            failures++;
            System.out.println("[FAIL] " + description);
        }
    }
}
