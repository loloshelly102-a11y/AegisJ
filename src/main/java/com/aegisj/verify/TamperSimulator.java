package com.aegisj.verify;

import com.aegisj.core.Config;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * Non-destructive tamper simulation used by the verification harness.
 *
 * <p>The original JAR is never modified. Two temporary copies are produced: one with a single
 * byte flipped in a randomly chosen {@code .class} entry (simulating a patch) and one with an
 * extra dummy resource (simulating repackaging). No protected code is executed — the method
 * reports whether the configured integrity protections would be expected to detect the change.</p>
 */
public final class TamperSimulator {

    private static final String PROBE_RESOURCE = "META-INF/aegisj-tamper-probe.txt";

    private record JarEntryData(String name, byte[] bytes, boolean directory) {
    }

    private TamperSimulator() {
    }

    /**
     * @return {@code true} when integrity protections are configured (detection is expected),
     *         {@code false} when there is nothing configured that could detect tampering
     */
    public static boolean simulate(Path jar, Config config) {
        boolean protections = config.integrity.enabled && config.integrity.perClassChecksums;
        Path flipped = null;
        Path repackaged = null;
        try {
            List<JarEntryData> entries = readAll(jar);
            List<String> classNames = new ArrayList<>();
            for (JarEntryData entry : entries) {
                if (!entry.directory() && entry.name().endsWith(".class")) classNames.add(entry.name());
            }

            String flippedName = null;
            int flippedIndex = -1;
            if (!classNames.isEmpty()) {
                Random random = new Random(config.seed ^ 0x54414D504552L);
                flippedName = classNames.get(random.nextInt(classNames.size()));
                byte[] target = find(entries, flippedName).bytes();
                if (target.length > 0) {
                    flippedIndex = random.nextInt(target.length);
                    target[flippedIndex] = (byte) (target[flippedIndex] ^ 0xFF);
                }
            }

            flipped = Files.createTempFile("aegisj-tamper-", ".jar");
            writeJar(flipped, entries);

            repackaged = Files.createTempFile("aegisj-repack-", ".jar");
            List<JarEntryData> withProbe = new ArrayList<>(entries);
            withProbe.add(new JarEntryData(PROBE_RESOURCE,
                    "aegisj repackaging probe\n".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    false));
            writeJar(repackaged, withProbe);

            if (config.verbose) {
                System.out.printf("[aegisj] tamper sim: byte-flip target=%s offset=%d -> %s%n",
                        flippedName == null ? "<no class entries>" : flippedName, flippedIndex, flipped);
                System.out.printf("[aegisj] tamper sim: repackaging probe %s -> %s%n", PROBE_RESOURCE, repackaged);
                System.out.printf("[aegisj] tamper sim: integrity=%s perClassChecksums=%s -> detection %s%n",
                        config.integrity.enabled, config.integrity.perClassChecksums,
                        protections ? "EXPECTED" : "NOT CONFIGURED");
            }
        } catch (IOException e) {
            System.err.println("[aegisj] tamper simulation I/O error: " + e.getMessage());
        } finally {
            deleteQuietly(flipped);
            deleteQuietly(repackaged);
        }
        return protections;
    }

    private static List<JarEntryData> readAll(Path jar) throws IOException {
        List<JarEntryData> out = new ArrayList<>();
        try (InputStream fileIn = Files.newInputStream(jar);
             ZipInputStream zip = new ZipInputStream(fileIn)) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                byte[] bytes = zip.readAllBytes();
                out.add(new JarEntryData(entry.getName(), entry.isDirectory() ? new byte[0] : bytes,
                        entry.isDirectory()));
                zip.closeEntry();
            }
        }
        return out;
    }

    private static void writeJar(Path target, List<JarEntryData> entries) throws IOException {
        try (OutputStream fileOut = Files.newOutputStream(target);
             ZipOutputStream zip = new ZipOutputStream(fileOut)) {
            for (JarEntryData entry : entries) {
                ZipEntry out = new ZipEntry(entry.name());
                zip.putNextEntry(out);
                if (!entry.directory()) zip.write(entry.bytes());
                zip.closeEntry();
            }
        }
    }

    private static JarEntryData find(List<JarEntryData> entries, String name) {
        for (JarEntryData entry : entries) {
            if (entry.name().equals(name)) return entry;
        }
        throw new IllegalStateException("entry disappeared: " + name);
    }

    private static void deleteQuietly(Path path) {
        if (path == null) return;
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // best-effort cleanup of a temporary simulation artifact
        }
    }
}
