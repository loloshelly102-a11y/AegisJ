package com.aegisj.ingest;

import com.aegisj.core.AegisException;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Enumeration;
import java.util.Map;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/**
 * Ingests an input JAR into an in-memory {@link Workspace}.
 *
 * <p>Transformable classes (any {@code .class} outside {@code META-INF/}, except
 * {@code module-info.class}) are parsed into ASM {@link ClassNode}s with expanded
 * frames. Everything else — the manifest, signature files, services, and
 * multi-release payloads under {@code META-INF/versions/**} — is preserved
 * verbatim in {@link Workspace#resources} so the packager can write it back
 * byte-for-byte.</p>
 */
public final class JarIngestor {

    private JarIngestor() {
    }

    /**
     * Reads {@code input} and returns a fully populated workspace.
     *
     * @throws AegisException if the file cannot be opened, an entry cannot be read,
     *                        a class cannot be parsed, or the file cannot be hashed
     */
    public static Workspace ingest(Path input) throws AegisException {
        if (input == null) {
            throw new AegisException("Input JAR path is null");
        }

        Workspace ws = new Workspace();
        Path fileName = input.getFileName();
        ws.sourceJarName = fileName == null ? "input.jar" : fileName.toString();

        try (JarFile jar = new JarFile(input.toFile())) {
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }

                String name = entry.getName();
                byte[] bytes;
                try (InputStream in = jar.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }

                if (isTransformableClass(name)) {
                    ClassNode node = new ClassNode();
                    try {
                        new ClassReader(bytes).accept(node, ClassReader.EXPAND_FRAMES);
                    } catch (RuntimeException ex) {
                        throw new AegisException("Cannot parse class entry '" + name + "' in " + input, ex);
                    }
                    ws.classes.put(node.name, node);
                } else {
                    // Resources (including META-INF/**, module-info.class and
                    // META-INF/versions/**) are kept exactly as they appeared.
                    ws.resources.put(name, bytes);
                }
            }

            Manifest manifest = jar.getManifest();
            if (manifest != null) {
                Attributes main = manifest.getMainAttributes();
                for (Map.Entry<Object, Object> attribute : main.entrySet()) {
                    ws.manifestAttributes.put(
                            String.valueOf(attribute.getKey()),
                            String.valueOf(attribute.getValue()));
                }
            }
        } catch (IOException e) {
            throw new AegisException("Cannot read input JAR: " + input, e);
        }

        ws.inputHash = sha256(input);
        return ws;
    }

    /** True for ordinary classes only; META-INF payloads and module descriptors are resources. */
    private static boolean isTransformableClass(String entryName) {
        if (!entryName.endsWith(".class") || entryName.startsWith("META-INF/")) {
            return false;
        }
        String simpleName = entryName.substring(entryName.lastIndexOf('/') + 1);
        return !"module-info.class".equals(simpleName);
    }

    /** SHA-256 of the entire pristine input file (not of individual entries). */
    private static byte[] sha256(Path input) throws AegisException {
        try (InputStream in = Files.newInputStream(input)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
            return digest.digest();
        } catch (IOException | NoSuchAlgorithmException e) {
            throw new AegisException("Cannot hash input JAR: " + input, e);
        }
    }
}
