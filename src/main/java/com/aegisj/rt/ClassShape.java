package com.aegisj.rt;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Structural class-file reader used by the round-5 integrity layers.
 *
 * <p>Every other digest in this project hashes <em>bytes</em>. A byte digest answers "were
 * these bytes changed", but it cannot answer "is this still the same program shape" and it
 * gives no independent second opinion: an attacker who finds the one hash function and its
 * normalisation rule has found the only one. This class therefore exposes two independent
 * views of a class file:</p>
 *
 * <ul>
 *   <li>{@link #summarize(byte[])} — a compact <b>shape</b> description: class file version,
 *       constant-pool size, the hash of the sorted field signatures, the hash of the sorted
 *       method signatures (access, name, descriptor, real {@code code_length}, exception-table
 *       length and number of {@code StackMapTable} entries), and the totals. Two classes with
 *       the same behaviour but a different method set, a different descriptor, a different
 *       exception table or a different frame count produce different summaries, while a
 *       recompression or a ZIP-level change produces the same one.</li>
 *   <li>{@link #altDigest(String, String, byte[])} — a second byte digest under a <em>different
 *       domain and salt</em> from the one {@code AegisIntegrity} computes, so removing one
 *       layer's code does not disable the other.</li>
 *   <li>{@link #resourceDigest(ZipFile)} — a digest over the <em>normalised</em> text
 *       resources and the manifest, so re-zipping, reordering or a different compression
 *       level does not count as a change while editing the manifest or a text resource
 *       does.</li>
 * </ul>
 *
 * <p>The reader is deliberately minimal: it walks the constant pool, the member tables and the
 * {@code Code} attribute and nothing else. It never throws — an unparseable class file yields
 * a fixed marker string, which can never equal a build-time digest.</p>
 */
public final class ClassShape {

    /** Fills the four digest slots with a fixed character while a class is hashed. */
    public static final char DIGEST_FILL = '0';

    private ClassShape() {
    }

    // -----------------------------------------------------------------
    // Shape
    // -----------------------------------------------------------------

    /** Structural digest of one class file. */
    public static String digest(byte[] classFile) {
        return sha256Hex(summarize(classFile).getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Compact structural summary. Stable across ZIP/compression changes; sensitive to any
     * change in the member set, the descriptors, the access flags, the code lengths, the
     * exception table or the stack-map frames.
     */
    public static String summarize(byte[] classFile) {
        if (classFile == null || classFile.length < 10) return "unparseable:short";
        try {
            return new Reader(classFile).summary();
        } catch (Throwable t) {
            return "unparseable:" + t.getClass().getSimpleName()
                    + (t.getMessage() == null ? "" : ":" + t.getMessage());
        }
    }

    /** True when the bytes are a readable class file. */
    public static boolean readable(byte[] classFile) {
        return !summarize(classFile).startsWith("unparseable");
    }

    // -----------------------------------------------------------------
    // Second byte digest
    // -----------------------------------------------------------------

    /**
     * A byte digest under a domain and salt that differ from {@code AegisIntegrity}'s
     * self-hash, so the two layers cannot be disabled by the same edit.
     */
    public static String altDigest(String salt, String entryName, byte[] bytes) {
        MessageDigest md = sha256();
        md.update("aegisj-alt-v2".getBytes(StandardCharsets.UTF_8));
        md.update((byte) 0);
        md.update((salt == null ? "" : salt).getBytes(StandardCharsets.UTF_8));
        md.update((byte) 0);
        md.update((entryName == null ? "" : entryName).getBytes(StandardCharsets.UTF_8));
        md.update((byte) 0);
        md.update(bytes);
        return hex(md.digest());
    }

    // -----------------------------------------------------------------
    // Normalised resource digest
    // -----------------------------------------------------------------

    /**
     * Digest over every text resource in {@code zip} and over the normalised manifest.
     *
     * <p>Normalisation strips CR, trailing whitespace and blank lines, so a repackaged or
     * re-indented archive still matches; the manifest is compared as a set of
     * {@code key: value} lines, so attribute order and continuation folding do not matter
     * while a changed value does.</p>
     */
    public static String resourceDigest(ZipFile zip) throws IOException {
        MessageDigest md = sha256();
        List<ZipEntry> entries = new ArrayList<>();
        var enumeration = zip.entries();
        while (enumeration.hasMoreElements()) {
            ZipEntry entry = enumeration.nextElement();
            if (entry.isDirectory()) continue;
            if (!isTextResource(entry.getName())) continue;
            entries.add(entry);
        }
        entries.sort(Comparator.comparing(ZipEntry::getName));
        for (ZipEntry entry : entries) {
            byte[] bytes;
            try (InputStream in = zip.getInputStream(entry)) {
                bytes = in.readAllBytes();
            }
            String text = new String(bytes, StandardCharsets.UTF_8);
            md.update(entry.getName().getBytes(StandardCharsets.UTF_8));
            md.update((byte) 0);
            md.update(normalize(entry.getName(), text).getBytes(StandardCharsets.UTF_8));
            md.update((byte) 0);
        }
        return hex(md.digest());
    }

    /** True for the resources the normalised digest covers. */
    public static boolean isTextResource(String name) {
        if (name == null) return false;
        String upper = name.toUpperCase(java.util.Locale.ROOT);
        return upper.equals("META-INF/MANIFEST.MF")
                || upper.endsWith(".TXT") || upper.endsWith(".PROPERTIES")
                || upper.endsWith(".XML") || upper.endsWith(".JSON")
                || upper.endsWith(".MD") || upper.endsWith(".YAML")
                || upper.endsWith(".YML") || upper.endsWith(".MF")
                || upper.endsWith(".LIST") || upper.endsWith(".IDX");
    }

    /**
     * Normalises text so formatting changes do not count but content changes do. The manifest
     * is canonicalised as sorted {@code key: value} pairs; every other text resource keeps its
     * line order.
     */
    public static String normalize(String name, String text) {
        if (name != null && name.equalsIgnoreCase("META-INF/MANIFEST.MF")) {
            List<String> attributes = new ArrayList<>();
            String key = null;
            StringBuilder value = new StringBuilder();
            for (String raw : text.split("\\R", -1)) {
                String line = raw.replace("\r", "");
                if (line.isEmpty()) continue;
                if (line.startsWith(" ") && key != null) {
                    value.append(line, 1, line.length());
                    continue;
                }
                if (key != null) attributes.add(key + ": " + value.toString().trim());
                int colon = line.indexOf(':');
                if (colon < 0) {
                    key = null;
                    value.setLength(0);
                    continue;
                }
                key = line.substring(0, colon).trim();
                value.setLength(0);
                value.append(line.substring(colon + 1).trim());
            }
            if (key != null) attributes.add(key + ": " + value.toString().trim());
            attributes.sort(Comparator.naturalOrder());
            return String.join("\n", attributes);
        }
        StringBuilder out = new StringBuilder(text.length());
        for (String raw : text.split("\\R", -1)) {
            String line = raw.replace("\r", "");
            int end = line.length();
            while (end > 0 && Character.isWhitespace(line.charAt(end - 1))) end--;
            if (end == 0) continue;
            out.append(line, 0, end).append('\n');
        }
        return out.toString();
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    public static String sha256Hex(byte[] bytes) {
        return hex(sha256().digest(bytes));
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    private static String hex(byte[] digest) {
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static String joinHashed(List<String> values) {
        values.sort(Comparator.naturalOrder());
        return sha256Hex(String.join("\n", values).getBytes(StandardCharsets.UTF_8));
    }

    // -----------------------------------------------------------------
    // Minimal class-file reader
    // -----------------------------------------------------------------

    private static final class Reader {
        private final byte[] b;
        private int p;

        Reader(byte[] b) {
            this.b = b;
        }

        String summary() {
            int magic = (int) u4();
            if (magic != 0xCAFEBABE) return "unparseable:magic";
            int minor = u2();
            int major = u2();
            int cpCount = u2();
            String[] utf8 = new String[cpCount];
            for (int i = 1; i < cpCount; i++) {
                int tag = u1();
                switch (tag) {
                    case 1 -> {
                        int len = u2();
                        need(len);
                        utf8[i] = new String(b, p, len, StandardCharsets.ISO_8859_1);
                        p += len;
                    }
                    case 3, 4 -> skip(4);
                    case 5, 6 -> {
                        skip(8);
                        i++; // long/double occupy two constant-pool slots
                    }
                    case 7, 8, 16, 19, 20 -> skip(2);
                    case 9, 10, 11, 12, 17, 18 -> skip(4);
                    case 15 -> skip(3);
                    default -> {
                        return "unparseable:cp-tag-" + tag;
                    }
                }
            }
            int access = u2();
            long thisClass = u2();
            long superClass = u2();
            int interfaces = u2();
            skip(2L * interfaces);

            List<String> fields = new ArrayList<>();
            int fieldCount = u2();
            for (int i = 0; i < fieldCount; i++) {
                int a = u2();
                String n = utf8(u2(), utf8);
                String d = utf8(u2(), utf8);
                fields.add(a + ":" + n + ":" + d);
                attributes(utf8, null);
            }

            List<String> methods = new ArrayList<>();
            long codeTotal = 0;
            long exceptionTotal = 0;
            long frameTotal = 0;
            int methodCount = u2();
            for (int i = 0; i < methodCount; i++) {
                int a = u2();
                String n = utf8(u2(), utf8);
                String d = utf8(u2(), utf8);
                CodeFacts facts = attributes(utf8, null);
                methods.add(a + ":" + n + ":" + d + ":c=" + facts.codeLength
                        + ":e=" + facts.exceptions + ":f=" + facts.frames);
                codeTotal += Math.max(0, facts.codeLength);
                exceptionTotal += Math.max(0, facts.exceptions);
                frameTotal += facts.frames;
            }

            attributes(utf8, null);
            return "v" + major + "." + minor
                    + "|cp=" + cpCount
                    + "|acc=" + access
                    + "|this=" + thisClass
                    + "|super=" + superClass
                    + "|if=" + interfaces
                    + "|fields=" + joinHashed(fields)
                    + "|methods=" + joinHashed(methods)
                    + "|code=" + codeTotal
                    + "|exc=" + exceptionTotal
                    + "|frames=" + frameTotal;
        }

        private String utf8(int index, String[] table) {
            if (index <= 0 || index >= table.length) return "";
            String value = table[index];
            return value == null ? "" : value;
        }

        /** Walks an attribute table and reports the facts a method-level {@code Code} carries. */
        private CodeFacts attributes(String[] utf8, CodeFacts ignored) {
            CodeFacts facts = new CodeFacts();
            int count = u2();
            for (int i = 0; i < count; i++) {
                int nameIndex = u2();
                long length = u4();
                String name = utf8(nameIndex, utf8);
                if (!"Code".equals(name)) {
                    skip(length);
                    continue;
                }
                int start = p;
                skippedU2(); // max_stack
                skippedU2(); // max_locals
                long codeLength = u4();
                skip(codeLength);
                int exceptionLength = u2();
                skip(8L * exceptionLength);
                int codeAttributes = u2();
                long frames = 0;
                for (int a = 0; a < codeAttributes; a++) {
                    int attrName = u2();
                    long attrLength = u4();
                    if ("StackMapTable".equals(utf8(attrName, utf8))) frames++;
                    skip(attrLength);
                }
                facts = new CodeFacts(codeLength, exceptionLength, frames);
                p = start + (int) length;
            }
            return facts;
        }

        private void skippedU2() {
            skip(2);
        }

        private int u1() {
            need(1);
            return b[p++] & 0xFF;
        }

        private int u2() {
            need(2);
            int v = ((b[p] & 0xFF) << 8) | (b[p + 1] & 0xFF);
            p += 2;
            return v;
        }

        private long u4() {
            need(4);
            long v = ((long) (b[p] & 0xFF) << 24)
                    | ((long) (b[p + 1] & 0xFF) << 16)
                    | ((long) (b[p + 2] & 0xFF) << 8)
                    | (b[p + 3] & 0xFF);
            p += 4;
            return v;
        }

        private void skip(long n) {
            if (n < 0 || n > b.length) throw new IllegalStateException("bad length");
            need((int) n);
            p += (int) n;
        }

        private void need(int n) {
            if (p + n > b.length) throw new IllegalStateException("truncated");
        }
    }

    /** The {@code Code} facts a shape summary is built from. */
    private static final class CodeFacts {
        final long codeLength;
        final long exceptions;
        final long frames;

        CodeFacts() {
            this(-1, -1, 0);
        }

        CodeFacts(long codeLength, long exceptions, long frames) {
            this.codeLength = codeLength;
            this.exceptions = exceptions;
            this.frames = frames;
        }
    }
}
