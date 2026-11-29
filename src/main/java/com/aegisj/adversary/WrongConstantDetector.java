package com.aegisj.adversary;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Detects constants that a tool "recovered" but that differ from the expected plaintext. */
final class WrongConstantDetector {
    private static final Pattern STRING_LITERAL = Pattern.compile("\"([^\"\\\\]{4,120})\"");

    private WrongConstantDetector() {
    }

    static List<String> loadExpected(Path adversaryDir) {
        String override = System.getProperty("aegisj.adversary.expectedConstants", "");
        Path file = override.isBlank()
                ? adversaryDir.resolve("expected-constants.txt")
                : Path.of(override);
        List<String> out = new ArrayList<>();
        try {
            if (Files.isRegularFile(file)) {
                for (String line : Files.readAllLines(file)) {
                    String v = line.trim();
                    if (!v.isEmpty() && !v.startsWith("#")) out.add(v);
                }
            }
        } catch (Exception e) {
            System.err.println("[aegisj-adversary] cannot read " + file + ": " + e.getMessage());
        }
        return out;
    }

    static List<Finding> scan(String tool, String pass, String text, List<String> expected) {
        List<Finding> out = new ArrayList<>();
        if (text == null || text.isBlank() || expected.isEmpty()) return out;
        Set<String> seen = new LinkedHashSet<>();
        Matcher matcher = STRING_LITERAL.matcher(text);
        while (matcher.find()) {
            String literal = matcher.group(1);
            for (String want : expected) {
                if (literal.equals(want)) continue;
                String prefix = prefixOf(want);
                if (prefix.length() >= 4 && literal.startsWith(prefix) && seen.add(literal + "->" + want)) {
                    out.add(new Finding(tool, pass, literal, Finding.Category.WRONG_CONSTANT,
                            "recovered string differs from expected constant",
                            "expected=" + want + " recovered=" + literal));
                }
            }
        }
        return out;
    }

    private static String prefixOf(String value) {
        int end = value.length();
        int dash = value.indexOf('-', 4);
        int under = value.indexOf('_', 4);
        if (dash > 0) end = Math.min(end, dash);
        if (under > 0) end = Math.min(end, under);
        return value.substring(0, end);
    }
}
