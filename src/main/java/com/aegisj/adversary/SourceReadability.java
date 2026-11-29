package com.aegisj.adversary;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Heuristic readability judge for decompiler output. It locates the decompiled body of each
 * protected method and counts "readable Java" versus "obfuscation residue" markers. This is a
 * tripwire, not a proof: it deliberately errs on the side of calling a method readable.
 */
final class SourceReadability {
    private static final Pattern READABLE = Pattern.compile(
            "\\b(if|else|return|boolean|String|int|long|equals|switch|case|for|while|new|null|try|catch)\\b");
    private static final Pattern LONG_LITERAL = Pattern.compile("\"[A-Za-z0-9+/=_]{24,}\"");
    private static final Pattern UNICODE = Pattern.compile("\\\\u[0-9a-fA-F]{4}");


    record Verdict(boolean readable, String reason, String evidence) {
    }

    private SourceReadability() {
    }

    static List<Finding> judge(String tool, Path sourceDir, List<ProtectedMethodFinder.MethodRef> methods) {
        List<Finding> out = new ArrayList<>();
        if (methods.isEmpty()) {
            out.add(new Finding(tool, "decompile", "<none>", Finding.Category.UNREADABLE,
                    "no protected methods found in artifact", ""));
            return out;
        }
        List<Path> sources = new ArrayList<>();
        if (Files.isDirectory(sourceDir)) {
            try (Stream<Path> walk = Files.walk(sourceDir)) {
                walk.filter(Files::isRegularFile)
                        .filter(p -> p.getFileName().toString().endsWith(".java"))
                        .forEach(sources::add);
            } catch (IOException ignored) {
                // handled below as "no source produced"
            }
        }
        if (sources.isEmpty()) {
            out.add(new Finding(tool, "decompile", "<all>", Finding.Category.UNREADABLE,
                    "decompiler produced no .java source for the protected artifact",
                    "sourceDir=" + sourceDir));
            return out;
        }
        for (ProtectedMethodFinder.MethodRef method : methods) {
            String body = findBody(sources, method);
            if (body == null) {
                out.add(new Finding(tool, "decompile", method.toString(), Finding.Category.UNREADABLE,
                        "protected method absent from decompiler output", ""));
                continue;
            }
            Verdict verdict = judgeBody(body);
            Finding.Category category = verdict.readable()
                    ? Finding.Category.READABLE : Finding.Category.UNREADABLE;
            out.add(new Finding(tool, "decompile", method.toString(), category,
                    verdict.reason(), verdict.evidence()));
        }
        return out;
    }

    private static String findBody(List<Path> sources, ProtectedMethodFinder.MethodRef method) {
        String simpleName = method.name();
        for (Path source : sources) {
            String text;
            try {
                text = Files.readString(source);
            } catch (IOException | RuntimeException ignored) {
                continue;
            }
            // Prefer a method that also mentions the expected class and signature arity.
            int from = 0;
            while (true) {
                int at = text.indexOf(simpleName, from);
                if (at < 0) break;
                int paren = text.indexOf('(', at + simpleName.length());
                int brace = text.indexOf('{', at);
                if (paren < 0 || brace < 0 || paren > brace) {
                    from = at + simpleName.length();
                    continue;
                }
                int close = matchingBrace(text, brace);
                if (close > 0) {
                    String head = text.substring(Math.max(0, at - 120), brace);
                    if (head.contains(method.name())) {
                        return text.substring(brace + 1, close);
                    }
                }
                from = at + simpleName.length();
            }
        }
        return null;
    }

    private static int matchingBrace(String text, int open) {
        int depth = 0;
        boolean inString = false;
        boolean inChar = false;
        boolean escaped = false;
        for (int i = open; i < text.length(); i++) {
            char c = text.charAt(i);
            if (escaped) { escaped = false; continue; }
            if (c == '\\' && (inString || inChar)) { escaped = true; continue; }
            if (c == '"' && !inChar) { inString = !inString; continue; }
            if (c == '\'' && !inString) { inChar = !inChar; continue; }
            if (inString || inChar) continue;
            if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }

    private static Verdict judgeBody(String body) {
        String normalized = body.replace("\r", "").replace('\n', ' ').replace('\t', ' ').trim();
        int readable = count(READABLE.matcher(normalized));
        int obfuscation = 0;
        // Only count genuine decompiler-residue markers. Helper API names and opaque
        // string comparisons are still readable Java to an LLM; counting them as
        // "obfuscation" would hide methods that are in fact trivially understandable.
        if (normalized.contains("MISSING_BLOCK_LABEL")) obfuscation += 3;
        if (normalized.contains("AegisRuntime.")) obfuscation++;
        if (normalized.contains("AegisVM.")) obfuscation++;
        if (normalized.contains("goto ")) obfuscation++;
        if (LONG_LITERAL.matcher(normalized).find()) obfuscation++;
        if (UNICODE.matcher(normalized).find()) obfuscation++;
        int length = normalized.length();
        boolean readableNow = length >= 16 && length <= 6000 && readable >= 4 && obfuscation <= 2;
        String reason = String.format(
                "readableMarkers=%d obfuscationMarkers=%d bodyChars=%d -> %s",
                readable, obfuscation, length, readableNow ? "READABLE" : "UNREADABLE");
        String snippet = normalized.length() <= 360 ? normalized : normalized.substring(0, 360) + "...";
        return new Verdict(readableNow, reason, snippet);
    }

    private static int count(Matcher matcher) {
        int n = 0;
        while (matcher.find()) n++;
        return n;
    }

}
