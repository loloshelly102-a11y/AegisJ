package com.aegisj;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Plain-Java verification for the new-tool adversary verification. No JUnit required.
 *
 * <p>Checks that {@code scripts/build-new-tools.ps1} produced a real machine-readable report
 * with at least three tool invocations that each carry a command and an exit code, and that
 * the protected artifact itself still runs and emits its original secret literal.</p>
 *
 * <p>Prints PASS/FAIL per check and exits nonzero if any check fails.</p>
 */
public final class NewToolsVerificationTest {
    private static final Pattern TOOL_ENTRY = Pattern.compile(
            "\"id\"\\s*:\\s*\"([^\"]+)\"[^}]*?\"command\"\\s*:\\s*\"([^\"]+)\"[^}]*?\"exitCode\"\\s*:\\s*(-?\\d+|null)",
            Pattern.DOTALL);

    private static int checks;
    private static int failures;

    private NewToolsVerificationTest() {
    }

    public static void main(String[] args) throws Exception {
        Path root = findRoot();
        check("project root located", root != null,
                root == null ? "no pom.xml found from CWD/code source" : root.toString());
        if (root == null) {
            finish();
            return;
        }

        Path report = root.resolve("tools/adversary/new-tools/reports/new-tools-verification.json");
        check("JSON report exists at tools/adversary/new-tools/reports/new-tools-verification.json",
                Files.isRegularFile(report));
        String json = Files.isRegularFile(report) ? Files.readString(report, StandardCharsets.UTF_8) : "";
        check("JSON report is non-empty", json.length() > 200, "bytes=" + json.length());

        Matcher matcher = TOOL_ENTRY.matcher(json);
        List<String> ids = new ArrayList<>();
        int realCommands = 0;
        int realExits = 0;
        while (matcher.find()) {
            ids.add(matcher.group(1));
            if (!matcher.group(2).isBlank()) realCommands++;
            if (!"null".equals(matcher.group(3))) realExits++;
        }
        check("report contains at least 3 attempted tools", ids.size() >= 3, "ids=" + ids);
        check("each reported tool has a non-empty command", realCommands == ids.size() && realCommands >= 3,
                "commands=" + realCommands + "/" + ids.size());
        check("each reported tool has a real exitCode field", realExits >= 3,
                "numericExitCodes=" + realExits + "/" + ids.size());
        check("report includes a DETECTED observation", json.contains("\"DETECTED\""));
        check("report records at least one failed attempt with an exact command",
                json.contains("failedAttempts") && json.contains("IllegalArgumentException"));

        Path protectedJar = root.resolve("tools/adversary/proof/protected.jar");
        check("protected.jar exists", Files.isRegularFile(protectedJar));
        if (Files.isRegularFile(protectedJar)) {
            List<String> command = List.of(
                    Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                    "-cp", protectedJar.toString(), "sample.Sample");
            Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
            String output;
            try (InputStream in = process.getInputStream()) {
                output = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
            int exit = process.waitFor();
            check("protected.jar still runs after tool verification (exit 0)", exit == 0,
                    "exit=" + exit + " output=" + output.trim());
            check("protected.jar prints its original runtime secret",
                    output.contains("AEGISJ_SECRET_LITERAL_7f3a91"), output.trim());
        }
        finish();
    }

    private static Path findRoot() throws Exception {
        List<Path> starts = List.of(Path.of(System.getProperty("user.dir", ".")).toAbsolutePath().normalize(),
                Path.of(NewToolsVerificationTest.class.getProtectionDomain()
                        .getCodeSource().getLocation().toURI()));
        for (Path start : starts) {
            Path cursor = Files.isDirectory(start) ? start : start.getParent();
            while (cursor != null) {
                if (Files.isRegularFile(cursor.resolve("pom.xml"))
                        && Files.isDirectory(cursor.resolve("src/main/java"))) return cursor;
                cursor = cursor.getParent();
            }
        }
        return null;
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (passed) {
            System.out.println("[PASS] " + description);
        } else {
            failures++;
            System.out.println("[FAIL] " + description);
        }
        if (detail != null && !detail.isBlank()) System.out.println("       detail: " + detail);
    }

    private static void finish() {
        System.out.printf("NewToolsVerificationTest: %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }
}
