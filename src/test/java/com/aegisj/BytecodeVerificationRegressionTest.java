package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.verify.BytecodeVerifier;
import com.aegisj.verify.RegressionRunner;
import com.aegisj.verify.VerificationHarness;
import com.aegisj.verify.VerificationResult;
import com.aegisj.verify.VerifiedArtifactPublisher;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

public final class BytecodeVerificationRegressionTest implements Opcodes {
    private static int checks;
    private static int failures;

    private BytecodeVerificationRegressionTest() {
    }

    public static void main(String[] args) {
        run("valid bytecode verifies", BytecodeVerificationRegressionTest::validBytecode);
        run("invalid bytecode fails", BytecodeVerificationRegressionTest::invalidBytecode);
        run("all invalid classes are reported", BytecodeVerificationRegressionTest::allFailures);
        run("empty artifacts fail", BytecodeVerificationRegressionTest::emptyArtifact);
        run("class count mismatches fail", BytecodeVerificationRegressionTest::countMismatch);
        run("opaque class-suffixed resources are skipped", BytecodeVerificationRegressionTest::opaqueResource);
        run("regression smoke uses parsed runtime identities and skips opaque resources",
                BytecodeVerificationRegressionTest::regressionOpaqueResource);
        run("verification result includes bytecode diagnostics", BytecodeVerificationRegressionTest::resultFields);
        run("verification harness fails closed on invalid bytecode", BytecodeVerificationRegressionTest::harnessFailsClosed);
        run("obfuscation fails closed when extended verification is disabled", BytecodeVerificationRegressionTest::obfuscationFailsClosed);
        run("publication preserves the previous artifact on failure", BytecodeVerificationRegressionTest::publicationFailsClosed);
        run("publication replaces the previous artifact after verification", BytecodeVerificationRegressionTest::publicationSucceeds);
        run("report JSON includes bytecode verification details", BytecodeVerificationRegressionTest::reportJson);
        System.out.printf("%n[bytecode-verification] %d checks, %d failures%n", checks, failures);
        if (failures != 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private static void validBytecode() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-bytecode-valid-");
        try {
            Path jar = dir.resolve("valid.jar");
            writeJar(jar, Map.of("fixture/Valid.class", validClass("fixture/Valid")));
            BytecodeVerifier.Result result = BytecodeVerifier.verify(jar);
            check("valid class accepted", result.ok() && result.classesVerified() == 1,
                    result.diagnostics().toString());
        } finally {
            deleteTree(dir);
        }
    }

    private static void invalidBytecode() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-bytecode-invalid-");
        try {
            Path jar = dir.resolve("invalid.jar");
            writeJar(jar, Map.of("fixture/Invalid.class", invalidClass("fixture/Invalid")));
            BytecodeVerifier.Result result = BytecodeVerifier.verify(jar);
            check("invalid class rejected", !result.ok() && result.classesVerified() == 1);
            check("diagnostic identifies the class", result.diagnostics().stream()
                    .anyMatch(text -> text.contains("fixture/Invalid.class")),
                    result.diagnostics().toString());
            check("diagnostics omit stack traces", result.diagnostics().stream()
                    .allMatch(text -> text.indexOf('\n') < 0 && text.indexOf("\tat ") < 0),
                    result.diagnostics().toString());
        } finally {
            deleteTree(dir);
        }
    }

    private static void allFailures() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-bytecode-all-failures-");
        try {
            Path jar = dir.resolve("invalid.jar");
            Map<String, byte[]> entries = new TreeMap<>();
            entries.put("fixture/First.class", invalidClass("fixture/First"));
            entries.put("fixture/Second.class", invalidClass("fixture/Second"));
            writeJar(jar, entries);
            BytecodeVerifier.Result result = BytecodeVerifier.verify(jar);
            check("both invalid classes are reported", !result.ok()
                    && result.diagnostics().stream().anyMatch(text -> text.contains("fixture/First.class"))
                    && result.diagnostics().stream().anyMatch(text -> text.contains("fixture/Second.class")),
                    result.diagnostics().toString());
        } finally {
            deleteTree(dir);
        }
    }

    private static void emptyArtifact() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-bytecode-empty-");
        try {
            Path jar = dir.resolve("empty.jar");
            writeJar(jar, Map.of("META-INF/MANIFEST.MF",
                    "Manifest-Version: 1.0\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));
            BytecodeVerifier.Result result = BytecodeVerifier.verify(jar);
            check("zero-class artifact rejected", !result.ok() && result.classesVerified() == 0);
        } finally {
            deleteTree(dir);
        }
    }

    private static void countMismatch() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-bytecode-count-");
        try {
            Path jar = dir.resolve("valid.jar");
            writeJar(jar, Map.of("fixture/Valid.class", validClass("fixture/Valid")));
            BytecodeVerifier.Result result = BytecodeVerifier.verify(jar, 2);
            check("wrong expected count rejected", !result.ok()
                    && result.diagnostics().stream().anyMatch(text -> text.contains("Expected 2 classes")));
        } finally {
            deleteTree(dir);
        }
    }

    private static void opaqueResource() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-bytecode-opaque-");
        try {
            Path jar = dir.resolve("valid.jar");
            Map<String, byte[]> entries = new TreeMap<>();
            entries.put("fixture/Valid.class", validClass("fixture/Valid"));
            entries.put("aegisj-payload/fixture/Valid.class",
                    "opaque-encrypted-token".getBytes(StandardCharsets.US_ASCII));
            writeJar(jar, entries);
            BytecodeVerifier.Result result = BytecodeVerifier.verify(jar);
            check("opaque payload does not count as bytecode", result.ok()
                    && result.classesVerified() == 1, result.diagnostics().toString());
        } finally {
            deleteTree(dir);
        }
    }

    private static void regressionOpaqueResource() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-regression-opaque-");
        try {
            Path jar = dir.resolve("packed.jar");
            Map<String, byte[]> entries = new TreeMap<>();
            entries.put("x/p/hidden.class", runtimeClass("x/p/AegisRuntime"));
            entries.put("x/p/opaque.class", "opaque-encrypted-token".getBytes(StandardCharsets.US_ASCII));
            writeJar(jar, entries);
            check("regression smoke recognizes structure-hidden runtime classes",
                    RegressionRunner.run(new Config(), jar));

            Path decoyJar = dir.resolve("decoy.jar");
            writeJar(decoyJar, Map.of("x/p/decoy.class", runtimeClass("x/p/AegisRuntimeCompat")));
            check("regression smoke rejects runtime-shaped decoys",
                    !RegressionRunner.run(new Config(), decoyJar));
        } finally {
            deleteTree(dir);
        }
    }

    private static void harnessFailsClosed() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-bytecode-harness-");
        try {
            Path jar = dir.resolve("invalid.jar");
            writeJar(jar, Map.of("fixture/Invalid.class", invalidClass("fixture/Invalid")));
            try {
                VerificationHarness.verify(jar, new Config(), null);
                throw new AssertionError("invalid bytecode passed the verification harness");
            } catch (AegisException expected) {
                check("harness reports bytecode failure", expected.getMessage()
                        .contains("Bytecode verification failed"), expected.getMessage());
            }
        } finally {
            deleteTree(dir);
        }
    }

    private static void obfuscationFailsClosed() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-obfuscation-reject-");
        try {
            Path input = dir.resolve("invalid-input.jar");
            Path output = dir.resolve("release.jar");
            byte[] previous = "previous-release".getBytes(StandardCharsets.US_ASCII);
            writeJar(input, Map.of("fixture/Invalid.class", invalidClass("fixture/Invalid")));
            Files.write(output, previous);

            Config config = new Config();
            config.profile = Profile.BALANCED;
            config.seed = 12345L;
            config.protectionSeed = 67890L;
            config.verbose = false;
            config.emitMapping = false;
            config.mappingFile = dir.resolve("mapping.txt");
            config.canaryFile = dir.resolve("canary.txt");
            config.analysis.backend = Config.AnalysisBackend.LEGACY;
            config.trimmer.enabled = false;
            config.renamer.enabled = false;
            config.constants.enabled = false;
            config.constants.statefulDecoders = false;
            config.constants.chachaNativeRoot = false;
            config.reflection.enabled = false;
            config.controlFlow.enabled = false;
            config.controlFlow.antiLlmPatterns = false;
            config.controlFlow.uncommonObfuscation = false;
            config.virtualizer.enabled = false;
            config.integrity.enabled = false;
            config.bait.enabled = false;
            config.bait.canary = false;
            config.packager.enabled = false;
            config.packager.nativeBootstrap = false;
            config.nativeCfg.enabled = false;
            config.nativeCfg.libraryDir = dir.resolve("native").toString();
            config.verify.enabled = false;

            try {
                AegisJ.obfuscate(input, output, config);
                throw new AssertionError("invalid bytecode was published with extended verification disabled");
            } catch (AegisException expected) {
                check("disabled extended verification still enforces bytecode",
                        expected.getMessage().contains("Bytecode verification failed"), expected.getMessage());
            }
            check("obfuscation preserves the previous artifact", Arrays.equals(previous, Files.readAllBytes(output)));
        } finally {
            deleteTree(dir);
        }
    }

    private static void publicationFailsClosed() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-publication-reject-");
        try {
            Path candidate = dir.resolve("candidate.jar");
            Path output = dir.resolve("release.jar");
            byte[] previous = "previous-release".getBytes(StandardCharsets.US_ASCII);
            Files.write(output, previous);
            writeJar(candidate, Map.of("fixture/Invalid.class", invalidClass("fixture/Invalid")));

            BytecodeVerifier.Result result = VerifiedArtifactPublisher.publish(candidate, output);

            check("invalid candidate is not published", !result.ok());
            check("failed publication retains the verified class count", result.classesVerified() == 1);
            check("failed publication retains bytecode diagnostics", result.diagnostics().stream()
                    .anyMatch(text -> text.contains("fixture/Invalid.class")), result.diagnostics().toString());
            check("previous artifact survives failed verification", Arrays.equals(previous, Files.readAllBytes(output)));
            check("rejected candidate remains available for diagnostics", Files.exists(candidate));
        } finally {
            deleteTree(dir);
        }
    }

    private static void publicationSucceeds() throws Exception {
        Path dir = Files.createTempDirectory("aegisj-publication-accept-");
        try {
            Path candidate = dir.resolve("candidate.jar");
            Path output = dir.resolve("release.jar");
            Files.writeString(output, "previous-release", StandardCharsets.US_ASCII);
            writeJar(candidate, Map.of("fixture/Valid.class", validClass("fixture/Valid")));
            byte[] expected = Files.readAllBytes(candidate);

            BytecodeVerifier.Result result = VerifiedArtifactPublisher.publish(candidate, output);

            check("valid candidate is published", result.ok() && result.classesVerified() == 1);
            check("successful publication has no bytecode diagnostics", result.diagnostics().isEmpty());
            check("published bytes match the verified candidate", Arrays.equals(expected, Files.readAllBytes(output)));
            check("published candidate is consumed", !Files.exists(candidate));
        } finally {
            deleteTree(dir);
        }
    }

    private static void reportJson() {
        VerificationResult verification = new VerificationResult(0, 0, true, false, false,
                false, false, null, false, 3,
                List.of("fixture/Broken.class: \"bad stack\"\nnext line",
                        "fixture/Path.class: C:\\temp\\bad\t\r\u0001"));
        AegisJ.Report report = new AegisJ.Report(Path.of("input.jar"), Path.of("output.jar"),
                Map.of("passes.executed", 1L), verification, 2L);
        String json = report.toJson();
        check("report records bytecode failure", json.contains("\"bytecodeOk\": false"));
        check("report records verified class count", json.contains("\"classesVerified\": 3"));
        check("report escapes diagnostics", json.contains(
                "fixture/Broken.class: \\\"bad stack\\\"\\nnext line"), json);
        check("report escapes backslashes and control characters", json.contains(
                "\"diagnostics\": [\"fixture/Broken.class: \\\"bad stack\\\"\\nnext line\", "
                        + "\"fixture/Path.class: C:\\\\temp\\\\bad\\t\\r\\u0001\"]"), json);
    }

    private static void resultFields() {
        VerificationResult result = VerificationResult.bytecodeOnly(new BytecodeVerifier.Result(
                false, 3, List.of("fixture/Broken.class: bad stack")));
        check("bytecode failure fails the result", !result.bytecodeOk() && !result.passed());
        check("class count is retained", result.classesVerified() == 3);
        check("diagnostics are retained", result.diagnostics().equals(List.of("fixture/Broken.class: bad stack")));

        VerificationResult valid = VerificationResult.bytecodeOnly(
                new BytecodeVerifier.Result(true, 3, List.of()));
        check("bytecode-only success passes", valid.passed() && valid.bytecodeOk());
        check("bytecode-only success retains the class count", valid.classesVerified() == 3);
    }

    private static byte[] validClass(String name) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(V21, ACC_PUBLIC | ACC_SUPER, name, null, "java/lang/Object", null);
        emitConstructor(writer);
        MethodVisitor method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "value", "()I", null, null);
        method.visitCode();
        method.visitInsn(ICONST_1);
        method.visitInsn(IRETURN);
        method.visitMaxs(1, 0);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static byte[] runtimeClass(String name) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(V21, ACC_PUBLIC | ACC_SUPER, name, null, "java/lang/Object", null);
        emitConstructor(writer);
        MethodVisitor method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "sc",
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", null, null);
        method.visitCode();
        method.visitVarInsn(ALOAD, 0);
        method.visitInsn(ARETURN);
        method.visitMaxs(1, 3);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static byte[] invalidClass(String name) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(V21, ACC_PUBLIC | ACC_SUPER, name, null, "java/lang/Object", null);
        emitConstructor(writer);
        MethodVisitor method = writer.visitMethod(ACC_PUBLIC | ACC_STATIC, "broken",
                "()Ljava/lang/String;", null, null);
        method.visitCode();
        method.visitInsn(ICONST_0);
        method.visitInsn(ARETURN);
        method.visitMaxs(1, 0);
        method.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private static void emitConstructor(ClassWriter writer) {
        MethodVisitor constructor = writer.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.visitCode();
        constructor.visitVarInsn(ALOAD, 0);
        constructor.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        constructor.visitInsn(RETURN);
        constructor.visitMaxs(1, 1);
        constructor.visitEnd();
    }

    private static void writeJar(Path jar, Map<String, byte[]> entries) throws Exception {
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                out.putNextEntry(new JarEntry(entry.getKey()));
                out.write(entry.getValue());
                out.closeEntry();
            }
        }
    }

    private static void deleteTree(Path root) throws Exception {
        try (var paths = Files.walk(root)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    private static void run(String name, Check check) {
        try {
            check.run();
            check(name, true);
        } catch (Throwable failure) {
            System.out.println("[bytecode-verification] " + name + " -> " + failure);
            check(name, false);
        }
    }

    private static void check(String name, boolean passed) {
        check(name, passed, null);
    }

    private static void check(String name, boolean passed, String detail) {
        checks++;
        if (passed) {
            System.out.println("[PASS] " + name);
        } else {
            failures++;
            System.out.println("[FAIL] " + name + (detail == null ? "" : ": " + detail));
        }
    }

    @FunctionalInterface
    private interface Check {
        void run() throws Exception;
    }
}
