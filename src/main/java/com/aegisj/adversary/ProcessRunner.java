package com.aegisj.adversary;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Runs external tools with a bounded timeout and captures their exact output. */
final class ProcessRunner {
    record Result(Integer exitCode, String output, long durationMs, boolean timedOut) {
    }

    private ProcessRunner() {
    }

    static Result run(List<String> command, long timeoutSeconds, java.nio.file.Path workDir) {
        long started = System.nanoTime();
        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true);
        if (workDir != null) builder.directory(workDir.toFile());
        Process process = null;
        try {
            final Process running = builder.start();
            process = running;
            ByteArrayOutputStream sink = new ByteArrayOutputStream();
            Thread reader = new Thread(() -> {
                try (InputStream in = running.getInputStream()) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        sink.write(buf, 0, n);
                        if (sink.size() > 2_000_000) break; // cap captured output
                    }
                } catch (Exception ignored) {
                    // process is gone; capture what we have
                }
            }, "aegisj-adversary-output");
            reader.setDaemon(true);
            reader.start();

            boolean finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                process.waitFor(5, TimeUnit.SECONDS);
            }
            reader.join(2000);
            String output = sink.toString(StandardCharsets.UTF_8);
            return new Result(finished ? process.exitValue() : null, output,
                    (System.nanoTime() - started) / 1_000_000L, !finished);
        } catch (Exception e) {
            return new Result(null, "cannot start process: " + e,
                    (System.nanoTime() - started) / 1_000_000L, false);
        } finally {
            if (process != null && process.isAlive()) process.destroyForcibly();
        }
    }

    /** Human-readable command line for the report. */
    static String describe(List<String> command) {
        StringBuilder sb = new StringBuilder();
        for (String part : command) {
            if (sb.length() > 0) sb.append(' ');
            if (part.contains(" ")) sb.append('"').append(part).append('"');
            else sb.append(part);
        }
        return sb.toString();
    }
}
