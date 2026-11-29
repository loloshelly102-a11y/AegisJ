package com.aegisj.adversary;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;

import java.nio.file.Path;

/**
 * Standalone entry point for the bundled adversary harness, useful in CI:
 * {@code java -cp build/classes com.aegisj.adversary.AdversaryCli <protected.jar> [config.yaml]}.
 * Exits 1 when a protected method is recovered to readable source and
 * {@code verify.failOnReadableDecompilation=true}.
 */
public final class AdversaryCli {
    private AdversaryCli() {
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("usage: AdversaryCli <protected.jar> [config.yaml]");
            System.exit(2);
            return;
        }
        try {
            Config config = args.length > 1 ? Config.load(Path.of(args[1])) : new Config();
            config.verify.ciMode = true;
            config.verify.runExternalTools = true;
            AdversaryReport report = AdversaryRunner.run(Path.of(args[0]), config);
            System.out.println("[aegisj-adversary] verdict=" + report.verdict()
                    + " report=" + report.reportPath());
            if (config.verify.failOnReadableDecompilation && report.readableDecompilation()) {
                System.exit(1);
            }
            System.exit(0);
        } catch (AegisException e) {
            System.err.println("[aegisj-adversary] error: " + e.getMessage());
            System.exit(3);
        }
    }
}
