package com.aegisj.gui;

import com.aegisj.AegisJ;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

/**
 * Child-process entry point for the GUI.
 *
 * <p>The GUI runs the protector in a separate JVM so a crash, an OOM or a cancel never takes
 * the window down. This class rebuilds the {@link Config} from the properties file the GUI
 * writes, applying the profile first and the per-facet switches afterwards — the order the
 * pipeline itself uses, so a switch really switches a facet off instead of being reverted by
 * the profile.</p>
 */
public final class Headless {

    private Headless() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("[gui] usage: Headless <settings.properties>");
            System.exit(2);
        }
        Properties settings = new Properties();
        try (InputStream in = Files.newInputStream(Path.of(args[0]))) {
            settings.load(in);
        }

        Config cfg = new Config();
        cfg.profile = profile(settings.getProperty("profile", "HARD"));
        String seed = settings.getProperty("seed", "").trim();
        if (!seed.isEmpty()) cfg.seed = parse(seed);
        String protectionSeed = settings.getProperty("protectionSeed", "").trim();
        if (!protectionSeed.isEmpty()) cfg.protectionSeed = parse(protectionSeed);
        String secret = settings.getProperty("secret", "");
        if (!secret.isEmpty()) System.setProperty("aegisj.key", secret);

        // The profile is the baseline; the switches below are explicit user choices and win.
        cfg.applyProfile();
        apply(cfg, settings);

        cfg.input = Path.of(settings.getProperty("input"));
        cfg.output = Path.of(settings.getProperty("output"));
        cfg.mappingFile = sibling(cfg.output, ".mapping.txt");
        cfg.canaryFile = sibling(cfg.output, ".canary.txt");
        cfg.emitMapping = false;

        System.out.println("[gui] protecting " + cfg.input.getFileName()
                + " -> " + cfg.output.getFileName()
                + " (" + cfg.profile + ")");
        try {
            AegisJ.obfuscate(cfg.input, cfg.output, cfg);
            System.out.println("[gui] DONE " + cfg.output.toAbsolutePath());
        } catch (Throwable failure) {
            System.out.println("[gui] FAILED " + failure.getClass().getSimpleName()
                    + ": " + failure.getMessage());
            throw failure;
        }
    }

    private static void apply(Config cfg, Properties s) {
        if (s.containsKey("rename")) cfg.renamer.enabled = bool(s, "rename");
        if (s.containsKey("trim")) cfg.trimmer.enabled = bool(s, "trim");
        if (s.containsKey("constants")) cfg.constants.enabled = bool(s, "constants");
        if (s.containsKey("controlFlow")) cfg.controlFlow.enabled = bool(s, "controlFlow");
        if (s.containsKey("virtualizer")) cfg.virtualizer.enabled = bool(s, "virtualizer");
        if (s.containsKey("traps")) cfg.decompilerTraps.enabled = bool(s, "traps");
        if (s.containsKey("extraction")) cfg.extraction.enabled = bool(s, "extraction");
        if (s.containsKey("indirection")) cfg.indirection.enabled = bool(s, "indirection");
        if (s.containsKey("ssa")) cfg.ssa.enabled = bool(s, "ssa");
        if (s.containsKey("packing")) cfg.packing.enabled = bool(s, "packing");
        if (s.containsKey("integrity")) cfg.integrity.enabled = bool(s, "integrity");
        if (s.containsKey("bait")) cfg.bait.enabled = bool(s, "bait");
        if (s.containsKey("packager")) cfg.packager.enabled = bool(s, "packager");
        if (s.containsKey("hideStructure")) cfg.packager.hideStructure = bool(s, "hideStructure");
        // A packaged artifact without the packager cannot be secret-bound: the runtime that
        // would read the payload is not installed. Keep the two consistent.
        if (!cfg.packager.enabled) cfg.packager.payloadSecret = false;
    }

    private static Profile profile(String value) {
        try {
            return Profile.valueOf(value.trim().toUpperCase());
        } catch (RuntimeException ignored) {
            return Profile.HARD;
        }
    }

    private static boolean bool(Properties s, String key) {
        return Boolean.parseBoolean(s.getProperty(key, "false").trim());
    }

    private static long parse(String value) {
        String text = value.trim();
        try {
            return Long.decode(text);
        } catch (NumberFormatException ignored) {
            return text.hashCode() & 0xFFFFFFFFL;
        }
    }

    private static Path sibling(Path output, String suffix) {
        String name = output.getFileName() == null ? "artifact.jar" : output.getFileName().toString();
        return output.resolveSibling(name + suffix);
    }
}
