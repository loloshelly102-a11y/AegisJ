package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;

import java.nio.file.Path;
import java.util.Locale;
import java.util.Set;

/**
 * Hand-written command-line parser for AegisJ (no picocli dependency).
 *
 * <p>Every option accepts either {@code --key value} or {@code --key=value}. Boolean flags may
 * be given bare (meaning {@code true}) or with an explicit {@code =true}/{@code =false}. Short
 * aliases follow the same rules.</p>
 */
public final class Cli {

    private static final Set<String> KNOWN_OPTIONS = Set.of(
            "--input", "-i", "--output", "-o", "--config", "-c", "--profile", "-p",
            "--seed", "--verbose", "-v", "--no-verify", "--mapping", "--emit-canary",
            "--virtualize", "--patches", "--emitted", "--help", "-h");

    private final Path input;
    private final Path output;
    private final Config config;
    private final boolean help;
    private final boolean patches;
    private final boolean emitted;

    private Cli(Path input, Path output, Config config, boolean help, boolean patches,
                boolean emitted) {
        this.input = input;
        this.output = output;
        this.config = config;
        this.help = help;
        this.patches = patches;
        this.emitted = emitted;
    }

    public Path input() {
        return input;
    }

    public Path output() {
        return output;
    }

    public Config config() {
        return config;
    }

    public boolean help() {
        return help;
    }

    public boolean patches() {
        return patches;
    }

    /** True when the user requested the emitter-coverage report. */
    public boolean emitted() {
        return emitted;
    }

    /** Parse the given arguments, throwing {@link IllegalArgumentException} on any bad input. */
    public static Cli parse(String[] args) {
        if (args == null) throw new IllegalArgumentException("No arguments supplied (try --help)");

        String input = null;
        String output = null;
        String configPath = null;
        String profile = null;
        String seed = null;
        String mapping = null;
        String virtualize = null;
        Boolean verboseOverride = null;
        boolean noVerify = false;
        boolean emitCanary = false;
        boolean help = false;
        boolean patches = false;
        boolean emitted = false;

        int[] cursor = {0};
        while (cursor[0] < args.length) {
            String arg = args[cursor[0]];
            String key = arg;
            String inline = null;
            if (arg.startsWith("-")) {
                int eq = arg.indexOf('=');
                if (eq > 0) {
                    key = arg.substring(0, eq);
                    inline = arg.substring(eq + 1);
                }
            }
            if (!KNOWN_OPTIONS.contains(key)) {
                throw new IllegalArgumentException("Unknown option: " + key + " (try --help)");
            }

            switch (key) {
                case "--help", "-h" -> help = booleanValue(key, inline);
                case "--patches" -> patches = booleanValue(key, inline);
                case "--emitted" -> emitted = booleanValue(key, inline);
                case "--verbose", "-v" -> verboseOverride = booleanValue(key, inline);
                case "--no-verify" -> noVerify = booleanValue(key, inline);
                case "--emit-canary" -> emitCanary = booleanValue(key, inline);
                case "--input", "-i" -> input = value(args, cursor, key, inline);
                case "--output", "-o" -> output = value(args, cursor, key, inline);
                case "--config", "-c" -> configPath = value(args, cursor, key, inline);
                case "--profile", "-p" -> profile = value(args, cursor, key, inline);
                case "--seed" -> seed = value(args, cursor, key, inline);
                case "--mapping" -> mapping = value(args, cursor, key, inline);
                case "--virtualize" -> virtualize = value(args, cursor, key, inline);
                default -> throw new IllegalArgumentException("Unsupported option: " + key);
            }
            cursor[0]++;
        }

        if (help) {
            return new Cli(null, null, new Config().applyProfile(), true, false, false);
        }
        if (patches) {
            return new Cli(null, null, new Config().applyProfile(), false, true, false);
        }
        if (emitted) {
            return new Cli(null, null, new Config().applyProfile(), false, false, true);
        }
        if (input == null || input.isBlank()) {
            throw new IllegalArgumentException("Missing required option --input/-i");
        }
        if (output == null || output.isBlank()) {
            throw new IllegalArgumentException("Missing required option --output/-o");
        }

        Config config;
        if (configPath == null || configPath.isBlank()) {
            config = new Config();
        } else {
            try {
                config = Config.load(Path.of(configPath));
            } catch (AegisException e) {
                throw new IllegalArgumentException("Cannot load config '" + configPath + "': " + e.getMessage(), e);
            }
        }

        if (profile != null && !profile.isBlank()) {
            try {
                config.profile = Profile.parse(profile);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException(
                        "Invalid profile '" + profile + "' (expected BALANCED, HARD or FORTRESS)", e);
            }
        }
        config.applyProfile();

        if (seed != null && !seed.isBlank()) {
            try {
                config.seed = Long.parseLong(seed.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid --seed value '" + seed + "'", e);
            }
        }
        if (verboseOverride != null) config.verbose = verboseOverride;
        if (noVerify) config.verify.enabled = false;
        if (mapping != null && !mapping.isBlank()) {
            config.mappingFile = Path.of(mapping);
            config.emitMapping = true;
        }
        if (emitCanary) {
            config.bait.enabled = true;
            config.bait.canary = true;
        }
        if (virtualize != null && !virtualize.isBlank()) {
            for (String token : virtualize.split(",")) {
                String entry = token.trim();
                int hash = entry.indexOf('#');
                if (hash <= 0 || hash == entry.length() - 1) {
                    throw new IllegalArgumentException(
                            "Invalid --virtualize entry '" + entry + "' (expected owner#name)");
                }
                config.virtualizer.methods.add(entry);
            }
            config.virtualizer.enabled = true;
        }

        config.input = Path.of(input);
        config.output = Path.of(output);
        return new Cli(config.input, config.output, config, false, patches, emitted);
    }

    /** Print usage to stdout. */
    public static void printUsage() {
        System.out.println(String.join("\n",
                "Usage: aegisj --input <jar> --output <jar> [options]",
                "",
                "Required:",
                "  -i, --input <jar>          input JAR to obfuscate",
                "  -o, --output <jar>         output JAR path",
                "",
                "Configuration:",
                "  -c, --config <file>        SnakeYAML config file (defaults to built-in HARD profile)",
                "  -p, --profile <name>       BALANCED | HARD | FORTRESS (overrides config file)",
                "      --seed <long>          deterministic build seed",
                "      --mapping <file>       rename mapping output file",
                "      --emit-canary          force canary watermark emission",
                "      --virtualize <list>    methods to virtualize, e.g. com/acme/Foo#check,Bar#run",
                "",
                "Behaviour:",
                "  -v, --verbose[=true|false] verbose pipeline logging",
                "      --no-verify            skip the post-obfuscation verification harness",
                "      --patches              print the adversarial patch catalogue and exit",
                 "      --emitted              print per-entry emitter coverage and blockers and exit",
                "  -h, --help                 show this help",
                "",
                "Every option also accepts --key=value. Exit codes: 0 ok, 2 usage error, 3 processing error."));
    }

    // --- parsing helpers ---------------------------------------------------

    private static String value(String[] args, int[] cursor, String key, String inline) {
        if (inline != null) return inline;
        int next = cursor[0] + 1;
        if (next >= args.length) throw new IllegalArgumentException("Missing value for " + key);
        String candidate = args[next];
        if (candidate.startsWith("-") && isOptionToken(candidate)) {
            throw new IllegalArgumentException("Missing value for " + key);
        }
        cursor[0] = next;
        return candidate;
    }

    private static boolean isOptionToken(String token) {
        String key = token;
        int eq = key.indexOf('=');
        if (eq > 0) key = key.substring(0, eq);
        return KNOWN_OPTIONS.contains(key);
    }

    private static boolean booleanValue(String key, String inline) {
        if (inline == null) return true;
        String v = inline.trim().toLowerCase(Locale.ROOT);
        if (v.equals("true") || v.equals("1") || v.equals("yes")) return true;
        if (v.equals("false") || v.equals("0") || v.equals("no")) return false;
        throw new IllegalArgumentException("Invalid boolean value '" + inline + "' for " + key);
    }
}
