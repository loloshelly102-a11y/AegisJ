package com.aegisj.aisim;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Machine-readable result of one {@link AiStyleAnalyzer} run.
 *
 * <p>The six headline fields are the contract consumed by {@code AiResistanceTest} and by
 * {@code tools/ai-simulator}: {@code constantsTotal}, {@code constantsRecovered},
 * {@code easyDecryptorShapes}, {@code indySitesRecovered}, {@code readabilityScore} and
 * {@code attackVerdict}. The remaining fields are evidence that makes a verdict auditable.</p>
 */
public final class Report {

    public static final String SUCCEEDED = "SUCCEEDED";
    public static final String FAILED = "FAILED";

    public final String jar;
    public final int constantsTotal;
    public final int constantsRecovered;
    public final int easyDecryptorShapes;
    public final int indySitesRecovered;
    public final double readabilityScore;
    public final String attackVerdict;

    // Evidence / secondary metrics.
    public final int decryptorSitesTotal;
    public final int indySitesTotal;
    public final int meaningfulNames;
    public final int namesTotal;
    public final int decoyArtifacts;
    public final Map<String, Integer> decryptorShapeCounts;
    public final List<String> recoveredSamples;
    public final List<String> indySamples;
    public final List<String> notes;

    public Report(String jar,
                  int constantsTotal,
                  int constantsRecovered,
                  int easyDecryptorShapes,
                  int indySitesRecovered,
                  double readabilityScore,
                  String attackVerdict,
                  int decryptorSitesTotal,
                  int indySitesTotal,
                  int meaningfulNames,
                  int namesTotal,
                  int decoyArtifacts,
                  Map<String, Integer> decryptorShapeCounts,
                  List<String> recoveredSamples,
                  List<String> indySamples,
                  List<String> notes) {
        this.jar = jar == null ? "" : jar;
        this.constantsTotal = constantsTotal;
        this.constantsRecovered = constantsRecovered;
        this.easyDecryptorShapes = easyDecryptorShapes;
        this.indySitesRecovered = indySitesRecovered;
        this.readabilityScore = readabilityScore;
        this.attackVerdict = attackVerdict;
        this.decryptorSitesTotal = decryptorSitesTotal;
        this.indySitesTotal = indySitesTotal;
        this.meaningfulNames = meaningfulNames;
        this.namesTotal = namesTotal;
        this.decoyArtifacts = decoyArtifacts;
        this.decryptorShapeCounts = new LinkedHashMap<>(decryptorShapeCounts);
        this.recoveredSamples = new ArrayList<>(recoveredSamples);
        this.indySamples = new ArrayList<>(indySamples);
        this.notes = new ArrayList<>(notes);
    }

    /** Pretty-printed, standards-compliant JSON (no trailing commas). */
    public String toJson() {
        StringBuilder sb = new StringBuilder(2048);
        sb.append("{\n");
        sb.append("  \"jar\": ").append(quote(jar)).append(",\n");
        sb.append("  \"constantsTotal\": ").append(constantsTotal).append(",\n");
        sb.append("  \"constantsRecovered\": ").append(constantsRecovered).append(",\n");
        sb.append("  \"easyDecryptorShapes\": ").append(easyDecryptorShapes).append(",\n");
        sb.append("  \"indySitesRecovered\": ").append(indySitesRecovered).append(",\n");
        sb.append("  \"readabilityScore\": ").append(round(readabilityScore)).append(",\n");
        sb.append("  \"attackVerdict\": ").append(quote(attackVerdict)).append(",\n");
        sb.append("  \"decryptorSitesTotal\": ").append(decryptorSitesTotal).append(",\n");
        sb.append("  \"indySitesTotal\": ").append(indySitesTotal).append(",\n");
        sb.append("  \"meaningfulNames\": ").append(meaningfulNames).append(",\n");
        sb.append("  \"namesTotal\": ").append(namesTotal).append(",\n");
        sb.append("  \"decoyArtifacts\": ").append(decoyArtifacts).append(",\n");
        sb.append("  \"decryptorShapeCounts\": {");
        int i = 0;
        for (Map.Entry<String, Integer> e : decryptorShapeCounts.entrySet()) {
            sb.append('\n').append("    ").append(quote(e.getKey())).append(": ").append(e.getValue());
            if (++i < decryptorShapeCounts.size()) sb.append(',');
        }
        if (i > 0) sb.append('\n').append("  ");
        sb.append("},\n");
        sb.append("  \"recoveredSamples\": ").append(jsonArray(recoveredSamples)).append(",\n");
        sb.append("  \"indySamples\": ").append(jsonArray(indySamples)).append(",\n");
        sb.append("  \"notes\": ").append(jsonArray(notes)).append('\n');
        sb.append("}\n");
        return sb.toString();
    }

    @Override
    public String toString() {
        return "Report{constantsTotal=" + constantsTotal
                + ", constantsRecovered=" + constantsRecovered
                + ", easyDecryptorShapes=" + easyDecryptorShapes
                + ", indySitesRecovered=" + indySitesRecovered
                + ", readabilityScore=" + round(readabilityScore)
                + ", attackVerdict=" + attackVerdict + '}';
    }

    private static double round(double value) {
        return Math.round(value * 100.0) / 100.0;
    }

    private static String jsonArray(List<String> values) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(quote(values.get(i)));
        }
        return sb.append(']').toString();
    }

    private static String quote(String value) {
        if (value == null) return "null";
        StringBuilder sb = new StringBuilder(value.length() + 8).append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20 || c == 0x7f) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.append('"').toString();
    }
}
