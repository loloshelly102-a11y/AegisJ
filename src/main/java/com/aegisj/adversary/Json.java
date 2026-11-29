package com.aegisj.adversary;

/** Tiny JSON string builder shared by the adversary report model (no JSON dependency). */
final class Json {
    private Json() {
    }

    static String quote(String value) {
        if (value == null) return "null";
        StringBuilder sb = new StringBuilder(value.length() + 2).append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20 || c == 0x7f) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        return sb.append('"').toString();
    }

    /** Collapses control characters and truncates long tool output for embedding in JSON. */
    static String oneLine(String value, int max) {
        if (value == null) return "";
        String s = value.replace("\r", " ").replace('\n', ' ').replace('\t', ' ');
        return s.length() <= max ? s : s.substring(0, max) + "...[truncated]";
    }
}
