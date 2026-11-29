package com.aegisj.adversary;

/** One machine-readable observation produced by an adversary tool or one of its passes. */
public final class Finding {
    public enum Category {
        /** A tool/pass recognised an AegisJ protection. */
        DETECTED,
        /** A tool/pass aborted, failed closed or could not process the artifact. */
        ABORTED,
        /** A tool recovered a constant that differs from the expected plaintext. */
        WRONG_CONSTANT,
        /** A decompiler reconstructed readable Java for a protected method. */
        READABLE,
        /** A decompiler did not reconstruct readable Java for a protected method. */
        UNREADABLE,
        /** The tool could not be vendored/built; exact command and error are recorded. */
        BLOCKED,
        /** Informational observation (e.g. number of dumped class bytes). */
        INFO
    }

    private final String tool;
    private final String pass;
    private final String target;
    private final Category category;
    private final String detail;
    private final String evidence;

    public Finding(String tool, String pass, String target, Category category, String detail, String evidence) {
        this.tool = tool == null ? "" : tool;
        this.pass = pass == null ? "" : pass;
        this.target = target == null ? "" : target;
        this.category = category;
        this.detail = detail == null ? "" : detail;
        this.evidence = evidence == null ? "" : evidence;
    }

    public String tool() { return tool; }
    public String pass() { return pass; }
    public String target() { return target; }
    public Category category() { return category; }
    public String detail() { return detail; }
    public String evidence() { return evidence; }

    public String toJson() {
        return "{"
                + "\"tool\":" + Json.quote(tool)
                + ",\"pass\":" + Json.quote(pass)
                + ",\"target\":" + Json.quote(target)
                + ",\"category\":" + Json.quote(category.name())
                + ",\"detail\":" + Json.quote(detail)
                + ",\"evidence\":" + Json.quote(evidence)
                + "}";
    }

    @Override
    public String toString() {
        return category + " " + tool + "/" + pass + (target.isEmpty() ? "" : " [" + target + "]")
                + ": " + detail;
    }
}
