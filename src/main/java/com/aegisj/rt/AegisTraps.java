package com.aegisj.rt;

/**
 * Runtime helpers used by the decompiler-trap and method-extraction passes.
 *
 * <p>Every method in this class is <strong>semantically transparent</strong>: it computes
 * exactly what the bytecode it replaces computed. That is the whole point of the trap
 * transforms - the program behaves identically, but the static reader has to resolve an
 * {@code invokedynamic} call site (whose bootstrap argument is encrypted) before it can
 * see that the sequence is an identity function.</p>
 *
 * <p>The helpers are reached through the shared {@code com/aegisj/rt/AegisBSM} bootstrap,
 * so a call site looks like this:</p>
 *
 * <pre>
 *   invokedynamic aegisj$id(I)I
 *       // BSM static argument 0: encrypted "com/aegisj/rt/AegisTraps::aegisj$id"
 * </pre>
 *
 * <p>which no decompiler can resolve without the protector's runtime and its protection
 * seed.</p>
 *
 * <p>The class is part of the injected runtime package: it is copied into the protected
 * JAR by {@code com.aegisj.util.Injector} and is renamed together with the rest of the
 * protector when structure hiding is enabled.</p>
 */
public final class AegisTraps {

    private AegisTraps() {
    }

    // -----------------------------------------------------------------
    // Identity helpers
    // -----------------------------------------------------------------

    /** Returns {@code value} unchanged. */
    public static int aegisj$idInt(int value) {
        return value;
    }

    /** Returns {@code value} unchanged. */
    public static long aegisj$idLong(long value) {
        return value;
    }

    /** Returns {@code value} unchanged. */
    public static Object aegisj$idObject(Object value) {
        return value;
    }

    /** Does nothing. Used as the body of the nested {@code finally} layers. */
    public static void aegisj$noop() {
        // intentionally empty
    }

    // -----------------------------------------------------------------
    // Comparison helpers (exact LCMP / FCMPL / FCMPG / DCMPL / DCMPG semantics)
    // -----------------------------------------------------------------

    /** Exactly {@code LCMP}: -1, 0 or 1. */
    public static int aegisj$cmpLong(long first, long second) {
        if (first > second) return 1;
        if (first < second) return -1;
        return 0;
    }

    /** Exactly {@code FCMPL}: NaN yields -1, +0.0 and -0.0 compare equal. */
    public static int aegisj$cmpFloatL(float first, float second) {
        if (Float.isNaN(first) || Float.isNaN(second)) return -1;
        if (first > second) return 1;
        if (first < second) return -1;
        return 0;
    }

    /** Exactly {@code FCMPG}: NaN yields +1, +0.0 and -0.0 compare equal. */
    public static int aegisj$cmpFloatG(float first, float second) {
        if (Float.isNaN(first) || Float.isNaN(second)) return 1;
        if (first > second) return 1;
        if (first < second) return -1;
        return 0;
    }

    /** Exactly {@code DCMPL}: NaN yields -1, +0.0 and -0.0 compare equal. */
    public static int aegisj$cmpDoubleL(double first, double second) {
        if (Double.isNaN(first) || Double.isNaN(second)) return -1;
        if (first > second) return 1;
        if (first < second) return -1;
        return 0;
    }

    /** Exactly {@code DCMPG}: NaN yields +1, +0.0 and -0.0 compare equal. */
    public static int aegisj$cmpDoubleG(double first, double second) {
        if (Double.isNaN(first) || Double.isNaN(second)) return 1;
        if (first > second) return 1;
        if (first < second) return -1;
        return 0;
    }

    // -----------------------------------------------------------------
    // Operator helpers
    // -----------------------------------------------------------------

    /** Exactly {@code INSTANCEOF}: {@code type.isInstance(value)}. */
    public static boolean aegisj$instanceOf(Object value, Class<?> type) {
        return type.isInstance(value);
    }

    /**
     * Exactly {@code String.equals(Object)} with a hash pre-check.
     *
     * <p>{@code String} is final, so {@code hashCode} cannot be overridden and the hash
     * comparison is a sound fast path: equal strings always have equal hashes, and the
     * {@code equals} call still decides the result. A null receiver throws, exactly like
     * the original virtual call did.</p>
     */
    public static boolean aegisj$strEquals(String self, Object other) {
        if (self == null) {
            throw new NullPointerException("Cannot invoke \"String.equals(Object)\" because \"self\" is null");
        }
        if (other == null) return false;
        if (!(other instanceof String)) return false;
        String typed = (String) other;
        if (self.hashCode() != typed.hashCode()) return false;
        return self.equals(typed);
    }

    // -----------------------------------------------------------------
    // Reflection member filters (P57)
    // -----------------------------------------------------------------

    /**
     * Removes the members the protector injected from a declared-field array.
     *
     * <p>An injected member is recognised by the per-build <strong>name suffix</strong> the
     * structure remapper appends to every planted name. The suffix is derived from the
     * protection seed, so it is not a fixed fingerprint: two builds share no marker, and the
     * artifact carries no runtime annotation that names the protector. A build without
     * structure hiding keeps the raw {@code aj$}/{@code aegisj$} prefixes, which the same
     * test recognises.</p>
     *
     * <p>The filter is a no-op when nothing is marked, so an application without injected
     * members keeps the very same array instance (identity is observable).</p>
     */
    public static java.lang.reflect.Field[] filterFields(java.lang.reflect.Field[] members) {
        if (members == null || members.length == 0) return members;
        int kept = 0;
        for (java.lang.reflect.Field member : members) {
            if (!injected(member == null ? null : member.getName())) kept++;
        }
        if (kept == members.length) return members;
        java.lang.reflect.Field[] out = new java.lang.reflect.Field[kept];
        int at = 0;
        for (java.lang.reflect.Field member : members) {
            if (!injected(member == null ? null : member.getName())) out[at++] = member;
        }
        return out;
    }

    /** Removes the methods the protector injected from a declared-method array. */
    public static java.lang.reflect.Method[] filterMethods(java.lang.reflect.Method[] members) {
        if (members == null || members.length == 0) return members;
        int kept = 0;
        for (java.lang.reflect.Method member : members) {
            if (!injected(member == null ? null : member.getName())) kept++;
        }
        if (kept == members.length) return members;
        java.lang.reflect.Method[] out = new java.lang.reflect.Method[kept];
        int at = 0;
        for (java.lang.reflect.Method member : members) {
            if (!injected(member == null ? null : member.getName())) out[at++] = member;
        }
        return out;
    }

    /** Removes the constructors the protector injected from a declared-constructor array. */
    public static java.lang.reflect.Constructor<?>[] filterConstructors(
            java.lang.reflect.Constructor<?>[] members) {
        if (members == null || members.length == 0) return members;
        int kept = 0;
        for (java.lang.reflect.Constructor<?> member : members) {
            if (!injected(member == null ? null : member.getName())) kept++;
        }
        if (kept == members.length) return members;
        java.lang.reflect.Constructor<?>[] out = new java.lang.reflect.Constructor<?>[kept];
        int at = 0;
        for (java.lang.reflect.Constructor<?> member : members) {
            if (!injected(member == null ? null : member.getName())) out[at++] = member;
        }
        return out;
    }

    /**
     * True when the member name carries the protector's per-build marker.
     *
     * <p>Recognises both forms: the suffixed neutral name a structure-hidden build produces,
     * and the raw planted prefix a build without structure hiding keeps.</p>
     */
    private static boolean injected(String name) {
        if (name == null || name.isEmpty()) return false;
        String marker = marker();
        if (!marker.isEmpty() && name.endsWith("$" + marker)) return true;
        if (name.startsWith("aj$")) return name.length() > 3;
        if (!name.startsWith("aegisj") || name.length() <= 6) return false;
        char next = name.charAt(6);
        return next == '$' || Character.isUpperCase(next);
    }

    /**
     * The per-build member marker.
     *
     * <p>The literal below is a placeholder: {@code Injector} replaces it with the marker
     * derived from the protection seed before the artifact is written. A method (rather than
     * a constant field) is used because {@code javac} inlines {@code static final} string
     * constants at their use sites, which would freeze the placeholder.</p>
     */
    private static String marker() {
        return "\u0000aegisj-member-marker";
    }

    // -----------------------------------------------------------------
    // Opaque seed loader
    // -----------------------------------------------------------------

    /**
     * A switch-based seed loader (skidfuscator {@code SwitchSeedLoaderRenderer}).
     *
     * <p>The value is produced by a {@code tableswitch}/{@code lookupswitch} rather than by
     * a field read or a constant, so a reader that only understands constants and field
     * loads cannot fold the predicate that uses it. The result never depends on the
     * argument: the four cases return four different constants and the default returns a
     * fifth, so the caller always receives a stable, non-zero seed.</p>
     */
    public static int aegisj$switchSeed(int key) {
        switch (key) {
            case 0:
                return 0x5bd1e995;
            case 1:
                return 0x1f123bb5;
            case 2:
                return 0x27d4eb2f;
            case 3:
                return 0x165667b1;
            default:
                return 0x9e3779b9;
        }
    }
}
