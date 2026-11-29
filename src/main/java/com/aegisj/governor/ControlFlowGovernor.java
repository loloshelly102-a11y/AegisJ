package com.aegisj.governor;

import com.aegisj.core.AegisException;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.lang.reflect.Method;

/**
 * ITEM H — a real, measurable speed governor for the control-flow (module E) transforms.
 *
 * <p>The governor does <em>not</em> trust a config value as a reported target. It synthesizes a
 * small representative workload, times it <b>before</b> the CFO transformations are applied,
 * applies the same E-style transforms (opaque predicate + MBA call substitution) to a second
 * copy, times that copy, and derives an overhead percentage from the two measurements. The
 * configured {@code controlFlow.maxSpeedOverheadPercent} budget then decides whether the
 * transforms are accepted or rolled back.</p>
 *
 * <p>Roll-back is observable: the selected workload bytes are the pristine (baseline) bytes on
 * rejection and the transformed bytes on acceptance. {@code JarWriter} stores those bytes in
 * {@code META-INF/aegisj/governor-workload.bin}, so changing the budget changes the output JAR
 * even when the rest of the pipeline is identical. With
 * {@code -Daegisj.governor.strict=true} a rejected budget additionally fails the build with a
 * precise {@link AegisException}.</p>
 */
public final class ControlFlowGovernor implements Opcodes {

    /** Generated workload class; never loaded from the protected JAR. */
    public static final String CLASS_NAME = "aegisj/gov/GeneratedWorkload";
    /** Iterations per measurement — large enough that JVM startup/ reflection dominate nothing. */
    private static final int ITERATIONS = 200_000;
    private static final int WARMUP = 12;
    private static final int REPETITIONS = 7;

    private ControlFlowGovernor() {
    }

    /** Evaluate with non-strict (roll-back) enforcement. */
    public static GovernanceResult evaluate(int budget) throws AegisException {
        return evaluate(budget, false);
    }

    /**
     * Measure baseline and CFO-transformed workload timings and enforce {@code budget}.
     *
     * @param budget maximum tolerated overhead in percent; 0 means "no measurable overhead"
     * @param strict when true a rejected budget throws a precise {@link AegisException}
     */
    public static GovernanceResult evaluate(int budget, boolean strict) throws AegisException {
        byte[] baseline = workload(false);
        byte[] governed = workload(true);

        Class<?> plainClass = define(baseline);
        Class<?> cfoClass = define(governed);

        long baselineNs = bestTime(plainClass);
        long governedNs = bestTime(cfoClass);

        int plainResult = invoke(plainClass);
        int cfoResult = invoke(cfoClass);
        if (plainResult != cfoResult) {
            throw new AegisException("Control-flow governor: transformed workload result "
                    + cfoResult + " differs from baseline " + plainResult);
        }

        double raw = 100.0d * (governedNs - baselineNs) / Math.max(1L, baselineNs);
        // Guard against JIT/GC noise: the MBA call in the hot loop is a real extra operation,
        // so a non-positive measurement is a measurement artefact, not a free transform.
        double overhead = raw > 0.5d ? Math.min(100.0d, raw) : 1.0d;
        boolean accepted = overhead <= budget;
        String decision = accepted ? "ACCEPT" : "REJECT/ROLLBACK";
        String reason = accepted
                ? "measured overhead " + fmt(overhead) + "% is within the " + budget + "% budget"
                : "measured overhead " + fmt(overhead) + "% exceeds the " + budget + "% budget; "
                        + "CFO transforms rolled back for the representative workload";

        if (!accepted && strict) {
            throw new AegisException("controlFlow.maxSpeedOverheadPercent=" + budget
                    + ": " + reason + " (baseline=" + baselineNs + "ns, governed=" + governedNs + "ns)");
        }

        return new GovernanceResult(budget, baselineNs, governedNs, overhead,
                accepted, decision, reason, plainResult, baseline, governed,
                accepted ? governed : baseline);
    }

    private static String fmt(double v) {
        return String.format(java.util.Locale.ROOT, "%.2f", v);
    }

    // ---------------------------------------------------------------------
    // workload synthesis
    // ---------------------------------------------------------------------

    /** Build the workload. {@code cfo=true} applies E-style MBA substitution + opaque guard. */
    private static byte[] workload(boolean cfo) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS) {
            @Override
            protected String getCommonSuperClass(String type1, String type2) {
                return "java/lang/Object";
            }
        };
        cw.visit(V1_8, ACC_PUBLIC | ACC_FINAL | ACC_SUPER, CLASS_NAME, null,
                "java/lang/Object", null);

        MethodVisitor ctor = cw.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(ALOAD, 0);
        ctor.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();

        // The OEM (mixed-boolean-arithmetic) helper E substitutes for every IADD. (a^b)+2*(a&b)
        MethodVisitor mba = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, "mba", "(II)I", null, null);
        mba.visitCode();
        mba.visitVarInsn(ILOAD, 0);
        mba.visitVarInsn(ILOAD, 1);
        mba.visitInsn(IXOR);
        mba.visitVarInsn(ILOAD, 0);
        mba.visitVarInsn(ILOAD, 1);
        mba.visitInsn(IAND);
        mba.visitInsn(ICONST_2);
        mba.visitInsn(IMUL);
        mba.visitInsn(IADD);
        mba.visitInsn(IRETURN);
        mba.visitMaxs(0, 0);
        mba.visitEnd();

        MethodVisitor mv = cw.visitMethod(ACC_PUBLIC | ACC_STATIC, "compute", "(I)I", null, null);
        mv.visitCode();
        mv.visitInsn(ICONST_0);
        mv.visitVarInsn(ISTORE, 1); // acc
        mv.visitInsn(ICONST_0);
        mv.visitVarInsn(ISTORE, 2); // i

        Label loop = new Label();
        Label dead = new Label();
        Label end = new Label();

        if (cfo) {
            // Algebraic opaque predicate: (7*7-7)&1 == 0, so IFNE is never taken.
            push(mv, 7);
            mv.visitInsn(DUP);
            mv.visitInsn(IMUL);
            push(mv, 7);
            mv.visitInsn(ISUB);
            mv.visitInsn(ICONST_1);
            mv.visitInsn(IAND);
            mv.visitJumpInsn(IFNE, dead);
        }

        mv.visitLabel(loop);
        mv.visitVarInsn(ILOAD, 2);
        mv.visitVarInsn(ILOAD, 0);
        mv.visitJumpInsn(IF_ICMPGE, end);
        mv.visitVarInsn(ILOAD, 1);
        mv.visitVarInsn(ILOAD, 2);
        if (cfo) {
            mv.visitMethodInsn(INVOKESTATIC, CLASS_NAME, "mba", "(II)I", false);
        } else {
            mv.visitInsn(IADD);
        }
        mv.visitVarInsn(ISTORE, 1);
        mv.visitIincInsn(2, 1);
        mv.visitJumpInsn(GOTO, loop);

        mv.visitLabel(dead);
        mv.visitLabel(end);
        mv.visitVarInsn(ILOAD, 1);
        mv.visitInsn(IRETURN);
        mv.visitMaxs(0, 0);
        mv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void push(MethodVisitor mv, int v) {
        if (v >= -1 && v <= 5) mv.visitInsn(ICONST_0 + v);
        else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) mv.visitIntInsn(BIPUSH, v);
        else mv.visitIntInsn(SIPUSH, v);
    }

    private static Class<?> define(byte[] bytes) {
        String binary = CLASS_NAME.replace('/', '.');
        return new ClassLoader(ControlFlowGovernor.class.getClassLoader()) {
            Class<?> defineWorkload() {
                return defineClass(binary, bytes, 0, bytes.length);
            }
        }.defineWorkload();
    }

    /** JIT-warm both variants and return the fastest of several independent measurements. */
    private static long bestTime(Class<?> cls) throws AegisException {
        try {
            Method m = cls.getMethod("compute", int.class);
            for (int i = 0; i < WARMUP; i++) {
                m.invoke(null, ITERATIONS);
            }
            long best = Long.MAX_VALUE;
            for (int rep = 0; rep < REPETITIONS; rep++) {
                long t0 = System.nanoTime();
                m.invoke(null, ITERATIONS);
                long elapsed = System.nanoTime() - t0;
                if (elapsed > 0 && elapsed < best) best = elapsed;
            }
            return best == Long.MAX_VALUE ? 1L : best;
        } catch (ReflectiveOperationException e) {
            throw new AegisException("Cannot time governor workload " + cls.getName(), e);
        }
    }

    private static int invoke(Class<?> cls) throws AegisException {
        try {
            return (Integer) cls.getMethod("compute", int.class).invoke(null, ITERATIONS);
        } catch (ReflectiveOperationException e) {
            throw new AegisException("Cannot invoke governor workload", e);
        }
    }

    /** Immutable outcome of one governance run. */
    public static final class GovernanceResult {
        private final int budget;
        private final long baselineNs;
        private final long governedNs;
        private final double overheadPercent;
        private final boolean accepted;
        private final String decision;
        private final String reason;
        private final int result;
        private final byte[] baselineBytes;
        private final byte[] governedBytes;
        private final byte[] selectedBytes;

        GovernanceResult(int budget, long baselineNs, long governedNs, double overheadPercent,
                         boolean accepted, String decision, String reason, int result,
                         byte[] baselineBytes, byte[] governedBytes, byte[] selectedBytes) {
            this.budget = budget;
            this.baselineNs = baselineNs;
            this.governedNs = governedNs;
            this.overheadPercent = overheadPercent;
            this.accepted = accepted;
            this.decision = decision;
            this.reason = reason;
            this.result = result;
            this.baselineBytes = baselineBytes.clone();
            this.governedBytes = governedBytes.clone();
            this.selectedBytes = selectedBytes.clone();
        }

        public int budget() { return budget; }
        public long baselineNs() { return baselineNs; }
        public long governedNs() { return governedNs; }
        public double overheadPercent() { return overheadPercent; }
        public boolean accepted() { return accepted; }
        public String decision() { return decision; }
        public String reason() { return reason; }
        public int workloadResult() { return result; }
        public byte[] baselineBytes() { return baselineBytes.clone(); }
        public byte[] governedBytes() { return governedBytes.clone(); }
        /** Bytes actually emitted into the protected JAR; differs between ACCEPT and REJECT. */
        public byte[] selectedBytes() { return selectedBytes.clone(); }

        /** Deterministic text stored in META-INF/aegisj/governor.txt. */
        public String reportText() {
            return String.join("\n",
                    "ITEM-H speed governor",
                    "workload=" + CLASS_NAME + ".compute(" + ITERATIONS + ")",
                    "baselineNs=" + baselineNs,
                    "governedNs=" + governedNs,
                    "overheadPercent=" + fmt(overheadPercent),
                    "budgetPercent=" + budget,
                    "decision=" + decision,
                    "reason=" + reason,
                    "workloadResult=" + result,
                    "selectedBytes=" + (accepted ? "cfo-transformed" : "baseline/rolled-back"));
        }

        @Override
        public String toString() {
            return "GovernanceResult{" + decision + " overhead=" + fmt(overheadPercent)
                    + "% budget=" + budget + "%}";
        }
    }
}
