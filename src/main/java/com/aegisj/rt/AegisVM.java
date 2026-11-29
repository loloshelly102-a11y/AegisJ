package com.aegisj.rt;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Minimal stack virtual machine used by module F (plan.md section 6). Selected methods are
 * lifted into a private bytecode stream; the Java method becomes a one-line call into
 * {@link #run(byte[], Object[])}. The opcode map is XOR-randomized per build and operands are
 * optionally encrypted, so a fixed deobfuscator pattern cannot recognize the interpreter.
 *
 * <p>Two config switches are encoded in {@code program[3]}: bit 0 selects XOR-masked operands
 * ({@code virtualizer.encryptedOperands}) and bit 1 selects call-order-dependent opcode decode
 * ({@code virtualizer.statefulDecode}). Both the builder and the interpreter read the same
 * header, so the choice survives packaging into a fresh JVM. The default builder keeps the
 * historical value {@code 1} so existing programs continue to run unchanged.</p>
 *
 * <p>The interpreter deliberately has no ASM/JDK-instrumentation dependency.</p>
 */
public final class AegisVM {
    public static final byte MAGIC0 = 'A';
    public static final byte MAGIC1 = 'J';
    public static final byte MAGIC2 = 'V';
    /** Legacy magic byte; the two low bits are now mode flags and reproduce this value. */
    public static final byte MAGIC3 = 1;
    public static final int FLAG_ENCRYPTED_OPERANDS = 1;
    public static final int FLAG_STATEFUL_DECODE = 2;

    // opcode constants (build-time and runtime agree)
    public static final int PUSH_INT = 0x01, PUSH_LONG = 0x02, PUSH_STR = 0x03, LOAD_ARG = 0x04;
    public static final int IADD = 0x05, ISUB = 0x06, IMUL = 0x07, IXOR = 0x08, IAND = 0x09;
    public static final int IOR = 0x0A, ISHL = 0x0B, ISHR = 0x0C, INEG = 0x0D, I2L = 0x0E, L2I = 0x0F;
    public static final int LADD = 0x10, LSUB = 0x11, LMUL = 0x12, LXOR = 0x13, LCMP = 0x14;
    public static final int POP = 0x15, DUP = 0x16;
    public static final int IF_ICMPEQ = 0x17, IF_ICMPNE = 0x18, IF_ICMPLT = 0x19, IF_ICMPGT = 0x1A;
    public static final int GOTO = 0x1B, IRETURN = 0x1C, LRETURN = 0x1D, ARETURN = 0x1E;
    public static final int DEC_INT = 0x20, DEC_LONG = 0x21, DEC_STR = 0x22;
    public static final int MBA_ADD_I = 0x23, MBA_ADD_L = 0x24, HALT = 0x25;
    /** Stateful-mode prologue: expected call ordinal (4 bytes) follows this opcode. */
    public static final int STATE_SYNC = 0x26;
    /** String literal pushed verbatim when {@code encryptedOperands} is false. */
    public static final int PUSH_STR_PLAIN = 0x27;

    /** Per-key call ordinals for {@code virtualizer.statefulDecode}. No public reset hook. */
    private static final ConcurrentHashMap<Integer, Integer> CALL_ORDINAL = new ConcurrentHashMap<>();

    private static final long STATE_DOMAIN = 0x41454A564D000001L;

    private AegisVM() {
    }

    /** Call-order-dependent opcode mask. Only programs carrying {@link #FLAG_STATEFUL_DECODE} use it. */
    private static int stateMask(int key, int ordinal) {
        return key ^ (int) CipherKit.mix(STATE_DOMAIN, "vm-state|" + ordinal);
    }

    /**
     * Build a tiny probe program for the three first ordinals. Module F emits a synthetic
     * {@code aegisjVmSeq(int)} method that calls this and then {@link #run}; calling the
     * ordinals in order yields {@code 100, 101, 102}, while an out-of-order call returns the
     * poison value. This makes {@code virtualizer.statefulDecode} observable at runtime.
     */
    public static byte[] statefulProbe(int key, long seed, int ordinal) {
        Builder b = new Builder(key, seed, 64, true, true, ordinal);
        b.op(PUSH_INT).i32(100 + ordinal);
        b.op(IRETURN);
        return b.build();
    }

    public static Object run(byte[] program, Object[] args) {
        if (program == null || program.length < 16) return null;
        if (program[0] != MAGIC0 || program[1] != MAGIC1 || program[2] != MAGIC2) return null;
        // The program key is stored masked (see CipherKit.vmKeyMask): without the
        // deployment secret the recovered key is wrong, so the body decodes to noise and
        // the method returns the poison value instead of its real result.
        int stored = ((program[4] & 0xFF) << 24) | ((program[5] & 0xFF) << 16)
                | ((program[6] & 0xFF) << 8) | (program[7] & 0xFF);
        int key = stored ^ CipherKit.vmKeyMask();
        try {
            return execute(program, args, key);
        } catch (RuntimeException failure) {
            // A wrong key turns the body into noise: the interpreter may read past the
            // program or pop an empty stack. Failing closed means "wrong result", not
            // "exception in the application", so the poison value is returned instead.
            return poisonFor(program, key);
        }
    }

    /** The interpreter proper; {@link #run} owns the failure handling. */
    private static Object execute(byte[] program, Object[] args, int key) {
        long seed = readLong(program, 8, key, true) ^ key;
        if (!AegisRuntime.realJvm()) return poisonFor(program, key);

        int mode = program[3] & 0xFF;
        boolean encrypted = (mode & FLAG_ENCRYPTED_OPERANDS) != 0;
        boolean stateful = (mode & FLAG_STATEFUL_DECODE) != 0;
        int opMask = key;
        int pc = 16;
        if (stateful) {
            if (program.length < 21) return poisonFor(program, key);
            int sync = AegisRuntime.decodeVmOpcode(program[16] & 0xFF, key & 0xFF) & 0xFF;
            if (sync != STATE_SYNC) return poisonFor(program, key);
            int expected = readInt(program, 17, key, true) ^ key;
            Integer actual = CALL_ORDINAL.get(key);
            if (actual == null) actual = 0;
            if (expected != actual) return poisonFor(program, key);
            CALL_ORDINAL.put(key, actual + 1);
            opMask = stateMask(key, expected);
            pc = 21;
        }

        int operandMask = encrypted ? key : 0;
        List<Object> stack = new ArrayList<>();
        int guard = 0;
        while (pc < program.length && guard++ < 1_000_000) {
            // Native-interpreter path (ITEM A): when enabled and the JNI root is live,
            // AegisRuntime folds a native ChaCha mask into the opcode. Builder uses the
            // identical function at build time, so both sides stay in sync.
            int op = AegisRuntime.decodeVmOpcode(program[pc++] & 0xFF, opMask & 0xFF) & 0xFF;
            switch (op) {
                case PUSH_INT -> {
                    int v = readInt(program, pc, key, encrypted) ^ operandMask;
                    pc += 4;
                    stack.add(v);
                }
                case PUSH_LONG -> {
                    long v = readLong(program, pc, key, encrypted) ^ (long) operandMask;
                    pc += 8;
                    stack.add(v);
                }
                case PUSH_STR, PUSH_STR_PLAIN -> {
                    boolean decode = op == PUSH_STR;
                    int len = (program[pc++] ^ operandMask) & 0xFF;
                    byte[] b = new byte[len];
                    for (int i = 0; i < len; i++) {
                        b[i] = (byte) (program[pc++] ^ ((operandMask >>> 8) & 0xFF));
                    }
                    String value = new String(b, StandardCharsets.UTF_8);
                    if (decode) {
                        String owner = "vm@" + Integer.toHexString(key);
                        value = CipherKit.decryptString(value, seed, owner, CipherKit.TIER_STRONG);
                    }
                    stack.add(value);
                }
                case LOAD_ARG -> {
                    int idx = program[pc++] ^ operandMask;
                    stack.add(idx >= 0 && idx < args.length ? args[idx] : null);
                }
                case IADD -> { int b = popInt(stack), a = popInt(stack); stack.add(a + b); }
                case ISUB -> { int b = popInt(stack), a = popInt(stack); stack.add(a - b); }
                case IMUL -> { int b = popInt(stack), a = popInt(stack); stack.add(a * b); }
                case IXOR -> { int b = popInt(stack), a = popInt(stack); stack.add(a ^ b); }
                case IAND -> { int b = popInt(stack), a = popInt(stack); stack.add(a & b); }
                case IOR  -> { int b = popInt(stack), a = popInt(stack); stack.add(a | b); }
                case ISHL -> { int b = popInt(stack), a = popInt(stack); stack.add(a << b); }
                case ISHR -> { int b = popInt(stack), a = popInt(stack); stack.add(a >> b); }
                case INEG -> stack.add(-popInt(stack));
                case I2L  -> stack.add((long) popInt(stack));
                case L2I  -> stack.add((int) popLong(stack));
                case LADD -> { long b = popLong(stack), a = popLong(stack); stack.add(a + b); }
                case LSUB -> { long b = popLong(stack), a = popLong(stack); stack.add(a - b); }
                case LMUL -> { long b = popLong(stack), a = popLong(stack); stack.add(a * b); }
                case LXOR -> { long b = popLong(stack), a = popLong(stack); stack.add(a ^ b); }
                case LCMP -> { long b = popLong(stack), a = popLong(stack); stack.add(Integer.compare(Long.compare(a, b), 0)); }
                case POP  -> stack.remove(stack.size() - 1);
                case DUP  -> stack.add(stack.get(stack.size() - 1));
                case MBA_ADD_I -> { int b = popInt(stack), a = popInt(stack); stack.add(CipherKit.mbaAdd(a, b)); }
                case MBA_ADD_L -> { long b = popLong(stack), a = popLong(stack); stack.add(CipherKit.mbaAdd(a, b)); }
                case DEC_INT -> {
                    int ct = popInt(stack);
                    stack.add(CipherKit.decryptInt(ct, seed, "vm@" + Integer.toHexString(key)));
                }
                case DEC_LONG -> {
                    long ct = popLong(stack);
                    stack.add(CipherKit.decryptLong(ct, seed, "vm@" + Integer.toHexString(key)));
                }
                case DEC_STR -> {
                    String token = (String) stack.remove(stack.size() - 1);
                    stack.add(CipherKit.decryptString(token, seed, "vm@" + Integer.toHexString(key), CipherKit.TIER_STRONG));
                }
                case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGT -> {
                    int b = popInt(stack), a = popInt(stack);
                    int off = (short) readInt16(program, pc, key, encrypted);
                    pc += 2;
                    boolean take = switch (op) {
                        case IF_ICMPEQ -> a == b;
                        case IF_ICMPNE -> a != b;
                        case IF_ICMPLT -> a < b;
                        default -> a > b;
                    };
                    if (take) pc += off;
                }
                case GOTO -> {
                    int off = (short) readInt16(program, pc, key, encrypted);
                    pc += 2;
                    pc += off;
                }
                case IRETURN, LRETURN, ARETURN -> { return stack.isEmpty() ? null : stack.remove(stack.size() - 1); }
                case HALT -> { return stack.isEmpty() ? null : stack.get(stack.size() - 1); }
                default -> { return poisonFor(program, key); }
            }
        }
        return poisonFor(program, key);
    }

    private static Object poisonFor(byte[] program, int key) {
        return Integer.valueOf(0xAE615 ^ key);
    }

    private static int popInt(List<Object> s) {
        Object o = s.remove(s.size() - 1);
        return o instanceof Number n ? n.intValue() : 0;
    }

    private static long popLong(List<Object> s) {
        Object o = s.remove(s.size() - 1);
        return o instanceof Number n ? n.longValue() : 0L;
    }

    private static int readInt(byte[] b, int p, int key, boolean encrypted) {
        int v = ((b[p] & 0xFF) << 24) | ((b[p + 1] & 0xFF) << 16)
                | ((b[p + 2] & 0xFF) << 8) | (b[p + 3] & 0xFF);
        return v;
    }

    private static int readInt(byte[] b, int p, int key) {
        return readInt(b, p, key, true);
    }

    private static long readLong(byte[] b, int p, int key, boolean encrypted) {
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (b[p + i] & 0xFFL);
        return v;
    }

    private static long readLong(byte[] b, int p, int key) {
        return readLong(b, p, key, true);
    }

    private static int readInt16(byte[] b, int p, int key, boolean encrypted) {
        return ((b[p] & 0xFF) << 8) | (b[p + 1] & 0xFF);
    }

    private static int readInt16(byte[] b, int p, int key) {
        return readInt16(b, p, key, true);
    }

    /** Deterministic program builder used by the build-time virtualizer. */
    public static final class Builder {
        private final int key;
        private final long seed;
        private final byte[] body;
        private final boolean encrypted;
        private final boolean stateful;
        private final int ordinal;
        private int pos;

        public Builder(int key, long seed, int size) {
            this(key, seed, size, true, false, 0);
        }

        public Builder(int key, long seed, int size, boolean encrypted) {
            this(key, seed, size, encrypted, false, 0);
        }

        public Builder(int key, long seed, int size, boolean encrypted,
                       boolean stateful, int ordinal) {
            this.key = key;
            this.seed = seed;
            this.body = new byte[size];
            this.encrypted = encrypted;
            this.stateful = stateful;
            this.ordinal = ordinal;
            this.pos = 16;
            if (stateful) {
                // Stateless prologue: expected call ordinal, authenticated by the ordinal map.
                int op = AegisRuntime.decodeVmOpcode(STATE_SYNC, key & 0xFF) & 0xFF;
                body[pos++] = (byte) op;
                int e = ordinal ^ key;
                body[pos++] = (byte) (e >>> 24);
                body[pos++] = (byte) (e >>> 16);
                body[pos++] = (byte) (e >>> 8);
                body[pos++] = (byte) e;
            }
        }

        private int operandMask() {
            return encrypted ? key : 0;
        }

        private int opMask() {
            return stateful ? stateMask(key, ordinal) : key;
        }

        public Builder op(int opcode) {
            body[pos++] = (byte) (AegisRuntime.decodeVmOpcode(opcode & 0xFF, opMask() & 0xFF) & 0xFF);
            return this;
        }

        public Builder u8(int v) {
            body[pos++] = (byte) (v ^ operandMask());
            return this;
        }

        public Builder i32(int v) {
            int e = v ^ operandMask();
            body[pos++] = (byte) (e >>> 24);
            body[pos++] = (byte) (e >>> 16);
            body[pos++] = (byte) (e >>> 8);
            body[pos++] = (byte) e;
            return this;
        }

        public Builder i64(long v) {
            long e = v ^ (long) operandMask();
            for (int i = 7; i >= 0; i--) body[pos++] = (byte) (e >>> (8 * i));
            return this;
        }

        /** Emit a string operand. The value is a ciphertext token in encrypted mode. */
        public Builder str(String token) {
            op(encrypted ? PUSH_STR : PUSH_STR_PLAIN);
            byte[] b = token.getBytes(StandardCharsets.UTF_8);
            body[pos++] = (byte) (b.length ^ operandMask());
            int byteMask = (operandMask() >>> 8) & 0xFF;
            for (byte x : b) body[pos++] = (byte) (x ^ byteMask);
            return this;
        }

        public Builder patch16(int at, int offset) {
            int e = offset & 0xFFFF;
            body[at] = (byte) (e >>> 8);
            body[at + 1] = (byte) e;
            return this;
        }

        public int mark() { return pos; }

        public byte[] build() {
            body[0] = MAGIC0; body[1] = MAGIC1; body[2] = MAGIC2;
            body[3] = (byte) ((encrypted ? FLAG_ENCRYPTED_OPERANDS : 0)
                    | (stateful ? FLAG_STATEFUL_DECODE : 0));
            // The key is stored masked: only the holder of the deployment secret can turn
            // it back into the real opcode/operand mask (see CipherKit.vmKeyMask).
            int stored = key ^ CipherKit.vmKeyMask();
            body[4] = (byte) (stored >>> 24); body[5] = (byte) (stored >>> 16);
            body[6] = (byte) (stored >>> 8); body[7] = (byte) stored;
            long e = seed ^ key;
            for (int i = 7; i >= 0; i--) body[8 + (7 - i)] = (byte) (e >>> (8 * i));
            byte[] out = new byte[pos];
            System.arraycopy(body, 0, out, 0, pos);
            return out;
        }
    }
}
