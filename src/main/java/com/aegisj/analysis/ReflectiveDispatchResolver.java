package com.aegisj.analysis;

import com.aegisj.core.Config;
import com.aegisj.ingest.Workspace;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.Frame;
import org.objectweb.asm.tree.analysis.Interpreter;
import org.objectweb.asm.tree.analysis.Value;

import java.util.List;

/**
 * Interprocedural string-taint analysis that resolves the dynamic dispatch the
 * legacy hand-written call graph cannot see.
 *
 * <p>The legacy scanner only looks for a literal immediately followed by a reflective
 * API call. It therefore misses names that are assembled at runtime, e.g.
 * {@code Class.forName(prefix + ".Impl" + suffix).getMethod(name).invoke(...)}.
 * This resolver runs a real data-flow analysis (ASM {@link Analyzer}) per method and
 * follows constant strings through concatenation (StringBuilder and indy string
 * concat), {@code Class.forName}, {@code getMethod}/{@code getDeclaredMethod},
 * {@code Method.invoke} and {@code MethodHandles.Lookup}. Every resolved target is
 * fed back into the shared {@link AnalysisResult} as a call-graph edge and a
 * reflection root, so trimming, renaming and string encryption all honour it.</p>
 */
public final class ReflectiveDispatchResolver {

    private ReflectiveDispatchResolver() {
    }

    /** Adds resolved reflective/MethodHandle edges to {@code result}; returns their count. */
    public static int resolve(Workspace ws, AnalysisResult result, Config config) {
        if (config != null && !config.analysis.resolveReflection && !config.analysis.taintStrings) {
            return 0;
        }
        int total = 0;
        for (ClassNode owner : ws.classes.values()) {
            for (MethodNode method : owner.methods) {
                if (method.instructions == null || method.instructions.size() == 0) continue;
                String caller = owner.name + "#" + method.name + method.desc;
                TaintInterpreter interpreter = new TaintInterpreter(ws, result, caller, config);
                try {
                    Analyzer<TaintValue> analyzer = new Analyzer<>(interpreter);
                    Frame<TaintValue>[] frames = analyzer.analyze(owner.name, method);
                    // Analysing all frames is what drives the interpreter's edge callback;
                    // keeping the array referenced documents that we consume the dataflow.
                    if (frames.length == 0) continue;
                } catch (RuntimeException | org.objectweb.asm.tree.analysis.AnalyzerException ignored) {
                    // A malformed or unsupported method must not abort the whole pipeline.
                    // The legacy scanner and Soot's CHA remain active for that method.
                }
                total += interpreter.resolvedEdges();
            }
        }
        return total;
    }

    // ------------------------------------------------------------------
    // Abstract domain
    // ------------------------------------------------------------------

    enum Kind { UNKNOWN, STRING, CLASS, METHOD, CONSTRUCTOR, HANDLE, OBJECT, BUILDER }

    static final class TaintValue implements Value {
        static final TaintValue UNKNOWN = new TaintValue(Kind.UNKNOWN, null, null, null, 1);
        static final TaintValue UNKNOWN_WIDE = new TaintValue(Kind.UNKNOWN, null, null, null, 2);

        final Kind kind;
        final int size;
        /** string constant, or accumulated builder text */
        final String text;
        /** class internal name for CLASS/OBJECT/CONSTRUCTOR/HANDLE, or owner for METHOD */
        final String owner;
        /** reflective method name for METHOD/HANDLE */
        final String name;

        private TaintValue(Kind kind, String text, String owner, String name, int size) {
            this.kind = kind;
            this.text = text;
            this.owner = owner;
            this.name = name;
            this.size = size;
        }

        @Override
        public int getSize() {
            return size;
        }

        static TaintValue string(String value) {
            return new TaintValue(Kind.STRING, value, null, null, 1);
        }

        static TaintValue clazz(String internalName) {
            return new TaintValue(Kind.CLASS, null, internalName, null, 1);
        }

        static TaintValue method(String owner, String name) {
            return new TaintValue(Kind.METHOD, null, owner, name, 1);
        }

        static TaintValue ctor(String owner) {
            return new TaintValue(Kind.CONSTRUCTOR, null, owner, null, 1);
        }

        static TaintValue handle(String owner, String name) {
            return new TaintValue(Kind.HANDLE, null, owner, name, 1);
        }

        static TaintValue object(String owner) {
            return new TaintValue(Kind.OBJECT, null, owner, null, 1);
        }

        static TaintValue builder(String value) {
            return new TaintValue(Kind.BUILDER, value, null, null, 1);
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) return true;
            if (!(other instanceof TaintValue v)) return false;
            if (kind != v.kind) return false;
            return java.util.Objects.equals(text, v.text)
                    && java.util.Objects.equals(owner, v.owner)
                    && java.util.Objects.equals(name, v.name);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(kind, text, owner, name);
        }

        @Override
        public String toString() {
            return kind + (text != null ? "(" + text + ")" : owner != null ? "(" + owner + "." + name + ")" : "");
        }
    }

    // ------------------------------------------------------------------
    // Dataflow interpreter
    // ------------------------------------------------------------------

    private static final class TaintInterpreter extends Interpreter<TaintValue> {
        private final Workspace ws;
        private final AnalysisResult result;
        private final String caller;
        private final Config config;
        private int resolvedEdges;

        TaintInterpreter(Workspace ws, AnalysisResult result, String caller, Config config) {
            super(org.objectweb.asm.Opcodes.ASM9);
            this.ws = ws;
            this.result = result;
            this.caller = caller;
            this.config = config;
        }

        int resolvedEdges() {
            return resolvedEdges;
        }

        @Override
        public TaintValue newValue(Type type) {
            if (type != null && (type.getSort() == Type.LONG || type.getSort() == Type.DOUBLE)) {
                return TaintValue.UNKNOWN_WIDE;
            }
            return TaintValue.UNKNOWN;
        }

        @Override
        public TaintValue newOperation(AbstractInsnNode insn) {
            int op = insn.getOpcode();
            if (op == org.objectweb.asm.Opcodes.LDC) {
                Object cst = ((LdcInsnNode) insn).cst;
                if (cst instanceof String s) return TaintValue.string(s);
                if (cst instanceof Type t && t.getSort() == Type.OBJECT) {
                    return TaintValue.clazz(t.getInternalName());
                }
            }
            if (insn instanceof TypeInsnNode typeInsn && op == org.objectweb.asm.Opcodes.NEW) {
                String name = typeInsn.desc;
                if ("java/lang/StringBuilder".equals(name) || "java/lang/StringBuffer".equals(name)) {
                    return TaintValue.builder("");
                }
                return TaintValue.object(name);
            }
            return TaintValue.UNKNOWN;
        }

        @Override
        public TaintValue copyOperation(AbstractInsnNode insn, TaintValue value) {
            return value;
        }

        @Override
        public TaintValue unaryOperation(AbstractInsnNode insn, TaintValue value) {
            int op = insn.getOpcode();
            if (op == org.objectweb.asm.Opcodes.CHECKCAST) return value;
            return TaintValue.UNKNOWN;
        }

        @Override
        public TaintValue binaryOperation(AbstractInsnNode insn, TaintValue a, TaintValue b) {
            return TaintValue.UNKNOWN;
        }

        @Override
        public TaintValue ternaryOperation(AbstractInsnNode insn, TaintValue a, TaintValue b, TaintValue c) {
            return TaintValue.UNKNOWN;
        }

        @Override
        public TaintValue naryOperation(AbstractInsnNode insn, List<? extends TaintValue> values) {
            if (insn instanceof InvokeDynamicInsnNode indy) {
                return concat(indy, values);
            }
            if (!(insn instanceof MethodInsnNode call)) return TaintValue.UNKNOWN;
            String owner = call.owner;
            String name = call.name;
            TaintValue receiver = values.isEmpty() ? TaintValue.UNKNOWN : values.get(0);

            // StringBuilder/StringBuffer.append(...).toString()
            if ("java/lang/StringBuilder".equals(owner) || "java/lang/StringBuffer".equals(owner)) {
                if ("<init>".equals(name) && receiver.kind == Kind.BUILDER) {
                    return TaintValue.builder(values.size() > 1 ? textOf(values.get(1)) : "");
                }
                if ("append".equals(name) && receiver.kind == Kind.BUILDER) {
                    return TaintValue.builder(receiver.text + (values.size() > 1 ? textOf(values.get(1)) : "null"));
                }
                if ("toString".equals(name) && receiver.kind == Kind.BUILDER) {
                    return TaintValue.string(receiver.text);
                }
            }
            if ("java/lang/String".equals(owner) && "valueOf".equals(name)
                    && !values.isEmpty() && values.get(0).kind == Kind.STRING) {
                return values.get(0);
            }

            // Class.forName(String) / Class.forName(String, boolean, ClassLoader)
            if ("java/lang/Class".equals(owner) && "forName".equals(name)
                    && !values.isEmpty() && values.get(0).kind == Kind.STRING) {
                return TaintValue.clazz(normalize(values.get(0).text));
            }
            if ("java/lang/Class".equals(owner) && (name.equals("getMethod") || name.equals("getDeclaredMethod"))
                    && receiver.kind == Kind.CLASS && values.size() > 1 && values.get(1).kind == Kind.STRING) {
                return TaintValue.method(receiver.owner, values.get(1).text);
            }
            if ("java/lang/Class".equals(owner)
                    && (name.equals("getConstructor") || name.equals("getDeclaredConstructor"))
                    && receiver.kind == Kind.CLASS) {
                return TaintValue.ctor(receiver.owner);
            }
            if ("java/lang/Class".equals(owner) && "newInstance".equals(name)
                    && receiver.kind == Kind.CLASS) {
                return TaintValue.object(receiver.owner);
            }
            if ("java/lang/reflect/Constructor".equals(owner) && "newInstance".equals(name)
                    && receiver.kind == Kind.CONSTRUCTOR) {
                return TaintValue.object(receiver.owner);
            }

            // Method.invoke / MethodHandle.invokeExact
            if ("java/lang/reflect/Method".equals(owner) && "invoke".equals(name)
                    && receiver.kind == Kind.METHOD) {
                record(receiver.owner, receiver.name);
            }
            if ("java/lang/invoke/MethodHandle".equals(owner)
                    && (name.equals("invokeExact") || name.equals("invoke") || name.equals("invokeWithArguments"))
                    && receiver.kind == Kind.HANDLE) {
                record(receiver.owner, receiver.name);
            }
            if ("java/lang/invoke/MethodHandles$Lookup".equals(owner) && name.startsWith("find")
                    && values.size() > 2 && values.get(1).kind == Kind.CLASS
                    && values.get(2).kind == Kind.STRING) {
                return TaintValue.handle(values.get(1).owner, values.get(2).text);
            }

            return TaintValue.UNKNOWN;
        }

        @Override
        public void returnOperation(AbstractInsnNode insn, TaintValue value, TaintValue expected) {
            // no-op
        }

        @Override
        public TaintValue merge(TaintValue a, TaintValue b) {
            if (a.equals(b)) return a;
            return TaintValue.UNKNOWN;
        }

        private TaintValue concat(InvokeDynamicInsnNode indy, List<? extends TaintValue> values) {
            if (indy.bsm == null || !"java/lang/invoke/StringConcatFactory".equals(indy.bsm.getOwner())) {
                return TaintValue.UNKNOWN;
            }
            String recipe = indy.bsmArgs.length > 0 && indy.bsmArgs[0] instanceof String s ? s : null;
            if (recipe == null) return TaintValue.UNKNOWN;
            StringBuilder out = new StringBuilder();
            int valueIndex = 0;
            int constIndex = 1;
            for (int i = 0; i < recipe.length(); i++) {
                char c = recipe.charAt(i);
                if (c == '\u0001') {
                    if (valueIndex >= values.size()) return TaintValue.UNKNOWN;
                    out.append(textOf(values.get(valueIndex++)));
                } else if (c == '\u0002') {
                    if (constIndex >= indy.bsmArgs.length) return TaintValue.UNKNOWN;
                    out.append(String.valueOf(indy.bsmArgs[constIndex++]));
                } else {
                    out.append(c);
                }
            }
            return TaintValue.string(out.toString());
        }

        private static String textOf(TaintValue value) {
            return value.kind == Kind.STRING || value.kind == Kind.BUILDER
                    ? value.text : "null";
        }

        /** Converts a binary/descriptor class name into the JVM internal form. */
        private static String normalize(String raw) {
            String value = raw == null ? "" : raw.trim();
            if (value.startsWith("L") && value.endsWith(";") && value.length() > 2) {
                value = value.substring(1, value.length() - 1);
            }
            if (value.endsWith(".class")) value = value.substring(0, value.length() - 6);
            return value.replace('.', '/');
        }

        /** Publishes every method matching the reflective name as a reachable callee. */
        private void record(String className, String methodName) {
            String internal = normalize(className);
            ClassNode target = ws.classes.get(internal);
            if (target == null || methodName == null || methodName.startsWith("<")) return;
            if (config != null && config.analysis.taintStrings == false
                    && config.analysis.resolveReflection == false) return;
            boolean matched = false;
            for (MethodNode m : target.methods) {
                if (!m.name.equals(methodName)) continue;
                String callee = internal + "#" + m.name + m.desc;
                result.addEdge(caller, callee);
                result.reachableMethods.add(callee);
                result.reflectionStrings.add(m.name);
                result.reflectionStrings.add(internal);
                matched = true;
            }
            result.entryClasses.add(internal);
            if (matched) resolvedEdges++;
        }
    }
}
