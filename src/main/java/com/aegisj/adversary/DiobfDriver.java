package com.aegisj.adversary;

import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.nio.file.Path;
import java.util.function.Supplier;

/**
 * Reflection driver for the vendored Diobf deobfuscator. Kept free of compile-time Diobf
 * dependencies so the AegisJ jar builds even before the adversary tools are vendored.
 *
 * <p>Usage: {@code java -cp <aegisj.jar>;<diobf.jar>;<deps> com.aegisj.adversary.DiobfDriver
 * <input.jar> <output.jar> <TransformerFQCN>}</p>
 */
public final class DiobfDriver {
    private DiobfDriver() {
    }

    public static void main(String[] args) {
        if (args.length < 3) {
            System.out.println("DIOBF-RESULT|ABORTED|usage: <input> <output> <transformerFQCN>");
            return;
        }
        String status = "ABORTED";
        String detail = "";
        try {
            Class<?> transformerClass = Class.forName(args[2]);
            Object transformer = instantiate(transformerClass);
            Class<?> transformerBase = Class.forName("uwu.narumi.deobfuscator.api.transformer.Transformer");

            Class<?> optionsClass = Class.forName("uwu.narumi.deobfuscator.api.context.DeobfuscatorOptions");
            Object builder = optionsClass.getMethod("builder").invoke(null);
            invoke(builder, "inputJar", Path.class, Path.of(args[0]));
            invoke(builder, "outputJar", Path.class, Path.of(args[1]));
            invoke(builder, "continueOnError");
            invoke(builder, "noStacktraces");

            Class<?> supplierClass = Class.forName("java.util.function.Supplier");
            Object suppliers = Array.newInstance(supplierClass, 1);
            Array.set(suppliers, 0, (Supplier<Object>) () -> transformer);
            invoke(builder, "transformers", suppliers.getClass(), suppliers);
            Object options = builder.getClass().getMethod("build").invoke(builder);

            Class<?> deobfClass = Class.forName("uwu.narumi.deobfuscator.Deobfuscator");
            Object deobf = deobfClass.getMethod("from", optionsClass).invoke(null, options);
            deobf.getClass().getMethod("start").invoke(deobf);
            status = "OK";
            try {
                Object changes = transformerBase.getMethod("getChangesCount").invoke(transformer);
                detail = "changed=" + changes;
            } catch (Exception ignored) {
                detail = "completed";
            }
        } catch (Throwable t) {
            Throwable root = t;
            while (root.getCause() != null && root.getCause() != root) root = root.getCause();
            detail = root.getClass().getSimpleName() + ": " + String.valueOf(root.getMessage());
        }
        System.out.println("DIOBF-RESULT|" + status + "|" + detail.replace('|', '/').replace('\n', ' '));
    }

    private static Object instantiate(Class<?> cls) throws Exception {
        try {
            return cls.getConstructor().newInstance();
        } catch (NoSuchMethodException ignored) {
            // fall through to common one-argument pipeline constructors
        }
        for (Class<?> argType : new Class<?>[]{boolean.class, String.class}) {
            try {
                Constructor<?> c = cls.getConstructor(argType);
                return c.newInstance(argType == boolean.class ? false : null);
            } catch (NoSuchMethodException ignored) {
                // try next shape
            }
        }
        throw new NoSuchMethodException(cls.getName() + " has no no-arg/boolean/String constructor");
    }

    private static void invoke(Object target, String name, Class<?> argType, Object arg) throws Exception {
        Method m = target.getClass().getMethod(name, argType);
        m.invoke(target, arg);
    }

    private static void invoke(Object target, String name) throws Exception {
        target.getClass().getMethod(name).invoke(target);
    }
}
