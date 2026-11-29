package com.aegisj.codegen;

import com.aegisj.core.AegisException;
import com.aegisj.core.PassContext;
import net.bytebuddy.ClassFileVersion;
import net.bytebuddy.ByteBuddy;
import net.bytebuddy.description.modifier.Ownership;
import net.bytebuddy.description.modifier.TypeManifestation;
import net.bytebuddy.description.modifier.Visibility;
import net.bytebuddy.dynamic.DynamicType;
import net.bytebuddy.implementation.FixedValue;
import net.bytebuddy.implementation.MethodCall;

import java.lang.reflect.Method;
import java.util.Objects;

/**
 * ITEM B — build-time Byte Buddy runtime-helper generation.
 *
 * <p>Instead of hand-writing a helper class and embedding its bytes, AegisJ now
 * <em>generates</em> a self-contained caller-guard/transform helper with Byte Buddy
 * for each build. The generated class has no Byte Buddy runtime dependency: it only
 * calls {@code java.util.Objects} and {@code java.lang.Integer}. Its bytes are put in
 * {@code PassContext.workspace.generatedClasses}, which {@code JarWriter} injects into
 * the protected JAR as a normal class resource.</p>
 */
public final class RuntimeHelperGenerator {

    public static final String HELPER_BINARY = "com.aegisj.gen.AegisRuntimeHelper";
    public static final String HELPER_INTERNAL = "com/aegisj/gen/AegisRuntimeHelper";

    private RuntimeHelperGenerator() {
    }

    /** Generates the helper bytes. Public so a plain-Java test can verify the generator. */
    public static byte[] generate(long seed) throws AegisException {
        try {
            String marker = "AEGISJ-BYTEBUDDY-" + Long.toHexString(seed);
            int shift = (int) (seed & 31) + 1;
            Method nonNull = Objects.class.getMethod("nonNull", Object.class);
            Method rotateLeft = Integer.class.getMethod("rotateLeft", int.class, int.class);

            DynamicType.Unloaded<?> generated = new ByteBuddy()
                    .with(ClassFileVersion.JAVA_V21)
                    .subclass(Object.class)
                    .name(HELPER_BINARY)
                    .modifiers(Visibility.PUBLIC, TypeManifestation.FINAL)
                    .defineMethod("signature", String.class, Visibility.PUBLIC, Ownership.STATIC)
                    .intercept(FixedValue.value(marker))
                    .defineMethod("guard", boolean.class, Visibility.PUBLIC, Ownership.STATIC)
                    .withParameters(String.class)
                    .intercept(MethodCall.invoke(nonNull).withArgument(0))
                    .defineMethod("transform", int.class, Visibility.PUBLIC, Ownership.STATIC)
                    .withParameters(int.class)
                    .intercept(MethodCall.invoke(rotateLeft).withArgument(0).with(shift))
                    .make();
            byte[] bytes = generated.getBytes();
            if (bytes.length == 0) throw new IllegalStateException("Byte Buddy produced no bytes");
            return bytes;
        } catch (ReflectiveOperationException | RuntimeException e) {
            throw new AegisException("Byte Buddy helper generation failed", e);
        }
    }

    /** Generates and registers the helper with the workspace that JarWriter serializes. */
    public static void install(PassContext ctx) throws AegisException {
        byte[] bytes = generate(ctx.config.seed);
        ctx.workspace.generatedClasses.put(HELPER_INTERNAL, bytes);
        ctx.metrics.increment("codegen.byteBuddy.helpers");
    }
}
