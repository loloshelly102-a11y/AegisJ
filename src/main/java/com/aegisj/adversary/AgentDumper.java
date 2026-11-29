package com.aegisj.adversary;

import java.io.OutputStream;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Minimal JVMTI/attach-style class dumper used as an adversary. The harness builds a tiny
 * agent jar around this class and launches {@code java -javaagent:... -version}, so the
 * agent's premain runs before any application class is initialized.
 *
 * <p>Agent arguments are {@code <protectedJar>|<dumpDir>|<classPrefix>}.</p>
 */
public final class AgentDumper {
    private AgentDumper() {
    }

    public static void premain(String args, Instrumentation instrumentation) {
        run(args, instrumentation);
    }

    public static void agentmain(String args, Instrumentation instrumentation) {
        run(args, instrumentation);
    }

    private static void run(String args, Instrumentation instrumentation) {
        if (args == null) {
            System.out.println("DUMPER-RESULT|ABORTED|no agent arguments");
            return;
        }
        String[] parts = args.split("\\|", 3);
        if (parts.length < 3) {
            System.out.println("DUMPER-RESULT|ABORTED|expected <jar>|<dir>|<prefix>");
            return;
        }
        Path jar = Path.of(parts[0]);
        Path dumpDir = Path.of(parts[1]);
        String prefix = parts[2];
        int[] dumped = {0};
        try {
            Files.createDirectories(dumpDir);
            instrumentation.addTransformer(new ClassFileTransformer() {
                @Override
                public byte[] transform(ClassLoader loader, String className, Class<?> redefining,
                                        ProtectionDomain domain, byte[] bytes) {
                    if (className != null && className.startsWith(prefix)) {
                        try {
                            Path target = dumpDir.resolve(className + ".class");
                            Files.createDirectories(target.getParent());
                            Files.write(target, bytes);
                            dumped[0]++;
                        } catch (Exception ignored) {
                            // best effort dump
                        }
                    }
                    return null;
                }
            }, true);

            List<String> classes = new ArrayList<>();
            try (JarFile file = new JarFile(jar.toFile())) {
                Enumeration<JarEntry> entries = file.entries();
                while (entries.hasMoreElements()) {
                    JarEntry entry = entries.nextElement();
                    String name = entry.getName();
                    if (!entry.isDirectory() && name.endsWith(".class") && name.startsWith(prefix)
                            && !name.startsWith("aegisj-payload/")) {
                        classes.add(name.substring(0, name.length() - 6).replace('/', '.'));
                    }
                }
            }
            try (URLClassLoader loader = new URLClassLoader(new URL[]{jar.toUri().toURL()}, null)) {
                for (String name : classes) {
                    try {
                        Class.forName(name, false, loader); // load but do not initialize
                    } catch (Throwable guard) {
                        System.out.println("DUMPER-GUARD|" + guard.getClass().getSimpleName()
                                + "|" + String.valueOf(guard.getMessage()).replace('|', '/'));
                    }
                }
            }
            System.out.println("DUMPER-RESULT|OK|dumped=" + dumped[0] + " classesLoaded=" + classes.size());
        } catch (Throwable t) {
            System.out.println("DUMPER-RESULT|ABORTED|" + t.getClass().getSimpleName()
                    + ": " + String.valueOf(t.getMessage()).replace('|', '/'));
        }
    }
}
