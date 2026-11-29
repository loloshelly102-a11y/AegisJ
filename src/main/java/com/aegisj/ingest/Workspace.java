package com.aegisj.ingest;

import org.objectweb.asm.tree.ClassNode;

import java.util.LinkedHashMap;
import java.util.Map;

/** In-memory representation of an input JAR: classes, resources and manifest entries. */
public final class Workspace {
    /** key = JVM internal name (e.g. com/acme/Foo) */
    public final Map<String, ClassNode> classes = new LinkedHashMap<>();
    /** key = entry path relative to JAR root (e.g. META-INF/MANIFEST.MF) */
    public final Map<String, byte[]> resources = new LinkedHashMap<>();
    /** Extra classes generated during the pipeline (key = JVM internal name). */
    public final Map<String, byte[]> generatedClasses = new LinkedHashMap<>();
    public final Map<String, String> manifestAttributes = new LinkedHashMap<>();
    public String sourceJarName = "input.jar";
    /** Bytes of the pristine input, used for canary/determinism comparisons. */
    public byte[] inputHash;

    public ClassNode getClass(String internalName) {
        return classes.get(internalName);
    }

    public void putClass(ClassNode node) {
        classes.put(node.name, node);
    }
}
