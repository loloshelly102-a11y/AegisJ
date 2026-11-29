package com.aegisj.module;

import com.aegisj.analysis.AnalysisResult;
import com.aegisj.analysis.ExternalContracts;
import com.aegisj.analysis.ServiceProviderAbi;
import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Names;
import com.aegisj.core.Pass;
import com.aegisj.core.PassContext;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LocalVariableNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.ParameterNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Module A: class/field/method/local renaming plus debug information stripping.
 *
 * <p>The actual symbol rewriting is performed by ASM's {@link ClassRemapper} /
 * {@link Remapper} pair: every original {@link ClassNode} is visited into a fresh
 * node so all descriptors, signatures, handles and constant-pool references are
 * rewritten consistently. The remapper is driven by maps that are computed once
 * up-front (deterministically from {@code ctx.random.forPass("A-renamer")}).</p>
 *
 * <p>Conservative design choices (all deliberate):</p>
 * <ul>
 *   <li>Names are grouped <em>globally</em> by their original spelling. This is a
 *       superset of the required "group by (owner,name) for overloads" rule and
 *       guarantees that overrides, interface implementations and invokedynamic
 *       lambda SAM names all stay consistent.</li>
 *   <li>A group is only renamed when every declaration with that original name is
 *       eligible. One excluded declaration therefore freezes the whole name,
 *       which is safe and avoids broken reflective/dynamic call sites.</li>
 *   <li>Runtime-visible annotations and generic {@code Signature} attributes are
 *       preserved; only debug/compile-time-only metadata is dropped.</li>
 * </ul>
 */
public final class ARenamer implements Pass {
    private static final String ID = "A-renamer";
    private static final String NUL = "\u0000";
    private static final Pattern VERSIONED_CLASS = Pattern.compile(
            "^META-INF/versions/(\\d+)/(.+\\.class)$");

    /**
     * Anti-LLM naming alphabet. JVM unqualified names only forbid {@code . ; [ /} (and
     * {@code < >} for methods), so Cyrillic/Greek homoglyphs and zero-width joiners are
     * perfectly legal identifiers even though they are not Java *source* identifiers.
     * Escapes are used so the spelling survives any source-file encoding round trip.
     */
    private static final String CONFUSABLE =
            "\u0410\u0412\u0415\u041A\u041C\u041D\u041E\u0420\u0421\u0422\u0425"
                    + "\u0430\u0435\u043E\u0440\u0441\u0445\u0443"
                    + "\u0399\u039D\u039F\u03A1\u03A4\u03A7\u03BF";
    private static final String ZERO_WIDTH = "\u200B\u200C\u200D\uFEFF";
    /** Plausible-looking, deliberately misleading names for generated methods. */
    private static final String[] MISLEADING = {
            "AegisRuntime", "decrypt", "licenseAccepted", "getKey",
            "toString", "hashCode", "equals"
    };

    /** Names inherited from java.lang.Object that must keep their meaning. */
    private static final Set<String> OBJECT_METHODS = Set.of(
            "equals", "hashCode", "toString", "clone", "finalize",
            "getClass", "notify", "notifyAll", "wait");

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Renamer + debug stripping";
    }

    @Override
    public boolean enabled(Config config) {
        return com.aegisj.core.ProtectionPolicy.passEnabled(
                config, com.aegisj.core.ProtectionPolicy.Facet.RENAME);
    }

    @Override
    public void apply(PassContext ctx) throws AegisException {
        Config cfg = ctx.config;
        Random rnd = ctx.random.forPass(ID);
        Set<String> reflection = reflectionStrings(ctx);

        // Snapshot: we rebuild workspace.classes with freshly remapped nodes.
        Map<String, ClassNode> originals = new LinkedHashMap<>(ctx.workspace.classes);

        // ---- classes -----------------------------------------------------
        Map<String, String> classMap = computeClassMap(ctx, originals, cfg, reflection, rnd);

        // ---- methods / fields --------------------------------------------
        // A method that implements a contract declared outside the JAR keeps its name:
        // the external declaration cannot be renamed with it.
        ExternalContracts contracts = ExternalContracts.of(originals);
        MethodPlan methods = computeMethodPlan(ctx, originals, cfg, reflection, rnd, contracts);
        FieldPlan fields = computeFieldPlan(ctx, originals, cfg, reflection, rnd);

        // Annotation-driven configuration uses the *original* owner#name. Rewrite it here
        // so passes C and F can still find the members after this pass renames them.
        retargetVirtualizerMethods(ctx, classMap, methods);
        retargetAnnotationSets(ctx, classMap, methods, fields);

        AegisRemapper remapper = new AegisRemapper(classMap, methods, fields, originals);

        // ---- rewrite every class -----------------------------------------
        Map<String, ClassNode> rewritten = new LinkedHashMap<>();
        for (Map.Entry<String, ClassNode> e : originals.entrySet()) {
            ClassNode src = e.getValue();
            ClassNode fresh = new ClassNode(Opcodes.ASM9);
            // ClassRemapper rewrites names in descriptors, signatures, handles,
            // annotations, frames, inner-class attributes, etc.
            src.accept(new ClassRemapper(fresh, remapper));
            handleDebugInfo(fresh, cfg, ctx.random.forPass(ID, e.getKey()));
            rewritten.put(fresh.name == null ? e.getKey() : fresh.name, fresh);
        }
        ctx.workspace.classes.clear();
        ctx.workspace.classes.putAll(rewritten);
        rewriteManifestEntryPoints(ctx.workspace.manifestAttributes, classMap);
        rewriteVersionedResources(ctx, remapper, cfg);
        rewriteServiceResources(ctx, classMap);

        // ---- record mappings + emit artifacts ----------------------------
        StringBuilder mapping = new StringBuilder();
        mapping.append("# AegisJ symbol mapping generated by A-renamer\n");

        for (Map.Entry<String, String> e : classMap.entrySet()) {
            mapping.append("CLASS ").append(e.getKey()).append(" -> ").append(e.getValue()).append('\n');
            ctx.nameMapping.put(e.getKey(), e.getValue());
            ctx.metrics.increment("renamed.classes");
        }
        for (Map.Entry<String, String> e : methods.renamed.entrySet()) {
            mapping.append("METHOD ").append(e.getKey()).append(" -> ").append(e.getValue()).append('\n');
            ctx.methodMapping.put(e.getKey(), e.getValue());
        }
        for (Map.Entry<String, String> e : methods.renamedWithDesc.entrySet()) {
            mapping.append("METHOD ").append(e.getKey()).append(" -> ").append(e.getValue()).append('\n');
            ctx.methodMapping.put(e.getKey(), e.getValue());
        }
        if (methods.renameCount > 0) {
            ctx.metrics.increment("renamed.methods", methods.renameCount);
        }
        for (Map.Entry<String, String> e : fields.renamed.entrySet()) {
            mapping.append("FIELD ").append(e.getKey()).append(" -> ").append(e.getValue()).append('\n');
            ctx.fieldMapping.put(e.getKey(), e.getValue());
            ctx.metrics.increment("renamed.fields");
        }

        String content = mapping.toString();
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);

        if (cfg.emitMapping) {
            writeMappingFile(cfg.mappingFile, bytes);
        }
        if (cfg.renamer.stackTraceTranslator && cfg.renamer.embedStackTraceMapping) {
            // Shipping the full symbol table inside the protected JAR hands an LLM (or
            // any static analyser) a ready-made de-obfuscation dictionary. The external
            // mapping.txt above is enough for offline stack-trace translation; embedding
            // it is strictly opt-in via BOTH renamer.stackTraceTranslator (the translator
            // feature itself) and renamer.embedStackTraceMapping (the in-JAR opt-in).
            ctx.workspace.resources.put("aegisj-mapping.txt", bytes);
        }
    }

    /**
     * Rewrites the manifest's class-name attributes through the renamer's class map.
     *
     * <p>The renamer obfuscates the entry point like every other application class, so the
     * {@code Main-Class} the input JAR declared names a class that no longer exists. The
     * packaged path ({@code IPackager}) replaces the attribute with its own bootstrap and
     * resolves the real entry point through {@code PassContext.resolveClassName}, so it was
     * unaffected. The <em>unpackaged</em> path writes the workspace manifest verbatim: the
     * protected JAR then carried a stale {@code Main-Class} and
     * {@code java -jar protected.jar} failed with
     * {@code Could not find or load main class sample.Rich}.</p>
     *
     * <p>The attribute is therefore updated in place, so both paths agree on the entry
     * point. A renamed class can never collide with an original name - the name generator
     * reserves every original name - so a later {@code resolveClassName} call on the
     * already-mapped value is a no-op and the packaged path keeps working.</p>
     *
     * @param manifestAttributes the workspace manifest view, modified in place
     * @param classMap old internal name to new internal name
     */
    private static void rewriteManifestEntryPoints(Map<String, String> manifestAttributes,
                                                   Map<String, String> classMap) {
        rewriteManifestClassAttribute(manifestAttributes, "Main-Class", classMap);
        rewriteManifestClassAttribute(manifestAttributes, "Launcher-Agent-Class", classMap);
    }

    /** Maps one manifest attribute that names a class in the input JAR. */
    private static void rewriteManifestClassAttribute(Map<String, String> manifestAttributes,
                                                      String key,
                                                      Map<String, String> classMap) {
        if (manifestAttributes == null || classMap == null || classMap.isEmpty()) return;
        String value = manifestAttributes.get(key);
        if (value == null) return;
        String trimmed = value.trim();
        if (trimmed.isEmpty()) return;
        String mapped = classMap.get(trimmed.replace('.', '/'));
        if (mapped == null || mapped.equals(trimmed.replace('.', '/'))) return;
        manifestAttributes.put(key, mapped.replace('/', '.'));
    }

    // ---------------------------------------------------------------------
    // Service declarations (P52)
    // ---------------------------------------------------------------------

    /**
     * Rewrites the {@code META-INF/services/**} declaration files.
     *
     * <p>{@code ServiceLoader} finds a declaration by the <em>binary name of the service
     * type</em> and instantiates the providers named in the file. Both are class names, so
     * both have to follow the class rename. Without this rewrite the protected artifact
     * keeps a declaration file that points at classes that no longer exist:
     * {@code ServiceLoader.load(...)} then fails with
     * {@code ServiceConfigurationError: provider not found} or
     * {@code ClassNotFoundException}.</p>
     *
     * <p>Only names that the renamer actually changed are rewritten; a provider that lives
     * outside the JAR (an optional integration) keeps its original spelling.</p>
     *
     * @param ctx      the pass context, whose resource map is updated in place
     * @param classMap old internal name to new internal name
     */
    private static void rewriteServiceResources(PassContext ctx, Map<String, String> classMap)
            throws AegisException {
        Map<String, byte[]> resources = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> entry : ctx.workspace.resources.entrySet()) {
            String path = entry.getKey();
            int at = path == null ? -1 : path.indexOf(ServiceProviderAbi.SERVICES_PREFIX);
            if (at < 0) {
                if (resources.putIfAbsent(path, entry.getValue()) != null) {
                    throw new AegisException("Service resource collision at " + path);
                }
                continue;
            }
            String prefix = path.substring(0, at);
            String serviceName = path.substring(at + ServiceProviderAbi.SERVICES_PREFIX.length());
            String mappedService = mapBinaryName(serviceName, classMap);
            String target = prefix + ServiceProviderAbi.SERVICES_PREFIX + mappedService;
            byte[] content = mapProviderNames(entry.getValue(), classMap);
            if (resources.putIfAbsent(target, content) != null) {
                throw new AegisException("Service resource collision at " + target);
            }
        }
        ctx.workspace.resources.clear();
        ctx.workspace.resources.putAll(resources);
    }

    /** Maps a binary class name ({@code pkg.Type}) through the class map. */
    private static String mapBinaryName(String binaryName, Map<String, String> classMap) {
        if (binaryName == null || classMap == null || classMap.isEmpty()) return binaryName;
        String trimmed = binaryName.trim();
        String internal = trimmed.replace('.', '/');
        String mapped = classMap.get(internal);
        if (mapped == null || mapped.equals(internal)) return binaryName;
        return mapped.replace('/', '.');
    }

    /** Rewrites the provider lines of a service declaration file. */
    private static byte[] mapProviderNames(byte[] bytes, Map<String, String> classMap) {
        if (bytes == null || bytes.length == 0 || classMap == null || classMap.isEmpty()) {
            return bytes;
        }
        String text = new String(bytes, StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder(text.length());
        int pos = 0;
        while (pos <= text.length()) {
            int newline = text.indexOf('\n', pos);
            String line = newline < 0 ? text.substring(pos) : text.substring(pos, newline);
            out.append(mapProviderLine(line, classMap));
            if (newline < 0) break;
            out.append('\n');
            pos = newline + 1;
        }
        return out.toString().getBytes(StandardCharsets.UTF_8);
    }

    /** Rewrites one provider line, keeping indentation and any trailing comment. */
    private static String mapProviderLine(String line, Map<String, String> classMap) {
        int hash = line.indexOf('#');
        String head = hash < 0 ? line : line.substring(0, hash);
        String tail = hash < 0 ? "" : line.substring(hash);
        String trimmed = head.trim();
        if (trimmed.isEmpty()) return line;
        String internal = trimmed.replace('.', '/');
        String mapped = classMap.get(internal);
        if (mapped == null || mapped.equals(internal)) return line;
        int at = head.indexOf(trimmed);
        return head.substring(0, at)
                + mapped.replace('/', '.')
                + head.substring(at + trimmed.length())
                + tail;
    }

    private void rewriteVersionedResources(PassContext ctx, AegisRemapper remapper, Config cfg)
            throws AegisException {
        Map<String, byte[]> resources = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> entry : ctx.workspace.resources.entrySet()) {
            String path = entry.getKey();
            Matcher matcher = VERSIONED_CLASS.matcher(path);
            if (!matcher.matches()) {
                if (resources.putIfAbsent(path, entry.getValue()) != null) {
                    throw new AegisException("Versioned resource rename collision at " + path);
                }
                continue;
            }
            byte[] stored = entry.getValue();
            if (stored.length < 4 || (stored[0] & 0xff) != 0xca || (stored[1] & 0xff) != 0xfe
                    || (stored[2] & 0xff) != 0xba || (stored[3] & 0xff) != 0xbe) {
                if (resources.putIfAbsent(path, stored) != null) {
                    throw new AegisException("Versioned resource rename collision at " + path);
                }
                continue;
            }
            ClassNode source = new ClassNode(Opcodes.ASM9);
            try {
                new ClassReader(stored).accept(source, 0);
            } catch (RuntimeException e) {
                throw new AegisException("Cannot parse multi-release class " + path, e);
            }
            ClassNode mapped = new ClassNode(Opcodes.ASM9);
            source.accept(new ClassRemapper(mapped, remapper));
            handleDebugInfo(mapped, cfg, ctx.random.forPass(ID, path));
            String mappedName = mapped.name == null ? source.name : mapped.name;
            String target = "META-INF/versions/" + matcher.group(1) + "/" + mappedName + ".class";
            ClassWriter writer = new ClassWriter(0);
            mapped.accept(writer);
            if (resources.putIfAbsent(target, writer.toByteArray()) != null) {
                throw new AegisException("Versioned resource rename collision at " + target);
            }
        }
        ctx.workspace.resources.clear();
        ctx.workspace.resources.putAll(resources);
    }

    // ---------------------------------------------------------------------
    // Class names
    // ---------------------------------------------------------------------

    private Map<String, String> computeClassMap(PassContext ctx,
                                                Map<String, ClassNode> originals,
                                                Config cfg,
                                                Set<String> reflection,
                                                Random rnd) {
        Map<String, String> out = new LinkedHashMap<>();
        Set<String> used = new HashSet<>(originals.keySet());

        // ---- frozen classes -------------------------------------------------
        // A frozen class keeps its *full* internal name, package included: its binary
        // name is resolved at run time (reflection, serialization, a framework), so
        // neither the simple name nor the package may change.
        Set<String> frozen = new LinkedHashSet<>();
        for (Map.Entry<String, ClassNode> e : originals.entrySet()) {
            String old = e.getKey();
            if (old == null) continue;
            if (isFrozenClass(ctx, old, e.getValue(), cfg, reflection)) frozen.add(old);
        }

        // ---- package pinning -------------------------------------------------
        // A frozen class pins its whole original package. Two JVM rules make this
        // mandatory, and both were violated before this fix:
        //
        //   1. Package-private access is package-scoped. If the frozen class stayed in
        //      "fixture/" while its package-mates moved to "xw3qf6n27p3ux/", every
        //      package-private member access between them became an IllegalAccessError.
        //   2. A nest host and its nest members must live in the same runtime package
        //      (JVMS 5.4.5). "fixture/DynamicDispatch$Alpha" was frozen and therefore
        //      stayed in "fixture/", while its nest host "fixture/DynamicDispatch" moved
        //      to "xw3qf6n27p3ux/" - the JVM rejected the class outright.
        //
        // Pinning the package (not the class) is the smallest correct unit: the simple
        // names inside the package are still obfuscated, only the package prefix stays.
        Set<String> pinnedPackages = packagesOf(frozen);
        Map<String, String> packages = computePackageMap(ctx, originals, pinnedPackages);

        for (Map.Entry<String, ClassNode> e : originals.entrySet()) {
            String old = e.getKey();
            if (old == null || frozen.contains(old)) {
                continue;
            }
            String pkg = packagePrefix(old);
            String prefix;
            if (pinnedPackages.contains(pkg)) {
                prefix = pkg;                       // the package is pinned, keep it
            } else if (cfg.renamer.flattenPackages) {
                prefix = "";
            } else {
                String mapped = packages.get(pkg);
                // A class in the default package has no package prefix at all. The
                // package map only holds named packages, so the lookup misses and the
                // class has to stay in the default package.
                prefix = mapped == null ? "" : mapped;
            }
            String candidate;
            int guard = 0;
            do {
                candidate = prefix + (cfg.renamer.dictionary
                        ? Names.dictionaryName(rnd)
                        : Names.shortName(rnd, 6));
                guard++;
            } while ((used.contains(candidate) || reflection.contains(candidate)) && guard < 64);
            if (used.contains(candidate)) {
                continue; // extremely unlikely; keep the original name
            }
            out.put(old, candidate);
            used.add(candidate);
        }
        return out;
    }

    /** The distinct package prefixes of a set of internal class names. */
    private static Set<String> packagesOf(Set<String> internalNames) {
        Set<String> out = new LinkedHashSet<>();
        if (internalNames == null) return out;
        for (String internal : internalNames) {
            if (internal == null) continue;
            out.add(packagePrefix(internal));
        }
        return out;
    }

    /**
     * Maps every application package to a neutral, seed-derived package.
     *
     * <p>The original package name is a fingerprint in its own right: {@code com.acme.billing}
     * tells an analyst what the application does before a single line of code has been read.
     * All classes of one original package are therefore moved into the same neutral package,
     * which keeps package-private access intact while removing the original structure from
     * the artifact.</p>
     *
     * <p>The mapping is one-to-one, so two packages can never merge and two classes with the
     * same simple name can never collide. Classes in the default package stay there: a class
     * in the default package cannot be moved into a named package without losing its access
     * to the default package.</p>
     *
     * <p>A package listed in {@code pinned} keeps its original name. Such a package holds a
     * class whose binary name is resolved at run time, so the class itself stays put - and
     * a package may not be split, because package-private access and nest membership are
     * both package-scoped (see {@link #computeClassMap}).</p>
     */
    private Map<String, String> computePackageMap(PassContext ctx,
                                                   Map<String, ClassNode> originals,
                                                   Set<String> pinned) {
        Map<String, String> out = new LinkedHashMap<>();
        // Every original package is reserved, so a neutral package can never shadow one.
        Set<String> used = new HashSet<>();
        for (String internal : originals.keySet()) {
            String pkg = packagePrefix(internal);
            if (pkg.isEmpty()) continue;
            used.add(pkg);
            if (out.containsKey(pkg)) continue;
            if (isFixedPackage(pkg) || (pinned != null && pinned.contains(pkg))) {
                out.put(pkg, pkg);
                continue;
            }
            String neutral;
            int guard = 0;
            do {
                Random r = ctx.random.forPass(ID + "-package", pkg + "#" + guard);
                neutral = "x" + Long.toUnsignedString(r.nextLong(), 36) + "/";
                guard++;
            } while (used.contains(neutral) && guard < 64);
            used.add(neutral);
            out.put(pkg, neutral);
        }
        return out;
    }

    /** Packages whose names are dictated by the platform or by the protector itself. */
    private static boolean isFixedPackage(String pkg) {
        return pkg.startsWith("java/") || pkg.startsWith("javax/")
                || pkg.startsWith("jdk/") || pkg.startsWith("sun/")
                || pkg.startsWith("com/aegisj/") || pkg.startsWith("zkm/fx/");
    }

    private static String packagePrefix(String internalName) {
        int i = internalName.lastIndexOf('/');
        return i < 0 ? "" : internalName.substring(0, i + 1);
    }

    private static String simpleName(String internalName) {
        if (internalName == null) return "";
        int i = internalName.lastIndexOf('/');
        return i < 0 ? internalName : internalName.substring(i + 1);
    }

    /**
     * True when the class name must survive obfuscation.
     *
     * <p>Only classes that are resolved <em>by name</em> at run time are frozen: reflective
     * targets, serializable classes, framework-annotated classes, dynamic proxies, configured
     * exclusions and classes carrying a keep annotation. A class that merely owns a
     * {@code main} method or a static initializer is renamed like every other class - the
     * entry point is still reachable, but its name no longer gives the original source
     * structure away.</p>
     */
    private boolean isFrozenClass(PassContext ctx, String internal, ClassNode cn,
                                  Config cfg, Set<String> reflection) {
        return freezeReason(ctx, internal, cn, cfg, reflection) != null;
    }

    /** The reason a class name is frozen, or {@code null} when it may be renamed. */
    private String freezeReason(PassContext ctx, String internal, ClassNode cn,
                                Config cfg, Set<String> reflection) {
        if (internal == null || internal.isEmpty()) return "empty";
        // Hard exclusions: JDK, AegisJ runtime and module/package metadata.
        if (internal.startsWith("java/") || internal.startsWith("javax/")
                || internal.startsWith("jdk/") || internal.startsWith("sun/")
                || internal.startsWith("com/aegisj/rt/")) {
            return "jdk-runtime";
        }
        if (internal.endsWith("module-info") || internal.endsWith("package-info")) return "metadata";
        if (cfg.isClassExcluded(internal)) return "excluded";
        // P72: a package profile may freeze this class even though renaming is globally on.
        if (ctx.policy != null && !ctx.allowsProtection(internal,
                com.aegisj.core.ProtectionPolicy.Facet.RENAME)) {
            return "profile";
        }
        // @NoObfuscate/@Decoy (and any *Keep* annotation) on the class freezes it.
        if (ctx.annotatedNoObfuscate.contains(internal) || ctx.annotatedDecoy.contains(internal)) {
            return "annotated";
        }
        if (cn != null && (hasKeepAnnotation(cn.visibleAnnotations)
                || hasKeepAnnotation(cn.invisibleAnnotations))) {
            return "keep-annotation";
        }
        if (reflection.contains(internal) || reflection.contains(simpleName(internal))) {
            return "reflection-string";
        }
        if (cn != null && (cn.access & Opcodes.ACC_ANNOTATION) != 0) return "annotation-type";

        AnalysisResult ar = ctx.analysis;
        if (ar != null) {
            if (contains(ar.serializableClasses, internal)) return "serializable";
            if (contains(ar.annotatedClasses, internal)) return "framework-annotated";
            if (contains(ar.dynamicProxies, internal)) return "dynamic-proxy";
            if (contains(ar.entryClasses, internal)) return "entry-class";
        }
        return null;
    }

    // ---------------------------------------------------------------------
    // Method names
    // ---------------------------------------------------------------------

    private static final class MethodPlan {
        /** original simple name -> one representative obfuscated name (legacy lookups) */
        final Map<String, String> newNames = new LinkedHashMap<>();
        /** owner\0name\0desc -> eligible for renaming */
        final Map<String, Boolean> eligible = new HashMap<>();
        /** owner#oldName -> newName (overload-heavy mode; key collides across overloads) */
        final Map<String, String> renamed = new LinkedHashMap<>();
        /**
         * owner\0name\0desc -> newName. Populated only when {@code renamer.overloads=false},
         * so every declaration gets its own identifier instead of collapsing onto the name
         * shared with its overloads.
         */
        final Map<String, String> perDecl = new HashMap<>();
        /** owner#oldName(desc) -> newName, for the mapping file when overloads=false. */
        final Map<String, String> renamedWithDesc = new LinkedHashMap<>();
        /** Number of individual declarations renamed (overloads count separately). */
        int renameCount;
    }

    private MethodPlan computeMethodPlan(PassContext ctx,
                                         Map<String, ClassNode> originals,
                                         Config cfg,
                                         Set<String> reflection,
                                         Random rnd,
                                         ExternalContracts contracts) {
        MethodPlan plan = new MethodPlan();
        // overloads=true keeps the historical overload-heavy naming (all declarations sharing
        // a simple name collapse onto one generated name). overloads=false groups by full
        // signature so every distinct method receives its own identifier.
        boolean distinct = !cfg.renamer.overloads;

        // All declarations, so that a single ineligible declaration can freeze a name.
        Map<String, List<String[]>> byGroup = new LinkedHashMap<>();
        Map<String, String> groupName = new HashMap<>();
        // With overloads=false every declaration gets its own identifier, but declarations
        // that override each other have to share it: otherwise the override stops
        // implementing the overridden method.
        Map<String, String> overrideGroups = distinct ? overrideGroups(originals) : null;
        for (Map.Entry<String, ClassNode> e : originals.entrySet()) {
            String owner = e.getKey();
            ClassNode cn = e.getValue();
            for (MethodNode m : cn.methods) {
                if (m == null) continue;
                String declaration = key(owner, m.name, m.desc);
                String group = distinct
                        ? overrideGroups.getOrDefault(declaration, declaration)
                        : m.name;
                byGroup.computeIfAbsent(group, k -> new ArrayList<>())
                        .add(new String[]{owner, m.name, m.desc});
                groupName.put(group, m.name);
            }
        }

        boolean antiLlm = antiLlm(cfg);
        // The single abstract method of a functional interface of the JAR keeps its name:
        // it is the call-site name of every lambda and method reference that targets the
        // interface, and LambdaMetafactory uses it to generate the implementing class.
        Set<String> sams = functionalInterfaceSams(originals);
        Set<String> usedNames = new HashSet<>(groupName.values()); // never collide with an original name
        usedNames.addAll(reflection);
        if (!antiLlm) {
            // In anti-LLM mode Object names are deliberately reused as decoys, but only
            // with descriptors that cannot collide with a real override (see below).
            usedNames.addAll(OBJECT_METHODS);
        }
        usedNames.add("main");
        Set<String> usedObjectDecoys = new HashSet<>();

        int lambdaCounter = 0;
        int nameIndex = 0;
        for (Map.Entry<String, List<String[]>> e : byGroup.entrySet()) {
            String originalName = groupName.get(e.getKey());
            if (!isRenamableMethodName(originalName, cfg, reflection)) continue;

            boolean allEligible = true;
            boolean synthetic = false;
            for (String[] parts : e.getValue()) {
                ClassNode cn = originals.get(parts[0]);
                MethodNode m = findMethod(cn, parts[1], parts[2]);
                if (m == null || !isMethodRenamable(ctx, parts[0], cn, m, cfg, reflection)) {
                    allEligible = false;
                    break;
                }
                // A method that implements a contract declared outside the JAR keeps its
                // name: the external declaration cannot be renamed with it.
                if (contracts.isContract(parts[0], m)) {
                    allEligible = false;
                    break;
                }
                // The single abstract method of a functional interface of the JAR keeps
                // its name: the name is the call-site name of every lambda and method
                // reference that targets the interface.
                if (sams.contains(key(parts[0], parts[1], parts[2]))) {
                    allEligible = false;
                    break;
                }
                // P49: a method resolved by name through Class.getMethod /
                // Class.getDeclaredMethod keeps its name. The scanner records the literal
                // and the class it was resolved against, and pins the name on every
                // supertype for the getMethod form.
                if (com.aegisj.analysis.AbiGuards.isMethodNamePinned(
                        ctx.analysis, parts[0], parts[1])) {
                    allEligible = false;
                    break;
                }
                if ((m.access & Opcodes.ACC_SYNTHETIC) != 0) synthetic = true;
            }
            if (!allEligible) continue;

            String candidate = null;
            int guard = 0;
            while (candidate == null && guard++ < 64) {
                if (antiLlm && !synthetic) {
                    // Deterministic 2 : 1 : 1 rotation. Three of every four generated
                    // names are Unicode confusables (two of them with a zero-width
                    // joiner), so no build can fall below the 30% floor by chance.
                    candidate = switch (nameIndex % 4) {
                        case 0, 1 -> confusableName(rnd, 2 + rnd.nextInt(3), false);
                        case 2 -> confusableName(rnd, 2 + rnd.nextInt(3), true);
                        default -> misleadingName(rnd);
                    };
                    if (candidate != null && !safeMisleadingName(candidate, e.getValue())) {
                        candidate = null;
                    }
                } else if (cfg.renamer.dictionary) {
                    candidate = Names.dictionaryName(rnd);
                } else if (synthetic) {
                    candidate = Names.syntheticLambdaName(rnd, lambdaCounter++);
                } else if (cfg.renamer.homoglyphs && rnd.nextInt(100) < 30) {
                    candidate = Names.homoglyph(rnd, 2 + rnd.nextInt(2));
                } else {
                    candidate = Names.shortName(rnd, 1 + rnd.nextInt(3));
                }
                if (candidate != null) {
                    if (OBJECT_METHODS.contains(candidate)) {
                        if (!usedObjectDecoys.add(candidate)) candidate = null;
                    } else if (usedNames.contains(candidate)) {
                        candidate = null;
                    }
                }
            }
            if (candidate == null) continue;
            nameIndex++;

            usedNames.add(candidate);
            // One representative is kept for legacy name-based lookups (indy SAM names,
            // virtualizer/annotation retargeting). The exact per-declaration spelling lives
            // in perDecl and is what mapMethodName consults first.
            plan.newNames.putIfAbsent(originalName, candidate);

            for (String[] parts : e.getValue()) {
                String declKey = key(parts[0], parts[1], parts[2]);
                plan.eligible.put(declKey, Boolean.TRUE);
                plan.renameCount++;
                if (distinct) {
                    plan.perDecl.put(declKey, candidate);
                    plan.renamedWithDesc.put(parts[0] + "#" + parts[1] + parts[2], candidate);
                } else {
                    // Several overloads share the simple name, hence the same map key.
                    plan.renamed.put(parts[0] + "#" + parts[1], candidate);
                }
            }
        }
        return plan;
    }

    private static MethodNode findMethod(ClassNode cn, String name, String desc) {
        if (cn == null || cn.methods == null) return null;
        for (MethodNode m : cn.methods) {
            if (m.name.equals(name) && (desc == null || m.desc.equals(desc))) return m;
        }
        return null;
    }

    // ---------------------------------------------------------------------
    // Functional interfaces
    // ---------------------------------------------------------------------

    /**
     * The public methods of {@code Object}, whose signatures never count as the single
     * abstract method of a functional interface (JLS 9.8 / 9.9).
     */
    private static final java.util.Set<String> OBJECT_METHOD_SIGNATURES =
            java.util.Set.of("equals(Ljava/lang/Object;)Z", "hashCode()I",
                    "toString()Ljava/lang/String;");

    /**
     * The declarations that are the single abstract method of a functional interface that
     * lives inside the JAR.
     *
     * <p>A lambda or a method reference is an {@code invokedynamic} whose <em>call-site
     * name is the name of the functional interface's single abstract method</em>.
     * {@code LambdaMetafactory} uses that name to generate the class that implements the
     * interface, so the SAM of an interface that lives inside the JAR cannot be renamed:
     * the generated class would implement a method that the interface does not declare,
     * and the JVM reports {@code java.lang.AbstractMethodError} as soon as the lambda is
     * invoked.</p>
     *
     * <p>The key of a declaration is {@code owner\0name\0desc}, the same key the method
     * plan uses.</p>
     *
     * @param originals the classes of the JAR, keyed by their internal name
     * @return the declarations that must keep their name
     */
    private static Set<String> functionalInterfaceSams(Map<String, ClassNode> originals) {
        Set<String> sams = new HashSet<>();
        for (Map.Entry<String, ClassNode> e : originals.entrySet()) {
            ClassNode cn = e.getValue();
            if (cn == null || (cn.access & Opcodes.ACC_INTERFACE) == 0) continue;
            Set<String> abstractMethods = abstractMethodsOf(originals, e.getKey());
            if (abstractMethods.size() != 1) continue;
            sams.add(abstractMethods.iterator().next());
        }
        return sams;
    }

    /**
     * The abstract instance methods an interface declares or inherits from the interfaces
     * of the JAR.
     *
     * <p>Static interface methods are not abstract and are therefore never a SAM. The
     * public methods of {@code Object} do not count either.</p>
     */
    private static Set<String> abstractMethodsOf(Map<String, ClassNode> originals, String owner) {
        Set<String> out = new LinkedHashSet<>();
        java.util.Deque<String> queue = new java.util.ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.add(owner);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            if (current == null || !visited.add(current)) continue;
            ClassNode cn = originals.get(current);
            if (cn == null) continue;
            for (MethodNode m : cn.methods) {
                if (m == null) continue;
                if ((m.access & Opcodes.ACC_ABSTRACT) == 0) continue;
                if ((m.access & Opcodes.ACC_STATIC) != 0) continue;
                if (OBJECT_METHOD_SIGNATURES.contains(m.name + m.desc)) continue;
                out.add(key(current, m.name, m.desc));
            }
            if (cn.interfaces != null) {
                for (String itf : cn.interfaces) {
                    if (itf != null && originals.containsKey(itf)) queue.add(itf);
                }
            }
        }
        return out;
    }

    // ---------------------------------------------------------------------
    // Override chains
    // ---------------------------------------------------------------------

    /**
     * Groups the declarations that override each other.
     *
     * <p>With {@code renamer.overloads=false} every declaration receives its own
     * identifier. Two declarations that override each other have to receive the
     * <em>same</em> identifier, otherwise the override no longer implements the
     * overridden method and the JVM reports an {@code AbstractMethodError} as soon as the
     * method is called through the supertype.</p>
     *
     * <p>The return type is ignored when two declarations are matched, because a covariant
     * override ({@code compareTo(String)I} for {@code compareTo(Object)I}) implements the
     * very same contract. A package-private declaration only overrides a supertype
     * declaration of the same package, and a private or static declaration never
     * overrides anything.</p>
     *
     * @return the canonical group key of every declaration
     */
    private static Map<String, String> overrideGroups(Map<String, ClassNode> originals) {
        Map<String, String> parent = new HashMap<>();
        Map<String, Map<String, String>> byClass = new HashMap<>();
        for (Map.Entry<String, ClassNode> e : originals.entrySet()) {
            ClassNode cn = e.getValue();
            if (cn == null) continue;
            Map<String, String> signatures = new HashMap<>();
            for (MethodNode m : cn.methods) {
                if (m == null) continue;
                String declaration = key(e.getKey(), m.name, m.desc);
                parent.putIfAbsent(declaration, declaration);
                if (!overridesSomething(m)) continue;
                signatures.putIfAbsent(overrideSignature(m), declaration);
            }
            byClass.put(e.getKey(), signatures);
        }
        for (Map.Entry<String, ClassNode> e : originals.entrySet()) {
            ClassNode cn = e.getValue();
            if (cn == null) continue;
            Map<String, String> signatures = byClass.get(e.getKey());
            if (signatures.isEmpty()) continue;
            for (String supertype : supertypesInJar(originals, e.getKey())) {
                Map<String, String> inherited = byClass.get(supertype);
                if (inherited == null) continue;
                // A package-private declaration only overrides a declaration of the same
                // package; a public or protected one overrides across packages.
                boolean samePackage = packageOf(supertype).equals(packageOf(e.getKey()));
                for (Map.Entry<String, String> sig : signatures.entrySet()) {
                    String other = inherited.get(sig.getKey());
                    if (other == null) continue;
                    if (!samePackage && isPackagePrivate(originals, sig.getValue())) continue;
                    union(parent, sig.getValue(), other);
                }
            }
        }
        Map<String, String> groups = new HashMap<>();
        unionBridgeFamilies(originals, parent);
        for (String declaration : parent.keySet()) {
            groups.put(declaration, find(parent, declaration));
        }
        return groups;
    }

    /**
     * P53: a synthetic bridge method and the method it forwards to must share one name.
     *
     * <p>A bridge is generated for a covariant return or a generic override; it has the
     * erased descriptor and forwards to the real declaration. With
     * {@code renamer.overloads=false} the two are separate groups, so without this union
     * the bridge would keep a different name from its target and the pair would stop being
     * a bridge family - {@code Class.getMethods()} would expose two unrelated methods and a
     * reflective caller of the erased signature would miss.</p>
     */
    private static void unionBridgeFamilies(Map<String, ClassNode> originals,
                                            Map<String, String> parent) {
        for (Map.Entry<String, ClassNode> e : originals.entrySet()) {
            ClassNode cn = e.getValue();
            if (cn == null) continue;
            for (MethodNode m : cn.methods) {
                if (m == null || (m.access & Opcodes.ACC_BRIDGE) == 0) continue;
                String declaration = key(e.getKey(), m.name, m.desc);
                String target = bridgeTarget(originals, cn, m);
                if (target != null) union(parent, declaration, target);
            }
        }
    }

    /** The declaration a bridge method forwards to, or {@code null} when it cannot be found. */
    private static String bridgeTarget(Map<String, ClassNode> originals, ClassNode owner,
                                       MethodNode bridge) {
        for (AbstractInsnNode insn : bridge.instructions.toArray()) {
            if (!(insn instanceof MethodInsnNode call)) continue;
            if (!bridge.name.equals(call.name)) continue;
            int opcode = call.getOpcode();
            if (opcode != Opcodes.INVOKEVIRTUAL && opcode != Opcodes.INVOKEINTERFACE
                    && opcode != Opcodes.INVOKESPECIAL) {
                continue;
            }
            if (originals.containsKey(call.owner)) {
                return key(call.owner, call.name, call.desc);
            }
            // The declaration is inherited; find the in-JAR declaration with that signature.
            for (Map.Entry<String, ClassNode> e : originals.entrySet()) {
                for (MethodNode m : e.getValue().methods) {
                    if (m != null && call.name.equals(m.name) && call.desc.equals(m.desc)) {
                        return key(e.getKey(), m.name, m.desc);
                    }
                }
            }
            return key(owner.name, call.name, call.desc);
        }
        return null;
    }

    /** The supertypes of a class that are part of the JAR. */
    private static List<String> supertypesInJar(Map<String, ClassNode> originals, String owner) {
        List<String> out = new ArrayList<>();
        java.util.Deque<String> queue = new java.util.ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.add(owner);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            if (current == null || !visited.add(current)) continue;
            ClassNode cn = originals.get(current);
            if (cn == null) continue;
            if (cn.superName != null && originals.containsKey(cn.superName)) {
                out.add(cn.superName);
                queue.add(cn.superName);
            }
            if (cn.interfaces != null) {
                for (String itf : cn.interfaces) {
                    if (itf == null || !originals.containsKey(itf)) continue;
                    out.add(itf);
                    queue.add(itf);
                }
            }
        }
        return out;
    }

    /** True when the declaration can override a supertype declaration. */
    private static boolean overridesSomething(MethodNode m) {
        if ((m.access & (Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC)) != 0) return false;
        // An abstract or native declaration overrides a supertype declaration just as a
        // concrete one does. Excluding it would break the link between the abstract
        // method of an interface of the JAR and the implementation in a class of the JAR:
        // the two would then receive different names and the class would no longer
        // implement the interface.
        return true;
    }

    /** True when the declaration is package-private. */
    private static boolean isPackagePrivate(Map<String, ClassNode> originals, String declaration) {
        int first = declaration.indexOf(NUL);
        int second = declaration.indexOf(NUL, first + 1);
        if (first < 0 || second < 0) return false;
        String owner = declaration.substring(0, first);
        String name = declaration.substring(first + 1, second);
        String desc = declaration.substring(second + 1);
        ClassNode cn = originals.get(owner);
        MethodNode m = findMethod(cn, name, desc);
        if (m == null) return false;
        return (m.access & (Opcodes.ACC_PUBLIC | Opcodes.ACC_PROTECTED)) == 0;
    }

    /** The package of an internal class name. */
    private static String packageOf(String internalName) {
        int slash = internalName.lastIndexOf('/');
        return slash < 0 ? "" : internalName.substring(0, slash);
    }

    /** The override key of a declaration: its name and its parameter types. */
    private static String overrideSignature(MethodNode m) {
        int close = m.desc.indexOf(')');
        if (close < 0) return m.name + m.desc;
        return m.name + m.desc.substring(0, close + 1);
    }

    /** Joins two groups; the lexicographically smaller key becomes the root. */
    private static void union(Map<String, String> parent, String left, String right) {
        String a = find(parent, left);
        String b = find(parent, right);
        if (a.equals(b)) return;
        if (a.compareTo(b) < 0) parent.put(b, a);
        else parent.put(a, b);
    }

    /** The root of a group. */
    private static String find(Map<String, String> parent, String node) {
        String current = parent.get(node);
        if (current == null) return node;
        while (!current.equals(parent.get(current))) {
            current = parent.get(current);
        }
        String root = current;
        current = node;
        while (!current.equals(root)) {
            String next = parent.get(current);
            parent.put(current, root);
            current = next;
        }
        return root;
    }

    private static boolean isRenamableMethodName(String name, Config cfg, Set<String> reflection) {
        if (name == null || name.isEmpty()) return false;
        if (name.startsWith("<")) return false;              // <init> / <clinit>
        if (name.equals("main")) return false;
        if (OBJECT_METHODS.contains(name)) return false;
        if (reflection.contains(name)) return false;
        if (cfg.excludedMembers != null && cfg.excludedMembers.contains(name)) return false;
        return true;
    }

    private boolean isMethodRenamable(PassContext ctx, String owner, ClassNode cn,
                                      MethodNode m, Config cfg, Set<String> reflection) {
        if (m == null || !isRenamableMethodName(m.name, cfg, reflection)) return false;
        if (isFrozenClass(ctx, owner, cn, cfg, reflection)) return false;
        if (owner != null && cfg.isMemberExcluded(owner, m.name)) return false;
        if (isFrameworkBoundaryInterface(cn)) return false;
        if (ctx.annotatedNoObfuscate.contains(owner + "#" + m.name)
                || ctx.annotatedDecoy.contains(owner + "#" + m.name)) {
            return false;
        }
        if (hasKeepAnnotation(m.visibleAnnotations) || hasKeepAnnotation(m.invisibleAnnotations)) return false;
        if (cn != null && cn.recordComponents != null) {
            for (org.objectweb.asm.tree.RecordComponentNode rc : cn.recordComponents) {
                if (rc != null && rc.name != null && rc.name.equals(m.name)) return false;
            }
        }
        if (cn != null && (cn.access & Opcodes.ACC_ENUM) != 0) {
            if (m.name.equals("values") || m.name.equals("valueOf")) return false;
        }
        // P51: the serialization hooks are looked up by name and descriptor by
        // ObjectStreamClass. Renaming them silently disables custom serialization.
        if (cfg.renamer.freezeSerializationSchema && isSerializationMagicMethod(ctx, owner, m)) {
            return false;
        }
        return true;
    }

    /**
     * True for {@code writeObject}, {@code readObject}, {@code readObjectNoData},
     * {@code writeReplace} and {@code readResolve} on a {@code Serializable} class.
     *
     * <p>{@code ObjectStreamClass} resolves these by exact name and descriptor. Renaming one
     * of them does not fail at build time - it simply stops being called, so a class that
     * relies on a custom serialised form silently starts using the default one.</p>
     */
    private static boolean isSerializationMagicMethod(PassContext ctx, String owner, MethodNode m) {
        if (ctx.analysis == null || owner == null) return false;
        if (!ctx.analysis.serializableClasses.contains(owner)) return false;
        if ((m.access & Opcodes.ACC_STATIC) != 0) return false;
        return switch (m.name) {
            case "writeObject" -> "(Ljava/io/ObjectOutputStream;)V".equals(m.desc);
            case "readObject" -> "(Ljava/io/ObjectInputStream;)V".equals(m.desc);
            case "readObjectNoData" -> "()V".equals(m.desc);
            case "writeReplace", "readResolve" -> "()Ljava/lang/Object;".equals(m.desc);
            default -> false;
        };
    }

    /** Framework boundaries (external interfaces / annotated SAMs) are left alone. */
    private static boolean isFrameworkBoundaryInterface(ClassNode cn) {
        if (cn == null || (cn.access & Opcodes.ACC_INTERFACE) == 0) return false;
        String n = cn.name == null ? "" : cn.name;
        if (n.startsWith("java/") || n.startsWith("javax/") || n.startsWith("jakarta/")
                || n.startsWith("android/") || n.startsWith("org/springframework/")
                || n.startsWith("com/aegisj/rt/")) {
            return true;
        }
        return cn.visibleAnnotations != null && !cn.visibleAnnotations.isEmpty();
    }

    // ---------------------------------------------------------------------
    // Field names
    // ---------------------------------------------------------------------

    private static final class FieldPlan {
        final Map<String, String> newNames = new LinkedHashMap<>();
        final Map<String, String> renamed = new LinkedHashMap<>();
    }

    private FieldPlan computeFieldPlan(PassContext ctx,
                                       Map<String, ClassNode> originals,
                                       Config cfg,
                                       Set<String> reflection,
                                       Random rnd) {
        FieldPlan plan = new FieldPlan();
        Map<String, List<String[]>> byName = new HashMap<>();
        for (Map.Entry<String, ClassNode> e : originals.entrySet()) {
            for (FieldNode f : e.getValue().fields) {
                if (f == null) continue;
                byName.computeIfAbsent(f.name, k -> new ArrayList<>())
                        .add(new String[]{e.getKey(), f.name, f.desc});
            }
        }

        Set<String> usedNames = new HashSet<>(byName.keySet());
        usedNames.addAll(reflection);
        usedNames.add("serialVersionUID");
        usedNames.add("serialPersistentFields");

        boolean antiLlm = antiLlm(cfg);
        int fieldIndex = 0;
        for (Map.Entry<String, List<String[]>> e : byName.entrySet()) {
            String originalName = e.getKey();
            if (originalName.isEmpty() || reflection.contains(originalName)
                    || "serialVersionUID".equals(originalName)
                    || cfg.excludedMembers.contains(originalName)) {
                continue;
            }
            boolean allEligible = true;
            for (String[] parts : e.getValue()) {
                ClassNode cn = originals.get(parts[0]);
                FieldNode f = findField(cn, parts[1], parts[2]);
                if (f == null || isFrozenClass(ctx, parts[0], cn, cfg, reflection)
                        || cfg.isMemberExcluded(parts[0], f.name)
                        || ctx.annotatedNoObfuscate.contains(parts[0] + "#" + f.name)
                        || ctx.annotatedDecoy.contains(parts[0] + "#" + f.name)
                        || hasKeepAnnotation(f.visibleAnnotations)
                        || hasKeepAnnotation(f.invisibleAnnotations)
                        || (cfg.renamer.freezeSerializationSchema
                                && isSerializationSchemaField(f))
                        || (cfg.renamer.freezeSerializationSchema
                                && isDefaultSerializedField(ctx, parts[0], f))
                        || isEnumConstant(cn, f)
                        || isRecordComponent(cn, f.name)) {
                    allEligible = false;
                    break;
                }
            }
            if (!allEligible) continue;

            String candidate = null;
            int guard = 0;
            while (candidate == null && guard++ < 64) {
                candidate = antiLlm && (fieldIndex % 3) != 0
                        ? confusableName(rnd, 2 + rnd.nextInt(3), (fieldIndex % 3) == 2)
                        : cfg.renamer.dictionary
                                ? Names.dictionaryName(rnd)
                                : Names.shortName(rnd, 2 + rnd.nextInt(3));
                if (usedNames.contains(candidate)) candidate = null;
            }
            if (candidate == null) continue;
            fieldIndex++;

            usedNames.add(candidate);
            plan.newNames.put(originalName, candidate);
            for (String[] parts : e.getValue()) {
                plan.renamed.put(parts[0] + "#" + parts[1], candidate);
            }
        }
        return plan;
    }

    private static FieldNode findField(ClassNode cn, String name, String desc) {
        if (cn == null || cn.fields == null) return null;
        for (FieldNode f : cn.fields) {
            if (f.name.equals(name) && (desc == null || f.desc.equals(desc))) return f;
        }
        return null;
    }

    private static boolean isRecordComponent(ClassNode cn, String name) {
        if (cn == null || cn.recordComponents == null) return false;
        for (org.objectweb.asm.tree.RecordComponentNode rc : cn.recordComponents) {
            if (rc != null && name.equals(rc.name)) return true;
        }
        return false;
    }

    /**
     * True when the field is an enum constant.
     *
     * <p>An enum constant carries the name the program reports through
     * {@code Enum.name()}, {@code Enum.toString()} and {@code Enum.valueOf}. Renaming it
     * would change the observable behaviour of the program, so enum constants keep their
     * name.</p>
     */
    private static boolean isEnumConstant(ClassNode cn, FieldNode field) {
        if (cn == null || field == null) return false;
        if ((cn.access & Opcodes.ACC_ENUM) == 0) return false;
        return (field.access & Opcodes.ACC_ENUM) != 0;
    }

    private static boolean hasKeepAnnotation(List<AnnotationNode> annotations) {
        if (annotations == null) return false;
        for (AnnotationNode a : annotations) {
            if (a == null || a.desc == null) continue;
            if (a.desc.contains("Keep") || a.desc.contains("NoObfuscate")
                    || a.desc.contains("Decoy")) {
                return true;
            }
        }
        return false;
    }

    /**
     * The annotation packages whose members pin the wire name of a field.
     *
     * <p>Gson's {@code @SerializedName}, Jackson's {@code @JsonProperty} and JAXB's
     * {@code @XmlElement} name the field explicitly, but a schema that relies on the
     * <em>default</em> naming policy reads the Java field name itself. Renaming such a
     * field silently changes the serialised document, so those fields are frozen.</p>
     */
    private static final String[] SERIALIZATION_ANNOTATION_PACKAGES = {
            "Lcom/google/gson/annotations/",
            "Lcom/fasterxml/jackson/annotation/",
            "Lcom/fasterxml/jackson/databind/annotation/",
            "Lorg/codehaus/jackson/map/annotate/",
            "Ljavax/xml/bind/annotation/",
            "Ljakarta/xml/bind/annotation/"
    };

    /**
     * True when the field carries an annotation that pins its serialised name.
     *
     * <p>Ported from nullfuscator's {@code GsonSchemaTransformer}. The original pins the
     * names by <em>adding</em> a {@code @SerializedName} annotation, which requires the
     * Gson library at run time; this port instead refuses to rename the field, which
     * needs no library and cannot break a schema.</p>
     */
    private static boolean isSerializationSchemaField(FieldNode field) {
        if (field == null) return false;
        if (hasSerializationAnnotation(field.visibleAnnotations)) return true;
        return hasSerializationAnnotation(field.invisibleAnnotations);
    }

    /**
     * P51: a field whose <em>name</em> is part of the {@code java.io} default serialised form.
     *
     * <p>When a {@code Serializable} class has no {@code serialPersistentFields}, the stream
     * format is the field list itself: every non-static, non-transient field is written under
     * its own name, and the reader matches by name. Renaming such a field silently changes
     * the wire format, so a stream written by an older build can no longer be read (and a
     * stream written by the protected build cannot be read by anything else).</p>
     *
     * <p>The same argument applies to {@code serialPersistentFields}, which is included here
     * even when it is static.</p>
     */
    private static boolean isDefaultSerializedField(PassContext ctx, String owner, FieldNode f) {
        if (f == null) return false;
        if ("serialPersistentFields".equals(f.name)) return true;
        if (ctx.analysis == null || owner == null) return false;
        if (!ctx.analysis.serializableClasses.contains(owner)) return false;
        return (f.access & (Opcodes.ACC_STATIC | Opcodes.ACC_TRANSIENT)) == 0;
    }

    private static boolean hasSerializationAnnotation(List<AnnotationNode> annotations) {
        if (annotations == null) return false;
        for (AnnotationNode a : annotations) {
            if (a == null || a.desc == null) continue;
            for (String prefix : SERIALIZATION_ANNOTATION_PACKAGES) {
                if (a.desc.startsWith(prefix)) return true;
            }
        }
        return false;
    }

    /**
     * Keep {@code virtualizer.methods} pointing at the methods that module F will actually
     * see. Entries come from YAML and/or {@code AnnotationPass}, both using pre-rename names.
     */
    private static void retargetVirtualizerMethods(PassContext ctx,
                                                    Map<String, String> classMap,
                                                    MethodPlan methods) {
        List<String> targets = ctx.config.virtualizer.methods;
        if (targets == null || targets.isEmpty()) return;
        List<String> rewritten = new ArrayList<>(targets.size());
        for (String entry : targets) {
            if (entry == null) {
                rewritten.add(null);
                continue;
            }
            int sep = entry.indexOf('#');
            if (sep < 0) sep = entry.indexOf('.'); // YAML also accepts owner.name
            if (sep <= 0 || sep == entry.length() - 1) {
                // Bare method name (or unknown format) - only the method name can change.
                String mapped = methods.newNames.get(entry);
                rewritten.add(mapped != null ? mapped : entry);
                continue;
            }
            String oldOwner = entry.substring(0, sep);
            String oldName = entry.substring(sep + 1);
            String newOwner = classMap.getOrDefault(oldOwner, oldOwner);
            String newName = methods.renamed.get(oldOwner + "#" + oldName);
            if (newName == null) newName = methods.newNames.getOrDefault(oldName, oldName);
            rewritten.add(newOwner + "#" + newName);
        }
        targets.clear();
        targets.addAll(rewritten);
    }

    /**
     * Publish both the original and the post-rename spelling of every annotation key. The
     * original spelling is kept so the test (and any earlier-bound pass) can still identify
     * the member; later passes look up the renamed spelling.
     */
    private static void retargetAnnotationSets(PassContext ctx,
                                               Map<String, String> classMap,
                                               MethodPlan methods, FieldPlan fields) {
        retargetSet(ctx.annotatedNoObfuscate, classMap, methods, fields);
        retargetSet(ctx.annotatedEncryptString, classMap, methods, fields);
        retargetSet(ctx.annotatedVirtualize, classMap, methods, fields);
        retargetSet(ctx.annotatedDecoy, classMap, methods, fields);
    }

    private static void retargetSet(Set<String> set, Map<String, String> classMap,
                                    MethodPlan methods, FieldPlan fields) {
        List<String> additions = new ArrayList<>();
        for (String key : set) {
            if (key == null) continue;
            int hash = key.indexOf('#');
            if (hash < 0) {
                String newOwner = classMap.get(key);
                if (newOwner != null) additions.add(newOwner);
                continue;
            }
            String owner = key.substring(0, hash);
            String name = key.substring(hash + 1);
            String newOwner = classMap.getOrDefault(owner, owner);
            String newName = methods.renamed.get(key);
            if (newName == null) newName = fields.renamed.get(key);
            if (newOwner.equals(owner) && newName == null) continue;
            additions.add(newOwner + "#" + (newName != null ? newName : name));
        }
        set.addAll(additions);
    }

    private static String key(String owner, String name, String desc) {
        return owner + NUL + name + NUL + desc;
    }

    // ---------------------------------------------------------------------
    // The remapper itself
    // ---------------------------------------------------------------------

    private static final class AegisRemapper extends Remapper {
        private final Map<String, String> classes;
        private final MethodPlan methods;
        private final FieldPlan fields;
        private final Map<String, ClassNode> originals;

        AegisRemapper(Map<String, String> classes, MethodPlan methods,
                      FieldPlan fields, Map<String, ClassNode> originals) {
            this.classes = classes;
            this.methods = methods;
            this.fields = fields;
            this.originals = originals;
        }

        @Override
        public String map(String internalName) {
            if (internalName == null) return null;
            String mapped = classes.get(internalName);
            return mapped != null ? mapped : internalName;
        }

        @Override
        public String mapMethodName(String owner, String name, String desc) {
            if (owner == null || name == null || name.startsWith("<") || name.equals("main")) {
                return name;
            }
            // Only rename when the declaration resolves inside the JAR being
            // obfuscated. Calls inherited from an external superclass must keep
            // their original JVM name.
            String declaring = declaringOwner(owner, name, desc);
            if (declaring == null) return name;
            // Anti-LLM mode reuses Object-like names for decoy signatures. Without this
            // per-declaration check a real toString()/hashCode()/equals() call would be
            // rewritten to the decoy name and break at runtime.
            if (!Boolean.TRUE.equals(methods.eligible.get(key(declaring, name, desc)))) {
                return name;
            }
            // With renamer.overloads=false each declaration has its own spelling; consult
            // that first and fall back to the name-level map used in overload-heavy mode.
            String mapped = methods.perDecl.get(key(declaring, name, desc));
            if (mapped == null) mapped = methods.newNames.get(name);
            return mapped != null ? mapped : name;
        }

        @Override
        public String mapInnerClassName(String name, String outerName, String innerName) {
            // ASM derives a named inner class's simple name from the renamed binary name by
            // skipping the part after the last '$' when that part is all digits. A generated
            // name that ends in "$<digits>" - the collision suffix the name generator uses -
            // therefore yields an EMPTY inner name, which CheckClassAdapter rejects
            // ("Invalid inner class name (must not be null or empty)") and which changes
            // Class.getSimpleName(). Fall back to the renamed class's own simple name.
            // An entry with a null inner name describes an anonymous or local class: that
            // null is meaningful and must be preserved.
            String mapped = super.mapInnerClassName(name, outerName, innerName);
            if (mapped != null && !mapped.isEmpty()) return mapped;
            if (innerName == null) return null;
            String remapped = map(name);
            if (remapped == null) return innerName;
            int slash = remapped.lastIndexOf('/');
            String simple = slash < 0 ? remapped : remapped.substring(slash + 1);
            return simple.isEmpty() ? innerName : simple;
        }

        @Override
        public String mapInvokeDynamicMethodName(String name, String desc) {
            // The call-site name of an invokedynamic is not a free label. For a lambda or            // a method reference it IS the name of the functional interface's single
            // abstract method, and LambdaMetafactory uses it to generate the class that
            // implements the interface. The renamer used to rewrite it with the global
            // name map, so any unrelated method of the JAR with the same simple name
            // decided the new spelling - and the generated class then no longer
            // implemented the interface method:
            //   java.lang.AbstractMethodError: ... does not define or inherit an
            //   implementation of the resolved method 'abstract void run()' of
            //   interface java.lang.Runnable
            // The very same name is the recipe of a string-concatenation call site and
            // the accessor name of a record's ObjectMethods bootstrap, so it is never
            // rewritten here.
            return name;
        }

        @Override
        public String mapFieldName(String owner, String name, String desc) {
            if (owner == null || name == null || !declaresField(owner, name)) return name;
            String mapped = fields.newNames.get(name);
            return mapped != null ? mapped : name;
        }

        /** Resolve a method through the owner's superclass/interface hierarchy. */
        private String declaringOwner(String owner, String name, String desc) {
            java.util.Deque<String> queue = new java.util.ArrayDeque<>();
            java.util.Set<String> visited = new java.util.HashSet<>();
            queue.add(owner);
            while (!queue.isEmpty()) {
                String o = queue.poll();
                if (o == null || !visited.add(o)) continue;
                ClassNode cn = originals.get(o);
                if (cn == null) continue;
                if (findMethod(cn, name, desc) != null) return o;
                if (cn.superName != null) queue.add(cn.superName);
                if (cn.interfaces != null) queue.addAll(cn.interfaces);
            }
            return null;
        }

        private boolean declaresField(String owner, String name) {
            java.util.Deque<String> queue = new java.util.ArrayDeque<>();
            java.util.Set<String> visited = new java.util.HashSet<>();
            queue.add(owner);
            while (!queue.isEmpty()) {
                String o = queue.poll();
                if (o == null || !visited.add(o)) continue;
                ClassNode cn = originals.get(o);
                if (cn == null) continue;
                if (findField(cn, name, null) != null) return true;
                if (cn.superName != null) queue.add(cn.superName);
                if (cn.interfaces != null) queue.addAll(cn.interfaces);
            }
            return false;
        }

        @Override
        public String mapRecordComponentName(String owner, String name, String desc) {
            // Record accessors are deliberately not renamed, so components keep
            // their original names to remain a valid record.
            return name;
        }
    }

    // ---------------------------------------------------------------------
    // Debug information
    // ---------------------------------------------------------------------

    private void handleDebugInfo(ClassNode cn, Config cfg, Random rnd) {
        boolean strip = cfg.renamer.stripDebug;
        if (strip) {
            cn.sourceFile = null;
            cn.sourceDebug = null;
            // EnclosingMethod is compile-time/debug metadata. InnerClasses and
            // Signature are kept: they carry runtime-reflectable semantics.
            cn.outerClass = null;
            cn.outerMethod = null;
            cn.outerMethodDesc = null;
            cn.invisibleAnnotations = null;
            cn.invisibleTypeAnnotations = null;

            for (FieldNode f : cn.fields) {
                f.invisibleAnnotations = null;
                f.invisibleTypeAnnotations = null;
            }
            for (MethodNode m : cn.methods) {
                m.localVariables = null;
                m.visibleLocalVariableAnnotations = null;
                m.invisibleLocalVariableAnnotations = null;
                m.parameters = null;
                m.visibleParameterAnnotations = null;
                m.invisibleParameterAnnotations = null;
                m.visibleAnnotableParameterCount = 0;
                m.invisibleAnnotableParameterCount = 0;
                m.invisibleAnnotations = null;
                m.invisibleTypeAnnotations = null;
                removeLineNumbers(m);
            }
            return;
        }

        if (cfg.renamer.scrambleLineNumbers) {
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode insn = m.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof LineNumberNode ln) {
                        ln.line = 1 + rnd.nextInt(65_000);
                    }
                }
            }
        }

        // Local/parameter debug names are not touched by ClassRemapper (ASM 9.x),
        // so rewrite them here when debug info is retained.
        Map<String, String> localNames = new HashMap<>();
        for (MethodNode m : cn.methods) {
            if (m.localVariables != null) {
                for (LocalVariableNode lv : m.localVariables) {
                    if (lv.name != null) {
                        lv.name = localNames.computeIfAbsent(lv.name,
                                k -> Names.shortName(rnd, 1 + rnd.nextInt(4)));
                    }
                }
            }
            if (m.parameters != null) {
                for (ParameterNode p : m.parameters) {
                    if (p.name != null) {
                        p.name = localNames.computeIfAbsent(p.name,
                                k -> Names.shortName(rnd, 1 + rnd.nextInt(4)));
                    }
                }
            }
        }
    }

    private static void removeLineNumbers(MethodNode m) {
        if (m.instructions == null) return;
        AbstractInsnNode insn = m.instructions.getFirst();
        while (insn != null) {
            AbstractInsnNode next = insn.getNext();
            if (insn instanceof LineNumberNode) {
                m.instructions.remove(insn);
            }
            insn = next;
        }
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    /** Anti-LLM naming is HARD+ only, so BALANCED builds keep conventional short names. */
    private static boolean antiLlm(Config cfg) {
        return cfg.controlFlow.antiLlmPatterns && cfg.profile.atLeast(Profile.HARD);
    }

    /**
     * Build a JVM-legal but visually confusing identifier. {@code zeroWidth} inserts a
     * ZWSP/ZWNJ/ZWJ/BOM inside the name: still a legal unqualified name at the class-file
     * level, but invisible in most decompiler renderings.
     */
    private static String confusableName(Random rnd, int length, boolean zeroWidth) {
        StringBuilder sb = new StringBuilder(length + 1);
        // Half the names start with a plain ASCII letter so the glyph sequence still
        // reads like an ordinary obfuscated identifier to a human scanning quickly.
        if (rnd.nextBoolean()) {
            sb.append("abcdefghijklmnopqrstuvwxyz".charAt(rnd.nextInt(26)));
        }
        for (int i = sb.length(); i < length; i++) {
            sb.append(CONFUSABLE.charAt(rnd.nextInt(CONFUSABLE.length())));
        }
        if (sb.length() == 0) {
            sb.append(CONFUSABLE.charAt(rnd.nextInt(CONFUSABLE.length())));
        }
        if (zeroWidth) {
            sb.insert(1 + rnd.nextInt(sb.length()),
                    ZERO_WIDTH.charAt(rnd.nextInt(ZERO_WIDTH.length())));
        }
        return sb.toString();
    }

    /** Deliberately misleading (but harmless) generated method name. */
    private static String misleadingName(Random rnd) {
        return MISLEADING[rnd.nextInt(MISLEADING.length)];
    }

    /**
     * {@code toString}/{@code hashCode}/{@code equals} are only safe as generated names
     * when the descriptor cannot accidentally turn the method into a real override of
     * {@link Object}'s method. Different descriptors make them decoys, not overrides.
     */
    private static boolean safeMisleadingName(String name, List<String[]> declarations) {
        if (name == null) return true;
        String forbiddenDesc = switch (name) {
            case "toString" -> "()Ljava/lang/String;";
            case "hashCode" -> "()I";
            case "equals" -> "(Ljava/lang/Object;)Z";
            default -> null;
        };
        if (forbiddenDesc == null) return true;
        for (String[] parts : declarations) {
            if (parts[2].equals(forbiddenDesc)) return false;
        }
        return true;
    }

    private static Set<String> reflectionStrings(PassContext ctx) {
        AnalysisResult ar = ctx.analysis;
        Set<String> s = ar == null ? null : ar.reflectionStrings;
        return s == null ? Collections.emptySet() : s;
    }

    private static boolean contains(Set<String> set, String value) {
        return set != null && value != null && set.contains(value);
    }

    private static void writeMappingFile(Path path, byte[] bytes) {
        if (path == null) return;
        try {
            Path parent = path.toAbsolutePath().getParent();
            if (parent != null) Files.createDirectories(parent);
            Files.writeString(path, new String(bytes, StandardCharsets.UTF_8), StandardCharsets.UTF_8);
        } catch (IOException | RuntimeException e) {
            System.err.println("[aegisj] warning: could not write mapping file " + path + ": " + e);
        }
    }
}
