package com.aegisj.analysis;

import com.aegisj.ingest.Workspace;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * P52 — the {@code java.util.ServiceLoader} contract.
 *
 * <p>A service provider is described by two artefacts that live in different places:</p>
 * <ul>
 *   <li>the <em>file name</em> {@code META-INF/services/<binary name of the service>}
 *       — {@code ServiceLoader} looks the file up under exactly that name;</li>
 *   <li>the <em>file content</em> — one binary class name per line, naming the provider
 *       implementation that {@code ServiceLoader} instantiates reflectively.</li>
 * </ul>
 *
 * <p>Both artefacts name classes by their <em>binary name</em>. Obfuscating a class
 * therefore breaks the service declaration unless the declaration is rewritten with the
 * same map that renamed the class: the file keeps its old name and the JVM never finds
 * it ({@code ServiceConfigurationError: provider not found}), or the file is found but
 * names a class that no longer exists ({@code ClassNotFoundException}).</p>
 *
 * <p>The scan below records both halves so that every later pass can honour them:</p>
 * <ul>
 *   <li>{@link AnalysisResult#serviceInterfaces} — the service types declared by the
 *       application itself;</li>
 *   <li>{@link AnalysisResult#serviceProviders} — the provider implementations listed in
 *       the declaration files. A provider must stay public and keep a public no-argument
 *       constructor, because {@code ServiceLoader} instantiates it reflectively.</li>
 * </ul>
 */
public final class ServiceProviderAbi {

    /** The resource prefix that carries a service declaration. */
    public static final String SERVICES_PREFIX = "META-INF/services/";

    private ServiceProviderAbi() {
    }

    /**
     * Records the service interfaces and providers declared by the workspace.
     *
     * <p>Both a plain declaration ({@code META-INF/services/svc.Plugin}) and a
     * multi-release one ({@code META-INF/versions/9/META-INF/services/svc.Plugin}) are
     * recognised: the prefix may appear anywhere in the resource path.</p>
     *
     * @param ws     the ingested workspace
     * @param result the analysis result to publish the contract into
     */
    public static void scan(Workspace ws, AnalysisResult result) {
        if (ws == null || result == null) return;
        for (Map.Entry<String, byte[]> entry : ws.resources.entrySet()) {
            String path = entry.getKey();
            if (path == null) continue;
            int at = path.indexOf(SERVICES_PREFIX);
            if (at < 0) continue;
            String serviceName = path.substring(at + SERVICES_PREFIX.length()).trim();
            if (serviceName.isEmpty()) continue;
            String serviceInternal = serviceName.replace('.', '/');
            if (ws.classes.containsKey(serviceInternal)) {
                result.serviceInterfaces.add(serviceInternal);
            }
            for (String provider : providerNames(entry.getValue())) {
                String internal = provider.replace('.', '/');
                if (ws.classes.containsKey(internal)) {
                    result.serviceProviders.add(internal);
                }
            }
        }
    }

    /**
     * Extracts the provider binary names from a service declaration file.
     *
     * <p>The format is one binary class name per line. A {@code #} starts a comment that
     * runs to the end of the line, and blank lines are ignored. Everything else is
     * returned verbatim, because a provider that is not part of the JAR (an optional
     * integration) must keep its original spelling.</p>
     *
     * @param bytes the raw declaration file
     * @return the provider binary names, in file order
     */
    public static java.util.List<String> providerNames(byte[] bytes) {
        java.util.List<String> names = new java.util.ArrayList<>();
        if (bytes == null || bytes.length == 0) return names;
        String text = new String(bytes, StandardCharsets.UTF_8);
        for (String line : text.split("\\R")) {
            int hash = line.indexOf('#');
            String head = hash < 0 ? line : line.substring(0, hash);
            String trimmed = head.trim();
            if (trimmed.isEmpty()) continue;
            names.add(trimmed);
        }
        return names;
    }

    /** True when the class is listed as a provider in a service declaration. */
    public static boolean isServiceProvider(AnalysisResult analysis, String internalName) {
        return analysis != null && internalName != null
                && analysis.serviceProviders.contains(internalName);
    }

    /** True when the class is the service type of a service declaration. */
    public static boolean isServiceInterface(AnalysisResult analysis, String internalName) {
        return analysis != null && internalName != null
                && analysis.serviceInterfaces.contains(internalName);
    }
}
