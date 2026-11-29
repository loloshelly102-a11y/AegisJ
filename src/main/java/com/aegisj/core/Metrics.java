package com.aegisj.core;

import java.util.LinkedHashMap;
import java.util.Map;

/** Simple counter/timing bag used to report what each pass actually changed. */
public final class Metrics {
    private final Map<String, Long> counters = new LinkedHashMap<>();

    public void increment(String key) {
        counters.merge(key, 1L, Long::sum);
    }

    public void increment(String key, long delta) {
        counters.merge(key, delta, Long::sum);
    }

    public long get(String key) {
        return counters.getOrDefault(key, 0L);
    }

    public Map<String, Long> snapshot() {
        return new LinkedHashMap<>(counters);
    }
}
