package io.umbra.core.pass.impl.integer;

import io.umbra.core.api.PassContext;

import java.util.LinkedHashMap;
import java.util.Map;

public final class IntegerMaskStats {

    public static final String SITES = "integer.masks.sites";

    public static final String TOTAL = "integer.masks.total";

    public static final String FAMILIES = "integer.masks.families";

    public static final String SWAPPED = "integer.masks.swapped";

    private long sites;
    private long total;
    private long swapped;
    private final Map<String, Long> families = new LinkedHashMap<String, Long>();

    public synchronized void record(IntMaskStack stack) {
        if (stack == null) {
            return;
        }
        sites++;
        total += stack.size();
        for (int i = 0; i < stack.size(); i++) {
            bump(stack.masks().get(i).family());
        }
    }

    private void bump(String family) {
        Long current = families.get(family);
        families.put(family, Long.valueOf(current == null ? 1L : current.longValue() + 1L));
    }

    public synchronized void swapped() {
        swapped++;
    }

    public synchronized long sites() {
        return sites;
    }

    public synchronized long total() {
        return total;
    }

    public synchronized long swappedCount() {
        return swapped;
    }

    public synchronized String familiesText() {
        StringBuilder out = new StringBuilder();
        for (Map.Entry<String, Long> entry : families.entrySet()) {
            if (out.length() > 0) {
                out.append(',');
            }
            out.append(entry.getKey()).append('=').append(entry.getValue().longValue());
        }
        return out.toString();
    }

    public void merge(IntegerMaskStats other) {
        if (other == null) {
            return;
        }
        synchronized (other) {
            synchronized (this) {
                this.sites += other.sites;
                this.total += other.total;
                this.swapped += other.swapped;
                for (Map.Entry<String, Long> entry : other.families.entrySet()) {
                    Long current = this.families.get(entry.getKey());
                    this.families.put(entry.getKey(), Long.valueOf(
                            (current == null ? 0L : current.longValue()) + entry.getValue().longValue()));
                }
            }
        }
    }

    public void report(PassContext context) {
        if (context == null) {
            return;
        }
        long siteCount;
        long stageCount;
        long swapCount;
        String mix;
        synchronized (this) {
            siteCount = sites;
            stageCount = total;
            swapCount = swapped;
            mix = familiesText();
        }
        context.stats().add(SITES, siteCount);
        context.stats().add(TOTAL, stageCount);
        context.stats().add(SWAPPED, swapCount);
        if (!mix.isEmpty()) {
            context.stats().text(FAMILIES, mix);
        }
    }

    @Override
    public synchronized String toString() {
        return "sites=" + sites + " masks=" + total + " swapped=" + swapped
                + " families=[" + familiesText() + "]";
    }
}
