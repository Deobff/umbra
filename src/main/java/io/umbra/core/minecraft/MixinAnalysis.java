package io.umbra.core.minecraft;

import java.util.Collections;
import java.util.List;

public final class MixinAnalysis {

    public static final MixinAnalysis EMPTY = new MixinAnalysis(
            Collections.<String>emptyList(), Collections.<String>emptyList(),
            Collections.<String>emptyList(), Collections.<String>emptyList(),
            Collections.<String>emptyList(), Collections.<String>emptyList(),
            Collections.<String>emptyList());

    private final List<String> mixinClasses;
    private final List<String> targetClasses;
    private final List<String> keepRules;
    private final List<String> bodySkipGlobs;
    private final List<String> notes;
    private final List<String> refmapFiles;
    private final List<String> refmapHits;

    public MixinAnalysis(List<String> mixinClasses, List<String> targetClasses,
                         List<String> keepRules, List<String> bodySkipGlobs,
                         List<String> notes, List<String> refmapFiles,
                         List<String> refmapHits) {
        this.mixinClasses = unmodifiable(mixinClasses);
        this.targetClasses = unmodifiable(targetClasses);
        this.keepRules = unmodifiable(keepRules);
        this.bodySkipGlobs = unmodifiable(bodySkipGlobs);
        this.notes = unmodifiable(notes);
        this.refmapFiles = unmodifiable(refmapFiles);
        this.refmapHits = unmodifiable(refmapHits);
    }

    private static List<String> unmodifiable(List<String> values) {
        return values == null ? Collections.<String>emptyList()
                : Collections.unmodifiableList(new java.util.ArrayList<String>(values));
    }

    public List<String> mixinClasses() {
        return mixinClasses;
    }

    public List<String> targetClasses() {
        return targetClasses;
    }

    public List<String> keepRules() {
        return keepRules;
    }

    public List<String> bodySkipGlobs() {
        return bodySkipGlobs;
    }

    public List<String> notes() {
        return notes;
    }

    public List<String> refmapFiles() {
        return refmapFiles;
    }

    public List<String> refmapHits() {
        return refmapHits;
    }
}
