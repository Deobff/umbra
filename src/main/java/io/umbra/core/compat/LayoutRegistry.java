package io.umbra.core.compat;

import io.umbra.core.model.ClassPool;

import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;

public final class LayoutRegistry {

    private static final Map<ClassPool, LayoutContext> CONTEXTS =
            Collections.synchronizedMap(new WeakHashMap<ClassPool, LayoutContext>());

    private LayoutRegistry() {
    }

    public static void attach(ClassPool pool, LayoutContext context) {
        if (pool != null && context != null) {
            CONTEXTS.put(pool, context);
        }
    }

    public static void put(ClassPool pool, JarLayout layout) {
        if (pool != null && layout != null) {
            CONTEXTS.put(pool, new LayoutContext(layout, LayoutOptions.defaults()));
        }
    }

    public static LayoutContext getContext(ClassPool pool) {
        return pool == null ? null : CONTEXTS.get(pool);
    }

    public static JarLayout get(ClassPool pool) {
        LayoutContext context = getContext(pool);
        return context == null ? null : context.layout();
    }

    public static JarLayout layout(ClassPool pool) {
        JarLayout layout = get(pool);
        return layout == null ? JarLayout.flat() : layout;
    }

    public static void detach(ClassPool pool) {
        if (pool != null) {
            CONTEXTS.remove(pool);
        }
    }
}
