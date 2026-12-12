package io.umbra.core.api;

import java.util.Set;

public interface NativeBridge {

    boolean isAvailable();

    void transform(PassContext context, Set<String> methodKeys) throws Exception;
}
