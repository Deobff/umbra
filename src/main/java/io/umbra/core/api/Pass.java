package io.umbra.core.api;

public interface Pass {

    String name();

    int order();

    boolean enabled(PassContext context);

    void run(PassContext context) throws Exception;
}
