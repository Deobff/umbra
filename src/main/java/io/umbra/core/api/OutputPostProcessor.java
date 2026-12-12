package io.umbra.core.api;

import java.nio.file.Path;

public interface OutputPostProcessor {

    String name();

    void process(Path output, PassContext context) throws Exception;
}
