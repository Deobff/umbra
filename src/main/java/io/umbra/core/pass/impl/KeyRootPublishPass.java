package io.umbra.core.pass.impl;

import io.umbra.core.api.Pass;
import io.umbra.core.api.PassContext;
import io.umbra.core.runtime.crypto.NativeKeySupport;

public final class KeyRootPublishPass implements Pass {

    @Override
    public String name() {
        return "native-root-publication";
    }

    @Override
    public int order() {
        return 5;
    }

    @Override
    public boolean enabled(PassContext context) {

        boolean bridgeExpected = context.config().optionBool("classEncryption.nativeKey", true)
                && context.config().optionBool("antiDebug.nativeGuard", true)
                && context.config().optionInt("antiDebug.level", 0) > 0;
        if (!bridgeExpected) {
            return false;
        }
        return context.config().optionBool("classEncryption.enabled", false)
                || context.config().optionBool("integrity.enabled", false)
                || context.config().stringEncryption().enabled();
    }

    @Override
    public void run(PassContext context) {
        byte[] root = NativeKeySupport.ensureBuildRoot(context);
        if (root == null) {
            context.stats().text("keyRoot.published", "none");
            return;
        }
        context.stats().text("keyRoot.published", "early");
        context.stats().add("keyRoot.bytes", root.length);
        context.log().debug("key-root-publish: deterministic build root published at order 5");
    }
}
