package io.umbra.core.runtime.crypto;

import java.io.IOException;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;

public final class UmbraResourceHandler extends URLStreamHandler {

    private final UmbraClassLoader owner;

    public UmbraResourceHandler(UmbraClassLoader owner) {
        this.owner = owner;
    }

    @Override
    protected URLConnection openConnection(URL url) throws IOException {
        return new UmbraResourceConnection(url, owner);
    }

    @Override
    protected int getDefaultPort() {
        return -1;
    }
}
