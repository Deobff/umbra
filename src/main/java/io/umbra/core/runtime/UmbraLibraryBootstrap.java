package io.umbra.core.runtime;

import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

public final class UmbraLibraryBootstrap {

    private static final String ENTRY_ATTRIBUTE = "Main-Class";

    private static final int ROOT_BYTES = 32;

    private UmbraLibraryBootstrap() {
    }

    public static ClassLoader open(File jar, byte[] root) throws IOException {
        if (root == null || root.length != ROOT_BYTES) {
            throw new IOException("sealed library key root must be " + ROOT_BYTES + " bytes");
        }
        return open(jar, root, true);
    }

    public static ClassLoader open(File jar) throws IOException {
        return open(jar, null, false);
    }

    private static ClassLoader open(File jar, byte[] root, boolean withRoot) throws IOException {
        if (jar == null || !jar.isFile()) {
            throw new IOException("sealed library is missing");
        }
        String entry = loaderEntry(jar);
        if (entry == null || entry.isEmpty()) {
            throw new IOException("sealed library has no bootstrap entry");
        }
        try {
            URL location = jar.toURI().toURL();
            URLClassLoader host = new URLClassLoader(new URL[] { location },
                    UmbraLibraryBootstrap.class.getClassLoader());
            Class<?> loaderType = Class.forName(entry, true, host);
            if (withRoot) {

                java.lang.reflect.Method install =
                        loaderType.getMethod("installHostRoot", byte[].class);
                install.invoke(null, (Object) root.clone());
            }
            Object instance = loaderType.getDeclaredConstructor().newInstance();
            if (instance instanceof ClassLoader) {
                return (ClassLoader) instance;
            }
        } catch (IOException failure) {
            throw failure;
        } catch (Throwable failure) {
            throw new IOException("sealed library could not be opened");
        }
        throw new IOException("sealed library loader is not a ClassLoader");
    }

    private static String loaderEntry(File jar) {
        try {
            JarFile file = new JarFile(jar);
            try {
                Manifest manifest = file.getManifest();
                if (manifest == null) {
                    return null;
                }
                return manifest.getMainAttributes().getValue(ENTRY_ATTRIBUTE);
            } finally {
                file.close();
            }
        } catch (Throwable unreadable) {
            return null;
        }
    }
}
