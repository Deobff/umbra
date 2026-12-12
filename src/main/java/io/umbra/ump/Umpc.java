package io.umbra.ump;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public final class Umpc {

    private Umpc() {
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            System.err.println("usage: umpc <input.class|jar>... <output.ump>");
            System.exit(2);
        }
        try {
            List<byte[]> inputs = new ArrayList<byte[]>();
            for (int i = 0; i < args.length - 1; i++) {
                if (args[i].toLowerCase().endsWith(".jar")) {
                    readJar(args[i], inputs);
                } else {
                    inputs.add(Files.readAllBytes(Paths.get(args[i])));
                }
            }
            byte[] module = UmpCompiler.compile(inputs);
            Files.write(Paths.get(args[args.length - 1]), module);
            System.out.println("umpc: wrote " + args[args.length - 1] + " (" + module.length + " bytes)");
        } catch (IOException error) {
            System.err.println("umpc: " + error.getMessage());
            System.exit(1);
        }
    }

    private static void readJar(String path, List<byte[]> inputs) throws IOException {
        JarFile jar = new JarFile(path);
        try {
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (!entry.isDirectory() && entry.getName().endsWith(".class")) {
                    java.io.InputStream stream = jar.getInputStream(entry);
                    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                    byte[] buffer = new byte[8192];
                    int read;
                    while ((read = stream.read(buffer)) >= 0) out.write(buffer, 0, read);
                    stream.close();
                    inputs.add(out.toByteArray());
                }
            }
        } finally {
            jar.close();
        }
    }
}
