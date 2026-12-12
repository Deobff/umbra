package io.umbra.core.jni;

import io.umbra.core.util.Log;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public final class NativeCompiler {

    private static final long COMPILE_TIMEOUT_SECONDS = 180L;

    private static final long COMPILE_TIMEOUT_MAX_SECONDS = 1800L;

    private static final long LARGE_UNIT_BYTES = 2L * 1024L * 1024L;

    public static final class Result {
        private final boolean success;
        private final Path library;
        private final String command;
        private final String output;
        private final long millis;

        Result(boolean success, Path library, String command, String output, long millis) {
            this.success = success;
            this.library = library;
            this.command = command;
            this.output = output;
            this.millis = millis;
        }

        public boolean success() { return success; }
        public Path library() { return library; }

        public String command() { return command; }

        public String output() { return output; }
        public long millis() { return millis; }
    }

    private NativeCompiler() {
    }

    public static String resolve(String configured, Log log) {
        if (configured != null && !configured.trim().isEmpty()) {
            String value = configured.trim();
            if (works(value)) {
                return value;
            }
            log.warn("native compiler not found or not executable: %s", value);
            return null;
        }
        List<String> candidates = new ArrayList<String>(Arrays.asList(
                "zig", "zig.exe"));
        String userHome = System.getProperty("user.home");
        if (userHome != null) {
            candidates.add(userHome + "/Downloads/zig/zig.exe");
            candidates.add(userHome + "/zig/zig.exe");
            candidates.add(userHome + "/scoop/shims/zig.exe");
        }
        candidates.add("C:/zig/zig.exe");
        candidates.add("C:/Program Files/zig/zig.exe");
        String bundledZig = toolPath("zig", "zig.exe");
        if (bundledZig != null) candidates.add(bundledZig);
        candidates.addAll(Arrays.asList("gcc", "clang", "cc", "g++", "clang++", "tcc"));
        if (File.separatorChar == '\\') {
            candidates.add("C:/Program Files/Zulu/zulu-8/bin/gcc.exe");
        }
        for (String candidate : candidates) {
            if (works(candidate)) {
                return candidate;
            }
        }
        return searchZigUnderDownloads(log);
    }

    private static String searchZigUnderDownloads(Log log) {
        String userHome = System.getProperty("user.home");
        if (userHome == null) {
            return null;
        }
        File downloads = new File(userHome, "Downloads");
        File[] entries = downloads.listFiles();
        if (entries == null) {
            return null;
        }
        Arrays.sort(entries);
        for (File entry : entries) {
            if (!entry.isDirectory() || !entry.getName().toLowerCase(java.util.Locale.ROOT).startsWith("zig")) {
                continue;
            }
            File zig = new File(entry, "zig.exe");
            if (zig.isFile() && works(zig.getAbsolutePath())) {
                return zig.getAbsolutePath();
            }
        }
        return null;
    }

    private static boolean hasZigLib(String compiler) {
        File file = new File(compiler);
        File base = file.isAbsolute() ? file.getParentFile() : null;
        if (base == null) {
            return true;
        }
        File lib = new File(base, "lib");
        return new File(lib, "std").isDirectory()
                && new File(lib, "std" + File.separator + "std.zig").isFile()
                || new File(lib, "std").isDirectory();
    }

    public static boolean isZig(String compiler) {
        if (compiler == null) {
            return false;
        }
        String name = compiler.trim().toLowerCase(java.util.Locale.ROOT);
        return name.endsWith("zig") || name.endsWith("zig.exe");
    }

    private static String zigTarget(String target) {
        if ("linux".equals(target)) {
            return "x86_64-linux-gnu";
        }
        if ("macos".equals(target)) {
            return "x86_64-macos";
        }
        return "x86_64-windows-gnu";
    }

    private static void pinPeTimestamp(Path library) {
        try {
            byte[] data = Files.readAllBytes(library);
            if (data.length < 0x40 || data[0] != 'M' || data[1] != 'Z') {
                return;
            }
            int lfanew = (data[0x3C] & 0xFF) | ((data[0x3D] & 0xFF) << 8)
                    | ((data[0x3E] & 0xFF) << 16) | ((data[0x3F] & 0xFF) << 24);
            int stamp = lfanew + 8;
            if (lfanew <= 0 || stamp + 4 > data.length) {
                return;
            }
            data[stamp] = 0;
            data[stamp + 1] = 0;
            data[stamp + 2] = 0;
            data[stamp + 3] = 0;
            Files.write(library, data);
        } catch (IOException ignored) {

        }
    }

    private static File installationRoot() {
        try {
            File code = new File(NativeCompiler.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI());
            File base = code.isDirectory() ? code : code.getParentFile();
            return base;
        } catch (Exception unavailable) {
            return null;
        }
    }

    private static String toolPath(String... parts) {
        File base = installationRoot();
        if (base == null) return null;
        for (int up = 0; up < 3 && base != null; up++) {
            File candidate = base;
            for (String part : parts) candidate = new File(candidate, part);
            if (candidate.isFile() && works(candidate.getAbsolutePath())) {
                return candidate.getAbsolutePath();
            }
            base = base.getParentFile();
        }
        return null;
    }

    private static boolean works(String compiler) {
        if (isZig(compiler) && !hasZigLib(compiler)) {
            return false;
        }
        try {
            ProcessBuilder builder = new ProcessBuilder(compiler, isZig(compiler) ? "version" : "--version");
            builder.redirectErrorStream(true);

            File sink = File.createTempFile(randomToken(), ".txt");
            try {
                builder.redirectOutput(sink);
                Process process = builder.start();
                boolean finished = process.waitFor(20L, TimeUnit.SECONDS);
                if (!finished) {
                    process.destroyForcibly();
                    return false;
                }
                return process.exitValue() == 0;
            } finally {
                if (!sink.delete()) {
                    sink.deleteOnExit();
                }
            }
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    public static List<String> jniIncludeDirectories() {
        Set<String> candidates = new LinkedHashSet<String>();
        List<String> homes = new ArrayList<String>();
        String javaHome = System.getProperty("java.home");
        if (javaHome != null) {
            homes.add(javaHome);
            File parent = new File(javaHome).getParentFile();
            if (parent != null) {
                homes.add(parent.getAbsolutePath());
            }
        }
        String envHome = System.getenv("JAVA_HOME");
        if (envHome != null && !envHome.trim().isEmpty()) {
            homes.add(envHome.trim());
        }
        homes.add("C:/Program Files/Zulu/zulu-8");
        File bundled = installationRoot();
        if (bundled != null) {
            homes.add(new File(bundled, "tools/jni").getAbsolutePath());
            File parent = bundled.getParentFile();
            if (parent != null) homes.add(new File(parent, "tools/jni").getAbsolutePath());
        }
        for (String home : homes) {
            candidates.add(home + File.separator + "include");
            candidates.add(home + File.separator + "include" + File.separator + "win32");
        }
        List<String> result = new ArrayList<String>();
        Set<String> seen = new LinkedHashSet<String>();
        for (String candidate : candidates) {
            Path path = new File(candidate).toPath();
            if (Files.isDirectory(path)) {
                String absolute = path.toAbsolutePath().toString();
                if (seen.add(absolute)) {
                    result.add(absolute);
                }
            }
        }
        return result;
    }

    public static boolean hasJniHeaders() {
        for (String directory : jniIncludeDirectories()) {
            if (Files.isRegularFile(new File(directory, "jni.h").toPath())) {
                return true;
            }
        }
        return false;
    }

    public static List<String> command(String compiler, Path source, Path library, String target,
                                       String extraFlags) {
        return command(compiler, source, library, target, extraFlags, true);
    }

    public static List<String> command(String compiler, Path source, Path library, String target,
                                       String extraFlags, boolean reproducible) {
        List<String> command = new ArrayList<String>();
        boolean zig = isZig(compiler);
        command.add(compiler);
        String normalized = target == null ? "windows" : target.trim().toLowerCase(java.util.Locale.ROOT);
        if (zig) {
            command.add("cc");
            command.add("-target");
            command.add(zigTarget(normalized));
        }
        if ("linux".equals(normalized)) {
            command.add("-shared");
            command.add("-fPIC");
        } else if ("macos".equals(normalized)) {
            command.add("-dynamiclib");
            command.add("-fPIC");
        } else {
            command.add("-shared");
            if (!zig) {
                command.add("-static-libgcc");
                command.add("-Wl,--image-base,0x10000000");
                if (reproducible) {
                    command.add("-Wl,--no-insert-timestamp");
                }
            }
        }
        command.add(optimizationLevel(source));
        command.add("-fwrapv");
        command.add("-fno-strict-aliasing");
        command.add("-o");
        command.add(library.toAbsolutePath().toString());
        command.add(source.toAbsolutePath().toString());
        for (String include : jniIncludeDirectories()) {
            command.add("-I" + include);
        }
        command.addAll(tokenize(extraFlags));
        return command;
    }

    static long timeoutSeconds(Path source) {
        long bytes = sourceSize(source);
        long scaled = COMPILE_TIMEOUT_SECONDS + (bytes / (1024L * 1024L)) * 4L;
        return Math.min(COMPILE_TIMEOUT_MAX_SECONDS, scaled);
    }

    static String optimizationLevel(Path source) {
        return sourceSize(source) >= LARGE_UNIT_BYTES ? "-O1" : "-O2";
    }

    private static long sourceSize(Path source) {
        try {
            return Files.size(source);
        } catch (IOException e) {

            return 0L;
        }
    }

    public static Result compile(String compiler, Path source, Path library, String target,
                                 String extraFlags, Log log) {
        return compile(compiler, source, library, target, extraFlags, log, true);
    }

    public static Result compile(String compiler, Path source, Path library, String target,
                                 String extraFlags, Log log, boolean reproducible) {
        List<String> command = command(compiler, source, library, target, extraFlags, reproducible);
        long timeoutSeconds = timeoutSeconds(source);
        long start = System.currentTimeMillis();
        Path logFile = null;
        try {
            logFile = Files.createTempFile(randomToken(), ".log");
            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            builder.redirectOutput(logFile.toFile());
            Process process = builder.start();
            boolean finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            String output;
            if (!finished) {
                process.destroyForcibly();
            }
            output = new String(Files.readAllBytes(logFile), StandardCharsets.UTF_8);
            if (!finished) {

                output = "[timed out after " + timeoutSeconds + "s]\n" + output;
            }
            int exit = finished ? process.exitValue() : -1;
            boolean ok = finished && exit == 0 && Files.isRegularFile(library);
            if (ok && reproducible && "windows".equals(target)) {
                pinPeTimestamp(library);
            }
            return new Result(ok, library, render(command), output, System.currentTimeMillis() - start);
        } catch (IOException e) {
            return new Result(false, library, render(command), String.valueOf(e),
                    System.currentTimeMillis() - start);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result(false, library, render(command), "interrupted",
                    System.currentTimeMillis() - start);
        } finally {
            if (logFile != null) {
                try {
                    Files.deleteIfExists(logFile);
                } catch (IOException ignored) {

                }
            }
        }
    }

    public static String randomToken() {
        return Long.toHexString(java.util.concurrent.ThreadLocalRandom.current().nextLong()
                & 0x7FFFFFFFFFFFFFFFL);
    }

    public static List<String> tokenize(String flags) {
        List<String> tokens = new ArrayList<String>();
        if (flags == null) {
            return tokens;
        }
        StringBuilder current = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < flags.length(); i++) {
            char c = flags.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            } else if (!quoted && Character.isWhitespace(c)) {
                if (current.length() > 0) {
                    tokens.add(current.toString());
                    current.setLength(0);
                }
            } else {
                current.append(c);
            }
        }
        if (current.length() > 0) {
            tokens.add(current.toString());
        }
        return tokens;
    }

    private static String render(List<String> command) {
        StringBuilder out = new StringBuilder();
        for (String argument : command) {
            if (out.length() > 0) {
                out.append(' ');
            }
            if (argument.indexOf(' ') >= 0) {
                out.append('"').append(argument).append('"');
            } else {
                out.append(argument);
            }
        }
        return out.toString();
    }
}
