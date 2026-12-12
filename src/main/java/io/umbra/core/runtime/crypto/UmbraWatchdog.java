package io.umbra.core.runtime.crypto;

public final class UmbraWatchdog extends Thread {

    private final String targetClass;
    private final String targetMethod;
    private final long delayMillis;
    private final int maxIterations;
    private final java.util.Random random;

    public UmbraWatchdog(String targetClass, String targetMethod, long delayMillis, int maxIterations) {
        this.targetClass = targetClass;
        this.targetMethod = targetMethod;
        this.delayMillis = delayMillis <= 0L ? 1000L : delayMillis;
        this.maxIterations = maxIterations;
        this.random = new java.util.Random(0x5DEECE66DL ^ System.nanoTime());
        setDaemon(true);
        setName("u" + Integer.toHexString(System.identityHashCode(this))
                + Integer.toHexString((int) (System.nanoTime() & 0xFFFF)));
    }

    private long nextDelayMillis() {
        long jitter = (long) (random.nextDouble() * Math.max(1L, delayMillis / 2L));
        return delayMillis + jitter;
    }

    @Override
    public void run() {
        int iteration = 0;
        while (maxIterations == 0 || iteration < maxIterations) {
            iteration++;
            try {
                Thread.sleep(nextDelayMillis());
            } catch (InterruptedException e) {
                return;
            }
            try {
                ClassLoader loader = getClass().getClassLoader();
                Class<?> type = Class.forName(targetClass, true, loader);
                java.lang.reflect.Method method = type.getDeclaredMethod(targetMethod);
                method.setAccessible(true);
                method.invoke(null);
            } catch (java.lang.reflect.InvocationTargetException e) {

                Throwable cause = e.getCause();
                if (cause != null) {
                    cause.printStackTrace();
                }
                Runtime.getRuntime().halt(1);
            } catch (Throwable ignored) {

            }
        }
    }
}
