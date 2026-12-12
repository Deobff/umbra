package io.umbra.core.runtime;

public final class UmbraGuard extends Thread {

    private final long intervalMs;

    private UmbraGuard(long intervalMs) {
        super("umbra-guard-wd");
        this.intervalMs = Math.max(250L, intervalMs);
        setDaemon(true);
    }

    public static void startGuard(long intervalMs) {
        UmbraGuard thread = new UmbraGuard(intervalMs);
        thread.start();
    }

    @Override
    public void run() {
        while (true) {
            try {
                Thread.sleep(intervalMs);
            } catch (InterruptedException interrupted) {
                return;
            }
            try {
                UmbraNativeGuard.check();
            } catch (Throwable failure) {
                UmbraNativeGuard.onWatchdogFailure(failure);
            }
        }
    }
}
