package dev.brovan.app;

import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.IBinder;
import android.os.PowerManager;
import android.os.SystemClock;

// A foreground service gets no system wake lock.
public final class StoreDownloadService extends Service {

    private static final long WAKE_MS = 10 * 60_000;
    private static final long WAKE_RENEW_MS = 5 * 60_000;

    private volatile boolean stopping;
    private boolean again;
    private int lastStart;
    private Thread worker;
    private PowerManager.WakeLock wake;
    private volatile StoreDownloadRunner runner;
    private long wakeRenewed;

    @Override
    public void onCreate() {
        super.onCreate();
        wake = getSystemService(PowerManager.class).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "brovan:downloads");
        wake.setReferenceCounted(false);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        startForeground(StoreDownloads.NOTIFICATION_PROGRESS, StoreDownloads.progressBuilder(this).build(),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        synchronized (this) {
            lastStart = startId;
            again = true;
            if (worker == null) {
                worker = new Thread(this::work, "store-downloads");
                worker.start();
            }
        }
        return START_NOT_STICKY;
    }

    private void work() {
        StoreDownloadRunner.Host host = new StoreDownloadRunner.Host() {
            @Override
            public boolean stopping() {
                return stopping;
            }

            @Override
            public void transferring() {
                long now = SystemClock.elapsedRealtime();
                if (!wake.isHeld() || now - wakeRenewed > WAKE_RENEW_MS) {
                    wake.acquire(WAKE_MS);
                    wakeRenewed = now;
                }
            }

            @Override
            public void waiting() {
                if (wake.isHeld()) {
                    wake.release();
                }
            }
        };
        while (true) {
            synchronized (this) {
                if (!again || stopping) {
                    worker = null;
                    if (wake.isHeld()) {
                        wake.release();
                    }
                    if (stopSelfResult(lastStart)) {
                        stopForeground(STOP_FOREGROUND_REMOVE);
                    }
                    return;
                }
                again = false;
            }
            runner = new StoreDownloadRunner(this, host);
            runner.run();
            runner = null;
            if (wake.isHeld()) {
                wake.release();
            }
        }
    }

    @Override
    public void onDestroy() {
        stopping = true;
        StoreDownloadRunner current = runner;
        if (current != null) {
            current.wake();
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
