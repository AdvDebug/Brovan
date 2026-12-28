package dev.brovan.app;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.Log;

import dev.brovan.BrovanNative;

public class GuestService extends Service {

    static final String ACTION_WAKE = "dev.brovan.app.action.WAKE_GUEST";
    static final String ACTION_CLOSE = "dev.brovan.app.action.CLOSE_GUEST";
    static final String ACTION_END = "dev.brovan.app.action.END_GUEST";

    private static final String TAG = "Brovan";
    private static final long START_WAIT_MS = 5000;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private boolean started;

    // Android can create a bound service again after its guest ended, and then no start follows.
    @Override
    public void onCreate() {
        super.onCreate();
        ui.postDelayed(() -> {
            if (!started && GuestRun.current() == null) {
                stopSelf();
                android.os.Process.killProcess(android.os.Process.myPid());
            }
        }, START_WAIT_MS);
    }

    // Android redelivers a start whose process died inside this call, and that guest's spawn token is spent.
    // The work is posted, so the call returns before native code runs.
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        started = true;
        if (intent == null || (flags & START_FLAG_RETRY) != 0) {
            Log.e(TAG, "[spawn] " + getClass().getSimpleName() + " was restarted after its guest ended");
            end(startId);
            return START_NOT_STICKY;
        }

        // Posted behind the spawn's start, so the run exists when a message follows it closely.
        if (intent.getAction() != null) {
            ui.post(() -> take(intent, startId));
            return START_NOT_STICKY;
        }

        int slot = GuestSpawner.slotOfService(getClass());
        ui.post(() -> {
            GuestSpawner.releaseSlot(this, slot);
            if (GuestRun.current() != null) {
                Log.e(TAG, "[spawn] slot " + slot + " already runs a guest");
                return;
            }

            GuestRun.create(this, intent, slot).startHidden();
        });
        return START_NOT_STICKY;
    }

    private void take(Intent message, int startId) {
        GuestRun run = GuestRun.current();
        String session = message.getStringExtra(PlayerActivity.EXTRA_SESSION);
        // A slot can have a new guest by the time a message for the last one comes.
        if (run != null && session != null && !session.equals(run.settings().getStringExtra(PlayerActivity.EXTRA_SESSION))) {
            return;
        }
        if (run == null || ACTION_END.equals(message.getAction())) {
            end(startId);
        } else if (ACTION_WAKE.equals(message.getAction())) {
            run.woken();
        } else if (ACTION_CLOSE.equals(message.getAction())) {
            BrovanNative.requestClose();
        }
    }

    private void end(int startId) {
        stopSelf(startId);
        android.os.Process.killProcess(android.os.Process.myPid());
    }

    @Override
    public IBinder onBind(Intent intent) {
        return new Binder();
    }
}
