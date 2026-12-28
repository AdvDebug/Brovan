package dev.brovan.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.IBinder;
import android.util.Log;

import androidx.annotation.Nullable;

/** Keeps a save going when the player leaves Brovan, because Android freezes the guests of an app without a screen. */
public final class ClientSaveService extends Service {

    private static final String CHANNEL = "client_save";
    private static final String EXTRA_NAME = "name";
    private static final int NOTIFICATION = 7201;

    private static ClientSaveService running;

    static void start(Context context, String name) {
        try {
            context.startForegroundService(new Intent(context, ClientSaveService.class).putExtra(EXTRA_NAME, name));
        } catch (RuntimeException refused) {
            Log.w("BrovanClient", "the save has no service: " + refused.getClass().getSimpleName());
        }
    }

    // A service that was asked for but has not started yet looks for itself.
    static void stopWhenDone() {
        if (running != null && !ClientSession.saves()) {
            running.stopSelf();
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        running = this;
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, getString(R.string.cloud_channel), NotificationManager.IMPORTANCE_LOW));
        Notification notification = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_cloud_saving)
                .setContentTitle(getString(R.string.cloud_saving))
                .setContentText(intent == null ? null : intent.getStringExtra(EXTRA_NAME))
                .setContentIntent(PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE))
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .build();
        startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        stopWhenDone();
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        running = null;
    }

    @Nullable
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
