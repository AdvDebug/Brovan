package dev.brovan.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public final class StoreDownloadReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        String id = intent.getStringExtra(StoreDownloads.EXTRA_ID);
        if (id == null) {
            return;
        }
        PendingResult pending = goAsync();
        Context app = context.getApplicationContext();
        new Thread(() -> {
            try {
                StoreDownloads.pause(app, id);
            } finally {
                pending.finish();
            }
        }, "store-pause").start();
    }
}
