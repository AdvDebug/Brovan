package dev.brovan.app;

import android.Manifest;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.os.Build;
import android.text.format.Formatter;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.SwitchCompat;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.util.ArrayDeque;
import java.util.concurrent.ExecutorService;

/** The sheet that asks before a store game downloads: sizes, free space and the Wi-Fi rule. */
final class InstallSheet {

    private static final String PREFERENCES = "store_downloads";
    private static final String KEY_WIFI_ONLY = "wifi_only";
    private static final int NOTIFICATION_REQUEST = 7102;
    private static final long SPACE_MARGIN = 256L << 20;

    private InstallSheet() {
    }

    static void show(AppCompatActivity activity, StoreAccounts accounts, ExecutorService worker, Library library,
                     StoreGameAdapter.Game game, Bitmap cover, Runnable queued) {
        View content = LayoutInflater.from(activity).inflate(R.layout.dialog_store_install, null, false);
        Theming.apply(content, Palette.defaults(), new Settings(activity).palette());
        ((TextView) content.findViewById(R.id.install_title)).setText(game.title);
        if (cover != null) {
            ((ImageView) content.findViewById(R.id.install_cover)).setImageBitmap(cover);
        }
        TextView version = content.findViewById(R.id.install_version);
        TextView sizes = content.findViewById(R.id.install_sizes);
        TextView status = content.findViewById(R.id.install_status);
        SwitchCompat wifi = content.findViewById(R.id.install_wifi);
        SharedPreferences preferences = activity.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE);
        wifi.setChecked(preferences.getBoolean(KEY_WIFI_ONLY, true));
        sizes.setText(R.string.install_checking);

        AlertDialog dialog = Theming.dialog(activity)
                .setView(content)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.install_button, null)
                .create();
        StoreDownloads.Entry entry = new StoreDownloads.Entry();
        entry.store = StoreAccounts.EPIC;
        entry.app = game.app;
        entry.space = game.space;
        entry.item = game.item;
        entry.title = game.title;
        entry.cover = game.cover;
        dialog.setOnShowListener(shown -> {
            Button install = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            install.setEnabled(false);
            install.setOnClickListener(button -> {
                preferences.edit().putBoolean(KEY_WIFI_ONLY, wifi.isChecked()).apply();
                entry.wifiOnly = wifi.isChecked();
                askForNotifications(activity);
                if (!StoreDownloads.enqueue(activity, entry)) {
                    status.setText(R.string.downloads_not_saved);
                    status.setVisibility(View.VISIBLE);
                    return;
                }
                dialog.dismiss();
                queued.run();
            });
        });
        dialog.show();

        JSONObject request = new JSONObject();
        try {
            request.put("game", entry.game());
        } catch (JSONException impossible) {
            return;
        }
        StoreDownloads.Entry partial = StoreDownloads.find(activity, entry.store, entry.app);
        File root = partial == null || StoreDownloads.DONE.equals(partial.state) ? null
                : library.storeDirectory(partial.store, partial.app, partial.id);
        accounts.call(StoreAccounts.EPIC, "prepare", request, reply -> {
            if (!dialog.isShowing()) {
                return;
            }
            if (!reply.optBoolean("ok")) {
                sizes.setVisibility(View.GONE);
                status.setText("signedOut".equals(reply.optString("error"))
                        ? activity.getString(R.string.download_signed_out) : EpicSignIn.message(activity, reply));
                status.setVisibility(View.VISIBLE);
                return;
            }
            entry.downloadBytes = reply.optLong("downloadBytes");
            long needed = reply.optLong("installBytes");
            version.setText(activity.getString(R.string.install_version, reply.optString("version")));
            worker.execute(() -> {
                long free = usableSpace(root == null ? library.storeDirectory(entry.store, entry.app, "new") : root);
                long present = root == null ? 0 : treeSize(root);
                activity.runOnUiThread(() -> {
                    if (!dialog.isShowing()) {
                        return;
                    }
                    sizes.setText(activity.getString(R.string.install_sizes,
                            Formatter.formatShortFileSize(activity, entry.downloadBytes),
                            Formatter.formatShortFileSize(activity, needed),
                            Formatter.formatShortFileSize(activity, free)));
                    long missing = Math.max(0, needed - present) + SPACE_MARGIN - free;
                    if (missing > 0) {
                        status.setText(activity.getString(R.string.install_no_space,
                                Formatter.formatShortFileSize(activity, missing)));
                        status.setVisibility(View.VISIBLE);
                        return;
                    }
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);
                });
            });
        });
    }

    private static long usableSpace(File root) {
        File existing = root;
        while (existing != null && !existing.exists()) {
            existing = existing.getParentFile();
        }
        return existing == null ? 0 : existing.getUsableSpace();
    }

    // Bytes a resumed install already holds, so a half-finished download is not asked for its whole size again.
    private static long treeSize(File root) {
        long total = 0;
        ArrayDeque<File> pending = new ArrayDeque<>();
        pending.add(root);
        while (!pending.isEmpty()) {
            File[] children = pending.poll().listFiles();
            if (children == null) {
                continue;
            }
            for (File child : children) {
                if (child.isDirectory()) {
                    pending.add(child);
                } else {
                    total += child.length();
                }
            }
        }
        return total;
    }

    private static void askForNotifications(AppCompatActivity activity) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            activity.requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFICATION_REQUEST);
        }
    }
}
