package dev.brovan.app;

import android.Manifest;
import android.content.Context;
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
import androidx.lifecycle.Lifecycle;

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
    private static final long CHECK_LIMIT = 2L << 20;

    private InstallSheet() {
    }

    static boolean savedWifiOnly(Context context) {
        return context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).getBoolean(KEY_WIFI_ONLY, true);
    }

    static void show(AppCompatActivity activity, StoreAccounts accounts, ExecutorService worker, Library library,
                     StoreGameAdapter.Game game, Bitmap cover, Runnable queued) {
        StoreDownloads.Entry entry = new StoreDownloads.Entry();
        entry.store = StoreAccounts.EPIC;
        entry.app = game.app;
        entry.space = game.space;
        entry.item = game.item;
        entry.title = game.title;
        entry.cover = game.cover;
        open(activity, accounts, worker, library, entry, cover, null, queued);
    }

    static void showUpdate(AppCompatActivity activity, StoreAccounts accounts, ExecutorService worker, Library library,
                           Program program, Runnable queued) {
        StoreDownloads.Entry entry = new StoreDownloads.Entry();
        entry.store = program.store();
        entry.app = program.storeApp();
        entry.space = program.storeNamespace();
        entry.item = program.storeItem();
        entry.title = program.name();
        entry.kind = StoreDownloads.KIND_UPDATE;
        entry.directory = program.directory().getName();
        open(activity, accounts, worker, library, entry, null, program, queued);
    }

    private static void open(AppCompatActivity activity, StoreAccounts accounts, ExecutorService worker, Library library,
                             StoreDownloads.Entry entry, Bitmap cover, Program updating, Runnable queued) {
        View content = LayoutInflater.from(activity).inflate(R.layout.dialog_store_install, null, false);
        Theming.apply(content, Palette.defaults(), new Settings(activity).palette());
        ((TextView) content.findViewById(R.id.install_title)).setText(updating == null ? entry.title
                : activity.getString(R.string.update_title, entry.title));
        if (cover != null) {
            ((ImageView) content.findViewById(R.id.install_cover)).setImageBitmap(cover);
        }
        TextView version = content.findViewById(R.id.install_version);
        TextView sizes = content.findViewById(R.id.install_sizes);
        TextView status = content.findViewById(R.id.install_status);
        TextView check = content.findViewById(R.id.install_check);
        SwitchCompat wifi = content.findViewById(R.id.install_wifi);

        AlertDialog dialog = Theming.dialog(activity)
                .setView(content)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(updating == null ? R.string.install_button : R.string.update_button, null)
                .create();
        Sheet sheet = new Sheet(activity, accounts, worker, library, dialog, entry, updating, version, sizes, status,
                check, wifi, queued);
        dialog.setOnShowListener(shown -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(button -> sheet.install()));
        check.setOnClickListener(view -> sheet.check());
        dialog.show();
        sheet.start();
    }

    /** One sheet's size check. Main thread only. */
    private static final class Sheet {
        private final AppCompatActivity activity;
        private final StoreAccounts accounts;
        private final ExecutorService worker;
        private final Library library;
        private final AlertDialog dialog;
        private final StoreDownloads.Entry entry;
        private File root;
        private final Program updating;
        private final TextView version;
        private final TextView sizes;
        private final TextView status;
        private final TextView check;
        private final SwitchCompat wifi;
        private final Runnable queued;
        private boolean checking;
        private boolean costShown;
        private boolean fits;
        private boolean warnFirst;
        private boolean installWhenChecked;

        Sheet(AppCompatActivity activity, StoreAccounts accounts, ExecutorService worker, Library library, AlertDialog dialog,
              StoreDownloads.Entry entry, Program updating, TextView version, TextView sizes, TextView status,
              TextView check, SwitchCompat wifi, Runnable queued) {
            this.activity = activity;
            this.accounts = accounts;
            this.worker = worker;
            this.library = library;
            this.dialog = dialog;
            this.entry = entry;
            this.updating = updating;
            this.version = version;
            this.sizes = sizes;
            this.status = status;
            this.check = check;
            this.wifi = wifi;
            this.queued = queued;
        }

        void start() {
            installButton().setEnabled(false);
            check.setVisibility(View.GONE);
            wifi.setEnabled(false);
            worker.execute(() -> {
                StoreDownloads.Entry partial = StoreDownloads.find(activity, entry.store, entry.app);
                boolean wifiOnly = savedWifiOnly(activity);
                activity.runOnUiThread(() -> {
                    if (!dialog.isShowing() || activity.isDestroyed()) {
                        return;
                    }
                    wifi.setChecked(wifiOnly);
                    if (partial != null && partial.finishing()) {
                        sizes.setVisibility(View.GONE);
                        status.setText(R.string.update_finish_first);
                        status.setVisibility(View.VISIBLE);
                        return;
                    }
                    wifi.setEnabled(true);
                    root = updating != null ? updating.directory()
                            : partial == null || StoreDownloads.DONE.equals(partial.state) ? null
                            : library.storeDirectory(partial.store, partial.app, partial.id);
                    prepare(true);
                });
            });
        }

        private void enqueue() {
            entry.wifiOnly = wifi.isChecked();
            askForNotifications(activity);
            installButton().setEnabled(false);
            worker.execute(() -> {
                activity.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit()
                        .putBoolean(KEY_WIFI_ONLY, entry.wifiOnly).apply();
                int problem = StoreDownloads.enqueue(activity, entry);
                activity.runOnUiThread(() -> {
                    if (!dialog.isShowing() || activity.isDestroyed()) {
                        return;
                    }
                    if (problem != 0) {
                        status.setText(problem);
                        status.setVisibility(View.VISIBLE);
                        installButton().setEnabled(problem != R.string.update_finish_first);
                        return;
                    }
                    dialog.dismiss();
                    queued.run();
                });
            });
        }

        void prepare(boolean capped) {
            if (checking) {
                return;
            }
            JSONObject request = new JSONObject();
            try {
                request.put("game", entry.game());
                if (updating != null) {
                    request.put("root", root.getAbsolutePath());
                }
                if (capped) {
                    request.put("limit", CHECK_LIMIT);
                }
            } catch (JSONException impossible) {
                return;
            }
            checking = true;
            installButton().setEnabled(false);
            check.setVisibility(View.GONE);
            status.setVisibility(View.GONE);
            sizes.setVisibility(View.VISIBLE);
            sizes.setText(R.string.install_checking);
            accounts.call(StoreAccounts.EPIC, "prepare", request, this::prepared);
        }

        void check() {
            prepare(!costShown);
        }

        void install() {
            if (fits) {
                enqueue();
            } else {
                installWhenChecked = true;
                prepare(false);
            }
        }

        private void prepared(JSONObject reply) {
            checking = false;
            if (!dialog.isShowing()) {
                return;
            }
            if (!reply.optBoolean("ok")) {
                installWhenChecked = false;
                sizes.setVisibility(View.GONE);
                boolean signedOut = "signedOut".equals(reply.optString("error"));
                status.setText(signedOut ? activity.getString(R.string.download_signed_out) : EpicSignIn.message(activity, reply));
                status.setVisibility(View.VISIBLE);
                check.setVisibility(signedOut ? View.GONE : View.VISIBLE);
                return;
            }
            String installed = updating == null ? "" : updating.storeVersion();
            version.setText(installed.isEmpty()
                    ? activity.getString(R.string.install_version, reply.optString("version"))
                    : activity.getString(R.string.update_versions, installed, reply.optString("version")));
            if (reply.optBoolean("needsCheck")) {
                long listBytes = reply.optLong("manifestBytes", -1);
                sizes.setText(listBytes > 0
                        ? activity.getString(R.string.install_check_cost, Formatter.formatShortFileSize(activity, listBytes))
                        : activity.getString(R.string.install_check_cost_unknown));
                costShown = true;
                check.setVisibility(View.VISIBLE);
                installButton().setEnabled(true);
                return;
            }
            entry.downloadBytes = reply.optLong("downloadBytes");
            entry.target = reply.optString("hash");
            entry.inPlace = reply.optBoolean("older");
            boolean update = updating != null && reply.optBoolean("update");
            warnFirst = update && entry.inPlace;
            long needed = update ? reply.optLong("extraBytes") : reply.optLong("installBytes");
            if (update) {
                status.setText(entry.inPlace ? activity.getString(R.string.update_older)
                        : activity.getString(R.string.update_playable, installed.isEmpty()
                        ? activity.getString(R.string.update_installed_build) : installed));
                status.setVisibility(View.VISIBLE);
            }
            worker.execute(() -> {
                long free = usableSpace(root == null ? library.storeDirectory(entry.store, entry.app, "new") : root);
                long present = root == null || update ? 0 : treeSize(root);
                activity.runOnUiThread(() -> sized(needed, free, present));
            });
        }

        private void sized(long needed, long free, long present) {
            if (!dialog.isShowing()) {
                return;
            }
            sizes.setText(activity.getString(R.string.install_sizes,
                    Formatter.formatShortFileSize(activity, entry.downloadBytes),
                    Formatter.formatShortFileSize(activity, needed),
                    Formatter.formatShortFileSize(activity, free)));
            long missing = Math.max(0, needed - present) + SPACE_MARGIN - free;
            if (missing > 0) {
                installWhenChecked = false;
                status.setText(activity.getString(R.string.install_no_space, Formatter.formatShortFileSize(activity, missing)));
                status.setVisibility(View.VISIBLE);
                return;
            }
            fits = true;
            installButton().setEnabled(true);
            boolean install = installWhenChecked;
            installWhenChecked = false;
            // A download starts its job from the foreground only.
            if (install && !warnFirst && activity.getLifecycle().getCurrentState().isAtLeast(Lifecycle.State.RESUMED)) {
                enqueue();
            }
        }

        private Button installButton() {
            return dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        }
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
