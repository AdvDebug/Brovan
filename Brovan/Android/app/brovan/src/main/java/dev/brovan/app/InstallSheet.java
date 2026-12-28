package dev.brovan.app;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.os.Build;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.format.Formatter;
import android.text.style.ForegroundColorSpan;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.SwitchCompat;
import androidx.lifecycle.Lifecycle;

import com.google.android.material.button.MaterialButton;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.util.concurrent.ExecutorService;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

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
                     String store, StoreGameAdapter.Game game, Bitmap cover, Runnable queued) {
        StoreDownloads.Entry entry = new StoreDownloads.Entry();
        entry.store = store;
        entry.app = game.app;
        entry.space = game.space;
        entry.item = game.item;
        entry.title = game.title;
        entry.cover = game.cover;
        open(activity, accounts, worker, library, entry, cover, null, queued);
    }

    static void showUpdate(AppCompatActivity activity, StoreAccounts accounts, ExecutorService worker, Library library,
                           Program program, Runnable queued) {
        StoreDownloads.Entry entry = StoreDownloads.Entry.fromProgram(program);
        entry.kind = StoreDownloads.KIND_UPDATE;
        open(activity, accounts, worker, library, entry, null, program, queued);
    }

    private static void open(AppCompatActivity activity, StoreAccounts accounts, ExecutorService worker, Library library,
                             StoreDownloads.Entry entry, Bitmap cover, Program updating, Runnable queued) {
        View content = LayoutInflater.from(activity).inflate(R.layout.dialog_store_install, null, false);
        Palette palette = new Settings(activity).palette();
        Theming.apply(content, Palette.defaults(), palette);
        ((TextView) content.findViewById(R.id.install_title)).setText(updating == null ? entry.title
                : activity.getString(R.string.update_title, entry.title));
        SpannableStringBuilder note = new SpannableStringBuilder(activity.getString(R.string.install_note)).append('\n');
        int untested = note.length();
        note.append(activity.getString(R.string.install_untested));
        note.setSpan(new ForegroundColorSpan(activity.getColor(R.color.log_warn)), untested, note.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        ((TextView) content.findViewById(R.id.install_note)).setText(note);
        ImageView coverView = content.findViewById(R.id.install_cover);
        coverView.setClipToOutline(true);
        if (cover != null) {
            coverView.setImageBitmap(cover);
        } else {
            coverView.setVisibility(View.GONE);
        }
        TextView version = content.findViewById(R.id.install_version);
        TextView sizes = content.findViewById(R.id.install_sizes);
        TextView status = content.findViewById(R.id.install_status);
        MaterialButton check = content.findViewById(R.id.install_check);
        int text = palette.get(Palette.Role.TEXT_PRIMARY);
        check.setStrokeColor(ColorStateList.valueOf((text & 0x00FFFFFF) | 0x66000000));
        SwitchCompat wifi = content.findViewById(R.id.install_wifi);

        MaterialButton install = content.findViewById(R.id.install_go);
        install.setText(updating == null ? R.string.install_button : R.string.update_button);
        install.setBackgroundTintList(ColorStateList.valueOf(palette.get(Palette.Role.ACCENT)));
        install.setTextColor(palette.get(Palette.Role.ON_ACCENT));
        MaterialButton cancel = content.findViewById(R.id.install_cancel);
        cancel.setTextColor(palette.get(Palette.Role.TEXT_SECONDARY));
        AlertDialog dialog = Theming.dialog(activity)
                .setView(content)
                .create();
        Sheet sheet = new Sheet(activity, accounts, worker, library, dialog, entry, updating, version, sizes, status,
                check, wifi, install, queued);
        install.setOnClickListener(button -> sheet.install());
        cancel.setOnClickListener(button -> dialog.dismiss());
        check.setOnClickListener(view -> sheet.check());
        dialog.show();
        sheet.start(cover == null ? coverView : null);
    }

    private static final Pattern EPIC_BUILD =
            Pattern.compile("\\+\\+[^+]+\\+([A-Za-z]+)-([0-9][0-9.]*)-CL-([0-9]+)-([A-Za-z0-9]+)");

    private static String versionLabel(Context context, String store, String version, boolean withStore) {
        Matcher build = EPIC_BUILD.matcher(version);
        if (build.matches()) {
            String release = build.group(1) + "\u00A0" + build.group(2);
            String details = "CL\u00A0" + build.group(3) + " \u00B7 " + build.group(4);
            return withStore ? context.getString(R.string.install_release, StoreAccounts.label(context, store), release, details)
                    : release + " \u00B7 " + details;
        }
        String label = version.replace("-", "\u2011").replace("+", "+\u200B");
        return withStore ? context.getString(R.string.install_version, StoreAccounts.label(context, store), label) : label;
    }

    // Main thread only.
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
        private final MaterialButton check;
        private final SwitchCompat wifi;
        private final MaterialButton install;
        private final Runnable queued;
        private boolean checking;
        private boolean costShown;
        private boolean fits;
        private boolean warnFirst;
        private boolean installWhenChecked;

        Sheet(AppCompatActivity activity, StoreAccounts accounts, ExecutorService worker, Library library, AlertDialog dialog,
              StoreDownloads.Entry entry, Program updating, TextView version, TextView sizes, TextView status,
              MaterialButton check, SwitchCompat wifi, MaterialButton install, Runnable queued) {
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
            this.install = install;
            this.queued = queued;
        }

        void start(ImageView missingCover) {
            install.setEnabled(false);
            check.setVisibility(View.GONE);
            wifi.setEnabled(false);
            worker.execute(() -> {
                StoreDownloads.Entry partial = StoreDownloads.find(activity, entry.store, entry.app);
                String url = updating != null && partial != null ? partial.cover : entry.cover;
                Bitmap cached = missingCover == null ? null
                        : StoreGameAdapter.cachedCover(new File(activity.getCacheDir(), "covers"), url);
                boolean wifiOnly = savedWifiOnly(activity);
                activity.runOnUiThread(() -> {
                    if (!dialog.isShowing() || activity.isDestroyed()) {
                        return;
                    }
                    if (cached != null) {
                        missingCover.setImageBitmap(cached);
                        missingCover.setVisibility(View.VISIBLE);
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
            install.setEnabled(false);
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
                        install.setEnabled(problem != R.string.update_finish_first);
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
            install.setEnabled(false);
            check.setVisibility(View.GONE);
            status.setVisibility(View.GONE);
            sizes.setVisibility(View.VISIBLE);
            sizes.setText(R.string.install_checking);
            accounts.call(entry.store, "prepare", request, this::prepared);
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
                status.setText(signedOut
                        ? activity.getString(R.string.download_signed_out, StoreAccounts.label(activity, entry.store))
                        : StoreAccounts.failure(activity, entry.store, reply));
                status.setVisibility(View.VISIBLE);
                check.setVisibility(signedOut ? View.GONE : View.VISIBLE);
                return;
            }
            String installed = updating == null ? "" : updating.storeVersion();
            String latest = versionLabel(activity, entry.store, reply.optString("version"), installed.isEmpty());
            version.setText(installed.isEmpty() ? latest
                    : activity.getString(R.string.update_versions, versionLabel(activity, entry.store, installed, false), latest));
            if (reply.optBoolean("needsCheck")) {
                long listBytes = reply.optLong("manifestBytes", -1);
                sizes.setText(listBytes > 0
                        ? activity.getString(R.string.install_check_cost, size(activity, listBytes))
                        : activity.getString(R.string.install_check_cost_unknown));
                costShown = true;
                check.setVisibility(View.VISIBLE);
                install.setEnabled(true);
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
                        : updating.mayNeedSteam() ? activity.getString(R.string.update_steam_first)
                        : activity.getString(R.string.update_playable, installed.isEmpty()
                        ? activity.getString(R.string.update_installed_build) : installed));
                status.setVisibility(View.VISIBLE);
            }
            worker.execute(() -> {
                long free = usableSpace(root == null ? library.storeDirectory(entry.store, entry.app, "new") : root);
                long present = root == null || update ? 0 : Library.folderBytes(root);
                activity.runOnUiThread(() -> sized(needed, free, present));
            });
        }

        private void sized(long needed, long free, long present) {
            if (!dialog.isShowing()) {
                return;
            }
            sizes.setText(activity.getString(R.string.install_sizes,
                    size(activity, entry.downloadBytes), size(activity, needed), size(activity, free)));
            long missing = Math.max(0, needed - present) + SPACE_MARGIN - free;
            if (missing > 0) {
                installWhenChecked = false;
                status.setText(activity.getString(R.string.install_no_space, size(activity, missing)));
                status.setVisibility(View.VISIBLE);
                return;
            }
            fits = true;
            install.setEnabled(true);
            boolean requested = installWhenChecked;
            installWhenChecked = false;
            if (requested && !warnFirst && activity.getLifecycle().getCurrentState().isAtLeast(Lifecycle.State.RESUMED)) {
                enqueue();
            }
        }
    }

    private static String size(Context context, long bytes) {
        return Formatter.formatShortFileSize(context, bytes).replace(' ', '\u00A0');
    }

    private static long usableSpace(File root) {
        File existing = root;
        while (existing != null && !existing.exists()) {
            existing = existing.getParentFile();
        }
        return existing == null ? 0 : existing.getUsableSpace();
    }

    private static void askForNotifications(AppCompatActivity activity) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            activity.requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, NOTIFICATION_REQUEST);
        }
    }
}
