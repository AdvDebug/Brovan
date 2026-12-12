package dev.brovan.app;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.SystemClock;
import android.text.format.Formatter;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;

import com.google.android.material.bottomsheet.BottomSheetBehavior;
import com.google.android.material.bottomsheet.BottomSheetDialog;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.progressindicator.LinearProgressIndicator;

import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;

final class ProgramImport {

    // The request code carries the choice, so it survives a recreation behind the picker.
    private static final int REQUEST_BASE = 40;
    private static final int FOLDER = 1;
    private static final int IN_PLACE = 2;
    private static final int ACCESS = 4;
    private static final long PROGRESS_INTERVAL_MS = 250;

    interface Host {
        void importStarted();
        void importFinished(Program program);
        void importFailed(String message);
    }

    private final Activity activity;
    private final Library library;
    private final Executor worker;
    private final Host host;

    ProgramImport(Activity activity, Library library, Executor worker, Host host) {
        this.activity = activity;
        this.library = library;
        this.worker = worker;
        this.host = host;
    }

    void show() {
        BottomSheetDialog sheet = new BottomSheetDialog(activity);
        View body = LayoutInflater.from(sheet.getContext()).inflate(R.layout.sheet_import, null, false);
        MaterialSwitch copy = body.findViewById(R.id.import_copy);
        TextView detail = body.findViewById(R.id.import_copy_detail);
        copy.setOnCheckedChangeListener((toggle, checked) ->
                detail.setText(checked ? R.string.import_copy_on : R.string.import_copy_off));
        body.findViewById(R.id.import_copy_row).setOnClickListener(row -> copy.toggle());
        body.findViewById(R.id.import_folder).setOnClickListener(tile -> {
            sheet.dismiss();
            choose(FOLDER | (copy.isChecked() ? 0 : IN_PLACE));
        });
        body.findViewById(R.id.import_file).setOnClickListener(tile -> {
            sheet.dismiss();
            choose(copy.isChecked() ? 0 : IN_PLACE);
        });
        sheet.setContentView(body);
        sheet.getBehavior().setState(BottomSheetBehavior.STATE_EXPANDED);
        sheet.getBehavior().setSkipCollapsed(true);
        sheet.show();
    }

    private void choose(int choice) {
        if ((choice & IN_PLACE) != 0 && !Library.hasStorageAccess(activity)) {
            requestAccess(choice);
        } else {
            pick(choice);
        }
    }

    boolean onActivityResult(int requestCode, int resultCode, Intent data) {
        int choice = requestCode - REQUEST_BASE;
        if (choice < 0 || choice > (FOLDER | IN_PLACE | ACCESS)) {
            return false;
        }
        if ((choice & ACCESS) != 0) {
            accessAnswered(choice & ~ACCESS);
        } else if (resultCode == Activity.RESULT_OK && data != null && data.getData() != null) {
            start(data.getData(), choice);
        }
        return true;
    }

    boolean onRequestPermissionsResult(int requestCode) {
        int choice = requestCode - REQUEST_BASE;
        if (choice < 0 || choice > (FOLDER | IN_PLACE | ACCESS) || (choice & ACCESS) == 0) {
            return false;
        }
        accessAnswered(choice & ~ACCESS);
        return true;
    }

    private void accessAnswered(int choice) {
        if (Library.hasStorageAccess(activity)) {
            pick(choice);
        } else {
            host.importFailed(activity.getString(R.string.import_access_off));
        }
    }

    private void requestAccess(int choice) {
        int requestCode = REQUEST_BASE + (choice | ACCESS);
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            activity.requestPermissions(new String[]{android.Manifest.permission.READ_EXTERNAL_STORAGE}, requestCode);
            return;
        }
        Toast.makeText(activity, R.string.import_access_prompt, Toast.LENGTH_LONG).show();
        Intent own = new Intent(android.provider.Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.fromParts("package", activity.getPackageName(), null));
        try {
            activity.startActivityForResult(own, requestCode);
        } catch (ActivityNotFoundException missing) {
            try {
                activity.startActivityForResult(
                        new Intent(android.provider.Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION), requestCode);
            } catch (ActivityNotFoundException alsoMissing) {
                host.importFailed(activity.getString(R.string.import_access_off));
            }
        }
    }

    private void pick(int choice) {
        Intent intent = (choice & FOLDER) != 0
                ? new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
                : new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
        try {
            activity.startActivityForResult(intent, REQUEST_BASE + choice);
        } catch (ActivityNotFoundException missing) {
            host.importFailed(activity.getString(R.string.setup_no_picker));
        }
    }

    private void start(Uri uri, int choice) {
        boolean folder = (choice & FOLDER) != 0;
        boolean inPlace = (choice & IN_PLACE) != 0;
        int padding = Math.round(24 * activity.getResources().getDisplayMetrics().density);
        LinearLayout content = new LinearLayout(activity);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(padding, padding / 2, padding, 0);
        LinearProgressIndicator bar = new LinearProgressIndicator(activity);
        bar.setIndeterminate(true);
        TextView detail = new TextView(activity);
        detail.setPadding(0, padding / 2, 0, 0);
        detail.setText(R.string.import_reading);
        content.addView(bar);
        content.addView(detail);

        AtomicBoolean cancelled = new AtomicBoolean();
        AlertDialog dialog = Theming.dialog(activity)
                .setTitle(R.string.import_title)
                .setView(content)
                .setCancelable(false)
                .setNegativeButton(android.R.string.cancel, (shown, which) -> cancelled.set(true))
                .show();
        host.importStarted();

        long started = SystemClock.elapsedRealtime();
        long[] nextUpdate = {0};
        Library.ImportProgress progress = (done, total) -> {
            long now = SystemClock.elapsedRealtime();
            if (total > 0 && now >= nextUpdate[0]) {
                nextUpdate[0] = now + PROGRESS_INTERVAL_MS;
                long rate = done * 1000 / Math.max(1, now - started);
                activity.runOnUiThread(() -> showProgress(bar, detail, done, total, rate));
            }
            return !cancelled.get();
        };

        worker.execute(() -> {
            try {
                Library.ImportResult result = folder
                        ? library.importFolder(activity, uri, inPlace, progress)
                        : library.importExecutable(activity, uri, inPlace, progress);
                activity.runOnUiThread(() -> {
                    if (activity.isDestroyed()) {
                        library.discard(result);
                        return;
                    }
                    dialog.dismiss();
                    if (cancelled.get()) {
                        library.discard(result);
                        host.importFailed(activity.getString(R.string.import_cancelled));
                    } else {
                        chooseExecutable(result);
                    }
                });
            } catch (Library.ImportCancelled stopped) {
                activity.runOnUiThread(() -> {
                    if (!activity.isDestroyed()) {
                        host.importFailed(activity.getString(R.string.import_cancelled));
                    }
                });
            } catch (Exception failure) {
                activity.runOnUiThread(() -> {
                    if (activity.isDestroyed()) {
                        return;
                    }
                    dialog.dismiss();
                    host.importFailed(activity.getString(R.string.setup_import_failed, failure.getMessage()));
                });
            }
        });
    }

    private void showProgress(LinearProgressIndicator bar, TextView detail, long done, long total, long rate) {
        if (bar.isIndeterminate()) {
            bar.setIndeterminate(false);
            bar.setMax(1000);
        }
        bar.setProgressCompat((int) (done * 1000 / total), true);
        detail.setText(activity.getString(R.string.import_progress,
                Formatter.formatShortFileSize(activity, done),
                Formatter.formatShortFileSize(activity, total),
                Formatter.formatShortFileSize(activity, rate)));
    }

    private void chooseExecutable(Library.ImportResult result) {
        if (result.executables.isEmpty()) {
            library.discard(result);
            host.importFailed(activity.getString(R.string.setup_no_executable));
            return;
        }

        if (result.executables.size() == 1) {
            commit(result, result.executables.get(0));
            return;
        }

        CharSequence[] options = result.executables.toArray(new CharSequence[0]);
        boolean[] chosen = {false};
        Theming.dialog(activity)
                .setTitle(R.string.library_pick_executable)
                .setItems(options, (dialog, index) -> {
                    chosen[0] = true;
                    commit(result, result.executables.get(index));
                })
                .setOnDismissListener(dialog -> {
                    if (chosen[0]) {
                        return;
                    }
                    // A recreation closes the chooser after the activity's worker stopped.
                    new Thread(() -> library.discard(result), "import-discard").start();
                    host.importFailed(activity.getString(R.string.import_cancelled));
                })
                .show();
    }

    private void commit(Library.ImportResult result, String executable) {
        try {
            host.importFinished(library.commit(result, executable));
        } catch (Exception failure) {
            library.discard(result);
            host.importFailed(activity.getString(R.string.library_save_failed, failure.getMessage()));
        }
    }
}
