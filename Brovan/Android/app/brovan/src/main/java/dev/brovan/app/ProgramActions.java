package dev.brovan.app;

import android.content.Intent;
import android.content.pm.ShortcutInfo;
import android.content.pm.ShortcutManager;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Rect;
import android.graphics.drawable.Icon;
import android.text.SpannableString;
import android.text.style.ForegroundColorSpan;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;

final class ProgramActions {

    interface Host {
        void message(String text);

        void libraryChanged();
    }

    private static final String SHORTCUT_PREFIX = "program-";
    private static final int LOW_MEMORY_MEDIUM = 2;
    private static final long RETRY_OFFER_MILLIS = 10 * 60 * 1000;

    private final AppCompatActivity activity;
    private final Library library;
    private final ExecutorService worker;
    private final Palette palette;
    private final Host host;

    ProgramActions(AppCompatActivity activity, Library library, ExecutorService worker, Palette palette, Host host) {
        this.activity = activity;
        this.library = library;
        this.worker = worker;
        this.palette = palette;
        this.host = host;
    }

    void show(Program program) {
        boolean failed = !program.lastFailure().isEmpty() || !program.sessions().isEmpty();
        SpannableString remove = new SpannableString(activity.getString(R.string.library_remove));
        remove.setSpan(new ForegroundColorSpan(activity.getColor(R.color.log_error)), 0, remove.length(), 0);
        List<CharSequence> actions = new ArrayList<>();
        List<Runnable> handlers = new ArrayList<>();
        actions.add(primaryText(activity.getString(R.string.program_settings)));
        handlers.add(() -> openProfile(program));
        actions.add(primaryText(activity.getString(R.string.program_add_to_home)));
        handlers.add(() -> pinShortcut(program));
        if (failed) {
            actions.add(primaryText(activity.getString(R.string.program_last_run)));
            handlers.add(() -> new RunsSheet(activity, worker, program).show());
        }
        if (!program.installed()) {
            actions.add(remove);
            handlers.add(() -> confirmRemove(program));
        }
        Theming.dialog(activity)
                .setTitle(program.name())
                .setItems(actions.toArray(new CharSequence[0]), (dialog, index) -> handlers.get(index).run())
                .show();
    }

    void offerLowMemory(List<Program> programs) {
        Settings settings = new Settings(activity);
        for (Program program : programs) {
            if (!program.lowMemoryExit()) {
                continue;
            }
            try {
                library.clearRunMark(program.id(), Library.KEY_LOW_MEMORY_EXIT);
            } catch (IOException failure) {
                host.message(failure.getMessage());
                return;
            }
            stepUpForMemory(program, new ProgramSettings(library, program, settings));
            return;
        }
    }

    void offerRetry(List<Program> programs, Consumer<Program> launch) {
        for (Program program : programs) {
            long failed = program.newFailure();
            if (failed != 0 && System.currentTimeMillis() - failed < RETRY_OFFER_MILLIS) {
                new RunsSheet(activity, worker, program).offerRetry(() -> takeFailure(program),
                        () -> launch.accept(program));
                return;
            }
        }
    }

    private boolean takeFailure(Program program) {
        try {
            return library.clearRunMark(program.id(), Library.KEY_NEW_FAILURE);
        } catch (IOException failure) {
            host.message(failure.getMessage());
            return false;
        }
    }

    private void stepUpForMemory(Program program, ProgramSettings own) {
        String key;
        int next;
        String body;
        String label;
        int memory = own.lowMemory();
        int scale = own.renderScale();
        if (memory < Settings.LOW_MEMORY_LEVELS.length - 1) {
            key = "low_memory";
            next = Math.max(memory + 1, LOW_MEMORY_MEDIUM);
            label = activity.getResources().getStringArray(R.array.low_memory_levels)[next];
            body = activity.getString(R.string.program_low_memory_body, label);
        } else if (scale < Settings.RENDER_SCALES.length - 1) {
            key = "render_scale";
            next = scale + 1;
            label = activity.getResources().getStringArray(R.array.render_scales)[next];
            body = activity.getString(R.string.program_low_memory_scale_body, label);
        } else {
            Theming.dialog(activity)
                    .setTitle(activity.getString(R.string.program_low_memory_title, program.name()))
                    .setMessage(R.string.program_low_memory_none_body)
                    .setPositiveButton(android.R.string.ok, null)
                    .show();
            return;
        }

        Theming.dialog(activity)
                .setTitle(activity.getString(R.string.program_low_memory_title, program.name()))
                .setMessage(body)
                .setNegativeButton(R.string.program_low_memory_later, null)
                .setPositiveButton(activity.getString(R.string.program_low_memory_use, label), (dialog, which) -> {
                    try {
                        library.update(program.id(), Collections.singletonMap(key, Integer.toString(next)));
                    } catch (IOException failure) {
                        host.message(failure.getMessage());
                    }
                })
                .show();
    }

    private void openProfile(Program program) {
        activity.startActivity(new Intent(activity, ProfileActivity.class)
                .putExtra(ProgramSettings.EXTRA_PROFILE_ID, program.id()));
    }

    private static String shortcutId(Program program) {
        return SHORTCUT_PREFIX + program.id();
    }

    void pinShortcut(Program program) {
        ShortcutManager shortcuts = activity.getSystemService(ShortcutManager.class);
        if (shortcuts == null || !shortcuts.isRequestPinShortcutSupported()) {
            host.message(activity.getString(R.string.shortcut_unsupported));
            return;
        }

        worker.execute(() -> {
            Bitmap art = ExeIcon.extract(program.executable());
            activity.runOnUiThread(() -> {
                if (activity.isDestroyed()) {
                    return;
                }

                ShortcutInfo info = new ShortcutInfo.Builder(activity, shortcutId(program))
                        .setShortLabel(program.name())
                        .setLongLabel(program.name())
                        .setIcon(art == null ? Icon.createWithResource(activity, R.mipmap.ic_launcher) : shortcutIcon(art))
                        .setIntent(ShortcutActivity.intentFor(activity, program))
                        .build();
                try {
                    shortcuts.requestPinShortcut(info, null);
                } catch (IllegalStateException | IllegalArgumentException refused) {
                    host.message(activity.getString(R.string.shortcut_unsupported));
                }
            });
        });
    }

    // An adaptive icon shows only its middle two thirds.
    private Icon shortcutIcon(Bitmap art) {
        int size = 216;
        int inner = size * 2 / 3;
        Bitmap tile = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(tile);
        canvas.drawColor(palette.get(Palette.Role.SURFACE));
        int left = (size - inner) / 2;
        canvas.drawBitmap(art, null, new Rect(left, left, left + inner, left + inner),
                new Paint(Paint.FILTER_BITMAP_FLAG));
        return Icon.createWithAdaptiveBitmap(tile);
    }

    private CharSequence primaryText(String text) {
        SpannableString item = new SpannableString(text);
        item.setSpan(new ForegroundColorSpan(palette.get(Palette.Role.TEXT_PRIMARY)), 0, item.length(), 0);
        return item;
    }

    void confirmRemove(Program program) {
        AlertDialog confirm = Theming.dialog(activity)
                .setTitle(activity.getString(R.string.library_remove_title, program.name()))
                .setMessage(program.linked() ? R.string.library_remove_linked_body : R.string.library_remove_body)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.library_remove, (dialog, which) -> remove(program))
                .show();
        confirm.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(activity.getColor(R.color.log_error));
    }

    private void remove(Program program) {
        worker.execute(() -> {
            try {
                library.remove(program);
                GameArtwork.remove(activity, program);
                if (!program.store().isEmpty()) {
                    StoreDownloads.forgetGame(activity, program.store(), program.storeApp());
                }
                ShortcutManager shortcuts = activity.getSystemService(ShortcutManager.class);
                if (shortcuts != null) {
                    shortcuts.disableShortcuts(Collections.singletonList(shortcutId(program)),
                            activity.getString(R.string.shortcut_program_gone));
                }
                activity.runOnUiThread(() -> {
                    if (!activity.isDestroyed()) {
                        host.libraryChanged();
                    }
                });
            } catch (IOException failure) {
                activity.runOnUiThread(() -> host.message(failure.getMessage()));
            }
        });
    }
}
