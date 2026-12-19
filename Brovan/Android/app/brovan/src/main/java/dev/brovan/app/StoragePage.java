package dev.brovan.app;

import android.text.format.Formatter;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import java.io.IOException;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/** The Storage page: what Brovan keeps on this phone, and what can go. */
final class StoragePage {
    private static final String TAG = "BrovanStorage";
    private static final int PROGRAMS_SHOWN = 3;

    private final AppCompatActivity activity;
    private final View view;
    private final Library library;
    private final ProgramActions actions;
    private final Consumer<String> snack;
    // Its own thread, so a walk over many gigabytes never holds up installs on the activity's worker.
    private final ExecutorService sizer = Executors.newSingleThreadExecutor();
    private final AtomicInteger generation = new AtomicInteger();
    private StorageUsage.Report report;
    private boolean expanded;

    private StoragePage(AppCompatActivity activity, View view, Library library, ProgramActions actions, Consumer<String> snack) {
        this.activity = activity;
        this.view = view;
        this.library = library;
        this.actions = actions;
        this.snack = snack;
    }

    static StoragePage bind(AppCompatActivity activity, View view, Library library, ProgramActions actions, Consumer<String> snack) {
        StoragePage page = new StoragePage(activity, view, library, actions, snack);
        page.refresh();
        return page;
    }

    void refresh() {
        if (sizer.isShutdown()) {
            return;
        }
        int current = generation.incrementAndGet();
        view.findViewById(R.id.storage_status).setVisibility(View.VISIBLE);
        sizer.execute(() -> {
            StorageUsage.Report measured = StorageUsage.measure(activity, library, () -> generation.get() != current);
            long free = activity.getFilesDir().getUsableSpace();
            activity.runOnUiThread(() -> {
                if (generation.get() == current && !activity.isDestroyed()) {
                    show(measured, free);
                }
            });
        });
    }

    // The page is gone: a walk still running stops at its next file.
    void close() {
        generation.incrementAndGet();
        sizer.shutdownNow();
    }

    private void show(StorageUsage.Report measured, long free) {
        report = measured;
        view.findViewById(R.id.storage_status).setVisibility(View.GONE);
        ((TextView) view.findViewById(R.id.storage_total)).setText(size(measured.total));
        ((TextView) view.findViewById(R.id.storage_free)).setText(activity.getString(R.string.storage_free, size(free)));

        StorageUsage.Group[] groups = StorageUsage.Group.values();
        long[] values = new long[groups.length];
        int[] colors = new int[groups.length];
        for (int i = 0; i < groups.length; i++) {
            values[i] = measured.total(groups[i]);
            colors[i] = color(groups[i]);
        }
        ((StorageRing) view.findViewById(R.id.storage_ring)).setSegments(values, colors);

        fillPrograms(measured.of(StorageUsage.Group.PROGRAMS));
        fill(R.id.storage_caches, measured.of(StorageUsage.Group.CACHES), R.string.storage_clear);
        fill(R.id.storage_needed, measured.of(StorageUsage.Group.NEEDED), 0);
        List<StorageUsage.Item> unknown = measured.of(StorageUsage.Group.UNKNOWN);
        fill(R.id.storage_unknown, unknown, R.string.storage_delete);
        int unknownVisibility = unknown.isEmpty() ? View.GONE : View.VISIBLE;
        view.findViewById(R.id.storage_unknown_label).setVisibility(unknownVisibility);
        view.findViewById(R.id.storage_unknown_summary).setVisibility(unknownVisibility);
        view.findViewById(R.id.storage_unknown_card).setVisibility(unknownVisibility);
    }

    private void fillPrograms(List<StorageUsage.Item> programs) {
        ViewGroup list = view.findViewById(R.id.storage_programs);
        list.removeAllViews();
        int shown = expanded ? programs.size() : Math.min(PROGRAMS_SHOWN, programs.size());
        for (int i = 0; i < shown; i++) {
            StorageUsage.Item item = programs.get(i);
            View row = row(list, item.name, null, item.bytes, StorageUsage.Group.PROGRAMS);
            if (item.program != null) {
                row.findViewById(R.id.storage_row_chevron).setVisibility(View.VISIBLE);
                row.setOnClickListener(clicked -> actions.show(item.program));
            }
        }

        if (shown < programs.size()) {
            long rest = 0;
            for (int i = shown; i < programs.size(); i++) {
                rest += programs.get(i).bytes;
            }
            View row = row(list, activity.getString(R.string.storage_more, programs.size() - shown), null, rest,
                    StorageUsage.Group.PROGRAMS);
            row.findViewById(R.id.storage_row_chevron).setVisibility(View.VISIBLE);
            row.setOnClickListener(clicked -> {
                expanded = true;
                fillPrograms(report.of(StorageUsage.Group.PROGRAMS));
            });
        }
        if (programs.isEmpty()) {
            row(list, activity.getString(R.string.storage_no_programs), null, 0, StorageUsage.Group.PROGRAMS);
        }
    }

    private void fill(int listId, List<StorageUsage.Item> items, int action) {
        ViewGroup list = view.findViewById(listId);
        list.removeAllViews();
        for (StorageUsage.Item item : items) {
            View row = row(list, item.name, item.summary == 0 ? null : activity.getString(item.summary), item.bytes, item.group);
            if (action != 0 && item.bytes > 0) {
                Button button = row.findViewById(R.id.storage_row_action);
                button.setText(action);
                button.setVisibility(View.VISIBLE);
                button.setOnClickListener(clicked -> confirm(item));
            }
        }
    }

    private View row(ViewGroup list, String title, String summary, long bytes, StorageUsage.Group group) {
        View row = LayoutInflater.from(activity).inflate(R.layout.item_storage_row, list, false);
        ((TextView) row.findViewById(R.id.storage_row_title)).setText(title);
        TextView summaryView = row.findViewById(R.id.storage_row_summary);
        summaryView.setText(summary);
        summaryView.setVisibility(summary == null ? View.GONE : View.VISIBLE);
        ((TextView) row.findViewById(R.id.storage_row_size)).setText(bytes > 0 ? size(bytes) : "");
        row.findViewById(R.id.storage_row_dot).getBackground().mutate().setTint(color(group));
        list.addView(row);
        return row;
    }

    private void confirm(StorageUsage.Item item) {
        boolean cache = item.group == StorageUsage.Group.CACHES;
        String title = cache ? activity.getString(item.confirmTitle) : activity.getString(item.confirmTitle, item.name);
        String message = cache ? activity.getString(item.confirmMessage) : activity.getString(item.confirmMessage, size(item.bytes));
        AlertDialog dialog = Theming.dialog(activity)
                .setTitle(title)
                .setMessage(message)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(cache ? R.string.storage_clear : R.string.storage_delete, (shown, which) -> remove(item))
                .show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(activity.getColor(R.color.log_error));
    }

    // A running program may be reading what would be deleted, and a list that cannot be read counts as running.
    private void remove(StorageUsage.Item item) {
        if (sizer.isShutdown()) {
            return;
        }
        sizer.execute(() -> {
            Set<Integer> guests = Library.allGuestPids(activity);
            if (guests == null || !guests.isEmpty()) {
                post(() -> snack.accept(activity.getString(R.string.storage_close_programs)));
                return;
            }
            try {
                StorageUsage.remove(item);
            } catch (IOException error) {
                Log.w(TAG, "Removing " + item.path + " failed: " + error.getMessage());
                post(() -> snack.accept(activity.getString(R.string.storage_remove_failed)));
            }
            post(this::refresh);
        });
    }

    private void post(Runnable action) {
        activity.runOnUiThread(() -> {
            if (!activity.isDestroyed() && !sizer.isShutdown()) {
                action.run();
            }
        });
    }

    private String size(long bytes) {
        return Formatter.formatShortFileSize(activity, bytes);
    }

    private int color(StorageUsage.Group group) {
        switch (group) {
            case PROGRAMS:
                return activity.getColor(R.color.storage_programs);
            case CACHES:
                return activity.getColor(R.color.storage_caches);
            case NEEDED:
                return activity.getColor(R.color.storage_needed);
            default:
                return activity.getColor(R.color.storage_unknown);
        }
    }
}
