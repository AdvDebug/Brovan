package dev.brovan.app;

import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.SystemClock;
import android.text.format.Formatter;
import android.util.Log;
import android.util.LruCache;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.ProgressBar;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class DownloadsActivity extends AppCompatActivity {

    private static final Object ROW_PROGRESS = new Object();
    private static final int COVER_CACHE_BYTES = 8 << 20;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final LruCache<String, Bitmap> covers = new LruCache<String, Bitmap>(COVER_CACHE_BYTES) {
        @Override
        protected int sizeOf(String key, Bitmap value) {
            return value.getByteCount();
        }
    };
    private final Set<String> coversLoading = new HashSet<>();
    private final Map<String, double[]> speeds = new HashMap<>();
    private final Map<String, Long> sizes = new HashMap<>();
    private final ExecutorService sizer = Executors.newSingleThreadExecutor();
    private String measuredFor = "";
    private int sizeGeneration;
    private final List<StoreDownloads.Entry> entries = new ArrayList<>();
    private int readyCount;
    private final StoreDownloads.Listener changed = new StoreDownloads.Listener() {
        @Override
        public void queueChanged() {
            runOnUiThread(DownloadsActivity.this::refresh);
        }

        @Override
        public void progress(StoreDownloads.Entry entry) {
            runOnUiThread(() -> showProgress(entry));
        }
    };

    private Settings settings;
    private Palette palette;
    private Library library;
    private RowAdapter adapter;
    private TextView empty;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        settings = new Settings(this);
        palette = settings.palette();
        Theming.install(this, palette);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_downloads);
        Theming.apply(this, Palette.defaults(), palette);
        Theming.fullScreen(this, findViewById(R.id.downloads_root));

        library = new Library(this);
        empty = findViewById(R.id.downloads_empty);
        findViewById(R.id.downloads_back).setOnClickListener(button -> finish());
        RecyclerView list = findViewById(R.id.downloads_list);
        list.setLayoutManager(new LinearLayoutManager(this));
        adapter = new RowAdapter();
        list.setAdapter(adapter);
    }

    @Override
    protected void onResume() {
        super.onResume();
        StoreDownloads.addListener(changed);
        StoreDownloads.resumePending(this);
        StoreUpdates.wake(this);
        refresh();
    }

    @Override
    protected void onPause() {
        super.onPause();
        StoreDownloads.removeListener(changed);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        worker.shutdownNow();
        sizer.shutdownNow();
    }

    private void refresh() {
        if (isDestroyed()) {
            return;
        }
        entries.clear();
        for (StoreDownloads.Entry entry : StoreDownloads.entries(this)) {
            if (!StoreDownloads.CANCELED.equals(entry.state)) {
                entries.add(entry);
                measure(entry);
            }
        }
        entries.sort((a, b) -> Boolean.compare(StoreDownloads.DONE.equals(a.state), StoreDownloads.DONE.equals(b.state)));
        readyCount = 0;
        for (StoreDownloads.Entry entry : entries) {
            if (StoreDownloads.DONE.equals(entry.state)) {
                readyCount++;
            }
        }
        empty.setVisibility(entries.isEmpty() ? View.VISIBLE : View.GONE);
        adapter.notifyDataSetChanged();
        measureInstalled();
    }

    private void measureInstalled() {
        Set<String> wanted = new HashSet<>();
        StringBuilder finished = new StringBuilder();
        for (StoreDownloads.Entry entry : entries) {
            if (StoreDownloads.DONE.equals(entry.state)) {
                wanted.add(appKey(entry.store, entry.app));
                finished.append(entry.id).append('\n');
            }
        }
        if (finished.toString().equals(measuredFor)) {
            return;
        }
        measuredFor = finished.toString();
        int generation = ++sizeGeneration;
        sizer.execute(() -> {
            Map<String, Long> measured = new HashMap<>();
            boolean read = true;
            try {
                for (Program program : library.list()) {
                    String key = appKey(program.store(), program.storeApp());
                    if (!program.store().isEmpty() && wanted.contains(key)) {
                        measured.put(key, Library.installedBytes(program));
                    }
                }
            } catch (IOException failure) {
                read = false;
                Log.w("BrovanDownloads", "Could not read the library for installed sizes", failure);
            }
            boolean complete = read;
            runOnUiThread(() -> {
                if (isDestroyed() || generation != sizeGeneration) {
                    return;
                }
                if (!complete) {
                    measuredFor = "";
                }
                if (!measured.equals(sizes)) {
                    sizes.clear();
                    sizes.putAll(measured);
                    adapter.notifyDataSetChanged();
                }
            });
        });
    }

    private static String appKey(String store, String app) {
        return store + "+" + app;
    }

    private void showProgress(StoreDownloads.Entry update) {
        for (int i = 0; i < entries.size(); i++) {
            StoreDownloads.Entry entry = entries.get(i);
            if (entry.id.equals(update.id)) {
                entry.applied = update.applied;
                entry.total = update.total;
                entry.downloaded = update.downloaded;
                measure(entry);
                adapter.notifyItemChanged(i, ROW_PROGRESS);
                return;
            }
        }
    }

    private void measure(StoreDownloads.Entry entry) {
        String key = entry.id;
        if (!StoreDownloads.RUNNING.equals(entry.state)) {
            speeds.remove(key);
            return;
        }
        long now = SystemClock.elapsedRealtime();
        double[] speed = speeds.get(key);
        if (speed == null) {
            speeds.put(key, new double[]{now, entry.downloaded, 0});
            return;
        }
        double seconds = (now - speed[0]) / 1000.0;
        if (seconds < 0.4) {
            return;
        }
        double rate = Math.max(0, entry.downloaded - speed[1]) / seconds;
        speed[2] = speed[2] == 0 ? rate : speed[2] * 0.7 + rate * 0.3;
        speed[0] = now;
        speed[1] = entry.downloaded;
    }

    private void bind(Row row, int position) {
        StoreDownloads.Entry entry = entries.get(position);
        boolean ready = StoreDownloads.DONE.equals(entry.state);
        boolean firstOfGroup = position == 0 || StoreDownloads.DONE.equals(entries.get(position - 1).state) != ready;
        row.section.setVisibility(firstOfGroup ? View.VISIBLE : View.GONE);
        row.section.setText(GamingActivity.sectionLabel(this, palette,
                ready ? R.string.downloads_installed : R.string.downloads_section_active,
                ready ? readyCount : entries.size() - readyCount));
        row.title.setText(entry.title);
        row.detail.setTextColor(palette.get(Palette.Role.TEXT_SECONDARY));
        row.toggle.setVisibility(View.VISIBLE);
        row.cancel.setVisibility(View.VISIBLE);
        row.play.setVisibility(View.GONE);
        row.progress.setVisibility(View.GONE);
        switch (entry.state) {
            case StoreDownloads.RUNNING:
                bindRunningProgress(row, entry);
                row.progress.setVisibility(View.VISIBLE);
                pauseButton(row, entry);
                break;
            case StoreDownloads.FINISHING:
                row.detail.setText(R.string.downloads_finishing);
                row.detail.setTextColor(palette.get(Palette.Role.ACCENT));
                row.toggle.setVisibility(View.GONE);
                row.cancel.setVisibility(View.GONE);
                break;
            case StoreDownloads.PAUSED: {
                int permille = entry.permille();
                row.progress.setProgress(permille);
                row.detail.setText(getString(R.string.downloads_paused, permille / 10));
                row.progress.setVisibility(entry.total > 0 ? View.VISIBLE : View.GONE);
                resumeButton(row, entry, R.string.downloads_resume);
                break;
            }
            case StoreDownloads.FAILED:
                row.detail.setText(entry.message.isEmpty() ? getString(R.string.downloads_stopped) : entry.message);
                row.detail.setTextColor(getColor(R.color.log_error));
                resumeButton(row, entry, R.string.downloads_retry);
                break;
            case StoreDownloads.DONE: {
                Long bytes = sizes.get(appKey(entry.store, entry.app));
                row.detail.setText(bytes != null && bytes > 0
                        ? getString(R.string.downloads_installed_size, Formatter.formatShortFileSize(this, bytes))
                        : getString(R.string.downloads_installed));
                row.toggle.setVisibility(View.GONE);
                row.cancel.setVisibility(View.GONE);
                row.play.setVisibility(View.VISIBLE);
                row.play.setText(R.string.library_play);
                row.play.setOnClickListener(button -> play(entry));
                break;
            }
            case StoreDownloads.STAGED:
                row.detail.setText(entry.message.isEmpty()
                        ? getString(R.string.update_ready) + "\n" + getString(R.string.update_ready_body) : entry.message);
                row.detail.setTextColor(palette.get(Palette.Role.ACCENT));
                row.toggle.setVisibility(View.GONE);
                row.play.setVisibility(View.VISIBLE);
                row.play.setText(R.string.update_finish_now);
                row.play.setOnClickListener(button -> StoreUpdates.wake(this));
                break;
            default:
                row.detail.setText(!entry.message.isEmpty() ? entry.message
                        : getString(entry.wifiOnly ? R.string.downloads_queued_wifi : R.string.downloads_queued));
                pauseButton(row, entry);
                break;
        }
        row.cancel.setOnClickListener(button -> confirmCancel(entry));
        bindCover(row, entry);
    }

    private void bindRunningProgress(Row row, StoreDownloads.Entry entry) {
        row.progress.setProgress(entry.permille());
        if (entry.total <= 0) {
            row.detail.setText(R.string.download_starting);
            return;
        }
        String applied = Formatter.formatShortFileSize(this, entry.applied);
        String total = Formatter.formatShortFileSize(this, entry.total);
        if (StoreDownloads.KIND_REPAIR.equals(entry.kind)) {
            row.detail.setText(getString(R.string.repair_progress, applied, total));
        } else {
            double[] speed = speeds.get(entry.id);
            long rate = speed == null ? 0 : (long) speed[2];
            row.detail.setText(getString(R.string.downloads_running, applied, total, Formatter.formatShortFileSize(this, rate)));
        }
    }

    private void pauseButton(Row row, StoreDownloads.Entry entry) {
        row.toggle.setImageResource(R.drawable.ic_pause);
        row.toggle.setContentDescription(getString(R.string.downloads_pause));
        row.toggle.setOnClickListener(button -> StoreDownloads.pause(this, entry.id));
    }

    private void resumeButton(Row row, StoreDownloads.Entry entry, int label) {
        row.toggle.setImageResource(R.drawable.ic_play);
        row.toggle.setContentDescription(getString(label));
        row.toggle.setOnClickListener(button -> StoreDownloads.resume(this, entry.id));
    }

    private void confirmCancel(StoreDownloads.Entry entry) {
        int body = entry.changesInPlace() ? R.string.downloads_cancel_repair
                : StoreDownloads.KIND_UPDATE.equals(entry.kind) ? R.string.downloads_cancel_update
                : R.string.downloads_cancel_body;
        Theming.dialog(this)
                .setTitle(R.string.downloads_cancel_title)
                .setMessage(getString(body, entry.title))
                .setNegativeButton(R.string.downloads_keep, null)
                .setPositiveButton(R.string.downloads_cancel,
                        (dialog, which) -> StoreDownloads.cancel(this, entry.id))
                .show();
    }

    private void play(StoreDownloads.Entry entry) {
        worker.execute(() -> {
            Program program;
            try {
                program = library.findStoreGame(entry.store, entry.app);
            } catch (IOException failure) {
                Log.w("BrovanDownloads", "Could not read the library", failure);
                runOnUiThread(() -> showPlayError(getString(R.string.downloads_library_unreadable)));
                return;
            }
            if (program == null) {
                StoreDownloads.clearFinished(this, entry.id);
                return;
            }
            runOnUiThread(() -> {
                if (!isFinishing() && !isDestroyed()) {
                    StoreLaunch.start(this, program, settings, this::startActivity, this::showPlayError);
                }
            });
        });
    }

    private void showPlayError(String message) {
        if (!isFinishing() && !isDestroyed()) {
            Theming.dialog(this).setMessage(message).setPositiveButton(android.R.string.ok, null).show();
        }
    }

    private void bindCover(Row row, StoreDownloads.Entry entry) {
        row.cover.setScaleType(entry.isClient() ? ImageView.ScaleType.CENTER : ImageView.ScaleType.CENTER_CROP);
        if (entry.isClient()) {
            row.key = null;
            row.cover.setImageResource(R.drawable.ic_download_small);
            row.cover.setImageTintList(ColorStateList.valueOf(palette.get(Palette.Role.TEXT_SECONDARY)));
            return;
        }
        row.cover.setImageTintList(null);
        if (entry.cover.equals(row.key) && row.cover.getDrawable() != null) {
            return;
        }
        row.key = entry.cover;
        Bitmap cached = entry.cover.isEmpty() ? null : covers.get(entry.cover);
        row.cover.setImageBitmap(cached);
        if (cached != null || entry.cover.isEmpty() || !coversLoading.add(entry.cover)) {
            return;
        }
        File directory = new File(getCacheDir(), "covers");
        worker.execute(() -> {
            Bitmap cover = StoreGameAdapter.cachedCover(directory, entry.cover);
            runOnUiThread(() -> {
                coversLoading.remove(entry.cover);
                if (cover == null || isDestroyed()) {
                    return;
                }
                covers.put(entry.cover, cover);
                if (entry.cover.equals(row.key)) {
                    row.cover.setImageBitmap(cover);
                }
            });
        });
    }

    private final class RowAdapter extends RecyclerView.Adapter<Row> {
        RowAdapter() {
            setHasStableIds(true);
        }

        @Override
        public long getItemId(int position) {
            return entries.get(position).id.hashCode();
        }

        @NonNull
        @Override
        public Row onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_download, parent, false);
            Theming.apply(view, Palette.defaults(), palette);
            Row row = new Row(view);
            row.progress.setProgressTintList(ColorStateList.valueOf(palette.get(Palette.Role.ACCENT)));
            return row;
        }

        @Override
        public void onBindViewHolder(@NonNull Row row, int position) {
            bind(row, position);
        }

        @Override
        public void onBindViewHolder(@NonNull Row row, int position, @NonNull List<Object> payloads) {
            StoreDownloads.Entry entry = entries.get(position);
            if (payloads.isEmpty() || !StoreDownloads.RUNNING.equals(entry.state)) {
                bind(row, position);
                return;
            }
            bindRunningProgress(row, entry);
        }

        @Override
        public int getItemCount() {
            return entries.size();
        }
    }

    private static final class Row extends RecyclerView.ViewHolder {
        final TextView section;
        final ImageView cover;
        final TextView title;
        final TextView detail;
        final ProgressBar progress;
        final ImageButton toggle;
        final ImageButton cancel;
        final Button play;
        String key;

        Row(View view) {
            super(view);
            section = view.findViewById(R.id.download_section);
            cover = view.findViewById(R.id.download_cover);
            GradientDrawable corners = new GradientDrawable();
            corners.setCornerRadius(10 * view.getResources().getDisplayMetrics().density);
            corners.setColor(view.getContext().getColor(R.color.surface_variant));
            cover.setBackground(corners);
            cover.setClipToOutline(true);
            title = view.findViewById(R.id.download_title);
            detail = view.findViewById(R.id.download_detail);
            progress = view.findViewById(R.id.download_progress);
            toggle = view.findViewById(R.id.download_toggle);
            cancel = view.findViewById(R.id.download_cancel);
            play = view.findViewById(R.id.download_play);
        }
    }
}
