package dev.brovan.app;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.os.Handler;
import android.os.Looper;
import android.text.format.Formatter;
import android.util.LruCache;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.ProgressBar;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** The games an account owns in a store, as console cards with the store's cover art. */
final class StoreGameAdapter extends RecyclerView.Adapter<StoreGameAdapter.Holder> {

    interface Listener {
        void onOpen(Game game);
    }

    static final class Game {
        final String app;
        final String title;
        final String cover;
        final String space;
        final String item;

        Game(String app, String title, String cover, String space, String item) {
            this.app = app;
            this.title = title;
            this.cover = cover;
            this.space = space;
            this.item = item;
        }
    }

    private static final Object STATUS = new Object();

    private static final int MAX_COVER_BYTES = 4 << 20;
    private static final int COVER_WIDTH = 480;
    private static final int MAX_COVER_FILES = 400;

    private final File coverDirectory;
    private final Palette palette;
    private final Listener listener;
    private final ExecutorService loader = Executors.newFixedThreadPool(2);
    private final Handler main = new Handler(Looper.getMainLooper());
    private final LruCache<String, Bitmap> covers = new LruCache<String, Bitmap>(16 << 20) {
        @Override
        protected int sizeOf(String key, Bitmap value) {
            return value.getByteCount();
        }
    };
    private final List<Game> all = new ArrayList<>();
    private final List<Game> visible = new ArrayList<>();
    private final Map<String, Integer> positions = new HashMap<>();
    private Map<String, StoreDownloads.Entry> downloads = new HashMap<>();
    private Set<String> installed = new HashSet<>();
    private String query = "";

    StoreGameAdapter(File coverDirectory, Palette palette, Listener listener) {
        this.coverDirectory = coverDirectory;
        this.palette = palette;
        this.listener = listener;
        loader.execute(this::trimCovers);
    }

    private void trimCovers() {
        File[] files = coverDirectory.listFiles();
        if (files == null || files.length <= MAX_COVER_FILES) {
            return;
        }
        Arrays.sort(files, (a, b) -> Long.compare(a.lastModified(), b.lastModified()));
        for (int i = 0; i < files.length - MAX_COVER_FILES; i++) {
            files[i].delete();
        }
    }

    static List<Game> parse(JSONObject reply) {
        List<Game> games = new ArrayList<>();
        JSONArray array = reply.optJSONArray("games");
        if (array == null) {
            return games;
        }
        for (int i = 0; i < array.length(); i++) {
            JSONObject game = array.optJSONObject(i);
            if (game != null) {
                games.add(new Game(game.optString("app"), game.optString("title"), game.optString("cover"),
                        game.optString("namespace"), game.optString("item")));
            }
        }
        return games;
    }

    void submit(List<Game> games) {
        all.clear();
        all.addAll(games);
        apply();
    }

    void downloads(Map<String, StoreDownloads.Entry> downloads) {
        states(downloads, installed);
    }

    void installed(Set<String> installed) {
        if (!this.installed.equals(installed)) {
            states(downloads, installed);
        }
    }

    private void states(Map<String, StoreDownloads.Entry> downloads, Set<String> installed) {
        Map<String, StoreDownloads.Entry> before = this.downloads;
        Set<String> wasInstalled = this.installed;
        this.downloads = downloads;
        this.installed = installed;
        for (int i = 0; i < visible.size(); i++) {
            String app = visible.get(i).app;
            if (wasInstalled.contains(app) != installed.contains(app) || !sameStatus(before.get(app), downloads.get(app))) {
                notifyItemChanged(i, STATUS);
            }
        }
    }

    void progress(StoreDownloads.Entry entry) {
        StoreDownloads.Entry before = downloads.get(entry.app);
        if (before == null || !before.id.equals(entry.id)) {
            return;
        }
        downloads.put(entry.app, entry);
        Integer position = positions.get(entry.app);
        if (position != null && !sameStatus(before, entry)) {
            notifyItemChanged(position, STATUS);
        }
    }

    private static boolean sameStatus(StoreDownloads.Entry a, StoreDownloads.Entry b) {
        if (a == null || b == null) {
            return a == b;
        }
        return a.state.equals(b.state) && permille(a) == permille(b) && a.message.equals(b.message);
    }

    private static int permille(StoreDownloads.Entry entry) {
        return entry.total <= 0 ? 0 : (int) Math.min(1000, entry.applied * 1000 / entry.total);
    }

    Bitmap cover(Game game) {
        return game.cover.isEmpty() ? null : covers.get(game.cover);
    }

    void search(String value) {
        query = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
        apply();
    }

    boolean isEmpty() {
        return all.isEmpty();
    }

    void shutdown() {
        loader.shutdownNow();
    }

    private void apply() {
        visible.clear();
        positions.clear();
        for (Game game : all) {
            if (query.isEmpty() || game.title.toLowerCase(Locale.ROOT).contains(query)) {
                positions.put(game.app, visible.size());
                visible.add(game);
            }
        }
        notifyDataSetChanged();
    }

    @NonNull
    @Override
    public Holder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_app_console, parent, false);
        Theming.apply(view, Palette.defaults(), palette);
        Holder holder = new Holder(view);
        holder.progress.setProgressTintList(ColorStateList.valueOf(palette.get(Palette.Role.ACCENT)));
        return holder;
    }

    @Override
    public void onBindViewHolder(@NonNull Holder holder, int position, @NonNull List<Object> payloads) {
        if (payloads.isEmpty()) {
            onBindViewHolder(holder, position);
        } else {
            bindStatus(holder, visible.get(position));
        }
    }

    private void bindStatus(Holder holder, Game game) {
        Context context = holder.itemView.getContext();
        StoreDownloads.Entry entry = downloads.get(game.app);
        int permille = entry == null ? 0 : permille(entry);
        String text;
        int color = palette.get(Palette.Role.TEXT_SECONDARY);
        boolean bar = false;
        if (installed.contains(game.app)) {
            text = context.getString(R.string.downloads_ready);
            color = palette.get(Palette.Role.ACCENT);
        } else if (entry == null || StoreDownloads.DONE.equals(entry.state) || StoreDownloads.CANCELED.equals(entry.state)) {
            text = context.getString(R.string.epic_not_installed);
        } else if (StoreDownloads.RUNNING.equals(entry.state) && entry.total > 0) {
            text = context.getString(R.string.downloads_running_short, permille / 10,
                    Formatter.formatShortFileSize(context, entry.applied), Formatter.formatShortFileSize(context, entry.total));
            color = palette.get(Palette.Role.ACCENT);
            bar = true;
        } else if (StoreDownloads.FINISHING.equals(entry.state)) {
            text = context.getString(R.string.downloads_finishing);
            color = palette.get(Palette.Role.ACCENT);
        } else if (StoreDownloads.PAUSED.equals(entry.state)) {
            text = context.getString(R.string.downloads_paused, permille / 10);
            bar = entry.total > 0;
        } else if (StoreDownloads.FAILED.equals(entry.state)) {
            text = context.getString(R.string.downloads_stopped);
            color = context.getColor(R.color.log_error);
        } else {
            text = entry.message.isEmpty() ? context.getString(R.string.downloads_queued) : entry.message;
        }
        holder.detail.setVisibility(View.VISIBLE);
        holder.detail.setText(text);
        holder.detail.setTextColor(color);
        holder.progress.setVisibility(bar ? View.VISIBLE : View.GONE);
        holder.progress.setProgress(permille);
    }

    @Override
    public void onBindViewHolder(@NonNull Holder holder, int position) {
        Game game = visible.get(position);
        holder.game = game;
        holder.name.setText(game.title);
        bindStatus(holder, game);
        holder.itemView.setOnClickListener(card -> listener.onOpen(game));
        ProgramAdapter.showConsoleFocus(holder.itemView, holder.play, palette, holder.itemView.hasFocus());
        holder.itemView.setOnFocusChangeListener((card, focused) ->
                ProgramAdapter.showConsoleFocus(card, holder.play, palette, focused));

        holder.art.setImageDrawable(null);
        if (game.cover.isEmpty()) {
            return;
        }
        Bitmap cached = covers.get(game.cover);
        if (cached != null) {
            holder.art.setImageBitmap(cached);
            return;
        }
        loader.execute(() -> {
            Bitmap cover = loadCover(game.cover);
            if (cover == null) {
                return;
            }
            main.post(() -> {
                covers.put(game.cover, cover);
                if (holder.game == game) {
                    holder.art.setImageBitmap(cover);
                }
            });
        });
    }

    @Override
    public int getItemCount() {
        return visible.size();
    }

    private Bitmap loadCover(String url) {
        File file = new File(coverDirectory, digest(url));
        try {
            if (!file.isFile()) {
                if (!coverDirectory.isDirectory() && !coverDirectory.mkdirs()) {
                    return null;
                }
                byte[] data = download(url);
                if (data == null) {
                    return null;
                }
                File temporary = new File(coverDirectory, file.getName() + ".tmp");
                try (FileOutputStream out = new FileOutputStream(temporary)) {
                    out.write(data);
                }
                if (!temporary.renameTo(file)) {
                    return null;
                }
            }
            return decode(Files.readAllBytes(file.toPath()));
        } catch (IOException failure) {
            return null;
        }
    }

    private static byte[] download(String address) throws IOException {
        URL url = new URL(address);
        if (!"https".equals(url.getProtocol())) {
            return null;
        }
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setConnectTimeout(15000);
        connection.setReadTimeout(15000);
        connection.setInstanceFollowRedirects(false);
        try {
            if (connection.getResponseCode() != 200 || connection.getContentLengthLong() > MAX_COVER_BYTES) {
                return null;
            }
            try (InputStream in = connection.getInputStream(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[16384];
                int read;
                while ((read = in.read(buffer)) > 0) {
                    out.write(buffer, 0, read);
                    if (out.size() > MAX_COVER_BYTES) {
                        return null;
                    }
                }
                return out.toByteArray();
            }
        } finally {
            connection.disconnect();
        }
    }

    /** A cover already in the cache, or null. Never downloads. */
    static Bitmap cachedCover(File coverDirectory, String url) {
        if (url == null || url.isEmpty()) {
            return null;
        }
        File file = new File(coverDirectory, digest(url));
        try {
            return file.isFile() ? decode(Files.readAllBytes(file.toPath())) : null;
        } catch (IOException unreadable) {
            return null;
        }
    }

    private static Bitmap decode(byte[] data) {
        BitmapFactory.Options bounds = new BitmapFactory.Options();
        bounds.inJustDecodeBounds = true;
        BitmapFactory.decodeByteArray(data, 0, data.length, bounds);
        if (bounds.outWidth <= 0) {
            return null;
        }
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inSampleSize = 1;
        while (bounds.outWidth / (options.inSampleSize * 2) >= COVER_WIDTH) {
            options.inSampleSize *= 2;
        }
        return BitmapFactory.decodeByteArray(data, 0, data.length, options);
    }

    private static String digest(String text) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-1").digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder name = new StringBuilder();
            for (byte value : hash) {
                name.append(String.format(Locale.ROOT, "%02x", value));
            }
            return name.toString();
        } catch (NoSuchAlgorithmException impossible) {
            return Integer.toHexString(text.hashCode());
        }
    }

    static final class Holder extends RecyclerView.ViewHolder {
        final ImageView art;
        final TextView name;
        final TextView detail;
        final View play;
        final ProgressBar progress;
        Game game;

        Holder(View view) {
            super(view);
            art = view.findViewById(R.id.icon);
            name = view.findViewById(R.id.name);
            detail = view.findViewById(R.id.detail);
            play = view.findViewById(R.id.play);
            progress = view.findViewById(R.id.progress);
            art.setLayoutParams(new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT,
                    FrameLayout.LayoutParams.MATCH_PARENT));
            art.setScaleType(ImageView.ScaleType.CENTER_CROP);
        }
    }
}
