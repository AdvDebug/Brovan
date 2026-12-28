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

final class StoreGameAdapter extends RecyclerView.Adapter<RecyclerView.ViewHolder> {

    interface Listener {
        void onOpen(Game game);

        void onActions(Game game);

        void onCover(String url);
    }

    static final class Game {
        final String app;
        final String title;
        final String cover;
        final String space;
        final String item;
        final String hero;
        final String logo;

        Game(String app, String title, String cover, String space, String item, String hero, String logo) {
            this.app = app;
            this.title = title;
            this.cover = cover;
            this.space = space;
            this.item = item;
            this.hero = hero;
            this.logo = logo;
        }
    }

    private static final Object STATUS = new Object();
    private static final int TYPE_GAME = 0;
    private static final int TYPE_SECTION = 1;

    private static final class Section {
        final int title;
        final int count;

        Section(int title, int count) {
            this.title = title;
            this.count = count;
        }
    }

    private static final int MAX_COVER_BYTES = 4 << 20;
    private static final int COVER_WIDTH = 480;
    private static final int MAX_COVER_FILES = 400;
    private static final int COVER_TRIM_BATCH = 16;

    private final String store;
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
    private final Map<String, Game> gameByApp = new HashMap<>();
    private final List<Object> rows = new ArrayList<>();
    private final Map<String, Integer> positions = new HashMap<>();
    private Map<String, StoreDownloads.Entry> downloads = new HashMap<>();
    private Map<String, Long> sizes = new HashMap<>();
    private Set<String> installed = new HashSet<>();
    private String query = "";

    // One cover directory per process, shared by every store tab.
    private static int coverSlots;

    StoreGameAdapter(String store, File coverDirectory, Palette palette, Listener listener) {
        this.store = store;
        this.coverDirectory = coverDirectory;
        this.palette = palette;
        this.listener = listener;
        loader.execute(() -> trimCovers(coverDirectory));
    }

    private static synchronized void trimCovers(File coverDirectory) {
        if (coverSlots > 0) {
            coverSlots--;
            return;
        }
        File[] files = coverDirectory.listFiles((directory, name) -> !name.endsWith(".tmp"));
        if (files == null) {
            return;
        }
        coverSlots = MAX_COVER_FILES - files.length;
        if (coverSlots >= 0) {
            return;
        }
        Arrays.sort(files, (a, b) -> Long.compare(a.lastModified(), b.lastModified()));
        for (File file : files) {
            if (file.delete()) {
                coverSlots++;
                if (coverSlots >= COVER_TRIM_BATCH) {
                    break;
                }
            }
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
                        game.optString("namespace"), game.optString("item"), game.optString("hero"), game.optString("logo")));
            }
        }
        return games;
    }

    void submit(List<Game> games) {
        all.clear();
        all.addAll(games);
        gameByApp.clear();
        for (Game game : games) {
            gameByApp.put(game.app, game);
        }
        apply();
    }

    void sizes(Map<String, Long> sizes) {
        Map<String, Long> before = this.sizes;
        this.sizes = sizes;
        for (Map.Entry<String, Integer> row : positions.entrySet()) {
            Long was = before.get(row.getKey());
            Long now = sizes.get(row.getKey());
            if (was == null ? now != null : !was.equals(now)) {
                notifyItemChanged(row.getValue(), STATUS);
            }
        }
    }

    void installed(Set<String> installed) {
        if (!this.installed.equals(installed)) {
            this.installed = installed;
            apply();
        }
    }

    void downloads(Map<String, StoreDownloads.Entry> downloads) {
        Map<String, StoreDownloads.Entry> before = this.downloads;
        this.downloads = downloads;
        for (Map.Entry<String, Integer> row : positions.entrySet()) {
            String app = row.getKey();
            if (!sameStatus(before.get(app), downloads.get(app))) {
                notifyItemChanged(row.getValue(), STATUS);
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
        return a.state.equals(b.state) && a.permille() == b.permille() && a.message.equals(b.message);
    }

    Game gameOf(String app) {
        return gameByApp.get(app);
    }

    String coverOf(String app) {
        Game game = gameByApp.get(app);
        return game == null ? "" : game.cover;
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

    boolean isSection(int position) {
        return position >= 0 && position < rows.size() && rows.get(position) instanceof Section;
    }

    private void apply() {
        List<Game> ready = new ArrayList<>();
        List<Game> missing = new ArrayList<>();
        for (Game game : all) {
            if (query.isEmpty() || game.title.toLowerCase(Locale.ROOT).contains(query)) {
                (installed.contains(game.app) ? ready : missing).add(game);
            }
        }
        rows.clear();
        positions.clear();
        addSection(R.string.downloads_installed, ready);
        addSection(R.string.epic_not_installed, missing);
        notifyDataSetChanged();
    }

    private void addSection(int title, List<Game> games) {
        if (games.isEmpty()) {
            return;
        }
        rows.add(new Section(title, games.size()));
        for (Game game : games) {
            positions.put(game.app, rows.size());
            rows.add(game);
        }
    }

    @Override
    public int getItemViewType(int position) {
        return rows.get(position) instanceof Section ? TYPE_SECTION : TYPE_GAME;
    }

    Game at(int position) {
        return position >= 0 && position < rows.size() && rows.get(position) instanceof Game
                ? (Game) rows.get(position) : null;
    }

    @NonNull
    @Override
    public RecyclerView.ViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        if (viewType == TYPE_SECTION) {
            View label = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_gaming_section, parent, false);
            Theming.apply(label, Palette.defaults(), palette);
            return new RecyclerView.ViewHolder(label) {
            };
        }
        View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_app_console, parent, false);
        Theming.apply(view, Palette.defaults(), palette);
        Holder holder = new Holder(view);
        holder.progress.setProgressTintList(ColorStateList.valueOf(palette.get(Palette.Role.ACCENT)));
        return holder;
    }

    @Override
    public void onBindViewHolder(@NonNull RecyclerView.ViewHolder holder, int position, @NonNull List<Object> payloads) {
        if (payloads.isEmpty() || !(holder instanceof Holder)) {
            onBindViewHolder(holder, position);
        } else {
            bindStatus((Holder) holder, (Game) rows.get(position));
        }
    }

    private void bindStatus(Holder holder, Game game) {
        Context context = holder.itemView.getContext();
        StoreDownloads.Entry entry = downloads.get(game.app);
        int permille = entry == null ? 0 : entry.permille();
        String text;
        int color = palette.get(Palette.Role.TEXT_SECONDARY);
        boolean bar = false;
        if (installed.contains(game.app)) {
            Long bytes = sizes.get(game.app);
            text = bytes != null && bytes > 0
                    ? context.getString(R.string.downloads_installed_size, Formatter.formatShortFileSize(context, bytes))
                    : context.getString(R.string.downloads_installed);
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
        holder.notInstalled = !installed.contains(game.app)
                && (entry == null || StoreDownloads.DONE.equals(entry.state) || StoreDownloads.CANCELED.equals(entry.state));
        showBadge(holder, holder.itemView.hasFocus());
        holder.detail.setVisibility(View.VISIBLE);
        holder.detail.setText(text);
        holder.detail.setTextColor(color);
        holder.progress.setVisibility(bar ? View.VISIBLE : View.GONE);
        holder.progress.setProgress(permille);
    }

    @Override
    public void onBindViewHolder(@NonNull RecyclerView.ViewHolder row, int position) {
        if (!(row instanceof Holder)) {
            Section section = (Section) rows.get(position);
            TextView label = (TextView) row.itemView;
            label.setText(GamingActivity.sectionLabel(label.getContext(), palette, section.title, section.count));
            float density = label.getResources().getDisplayMetrics().density;
            label.setPadding(label.getPaddingStart(), Math.round((position == 0 && section.title == R.string.downloads_installed ? 1 : 8) * density),
                    label.getPaddingEnd(), label.getPaddingBottom());
            return;
        }
        Holder holder = (Holder) row;
        Game game = (Game) rows.get(position);
        holder.game = game;
        holder.name.setText(game.title);
        ProgramAdapter.bindSource(holder.source, store, palette);
        bindStatus(holder, game);
        holder.itemView.setOnClickListener(card -> listener.onOpen(game));
        holder.itemView.setOnLongClickListener(card -> {
            listener.onActions(game);
            return true;
        });
        holder.itemView.setOnFocusChangeListener((card, focused) -> showBadge(holder, focused));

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
                listener.onCover(game.cover);
            });
        });
    }

    @Override
    public int getItemCount() {
        return rows.size();
    }

    private void showBadge(Holder holder, boolean focused) {
        ProgramAdapter.showConsoleFocus(holder.itemView, holder.play, palette, focused);
        ImageView badge = holder.play;
        if (!holder.notInstalled) {
            badge.setImageResource(R.drawable.ic_play);
            badge.setImageTintList(ColorStateList.valueOf(palette.get(Palette.Role.ON_ACCENT)));
            return;
        }
        badge.setVisibility(View.VISIBLE);
        badge.setImageResource(R.drawable.ic_download_small);
        badge.setImageTintList(ColorStateList.valueOf(palette.get(Palette.Role.TEXT_PRIMARY)));
        badge.setBackgroundTintList(ColorStateList.valueOf(focused ? palette.get(Palette.Role.ACCENT)
                : (palette.get(Palette.Role.BACKGROUND) & 0x00FFFFFF) | 0xB3000000));
        if (focused) {
            badge.setImageTintList(ColorStateList.valueOf(palette.get(Palette.Role.ON_ACCENT)));
        }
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
                trimCovers(coverDirectory);
            }
            return decode(Files.readAllBytes(file.toPath()));
        } catch (IOException failure) {
            return null;
        }
    }

    static byte[] download(String address) throws IOException {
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
        final ImageView play;
        final ImageView source;
        final ProgressBar progress;
        Game game;
        boolean notInstalled;

        Holder(View view) {
            super(view);
            art = view.findViewById(R.id.icon);
            name = view.findViewById(R.id.name);
            detail = view.findViewById(R.id.detail);
            play = view.findViewById(R.id.play);
            source = view.findViewById(R.id.source);
            progress = view.findViewById(R.id.progress);
            art.setLayoutParams(new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT,
                    FrameLayout.LayoutParams.MATCH_PARENT));
            art.setScaleType(ImageView.ScaleType.CENTER_CROP);
        }
    }
}
