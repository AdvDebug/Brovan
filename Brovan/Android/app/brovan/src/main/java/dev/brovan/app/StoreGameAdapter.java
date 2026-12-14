package dev.brovan.app;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.os.Handler;
import android.os.Looper;
import android.util.LruCache;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageView;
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
import java.util.List;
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

        Game(String app, String title, String cover) {
            this.app = app;
            this.title = title;
            this.cover = cover;
        }
    }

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
                games.add(new Game(game.optString("app"), game.optString("title"), game.optString("cover")));
            }
        }
        return games;
    }

    void submit(List<Game> games) {
        all.clear();
        all.addAll(games);
        apply();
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
        for (Game game : all) {
            if (query.isEmpty() || game.title.toLowerCase(Locale.ROOT).contains(query)) {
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
        return new Holder(view);
    }

    @Override
    public void onBindViewHolder(@NonNull Holder holder, int position) {
        Game game = visible.get(position);
        holder.game = game;
        holder.name.setText(game.title);
        holder.detail.setVisibility(View.VISIBLE);
        holder.detail.setText(R.string.epic_not_installed);
        holder.detail.setTextColor(palette.get(Palette.Role.TEXT_SECONDARY));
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
        Game game;

        Holder(View view) {
            super(view);
            art = view.findViewById(R.id.icon);
            name = view.findViewById(R.id.name);
            detail = view.findViewById(R.id.detail);
            play = view.findViewById(R.id.play);
            art.setLayoutParams(new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT,
                    FrameLayout.LayoutParams.MATCH_PARENT));
            art.setScaleType(ImageView.ScaleType.CENTER_CROP);
        }
    }
}
