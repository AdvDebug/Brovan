package dev.brovan.app;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.LayerDrawable;
import android.os.Handler;
import android.os.Looper;
import android.util.AttributeSet;
import android.util.LruCache;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.core.graphics.ColorUtils;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.card.MaterialCardView;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

final class ProgramAdapter extends RecyclerView.Adapter<ProgramAdapter.Holder> {

    interface Listener {
        void onLaunch(Program program);

        void onActions(Program program);

        boolean unprotected(Program program);

        default void onFocused(Program program) {
        }
    }

    enum Style {
        GRID(0, R.string.library_style_grid, R.drawable.ic_style_grid, R.layout.item_app_tile, 176, 0, 16f, 0f),
        COMPACT(1, R.string.library_style_compact, R.drawable.ic_style_compact, R.layout.item_app, 112, 48, 14f, 0f),
        LIST(2, R.string.library_style_list, R.drawable.ic_style_list, R.layout.item_app_row, 0, 56, 16f, 0f),
        CAROUSEL(4, R.string.library_style_carousel, R.drawable.ic_style_carousel, R.layout.item_app_hero, 0, 0, 26f, 1f),
        SHELF(5, R.string.library_style_shelf, R.drawable.ic_style_shelf, R.layout.item_app_tile, 0, 0, 16f, 0.52f),
        CONSOLE(6, R.string.library_style_grid, R.drawable.ic_style_grid, R.layout.item_app_console, 132, 0, 15f, 0f);

        // Saved values stay stable across releases; a value with no style opens as List.
        private final int saved;

        private final int labelId;
        private final int previewId;
        private final int layoutId;
        private final int columnDp;
        private final int artDp;
        private final float nameSize;
        private final float pageFraction;

        Style(int saved, int labelId, int previewId, int layoutId, int columnDp, int artDp, float nameSize,
              float pageFraction) {
            this.saved = saved;
            this.labelId = labelId;
            this.previewId = previewId;
            this.layoutId = layoutId;
            this.columnDp = columnDp;
            this.artDp = artDp;
            this.nameSize = nameSize;
            this.pageFraction = pageFraction;
        }

        int labelId() {
            return labelId;
        }

        int previewId() {
            return previewId;
        }

        boolean horizontal() {
            return pageFraction > 0f;
        }

        int artDp() {
            return artDp;
        }

        boolean rows() {
            return layoutId == R.layout.item_app_row;
        }

        int pageWidth(int viewport) {
            return Math.round(viewport * pageFraction);
        }

        int columns(int widthDp) {
            return columnDp == 0 ? 1 : Math.max(2, widthDp / columnDp);
        }

        int saved() {
            return saved;
        }

        boolean pickable() {
            return this != CONSOLE;
        }

        static Style of(int saved) {
            for (Style style : values()) {
                if (style.saved == saved) {
                    return style;
                }
            }
            return LIST;
        }
    }


    private static final LruCache<String, Bitmap> icons = new LruCache<>(64);
    private static final LruCache<String, Bitmap> covers = new LruCache<String, Bitmap>(12 << 20) {
        @Override
        protected int sizeOf(String key, Bitmap value) {
            return value.getByteCount();
        }
    };
    private static final LruCache<String, Integer> tints = new LruCache<>(256);
    private static final LruCache<String, Boolean> darkIcons = new LruCache<>(256);
    private static final Set<String> withoutIcon = new HashSet<>();
    private static final Set<String> fullBleed = ConcurrentHashMap.newKeySet();
    private static final String FULL_BLEED_SUFFIX = ".full.png";
    private static final String INSET_SUFFIX = ".inset.png";
    private static final String NO_ICON_SUFFIX = ".none";
    private static final ExecutorService LOADER = iconLoader();
    // SIID_APPLICATION, the icon the shell gives an executable that has none.
    private static final int STOCK_APPLICATION_ICON = 15;
    private static final float ICON_INSET = 0.14f;
    private static final int SHARP_ICON_LIMIT_PX = 256;
    private static final int BADGE_RESERVE_DP = 2 * (8 + 28 + 12);
    private static final float STOCK_ICON_INSET = 0.22f;
    private static final int STOCK_ICON_ALPHA = 230;
    private static volatile Bitmap stockIcon;
    private static boolean stockIconRead;

    private final List<Program> all = new ArrayList<>();
    private final List<Program> visible = new ArrayList<>();
    private final Set<String> loading = new HashSet<>();
    private final Set<String> coversLoading = new HashSet<>();
    private final Set<String> coversMissing = new HashSet<>();
    private final Handler main = new Handler(Looper.getMainLooper());

    private final File iconCache;
    private final File stockIcons;
    private final Palette palette;
    private final Listener listener;

    private Style style = Style.GRID;
    private String query = "";
    private Map<String, String> coverUrls = new HashMap<>();
    private File coverDirectory;

    ProgramAdapter(File iconCache, File stockIcons, Palette palette, Listener listener) {
        this.iconCache = iconCache;
        this.stockIcons = stockIcons;
        this.palette = palette;
        this.listener = listener;
    }

    private static ExecutorService iconLoader() {
        ThreadPoolExecutor loader = new ThreadPoolExecutor(2, 2, 10, TimeUnit.SECONDS, new LinkedBlockingQueue<>());
        loader.allowCoreThreadTimeOut(true);
        return loader;
    }

    void submit(List<Program> updated) {
        all.clear();
        all.addAll(updated);
        applyQuery();
    }

    void covers(File directory, Map<String, String> urls) {
        if (directory.equals(coverDirectory) && urls.equals(coverUrls)) {
            return;
        }
        coverDirectory = directory;
        coverUrls = urls;
        coversMissing.clear();
        notifyDataSetChanged();
    }

    void coverReady(String url) {
        if (!coversMissing.remove(url)) {
            return;
        }
        notifyCoverChanged(url);
    }

    private void notifyCoverChanged(String url) {
        for (int position = 0; position < visible.size(); position++) {
            if (url.equals(coverUrl(visible.get(position)))) {
                notifyItemChanged(position);
            }
        }
    }

    Bitmap memoryIcon(Program program) {
        return icons.get(iconKey(program));
    }

    String coverUrl(Program program) {
        String url = coverUrls.get(program.id());
        return url == null ? "" : url;
    }

    Bitmap cachedCover(String url) {
        return url.isEmpty() ? null : covers.get(url);
    }

    void loadCover(String url, Consumer<Bitmap> done) {
        Bitmap ready = cachedCover(url);
        if (ready != null || url.isEmpty() || coverDirectory == null) {
            done.accept(ready);
            return;
        }
        File directory = coverDirectory;
        LOADER.execute(() -> {
            Bitmap loaded = StoreGameAdapter.cachedCover(directory, url);
            main.post(() -> {
                if (loaded != null) {
                    covers.put(url, loaded);
                }
                done.accept(loaded);
            });
        });
    }

    Bitmap cachedIcon(Program program) {
        String key = iconKey(program);
        Bitmap ready = icons.get(key);
        if (ready == null && !withoutIcon.contains(key)) {
            ready = icon(program, key, false);
            if (ready != null) {
                icons.put(key, ready);
            }
        }
        return ready;
    }

    Bitmap stockIcon() {
        return stockIcon;
    }

    int tint(Program program, Bitmap icon) {
        String key = iconKey(program);
        Integer known = tints.get(key);
        if (known != null) {
            return known;
        }
        int tint = icon == null || icon == stockIcon ? 0 : tintOf(icon);
        if (icon != null) {
            tints.put(key, tint);
        }
        return tint;
    }

    static Bitmap sharpIcon(Bitmap icon, int plate) {
        int side = Math.max(icon.getWidth(), icon.getHeight());
        int factor = side > 0 ? Math.min(plate, SHARP_ICON_LIMIT_PX) / side : 0;
        if (factor < 2) {
            return icon;
        }
        return Bitmap.createScaledBitmap(icon, icon.getWidth() * factor, icon.getHeight() * factor, false);
    }

    boolean darkIcon(Program program, Bitmap icon) {
        String key = iconKey(program);
        Boolean known = darkIcons.get(key);
        if (known != null) {
            return known;
        }
        boolean dark = icon != null && icon != stockIcon && icon.hasAlpha() && !fullBleed.contains(key)
                && meanLuminance(icon) < 0.2;
        if (icon != null) {
            darkIcons.put(key, dark);
        }
        return dark;
    }

    private static double meanLuminance(Bitmap icon) {
        Bitmap small = Bitmap.createScaledBitmap(icon, 12, 12, true);
        double sum = 0;
        int count = 0;
        for (int y = 0; y < 12; y++) {
            for (int x = 0; x < 12; x++) {
                int pixel = small.getPixel(x, y);
                if ((pixel >>> 24) >= 128) {
                    sum += ColorUtils.calculateLuminance(pixel | 0xFF000000);
                    count++;
                }
            }
        }
        if (small != icon) {
            small.recycle();
        }
        return count == 0 ? 1 : sum / count;
    }

    static Drawable darkBacking(float density) {
        GradientDrawable backing = new GradientDrawable();
        backing.setGradientType(GradientDrawable.RADIAL_GRADIENT);
        backing.setGradientRadius(56 * density);
        backing.setColors(new int[]{0xFF74747C, 0xFF74747C, 0x0074747C}, new float[]{0f, 30f / 56f, 1f});
        backing.setDither(true);
        return backing;
    }

    static int tintOf(Bitmap icon) {
        Bitmap small = Bitmap.createScaledBitmap(icon, 12, 12, true);
        long red = 0, green = 0, blue = 0, weight = 0;
        float[] hsv = new float[3];
        for (int y = 0; y < 12; y++) {
            for (int x = 0; x < 12; x++) {
                int pixel = small.getPixel(x, y);
                if ((pixel >>> 24) < 128) {
                    continue;
                }
                Color.colorToHSV(pixel, hsv);
                int w = 1 + Math.round(hsv[1] * 8);
                red += (long) Color.red(pixel) * w;
                green += (long) Color.green(pixel) * w;
                blue += (long) Color.blue(pixel) * w;
                weight += w;
            }
        }
        if (small != icon) {
            small.recycle();
        }
        if (weight == 0) {
            return 0;
        }
        Color.RGBToHSV((int) (red / weight), (int) (green / weight), (int) (blue / weight), hsv);
        hsv[2] = hsv[1] < 0.1f ? 0.3f : 0.7f;
        hsv[1] = Math.min(hsv[1], 0.6f);
        return Color.HSVToColor(hsv);
    }

    void setStyle(Style value) {
        style = value;
        notifyDataSetChanged();
    }

    Style style() {
        return style;
    }

    void search(String value) {
        query = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
        applyQuery();
    }

    Program at(int position) {
        return position >= 0 && position < visible.size() ? visible.get(position) : null;
    }

    boolean isLibraryEmpty() {
        return all.isEmpty();
    }

    private void applyQuery() {
        visible.clear();

        for (Program program : all) {
            if (matches(program)) {
                visible.add(program);
            }
        }

        notifyDataSetChanged();
    }

    private boolean matches(Program program) {
        if (query.isEmpty()) {
            return true;
        }

        return program.name().toLowerCase(Locale.ROOT).contains(query)
                || program.executableName().toLowerCase(Locale.ROOT).contains(query);
    }

    @Override
    public int getItemViewType(int position) {
        return style.layoutId;
    }

    @NonNull
    @Override
    public Holder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        View view = LayoutInflater.from(parent.getContext()).inflate(viewType, parent, false);

        if (style.horizontal() && parent.getWidth() > 0) {
            view.getLayoutParams().width = style.pageWidth(parent.getWidth());
        }

        return new Holder(view);
    }

    @Override
    public void onBindViewHolder(@NonNull Holder holder, int position) {
        Program program = visible.get(position);

        holder.name.setText(program.name());
        holder.name.setTextSize(style.nameSize);
        boolean failed = !program.lastFailure().isEmpty();
        boolean unprotected = listener.unprotected(program);
        boolean update = program.updateAvailable();
        boolean store = style != Style.CONSOLE && !program.store().isEmpty();
        boolean saving = ClientSession.CLOUD_SAVING.equals(program.cloud());
        boolean unsaved = ClientSession.CLOUD_FAILED.equals(program.cloud());
        boolean status = failed || unprotected || update || store || saving || unsaved;
        holder.detail.setVisibility(status ? View.VISIBLE : View.GONE);
        if (holder.source != null) {
            bindSource(holder.source, program.store(), palette);
        }
        if (failed || unprotected) {
            holder.detail.setText(failed ? R.string.program_last_run_failed : R.string.program_protection_off);
            holder.detail.setTextColor(palette.get(Palette.Role.WARNING));
        } else if (saving || unsaved) {
            holder.detail.setText(saving ? R.string.cloud_saving_short : R.string.cloud_failed);
            holder.detail.setTextColor(palette.get(saving ? Palette.Role.TEXT_SECONDARY : Palette.Role.WARNING));
        } else if (update) {
            holder.detail.setText(R.string.update_mark);
            holder.detail.setTextColor(palette.get(Palette.Role.ACCENT));
        } else if (store) {
            holder.detail.setText(StoreAccounts.STEAM.equals(program.store()) ? R.string.gaming_tab_steam : R.string.gaming_tab_epic);
            holder.detail.setTextColor(palette.get(Palette.Role.TEXT_SECONDARY));
        }
        if (style == Style.CONSOLE) {
            showFocus(holder, holder.itemView.hasFocus());
            holder.itemView.setOnFocusChangeListener((view, focused) -> {
                showFocus(holder, focused);
                if (focused) {
                    listener.onFocused(program);
                }
            });
        }
        if (holder.actions != null) {
            holder.actions.setOnClickListener(view -> listener.onActions(program));
        }
        holder.itemView.setScaleX(1f);
        holder.itemView.setScaleY(1f);
        holder.itemView.setAlpha(1f);

        if (style.artDp > 0) {
            int size = Math.round(style.artDp * holder.art.getResources().getDisplayMetrics().density);
            ViewGroup.LayoutParams params = holder.art.getLayoutParams();

            if (params.width != size) {
                params.width = size;
                params.height = size;
                holder.art.setLayoutParams(params);
            }
        }

        String key = iconKey(program);
        if (holder.art != null) {
            frameIcon(holder);
        }
        holder.itemView.setOnClickListener(view -> listener.onLaunch(program));
        holder.itemView.setOnLongClickListener(view -> {
            listener.onActions(program);
            return true;
        });

        if (holder.play != null) {
            holder.play.setOnClickListener(view -> listener.onLaunch(program));
        }

        if (style == Style.CONSOLE) {
            bindConsoleArt(holder, program, key);
        } else {
            bindIcon(holder, program, key);
        }
    }

    private void bindConsoleArt(Holder holder, Program program, String key) {
        String url = coverUrl(program);
        Bitmap cover = cachedCover(url);
        if (cover == null && !url.isEmpty() && coverDirectory != null && !coversMissing.contains(url)
                && coversLoading.add(url)) {
            loadCover(url, loaded -> {
                coversLoading.remove(url);
                if (loaded == null) {
                    coversMissing.add(url);
                    return;
                }
                notifyCoverChanged(url);
            });
        }
        ViewGroup.LayoutParams params = holder.icon.getLayoutParams();
        int iconSize = holder.icon.getResources().getDimensionPixelSize(R.dimen.console_icon_size);
        int size = cover != null ? ViewGroup.LayoutParams.MATCH_PARENT : iconSize;
        if (params.width != size) {
            params.width = size;
            params.height = size;
            holder.icon.setLayoutParams(params);
        }
        holder.icon.setClipToOutline(cover == null);
        if (cover != null) {
            holder.icon.setScaleType(ImageView.ScaleType.CENTER_CROP);
            holder.icon.setImageAlpha(255);
            holder.icon.setImageTintList(null);
            holder.icon.setImageBitmap(cover);
            holder.frame.setBackground(artBackdrop(palette, 0));
            return;
        }
        bindIcon(holder, program, key);
        Bitmap shown = icons.get(key);
        if (shown != null && shown == stockIcon) {
            holder.icon.setImageAlpha(255);
            holder.icon.setPadding(0, 0, 0, 0);
            holder.icon.setImageDrawable(monogram(program.name()));
        }
        Drawable backdrop = artBackdrop(palette, shown != null && shown == stockIcon
                ? nameTint(program.name()) : tint(program, shown));
        holder.frame.setBackground(darkIcon(program, shown) ? new LayerDrawable(new Drawable[]{backdrop,
                darkBacking(holder.frame.getResources().getDisplayMetrics().density)}) : backdrop);
    }

    static int nameTint(String name) {
        int hash = 0x811C9DC5;
        for (char c : name.toLowerCase(Locale.ROOT).toCharArray()) {
            hash = (hash ^ c) * 0x01000193;
        }
        float hue = 45f * Integer.remainderUnsigned(hash, 8);
        return Color.HSVToColor(new float[]{hue, 0.45f, 0.7f});
    }

    Drawable monogram(String name) {
        return monogram(palette, name);
    }

    static Drawable monogram(Palette palette, String name) {
        int text = palette.get(Palette.Role.TEXT_PRIMARY) & 0x00FFFFFF;
        int outline = palette.get(Palette.Role.OUTLINE);
        return new Monogram(name, outline, text | 0xD9000000, ColorUtils.blendARGB(outline, text | 0xFF000000, 0.08f));
    }

    static boolean colourless(int tint) {
        float[] hsv = new float[3];
        Color.colorToHSV(tint, hsv);
        return hsv[1] < 0.1f;
    }

    static Drawable glow(Palette palette, float radius) {
        GradientDrawable glow = new GradientDrawable();
        glow.setGradientType(GradientDrawable.RADIAL_GRADIENT);
        glow.setGradientRadius(radius);
        glow.setColors(new int[]{ColorUtils.setAlphaComponent(palette.get(Palette.Role.TEXT_PRIMARY), 0x0F), 0});
        glow.setDither(true);
        return glow;
    }

    static Drawable artBackdrop(Palette palette, int tint) {
        int base = palette.get(Palette.Role.SURFACE_VARIANT);
        if (tint == 0) {
            return new ColorDrawable(base);
        }
        GradientDrawable wash = new GradientDrawable(GradientDrawable.Orientation.TL_BR, null);
        wash.setColors(new int[]{(tint & 0x00FFFFFF) | 0x59000000, tint & 0x00FFFFFF}, new float[]{0f, 0.7f});
        return new LayerDrawable(new Drawable[]{
                new ColorDrawable(base), wash});
    }

    @Override
    public int getItemCount() {
        return visible.size();
    }

    private void showFocus(Holder holder, boolean focused) {
        showConsoleFocus(holder.itemView, holder.play, palette, focused);
    }

    static void showConsoleFocus(View item, View play, Palette palette, boolean focused) {
        if (item.getParent() instanceof View) {
            ((View) item.getParent()).invalidate();
        }
        if (play != null) {
            play.setBackgroundTintList(ColorStateList.valueOf(palette.get(Palette.Role.ACCENT)));
            play.setVisibility(focused ? View.VISIBLE : View.INVISIBLE);
        }
    }

    private void frameIcon(Holder holder) {
        int size = holder.art.getLayoutParams().width;
        if (size <= 0) {
            return;
        }

        GradientDrawable tile = new GradientDrawable();
        tile.setColor(palette.get(Palette.Role.OUTLINE));
        tile.setCornerRadius(size * 0.23f);
        holder.art.setBackground(tile);
        holder.art.setClipToOutline(true);
    }

    private static void placeIcon(Holder holder, float inset, boolean fill) {
        holder.icon.setScaleType(fill ? ImageView.ScaleType.CENTER_CROP : ImageView.ScaleType.FIT_CENTER);

        if (holder.art == null) {
            return;
        }

        int padding = Math.round(holder.art.getLayoutParams().width * inset);
        holder.icon.setPadding(padding, padding, padding, padding);
    }

    private static boolean fillsTile(Bitmap icon) {
        if (!icon.hasAlpha()) {
            return true;
        }

        int width = icon.getWidth();
        int height = icon.getHeight();
        int[] pixels = new int[width * height];
        icon.getPixels(pixels, 0, width, 0, 0, width, height);

        int solid = 0;
        for (int pixel : pixels) {
            if ((pixel >>> 24) >= 128) {
                solid++;
            }
        }
        return solid >= pixels.length * 0.85;
    }

    private static String iconKey(Program program) {
        return program.id() + "-" + UUID.nameUUIDFromBytes(
                program.executableName().getBytes(StandardCharsets.UTF_8));
    }

    private void bindIcon(Holder holder, Program program, String key) {

        Bitmap ready = icons.get(key);
        if (ready == null && !loading.contains(key) && !withoutIcon.contains(key)) {
            ready = icon(program, key, false);
            if (ready != null) {
                icons.put(key, ready);
            }
        }

        if (ready != null) {
            boolean fill = fullBleed.contains(key);
            placeIcon(holder, ready == stockIcon ? STOCK_ICON_INSET : fill ? 0f : ICON_INSET, fill);
            holder.icon.setImageAlpha(ready == stockIcon ? STOCK_ICON_ALPHA : 255);
            holder.icon.setImageTintList(null);
            holder.icon.setImageBitmap(ready);
            return;
        }

        placeIcon(holder, STOCK_ICON_INSET, false);
        holder.icon.setImageAlpha(255);
        holder.icon.setImageResource(R.drawable.ic_window);
        holder.icon.setImageTintList(ColorStateList.valueOf(palette.get(Palette.Role.TEXT_SECONDARY)));

        if (withoutIcon.contains(key) || !loading.add(key)) {
            return;
        }

        LOADER.execute(() -> {
            Bitmap loaded = icon(program, key, true);
            main.post(() -> finish(key, loaded));
        });
    }

    private void finish(String key, Bitmap loaded) {
        loading.remove(key);

        if (loaded == null) {
            withoutIcon.add(key);
        } else {
            icons.put(key, loaded);
        }

        for (int position = 0; position < visible.size(); position++) {
            if (key.equals(iconKey(visible.get(position)))) {
                notifyItemChanged(position);
                return;
            }
        }
    }

    private static int monogramColor(String name) {
        return Color.HSVToColor(new float[]{(name.hashCode() & 0x7FFFFFFF) % 360f, 0.4f, 0.52f});
    }

    // Without mayExtract the executable is not parsed, so an icon missing from the cache comes back null.
    private Bitmap icon(Program program, String key, boolean mayExtract) {
        File exe = program.executable();
        String base = key + "-" + exe.lastModified();
        File full = new File(iconCache, base + FULL_BLEED_SUFFIX);
        File inset = new File(iconCache, base + INSET_SUFFIX);
        File none = new File(iconCache, base + NO_ICON_SUFFIX);

        Bitmap stored = decode(full);
        if (stored != null) {
            fullBleed.add(key);
            return stored;
        }
        stored = decode(inset);
        if (stored != null) {
            return stored;
        }
        if (none.isFile()) {
            return stockIcon(stockIcons, iconCache, mayExtract);
        }
        if (!mayExtract) {
            return null;
        }

        Bitmap extracted = ExeIcon.extract(exe);
        if (extracted == null) {
            store(none, null);
            return stockIcon(stockIcons, iconCache, true);
        }

        Bitmap art = trimmed(extracted);
        boolean fill = fillsTile(art);
        if (fill) {
            fullBleed.add(key);
        }
        store(fill ? full : inset, art);
        return art;
    }

    private static Bitmap decode(File file) {
        return file.isFile() ? BitmapFactory.decodeFile(file.getPath()) : null;
    }

    private static Bitmap trimmed(Bitmap icon) {
        int width = icon.getWidth();
        int height = icon.getHeight();
        int[] pixels = new int[width * height];
        icon.getPixels(pixels, 0, width, 0, 0, width, height);

        int left = width, top = height, right = -1, bottom = -1;
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                if ((pixels[y * width + x] >>> 24) > 24) {
                    left = Math.min(left, x);
                    right = Math.max(right, x);
                    top = Math.min(top, y);
                    bottom = Math.max(bottom, y);
                }
            }
        }

        if (right < 0 || (left == 0 && top == 0 && right == width - 1 && bottom == height - 1)) {
            return icon;
        }

        int artWidth = right - left + 1;
        int artHeight = bottom - top + 1;
        int side = Math.max(artWidth, artHeight);
        Bitmap square = Bitmap.createBitmap(side, side, Bitmap.Config.ARGB_8888);
        new Canvas(square).drawBitmap(icon, new Rect(left, top, right + 1, bottom + 1),
                new Rect((side - artWidth) / 2, (side - artHeight) / 2,
                        (side - artWidth) / 2 + artWidth, (side - artHeight) / 2 + artHeight), null);
        return square;
    }

    private static synchronized Bitmap stockIcon(File source, File iconCache, boolean mayExtract) {
        if (stockIconRead) {
            return stockIcon;
        }

        File stored = new File(iconCache, "stock-" + source.lastModified() + INSET_SUFFIX);
        Bitmap icon = decode(stored);
        if (icon == null) {
            if (!mayExtract) {
                return null;
            }
            icon = ExeIcon.extract(source, STOCK_APPLICATION_ICON);
            if (icon != null) {
                store(stored, icon);
            }
        }

        stockIcon = icon;
        stockIconRead = true;
        return icon;
    }

    // A null bitmap leaves an empty marker file.
    private static void store(File destination, Bitmap bitmap) {
        File folder = destination.getParentFile();
        if (folder == null || (!folder.isDirectory() && !folder.mkdirs())) {
            return;
        }

        try (OutputStream stream = new FileOutputStream(destination)) {
            if (bitmap != null) {
                bitmap.compress(Bitmap.CompressFormat.PNG, 100, stream);
            }
        } catch (IOException unwritable) {
            destination.delete();
        }
    }

    static Drawable sourceGlyph(Context context, String store, Palette palette) {
        if (StoreAccounts.EPIC.equals(store)) {
            return context.getDrawable(R.drawable.ic_store_epic);
        }
        if (StoreAccounts.STEAM.equals(store)) {
            return context.getDrawable(R.drawable.ic_store_steam);
        }
        if (!store.isEmpty()) {
            return null;
        }
        Drawable desktop = context.getDrawable(R.drawable.ic_source_desktop).mutate();
        desktop.setTint(palette.get(Palette.Role.TEXT_PRIMARY));
        return desktop;
    }

    static void bindSource(ImageView view, String store, Palette palette) {
        Drawable glyph = sourceGlyph(view.getContext(), store, palette);
        view.setVisibility(glyph == null ? View.GONE : View.VISIBLE);
        view.setImageDrawable(glyph);
        view.setContentDescription(glyph == null ? null : view.getContext().getString(
                store.isEmpty() ? R.string.source_manual
                        : StoreAccounts.STEAM.equals(store) ? R.string.source_steam : R.string.source_epic));
    }

    static final class FocusRing extends RecyclerView.ItemDecoration {
        private final Paint ring = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final float outset;
        private final RectF bounds = new RectF();

        FocusRing(Palette palette, float density) {
            float width = 3 * density;
            ring.setStyle(Paint.Style.STROKE);
            ring.setStrokeWidth(width);
            ring.setColor(palette.get(Palette.Role.ACCENT));
            outset = 2 * density + width / 2;
        }

        @Override
        public void onDrawOver(@NonNull Canvas canvas, @NonNull RecyclerView parent, @NonNull RecyclerView.State state) {
            View focused = parent.getFocusedChild();
            if (!(focused instanceof MaterialCardView) || !focused.isFocused()) {
                return;
            }
            float radius = ((MaterialCardView) focused).getRadius() + outset;
            bounds.set(focused.getLeft() + focused.getTranslationX() - outset,
                    focused.getTop() + focused.getTranslationY() - outset,
                    focused.getRight() + focused.getTranslationX() + outset,
                    focused.getBottom() + focused.getTranslationY() + outset);
            canvas.drawRoundRect(bounds, radius, radius, ring);
        }
    }

    static final class Holder extends RecyclerView.ViewHolder {
        final View art;
        final ImageView icon;
        final TextView name;
        final TextView detail;
        final View play;
        final View actions;
        final View frame;
        final ImageView source;

        Holder(View view) {
            super(view);
            art = view.findViewById(R.id.art);
            icon = view.findViewById(R.id.icon);
            name = view.findViewById(R.id.name);
            detail = view.findViewById(R.id.detail);
            play = view.findViewById(R.id.play);
            actions = view.findViewById(R.id.actions);
            frame = view.findViewById(R.id.cover_frame);
            source = view.findViewById(R.id.source);
            if (frame != null) {
                GradientDrawable outline = new GradientDrawable();
                outline.setCornerRadius(14 * view.getResources().getDisplayMetrics().density);
                outline.setColor(0);
                icon.setBackground(outline);
            }
        }
    }

    public static final class CoverFrame extends FrameLayout {
        private View icon;

        public CoverFrame(Context context, AttributeSet attributes) {
            super(context, attributes);
        }

        @Override
        protected void onFinishInflate() {
            super.onFinishInflate();
            icon = findViewById(R.id.icon);
        }

        @Override
        protected void onMeasure(int widthSpec, int heightSpec) {
            int width = MeasureSpec.getSize(widthSpec);
            super.onMeasure(widthSpec, MeasureSpec.makeMeasureSpec(width * 9 / 16, MeasureSpec.EXACTLY));
            int clear = width - Math.round(BADGE_RESERVE_DP * getResources().getDisplayMetrics().density);
            if (icon != null && icon.getLayoutParams().width > 0 && icon.getMeasuredWidth() > clear) {
                int side = MeasureSpec.makeMeasureSpec(Math.max(0, clear), MeasureSpec.EXACTLY);
                icon.measure(side, side);
            }
        }
    }

    static final class Monogram extends Drawable {

        private final Paint tile = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint glyph = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint border = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final String letter;

        Monogram(String name) {
            this(name, monogramColor(name), 0xFFF2F5FA, 0);
        }

        Monogram(String name, int tileColor, int glyphColor, int borderColor) {
            letter = borderColor == 0 ? initial(name) : initials(name);
            tile.setColor(tileColor);
            glyph.setColor(glyphColor);
            glyph.setTextAlign(Paint.Align.CENTER);
            glyph.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            border.setColor(borderColor);
            border.setStyle(Paint.Style.STROKE);
        }

        private static String initials(String name) {
            String[] words = name.trim().split("[^\\p{L}\\p{N}]+");
            StringBuilder letters = new StringBuilder();
            for (String word : words) {
                if (!word.isEmpty() && letters.length() < 2) {
                    letters.append(Character.toUpperCase(word.charAt(0)));
                }
            }
            if (letters.length() == 1 && words.length > 0) {
                for (String word : words) {
                    if (word.length() > 1) {
                        letters.append(Character.toUpperCase(word.charAt(1)));
                        break;
                    }
                }
            }
            return letters.length() == 0 ? "?" : letters.toString();
        }

        private static String initial(String name) {
            for (int i = 0; i < name.length(); i++) {
                if (Character.isLetterOrDigit(name.charAt(i))) {
                    return name.substring(i, i + 1).toUpperCase(Locale.ROOT);
                }
            }

            return "?";
        }

        @Override
        public void draw(@NonNull Canvas canvas) {
            Rect bounds = getBounds();
            float radius = bounds.width() * 0.26f;
            canvas.drawRoundRect(bounds.left, bounds.top, bounds.right, bounds.bottom, radius, radius, tile);
            if (border.getColor() != 0) {
                float width = Math.max(1f, bounds.width() / 96f);
                border.setStrokeWidth(width);
                canvas.drawRoundRect(bounds.left + width / 2, bounds.top + width / 2, bounds.right - width / 2,
                        bounds.bottom - width / 2, radius, radius, border);
            }

            glyph.setTextSize(bounds.height() * (letter.length() > 1 ? 0.40f : 0.52f));
            float baseline = bounds.exactCenterY() - (glyph.descent() + glyph.ascent()) / 2f;
            canvas.drawText(letter, bounds.exactCenterX(), baseline, glyph);
        }

        @Override
        public void setAlpha(int alpha) {
            tile.setAlpha(alpha);
            glyph.setAlpha(alpha);
            border.setAlpha(alpha);
        }

        @Override
        public void setColorFilter(ColorFilter filter) {
            tile.setColorFilter(filter);
            glyph.setColorFilter(filter);
            border.setColorFilter(filter);
        }

        @Override
        public int getOpacity() {
            return PixelFormat.TRANSLUCENT;
        }
    }
}
