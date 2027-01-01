package dev.brovan.app;

import android.content.Context;
import android.content.SharedPreferences;

import dev.brovan.BrovanSurfaceView;
import dev.brovan.input.ControlOverlay;

/** User-visible run options. */
final class Settings {

    static final int NETWORK_MODE_COUNT = 3;
    /** Must match the backend.x87 values the emulator accepts. */
    static final String[] X87_MODES = {"automatic", "reduced", "full"};
    static final int NETWORK_LOOPBACK = 1;
    static final int NETWORK_FULL = 2;

    static final String[] UPSCALERS = {"auto", "edge", "bilinear", "fsr"};
    static final float[] RENDER_SCALES = {1f, 0.85f, 0.75f, 0.6f, 0.5f};

    // The emulator ignores a DPI above 480.
    private static final int MAX_DPI = 480;

    static final int[] DISPLAY_DPIS = displayDpis();

    /** Must match the platform.low-memory values the emulator accepts. */
    static final String[] LOW_MEMORY_LEVELS = {"off", "minimal", "medium", "high", "aggressive"};

    // Only program overrides may select the unprotected engine.
    static final int ENGINE_FAST = 0;
    static final int ENGINE_FAST_UNPROTECTED = 1;
    static final int ENGINE_COMPATIBLE = 2;
    static final int ENGINE_COUNT = 3;

    // Ordered to match R.array.engine_defaults.
    static final int[] DEFAULT_ENGINES = {ENGINE_FAST, ENGINE_COMPATIBLE};

    /** One choice per processor, from one core up. */
    static final int CORE_CHOICES = Runtime.getRuntime().availableProcessors();

    private static final String FILE = "brovan";
    private static final String KEY_NETWORK = "network";
    private static final String KEY_X87 = "x87";
    private static final String KEY_DEVELOPER = "developer";
    private static final String KEY_CONTROLS = "controls";
    private static final String KEY_JIT_CACHE = "jit_cache";
    private static final String KEY_PIPELINE_CACHE = "pipeline_cache";
    private static final String KEY_BACKGROUND_COMPILE = "background_compile";
    private static final String KEY_RELAX_VULKAN = "relax_vulkan";
    private static final String KEY_LOW_MEMORY = "low_memory";
    private static final String KEY_CORES = "cores";
    private static final String KEY_ENGINE = "engine";
    private static final String KEY_RENDER_SCALE = "render_scale";
    private static final String KEY_DISPLAY_SCALE = "display_scale";
    private static final String KEY_SUSTAINED = "sustained";
    private static final String KEY_SHOW_FPS = "show_fps";
    private static final String KEY_COMPANION = "companion";
    private static final String KEY_RUMBLE = "rumble";
    private static final String KEY_SETUP_DISMISSED = "setup_dismissed";
    private static final String KEY_CONTROL_LAYOUT = "control_layout";
    private static final String KEY_POINTER = "pointer";
    private static final String KEY_DXVK_VERSION = "dxvk_version";
    private static final String KEY_POINTER_SPEED = "pointer_speed";
    private static final String KEY_LIBRARY_STYLE = "library_style";
    private static final String KEY_MENU_TIPS_LEFT = "menu_tips_left";
    private static final String KEY_MODE = "launcher_mode";

    static final int MODE_UNSET = -1;
    static final int MODE_POWER = 0;
    static final int MODE_GAMING = 1;
    private static final int MENU_TIPS = 3;

    private final SharedPreferences preferences;

    Settings(Context context) {
        preferences = context.getSharedPreferences(FILE, Context.MODE_PRIVATE);
    }

    int network() {
        return preferences.getInt(KEY_NETWORK, gamingMode() ? NETWORK_FULL : NETWORK_LOOPBACK);
    }

    void setNetwork(int value) {
        preferences.edit().putInt(KEY_NETWORK, value).apply();
    }

    int x87() {
        return clampIndex(preferences.getInt(KEY_X87, 0), X87_MODES.length);
    }

    void setX87(int value) {
        preferences.edit().putInt(KEY_X87, clampIndex(value, X87_MODES.length)).apply();
    }

    boolean developerMode() {
        return preferences.getBoolean(KEY_DEVELOPER, false);
    }

    void setDeveloperMode(boolean value) {
        preferences.edit().putBoolean(KEY_DEVELOPER, value).apply();
    }

    int controlScheme() {
        int unset = gamingMode() ? ControlOverlay.Scheme.GAMEPAD.ordinal() : ControlOverlay.Scheme.NONE.ordinal();
        return preferences.getInt(KEY_CONTROLS, unset);
    }

    void setControlScheme(int value) {
        preferences.edit().putInt(KEY_CONTROLS, value).apply();
    }



    boolean relaxVulkan() {
        return preferences.getBoolean(KEY_RELAX_VULKAN, false);
    }

    void setRelaxVulkan(boolean value) {
        preferences.edit().putBoolean(KEY_RELAX_VULKAN, value).apply();
    }

    boolean jitCache() {
        return preferences.getBoolean(KEY_JIT_CACHE, true);
    }

    void setJitCache(boolean value) {
        preferences.edit().putBoolean(KEY_JIT_CACHE, value).apply();
    }

    boolean pipelineCache() {
        return preferences.getBoolean(KEY_PIPELINE_CACHE, true);
    }

    void setPipelineCache(boolean value) {
        preferences.edit().putBoolean(KEY_PIPELINE_CACHE, value).apply();
    }

    boolean backgroundCompile() {
        return preferences.getBoolean(KEY_BACKGROUND_COMPILE, true);
    }

    void setBackgroundCompile(boolean value) {
        preferences.edit().putBoolean(KEY_BACKGROUND_COMPILE, value).apply();
    }

    /** Index into LOW_MEMORY_LEVELS. */
    int lowMemory() {
        try {
            return clampIndex(preferences.getInt(KEY_LOW_MEMORY, 0), LOW_MEMORY_LEVELS.length);
        } catch (ClassCastException storedAsSwitch) {
            // Older builds stored this key as a boolean, with true meaning the strongest level.
            int level = preferences.getBoolean(KEY_LOW_MEMORY, false) ? LOW_MEMORY_LEVELS.length - 1 : 0;
            setLowMemory(level);
            return level;
        }
    }

    void setLowMemory(int value) {
        preferences.edit().putInt(KEY_LOW_MEMORY, clampIndex(value, LOW_MEMORY_LEVELS.length)).apply();
    }

    String lowMemoryLevel() {
        return LOW_MEMORY_LEVELS[lowMemory()];
    }

    /** Index into the core choices, one less than the core count. */
    int cores() {
        return clampIndex(preferences.getInt(KEY_CORES, 0), CORE_CHOICES);
    }

    void setCores(int value) {
        preferences.edit().putInt(KEY_CORES, clampIndex(value, CORE_CHOICES)).apply();
    }

    int engine() {
        int value = preferences.getInt(KEY_ENGINE, ENGINE_FAST);
        return value == ENGINE_COMPATIBLE ? ENGINE_COMPATIBLE : ENGINE_FAST;
    }

    void setEngine(int value) {
        preferences.edit().putInt(KEY_ENGINE, value == ENGINE_FAST ? ENGINE_FAST : ENGINE_COMPATIBLE).apply();
    }

    static String[] coreLabels() {
        String[] labels = new String[CORE_CHOICES];
        for (int i = 0; i < labels.length; i++) {
            labels[i] = Integer.toString(i + 1);
        }
        return labels;
    }

    /** Index into RENDER_SCALES. */
    int renderScale() {
        return clampIndex(preferences.getInt(KEY_RENDER_SCALE, 0), RENDER_SCALES.length);
    }

    void setRenderScale(int value) {
        preferences.edit().putInt(KEY_RENDER_SCALE, clampIndex(value, RENDER_SCALES.length)).apply();
    }

    float renderScaleValue() {
        return RENDER_SCALES[renderScale()];
    }

    /** Index into DISPLAY_DPIS. */
    int displayScale() {
        return clampIndex(preferences.getInt(KEY_DISPLAY_SCALE, 0), DISPLAY_DPIS.length);
    }

    void setDisplayScale(int value) {
        preferences.edit().putInt(KEY_DISPLAY_SCALE, clampIndex(value, DISPLAY_DPIS.length)).apply();
    }

    static int displayScaleOf(int dpi) {
        int index = (dpi - BrovanSurfaceView.BASE_DPI) / BrovanSurfaceView.DPI_STEP + 1;
        return Math.max(1, Math.min(index, DISPLAY_DPIS.length - 1));
    }

    static String formatDpi(Context context, int dpi) {
        return context.getString(R.string.display_scale_value, dpi * 100 / BrovanSurfaceView.BASE_DPI);
    }

    static String[] displayScaleLabels(Context context) {
        String[] labels = new String[DISPLAY_DPIS.length];
        labels[0] = context.getString(R.string.display_scale_auto);
        for (int i = 1; i < labels.length; i++) {
            labels[i] = formatDpi(context, DISPLAY_DPIS[i]);
        }
        return labels;
    }

    private static int[] displayDpis() {
        int steps = (MAX_DPI - BrovanSurfaceView.BASE_DPI) / BrovanSurfaceView.DPI_STEP + 1;
        int[] dpis = new int[steps + 1];
        dpis[0] = BrovanSurfaceView.AUTO_DPI;
        for (int i = 0; i < steps; i++) {
            dpis[i + 1] = BrovanSurfaceView.BASE_DPI + i * BrovanSurfaceView.DPI_STEP;
        }
        return dpis;
    }

    private static int clampIndex(int value, int count) {
        return value < 0 || value >= count ? 0 : value;
    }

    int upscaler() {
        return clampIndex(preferences.getInt("upscaler", 0), UPSCALERS.length);
    }

    void setUpscaler(int value) {
        preferences.edit().putInt("upscaler", clampIndex(value, UPSCALERS.length)).apply();
    }

    /** Trades peak clocks for a rate the device can hold once it is warm. */
    boolean sustainedPerformance() {
        return preferences.getBoolean(KEY_SUSTAINED, false);
    }

    void setSustainedPerformance(boolean value) {
        preferences.edit().putBoolean(KEY_SUSTAINED, value).apply();
    }

    boolean companion() {
        return preferences.getBoolean(KEY_COMPANION, true);
    }

    void setCompanion(boolean value) {
        preferences.edit().putBoolean(KEY_COMPANION, value).apply();
    }

    boolean showFps() {
        return preferences.getBoolean(KEY_SHOW_FPS, false);
    }

    void setShowFps(boolean value) {
        preferences.edit().putBoolean(KEY_SHOW_FPS, value).apply();
    }

    boolean rumble() {
        return preferences.getBoolean(KEY_RUMBLE, true);
    }

    void setRumble(boolean value) {
        preferences.edit().putBoolean(KEY_RUMBLE, value).apply();
    }

    /** The custom control arrangement, as written by the editor. Empty until the user saves one. */
    String controlLayout() {
        return preferences.getString(KEY_CONTROL_LAYOUT, "");
    }

    void setControlLayout(String json) {
        preferences.edit().putString(KEY_CONTROL_LAYOUT, json).apply();
    }

    int pointerMode() {
        return preferences.getInt(KEY_POINTER, 0);
    }

    void setPointerMode(int value) {
        preferences.edit().putInt(KEY_POINTER, value).apply();
    }

    /** Scales how far the pointer travels for a finger movement, across every touch mode. */
    float pointerSpeed() {
        return preferences.getFloat(KEY_POINTER_SPEED, 1f);
    }

    void setPointerSpeed(float value) {
        preferences.edit().putFloat(KEY_POINTER_SPEED, value).apply();
    }

    int menuTipsLeft() {
        return preferences.getInt(KEY_MENU_TIPS_LEFT, MENU_TIPS);
    }

    void setMenuTipsLeft(int value) {
        preferences.edit().putInt(KEY_MENU_TIPS_LEFT, value).apply();
    }

    int libraryStyle() {
        return preferences.getInt(KEY_LIBRARY_STYLE, ProgramAdapter.Style.LIST.saved());
    }

    void setLibraryStyle(int value) {
        preferences.edit().putInt(KEY_LIBRARY_STYLE, value).apply();
    }

    Palette palette() {
        return Palette.load(preferences);
    }

    void setPalette(Palette palette) {
        palette.save(preferences);
    }

    void clearPalette() {
        Palette.clear(preferences);
    }

    /** The DXVK release tag to download, or {@link Dxvk#LATEST} for whichever is newest at that moment. */
    String dxvkVersion() {
        return preferences.getString(KEY_DXVK_VERSION, Dxvk.LATEST);
    }

    void setDxvkVersion(String value) {
        preferences.edit().putString(KEY_DXVK_VERSION, value).apply();
    }

    /** Keeps the get-started screen from taking over the launcher once the user has chosen to leave it. */
    boolean setupDismissed() {
        return preferences.getBoolean(KEY_SETUP_DISMISSED, false);
    }

    void setSetupDismissed(boolean value) {
        preferences.edit().putBoolean(KEY_SETUP_DISMISSED, value).apply();
    }

    int mode() {
        int value = preferences.getInt(KEY_MODE, MODE_UNSET);
        return value == MODE_POWER || value == MODE_GAMING ? value : MODE_UNSET;
    }

    boolean gamingMode() {
        return mode() == MODE_GAMING;
    }

    void setMode(int value) {
        preferences.edit().putInt(KEY_MODE, value == MODE_GAMING ? MODE_GAMING : MODE_POWER).apply();
    }
}
