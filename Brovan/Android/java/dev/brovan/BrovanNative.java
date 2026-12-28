package dev.brovan;

import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.os.Handler;
import android.os.Looper;
import android.view.Surface;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Thin binding over the emulator's exported C ABI. Every method is safe to call from any thread except
 * where noted; the emulator runs the guest on its own threads and never borrows the caller's.
 */
public final class BrovanNative {

    public static final int STATUS_OK = 0;
    public static final int STATUS_NOT_INITIALIZED = -1;
    public static final int STATUS_ALREADY_RUNNING = -2;
    public static final int STATUS_INVALID_ARGUMENT = -3;
    public static final int STATUS_MISSING_WINDOWS_LIBS = -4;
    public static final int STATUS_MISSING_REGISTRY = -5;
    public static final int STATUS_APISETMAP_FAILED = -6;
    public static final int STATUS_BINARY_NOT_FOUND = -7;
    public static final int STATUS_FAILED = -8;

    public static final int BACKEND_UNICORN = 0;
    public static final int BACKEND_KVM = 1;
    public static final int BACKEND_WHP = 2;

    public static final int NETWORK_NONE = 0;
    public static final int NETWORK_LOOPBACK = 1;
    public static final int NETWORK_FULL = 2;

    public static final int POINTER_MOVE = 0;
    public static final int POINTER_DOWN = 1;
    public static final int POINTER_UP = 2;

    public static final int BUTTON_LEFT = 0;
    public static final int BUTTON_MIDDLE = 1;
    public static final int BUTTON_RIGHT = 2;

    public static final int MK_LBUTTON = 0x0001;
    public static final int MK_RBUTTON = 0x0002;
    public static final int MK_SHIFT = 0x0004;
    public static final int MK_CONTROL = 0x0008;
    public static final int MK_MBUTTON = 0x0010;

    public interface Listener {
        void onLog(String line);

        void onExit(int reason);
    }

    // Callbacks may run on any thread.
    public interface PlayerListener {
        void onConsoleAttached();

        void onScreenChanged();

        /** A guest window was shown for the first time. */
        void onWindowShown();

        /** The guest wrote text to its console for the first time. */
        void onConsoleWritten();

        void onEngineFallback();
    }

    public interface MessageListener {
        void onMessage(MessageRequest request);
    }

    public static final int ICON_NONE = 0;
    public static final int ICON_ERROR = 1;
    public static final int ICON_QUESTION = 2;
    public static final int ICON_WARNING = 3;
    public static final int ICON_INFORMATION = 4;

    public static final class MessageRequest {
        public final String caption;
        public final String text;
        public final String[] buttons;
        public final int[] ids;
        public final int defaultIndex;
        /** The answer to Back, or 0 when the box ignores it. */
        public final int escapeId;
        public final int icon;

        private final CountDownLatch done = new CountDownLatch(1);
        private final AtomicBoolean answered = new AtomicBoolean();
        private volatile int result;

        MessageRequest(String caption, String text, String[] buttons, int[] ids, int defaultIndex, int escapeId, int icon) {
            this.caption = caption;
            this.text = text;
            this.buttons = buttons;
            this.ids = ids;
            this.defaultIndex = defaultIndex;
            this.escapeId = escapeId;
            this.icon = icon;
        }

        public void answer(int id) {
            if (answered.compareAndSet(false, true)) {
                result = id;
                done.countDown();
            }
        }

        public boolean isAnswered() {
            return answered.get();
        }
    }

    private static final int PLAYER_CONSOLE_ATTACHED = 1;
    private static final int PLAYER_SCREEN_CHANGED = 2;
    private static final int PLAYER_WINDOW_SHOWN = 3;
    private static final int PLAYER_CONSOLE_WRITTEN = 4;
    private static final int PLAYER_ENGINE_FALLBACK = 5;

    /** Progress of {@link #installWindows}. Reported from a worker thread, not the main thread. */
    /** Called on the main thread. */
    public interface RumbleListener {
        void onRumble(int gamepad, int lowMotor, int highMotor);
    }

    /** The values of HostCursorShape. */
    public static final int CURSOR_ARROW = 0;
    public static final int CURSOR_IBEAM = 1;
    public static final int CURSOR_WAIT = 2;
    public static final int CURSOR_CROSS = 3;
    public static final int CURSOR_UP = 4;
    public static final int CURSOR_SIZE_NWSE = 5;
    public static final int CURSOR_SIZE_NESW = 6;
    public static final int CURSOR_SIZE_WE = 7;
    public static final int CURSOR_SIZE_NS = 8;
    public static final int CURSOR_SIZE_ALL = 9;
    public static final int CURSOR_NO = 10;
    public static final int CURSOR_APP_STARTING = 11;
    public static final int CURSOR_HELP = 12;
    public static final int CURSOR_PEN = 13;
    public static final int CURSOR_HAND = 14;

    public static final class Cursor {
        public final int shape;
        public final Bitmap image;
        public final int hotX;
        public final int hotY;

        Cursor(int shape, Bitmap image, int hotX, int hotY) {
            this.shape = shape;
            this.image = image;
            this.hotX = hotX;
            this.hotY = hotY;
        }
    }

    public interface CursorListener {
        /** @param cursor null while the program hides it. */
        void onCursor(Cursor cursor);
    }

    public interface InstallListener {
        void onInstallProgress(long filesDone, long filesTotal, long bytesDone, long bytesTotal);
    }

    /**
     * The emulator cannot start a process on Android, so the app does. Called from an emulator thread that
     * blocks until the new process joins the session.
     */
    public interface SpawnHandler {
        boolean onSpawn(String image, String arguments, String workingDirectory, String sessionId,
                        int spawnToken, int depth);
    }

    private static final String[] NO_RECORDS = new String[0];

    /** The cell of the default GDI font, which is what the emulator falls back to when text cannot be measured. */
    private static final float TEXT_SIZE_PIXELS = 16f;

    /** Slack around a run so antialiased edges and overhang are not clipped. */
    private static final int TEXT_PADDING = 2;

    private static final int TEXT_MAXIMUM_WIDTH = 4096;
    private static final int TEXT_FIELD_COUNT = 8;

    private static final Object TEXT_LOCK = new Object();
    private static Paint textPaint;
    private static Bitmap textBitmap;
    private static Canvas textCanvas;

    private static volatile Listener listener;
    private static volatile InstallListener installListener;
    private static volatile SpawnHandler spawnHandler;
    private static volatile PlayerListener playerListener;
    private static volatile MessageListener messageListener;
    private static volatile RumbleListener rumbleListener;

    // The guest starts with the arrow and tells only changes.
    private static volatile Cursor cursor = new Cursor(CURSOR_ARROW, null, 0, 0);
    private static CursorListener cursorListener;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static volatile MessageRequest openMessage;
    private static volatile boolean consoleAttached;
    private static volatile boolean windowShown;
    private static volatile boolean consoleWritten;
    private static volatile boolean engineFallback;

    static {
        // .NET's crypto shim dlopens libssl.so, and Android provides none. Loading our bundled pair up front
        // registers them under their sonames so the runtime's own dlopen resolves to these.
        try {
            System.loadLibrary("crypto");
            System.loadLibrary("ssl");
        } catch (UnsatisfiedLinkError ignored) {
            // Left to the runtime to report if it actually needs them.
        }

        System.loadLibrary("Brovan");
        System.loadLibrary("brovan_jni");
    }

    private BrovanNative() {
    }

    public static void setListener(Listener value) {
        listener = value;
    }

    public static void setInstallListener(InstallListener value) {
        installListener = value;
    }

    public static Cursor cursor() {
        return cursor;
    }

    /** Main thread only. */
    public static void setCursorListener(CursorListener value) {
        cursorListener = value;
    }

    public static void setRumbleListener(RumbleListener value) {
        rumbleListener = value;
    }

    public static void setSpawnHandler(SpawnHandler value) {
        spawnHandler = value;
    }

    /** A listener set late is told what the guest already did, as {@link #setMessageListener} does. */
    public static void setPlayerListener(PlayerListener value) {
        playerListener = value;
        if (value == null) {
            return;
        }

        if (consoleAttached) {
            value.onConsoleAttached();
        }
        if (windowShown) {
            value.onWindowShown();
        }
        if (consoleWritten) {
            value.onConsoleWritten();
        }
        if (engineFallback) {
            value.onEngineFallback();
        }
    }

    /** A listener set while a request is open is shown that request, so a recreated activity shows it again. */
    public static void setMessageListener(MessageListener value) {
        messageListener = value;
        MessageRequest open = openMessage;
        if (value != null && open != null && !open.isAnswered()) {
            value.onMessage(open);
        }
    }

    public static void abandonMessage() {
        messageListener = null;
        MessageRequest open = openMessage;
        if (open != null) {
            open.answer(0);
        }
    }

    /** Must be called before {@link #start}. */
    public static void joinSession(String sessionId, int spawnToken, int depth) {
        nativeJoinSession(sessionId, spawnToken, depth);
    }

    /**
     * Must be the first call into the emulator. baseDirectory becomes the root the emulator resolves
     * WindowsLibs, WinReg, apisetmap.bin, VirtualFS, sessions and logs against, so it has to be a writable
     * app-private directory (getFilesDir()).
     */
    public static int init(String baseDirectory) {
        return nativeInit(baseDirectory);
    }

    public static int installWindows(int mediaDescriptor, boolean acceptLicense, int imageIndex) {
        return nativeInstallWindows(mediaDescriptor, acceptLicense ? 1 : 0, imageIndex);
    }

    public static String listInstalled(String baseDirectory) {
        return nativeListInstalled(baseDirectory);
    }

    public static String installedFingerprint(String baseDirectory) {
        return nativeInstalledFingerprint(baseDirectory);
    }

    public static String startFailureText(int status) {
        return nativeStartFailureText(status);
    }

    public static String installFailureText() {
        return nativeInstallFailureText();
    }

    public static String build() {
        return nativeBuild();
    }

    public static String sessionId() {
        return nativeSessionId();
    }

    public static String listRuns(String baseDirectory) {
        return nativeListRuns(baseDirectory);
    }

    /** Blocks on the network: call it off the main thread. */
    public static String storeCall(String request) {
        return nativeStoreCall(request);
    }

    public static int exportReport(String baseDirectory, String session, String zipPath, String deviceFacts) {
        return nativeExportReport(baseDirectory, session, zipPath, deviceFacts);
    }

    /** Downloads only the Visual C++ runtimes, which {@link #installWindows} also does. */
    public static int installRuntimes(boolean acceptLicense) {
        return nativeInstallRuntimes(acceptLicense ? 1 : 0);
    }

    /**
     * Downloads a DXVK release from GitHub and installs its libraries into the emulated System32 and
     * SysWOW64, where they take the place of Direct3D. An empty version takes the newest release.
     */
    public static int installDxvk(String version) {
        return nativeInstallDxvk(version == null ? "" : version);
    }

    /** Call from surfaceCreated / surfaceChanged. */
    public static void setSurface(Surface surface, int densityDpi) {
        nativeSetSurface(surface, densityDpi);
    }

    /** The screen a guest without a surface yet will be shown on. */
    public static void setDisplayMetrics(int width, int height, int densityDpi) {
        nativeSetDisplayMetrics(width, height, densityDpi);
    }

    /** Whether guest windows get host windows of their own; valid only after {@link #init}. */
    public static boolean topLevelsEnabled() {
        return nativeTopLevelsEnabled();
    }

    /** Call before {@link #start}. Without it, the main window of a program fills the screen. */
    public static void keepWindowSizes() {
        nativeKeepWindowSizes();
    }

    /** Call from surfaceDestroyed. */
    public static void clearSurface() {
        nativeClearSurface();
    }

    /**
     * {@code programRoot} is the folder the whole program lives in, or null to mount only the image's folder. With a
     * {@code programGuestPath} the guest sees that folder there, and the image can lie anywhere.
     */
    public static int start(String binaryPath, String guestCommandLine, String workingDirectory,
                            String debuggerCommands, String settingsJson, String programRoot, String programGuestPath) {
        return nativeStart(binaryPath, guestCommandLine, workingDirectory, debuggerCommands, settingsJson,
                programRoot, programGuestPath);
    }

    /** Routes the emulator's own trace into logcat. Must be called before {@link #start}. */
    public static void setLogSink(boolean enabled) {
        nativeSetLogSink(enabled ? 1 : 0);
    }

    /** Feeds one line to the emulator's debugger prompt. Verbose mode only. */
    public static void sendCommand(String command) {
        nativeSendCommand(command);
    }

    public static boolean isRunning() {
        return nativeIsRunning() != 0;
    }

    /** Posts WM_CLOSE to the guest. Calling it a second time terminates the process. */
    public static void requestClose() {
        nativeRequestClose();
    }

    /**
     * Terminates every guest thread and unwinds the emulator through its normal shutdown, which saves the
     * JIT cache. For a guest that ignored {@link #requestClose}; {@link Listener#onExit} reports completion.
     */
    public static void stop() {
        nativeStop();
    }

    public static void injectPointer(int action, int button, int x, int y, int buttons) {
        nativeInjectPointer(action, button, x, y, buttons);
    }

    /** Reports how far the pointing device moved, which a guest reading raw input uses instead of the cursor. */
    public static void injectMouseTravel(int deltaX, int deltaY) {
        if (deltaX != 0 || deltaY != 0) {
            nativeInjectMouseTravel(deltaX, deltaY);
        }
    }

    public static void injectScroll(int delta, int x, int y, int buttons) {
        nativeInjectScroll(delta, x, y, buttons);
    }

    public static void injectKey(boolean down, int virtualKey, int scanCode) {
        nativeInjectKey(down ? 1 : 0, virtualKey, scanCode);
    }

    public static void injectFocus(boolean focused) {
        nativeInjectFocus(focused ? 1 : 0);
    }

    public static void gamepadConnect(int gamepad) {
        nativeGamepadConnect(gamepad);
    }

    public static void gamepadDisconnect(int gamepad) {
        nativeGamepadDisconnect(gamepad);
    }

    public static void gamepadState(int gamepad, int buttons, int leftTrigger, int rightTrigger, int leftX, int leftY,
                                    int rightX, int rightY) {
        nativeGamepadState(gamepad, buttons, leftTrigger, rightTrigger, leftX, leftY, rightX, rightY);
    }

    // A zero VK asks the emulator to map the character.
    public static void terminalKey(boolean down, int virtualKey, int character, int controlKeyState) {
        nativeTerminalKey(down ? 1 : 0, virtualKey, character, controlKeyState);
    }

    public static void terminalResize(int columns, int rows) {
        nativeTerminalResize(columns, rows);
    }

    // UI thread only. Returns ints written, -size needed, or 0 if busy.
    public static int terminalSnapshot(int[] buffer, int scrollBack) {
        return nativeTerminalSnapshot(buffer, scrollBack);
    }

    // summary is FPS, mean frame time in ms and the slow-frame gap. Gaps are in microseconds, oldest first.
    public static int frameRead(float[] summary, int[] gaps) {
        return nativeFrameRead(summary, gaps);
    }

    /** Marks the guest window dirty so it repaints. */
    public static void requestRepaint() {
        nativeRequestRepaint();
    }

    /** One top-level guest window per element. */
    public static List<GuestWindow> listWindows() {
        List<GuestWindow> windows = new ArrayList<>();
        String raw = nativeListWindows();
        if (raw == null || raw.isEmpty()) {
            return windows;
        }

        for (String line : raw.split("\n")) {
            if (line.isEmpty()) {
                continue;
            }

            String[] parts = line.split("\\|", 5);
            if (parts.length < 5) {
                continue;
            }

            try {
                windows.add(new GuestWindow(
                        Long.parseUnsignedLong(parts[0]),
                        Integer.parseInt(parts[1]),
                        Integer.parseInt(parts[2]),
                        "1".equals(parts[3]),
                        parts[4]));
            } catch (NumberFormatException ignored) {
                // A torn snapshot is not worth failing the whole list for.
            }
        }

        return windows;
    }

    /** Chooses which guest window is presented on the Surface. */
    public static void selectWindow(long hwnd) {
        nativeSelectWindow(hwnd);
    }

    public static String getWindowTitle() {
        return nativeGetWindowTitle();
    }

    public static void debugPause() {
        nativeDebugPause();
    }

    public static String[] debugQuery(String request) {
        String raw = nativeDebugQuery(request);
        if (raw == null || raw.isEmpty()) {
            return NO_RECORDS;
        }

        return raw.split("\n");
    }

    @SuppressWarnings("unused")
    private static void onNativeLog(String line) {
        Listener current = listener;
        if (current != null) {
            current.onLog(line);
        }
    }

    @SuppressWarnings("unused")
    private static void onNativeExit(int reason) {
        Listener current = listener;
        if (current != null) {
            current.onExit(reason);
        }
    }

    @SuppressWarnings("unused")
    private static boolean onNativeSpawn(String image, String arguments, String workingDirectory,
                                         String sessionId, int spawnToken, int depth) {
        SpawnHandler current = spawnHandler;
        return current != null && current.onSpawn(image, arguments, workingDirectory, sessionId, spawnToken, depth);
    }

    @SuppressWarnings("unused")
    private static int onNativeMessageBox(String caption, String text, String buttons, int[] ids, int defaultIndex,
                                          int escapeId, int icon) {
        MessageListener current = messageListener;
        if (current == null) {
            return 0;
        }

        MessageRequest request = new MessageRequest(caption, text, buttons.split("\n", -1), ids, defaultIndex, escapeId, icon);
        openMessage = request;
        try {
            current = messageListener;
            if (current == null) {
                return 0;
            }

            current.onMessage(request);
            request.done.await();
            return request.result;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return 0;
        } finally {
            openMessage = null;
        }
    }

    /** Called on a guest thread, which must not wait for a vibrator. */
    @SuppressWarnings("unused")
    private static void onNativeRumble(int gamepad, int lowMotor, int highMotor) {
        MAIN.post(() -> {
            RumbleListener current = rumbleListener;
            if (current != null) {
                current.onRumble(gamepad, lowMotor, highMotor);
            }
        });
    }

    @SuppressWarnings("unused")
    private static void onNativeCursor(int shape, int[] pixels, int width, int height, int hotX, int hotY) {
        Bitmap image = pixels == null ? null : Bitmap.createBitmap(pixels, width, height, Bitmap.Config.ARGB_8888);
        cursor = shape < 0 ? null : new Cursor(shape, image, hotX, hotY);
        MAIN.post(() -> {
            if (cursorListener != null) {
                cursorListener.onCursor(cursor);
            }
        });
    }

    @SuppressWarnings("unused")
    private static void onNativePlayer(int event) {
        switch (event) {
            case PLAYER_CONSOLE_ATTACHED:
                consoleAttached = true;
                break;
            case PLAYER_WINDOW_SHOWN:
                windowShown = true;
                break;
            case PLAYER_CONSOLE_WRITTEN:
                consoleWritten = true;
                break;
            case PLAYER_ENGINE_FALLBACK:
                engineFallback = true;
                break;
            default:
                break;
        }

        PlayerListener current = playerListener;
        if (current == null) {
            return;
        }

        switch (event) {
            case PLAYER_CONSOLE_ATTACHED:
                current.onConsoleAttached();
                break;
            case PLAYER_SCREEN_CHANGED:
                current.onScreenChanged();
                break;
            case PLAYER_WINDOW_SHOWN:
                current.onWindowShown();
                break;
            case PLAYER_CONSOLE_WRITTEN:
                current.onConsoleWritten();
                break;
            case PLAYER_ENGINE_FALLBACK:
                current.onEngineFallback();
                break;
            default:
                break;
        }
    }

    @SuppressWarnings("unused")
    private static void onNativeInstallProgress(long filesDone, long filesTotal, long bytesDone, long bytesTotal) {
        InstallListener current = installListener;
        if (current != null) {
            current.onInstallProgress(filesDone, filesTotal, bytesDone, bytesTotal);
        }
    }

    /**
     * Font metrics and the size of the bitmap {@link #onNativeRasterizeText} would produce, as
     * width, height, ascent, descent, leading, average width, maximum width, padding. A null text asks for
     * the font metrics alone. Called from emulator threads.
     */
    @SuppressWarnings("unused")
    private static int[] onNativeTextMetrics(String text) {
        int[] fields = new int[TEXT_FIELD_COUNT];

        synchronized (TEXT_LOCK) {
            Paint paint = textPaint();
            Paint.FontMetricsInt metrics = paint.getFontMetricsInt();
            int ascent = -metrics.ascent;

            if (text != null && !text.isEmpty()) {
                fields[0] = advanceOf(paint, text) + (TEXT_PADDING * 2);
                fields[1] = ascent + metrics.descent + (TEXT_PADDING * 2);
            }

            fields[2] = ascent;
            fields[3] = metrics.descent;
            fields[4] = metrics.leading;
            fields[5] = Math.max(1, Math.round(paint.measureText("x")));
            fields[6] = Math.max(1, Math.round(paint.measureText("W")));
            fields[7] = TEXT_PADDING;
        }

        return fields;
    }

    /**
     * Draws the run into a reused ALPHA_8 bitmap, its left edge and baseline placed the way
     * {@link #onNativeTextMetrics} describes.
     */
    @SuppressWarnings("unused")
    private static Bitmap onNativeRasterizeText(String text) {
        if (text == null || text.isEmpty()) {
            return null;
        }

        synchronized (TEXT_LOCK) {
            Paint paint = textPaint();
            Paint.FontMetricsInt metrics = paint.getFontMetricsInt();
            int ascent = -metrics.ascent;
            int width = advanceOf(paint, text) + (TEXT_PADDING * 2);
            int height = ascent + metrics.descent + (TEXT_PADDING * 2);

            if (width <= 0 || height <= 0) {
                return null;
            }

            if (textBitmap == null || textBitmap.getWidth() < width || textBitmap.getHeight() < height) {
                textBitmap = Bitmap.createBitmap(Math.max(width, textBitmap == null ? 0 : textBitmap.getWidth()),
                                                 Math.max(height, textBitmap == null ? 0 : textBitmap.getHeight()),
                                                 Bitmap.Config.ALPHA_8);
                textCanvas = new Canvas(textBitmap);
            }

            textBitmap.eraseColor(Color.TRANSPARENT);
            textCanvas.drawText(text, TEXT_PADDING, TEXT_PADDING + ascent, paint);
            return textBitmap;
        }
    }

    private static int advanceOf(Paint paint, String text) {
        return Math.min((int) Math.ceil(paint.measureText(text)), TEXT_MAXIMUM_WIDTH);
    }

    private static Paint textPaint() {
        if (textPaint == null) {
            textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
            textPaint.setTypeface(Typeface.DEFAULT);
            textPaint.setTextSize(TEXT_SIZE_PIXELS);
            textPaint.setColor(Color.BLACK);
        }

        return textPaint;
    }

    private static native int nativeInit(String baseDirectory);

    private static native void nativeGamepadConnect(int gamepad);

    private static native void nativeGamepadDisconnect(int gamepad);

    private static native void nativeGamepadState(int gamepad, int buttons, int leftTrigger, int rightTrigger, int leftX,
                                                  int leftY, int rightX, int rightY);

    private static native int nativeInstallWindows(int mediaDescriptor, int acceptLicense, int imageIndex);

    private static native int nativeInstallRuntimes(int acceptLicense);
    private static native String nativeListInstalled(String baseDirectory);
    private static native String nativeInstalledFingerprint(String baseDirectory);

    private static native int nativeInstallDxvk(String version);

    private static native void nativeSetSurface(Surface surface, int densityDpi);

    private static native void nativeClearSurface();

    private static native void nativeSetDisplayMetrics(int width, int height, int densityDpi);

    private static native boolean nativeTopLevelsEnabled();

    private static native void nativeKeepWindowSizes();

    private static native int nativeStart(String binaryPath, String guestCommandLine, String workingDirectory,
                                          String debuggerCommands, String settingsJson, String programRoot,
                                          String programGuestPath);

    private static native void nativeJoinSession(String sessionId, int spawnToken, int depth);

    private static native void nativeSetLogSink(int enabled);

    private static native void nativeSendCommand(String command);

    private static native int nativeIsRunning();

    private static native void nativeRequestClose();

    private static native void nativeStop();

    private static native void nativeInjectPointer(int action, int button, int x, int y, int buttons);

    private static native void nativeInjectMouseTravel(int deltaX, int deltaY);

    private static native void nativeInjectScroll(int delta, int x, int y, int buttons);

    private static native void nativeInjectKey(int down, int virtualKey, int scanCode);

    private static native void nativeInjectFocus(int focused);

    private static native void nativeTerminalKey(int down, int virtualKey, int character, int controlKeyState);

    private static native void nativeTerminalResize(int columns, int rows);

    private static native int nativeTerminalSnapshot(int[] buffer, int scrollBack);

    private static native int nativeFrameRead(float[] summary, int[] gaps);

    private static native void nativeRequestRepaint();

    private static native String nativeListWindows();

    private static native void nativeSelectWindow(long hwnd);

    private static native String nativeGetWindowTitle();

    private static native void nativeDebugPause();

    private static native String nativeDebugQuery(String request);

    private static native String nativeSessionId();

    private static native String nativeStartFailureText(int status);
    private static native String nativeInstallFailureText();

    private static native String nativeBuild();

    private static native String nativeListRuns(String baseDirectory);
    private static native String nativeStoreCall(String request);

    private static native int nativeExportReport(String baseDirectory, String session, String zipPath, String deviceFacts);
}
