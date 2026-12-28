package dev.brovan.app;

import android.content.Context;
import android.content.Intent;
import android.hardware.display.DisplayManager;
import android.os.Bundle;
import android.os.FileObserver;
import android.os.Handler;
import android.os.Looper;
import android.system.ErrnoException;
import android.system.Os;
import android.util.DisplayMetrics;
import android.util.Log;
import android.view.Display;
import android.widget.Toast;

import java.io.File;
import java.io.IOException;

import dev.brovan.BrovanNative;
import dev.brovan.BrovanSurfaceView;
import dev.brovan.GuestWindow;

final class GuestRun implements BrovanNative.Listener, BrovanNative.PlayerListener, BrovanNative.MessageListener {

    private static final String TAG = "Brovan";
    private static final long VIEW_WAIT_MS = 3_000;

    // The guest of this process, which outlives the activities that show it. Main thread only.
    private static GuestRun current;

    private final Context context;
    private final Intent settings;
    private final int slot;
    private final Handler ui = new Handler(Looper.getMainLooper());

    private boolean started;
    private boolean shown;
    private boolean attached;
    private boolean engineNoticed;
    private volatile boolean exited;
    private volatile int exitReason;
    private int startStatus = BrovanNative.STATUS_OK;

    // The spawn handler runs on an emulator thread, so it reads a copy the main thread replaces.
    private volatile Bundle spawnSettings;
    private StoreLaunch.Pending signIn;
    private final boolean client;
    private FileObserver sessionChanges;
    private ClientActivity window;
    private boolean alerting;

    private GuestRun(Context context, Intent settings, int slot) {
        this.context = context;
        this.settings = settings;
        this.slot = slot;
        signIn = StoreLaunch.takeLater(StoreLaunch.detach(settings));
        client = ClientSession.isClient(settings, settings.getStringExtra(PlayerActivity.EXTRA_EXECUTABLE));
        publishSettings();
    }

    void whenSignInSettled(Runnable then) {
        if (signIn == null) {
            then.run();
        } else {
            signIn.whenSettled(then);
        }
    }

    static GuestRun current() {
        return current;
    }

    static GuestRun create(Context context, Intent settings, int slot) {
        current = new GuestRun(context.getApplicationContext(), settings, slot);
        return current;
    }

    /** A spawned guest starts from these, so the view changes them through {@code put}. */
    Intent settings() {
        return settings;
    }

    void put(String key, int value) {
        settings.putExtra(key, value);
        publishSettings();
    }

    void put(String key, boolean value) {
        settings.putExtra(key, value);
        publishSettings();
    }

    void put(String key, float value) {
        settings.putExtra(key, value);
        publishSettings();
    }

    void put(String key, String value) {
        settings.putExtra(key, value);
        publishSettings();
    }

    private void publishSettings() {
        Bundle extras = settings.getExtras();
        spawnSettings = extras != null ? extras : new Bundle();
    }

    boolean started() {
        return started;
    }

    int startStatus() {
        return startStatus;
    }

    /** An exit that reached the run before the view took over its events. */
    boolean exited() {
        return exited;
    }

    int exitReason() {
        return exitReason;
    }

    int init() {
        try {
            Os.setenv("BROVAN_LAUNCHER_SHOWS_END",
                    settings.getBooleanExtra(PlayerActivity.EXTRA_FROM_LIBRARY, false) ? "1" : "0", true);
        } catch (ErrnoException refused) {
            Log.w(TAG, "The library cannot show how the program ends", refused);
        }
        return BrovanNative.init(context.getFilesDir().getAbsolutePath());
    }

    /** The listeners must be set first, so nothing the guest does at startup is missed. */
    int start() {
        started = true;
        BrovanNative.setLogSink(settings.getBooleanExtra(PlayerActivity.EXTRA_DEVELOPER, false));

        String session = settings.getStringExtra(PlayerActivity.EXTRA_SESSION);
        if (session != null && !session.isEmpty()) {
            BrovanNative.joinSession(session, settings.getIntExtra(PlayerActivity.EXTRA_TOKEN, 0),
                    settings.getIntExtra(PlayerActivity.EXTRA_DEPTH, 1));
        }

        ClientSession.noteSetup(context, session, settings.getStringExtra(PlayerActivity.EXTRA_EXECUTABLE));

        BrovanNative.setSpawnHandler((image, arguments, workingDirectory, sessionId, spawnToken, depth) ->
                GuestSpawner.spawn(context, new Intent().putExtras(spawnSettings), image, arguments, workingDirectory,
                        sessionId, spawnToken, depth));

        // A spawned program gets a guest path, not the host directory of the program.
        String guestDirectory = settings.getStringExtra(PlayerActivity.EXTRA_GUEST_DIRECTORY);
        String directory = guestDirectory == null || guestDirectory.isEmpty()
                ? settings.getStringExtra(PlayerActivity.EXTRA_DIRECTORY)
                : guestDirectory;

        String arguments = settings.getStringExtra(PlayerActivity.EXTRA_ARGUMENTS);
        String storeArguments = signIn == null ? null : signIn.arguments();
        if (signIn != null && storeArguments == null) {
            Toast.makeText(context, R.string.store_launch_offline, Toast.LENGTH_LONG).show();
        }
        signIn = null;
        if (storeArguments != null) {
            arguments = arguments == null || arguments.isEmpty() ? storeArguments : arguments + " " + storeArguments;
        }
        String programRoot = settings.getStringExtra(PlayerActivity.EXTRA_PROGRAM_ROOT);
        if (session != null && !session.isEmpty() && programRoot != null && !programRoot.isEmpty()) {
            try {
                if (new Library(context).storeFolderBusy(new File(programRoot))) {
                    startStatus = BrovanNative.STATUS_FAILED;
                    return startStatus;
                }
            } catch (IOException unreadable) {
                startStatus = BrovanNative.STATUS_FAILED;
                return startStatus;
            }
        }
        startStatus = BrovanNative.start(
                settings.getStringExtra(PlayerActivity.EXTRA_EXECUTABLE),
                arguments,
                directory,
                null,
                settings.getStringExtra(PlayerActivity.EXTRA_SETTINGS),
                programRoot,
                settings.getStringExtra(PlayerActivity.EXTRA_PROGRAM_GUEST_PATH));
        return startStatus;
    }

    void startHidden() {
        // The debugger prompt needs the screen, and without a host window per guest window Brovan cannot tell a
        // hidden window from a shown one.
        if (init() != BrovanNative.STATUS_OK
                || settings.getBooleanExtra(PlayerActivity.EXTRA_DEVELOPER, false)
                || !BrovanNative.topLevelsEnabled()) {
            revealAlways();
            return;
        }

        publishDisplay();
        if (client) {
            BrovanNative.keepWindowSizes();
        }
        BrovanNative.setListener(this);
        BrovanNative.setPlayerListener(this);
        BrovanNative.setMessageListener(this);

        if (start() != BrovanNative.STATUS_OK) {
            revealAlways();
        }
    }

    // Android drops an activity start without an error while no Brovan screen is visible, so each wake tries again.
    void woken() {
        if (shown && !attached) {
            show();
        }
    }

    void attach() {
        attached = true;
    }

    boolean attachWindow(ClientActivity view) {
        if (!client || attached || exited) {
            return false;
        }
        window = view;
        attached = true;
        return true;
    }

    void detachWindow() {
        window = null;
        attached = false;
        shown = false;
        if (exited) {
            endUnattached();
        } else if (alerting) {
            show();
        }
    }

    private void show() {
        shown = true;
        boolean framed = client && !alerting;
        try {
            context.startActivity(new Intent(context, framed ? ClientActivity.class : GuestSpawner.activityOf(slot))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | (framed ? Intent.FLAG_ACTIVITY_NO_ANIMATION : 0)));
        } catch (RuntimeException refused) {
            Log.e(TAG, "[spawn] could not show slot " + slot, refused);
        }
    }

    private void reveal() {
        if (!client) {
            if (!shown && !attached) {
                show();
            }
            return;
        }
        if (sessionChanges == null) {
            sessionChanges = ClientSession.watch(context, () -> ui.post(this::reveal));
        }
        if (!ClientSession.showsClient(context)) {
            if (window != null) {
                window.finish();
            } else if (!attached && !alerting) {
                shown = false;
            }
        } else if (!shown && !attached && hasVisibleWindow()) {
            show();
        }
    }

    private static boolean hasVisibleWindow() {
        for (GuestWindow open : BrovanNative.listWindows()) {
            if (open.visible()) {
                return true;
            }
        }
        return false;
    }

    private void revealAlways() {
        alerting |= client;
        if (window != null) {
            window.finish();
        } else if (!attached && (client || !shown)) {
            show();
        }
    }

    // The player is landscape, so the guest gets the long side as its width.
    private void publishDisplay() {
        DisplayManager displays = context.getSystemService(DisplayManager.class);
        Display display = displays == null ? null : displays.getDisplay(Display.DEFAULT_DISPLAY);
        if (display == null) {
            return;
        }

        DisplayMetrics metrics = new DisplayMetrics();
        display.getRealMetrics(metrics);
        int width = Math.max(metrics.widthPixels, metrics.heightPixels);
        int height = Math.min(metrics.widthPixels, metrics.heightPixels);

        int dpi = client ? ClientActivity.dpiFor(metrics) : Settings.DISPLAY_DPIS[settings.getIntExtra(PlayerActivity.EXTRA_DISPLAY_SCALE, 0)];
        if (dpi == BrovanSurfaceView.AUTO_DPI) {
            dpi = BrovanSurfaceView.autoDpi(width, height, metrics.densityDpi);
        }

        BrovanNative.setDisplayMetrics(width, height, dpi);
    }

    @Override
    public void onLog(String line) {
    }

    // The process ends with the guest. A view already asked for gets time to attach and end it, because a view that
    // starts after the kill comes up in a new process with no guest.
    @Override
    public void onExit(int reason) {
        exitReason = reason;
        exited = true;
        ui.post(() -> {
            if (window != null) {
                window.finish();
            } else {
                ui.postDelayed(this::endUnattached, shown ? VIEW_WAIT_MS : 0);
            }
        });
    }

    private void endUnattached() {
        if (attached) {
            return;
        }

        BrovanNative.abandonMessage();
        TaskbarView.withdraw(context);
        android.os.Process.killProcess(android.os.Process.myPid());
    }

    @Override
    public void onConsoleAttached() {
    }

    @Override
    public void onScreenChanged() {
    }

    @Override
    public void onWindowShown() {
        ui.post(this::reveal);
    }

    @Override
    public void onConsoleWritten() {
        ui.post(this::reveal);
    }

    @Override
    public void onEngineFallback() {
    }

    // Main thread only. The notice is shared across activities for this launch.
    boolean takeEngineNotice() {
        if (engineNoticed) {
            return false;
        }
        engineNoticed = true;
        return true;
    }

    @Override
    public void onMessage(BrovanNative.MessageRequest request) {
        ui.post(this::revealAlways);
    }
}
