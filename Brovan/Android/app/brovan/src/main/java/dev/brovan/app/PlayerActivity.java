package dev.brovan.app;

import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Rect;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.Vibrator;
import android.os.VibratorManager;
import android.os.Build;
import android.util.DisplayMetrics;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.LayoutInflater;
import android.view.MotionEvent;
import android.text.Spannable;
import android.text.SpannableString;
import android.text.SpannableStringBuilder;
import android.text.style.ForegroundColorSpan;
import android.view.View;

import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.activity.OnBackPressedCallback;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.ColorUtils;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;
import androidx.lifecycle.Lifecycle;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.sidesheet.SideSheetDialog;
import com.google.android.material.slider.Slider;

import java.io.File;
import java.io.IOException;
import android.util.Log;
import android.widget.Toast;
import java.util.ArrayDeque;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import dev.brovan.BrovanNative;
import dev.brovan.BrovanSurfaceView;

import dev.brovan.GuestWindow;
import dev.brovan.TerminalKeysView;
import dev.brovan.TerminalView;
import dev.brovan.input.ControlLayout;
import dev.brovan.input.ControlOverlay;
import dev.brovan.input.CursorView;
import dev.brovan.input.GamepadInput;
import dev.brovan.input.PadEmitter;
import dev.brovan.input.PointerState;

/**
 * Runs one program full screen. It lives in its own process, so quitting reclaims everything the emulator
 * allocated and the next launch starts from a clean state.
 */
public class PlayerActivity extends AppCompatActivity
        implements BrovanNative.Listener, BrovanNative.PlayerListener, BrovanNative.MessageListener, DebuggerView.Listener {

    static final String EXTRA_DIRECTORY = "directory";
    static final String EXTRA_EXECUTABLE = "executable";
    private static final String EXTRA_NAME = "name";
    static final String EXTRA_DEVELOPER = "developer";
    private static final String EXTRA_CONTROLS = "controls";
    private static final String EXTRA_SUSTAINED = "sustained";
    private static final String EXTRA_SHOW_FPS = "show_fps";
    private static final String EXTRA_LAYOUT = "layout";
    private static final String EXTRA_POINTER = "pointer";
    static final String EXTRA_ARGUMENTS = "arguments";
    static final String EXTRA_SETTINGS = "settings_json";
    private static final String EXTRA_POINTER_SPEED = "pointer_speed";
    static final String EXTRA_DISPLAY_SCALE = "display_scale";
    static final String EXTRA_GUEST_DIRECTORY = "guest_directory";
    static final String EXTRA_SESSION = "session";
    static final String EXTRA_PROGRAM_ROOT = "program_root";
    static final String EXTRA_PROGRAM_GUEST_PATH = "program_guest_path";
    static final String EXTRA_CLIENT_FOLDER = "client_folder";
    static final String EXTRA_CLIENT_GAMES = "client_games";
    static final String EXTRA_RESERVATION = "store_reservation";
    static final String EXTRA_TOKEN = "token";
    static final String EXTRA_DEPTH = "depth";
    static final String EXTRA_FROM_LIBRARY = "from_library";

    private static final int MAX_LINES = 1200;
    private static final int TRIM_CHUNK = 200;
    private static final long FLUSH_DELAY_MS = 80;
    private static final long CLOSE_GRACE_MS = 5_000;
    private static final long STOP_TIMEOUT_MS = 10_000;
    private static final long HAND_OVER_WAIT_MS = 1500;

    private static final int VK_ESCAPE = 0x1B;
    private static final int ESCAPE_SCAN_CODE = 1;
    private static final long KEY_HOLD_MS = 70;
    private static final long MENU_TIP_DELAY_MS = 1500;
    private static final long MENU_TIP_SHOW_MS = 5000;
    private static final long ENGINE_NOTICE_MS = 5000;
    private static final long ENGINE_NOTICE_SLIDE_MS = 200;
    private static final float MENU_FRACTION = 0.45f;
    private static final float MENU_LIMIT = 0.92f;
    private static final int MENU_MIN_DP = 320;
    private static final int MENU_MAX_DP = 520;
    private static final int TOUCHED_PLACE_DP = 32;

    private final ArrayDeque<CharSequence> lines = new ArrayDeque<>();
    private final ArrayDeque<CharSequence> pending = new ArrayDeque<>();
    private final Handler ui = new Handler(Looper.getMainLooper());

    private BrovanSurfaceView surface;
    private CursorView cursor;
    private AlertDialog messageDialog;
    private TerminalView terminal;
    private View terminalPanel;
    private TextView terminalStatus;
    private boolean consoleAttached;
    private boolean consoleShown;
    private boolean windowCreated;
    private boolean viewChosen;
    private boolean programEnded;
    private boolean keyboardPending;
    private TextView menuTip;
    private FpsBadgeView fpsBadge;
    private TextView engineNotice;
    private final Runnable engineNoticeTimeout = this::hideEngineNotice;
    private View closing;
    private int surfaceSoftInputMode;
    private final Rect visibleFrame = new Rect();
    private final int[] panelOrigin = new int[2];
    private SideSheetDialog menu;
    private ControlOverlay controls;
    private ControlEditor controlEditor;
    private GamepadInput gamepads;
    private boolean rumbleOnPhone;
    private TaskbarView taskbar;
    private GuestRun run;
    private GuestSpawner.Wake wake;
    private Settings settings;
    private ProgramSettings program;
    private Library library;
    private String programId;
    private String runToken;
    private final AtomicBoolean runFinished = new AtomicBoolean();
    private DebuggerView debugger;
    private TextView status;
    private TextView log;
    private ScrollView logScroll;
    private boolean developerMode;
    private boolean quitting;
    private boolean flushScheduled;
    private boolean logStale;
    private int logColorError;
    private int logColorOk;
    private int logColorWarn;
    private int logColorTrace;
    private int logColorInfo;
    private int logColorSpecial;
    private int logColorCommand;
    private int logColorText;

    static Intent intentFor(Context context, Program program, Settings settings) throws IOException {
        Library library = new Library(context);
        Program current = program.store().isEmpty() ? library.find(program.id()) : program;
        if (current.installed() && (!current.hasLaunchTarget() || !current.executable().isFile())) {
            throw new IOException("The installed program has no available launch shortcut.");
        }
        if (current.linked() && !current.executable().isFile()) {
            throw new IOException(context.getString(R.string.library_linked_missing));
        }
        ProgramSettings own = new ProgramSettings(library, current, settings);
        return new Intent(context, PlayerActivity.class)
                .putExtra(ProgramSettings.EXTRA_PROFILE_ID, current.id())
                .putExtra(EXTRA_DIRECTORY, current.directory().getAbsolutePath())
                .putExtra(EXTRA_EXECUTABLE, current.executable().getAbsolutePath())
                .putExtra(EXTRA_NAME, current.name())
                .putExtra(EXTRA_ARGUMENTS, current.storeArguments().isEmpty() ? current.arguments()
                        : (current.storeArguments() + " " + current.arguments()).trim())
                .putExtra(EXTRA_GUEST_DIRECTORY, current.startDirectory())
                .putExtra(EXTRA_PROGRAM_ROOT, current.store().isEmpty() ? null : current.directory().getAbsolutePath())
                .putExtra(EXTRA_SETTINGS, own.emulatorSettings())
                .putExtra(EXTRA_DEVELOPER, own.developerMode())
                .putExtra(EXTRA_CONTROLS, own.controlScheme())
                .putExtra(EXTRA_SUSTAINED, own.sustainedPerformance())
                .putExtra(EXTRA_SHOW_FPS, own.showFps())
                .putExtra(EXTRA_LAYOUT, own.controlLayout())
                .putExtra(EXTRA_POINTER, own.pointerMode())
                .putExtra(EXTRA_POINTER_SPEED, own.pointerSpeed())
                .putExtra(EXTRA_DISPLAY_SCALE, own.displayScale());
    }

    static Intent spawnIntent(Context context, Class<?> target, Intent parent, File directory, File image,
                              String arguments, String guestDirectory, String sessionId, int spawnToken,
                              int depth) {
        return new Intent(context, target)
                .putExtras(parent)
                .putExtra(EXTRA_DIRECTORY, directory.getAbsolutePath())
                .putExtra(EXTRA_EXECUTABLE, image.getAbsolutePath())
                .putExtra(EXTRA_NAME, image.getName())
                .putExtra(EXTRA_ARGUMENTS, arguments)
                .putExtra(EXTRA_GUEST_DIRECTORY, guestDirectory)
                .putExtra(EXTRA_SESSION, sessionId)
                .putExtra(EXTRA_TOKEN, spawnToken)
                .putExtra(EXTRA_DEPTH, depth);
    }

    private void goFullscreen() {
        Window window = getWindow();
        window.setStatusBarColor(Color.BLACK);
        window.setNavigationBarColor(Color.BLACK);

        WindowInsetsControllerCompat bars = WindowCompat.getInsetsController(window, window.getDecorView());
        bars.hide(WindowInsetsCompat.Type.systemBars());
        bars.setSystemBarsBehavior(WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);

        if (hasFocus) {
            goFullscreen();
            showPendingKeyboard();
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        Palette palette = new Settings(this).palette();
        Theming.install(this, palette);

        super.onCreate(savedInstanceState);

        run = GuestRun.current();
        if (run == null) {
            // Android can bring back a pool slot's old task in a new process, whose guest is gone.
            if (getClass() != PlayerActivity.class) {
                finish();
                return;
            }

            run = GuestRun.create(this, getIntent(), 0);
        }
        wake = new GuestSpawner.Wake(this);

        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        applySustainedPerformance();

        // The menu and the keyboard bring the system bars back for a while, and that must not resize the guest window.
        WindowCompat.setDecorFitsSystemWindows(getWindow(), false);
        setContentView(R.layout.activity_player);

        Theming.apply(this, Palette.defaults(), palette);
        goFullscreen();

        settings = new Settings(this);
        library = new Library(this);
        programId = run.settings().getStringExtra(ProgramSettings.EXTRA_PROFILE_ID);
        try {
            program = new ProgramSettings(library, library.find(programId), settings);
        } catch (IOException failure) {
            Toast.makeText(this, failure.getMessage(), Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        surface = findViewById(R.id.surface);
        cursor = findViewById(R.id.cursor);
        cursor.setGuestDpi(surface::reportedDpi);
        surface.setDisplayDpi(Settings.DISPLAY_DPIS[displayScale()]);
        terminal = findViewById(R.id.terminal);
        terminalPanel = findViewById(R.id.terminal_panel);
        terminalStatus = findViewById(R.id.terminal_status);
        ((TerminalKeysView) findViewById(R.id.terminal_keys)).attach(terminal);
        surfaceSoftInputMode = getWindow().getAttributes().softInputMode;

        getWindow().getDecorView().getViewTreeObserver().addOnGlobalLayoutListener(this::fitTerminalAboveKeyboard);
        ViewCompat.setOnApplyWindowInsetsListener(surface, (view, insets) -> {
            keepTouchedPlaceVisible(insets);
            return insets;
        });
        controls = findViewById(R.id.controls);
        debugger = findViewById(R.id.debugger);
        debugger.setListener(this);
        taskbar = findViewById(R.id.taskbar);
        TaskbarView.publish(this, run.settings().getStringExtra(EXTRA_NAME),
                run.settings().getStringExtra(EXTRA_EXECUTABLE));

        controls.setAccent(palette.get(Palette.Role.ACCENT), palette.get(Palette.Role.ON_ACCENT));
        controls.setCustomLayout(ControlLayout.fromJson(run.settings().getStringExtra(EXTRA_LAYOUT)));
        int scheme = run.settings().getIntExtra(EXTRA_CONTROLS, 0);
        controls.apply(ControlOverlay.Scheme.values()[scheme]);
        rumbleOnPhone = new Settings(this).rumble();
        BrovanNative.setRumbleListener(this::rumble);
        BrovanNative.setCursorListener(cursor);
        PointerState.setListener(cursor);
        gamepads = new GamepadInput(this, controls::setPhysicalPads);
        gamepads.start();

        surface.setPointerMode(BrovanSurfaceView.PointerMode.values()[
                run.settings().getIntExtra(EXTRA_POINTER, 0)]);
        PointerState.setSpeed(ProgramSettings.snapSpeed(run.settings().getFloatExtra(EXTRA_POINTER_SPEED, 1f)));
        menuTip = findViewById(R.id.menu_tip);
        fpsBadge = findViewById(R.id.fps_badge);
        engineNotice = findViewById(R.id.engine_notice);
        closing = findViewById(R.id.closing);
        status = findViewById(R.id.status);
        log = findViewById(R.id.log);
        logScroll = findViewById(R.id.log_scroll);

        logColorError = ContextCompat.getColor(this, R.color.log_error);
        logColorOk = ContextCompat.getColor(this, R.color.log_ok);
        logColorWarn = ContextCompat.getColor(this, R.color.log_warn);
        logColorTrace = ContextCompat.getColor(this, R.color.log_trace);
        logColorInfo = ContextCompat.getColor(this, R.color.log_info);
        logColorSpecial = ContextCompat.getColor(this, R.color.log_special);
        logColorCommand = ContextCompat.getColor(this, R.color.log_command);
        logColorText = Theming.color(this, Palette.Role.TEXT_PRIMARY);

        developerMode = run.settings().getBooleanExtra(EXTRA_DEVELOPER, false);
        debugger.setDeveloperMode(developerMode);

        EditText command = findViewById(R.id.command);
        findViewById(R.id.send).setOnClickListener(view -> {
            String text = command.getText().toString().trim();
            if (!text.isEmpty()) {
                append("[/] > " + text);
                command.setText("");
                debugger.submit(text);
            }
        });

        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                if (debugger.getVisibility() == View.VISIBLE) {
                    toggleDebugger();
                    return;
                }

                if (programEnded) {
                    finish();
                    return;
                }

                showMenu();
            }
        });

        BrovanNative.setListener(this);
        BrovanNative.setPlayerListener(this);
        BrovanNative.setMessageListener(this);
        run.attach();

        if (!run.started()) {
            start();
        } else {
            setStatus(run.settings().getStringExtra(EXTRA_NAME));
            if (run.startStatus() != BrovanNative.STATUS_OK) {
                fail(describe(run.startStatus()));
            } else if (run.exited()) {
                onExit(run.exitReason());
            }
        }
        offerMenuTip();
    }

    private void start() {
        int status = run.init();
        if (status != BrovanNative.STATUS_OK) {
            fail(getString(R.string.player_start_failed, status));
            return;
        }

        setStatus(run.settings().getStringExtra(EXTRA_NAME));

        // Developer mode leaves the guest at the debugger prompt instead of running it, so the debugger has
        // to be up for the "start" that gets it going to be reachable.
        if (developerMode) {
            debugger.setVisibility(View.VISIBLE);
            append(getString(R.string.player_developer_hint));
        }

        run.whenSignInSettled(() -> {
            if (!isFinishing() && !isDestroyed() && !run.started()) {
                runGuest();
            }
        });
    }

    private void runGuest() {
        if (run.settings().getStringExtra(EXTRA_SESSION) == null) {
            try {
                runToken = library.beginRun(programId, android.os.Process.myPid(),
                        run.settings().getStringExtra(EXTRA_RESERVATION));
            } catch (Library.LaunchRefusedException refused) {
                fail(getString(StoreUpdates.refusalText(refused.state)));
                return;
            } catch (IOException failure) {
                if (run.settings().getStringExtra(EXTRA_RESERVATION) != null) {
                    fail(getString(R.string.play_refused_expired));
                    return;
                }
                showSaveFailure(failure);
            }
        }

        int result = run.start();
        if (runToken != null) {
            try {
                library.recordSession(programId, runToken, BrovanNative.sessionId());
            } catch (IOException failure) {
                showSaveFailure(failure);
            }
        }
        if (result != BrovanNative.STATUS_OK) {
            fail(describe(result));
        }
    }

    private void finishRun(String failure) {
        if (runToken == null || !runFinished.compareAndSet(false, true)) {
            return;
        }
        try {
            library.finishRun(programId, runToken, failure);
        } catch (IOException error) {
            showSaveFailure(error);
        }
    }

    private void showSaveFailure(IOException failure) {
        Log.e("Brovan", "Could not save the program profile", failure);
        runOnUiThread(() -> Toast.makeText(this,
                getString(R.string.program_save_failed, failure.getMessage()), Toast.LENGTH_LONG).show());
    }

    private void applySustainedPerformance() {
        if (!run.settings().getBooleanExtra(EXTRA_SUSTAINED, false)) {
            return;
        }

        PowerManager power = getSystemService(PowerManager.class);
        if (power != null && power.isSustainedPerformanceModeSupported()) {
            getWindow().setSustainedPerformanceMode(true);
        }
    }

    private void showMenu() {
        if (menu != null) {
            return;
        }

        menuTip.animate().cancel();
        menuTip.setVisibility(View.GONE);

        View view = getLayoutInflater().inflate(R.layout.sheet_player_menu, null);
        bindMenu(view);

        menu = new SideSheetDialog(this);
        Theming.paintOnShow(menu, new Settings(this).palette());
        menu.setContentView(view);

        // The sheet view only exists once there is content in it, and both the edge and the width belong
        // to that view rather than to the dialog.
        menu.setSheetEdge(Gravity.LEFT);
        resize((View) view.getParent());
        menu.setOnDismissListener(dialog -> {
            menu = null;
            focusShownView();
        });

        menu.show();
    }

    private void bindMenu(View view) {
        view.findViewById(R.id.resume).setOnClickListener(button -> dismissMenu());
        ((TextView) view.findViewById(R.id.title)).setText(run.settings().getStringExtra(EXTRA_NAME));

        BrovanSurfaceView.PointerMode[] modes = BrovanSurfaceView.PointerMode.values();
        String[] modeLabels = getResources().getStringArray(R.array.pointer_modes);

        TextView pointer = view.findViewById(R.id.pointer);
        pointer.setText(modeLabels[run.settings().getIntExtra(EXTRA_POINTER, 0)]);
        pointer.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        View pointerRow = (View) pointer.getParent();
        pointerRow.setFocusable(true);
        pointerRow.setOnClickListener(button -> Theming.rowDialog(pointer)
                .setSingleChoiceItems(modeLabels, run.settings().getIntExtra(EXTRA_POINTER, 0), (dialog, position) -> {
                    surface.setPointerMode(modes[position]);
                    pointer.setText(modeLabels[position]);
                    try {
                        program.setPointerMode(position);
                    } catch (IOException failure) {
                        showSaveFailure(failure);
                    }
                    run.put(EXTRA_POINTER, position);
                    dialog.dismiss();
                }).setNegativeButton(android.R.string.cancel, null).show());

        ControlOverlay.Scheme[] schemes = ControlOverlay.Scheme.values();
        String[] schemeLabels = getResources().getStringArray(R.array.control_schemes);

        TextView scheme = view.findViewById(R.id.controls);
        scheme.setText(schemeLabels[controls.scheme().ordinal()]);
        scheme.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        View schemeRow = (View) scheme.getParent();
        schemeRow.setFocusable(true);
        schemeRow.setOnClickListener(button -> Theming.rowDialog(scheme)
                .setSingleChoiceItems(schemeLabels, controls.scheme().ordinal(), (dialog, position) -> {
                    controls.apply(schemes[position]);
                    scheme.setText(schemeLabels[position]);
                    run.put(EXTRA_CONTROLS, position);
                    try {
                        program.setControlScheme(position);
                    } catch (IOException failure) {
                        showSaveFailure(failure);
                    }
                    dialog.dismiss();
                }).setNegativeButton(android.R.string.cancel, null).show());

        view.findViewById(R.id.edit_controls).setOnClickListener(button -> {
            dismissMenu();
            editControls();
        });

        TextView speedValue = view.findViewById(R.id.sensitivity_value);
        Slider speed = view.findViewById(R.id.sensitivity);
        speed.setValue(ProgramSettings.snapSpeed(program.pointerSpeed()));
        speedValue.setText(ProgramSettings.formatSpeed(speed.getValue()));
        speed.addOnChangeListener((slider, value, fromUser) -> {
            PointerState.setSpeed(value);
            speedValue.setText(ProgramSettings.formatSpeed(value));
        });

        // Dragging the slider reports every step it passes through, and each one would rewrite the manifest.
        onRelease(speed, released -> {
            run.put(EXTRA_POINTER_SPEED, released.getValue());
            try {
                program.setPointerSpeed(released.getValue());
            } catch (IOException failure) {
                showSaveFailure(failure);
            }
        });

        bindDisplayScale(view);

        MaterialSwitch showFps = view.findViewById(R.id.show_fps);
        showFps.setChecked(run.settings().getBooleanExtra(EXTRA_SHOW_FPS, false));
        showFps.setOnCheckedChangeListener((button, checked) -> {
            run.put(EXTRA_SHOW_FPS, checked);
            if (checked) {
                fpsBadge.start();
            } else {
                fpsBadge.stop();
            }
            try {
                program.setShowFps(checked);
            } catch (IOException failure) {
                showSaveFailure(failure);
            }
        });

        view.findViewById(R.id.keyboard).setOnClickListener(button -> {
            dismissMenu();
            toggleKeyboard();
        });

        view.findViewById(R.id.windows).setOnClickListener(button -> {
            dismissMenu();
            showWindows();
        });

        TextView consoleButton = view.findViewById(R.id.console);
        consoleButton.setVisibility(consoleAttached ? View.VISIBLE : View.GONE);
        consoleButton.setText(consoleShown ? R.string.player_show_window : R.string.player_show_console);
        consoleButton.setOnClickListener(button -> {
            dismissMenu();
            viewChosen = true;
            if (consoleShown) {
                showSurface();
            } else {
                showConsole();
            }
        });

        view.findViewById(R.id.escape).setOnClickListener(button -> {
            dismissMenu();
            sendEscape();
        });

        view.findViewById(R.id.redraw).setOnClickListener(button -> {
            dismissMenu();
            BrovanNative.requestRepaint();
        });

        View debuggerButton = view.findViewById(R.id.debugger);
        debuggerButton.setVisibility(developerMode ? View.VISIBLE : View.GONE);
        debuggerButton.setOnClickListener(button -> {
            dismissMenu();
            toggleDebugger();
        });

        view.findViewById(R.id.quit).setOnClickListener(button -> {
            dismissMenu();
            quit();
        });
    }

    private int displayScale() {
        return run.settings().getIntExtra(EXTRA_DISPLAY_SCALE, 0);
    }

    private void bindDisplayScale(View view) {
        TextView value = view.findViewById(R.id.display_scale_value);
        Slider slider = view.findViewById(R.id.display_scale);
        View automatic = view.findViewById(R.id.display_scale_auto);
        slider.setValueTo(Settings.DISPLAY_DPIS.length - 1);
        slider.setValueFrom(1);

        Runnable show = () -> {
            int scale = displayScale();
            boolean auto = scale == 0;
            int dpi = auto ? surface.reportedDpi() : Settings.DISPLAY_DPIS[scale];
            slider.setValue(auto ? Settings.displayScaleOf(dpi) : scale);
            if (!auto) {
                value.setText(Settings.formatDpi(this, dpi));
            } else if (dpi == 0) {
                value.setText(R.string.display_scale_auto);
            } else {
                value.setText(getString(R.string.player_display_scale_auto, Settings.formatDpi(this, dpi)));
            }
            automatic.setVisibility(auto ? View.GONE : View.VISIBLE);
        };
        show.run();

        slider.addOnChangeListener((changed, position, fromUser) -> {
            if (fromUser) {
                value.setText(Settings.formatDpi(this, Settings.DISPLAY_DPIS[Math.round(position)]));
            }
        });
        onRelease(slider, released -> {
            applyDisplayScale(Math.round(released.getValue()));
            show.run();
        });
        automatic.setOnClickListener(button -> {
            applyDisplayScale(0);
            show.run();
        });
    }

    private static void onRelease(Slider slider, Consumer<Slider> action) {
        slider.addOnSliderTouchListener(new Slider.OnSliderTouchListener() {
            @Override
            public void onStartTrackingTouch(Slider touched) {
            }

            @Override
            public void onStopTrackingTouch(Slider touched) {
                action.accept(touched);
            }
        });
    }

    private void applyDisplayScale(int index) {
        if (index == displayScale()) {
            return;
        }

        run.put(EXTRA_DISPLAY_SCALE, index);
        surface.setDisplayDpi(Settings.DISPLAY_DPIS[index]);
        try {
            program.setDisplayScale(index);
        } catch (IOException failure) {
            showSaveFailure(failure);
        }
    }

    private void resize(View sheet) {
        DisplayMetrics metrics = getResources().getDisplayMetrics();
        float bounded = Math.max(MENU_MIN_DP * metrics.density,
                Math.min(metrics.widthPixels * MENU_FRACTION, MENU_MAX_DP * metrics.density));

        ViewGroup.LayoutParams params = sheet.getLayoutParams();
        params.width = Math.round(Math.min(bounded, metrics.widthPixels * MENU_LIMIT));
        sheet.setLayoutParams(params);
    }

    private void dismissMenu() {
        if (menu != null) {
            menu.dismiss();
        }
    }

    // Edited over the running game, because leaving the player would freeze the guest.
    private void editControls() {
        if (controlEditor == null) {
            View root = findViewById(R.id.control_editor);
            ((TextView) root.findViewById(R.id.controls_save)).setText(R.string.controls_done);
            controlEditor = new ControlEditor(this, controls, root, new Settings(this).palette(),
                    new ControlEditor.Host() {
                        @Override
                        public void onSave(ControlLayout layout) {
                            saveControls(layout);
                        }

                        @Override
                        public void onCancel() {
                            stopEditingControls();
                        }
                    });
        }

        controlEditor.start(controls.layout());
    }

    private void saveControls(ControlLayout layout) {
        String json = layout.toJson();
        try {
            program.setCustomLayout(json);
        } catch (IOException failure) {
            showSaveFailure(failure);
            return;
        }

        run.put(EXTRA_LAYOUT, json);
        run.put(EXTRA_CONTROLS, ControlOverlay.Scheme.CUSTOM.ordinal());
        controlEditor.stop();
        controls.setCustomLayout(layout);
        controls.apply(ControlOverlay.Scheme.CUSTOM);
    }

    private void stopEditingControls() {
        controlEditor.stop();
        controls.apply(controls.scheme());
    }

    // Back opens the panel, so the key it used to send has to be reachable from inside it. A guest that polls
    // the keyboard instead of reading messages misses a press with no duration.
    private void sendEscape() {
        BrovanNative.injectKey(true, VK_ESCAPE, ESCAPE_SCAN_CODE);
        ui.postDelayed(() -> BrovanNative.injectKey(false, VK_ESCAPE, ESCAPE_SCAN_CODE), KEY_HOLD_MS);
    }

    private void toggleKeyboard() {
        WindowInsetsCompat insets = ViewCompat.getRootWindowInsets(surface);
        boolean shown = insets != null && insets.isVisible(WindowInsetsCompat.Type.ime());
        if (consoleShown) {
            if (shown) {
                terminal.hideKeyboard();
            } else {
                terminal.showKeyboard();
            }
            return;
        }

        if (shown) {
            surface.hideKeyboard();
            return;
        }

        // The keyboard must not resize the guest window, because the program would get WM_SIZE.
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING);
        keyboardPending = true;
        if (hasWindowFocus()) {
            showPendingKeyboard();
        }
    }

    private void showPendingKeyboard() {
        if (!keyboardPending || consoleShown) {
            return;
        }

        keyboardPending = false;
        surface.showKeyboard();
    }

    private void offerMenuTip() {
        int left = settings.menuTipsLeft();
        if (left <= 0 || developerMode || isFinishing()) {
            return;
        }

        settings.setMenuTipsLeft(left - 1);
        menuTip.setAlpha(0f);
        menuTip.setVisibility(View.VISIBLE);
        menuTip.animate().alpha(1f).setStartDelay(MENU_TIP_DELAY_MS).withEndAction(() ->
                menuTip.animate().alpha(0f).setStartDelay(MENU_TIP_SHOW_MS)
                        .withEndAction(() -> menuTip.setVisibility(View.GONE)));
    }

    private void showWindows() {
        List<GuestWindow> windows = BrovanNative.listWindows();
        if (windows.isEmpty()) {
            append("[*] The program has not created a window yet.");
            return;
        }

        CharSequence[] labels = new CharSequence[windows.size()];
        for (int i = 0; i < windows.size(); i++) {
            labels[i] = windows.get(i).toString();
        }

        Theming.dialog(this)
                .setTitle(R.string.player_windows)
                .setItems(labels, (dialog, index) -> {
                    BrovanNative.selectWindow(windows.get(index).hwnd());
                    debugger.setVisibility(View.GONE);
                    if (consoleShown) {
                        viewChosen = true;
                        showSurface();
                    } else {
                        surface.requestFocus();
                    }
                })
                .show();
    }

    private void toggleDebugger() {
        boolean visible = debugger.getVisibility() == View.VISIBLE;
        debugger.setVisibility(visible ? View.GONE : View.VISIBLE);
        if (visible) {
            focusShownView();
            BrovanNative.requestRepaint();
            return;
        }

        if (consoleShown) {
            terminal.hideKeyboard();
        }

        if (logStale) {
            rebuildLog();
            logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
        }
    }

    @Override
    public void onConsoleAttached() {
        runOnUiThread(() -> {
            consoleAttached = true;
            if (!windowCreated && !viewChosen) {
                showConsole();
            }
        });
    }

    @Override
    public void onScreenChanged() {
        terminal.requestFrame();
    }

    @Override
    public void onWindowShown() {
        runOnUiThread(() -> {
            windowCreated = true;
            if (consoleShown && !viewChosen) {
                showSurface();
            }
        });
    }

    @Override
    public void onConsoleWritten() {
    }

    @Override
    public void onEngineFallback() {
        runOnUiThread(() -> {
            if (isFinishing() || !run.takeEngineNotice()) {
                return;
            }
            showEngineNotice();
        });
    }

    private void showEngineNotice() {
        engineNotice.setText(R.string.engine_fallback);
        android.graphics.drawable.Drawable icon = ContextCompat.getDrawable(this, R.drawable.ic_row_cpu);
        if (icon != null) {
            int size = Math.round(16 * getResources().getDisplayMetrics().density);
            icon = icon.mutate();
            icon.setTint(Theming.color(this, Palette.Role.ACCENT));
            icon.setBounds(0, 0, size, size);
            engineNotice.setCompoundDrawablesRelative(icon, null, null, null);
        }
        engineNotice.setOnClickListener(view -> hideEngineNotice());
        engineNotice.setVisibility(View.VISIBLE);
        engineNotice.post(() -> {
            engineNotice.setTranslationY(engineNoticeHidden());
            engineNotice.animate().translationY(0f).setDuration(ENGINE_NOTICE_SLIDE_MS).start();
        });
        engineNotice.postDelayed(engineNoticeTimeout, ENGINE_NOTICE_MS);
    }

    private float engineNoticeHidden() {
        return -(engineNotice.getBottom() + ((View) engineNotice.getParent()).getTop());
    }

    private void hideEngineNotice() {
        if (engineNotice.getVisibility() != View.VISIBLE) {
            return;
        }
        engineNotice.removeCallbacks(engineNoticeTimeout);
        engineNotice.setOnClickListener(null);
        engineNotice.animate().translationY(engineNoticeHidden()).setDuration(ENGINE_NOTICE_SLIDE_MS)
                .withEndAction(() -> engineNotice.setVisibility(View.GONE)).start();
    }

    private void showConsole() {
        consoleShown = true;
        terminalPanel.setVisibility(View.VISIBLE);
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING);
        terminal.requestFocus();
    }

    // The app consumes IME insets. Size the terminal from the visible frame.
    private void fitTerminalAboveKeyboard() {
        if (terminalPanel.getVisibility() != View.VISIBLE) {
            return;
        }

        getWindow().getDecorView().getWindowVisibleDisplayFrame(visibleFrame);
        terminalPanel.getLocationOnScreen(panelOrigin);
        int covered = Math.max(0, panelOrigin[1] + terminalPanel.getHeight() - visibleFrame.bottom);
        terminal.setKeyboardShown(covered > 0);
        if (terminalPanel.getPaddingBottom() != covered) {
            terminalPanel.setPadding(0, 0, 0, covered);
        }
    }

    private void keepTouchedPlaceVisible(WindowInsetsCompat insets) {
        int keyboard = consoleShown || !insets.isVisible(WindowInsetsCompat.Type.ime())
                ? 0 : insets.getInsets(WindowInsetsCompat.Type.ime()).bottom;
        float shift = 0;
        if (keyboard > 0) {
            View place = (View) surface.getParent();
            place.getLocationInWindow(panelOrigin);
            int visible = getWindow().getDecorView().getHeight() - keyboard - panelOrigin[1];
            float below = TOUCHED_PLACE_DP * getResources().getDisplayMetrics().density;
            shift = Math.min(0, visible - below - surface.touchedY());
        }

        surface.setTranslationY(shift);
        cursor.setTranslationY(shift);
    }

    private void focusShownView() {
        if (consoleShown) {
            terminal.requestFocus();
        } else {
            surface.requestFocus();
        }
    }

    private void showSurface() {
        consoleShown = false;
        terminal.hideKeyboard();
        terminalPanel.setVisibility(View.GONE);
        getWindow().setSoftInputMode(surfaceSoftInputMode);
        surface.requestFocus();
        BrovanNative.requestRepaint();
    }

    @Override
    protected void onStart() {
        super.onStart();
        taskbar.startWatching();
        wake.start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (run.settings().getBooleanExtra(EXTRA_SHOW_FPS, false)) {
            fpsBadge.start();
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        fpsBadge.stop();
        controls.releaseAll();
        if (gamepads != null) {
            gamepads.releaseAll();
        }
    }

    @Override
    protected void onStop() {
        super.onStop();
        taskbar.stopWatching();
        wake.stop();
    }

    @Override
    public void finish() {
        if (!isFinishing() && getLifecycle().getCurrentState().isAtLeast(Lifecycle.State.RESUMED)) {
            GuestSpawner.showNext(this, !quitting);
        }

        super.finish();
    }

    /**
     * The emulator only saves the JIT cache on a clean shutdown, so quitting asks the guest to close and
     * waits for {@link #onExit} instead of tearing the process down at once. A guest that ignores WM_CLOSE
     * is stopped by the emulator itself, which still unwinds through the saving path; killing the process
     * is the last resort. A second press skips straight to it.
     */
    private void quit() {
        finishRun(null);
        if (quitting || !BrovanNative.isRunning()) {
            finish();
            return;
        }

        quitting = true;
        ClientSession.playerQuits(this, run.settings().getStringExtra(EXTRA_SESSION));
        surface.hideKeyboard();
        ((TextView) findViewById(R.id.closing_text))
                .setText(getString(R.string.player_closing, run.settings().getStringExtra(EXTRA_NAME)));
        closing.setVisibility(View.VISIBLE);
        setStatus(getString(R.string.player_status_stopping));
        BrovanNative.requestClose();

        // The developer-mode command loop never reports an exit; "exit" is only consumed once the guest
        // has stopped and the cache is saved, and it takes the process with it.
        if (developerMode) {
            BrovanNative.sendCommand("exit");
        }

        if (consoleAttached && !windowCreated) {
            forceStop();
            return;
        }

        ui.postDelayed(this::forceStop, CLOSE_GRACE_MS);
    }

    private void forceStop() {
        if (isFinishing() || !BrovanNative.isRunning()) {
            return;
        }

        BrovanNative.stop();
        ui.postDelayed(this::finish, STOP_TIMEOUT_MS);
    }

    private void fail(String message) {
        finishRun(message);
        append("[-] " + message);
        debugger.setVisibility(View.VISIBLE);
        setStatus(message);
    }

    private void setStatus(String value) {
        runOnUiThread(() -> status.setText(value));
    }

    /**
     * A trace line arrives on an emulator thread, so the text is styled there and only the batch is handed
     * to the UI thread. One append and one scroll per window keeps a chatty guest from turning every line
     * into a layout pass, which is what made the whole app crawl in developer mode.
     */
    private void append(String line) {
        CharSequence styled = style(line);

        synchronized (pending) {
            pending.addLast(styled);
            while (pending.size() > MAX_LINES) {
                pending.removeFirst();
            }

            if (flushScheduled) {
                return;
            }

            flushScheduled = true;
        }

        ui.postDelayed(this::flushLog, FLUSH_DELAY_MS);
    }

    private void flushLog() {
        SpannableStringBuilder batch = new SpannableStringBuilder();

        synchronized (pending) {
            flushScheduled = false;

            for (CharSequence entry : pending) {
                lines.addLast(entry);
                batch.append(entry).append('\n');
            }

            pending.clear();
        }

        if (batch.length() == 0) {
            return;
        }

        // Nothing is on screen while another debugger tab is up, so the history is kept and the text view
        // is rebuilt from it the next time the log is opened.
        if (!debugger.isLogVisible()) {
            trim();
            logStale = true;
            return;
        }

        if (lines.size() > MAX_LINES || logStale) {
            trim();
            rebuildLog();
        } else {
            log.append(batch);
        }

        logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
    }

    private void trim() {
        while (lines.size() > MAX_LINES) {
            for (int i = 0; i < TRIM_CHUNK && !lines.isEmpty(); i++) {
                lines.removeFirst();
            }
        }
    }

    private void rebuildLog() {
        SpannableStringBuilder builder = new SpannableStringBuilder();
        for (CharSequence entry : lines) {
            builder.append(entry).append('\n');
        }

        log.setText(builder);
        logStale = false;
    }

    private CharSequence style(String line) {
        SpannableString styled = new SpannableString(line);
        styled.setSpan(new ForegroundColorSpan(colorFor(line)), 0, line.length(),
                Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
        return styled;
    }

    /** Mirrors the markers the emulator colours its own console output with. */
    private int colorFor(String line) {
        if (line.startsWith("[!!]") || line.startsWith("[-]")) return logColorError;
        if (line.startsWith("[!]")) return logColorWarn;
        if (line.startsWith("[+]")) return logColorOk;
        if (line.startsWith("[*]")) return logColorTrace;
        if (line.startsWith("[#]")) return logColorInfo;
        if (line.startsWith("[$]")) return logColorSpecial;
        if (line.startsWith("[/]")) return logColorCommand;
        return logColorText;
    }

    @Override
    public void onLog(String line) {
        if (developerMode) {
            append(line);
        }
    }

    @Override
    public void onDebuggerMessage(String line) {
        append(line);
    }

    @Override
    public void onShowProgram() {
        toggleDebugger();
    }

    @Override
    public void onExit(int reason) {
        finishRun(reason == 0 ? null : getString(R.string.program_stopped));
        append(reason == 0 ? "[*] The program closed." : "[-] The program stopped unexpectedly.");
        setStatus(getString(reason == 0 ? R.string.player_status_finished : R.string.player_status_stopped));
        runOnUiThread(() -> {
            if (quitting || (!developerMode && !consoleShown)) {
                // A helper that ends with its program gets the time to do so. Android lets no program without a screen
                // start another one, so a program that the ended one left behind takes the screen over.
                if (quitting || GuestSpawner.hiddenSlot(this) < 0) {
                    finish();
                } else {
                    surface.postDelayed(this::finish, HAND_OVER_WAIT_MS);
                }
                return;
            }

            if (consoleShown) {
                programEnded = true;
                terminal.setInputEnabled(false);
                terminalStatus.setText(reason == 0 ? R.string.terminal_closed : R.string.terminal_stopped);
                terminalStatus.setVisibility(View.VISIBLE);
            }
        });
    }

    @Override
    public void onMessage(BrovanNative.MessageRequest request) {
        runOnUiThread(() -> showMessage(request));
    }

    /** Buttons keep the guest's left to right order: neutral, negative, positive. */
    private void showMessage(BrovanNative.MessageRequest request) {
        if (isFinishing() || isDestroyed() || request.isAnswered()) {
            return;
        }

        if (messageDialog != null) {
            messageDialog.dismiss();
        }

        int count = Math.min(request.ids.length, 3);
        MaterialAlertDialogBuilder builder = Theming.dialog(this)
                .setView(messageCard(request))
                .setCancelable(false);

        for (int i = 0; i < count; i++) {
            int id = request.ids[i];
            String caption = i < request.buttons.length ? request.buttons[i] : "";
            int slot = count - 1 - i;
            if (slot == 0) {
                builder.setPositiveButton(caption, (dialog, which) -> request.answer(id));
            } else if (slot == 1) {
                builder.setNegativeButton(caption, (dialog, which) -> request.answer(id));
            } else {
                builder.setNeutralButton(caption, (dialog, which) -> request.answer(id));
            }
        }

        builder.setOnKeyListener((dialog, keyCode, event) -> {
            if (keyCode != KeyEvent.KEYCODE_BACK || event.getAction() != KeyEvent.ACTION_UP) {
                return keyCode == KeyEvent.KEYCODE_BACK;
            }

            if (request.escapeId != 0) {
                request.answer(request.escapeId);
                dialog.dismiss();
            }
            return true;
        });

        AlertDialog dialog = builder.create();
        Theming.paintOnShow(dialog, new Settings(this).palette());
        dialog.show();
        messageDialog = dialog;
    }

    /** A hard error caption reads "program - kind", so the kind is the title and the program the line under it. */
    private View messageCard(BrovanNative.MessageRequest request) {
        View card = LayoutInflater.from(this).inflate(R.layout.dialog_guest_message, null, false);
        TextView title = card.findViewById(R.id.message_title);
        TextView program = card.findViewById(R.id.message_program);
        ImageView icon = card.findViewById(R.id.message_icon);

        int split = request.caption.lastIndexOf(" - ");
        if (split > 0) {
            title.setText(request.caption.substring(split + 3));
            program.setText(request.caption.substring(0, split));
            program.setVisibility(View.VISIBLE);
        } else {
            title.setText(request.caption);
        }

        ((TextView) card.findViewById(R.id.message_text)).setText(request.text.trim());

        int drawable;
        int color;
        switch (request.icon) {
            case BrovanNative.ICON_ERROR:
                drawable = R.drawable.ic_message_error;
                color = R.color.message_error;
                break;
            case BrovanNative.ICON_WARNING:
                drawable = R.drawable.ic_message_warning;
                color = R.color.message_warning;
                break;
            case BrovanNative.ICON_QUESTION:
            case BrovanNative.ICON_INFORMATION:
                drawable = R.drawable.ic_message_info;
                color = R.color.message_info;
                break;
            default:
                return card;
        }

        int tint = ContextCompat.getColor(this, color);
        GradientDrawable circle = new GradientDrawable();
        circle.setShape(GradientDrawable.OVAL);
        circle.setColor(ColorUtils.setAlphaComponent(tint, 0x33));
        icon.setBackground(circle);
        icon.setImageResource(drawable);
        icon.setImageTintList(ColorStateList.valueOf(tint));
        icon.setVisibility(View.VISIBLE);
        return card;
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        return (gamepads != null && gamepads.onKey(event)) || super.dispatchKeyEvent(event);
    }

    @Override
    public boolean dispatchGenericMotionEvent(MotionEvent event) {
        return (gamepads != null && gamepads.onMotion(event)) || super.dispatchGenericMotionEvent(event);
    }

    private void rumble(int gamepad, int lowMotor, int highMotor) {
        if (gamepad != PadEmitter.TOUCH_PAD) {
            if (gamepads != null) {
                gamepads.rumble(gamepad, lowMotor, highMotor);
            }
            return;
        }

        if (!rumbleOnPhone) {
            return;
        }

        Vibrator phone = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
                ? getSystemService(VibratorManager.class).getDefaultVibrator()
                : getSystemService(Vibrator.class);
        GamepadInput.vibrate(phone, Math.max(lowMotor, highMotor));
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        ui.removeCallbacksAndMessages(null);
        BrovanNative.setRumbleListener(null);
        BrovanNative.setCursorListener(null);
        PointerState.setListener(null);
        rumble(PadEmitter.TOUCH_PAD, 0, 0);
        if (gamepads != null) {
            gamepads.stop();
            gamepads = null;
        }

        if (messageDialog != null) {
            messageDialog.dismiss();
            messageDialog = null;
        }

        // The emulator refuses a second guest in the same process, so the process goes with the activity.
        if (isFinishing()) {
            BrovanNative.abandonMessage();
            finishRun(null);
            TaskbarView.withdraw(this);
            android.os.Process.killProcess(android.os.Process.myPid());
        }
    }

    private static String describe(int status) {
        String text = BrovanNative.startFailureText(status);
        return text != null ? text : "The program could not be started (" + status + ").";
    }
}
