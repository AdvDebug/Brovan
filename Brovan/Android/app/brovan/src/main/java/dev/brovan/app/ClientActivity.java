package dev.brovan.app;

import android.content.Intent;
import android.graphics.Rect;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.DisplayMetrics;
import android.view.Choreographer;
import android.view.Gravity;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowManager;
import android.widget.FrameLayout;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import java.util.List;

import dev.brovan.BrovanNative;
import dev.brovan.BrovanSurfaceView;
import dev.brovan.input.CursorView;
import dev.brovan.input.PointerState;

// Its manifest entry has android:multiprocess, so Android creates it in the guest process that starts it.
public final class ClientActivity extends AppCompatActivity implements Choreographer.FrameCallback {

    private static final int SIDE_DP = 312;
    private static final int END_DP = 72;
    private static final int MARGIN_DP = 36;
    private static final int TOUCHED_PLACE_DP = 56;
    private static final float MAX_SCALE = 2f;
    private static final float NEARLY_WHOLE = 0.97f;
    // Steam's sign-in window at 96 DPI, the only one that every new player sees.
    private static final int USUAL_WIDTH = 700;
    private static final int USUAL_HEIGHT = 440;
    private static final float POINTER_DP_PER_SECOND = 520f;
    private static final long CURSOR_SETTLE_MS = 400;
    private static final long CURSOR_LATE_MS = 2_000;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable lookForText = () -> openKeyboardOnText(BrovanNative.cursor());
    private final Rect window = new Rect();

    private GuestRun run;
    private View root;
    private BrovanSurfaceView surface;
    private CursorView cursor;
    private float density;
    private float scale = 1f;
    private float top;
    private float shift;
    private boolean keyboardShown;
    private long tappedAt;
    private float stickX;
    private float stickY;
    private long movedAt;

    @Override
    @SuppressWarnings("deprecation")
    protected void onCreate(@Nullable Bundle state) {
        Theming.install(this, new Settings(this).palette());
        super.onCreate(state);
        overridePendingTransition(0, 0);
        GuestRun current = GuestRun.current();
        if (current == null || !current.attachWindow(this)) {
            finish();
            return;
        }
        run = current;
        setContentView(R.layout.activity_client);
        root = findViewById(R.id.client_root);
        surface = findViewById(R.id.client_surface);
        cursor = findViewById(R.id.client_cursor);
        Theming.fullScreen(this, root);

        DisplayMetrics screen = new DisplayMetrics();
        getWindowManager().getDefaultDisplay().getRealMetrics(screen);
        density = screen.density;
        int width = Math.max(screen.widthPixels, screen.heightPixels);
        int height = Math.min(screen.widthPixels, screen.heightPixels);
        WindowManager.LayoutParams place = getWindow().getAttributes();
        place.width = width - Math.round(SIDE_DP * density);
        place.height = WindowManager.LayoutParams.MATCH_PARENT;
        place.gravity = Gravity.TOP | Gravity.END;
        place.flags |= WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL | WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON;
        place.softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING;
        getWindow().setAttributes(place);

        // The guest keeps the desktop it started with. Only the part with its window is seen.
        for (View layer : new View[]{surface, cursor}) {
            FrameLayout.LayoutParams size = (FrameLayout.LayoutParams) layer.getLayoutParams();
            size.width = width;
            size.height = height;
            layer.setLayoutParams(size);
            layer.setPivotX(0);
            layer.setPivotY(0);
        }
        surface.setClipBounds(new Rect());
        surface.setDisplayDpi(dpiFor(screen));
        surface.setPointerMode(BrovanSurfaceView.PointerMode.DRAG);
        surface.setWindowsListener(this::placed);
        surface.setOnTouchListener((view, event) -> {
            if (event.getActionMasked() == MotionEvent.ACTION_UP) {
                tapped();
            }
            return false;
        });
        cursor.setGuestDpi(surface::reportedDpi);
        PointerState.setListener(cursor);
        BrovanNative.setCursorListener(value -> {
            cursor.onCursor(value);
            if (tappedAt != 0 && SystemClock.uptimeMillis() - tappedAt < CURSOR_LATE_MS) {
                openKeyboardOnText(value);
            }
        });
        ViewCompat.setOnApplyWindowInsetsListener(root, (view, insets) -> {
            keyboardMoved(insets);
            return WindowInsetsCompat.CONSUMED;
        });
        surface.requestFocus();
    }

    static int dpiFor(DisplayMetrics screen) {
        float width = Math.max(screen.widthPixels, screen.heightPixels) - (SIDE_DP + END_DP) * screen.density;
        float height = Math.min(screen.widthPixels, screen.heightPixels) - 2 * MARGIN_DP * screen.density;
        float fits = Math.min(width / USUAL_WIDTH, height / USUAL_HEIGHT) * BrovanSurfaceView.BASE_DPI;
        return Math.max(BrovanSurfaceView.BASE_DPI, Math.round(fits / BrovanSurfaceView.DPI_STEP) * BrovanSurfaceView.DPI_STEP);
    }

    private void placed(List<Rect> windows) {
        if (windows.isEmpty() || root.getHeight() == 0) {
            surface.setClipBounds(new Rect());
            return;
        }
        window.set(windows.get(0));
        Rect seen = new Rect();
        for (Rect other : windows) {
            seen.union(other);
        }
        float width = root.getWidth() - END_DP * density;
        float height = root.getHeight() - 2 * MARGIN_DP * density;
        scale = Math.min(MAX_SCALE, Math.min(width / window.width(), height / window.height()));
        if (scale > NEARLY_WHOLE && scale < 1) {
            scale = 1;
        }
        top = (root.getHeight() - window.height() * scale) / 2;
        surface.setClipBounds(seen);
        place();
    }

    private void place() {
        for (View layer : new View[]{surface, cursor}) {
            layer.setScaleX(scale);
            layer.setScaleY(scale);
            layer.setTranslationX(-window.left * scale);
            layer.setTranslationY(top + shift - window.top * scale);
        }
    }

    private void keyboardMoved(WindowInsetsCompat insets) {
        keyboardShown = insets.isVisible(WindowInsetsCompat.Type.ime());
        shift = 0;
        if (keyboardShown) {
            float free = root.getHeight() - insets.getInsets(WindowInsetsCompat.Type.ime()).bottom - TOUCHED_PLACE_DP * density;
            shift = Math.min(0, free - (top + (surface.touchedY() - window.top) * scale));
        }
        place();
    }

    // The guest shows an I-beam over a place for text. It can take a moment to change its cursor after a tap.
    private void tapped() {
        tappedAt = SystemClock.uptimeMillis();
        ui.removeCallbacks(lookForText);
        ui.postDelayed(lookForText, CURSOR_SETTLE_MS);
    }

    private void openKeyboardOnText(BrovanNative.Cursor value) {
        if (value != null && value.image == null && value.shape == BrovanNative.CURSOR_IBEAM && !keyboardShown) {
            surface.showKeyboard();
        }
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent event) {
        if (!KeyEvent.isGamepadButton(event.getKeyCode())) {
            return super.dispatchKeyEvent(event);
        }
        boolean down = event.getAction() == KeyEvent.ACTION_DOWN;
        if (down && event.getRepeatCount() > 0) {
            return true;
        }
        switch (event.getKeyCode()) {
            case KeyEvent.KEYCODE_BUTTON_A:
                PointerState.press(BrovanNative.BUTTON_LEFT, down);
                if (!down) {
                    tapped();
                }
                break;
            case KeyEvent.KEYCODE_BUTTON_B:
                if (down && keyboardShown) {
                    surface.hideKeyboard();
                } else if (down) {
                    tellStartScreen(StartActivity.ACTION_CANCEL);
                }
                break;
            case KeyEvent.KEYCODE_BUTTON_X:
                if (down) {
                    tellStartScreen(StartActivity.ACTION_HIDE);
                }
                break;
            default:
                break;
        }
        return true;
    }

    @Override
    public boolean dispatchGenericMotionEvent(MotionEvent event) {
        if ((event.getSource() & InputDevice.SOURCE_JOYSTICK) != InputDevice.SOURCE_JOYSTICK
                || event.getActionMasked() != MotionEvent.ACTION_MOVE) {
            return super.dispatchGenericMotionEvent(event);
        }
        boolean still = stickX == 0 && stickY == 0;
        stickX = axis(event, MotionEvent.AXIS_X);
        stickY = axis(event, MotionEvent.AXIS_Y);
        if (still && (stickX != 0 || stickY != 0)) {
            movedAt = System.nanoTime();
            Choreographer.getInstance().postFrameCallback(this);
        }
        return true;
    }

    private static float axis(MotionEvent event, int axis) {
        InputDevice device = event.getDevice();
        InputDevice.MotionRange range = device == null ? null : device.getMotionRange(axis, event.getSource());
        float value = event.getAxisValue(axis);
        float flat = range == null ? 0.1f : Math.max(range.getFlat(), 0.1f);
        return Math.abs(value) <= flat ? 0 : value;
    }

    @Override
    public void doFrame(long now) {
        if (run == null || (stickX == 0 && stickY == 0)) {
            return;
        }
        float step = POINTER_DP_PER_SECOND * density / scale * Math.max(0, now - movedAt) / 1e9f;
        movedAt = now;
        surface.movePointer(stickX * Math.abs(stickX) * step, stickY * Math.abs(stickY) * step, window);
        Choreographer.getInstance().postFrameCallback(this);
    }

    private void tellStartScreen(String action) {
        startActivity(new Intent(this, StartActivity.class).setAction(action)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        tellStartScreen(StartActivity.ACTION_CANCEL);
    }

    @Override
    @SuppressWarnings("deprecation")
    public void finish() {
        super.finish();
        overridePendingTransition(0, 0);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        ui.removeCallbacksAndMessages(null);
        if (run != null) {
            surface.setWindowsListener(null);
            PointerState.setListener(null);
            BrovanNative.setCursorListener(null);
            GuestRun ended = run;
            run = null;
            ended.detachWindow();
        }
    }
}
