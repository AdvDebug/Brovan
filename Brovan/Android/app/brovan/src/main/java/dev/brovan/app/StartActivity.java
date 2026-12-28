package dev.brovan.app;

import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.KeyEvent;
import android.view.View;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.android.material.button.MaterialButton;

import java.io.IOException;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class StartActivity extends AppCompatActivity implements ClientSession.Listener {

    static final String ACTION_CANCEL = "dev.brovan.app.action.CANCEL_START";
    static final String ACTION_HIDE = "dev.brovan.app.action.HIDE_CLIENT";

    private static final String EXTRA_PLAYER = "player";
    private static final long USUAL_MS = 30_000;
    private static final long LATE_MS = 3_000;
    private static final int LOGO_WIDTH_DP = 270;
    private static final int LOGO_HEIGHT_DP = 100;

    private final Handler clock = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Runnable tick = this::render;

    private Program program;
    private ClientSession session;
    private Intent player;
    private StartPictureView picture;
    private boolean hasLogo;
    private boolean bannerOnly;
    private boolean covered;
    private long usualMs = USUAL_MS;
    private TextView title;
    private TextView line;
    private View retry;
    private View showClient;
    private View cancel;
    private View cancelHint;
    private View side;
    private TextView sideTitle;
    private TextView sideLine;
    private MaterialButton sideHide;
    private MaterialButton sideCancel;

    static Intent intentFor(Context context, Program program, Intent player) {
        return new Intent(context, StartActivity.class)
                .putExtra(ProgramSettings.EXTRA_PROFILE_ID, program.id())
                .putExtra(EXTRA_PLAYER, player);
    }

    @Override
    @SuppressWarnings("deprecation")
    protected void onCreate(@Nullable Bundle state) {
        Palette palette = new Settings(this).palette();
        Theming.install(this, palette);
        super.onCreate(state);
        overridePendingTransition(0, 0);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        setContentView(R.layout.activity_start);
        Theming.apply(this, Palette.defaults(), palette);
        View panel = findViewById(R.id.start_panel);
        Theming.fullScreen(this, panel);
        // The margins of the panel leave room for a cutout on either side.
        ViewCompat.setOnApplyWindowInsetsListener(panel, (view, insets) -> WindowInsetsCompat.CONSUMED);

        picture = findViewById(R.id.start_picture);
        title = findViewById(R.id.start_title);
        line = findViewById(R.id.start_line);
        retry = findViewById(R.id.start_retry);
        showClient = findViewById(R.id.start_show_client);
        cancel = findViewById(R.id.start_cancel);
        cancelHint = findViewById(R.id.start_cancel_hint);
        retry.setOnClickListener(button -> tryAgain());
        showClient.setOnClickListener(button -> session.askToShow());
        cancel.setOnClickListener(button -> cancelStart());
        cancelHint.setOnClickListener(button -> cancelStart());
        side = findViewById(R.id.start_side);
        sideTitle = findViewById(R.id.start_side_title);
        sideLine = findViewById(R.id.start_side_line);
        sideHide = findViewById(R.id.start_side_hide);
        sideCancel = findViewById(R.id.start_side_cancel);
        sideHide.setOnClickListener(button -> session.hideClient());
        sideCancel.setOnClickListener(button -> cancelStart());
        GamingActivity.styleOutlined(palette, (MaterialButton) showClient, (MaterialButton) cancel, sideHide, sideCancel);

        player = getIntent().getParcelableExtra(EXTRA_PLAYER);
        player.putExtra(PlayerActivity.EXTRA_FROM_LIBRARY, getIntent().getBooleanExtra(PlayerActivity.EXTRA_FROM_LIBRARY, false));
        Library library = new Library(this);
        try {
            program = library.find(getIntent().getStringExtra(ProgramSettings.EXTRA_PROFILE_ID));
            long measured = library.clientStartMs(program.id());
            usualMs = measured > 0 ? measured : USUAL_MS;
        } catch (IOException missing) {
            finish();
            return;
        }
        ClientSession.resume(this);
        boolean again = state != null || ClientSession.current() != null && ClientSession.current().programId().equals(program.id());
        if (again && ClientSession.current() == null) {
            finish();
            return;
        }
        session = ClientSession.begin(this, program.id(), player.getStringExtra(PlayerActivity.EXTRA_RESERVATION), player);
        loadPicture();
    }

    private void loadPicture() {
        float density = getResources().getDisplayMetrics().density;
        int width = Math.max(getResources().getDisplayMetrics().widthPixels, getResources().getDisplayMetrics().heightPixels);
        int height = Math.min(getResources().getDisplayMetrics().widthPixels, getResources().getDisplayMetrics().heightPixels);
        worker.execute(() -> {
            StartPicture loaded = StartPicture.load(GameArtwork.hero(this, program), GameArtwork.banner(this, program),
                    width / density, height / density);
            Bitmap logo = StartPicture.logo(GameArtwork.logo(this, program));
            clock.post(() -> show(loaded, logo));
        });
    }

    private void show(StartPicture loaded, Bitmap logo) {
        if (isDestroyed()) {
            return;
        }
        picture.setPicture(loaded, stage());
        bannerOnly = loaded != null && loaded.backdrop != null;
        hasLogo = logo != null;
        ImageView image = findViewById(R.id.start_logo);
        TextView name = findViewById(R.id.start_name);
        if (logo != null && !bannerOnly) {
            float density = getResources().getDisplayMetrics().density;
            float scale = Math.min(LOGO_WIDTH_DP * density / logo.getWidth(), LOGO_HEIGHT_DP * density / logo.getHeight());
            FrameLayout.LayoutParams size = (FrameLayout.LayoutParams) image.getLayoutParams();
            size.width = Math.round(logo.getWidth() * scale);
            size.height = Math.round(logo.getHeight() * scale);
            image.setLayoutParams(size);
            image.setImageBitmap(logo);
            image.setContentDescription(program.name());
            image.setVisibility(View.VISIBLE);
        } else if (!bannerOnly) {
            name.setText(program.name());
            name.setVisibility(View.VISIBLE);
        }
        render();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void finish() {
        super.finish();
        overridePendingTransition(0, 0);
    }

    @Override
    protected void onStart() {
        super.onStart();
        if (session == null) {
            return;
        }
        listen();
        if (reachedGame()) {
            finish();
            return;
        }
        session.wakeGuests();
        render();
    }

    // The client's own window lies over this screen and leaves it visible.
    @Override
    protected void onPause() {
        super.onPause();
        covered = true;
        render();
    }

    @Override
    protected void onResume() {
        super.onResume();
        covered = false;
        render();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (session == null) {
            return;
        }
        if (ACTION_CANCEL.equals(intent.getAction())) {
            cancelStart();
        } else if (ACTION_HIDE.equals(intent.getAction())) {
            session.hideClient();
        }
    }

    @Override
    protected void onStop() {
        super.onStop();
        clock.removeCallbacks(tick);
        if (session == null) {
            return;
        }
        session.listen(null);
        // The window of the game covers this screen.
        if (reachedGame() && !isFinishing()) {
            session.gameShown();
            finish();
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        worker.shutdownNow();
    }

    private boolean reachedGame() {
        return !waiting() && (ClientSession.RUNNING.equals(session.step()) || session.gameEnded());
    }

    private boolean waiting() {
        return ClientSession.waitsFor(program.id());
    }

    private void listen() {
        ClientSession now = ClientSession.current();
        if (now != null && now != session && now.programId().equals(program.id())) {
            session.listen(null);
            session = now;
        }
        session.listen(this);
    }

    @Override
    public void sessionChanged() {
        listen();
        if (session.gameEnded() && !waiting()) {
            finish();
            return;
        }
        render();
    }

    private void cancelStart() {
        if (waiting()) {
            ClientSession.forgetWaiting();
        } else {
            session.cancel();
        }
        finish();
    }

    private void tryAgain() {
        if (!session.over()) {
            session.cancel();
        }
        session.listen(null);
        session = ClientSession.begin(this, program.id(), null, player);
        session.listen(this);
        render();
    }

    private int stage() {
        if (waiting()) {
            return 0;
        }
        switch (session.step()) {
            case ClientSession.SIGNING_IN:
                return 1;
            case ClientSession.CHECKING:
            case ClientSession.PREPARING:
                return 2;
            case ClientSession.LAUNCHING:
            case ClientSession.RUNNING:
                return 3;
            default:
                return 0;
        }
    }

    private void render() {
        clock.removeCallbacks(tick);
        if (session == null || isFinishing()) {
            return;
        }
        picture.sharpen(stage());
        boolean waiting = waiting();
        boolean offline = !waiting && ClientSession.NOTICE_OFFLINE.equals(session.notice());
        boolean ended = !waiting && session.over();
        boolean slow = !waiting && ClientSession.NOTICE_SLOW.equals(session.notice());
        boolean refused = !waiting && !ended && ClientSession.NOTICE_REFUSED.equals(session.notice());
        boolean framed = covered && !waiting && !ended && session.showsClient();
        side.setVisibility(framed ? View.VISIBLE : View.GONE);
        findViewById(R.id.start_veil).setVisibility(framed ? View.VISIBLE : View.GONE);
        findViewById(R.id.start_front).setVisibility(framed ? View.GONE : View.VISIBLE);
        if (framed) {
            renderSide(slow);
            return;
        }
        if (waiting) {
            title.setText(R.string.start_waiting);
            line.setText(getString(R.string.start_waiting_line, program.name()));
        } else if (ended) {
            title.setText(session.failure() != null ? R.string.start_failed : R.string.start_stopped);
            line.setText(session.failure() != null ? session.failure() : getString(R.string.start_stopped_line));
        } else if (offline) {
            title.setText(R.string.start_offline);
            line.setText(R.string.start_offline_line);
        } else if (refused) {
            title.setText(R.string.start_failed);
            line.setText(R.string.start_refused);
        } else {
            String step = getString(stepText(slow), program.name());
            String time = timeText(slow);
            boolean named = bannerOnly && !ClientSession.LAUNCHING.equals(session.step());
            title.setText(named ? getString(R.string.start_launching, program.name()) : step);
            line.setText(named ? step + " \u00B7 " + time : time);
            clock.postDelayed(tick, 1000 - session.elapsedMs() % 1000);
        }
        retry.setVisibility(offline || ended || refused ? View.VISIBLE : View.GONE);
        showClient.setVisibility(slow && !ended ? View.VISIBLE : View.GONE);
        boolean pad = GamingActivity.gamepadConnected();
        cancel.setVisibility(pad ? View.GONE : View.VISIBLE);
        cancelHint.setVisibility(pad ? View.VISIBLE : View.GONE);
    }

    private void renderSide(boolean slow) {
        String notice = session.notice();
        boolean asked = false;
        int cancelText = android.R.string.cancel;
        if (ClientSession.NOTICE_SIGN_IN.equals(notice)) {
            sideTitle.setText(R.string.start_sign_in);
            sideLine.setText(R.string.start_sign_in_line);
        } else if (ClientSession.NOTICE_SAVES.equals(notice)) {
            sideTitle.setText(R.string.start_which_save);
            sideLine.setText(R.string.start_which_save_line);
            cancelText = R.string.start_do_not_start;
        } else if (ClientSession.NOTICE_QUESTION.equals(notice)) {
            sideTitle.setText(R.string.start_question);
            sideLine.setText(R.string.start_question_line);
        } else if (ClientSession.NOTICE_REFUSED.equals(notice)) {
            sideTitle.setText(R.string.start_failed);
            sideLine.setText(R.string.start_refused_line);
        } else {
            asked = true;
            sideTitle.setText(getString(stepText(slow), program.name()));
            sideLine.setText(timeText(slow));
            clock.postDelayed(tick, 1000 - session.elapsedMs() % 1000);
        }
        boolean pad = GamingActivity.gamepadConnected();
        sideHide.setVisibility(asked && !pad ? View.VISIBLE : View.GONE);
        sideCancel.setText(cancelText);
        sideCancel.setVisibility(pad ? View.GONE : View.VISIBLE);
        findViewById(R.id.start_side_pad).setVisibility(pad ? View.VISIBLE : View.GONE);
        findViewById(R.id.start_side_pad_hide).setVisibility(asked ? View.VISIBLE : View.GONE);
        ((TextView) findViewById(R.id.start_side_pad_cancel)).setText(cancelText);
    }

    private int stepText(boolean slow) {
        switch (session.step()) {
            case ClientSession.UPDATING:
                return R.string.start_updating;
            case ClientSession.INSTALLING:
                return session.firstInstall() ? R.string.start_installing : R.string.start_updating;
            case ClientSession.SIGNING_IN:
                return slow ? R.string.start_still_signing_in : R.string.start_signing_in;
            case ClientSession.CHECKING:
                return slow ? R.string.start_still_checking : R.string.start_checking;
            case ClientSession.PREPARING:
                return R.string.start_preparing;
            case ClientSession.LAUNCHING:
            case ClientSession.RUNNING:
                return hasLogo || bannerOnly ? R.string.start_launching : R.string.start_launching_game;
            default:
                return slow ? R.string.start_still_starting : R.string.start_starting;
        }
    }

    private String timeText(boolean slow) {
        if (ClientSession.UPDATING.equals(session.step()) && session.totalKb() > 0) {
            return getString(R.string.start_update_line, session.doneKb() >> 10, session.totalKb() >> 10);
        }
        String time = clockText(session.elapsedMs());
        if (ClientSession.INSTALLING.equals(session.step())) {
            return session.firstInstall() ? getString(R.string.start_preparing_line, time) : time;
        }
        if (ClientSession.PREPARING.equals(session.step())) {
            String setup = session.setup();
            return setup.isEmpty() ? getString(R.string.start_preparing_line, time)
                    : getString(R.string.start_preparing_named, setup, time);
        }
        if (slow) {
            return getString(R.string.start_time_slow, time);
        }
        if (session.prepared()) {
            return time;
        }
        if (session.elapsedMs() >= usualMs + LATE_MS) {
            return getString(R.string.start_time_late, time);
        }
        return stage() < 3 && session.elapsedMs() < usualMs ? getString(R.string.start_time_of, time, clockText(usualMs)) : time;
    }

    private static String clockText(long milliseconds) {
        long seconds = milliseconds / 1000;
        return String.format(Locale.ROOT, "%d:%02d", seconds / 60, seconds % 60);
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        if (keyCode == KeyEvent.KEYCODE_BUTTON_B) {
            cancelStart();
            return true;
        }
        // A second press after Play must not end the start.
        if (keyCode == KeyEvent.KEYCODE_BUTTON_A) {
            if (event.getRepeatCount() == 0 && retry.getVisibility() == View.VISIBLE) {
                retry.performClick();
            }
            return true;
        }
        return super.onKeyDown(keyCode, event);
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        cancelStart();
    }
}
