package dev.brovan.app;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.TimeInterpolator;
import android.animation.ValueAnimator;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.IntentFilter;
import android.app.ActivityManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ShortcutInfo;
import android.content.pm.ShortcutManager;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Rect;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;
import android.text.Editable;
import android.text.SpannableString;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuItem;
import android.view.MotionEvent;
import android.view.OrientationEventListener;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.animation.PathInterpolator;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.GridLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.ColorUtils;
import androidx.interpolator.view.animation.FastOutSlowInInterpolator;
import androidx.recyclerview.widget.GridLayoutManager;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.LinearSnapHelper;
import androidx.recyclerview.widget.PagerSnapHelper;
import androidx.recyclerview.widget.RecyclerView;
import androidx.recyclerview.widget.SnapHelper;
import androidx.viewpager2.widget.ViewPager2;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.navigation.NavigationBarView;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import com.google.android.material.snackbar.Snackbar;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import dev.brovan.BrovanNative;

public class MainActivity extends AppCompatActivity {

    private static final String STATE_SCREEN = "screen";
    private static final String SHORTCUT_PREFIX = "program-";
    private static final long TAB_MOTION_MS = 300;
    private static final TimeInterpolator TAB_EASE = new FastOutSlowInInterpolator();
    private static final long SUB_PAGE_MOTION_MS = 350;
    private static final TimeInterpolator SUB_PAGE_EASE = new PathInterpolator(0.2f, 0f, 0f, 1f);
    private static final float PARALLAX = 0.25f;

    private static final int REQUEST_ISO = 3;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler installedHandler = new Handler(Looper.getMainLooper());
    private final Runnable installedPoll = this::pollInstalled;
    private Set<Integer> visibleGuestPids = Collections.emptySet();
    private final BroadcastReceiver guestChanges = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            requestInstalled();
        }
    };
    private boolean started;
    private volatile Object installedVisibilityGeneration;
    private boolean installedBusy;
    private boolean installedRequested;
    private boolean installedIncomplete;
    private boolean installedRenderPending;
    private String installedFingerprint;
    private long installedChanged;
    private long installedQueried;

    private Library library;
    private ProgramImport programImport;
    private Settings settings;
    private Palette palette;
    private View[] roleSwatches;
    private MaterialCardView[] presetChips;
    private NavigationBarView navigation;
    private FrameLayout content;
    private MaterialToolbar toolbar;
    private ProgramAdapter adapter;
    private RecyclerView programList;
    private SnapHelper snap;
    private TextView emptyTitle;
    private TextView emptyBody;
    private TextView libraryCount;
    private ImageButton libraryLayout;
    private View emptyState;
    private Uri selectedIso;
    private TextView isoLabel;
    private View isoImport;
    private TextView windowsStatus;
    private TextView runtimesStatus;
    private MaterialButton runtimesAction;
    private TextView dxvkStatus;
    private List<String> dxvkTags = Collections.emptyList();
    private View windowsHint;
    private View windowsOpenPage;
    private MaterialButton windowsChoose;
    private View runtimesNotice;
    private MaterialButton dxvkAction;
    private FileBrowser files;
    private ViewPager2 pages;
    private View[] tabPages;
    private FrameLayout settingsHost;
    private View settingsRoot;
    private View subPage;
    private int subPageId;
    private View pill;
    private float scrollPosition;
    private ValueAnimator tabMotion;
    private ValueAnimator subMotion;
    private OrientationEventListener posture;
    private GuestSpawner.Wake wake;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        settings = new Settings(this);
        palette = settings.palette();
        Theming.install(this, palette);

        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        Theming.apply(this, Palette.defaults(), palette);

        library = new Library(this);
        programImport = new ProgramImport(this, library, worker, new ProgramImport.Host() {
            @Override
            public void importStarted() {
            }

            @Override
            public void importFinished(Program program) {
                refresh();
            }

            @Override
            public void importFailed(String message) {
                snack(message);
            }
        });

        // Refreshes the guest-side files bundled in the APK, so an app update cannot leave
        // a stale Vulkan shim behind for the new emulator to load.
        worker.execute(() -> GuestAssets.deploy(this));

        content = findViewById(R.id.content);
        toolbar = findViewById(R.id.toolbar);
        toolbar.setNavigationOnClickListener(view -> closeSubPage());

        navigation = findViewById(R.id.navigation);
        navigation.setOnItemSelectedListener(item -> {
            scrollToTab(tabIndex(item.getItemId()));
            return true;
        });
        navigation.setOnItemReselectedListener(item -> {
            if (item.getItemId() == R.id.nav_settings) {
                closeSubPage();
            }
        });
        pill = findViewById(R.id.nav_pill);
        if (pill != null) {
            navigation.addOnLayoutChangeListener((view, left, top, right, bottom, oldLeft, oldTop, oldRight,
                    oldBottom) -> movePill(scrollPosition));
        }
        paintNavigationBar();

        tabPages = new View[navigation.getMenu().size()];
        if (savedInstanceState == null) {
            tabPage(tabIndex(R.id.nav_library));
        } else {
            createAllTabs();
        }

        pages = findViewById(R.id.pages);
        pages.setAdapter(new TabPages());
        pages.registerOnPageChangeCallback(new ViewPager2.OnPageChangeCallback() {
            @Override
            public void onPageScrolled(int position, float offset, int offsetPixels) {
                movePill(position + offset);
            }

            @Override
            public void onPageSelected(int position) {
                selectTab(position);
            }
        });
        keepSidewaysScrollers((RecyclerView) pages.getChildAt(0));

        openScreen(savedInstanceState == null
                ? R.id.nav_library
                : savedInstanceState.getInt(STATE_SCREEN, R.id.nav_library));

        // A fresh start builds the other tabs after the first frame, so they do not delay it.
        if (savedInstanceState == null) {
            afterFirstFrame(this::createAllTabs);
        } else {
            pages.setOffscreenPageLimit(tabPages.length - 1);
        }

        if (savedInstanceState == null && !WindowsInstall.filesPresent(this) && !settings.setupDismissed()) {
            startActivity(new Intent(this, SetupActivity.class));
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
        if (files != null) {
            files.refresh();
        }
        refreshRuntimes();
        watchHeldOrientation();
    }

    @Override
    protected void onStart() {
        super.onStart();
        if (wake == null) {
            wake = new GuestSpawner.Wake(this);
        }
        wake.start();
        started = true;
        updateInstalledVisibility();
        ContextCompat.registerReceiver(this, guestChanges, new IntentFilter(TaskbarView.ACTION_CHANGED),
                ContextCompat.RECEIVER_NOT_EXPORTED);
        installedHandler.postDelayed(installedPoll, 2000);
    }

    @Override
    protected void onStop() {
        started = false;
        updateInstalledVisibility();
        installedHandler.removeCallbacks(installedPoll);
        unregisterReceiver(guestChanges);
        super.onStop();
        wake.stop();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (posture != null) {
            posture.disable();
        }
    }

    // The player forces landscape, and auto-rotate would otherwise keep the library in the posture used for play.
    private void holdOrientation() {
        boolean landscape = getResources().getConfiguration().orientation == Configuration.ORIENTATION_LANDSCAPE;
        setRequestedOrientation(landscape
                ? ActivityInfo.SCREEN_ORIENTATION_USER_LANDSCAPE
                : ActivityInfo.SCREEN_ORIENTATION_USER_PORTRAIT);
    }

    // The hold ends once the device is held the way the screen shows, so auto-rotate takes over without a turn.
    private void watchHeldOrientation() {
        if (getRequestedOrientation() == ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED) {
            return;
        }

        if (posture == null) {
            posture = new OrientationEventListener(this) {
                @Override
                public void onOrientationChanged(int degrees) {
                    if (degrees != ORIENTATION_UNKNOWN && matchesScreen(degrees)) {
                        releaseOrientation();
                    }
                }
            };
        }

        if (posture.canDetectOrientation()) {
            posture.enable();
        } else {
            releaseOrientation();
        }
    }

    private boolean matchesScreen(int degrees) {
        int screen = getWindowManager().getDefaultDisplay().getRotation() * 90;
        int offAxis = Math.floorMod(degrees - screen, 180);
        return offAxis <= 30 || offAxis >= 150;
    }

    private void releaseOrientation() {
        posture.disable();
        posture = null;
        setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED);
    }

    private void paintNavigationBar() {
        if (navigation instanceof BottomNavigationView) {
            getWindow().setNavigationBarColor(palette.get(Palette.Role.SURFACE));
        }
    }

    private void showRuntimeBadge(boolean windowsPresent) {
        if (windowsPresent) {
            navigation.removeBadge(R.id.nav_settings);
        } else {
            navigation.getOrCreateBadge(R.id.nav_settings).setBackgroundColor(palette.get(Palette.Role.WARNING));
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        worker.shutdownNow();
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putInt(STATE_SCREEN, currentScreen());
    }

    private int currentScreen() {
        int tab = navigation.getMenu().getItem(pages.getCurrentItem()).getItemId();
        return tab == R.id.nav_settings && subPage != null ? subPageId : tab;
    }

    private void openScreen(int screen) {
        int tab = tabIndex(screen);
        if (tab == pages.getCurrentItem()) {
            selectTab(tab);
        } else {
            pages.setCurrentItem(tab, false);
        }
        if (tabOf(screen) != screen) {
            openSubPage(screen, false);
        }
    }

    private View tabPage(int index) {
        if (tabPages[index] == null) {
            tabPages[index] = createTab(navigation.getMenu().getItem(index).getItemId());
            Theming.apply(tabPages[index], Palette.defaults(), palette);
        }
        return tabPages[index];
    }

    private void createAllTabs() {
        if (isDestroyed()) {
            return;
        }
        boolean settingsBuilt = settingsRoot != null;
        for (int i = 0; i < tabPages.length; i++) {
            tabPage(i);
        }
        if (!settingsBuilt) {
            refreshRuntimes();
        }
        if (pages != null) {
            pages.setOffscreenPageLimit(tabPages.length - 1);
        }
    }

    private void afterFirstFrame(Runnable task) {
        View decor = getWindow().getDecorView();
        decor.getViewTreeObserver().addOnPreDrawListener(new ViewTreeObserver.OnPreDrawListener() {
            @Override
            public boolean onPreDraw() {
                decor.getViewTreeObserver().removeOnPreDrawListener(this);
                decor.post(task);
                return true;
            }
        });
    }

    private View createTab(int id) {
        if (id == R.id.nav_files) {
            files = new FileBrowser(this, worker, palette);
            return files.create(content);
        }
        if (id == R.id.nav_settings) {
            settingsRoot = createSettings();
            settingsHost = new FrameLayout(this);
            settingsHost.addView(settingsRoot);
            return settingsHost;
        }
        return createLibrary();
    }

    private final class TabPages extends RecyclerView.Adapter<RecyclerView.ViewHolder> {
        @Override
        public int getItemCount() {
            return tabPages.length;
        }

        @Override
        public int getItemViewType(int position) {
            return position;
        }

        @NonNull
        @Override
        public RecyclerView.ViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View page = tabPage(viewType);
            page.setLayoutParams(new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT));
            return new RecyclerView.ViewHolder(page) {
            };
        }

        @Override
        public void onBindViewHolder(@NonNull RecyclerView.ViewHolder holder, int position) {
        }
    }

    private void selectTab(int position) {
        updateInstalledVisibility();
        MenuItem item = navigation.getMenu().getItem(position);
        if (!item.isChecked()) {
            item.setChecked(true);
        }
        showTitle();

        int tab = item.getItemId();
        if (tab == R.id.nav_library) {
            requestInstalled();
        }
        if (tab == R.id.nav_files) {
            files.refresh();
        } else if (tab == R.id.nav_settings) {
            refreshRuntimes();
        }
    }

    private void showTitle() {
        int screen = currentScreen();
        boolean nested = tabOf(screen) != screen;
        toolbar.setVisibility(nested ? View.VISIBLE : View.GONE);
        if (nested != (toolbar.getNavigationIcon() != null)) {
            toolbar.setNavigationIcon(nested ? ContextCompat.getDrawable(this, R.drawable.ic_back) : null);
        }

        if (screen == R.id.nav_theme) {
            toolbar.setTitle(R.string.nav_theme);
        } else if (screen == R.id.nav_about) {
            toolbar.setTitle(R.string.nav_about);
        } else {
            toolbar.setTitle(navigation.getMenu().findItem(screen).getTitle());
        }
    }

    // The target page slides in beside the current one, so a far tap never shows the pages in between.
    private void scrollToTab(int index) {
        if (tabMotion != null) {
            tabMotion.end();
        }

        int from = pages.getCurrentItem();
        if (index == from) {
            return;
        }
        if (Math.abs(scrollPosition - from) > 0.001f) {
            pages.setCurrentItem(index, true);
            return;
        }

        View leaving = tabPage(from);
        View arriving = tabPage(index);
        float width = pages.getWidth();
        float direction = index > from ? 1f : -1f;
        float arrivingStart = direction * width - (index - from) * width;

        showPagesBetween(from, index, View.INVISIBLE);
        pages.setUserInputEnabled(false);

        tabMotion = animation(TAB_MOTION_MS, TAB_EASE, progress -> {
            float shift = -direction * width * progress;
            leaving.setTranslationX(shift);
            arriving.setTranslationX(arrivingStart + shift);
            movePill(from + (index - from) * progress);
        }, () -> {
            leaving.setTranslationX(0f);
            arriving.setTranslationX(0f);
            showPagesBetween(from, index, View.VISIBLE);
            pages.setUserInputEnabled(true);
            pages.setCurrentItem(index, false);
            tabMotion = null;
        });
        tabMotion.start();
    }

    private void showPagesBetween(int from, int to, int visibility) {
        for (int i = Math.min(from, to) + 1; i < Math.max(from, to); i++) {
            tabPage(i).setVisibility(visibility);
        }
    }

    private interface Frame {
        void draw(float progress);
    }

    private static ValueAnimator animation(long durationMs, TimeInterpolator ease, Frame frame, Runnable end) {
        ValueAnimator animation = ValueAnimator.ofFloat(0f, 1f);
        animation.setDuration(durationMs);
        animation.setInterpolator(ease);
        animation.addUpdateListener(update -> frame.draw(update.getAnimatedFraction()));
        animation.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(Animator animator) {
                end.run();
            }
        });
        return animation;
    }

    private void movePill(float position) {
        scrollPosition = position;
        if (pill == null) {
            return;
        }

        float slot = navigation.getWidth() / (float) tabPages.length;
        pill.setTranslationX(slot * (position + 0.5f) - pill.getWidth() / 2f);
    }

    private void keepSidewaysScrollers(RecyclerView strip) {
        strip.addOnItemTouchListener(new RecyclerView.SimpleOnItemTouchListener() {
            @Override
            public boolean onInterceptTouchEvent(@NonNull RecyclerView view, @NonNull MotionEvent event) {
                if (event.getActionMasked() == MotionEvent.ACTION_DOWN
                        && scrollsSideways(view, event.getX(), event.getY())) {
                    view.requestDisallowInterceptTouchEvent(true);
                }
                return false;
            }
        });
    }

    private static boolean scrollsSideways(View view, float x, float y) {
        if (!(view instanceof ViewGroup)) {
            return false;
        }

        ViewGroup group = (ViewGroup) view;
        for (int i = group.getChildCount() - 1; i >= 0; i--) {
            View child = group.getChildAt(i);
            float childX = x + group.getScrollX() - child.getLeft() - child.getTranslationX();
            float childY = y + group.getScrollY() - child.getTop() - child.getTranslationY();
            if (child.getVisibility() != View.VISIBLE || childX < 0 || childY < 0
                    || childX >= child.getWidth() || childY >= child.getHeight()) {
                continue;
            }
            return child.canScrollHorizontally(1) || child.canScrollHorizontally(-1)
                    || scrollsSideways(child, childX, childY);
        }
        return false;
    }

    private void openSubPage(int id, boolean animate) {
        if (subMotion != null) {
            subMotion.end();
        }

        View sub = id == R.id.nav_theme ? createTheme() : createAbout();
        Theming.apply(sub, Palette.defaults(), palette);
        settingsHost.addView(sub);
        subPage = sub;
        subPageId = id;
        showTitle();

        if (animate) {
            slideSubPage(sub, true);
        } else {
            settingsRoot.setVisibility(View.INVISIBLE);
        }
    }

    private void closeSubPage() {
        if (subPage == null) {
            return;
        }
        if (subMotion != null) {
            subMotion.end();
        }

        View sub = subPage;
        subPage = null;
        showTitle();
        settingsRoot.setVisibility(View.VISIBLE);
        slideSubPage(sub, false);
    }

    private void slideSubPage(View sub, boolean opening) {
        float width = settingsHost.getWidth();
        Frame frame = progress -> {
            float open = opening ? progress : 1f - progress;
            sub.setTranslationX(width * (1f - open));
            settingsRoot.setTranslationX(-width * PARALLAX * open);
        };
        frame.draw(0f);

        ValueAnimator motion = animation(SUB_PAGE_MOTION_MS, SUB_PAGE_EASE, frame, () -> {
            settingsRoot.setTranslationX(0f);
            if (opening) {
                settingsRoot.setVisibility(View.INVISIBLE);
            } else {
                settingsHost.removeView(sub);
            }
            subMotion = null;
        });
        subMotion = motion;

        if (!opening) {
            motion.start();
            return;
        }

        // Building the page costs the first frame, so the motion starts once it is laid out.
        sub.getViewTreeObserver().addOnPreDrawListener(new ViewTreeObserver.OnPreDrawListener() {
            @Override
            public boolean onPreDraw() {
                sub.getViewTreeObserver().removeOnPreDrawListener(this);
                if (subMotion == motion) {
                    motion.start();
                }
                return true;
            }
        });
    }

    private void refreshRuntimes() {
        boolean windows = WindowsInstall.filesPresent(this);
        showRuntimeBadge(windows);
        if (settingsRoot == null) {
            return;
        }
        showStatus(windowsStatus, windows);
        windowsHint.setVisibility(windows ? View.GONE : View.VISIBLE);
        windowsOpenPage.setVisibility(windows ? View.GONE : View.VISIBLE);
        windowsChoose.setVisibility(windows ? View.GONE : View.VISIBLE);
        showRuntimeState(runtimesStatus, runtimesAction);
        showDxvkState(dxvkStatus, dxvkAction);
    }

    private static int tabOf(int screen) {
        return screen == R.id.nav_theme || screen == R.id.nav_about ? R.id.nav_settings : screen;
    }

    private int tabIndex(int screen) {
        int tab = tabOf(screen);
        Menu tabs = navigation.getMenu();
        for (int i = 0; i < tabs.size(); i++) {
            if (tabs.getItem(i).getItemId() == tab) {
                return i;
            }
        }
        return 0;
    }

    private View createLibrary() {
        View view = LayoutInflater.from(this).inflate(R.layout.screen_library, content, false);

        emptyState = view.findViewById(R.id.empty);
        emptyTitle = view.findViewById(R.id.empty_title);
        emptyBody = view.findViewById(R.id.empty_body);
        libraryCount = view.findViewById(R.id.list_count);
        libraryLayout = view.findViewById(R.id.library_layout);
        libraryLayout.setVisibility(View.VISIBLE);
        libraryLayout.setOnClickListener(button -> showStyles());

        programList = view.findViewById(R.id.apps);
        adapter = new ProgramAdapter(new File(getCacheDir(), "icons"),
                GuestAssets.systemResource(this, "imageres.dll.mun"), palette, new ProgramAdapter.Listener() {
            @Override
            public void onLaunch(Program program) {
                launch(program);
            }

            @Override
            public void onActions(Program program) {
                showProgramActions(program);
            }

            @Override
            public boolean unprotected(Program program) {
                return new ProgramSettings(library, program, settings).unprotected();
            }
        });
        programList.setAdapter(adapter);
        RowDivider.showHeaderEdge(programList, view.findViewById(R.id.header_edge));
        programList.addItemDecoration(new RowDivider(palette,
                () -> adapter.style().rows() ? 16 + adapter.style().artDp() + 16 : -1));
        applyLibraryStyle(ProgramAdapter.Style.of(settings.libraryStyle()));

        view.findViewById(R.id.list_add).setOnClickListener(button -> programImport.show());
        bindSearch(view);
        return view;
    }

    private void bindSearch(View view) {
        EditText search = view.findViewById(R.id.list_search);
        View clear = view.findViewById(R.id.list_search_clear);

        search.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence text, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence text, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable text) {
                clear.setVisibility(text.length() == 0 ? View.GONE : View.VISIBLE);
                adapter.search(text.toString());
                showEmptyState();
            }
        });

        clear.setOnClickListener(button -> search.setText(""));
    }

    private void showStyles() {
        ProgramAdapter.Style[] styles = ProgramAdapter.Style.values();

        GridLayout grid = new GridLayout(this);
        grid.setColumnCount(2);
        grid.setPadding(dp(18), dp(6), dp(18), dp(2));

        AlertDialog[] dialog = new AlertDialog[1];

        for (int i = 0; i < styles.length; i++) {
            int index = i;
            View option = styleOption(styles[i]);
            option.setOnClickListener(view -> {
                settings.setLibraryStyle(styles[index].saved());
                applyLibraryStyle(styles[index]);
                TextView label = subPage == null ? null : subPage.findViewById(R.id.library_style);
                if (label != null) {
                    label.setText(styles[index].labelId());
                }
                dialog[0].dismiss();
            });

            GridLayout.LayoutParams params = new GridLayout.LayoutParams();
            params.width = 0;
            params.columnSpec = GridLayout.spec(i % 2, 1f);
            params.rowSpec = GridLayout.spec(i / 2);
            params.setMargins(dp(5), dp(5), dp(5), dp(5));
            grid.addView(option, params);
        }

        dialog[0] = Theming.dialog(this)
                .setTitle(R.string.library_style)
                .setView(grid)
                .setNegativeButton(android.R.string.cancel, null)
                .create();

        dialog[0].show();
    }

    private View styleOption(ProgramAdapter.Style style) {
        boolean chosen = style == adapter.style();
        int accent = palette.get(chosen ? Palette.Role.ACCENT : Palette.Role.TEXT_SECONDARY);

        MaterialCardView card = new MaterialCardView(this);
        card.setCardBackgroundColor(palette.get(
                chosen ? Palette.Role.SURFACE_VARIANT : Palette.Role.SURFACE));
        card.setRadius(dp(16));
        card.setCardElevation(0f);
        card.setStrokeWidth(dp(chosen ? 2 : 1));
        card.setStrokeColor(chosen ? accent : palette.get(Palette.Role.OUTLINE));
        card.setClickable(true);
        card.setFocusable(true);

        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setGravity(Gravity.CENTER_HORIZONTAL);
        body.setPadding(dp(12), dp(14), dp(12), dp(12));

        ImageView preview = new ImageView(this);
        preview.setImageResource(style.previewId());
        preview.setImageTintList(ColorStateList.valueOf(accent));
        body.addView(preview, new LinearLayout.LayoutParams(dp(54), dp(40)));

        TextView label = new TextView(this);
        label.setText(style.labelId());
        label.setTextSize(13f);
        label.setTextColor(palette.get(chosen ? Palette.Role.TEXT_PRIMARY : Palette.Role.TEXT_SECONDARY));

        LinearLayout.LayoutParams labelParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        labelParams.topMargin = dp(10);
        body.addView(label, labelParams);

        card.addView(body);
        return card;
    }

    private void applyLibraryStyle(ProgramAdapter.Style style) {
        adapter.setStyle(style);
        libraryLayout.setImageResource(style.previewId());

        programList.setLayoutManager(style.horizontal()
                ? new LinearLayoutManager(this, RecyclerView.HORIZONTAL, false)
                : new GridLayoutManager(this, style.columns(widthDp())));

        if (snap != null) {
            snap.attachToRecyclerView(null);
            snap = null;
        }

        programList.removeOnScrollListener(centreFocus);

        if (style == ProgramAdapter.Style.CAROUSEL) {
            snap = new PagerSnapHelper();
        } else if (style == ProgramAdapter.Style.SHELF) {
            snap = new LinearSnapHelper();
            programList.addOnScrollListener(centreFocus);
        }

        if (snap != null) {
            snap.attachToRecyclerView(programList);
        }

        applyListBounds(style);
    }

    private void applyListBounds(ProgramAdapter.Style style) {
        boolean band = style == ProgramAdapter.Style.SHELF;

        FrameLayout.LayoutParams bounds = (FrameLayout.LayoutParams) programList.getLayoutParams();
        bounds.height = band ? FrameLayout.LayoutParams.WRAP_CONTENT : FrameLayout.LayoutParams.MATCH_PARENT;
        bounds.gravity = band ? Gravity.CENTER_VERTICAL : Gravity.TOP;
        programList.setLayoutParams(bounds);

        if (!style.horizontal()) {
            int side = style.rows() ? 0 : dp(12);
            programList.setPadding(side, dp(4), side, dp(16));
            return;
        }

        programList.setPadding(0, 0, 0, 0);
        programList.post(() -> {
            int side = Math.max(0, (programList.getWidth() - style.pageWidth(programList.getWidth())) / 2);
            programList.setPadding(side, 0, side, 0);
            centreFocus.onScrolled(programList, 0, 0);
        });
    }

    private void bindRuntimes(View view) {
        windowsStatus = view.findViewById(R.id.windows_status);
        MaterialButton install = view.findViewById(R.id.windows_install);
        LinearProgressIndicator bar = view.findViewById(R.id.windows_progress);
        TextView detail = view.findViewById(R.id.windows_progress_text);
        MaterialButton openPage = view.findViewById(R.id.windows_open_page);
        MaterialButton choose = view.findViewById(R.id.windows_choose);
        windowsHint = view.findViewById(R.id.windows_hint);
        windowsOpenPage = openPage;
        windowsChoose = choose;
        runtimesNotice = view.findViewById(R.id.windows_runtimes_notice);
        runtimesAction = view.findViewById(R.id.windows_runtimes);
        runtimesStatus = view.findViewById(R.id.windows_runtimes_status);
        LinearProgressIndicator runtimesBar = view.findViewById(R.id.windows_runtimes_progress);
        TextView runtimesDetail = view.findViewById(R.id.windows_runtimes_progress_text);

        isoLabel = detail;
        isoImport = install;

        openPage.setOnClickListener(button -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(getString(R.string.windows_download_url))));
            } catch (ActivityNotFoundException missing) {
                snack(getString(R.string.no_browser));
            }
        });

        choose.setOnClickListener(button -> chooseWindowsMedia());
        view.findViewById(R.id.windows_row).setOnClickListener(row -> {
            if (!WindowsInstall.filesPresent(this)) {
                chooseWindowsMedia();
                return;
            }
            String[] actions = {getString(R.string.windows_replace), getString(R.string.windows_open_page)};
            Theming.dialog(this).setTitle(R.string.windows_title).setItems(actions, (dialog, index) -> {
                if (index == 0) {
                    chooseWindowsMedia();
                } else {
                    openPage.performClick();
                }
            }).show();
        });
        view.findViewById(R.id.windows_runtimes_row).setOnClickListener(row -> {
            if (!WindowsInstall.runtimesPresent(this)) {
                runtimesAction.performClick();
                return;
            }
            String[] actions = {getString(R.string.runtime_update)};
            Theming.dialog(this).setTitle(R.string.windows_runtimes_title)
                    .setItems(actions, (dialog, index) -> runtimesAction.performClick()).show();
        });

        bindDxvk(view);

        runtimesAction.setOnClickListener(button -> {
            startInstall(runtimesBar, runtimesDetail, R.string.windows_runtimes_working);
            WindowsInstall.runtimes(this, worker, new WindowsInstall.Listener() {
                @Override
                public void onProgress(long filesDone, long filesTotal, long bytesDone, long bytesTotal) {
                    // The package sizes are only known once the Visual Studio manifest is in, so the download
                    // runs indeterminate until the native side reports a byte total.
                    if (bytesTotal <= 0) {
                        runtimesDetail.setText(getString(R.string.setup_progress_downloaded, bytesDone >> 20));
                        return;
                    }

                    advance(runtimesBar, bytesDone, bytesTotal);
                    runtimesDetail.setText(getString(R.string.setup_progress_bytes, bytesDone >> 20, bytesTotal >> 20));
                }

                @Override
                public void onFinished(int result) {
                    finishInstall(runtimesBar, runtimesDetail, result, R.string.windows_runtimes_done,
                            R.string.windows_failed);
                    showRuntimeState(runtimesStatus, runtimesAction);
                }
            });
        });

        install.setOnClickListener(button -> {
            if (selectedIso == null) {
                snack(getString(R.string.windows_needs_media));
                return;
            }

            startInstall(bar, detail, R.string.windows_working);
            WindowsInstall.windows(this, worker, selectedIso, new WindowsInstall.Listener() {
                @Override
                public void onProgress(long filesDone, long filesTotal, long bytesDone, long bytesTotal) {
                    if (filesTotal <= 0) {
                        return;
                    }

                    advance(bar, filesDone, filesTotal);
                    detail.setText(getString(R.string.setup_progress_files,
                            filesDone, filesTotal, bytesDone >> 20, bytesTotal >> 20));
                }

                @Override
                public void onFinished(int result) {
                    finishInstall(bar, detail, result, R.string.windows_done, R.string.windows_failed);
                    refreshRuntimes();
                }
            });
        });
    }

    private void chooseWindowsMedia() {
        pick(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*"), REQUEST_ISO);
    }

    private void startInstall(LinearProgressIndicator bar, TextView detail, int messageId) {
        setRuntimeActions(false);
        bar.setIndeterminate(true);
        bar.setVisibility(View.VISIBLE);
        detail.setVisibility(View.VISIBLE);
        detail.setText(messageId);
    }

    private void finishInstall(LinearProgressIndicator bar, TextView detail, int result, int doneId, int failedId) {
        setRuntimeActions(true);
        bar.setVisibility(View.GONE);
        detail.setText(result == BrovanNative.STATUS_OK ? doneId : failedId);
    }

    private void setRuntimeActions(boolean enabled) {
        isoImport.setEnabled(enabled);
        runtimesAction.setEnabled(enabled);
        dxvkAction.setEnabled(enabled);
    }

    private void advance(LinearProgressIndicator bar, long done, long total) {
        if (bar.isIndeterminate()) {
            bar.setIndeterminate(false);
            bar.setMax(1000);
        }

        bar.setProgressCompat((int) (done * 1000 / total), true);
    }

    private void showRuntimeState(TextView status, MaterialButton action) {
        boolean present = WindowsInstall.runtimesPresent(this);

        showStatus(status, present);
        runtimesNotice.setVisibility(present ? View.GONE : View.VISIBLE);
        action.setVisibility(present ? View.GONE : View.VISIBLE);
        action.setText(present ? R.string.runtime_update : R.string.runtime_install);
        action.setContentDescription(getString(present ? R.string.windows_runtimes_again : R.string.windows_runtimes));
    }

    private void showStatus(TextView chip, boolean present) {
        showStatus(chip, present, getString(present ? R.string.runtime_installed : R.string.runtime_missing));
    }

    private void showStatus(TextView chip, boolean present, CharSequence text) {
        chip.setText(text);
        chip.setTextColor(present ? ColorUtils.setAlphaComponent(palette.get(Palette.Role.TEXT_PRIMARY), 204)
                : palette.get(Palette.Role.WARNING));
    }

    private final RecyclerView.OnScrollListener centreFocus = new RecyclerView.OnScrollListener() {
        @Override
        public void onScrolled(@NonNull RecyclerView list, int dx, int dy) {
            float centre = list.getWidth() / 2f;
            if (centre <= 0f) {
                return;
            }

            for (int i = 0; i < list.getChildCount(); i++) {
                View child = list.getChildAt(i);
                float offset = Math.abs(centre - (child.getLeft() + child.getRight()) / 2f);
                float away = Math.min(1f, offset / centre);

                child.setScaleX(1f - away * 0.14f);
                child.setScaleY(1f - away * 0.14f);
                child.setAlpha(1f - away * 0.4f);
            }
        }
    };

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private int widthDp() {
        return (int) (getResources().getDisplayMetrics().widthPixels
                / getResources().getDisplayMetrics().density);
    }

    private void refresh() {
        renderLibrary();
        requestInstalled();
    }

    private void requestInstalled() {
        installedRequested = true;
        sampleInstalled();
    }

    private void pollInstalled() {
        if (libraryVisible()) {
            Set<Integer> active = activeGuestPids();
            if (active != null) {
                installedRequested |= !active.containsAll(visibleGuestPids);
                visibleGuestPids = active;
            }
            sampleInstalled();
        }
        installedHandler.postDelayed(installedPoll, 2000);
    }

    private boolean libraryVisible() {
        return started && adapter != null && pages != null && currentScreen() == R.id.nav_library;
    }

    private void updateInstalledVisibility() {
        if (!libraryVisible()) {
            installedVisibilityGeneration = null;
        } else if (installedVisibilityGeneration == null) {
            installedVisibilityGeneration = new Object();
        }
    }

    private void sampleInstalled() {
        updateInstalledVisibility();
        Object generation = installedVisibilityGeneration;
        if (generation == null) {
            return;
        }
        if (installedRenderPending) {
            renderLibrary();
        }
        if (installedBusy) {
            return;
        }
        installedBusy = true;
        String base = getFilesDir().getAbsolutePath();
        worker.execute(() -> {
            String fingerprint = null;
            try {
                fingerprint = BrovanNative.installedFingerprint(base);
            } catch (LinkageError | RuntimeException failure) {
                Log.w("Brovan", "Could not sample the installed-program catalog.", failure);
            }
            String result = fingerprint;
            runOnUiThread(() -> installedSampled(base, result, generation));
        });
    }

    private void installedSampled(String base, String fingerprint, Object generation) {
        if (installedVisibilityGeneration != generation) {
            installedBusy = false;
            return;
        }

        long now = SystemClock.elapsedRealtime();
        if (installedFingerprint != null && !installedFingerprint.equals(fingerprint)) {
            installedChanged = now;
        }
        installedFingerprint = fingerprint;
        if (!installedRequested && !installedIncomplete && !library.installedConfirmationDue(now) && now - installedQueried < 60000
                && (installedChanged == 0 || now - installedChanged < 2000)) {
            installedBusy = false;
            return;
        }

        installedRequested = false;
        installedChanged = 0;
        installedQueried = now;
        worker.execute(() -> {
            boolean changed = false;
            boolean complete = false;
            try {
                String json = BrovanNative.listInstalled(base);
                if (json != null && installedVisibilityGeneration == generation) {
                    JSONObject catalog = new JSONObject(json);
                    changed = library.reconcileInstalled(catalog, SystemClock.elapsedRealtime(),
                            () -> installedVisibilityGeneration == generation);
                    complete = catalog.getBoolean("complete");
                }
            } catch (JSONException | IOException | LinkageError | RuntimeException failure) {
                Log.w("Brovan", "Could not refresh the installed-program catalog.", failure);
            }
            boolean update = changed;
            boolean incomplete = !complete;
            runOnUiThread(() -> {
                installedBusy = false;
                if (installedVisibilityGeneration == generation) {
                    installedIncomplete = incomplete;
                } else {
                    installedRequested = true;
                }
                installedRenderPending |= update;
                if (installedRenderPending && libraryVisible() && !isDestroyed()) {
                    renderLibrary();
                }
            });
        });
    }

    private Set<Integer> activeGuestPids() {
        ActivityManager manager = getSystemService(ActivityManager.class);
        List<ActivityManager.RunningAppProcessInfo> running = manager == null ? null : manager.getRunningAppProcesses();
        if (running == null) {
            return null;
        }

        String guestName = getPackageName() + ":guest";
        Set<Integer> active = new HashSet<>();
        for (ActivityManager.RunningAppProcessInfo process : running) {
            if (guestName.equals(process.processName)) {
                active.add(process.pid);
            }
        }
        return active;
    }

    private void renderLibrary() {
        installedRenderPending = false;
        try {
            Set<Integer> active = activeGuestPids();
            if (active != null) {
                library.checkRuns(active);
            }
            List<Program> programs = library.list();
            adapter.submit(programs);
            libraryCount.setText(getResources().getQuantityString(R.plurals.library_count, programs.size(),
                    programs.size()));
            showEmptyState();
        } catch (IOException failure) {
            snack(failure.getMessage());
        }
    }

    private void showEmptyState() {
        boolean empty = adapter.getItemCount() == 0;
        emptyState.setVisibility(empty ? View.VISIBLE : View.GONE);

        if (!empty) {
            return;
        }

        boolean nothingImported = adapter.isLibraryEmpty();
        emptyTitle.setText(nothingImported ? R.string.library_empty_title : R.string.library_search_empty_title);
        emptyBody.setText(nothingImported ? R.string.library_empty_body : R.string.library_search_empty_body);
    }

    private void pick(Intent intent, int requestCode) {
        try {
            startActivityForResult(intent, requestCode);
        } catch (ActivityNotFoundException missing) {
            snack(getString(R.string.setup_no_picker));
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        if (requestCode == FileBrowser.REQUEST_IMPORT || requestCode == FileBrowser.REQUEST_EXPORT) {
            if (resultCode == RESULT_OK) {
                files.onPicked(requestCode, data);
            }
            return;
        }

        if (programImport.onActivityResult(requestCode, resultCode, data)) {
            return;
        }

        if (resultCode != RESULT_OK || data == null || data.getData() == null) {
            return;
        }

        Uri uri = data.getData();

        if (requestCode == REQUEST_ISO) {
            selectedIso = uri;
            isoLabel.setVisibility(View.VISIBLE);
            isoLabel.setText(getString(R.string.windows_chosen, uri.getLastPathSegment()));
            isoImport.setVisibility(View.VISIBLE);
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        programImport.onRequestPermissionsResult(requestCode);
    }

    private void openProfile(Program program) {
        startActivity(new Intent(this, ProfileActivity.class)
                .putExtra(ProgramSettings.EXTRA_PROFILE_ID, program.id()));
    }

    private void showProgramActions(Program program) {
        boolean failed = !program.lastFailure().isEmpty() || !program.sessions().isEmpty();
        SpannableString remove = new SpannableString(getString(R.string.library_remove));
        remove.setSpan(new ForegroundColorSpan(getColor(R.color.log_error)), 0, remove.length(), 0);
        List<CharSequence> actions = new ArrayList<>();
        List<Runnable> handlers = new ArrayList<>();
        actions.add(primaryText(getString(R.string.program_settings)));
        handlers.add(() -> openProfile(program));
        actions.add(primaryText(getString(R.string.program_add_to_home)));
        handlers.add(() -> pinShortcut(program));
        if (failed) {
            actions.add(primaryText(getString(R.string.program_last_run)));
            handlers.add(() -> new RunsSheet(this, worker, program).show());
        }
        if (!program.installed()) {
            actions.add(remove);
            handlers.add(() -> confirmRemove(program));
        }
        Theming.dialog(this)
                .setTitle(program.name())
                .setItems(actions.toArray(new CharSequence[0]), (dialog, index) -> handlers.get(index).run())
                .show();
    }

    private static String shortcutId(Program program) {
        return SHORTCUT_PREFIX + program.id();
    }

    private void pinShortcut(Program program) {
        ShortcutManager shortcuts = getSystemService(ShortcutManager.class);
        if (shortcuts == null || !shortcuts.isRequestPinShortcutSupported()) {
            snack(getString(R.string.shortcut_unsupported));
            return;
        }

        worker.execute(() -> {
            Bitmap art = ExeIcon.extract(program.executable());
            runOnUiThread(() -> {
                if (isDestroyed()) {
                    return;
                }

                ShortcutInfo info = new ShortcutInfo.Builder(this, shortcutId(program))
                        .setShortLabel(program.name())
                        .setLongLabel(program.name())
                        .setIcon(art == null ? Icon.createWithResource(this, R.mipmap.ic_launcher) : shortcutIcon(art))
                        .setIntent(ShortcutActivity.intentFor(this, program))
                        .build();
                try {
                    shortcuts.requestPinShortcut(info, null);
                } catch (IllegalStateException | IllegalArgumentException refused) {
                    snack(getString(R.string.shortcut_unsupported));
                }
            });
        });
    }

    // An adaptive icon shows only its middle two thirds.
    private Icon shortcutIcon(Bitmap art) {
        int size = 216;
        int inner = size * 2 / 3;
        Bitmap tile = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(tile);
        canvas.drawColor(palette.get(Palette.Role.SURFACE));
        int left = (size - inner) / 2;
        canvas.drawBitmap(art, null, new Rect(left, left, left + inner, left + inner),
                new Paint(Paint.FILTER_BITMAP_FLAG));
        return Icon.createWithAdaptiveBitmap(tile);
    }

    private CharSequence primaryText(String text) {
        SpannableString item = new SpannableString(text);
        item.setSpan(new ForegroundColorSpan(palette.get(Palette.Role.TEXT_PRIMARY)), 0, item.length(), 0);
        return item;
    }

    private void confirmRemove(Program program) {
        AlertDialog confirm = Theming.dialog(this)
                .setTitle(getString(R.string.library_remove_title, program.name()))
                .setMessage(program.linked() ? R.string.library_remove_linked_body : R.string.library_remove_body)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.library_remove, (dialog, which) -> remove(program))
                .show();
        confirm.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(getColor(R.color.log_error));
    }

    private void remove(Program program) {
        worker.execute(() -> {
            try {
                library.remove(program);
                ShortcutManager shortcuts = getSystemService(ShortcutManager.class);
                if (shortcuts != null) {
                    shortcuts.disableShortcuts(Collections.singletonList(shortcutId(program)), getString(R.string.shortcut_program_gone));
                }
                runOnUiThread(() -> {
                    if (!isDestroyed()) {
                        refresh();
                    }
                });
            } catch (IOException failure) {
                runOnUiThread(() -> snack(failure.getMessage()));
            }
        });
    }

    private void launch(Program program) {
        try {
            Intent player = PlayerActivity.intentFor(this, program, settings);
            holdOrientation();
            startActivity(player);
        } catch (IOException failure) {
            snack(failure.getMessage());
        }
    }

    private View createSettings() {
        View view = LayoutInflater.from(this).inflate(R.layout.screen_settings, content, false);
        choice(view, R.id.network, getResources().getStringArray(R.array.network_modes), settings.network(),
                settings::setNetwork);
        choice(view, R.id.controls, getResources().getStringArray(R.array.control_schemes), settings.controlScheme(),
                settings::setControlScheme);
        choice(view, R.id.pointer, getResources().getStringArray(R.array.pointer_modes), settings.pointerMode(),
                settings::setPointerMode);
        choice(view, R.id.render_scale, getResources().getStringArray(R.array.render_scales), settings.renderScale(),
                settings::setRenderScale);
        choice(view, R.id.display_scale, Settings.displayScaleLabels(this), settings.displayScale(),
                settings::setDisplayScale);
        choice(view, R.id.low_memory, getResources().getStringArray(R.array.low_memory_levels), settings.lowMemory(),
                settings::setLowMemory);
        choice(view, R.id.cores, Settings.coreLabels(), settings.cores(), settings::setCores);
        choice(view, R.id.engine, getResources().getStringArray(R.array.engine_defaults),
                settings.engine() == Settings.ENGINE_FAST ? 0 : 1,
                index -> settings.setEngine(Settings.DEFAULT_ENGINES[index]));
        view.findViewById(R.id.edit_controls).setOnClickListener(button ->
                startActivity(new Intent(this, ControlsActivity.class)));
        bindSwitch(view, R.id.jit_cache, settings.jitCache(), settings::setJitCache);
        bindSwitch(view, R.id.relax_vulkan, settings.relaxVulkan(), settings::setRelaxVulkan);
        bindSwitch(view, R.id.rumble, settings.rumble(), settings::setRumble);
        bindSwitch(view, R.id.sustained, settings.sustainedPerformance(), settings::setSustainedPerformance);
        bindSwitch(view, R.id.show_fps, settings.showFps(), settings::setShowFps);
        bindSwitch(view, R.id.developer, settings.developerMode(), settings::setDeveloperMode);
        view.findViewById(R.id.nav_theme).setOnClickListener(row -> openSubPage(R.id.nav_theme, true));
        view.findViewById(R.id.nav_about).setOnClickListener(row -> openSubPage(R.id.nav_about, true));
        bindRuntimes(view);
        return view;
    }

    private void bindSwitch(View view, int id, boolean checked, Consumer<Boolean> onChange) {
        MaterialSwitch toggle = view.findViewById(id);
        toggle.setChecked(checked);
        toggle.setOnCheckedChangeListener((button, value) -> onChange.accept(value));
        ((View) toggle.getParent()).setOnClickListener(row -> toggle.toggle());
    }

    private void choice(View view, int id, String[] labels, int selected, IntConsumer onChange) {
        TextView value = view.findViewById(id);
        int initial = Math.max(0, Math.min(selected, labels.length - 1));
        value.setText(labels[initial]);
        value.setTag(initial);
        View row = (View) value.getParent().getParent();
        row.setFocusable(true);
        row.setOnClickListener(clicked -> Theming.rowDialog(value)
                .setSingleChoiceItems(labels, (int) value.getTag(), (dialog, position) -> {
                    value.setText(labels[position]);
                    value.setTag(position);
                    onChange.accept(position);
                    dialog.dismiss();
                }).setNegativeButton(android.R.string.cancel, null).show());
    }

    private void bindDxvk(View view) {
        dxvkStatus = view.findViewById(R.id.dxvk_status);
        dxvkAction = view.findViewById(R.id.dxvk_install);
        LinearProgressIndicator bar = view.findViewById(R.id.dxvk_progress);
        TextView detail = view.findViewById(R.id.dxvk_progress_text);

        boolean[] requested = {false};
        view.findViewById(R.id.dxvk_row).setOnClickListener(row -> {
            if (requested[0]) {
                pickDxvkVersion();
                return;
            }
            requested[0] = true;
            worker.execute(() -> {
                List<String> tags = Dxvk.versions();
                runOnUiThread(() -> {
                    if (!dxvkStatus.isAttachedToWindow()) {
                        return;
                    }
                    dxvkTags = tags;
                    if (tags.isEmpty()) {
                        detail.setVisibility(View.VISIBLE);
                        detail.setText(R.string.settings_dxvk_offline);
                    }
                    pickDxvkVersion();
                });
            });
        });

        dxvkAction.setOnClickListener(button -> {
            startInstall(bar, detail, R.string.settings_dxvk_working);
            WindowsInstall.dxvk(this, worker, settings.dxvkVersion(), new WindowsInstall.Listener() {
                @Override
                public void onProgress(long filesDone, long filesTotal, long bytesDone, long bytesTotal) {
                    if (bytesTotal <= 0) {
                        detail.setText(getString(R.string.setup_progress_downloaded, bytesDone >> 20));
                        return;
                    }

                    advance(bar, bytesDone, bytesTotal);
                    detail.setText(getString(R.string.setup_progress_bytes, bytesDone >> 20, bytesTotal >> 20));
                }

                @Override
                public void onFinished(int result) {
                    finishInstall(bar, detail, result, R.string.settings_dxvk_done, R.string.settings_dxvk_failed);
                    showDxvkState(dxvkStatus, dxvkAction);
                }
            });
        });
    }

    private void pickDxvkVersion() {
        List<String> labels = new ArrayList<>();
        labels.add(getString(R.string.settings_dxvk_version_latest));

        String chosen = settings.dxvkVersion();
        if (!chosen.isEmpty() && !dxvkTags.contains(chosen)) {
            labels.add(chosen);
        }
        labels.addAll(dxvkTags);

        Theming.rowDialog(dxvkStatus)
                .setSingleChoiceItems(labels.toArray(new CharSequence[0]),
                        chosen.isEmpty() ? 0 : labels.indexOf(chosen), (dialog, position) -> {
                            settings.setDxvkVersion(position == 0 ? Dxvk.LATEST : labels.get(position));
                            showDxvkState(dxvkStatus, dxvkAction);
                            dialog.dismiss();
                        })
                .setNegativeButton(android.R.string.cancel, null).show();
    }

    private void showDxvkState(TextView status, MaterialButton action) {
        String installed = Dxvk.installedVersion(this);
        String chosen = settings.dxvkVersion();

        showStatus(status, !installed.isEmpty(), installed.isEmpty()
                ? getString(R.string.runtime_missing)
                : getString(R.string.runtime_dxvk_installed, installed));

        if (!installed.isEmpty() && (chosen.isEmpty() || chosen.equals(installed))) {
            action.setVisibility(View.GONE);
            return;
        }

        action.setVisibility(View.VISIBLE);
        if (installed.isEmpty()) {
            action.setText(R.string.runtime_install);
        } else {
            action.setText(getString(R.string.runtime_install_version, chosen));
        }
        action.setContentDescription(getString(installed.isEmpty()
                ? R.string.settings_dxvk_install : R.string.settings_dxvk_install_again));
    }

    private View createTheme() {
        View view = LayoutInflater.from(this).inflate(R.layout.screen_theme, content, false);

        TextView style = view.findViewById(R.id.library_style);
        style.setText(ProgramAdapter.Style.of(settings.libraryStyle()).labelId());
        ((View) style.getParent()).setOnClickListener(button -> showStyles());

        LinearLayout roles = view.findViewById(R.id.theme_roles);
        Palette.Role[] all = Palette.Role.values();
        roleSwatches = new View[all.length];

        for (int i = 0; i < all.length; i++) {
            Palette.Role role = all[i];
            View row = LayoutInflater.from(this).inflate(R.layout.item_theme_role, roles, false);

            ((TextView) row.findViewById(R.id.role_name)).setText(role.labelId);
            roleSwatches[i] = row.findViewById(R.id.role_swatch);
            ColorPicker.swatch(roleSwatches[i], palette.get(role));

            row.setOnClickListener(button -> ColorPicker.show(this, role.labelId, palette.get(role), palette,
                    rgb -> editTheme(edited -> edited.set(role, rgb))));

            roles.addView(row);
        }

        View customBody = view.findViewById(R.id.theme_custom_body);
        View customChevron = view.findViewById(R.id.theme_custom_chevron);
        view.findViewById(R.id.theme_custom).setOnClickListener(row -> {
            boolean open = customBody.getVisibility() != View.VISIBLE;
            customBody.setVisibility(open ? View.VISIBLE : View.GONE);
            customChevron.setRotation(open ? 180f : 0f);
        });

        LinearLayout presets = view.findViewById(R.id.theme_presets);
        Palette.Preset[] presetValues = Palette.Preset.values();
        presetChips = new MaterialCardView[presetValues.length];
        for (int i = 0; i < presetValues.length; i++) {
            presetChips[i] = presetChip(presetValues[i], presets);
            presets.addView(presetChips[i]);
        }
        view.post(this::paintPresets);

        view.findViewById(R.id.theme_reset).setOnClickListener(button -> {
            settings.clearPalette();
            editTheme(edited -> {
                for (Palette.Role role : Palette.Role.values()) {
                    edited.set(role, role.fallback);
                }
            });
        });

        return view;
    }

    private interface ThemeEdit {
        void apply(Palette palette);
    }

    private void editTheme(ThemeEdit edit) {
        Palette before = palette.copy();
        edit.apply(palette);

        settings.setPalette(palette);

        if (before.isLight() != palette.isLight()) {
            recreate();
            return;
        }

        Theming.apply(this, before, palette);
        paintNavigationBar();

        if (roleSwatches != null) {
            Palette.Role[] all = Palette.Role.values();

            for (int i = 0; i < all.length; i++) {
                ColorPicker.swatch(roleSwatches[i], palette.get(all[i]));
            }
        }

        content.post(this::paintPresets);
    }

    // Theming.apply also recolours the preset swatches that match the old palette, so they are painted again after it.
    private void paintPresets() {
        if (presetChips == null || currentScreen() != R.id.nav_theme) {
            return;
        }

        Palette.Preset[] all = Palette.Preset.values();
        for (int i = 0; i < all.length; i++) {
            Palette colors = all[i].palette();
            swatchPreset(presetChips[i], colors);

            boolean current = palette.sameAs(colors);
            presetChips[i].setStrokeColor(palette.get(current ? Palette.Role.ACCENT : Palette.Role.OUTLINE));
            presetChips[i].setStrokeWidth(dp(current ? 2 : 1));
        }
    }

    private static void swatchPreset(View chip, Palette colors) {
        ColorPicker.swatch(chip.findViewById(R.id.preset_background), colors.get(Palette.Role.BACKGROUND));
        ColorPicker.swatch(chip.findViewById(R.id.preset_surface), colors.get(Palette.Role.SURFACE));
        ColorPicker.swatch(chip.findViewById(R.id.preset_accent), colors.get(Palette.Role.ACCENT));
    }

    private MaterialCardView presetChip(Palette.Preset preset, ViewGroup parent) {
        MaterialCardView chip = (MaterialCardView) LayoutInflater.from(this).inflate(R.layout.item_theme_preset, parent,
                false);
        Palette colors = preset.palette();

        ((TextView) chip.findViewById(R.id.preset_name)).setText(preset.labelId);
        swatchPreset(chip, colors);

        chip.setOnClickListener(button -> editTheme(edited -> {
            for (Palette.Role role : Palette.Role.values()) {
                edited.set(role, colors.get(role));
            }
        }));

        return chip;
    }

    private View createAbout() {
        View view = LayoutInflater.from(this).inflate(R.layout.screen_about, content, false);
        String build = BrovanNative.build();
        ((TextView) view.findViewById(R.id.about_build)).setText(getString(R.string.about_build, build != null ? build : "?"));

        ((TextView) view.findViewById(R.id.about_github_link)).setText(displayLink(R.string.about_github));
        ((TextView) view.findViewById(R.id.about_linkedin_link)).setText(displayLink(R.string.about_linkedin));

        view.findViewById(R.id.report_issue).setOnClickListener(row -> openLink(R.string.about_issues));
        view.findViewById(R.id.open_github).setOnClickListener(button -> openLink(R.string.about_github));
        view.findViewById(R.id.open_linkedin).setOnClickListener(button -> openLink(R.string.about_linkedin));
        view.findViewById(R.id.open_discord).setOnClickListener(button -> copyDiscord());

        return view;
    }

    private String displayLink(int urlId) {
        return getString(urlId).replaceFirst("^https://(www\\.)?", "");
    }

    private void openLink(int urlId) {
        String url = getString(urlId);

        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (ActivityNotFoundException missing) {
            snack(url);
        }
    }

    private void copyDiscord() {
        String name = getString(R.string.about_discord);
        ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);

        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText(getString(R.string.about_open_discord), name));
        }

        snack(getString(R.string.about_discord_copied, name));
    }

    private void snack(String message) {
        Snackbar.make(content, message, Snackbar.LENGTH_LONG).show();
    }

    @Override
    public void onBackPressed() {
        int screen = currentScreen();
        if (tabOf(screen) != screen) {
            closeSubPage();
            return;
        }

        if (screen == R.id.nav_files && files.goUp()) {
            return;
        }

        if (screen != R.id.nav_library) {
            navigation.setSelectedItemId(R.id.nav_library);
            return;
        }

        super.onBackPressed();
    }
}
