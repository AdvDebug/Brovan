package dev.brovan.app;

import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.Rect;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.LayerDrawable;
import android.graphics.drawable.StateListDrawable;
import android.hardware.input.InputManager;
import android.os.Bundle;
import android.text.Editable;
import android.text.Spannable;
import android.text.SpannableStringBuilder;
import android.text.TextWatcher;
import android.text.format.DateUtils;
import android.text.style.ForegroundColorSpan;
import android.util.Log;
import android.view.Gravity;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.PopupWindow;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.ColorUtils;
import androidx.annotation.NonNull;
import androidx.lifecycle.Lifecycle;
import androidx.recyclerview.widget.ConcatAdapter;
import androidx.recyclerview.widget.GridLayoutManager;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import androidx.recyclerview.widget.SimpleItemAnimator;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.snackbar.Snackbar;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class GamingActivity extends AppCompatActivity implements InputManager.InputDeviceListener {

    private static final int CARD_DP = 160;
    private static final int TAB_ALL = 0;
    private static final int TAB_EPIC = 1;
    private static final int MAX_EPIC_BATCHES = 250;
    private static final int MAX_RECENT = 10;
    private static final String STATE_TAB = "tab";

    private static final String TAG = "BrovanGaming";
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final ExecutorService sizer = Executors.newSingleThreadExecutor();

    private Settings settings;
    private Palette palette;
    private Library library;
    private ProgramActions actions;
    private ProgramImport programImport;
    private ProgramAdapter adapter;
    private ProgramAdapter recentAdapter;
    private TopAdapter allTop;
    private TopAdapter epicTop;
    private ConcatAdapter allPage;
    private ConcatAdapter epicPage;
    private TopHolder heroHolder;
    private PopupWindow iconName;
    private Program hero;
    private long newestStarted;
    private Bitmap heroIconSource;
    private Bitmap heroIconScaled;
    private RecyclerView games;
    private GridLayoutManager grid;
    private View empty;
    private TextView emptyTitle;
    private TextView emptyBody;
    private View emptyAdd;
    private EditText search;
    private View hints;
    private InputManager inputs;
    private boolean focusPlaced;
    private StoreAccounts accounts;
    private StoreGameAdapter epicAdapter;
    private TextView[] tabs;
    private TextView emptyNote;
    private CompanionView emptyCompanion;
    private int tab = TAB_ALL;
    private boolean epicLoading;
    private boolean epicRefreshPending;
    private boolean epicIncomplete;
    private int epicBatches;
    private boolean resumed;
    private View downloadsBox;
    private TextView downloadsBadge;
    private Map<String, StoreDownloads.Entry> epicEntries = new HashMap<>();
    private final Map<String, Program> epicInstalled = new HashMap<>();
    private final Set<String> epicFinished = new HashSet<>();
    private final Runnable updatesChanged = StoreUpdates.redrawOnChange(this, () -> {
        if (resumed) {
            loadPrograms(false);
        }
    });
    private final StoreDownloads.Listener downloadsChanged = new StoreDownloads.Listener() {
        @Override
        public void queueChanged() {
            runOnUiThread(GamingActivity.this::showDownloads);
        }

        @Override
        public void progress(StoreDownloads.Entry entry) {
            runOnUiThread(() -> epicAdapter.progress(entry));
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        settings = new Settings(this);
        palette = settings.palette();
        Theming.install(this, palette);

        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_gaming);
        Theming.apply(this, Palette.defaults(), palette);
        Theming.fullScreen(this, findViewById(R.id.gaming_root));

        worker.execute(() -> GuestAssets.deploy(this));

        library = new Library(this);
        actions = new ProgramActions(this, library, worker, palette, new ProgramActions.Host() {
            @Override
            public void message(String text) {
                snack(text);
            }

            @Override
            public void libraryChanged() {
                render();
            }
        });
        programImport = new ProgramImport(this, library, worker, new ProgramImport.Host() {
            @Override
            public void importStarted() {
            }

            @Override
            public void importFinished(Program program) {
                render();
            }

            @Override
            public void importFailed(String message) {
                snack(message);
            }
        });

        empty = findViewById(R.id.gaming_empty);
        emptyTitle = findViewById(R.id.gaming_empty_title);
        emptyBody = findViewById(R.id.gaming_empty_body);
        emptyAdd = findViewById(R.id.gaming_empty_add);
        hints = findViewById(R.id.gaming_hints);
        search = findViewById(R.id.gaming_search);
        games = findViewById(R.id.gaming_games);
        emptyNote = findViewById(R.id.gaming_empty_note);
        emptyCompanion = findViewById(R.id.gaming_empty_companion);
        emptyCompanion.show(CompanionView.WAITING);
        tabs = new TextView[]{findViewById(R.id.gaming_tab_all), findViewById(R.id.gaming_tab_epic)};
        for (int i = 0; i < tabs.length; i++) {
            int index = i;
            tabs[i].setOnClickListener(chip -> selectTab(index, true));
        }
        accounts = new StoreAccounts(this, worker);
        epicAdapter = new StoreGameAdapter(new File(getCacheDir(), "covers"), palette, new StoreGameAdapter.Listener() {
            @Override
            public void onOpen(StoreGameAdapter.Game game) {
                openEpicGame(game);
            }

            @Override
            public void onActions(StoreGameAdapter.Game game) {
                epicActions(game);
            }

            @Override
            public void onCover(String url) {
                adapter.coverReady(url);
                recentAdapter.coverReady(url);
                if (heroHolder != null && hero != null && url.equals(recentAdapter.coverUrl(hero))) {
                    bindHero(heroHolder, hero);
                }
            }
        });
        downloadsBox = findViewById(R.id.gaming_downloads_box);
        downloadsBadge = findViewById(R.id.gaming_downloads_badge);
        findViewById(R.id.gaming_downloads).setOnClickListener(button -> startActivity(new Intent(this, DownloadsActivity.class)));

        adapter = new ProgramAdapter(new File(getCacheDir(), "icons"),
                GuestAssets.systemResource(this, "imageres.dll.mun"), palette, programListener(false));
        adapter.setStyle(ProgramAdapter.Style.CONSOLE);
        recentAdapter = new ProgramAdapter(new File(getCacheDir(), "icons"),
                GuestAssets.systemResource(this, "imageres.dll.mun"), palette, programListener(true));
        recentAdapter.setStyle(ProgramAdapter.Style.CONSOLE);
        recentAdapter.registerAdapterDataObserver(new RecyclerView.AdapterDataObserver() {
            @Override
            public void onItemRangeChanged(int start, int count) {
                if (isDestroyed() || heroHolder == null || hero == null || heroHolder.shown != hero
                        || heroHolder.cover.getVisibility() == View.VISIBLE) {
                    return;
                }
                for (int position = start; position < start + count; position++) {
                    Program changed = recentAdapter.at(position);
                    if (changed != null && changed.id().equals(hero.id())) {
                        if (recentAdapter.memoryIcon(hero) != heroIconSource) {
                            bindHero(heroHolder, hero);
                        }
                        return;
                    }
                }
            }
        });
        allTop = new TopAdapter(true);
        epicTop = new TopAdapter(false);
        allPage = new ConcatAdapter(allTop, adapter);
        epicPage = new ConcatAdapter(epicTop, epicAdapter);
        grid = new GridLayoutManager(this, columns()) {
            @Override
            public boolean requestChildRectangleOnScreen(@NonNull RecyclerView parent, @NonNull View child,
                                                         @NonNull Rect rect, boolean immediate, boolean focusedChildVisible) {
                if (games.getAdapter() == allPage && getPosition(child) == 0 && allTop.getItemCount() > 0
                        && heroHolder != null && rect.top < heroHolder.hero.getBottom()) {
                    if (parent.computeVerticalScrollOffset() > 0) {
                        scrollToPositionWithOffset(0, 0);
                    }
                    return true;
                }
                return super.requestChildRectangleOnScreen(parent, child, rect, immediate, focusedChildVisible);
            }
        };
        grid.setSpanSizeLookup(new GridLayoutManager.SpanSizeLookup() {
            @Override
            public int getSpanSize(int position) {
                boolean epic = games.getAdapter() == epicPage;
                int top = (epic ? epicTop : allTop).getItemCount();
                boolean wide = position < top || epic && epicAdapter.isSection(position - top);
                return wide ? grid.getSpanCount() : 1;
            }
        });
        games.setLayoutManager(grid);
        games.addItemDecoration(new ProgramAdapter.FocusRing(palette, getResources().getDisplayMetrics().density));
        ((SimpleItemAnimator) games.getItemAnimator()).setSupportsChangeAnimations(false);
        View headerLine = findViewById(R.id.gaming_header_line);
        View headerShade = findViewById(R.id.gaming_header_shade);
        games.addOnScrollListener(new RecyclerView.OnScrollListener() {
            @Override
            public void onScrolled(@NonNull RecyclerView list, int dx, int dy) {
                int shown = list.canScrollVertically(-1) ? View.VISIBLE : View.INVISIBLE;
                headerLine.setVisibility(shown);
                headerShade.setVisibility(shown);
            }
        });

        findViewById(R.id.gaming_add).setOnClickListener(button -> programImport.show());
        emptyAdd.setOnClickListener(button -> {
            if (tab == TAB_EPIC) {
                EpicSignIn.show(this, accounts, () -> loadEpic(true));
            } else {
                programImport.show();
            }
        });
        findViewById(R.id.gaming_menu).setOnClickListener(button -> showMenu());
        findViewById(R.id.gaming_pad).setOnClickListener(button -> showMenu());
        findViewById(R.id.gaming_search_toggle).setOnClickListener(button -> toggleSearch());
        for (int id : new int[]{R.id.gaming_pad, R.id.gaming_downloads, R.id.gaming_search_toggle, R.id.gaming_add,
                R.id.gaming_menu}) {
            findViewById(id).setOnFocusChangeListener((icon, focused) -> showIconName(icon, focused));
        }
        bindSearch();

        inputs = getSystemService(InputManager.class);
        selectTab(savedInstanceState == null ? TAB_ALL : savedInstanceState.getInt(STATE_TAB, TAB_ALL), false);

        if (savedInstanceState == null && !WindowsInstall.filesPresent(this) && !settings.setupDismissed()) {
            startActivity(new Intent(this, SetupActivity.class));
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        if (!settings.palette().sameAs(palette)) {
            recreate();
            return;
        }
        if (inputs != null) {
            inputs.registerInputDeviceListener(this, null);
        }
        showHints();
        focusPlaced = false;
        render();
        StoreDownloads.addListener(downloadsChanged);
        StoreDownloads.resumePending(this);
        StoreUpdates.wake(this);
        showDownloads();
        if (tab == TAB_EPIC) {
            loadEpic(false);
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putInt(STATE_TAB, tab);
    }

    @Override
    protected void onPause() {
        super.onPause();
        showIconName(null, false);
        resumed = false;
        if (inputs != null) {
            inputs.unregisterInputDeviceListener(this);
        }
        StoreDownloads.removeListener(downloadsChanged);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        worker.shutdownNow();
        sizer.shutdownNow();
        if (epicAdapter != null) {
            epicAdapter.shutdown();
        }
    }

    @Override
    public void onInputDeviceAdded(int deviceId) {
        showHints();
    }

    @Override
    public void onInputDeviceRemoved(int deviceId) {
        showHints();
    }

    @Override
    public void onInputDeviceChanged(int deviceId) {
        showHints();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        programImport.onActivityResult(requestCode, resultCode, data);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        programImport.onRequestPermissionsResult(requestCode);
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        switch (keyCode) {
            case KeyEvent.KEYCODE_BUTTON_A: {
                View focused = getCurrentFocus();
                if (focused != null && event.getRepeatCount() == 0) {
                    focused.performClick();
                }
                return true;
            }
            case KeyEvent.KEYCODE_BUTTON_X: {
                if (event.getRepeatCount() != 0) {
                    return true;
                }
                Program program = focusedProgram();
                StoreGameAdapter.Game game = program == null ? focusedEpicGame() : null;
                if (program != null) {
                    openOptions(program);
                } else if (game != null) {
                    epicActions(game);
                }
                return true;
            }
            case KeyEvent.KEYCODE_BUTTON_L1:
            case KeyEvent.KEYCODE_BUTTON_R1:
                if (event.getRepeatCount() == 0) {
                    selectTab(keyCode == KeyEvent.KEYCODE_BUTTON_L1 ? Math.max(TAB_ALL, tab - 1) : Math.min(TAB_EPIC, tab + 1), true);
                }
                return true;
            case KeyEvent.KEYCODE_BUTTON_Y:
                if (event.getRepeatCount() == 0) {
                    toggleSearch();
                }
                return true;
            case KeyEvent.KEYCODE_BUTTON_START:
            case KeyEvent.KEYCODE_MENU:
                if (event.getRepeatCount() == 0) {
                    showMenu();
                }
                return true;
            default:
                return super.onKeyDown(keyCode, event);
        }
    }

    @Override
    public void onBackPressed() {
        if (search.getVisibility() == View.VISIBLE) {
            toggleSearch();
            return;
        }
        super.onBackPressed();
    }

    private ProgramAdapter.Listener programListener(boolean recentRow) {
        return new ProgramAdapter.Listener() {
            @Override
            public void onLaunch(Program program) {
                launch(program);
            }

            @Override
            public void onActions(Program program) {
                openOptions(program);
            }

            @Override
            public boolean unprotected(Program program) {
                return new ProgramSettings(library, program, settings).unprotected();
            }

            @Override
            public void onFocused(Program program) {
                if (recentRow && program != hero) {
                    hero = program;
                    if (heroHolder != null) {
                        bindHero(heroHolder, hero);
                    }
                }
            }
        };
    }

    private void render() {
        loadPrograms(true);
    }

    private void loadPrograms(boolean fullRefresh) {
        worker.execute(() -> {
            try {
                if (fullRefresh) {
                    library.checkRuns();
                }
                List<Program> programs = library.list();
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        showPrograms(programs, fullRefresh);
                    }
                });
            } catch (IOException failure) {
                runOnUiThread(() -> snack(failure.getMessage()));
            }
        });
    }

    private void showPrograms(List<Program> programs, boolean fullRefresh) {
        List<Program> shown = new ArrayList<>();
        epicInstalled.clear();
        for (Program program : programs) {
            if (!program.installed()) {
                shown.add(program);
            }
            if (StoreAccounts.EPIC.equals(program.store())) {
                epicInstalled.put(program.storeApp(), program);
                if (fullRefresh) {
                    StoreUpdates.check(this, program, false, updatesChanged);
                }
            }
        }
        adapter.submit(shown);
        showRecent(shown);
        showCovers();
        measureInstalled();
        showEmptyState();
        if (tab == TAB_ALL && !focusPlaced) {
            focusStart();
        }
        if (fullRefresh) {
            epicAdapter.installed(new HashSet<>(epicInstalled.keySet()));
            actions.offerLowMemory(shown);
            actions.offerRetry(programs, this::launch);
        }
    }

    private void showDownloads() {
        if (isDestroyed()) {
            return;
        }
        Map<String, StoreDownloads.Entry> epic = new HashMap<>();
        Set<String> ids = new HashSet<>();
        int active = 0;
        boolean newlyDone = false;
        for (StoreDownloads.Entry entry : StoreDownloads.entries(this)) {
            ids.add(entry.id);
            if (StoreDownloads.CANCELED.equals(entry.state)) {
                continue;
            }
            if (StoreAccounts.EPIC.equals(entry.store)) {
                epic.put(entry.app, entry);
            }
            if (StoreDownloads.DONE.equals(entry.state)) {
                newlyDone |= StoreAccounts.EPIC.equals(entry.store) && epicFinished.add(entry.id);
            } else {
                active++;
            }
        }
        epicFinished.retainAll(ids);
        if (newlyDone) {
            render();
        }
        downloadsBox.setVisibility(epic.isEmpty() && active == 0 ? View.GONE : View.VISIBLE);
        downloadsBadge.setVisibility(active == 0 ? View.GONE : View.VISIBLE);
        downloadsBadge.setText(Integer.toString(active));
        epicEntries = epic;
        epicAdapter.downloads(epic);
        showCovers();
    }

    private void fillOlderInstalls(List<StoreGameAdapter.Game> games) {
        List<Program> installed = new ArrayList<>(epicInstalled.values());
        worker.execute(() -> {
            Map<String, StoreGameAdapter.Game> byApp = new HashMap<>();
            for (StoreGameAdapter.Game game : games) {
                byApp.put(game.app, game);
            }
            StoreDownloads.fillCovers(this, StoreAccounts.EPIC, byApp);
            boolean filled = false;
            for (Program program : installed) {
                StoreGameAdapter.Game game = byApp.get(program.storeApp());
                if (game != null && (program.storeItem().isEmpty() || program.storeNamespace().isEmpty())) {
                    try {
                        library.fillStoreDetails(program.id(), game.space, game.item);
                        filled = true;
                    } catch (IOException failure) {
                        Log.w(TAG, "store details not saved: " + failure.getClass().getSimpleName());
                    }
                }
                StoreUpdates.check(this, program, false, updatesChanged);
            }
            if (filled) {
                updatesChanged.run();
            }
        });
    }

    private StoreGameAdapter.Game focusedEpicGame() {
        View focused = getCurrentFocus();
        View card = focused == null || tab != TAB_EPIC ? null : games.findContainingItemView(focused);
        return card == null ? null : epicAdapter.at(games.getChildAdapterPosition(card) - epicTop.getItemCount());
    }

    private void epicActions(StoreGameAdapter.Game game) {
        Program installed = epicInstalled.get(game.app);
        if (installed != null) {
            openOptions(installed);
        } else {
            openEpicGame(game);
        }
    }

    private void openEpicGame(StoreGameAdapter.Game game) {
        Program installed = epicInstalled.get(game.app);
        if (installed != null) {
            launch(installed);
            return;
        }
        StoreDownloads.Entry entry = StoreDownloads.find(this, StoreAccounts.EPIC, game.app);
        if (entry != null && (entry.runnable() || StoreDownloads.PAUSED.equals(entry.state)
                || StoreDownloads.FINISHING.equals(entry.state))) {
            startActivity(new Intent(this, DownloadsActivity.class));
            return;
        }
        InstallSheet.show(this, accounts, worker, library, game, epicAdapter.cover(game), this::showDownloads);
    }

    private void showEmptyState() {
        allTop.refresh();
        epicTop.refresh();
        int shown = tab == TAB_EPIC ? epicAdapter.getItemCount() : adapter.getItemCount();
        boolean none = shown == 0;
        empty.setVisibility(none ? View.VISIBLE : View.GONE);
        emptyNote.setVisibility(View.GONE);
        boolean waiting = none && tab != TAB_EPIC && adapter.isLibraryEmpty() && settings.companion();
        emptyCompanion.setVisibility(waiting ? View.VISIBLE : View.GONE);
        if (!none) {
            return;
        }
        if (tab == TAB_EPIC) {
            showEpicEmpty();
            return;
        }
        boolean nothingAdded = adapter.isLibraryEmpty();
        emptyTitle.setText(nothingAdded ? R.string.gaming_empty_title : R.string.library_search_empty_title);
        emptyBody.setText(nothingAdded ? R.string.gaming_empty_body : R.string.library_search_empty_body);
        ((TextView) emptyAdd).setText(R.string.gaming_empty_action);
        emptyAdd.setVisibility(nothingAdded ? View.VISIBLE : View.GONE);
    }

    private void showEpicEmpty() {
        boolean signedIn = accounts.signedIn(StoreAccounts.EPIC);
        emptyAdd.setVisibility(signedIn ? View.GONE : View.VISIBLE);
        emptyBody.setVisibility(View.VISIBLE);
        if (!signedIn) {
            emptyTitle.setText(R.string.epic_title);
            emptyBody.setText(R.string.epic_body);
            ((TextView) emptyAdd).setText(R.string.epic_sign_in);
            emptyNote.setVisibility(View.VISIBLE);
        } else if (epicLoading && epicAdapter.isEmpty()) {
            emptyTitle.setText(R.string.epic_loading);
            emptyBody.setVisibility(View.GONE);
        } else if (epicAdapter.isEmpty() && epicIncomplete) {
            emptyTitle.setText(R.string.epic_incomplete);
            emptyBody.setVisibility(View.GONE);
        } else if (epicAdapter.isEmpty()) {
            emptyTitle.setText(R.string.epic_empty);
            emptyBody.setVisibility(View.GONE);
        } else {
            emptyTitle.setText(R.string.library_search_empty_title);
            emptyBody.setText(R.string.library_search_empty_body);
        }
    }

    private void selectTab(int index, boolean byUser) {
        tab = index;
        for (int i = 0; i < tabs.length; i++) {
            boolean selected = i == tab;
            tabs[i].setTextColor(palette.get(selected ? Palette.Role.ACCENT : Palette.Role.TEXT_SECONDARY));
            float density = getResources().getDisplayMetrics().density;
            int fill = selected ? ColorUtils.setAlphaComponent(palette.get(Palette.Role.ACCENT), 0x2E) : 0;
            GradientDrawable pill = new GradientDrawable();
            pill.setCornerRadius(16 * density);
            pill.setColor(fill);
            GradientDrawable ring = new GradientDrawable();
            ring.setCornerRadius(16 * density);
            ring.setColor(fill);
            ring.setStroke(Math.round(2 * density), palette.get(Palette.Role.ACCENT));
            StateListDrawable background = new StateListDrawable();
            background.addState(new int[]{android.R.attr.state_focused}, ring);
            background.addState(new int[]{}, pill);
            tabs[i].setBackground(background);
        }
        emptyBody.setVisibility(View.VISIBLE);
        games.setAdapter(tab == TAB_EPIC ? epicPage : allPage);
        showEmptyState();
        if (tab == TAB_EPIC && byUser) {
            loadEpic(true);
        }
    }

    private void loadEpic(boolean force) {
        if (!accounts.signedIn(StoreAccounts.EPIC)) {
            epicAdapter.submit(new ArrayList<>());
            showEmptyState();
            return;
        }
        if (epicLoading) {
            epicRefreshPending |= force;
            return;
        }
        epicLoading = true;
        epicBatches = 0;
        JSONObject request = new JSONObject();
        try {
            request.put("force", force);
        } catch (JSONException impossible) {
            epicLoading = false;
            return;
        }
        if (epicAdapter.isEmpty()) {
            accounts.callCached(StoreAccounts.EPIC, "libraryCached", null, reply -> {
                List<StoreGameAdapter.Game> saved = StoreGameAdapter.parse(reply);
                if (reply.optBoolean("ok") && !saved.isEmpty() && epicAdapter.isEmpty()) {
                    epicAdapter.submit(saved);
                }
                showEmptyState();
            });
        }
        showEmptyState();
        accounts.call(StoreAccounts.EPIC, "library", request, this::showEpicLibrary);
    }

    private void showEpicLibrary(JSONObject reply) {
        epicIncomplete = !reply.optBoolean("ok") ? !"signedOut".equals(reply.optString("error"))
                : reply.optInt("heldBack") > 0;
        if (reply.optBoolean("ok")) {
            List<StoreGameAdapter.Game> games = StoreGameAdapter.parse(reply);
            epicAdapter.submit(games);
            showCovers();
            fillOlderInstalls(games);
            if (reply.optInt("unresolved") > 0 && resumed && tab == TAB_EPIC && !epicRefreshPending
                    && ++epicBatches <= MAX_EPIC_BATCHES) {
                showEmptyState();
                accounts.call(StoreAccounts.EPIC, "libraryResolve", null, this::showEpicLibrary);
                return;
            }
        } else if ("signedOut".equals(reply.optString("error"))) {
            epicAdapter.submit(new ArrayList<>());
            snack(getString(R.string.epic_signed_out_again));
        } else if (epicAdapter.isEmpty()) {
            snack(EpicSignIn.message(this, reply));
        }
        epicLoading = false;
        showEmptyState();
        if (epicRefreshPending) {
            epicRefreshPending = false;
            loadEpic(true);
        }
    }

    private void showRecent(List<Program> shown) {
        List<Program> played = new ArrayList<>();
        for (Program program : shown) {
            if (program.lastStarted() > 0) {
                played.add(program);
            }
        }
        played.sort(Comparator.comparingLong(Program::lastStarted).reversed());
        List<Program> recent = new ArrayList<>(played.subList(0, Math.min(MAX_RECENT, played.size())));
        Program next = recent.isEmpty() ? null : recent.get(0);
        long newest = next == null ? 0 : next.lastStarted();
        boolean launched = newest > newestStarted;
        newestStarted = Math.max(newestStarted, newest);
        if (hero != null && !launched) {
            for (Program program : recent) {
                if (program.id().equals(hero.id())) {
                    next = program;
                    break;
                }
            }
        }
        hero = next;
        recentAdapter.submit(recent);
    }

    private void measureInstalled() {
        List<Program> programs = new ArrayList<>(epicInstalled.values());
        sizer.execute(() -> {
            Map<String, Long> sizes = new HashMap<>();
            for (Program program : programs) {
                sizes.put(program.storeApp(), Library.installedBytes(program));
            }
            runOnUiThread(() -> {
                if (!isDestroyed()) {
                    epicAdapter.sizes(sizes);
                }
            });
        });
    }

    private void showCovers() {
        Map<String, String> urls = new HashMap<>();
        for (Program program : epicInstalled.values()) {
            String url = epicAdapter.coverOf(program.storeApp());
            StoreDownloads.Entry entry = epicEntries.get(program.storeApp());
            if (url.isEmpty() && entry != null) {
                url = entry.cover;
            }
            if (!url.isEmpty()) {
                urls.put(program.id(), url);
            }
        }
        File directory = new File(getCacheDir(), "covers");
        adapter.covers(directory, urls);
        recentAdapter.covers(directory, urls);
    }

    private void focusStart() {
        focusPlaced = true;
        games.scrollToPosition(0);
        games.post(() -> {
            if (heroHolder != null && heroHolder.hero.getVisibility() == View.VISIBLE) {
                heroHolder.play.requestFocus();
                return;
            }
            RecyclerView.ViewHolder first = games.findViewHolderForAdapterPosition(allTop.getItemCount());
            if (first != null) {
                first.itemView.requestFocus();
            }
        });
    }

    private Program focusedProgram() {
        View focused = getCurrentFocus();
        if (focused == null || tab != TAB_ALL) {
            return null;
        }
        if (heroHolder != null) {
            if (focused == heroHolder.play || focused == heroHolder.options) {
                return hero;
            }
            View tile = heroHolder.recent.findContainingItemView(focused);
            if (tile != null) {
                return recentAdapter.at(heroHolder.recent.getChildAdapterPosition(tile));
            }
        }
        View card = games.findContainingItemView(focused);
        if (card == null) {
            return null;
        }
        return adapter.at(games.getChildAdapterPosition(card) - allTop.getItemCount());
    }

    private Program epicHero() {
        Program pick = null;
        for (Program program : epicInstalled.values()) {
            if (pick == null || program.lastStarted() > pick.lastStarted()
                    || program.lastStarted() == pick.lastStarted() && program.name().compareToIgnoreCase(pick.name()) < 0) {
                pick = program;
            }
        }
        return pick;
    }

    private void bindTop(TopHolder holder, boolean home) {
        Program top = home ? hero : epicHero();
        boolean showHero = top != null && search.getText().length() == 0;
        holder.hero.setVisibility(showHero ? View.VISIBLE : View.GONE);
        holder.recentLabel.setVisibility(home && showHero ? View.VISIBLE : View.GONE);
        holder.recent.setVisibility(home && showHero ? View.VISIBLE : View.GONE);
        holder.section.setVisibility(home ? View.VISIBLE : View.GONE);
        if (home) {
            holder.section.setText(sectionLabel(this, palette, R.string.gaming_all_games, adapter.getItemCount()));
            heroHolder = holder;
            if (holder.recent.getAdapter() != recentAdapter) {
                holder.recent.setAdapter(recentAdapter);
            }
            sizeRecent(holder);
        }
        if (showHero) {
            bindHero(holder, top);
        }
    }

    static CharSequence sectionLabel(Context context, Palette palette, int title, int count) {
        SpannableStringBuilder label = new SpannableStringBuilder(context.getString(title));
        int start = label.length();
        label.append(" \u00B7 ").append(Integer.toString(count));
        label.setSpan(new ForegroundColorSpan(palette.get(Palette.Role.TEXT_SECONDARY)), start, label.length(),
                Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
        return label;
    }

    private void styleHeroButtons(TopHolder holder) {
        float density = getResources().getDisplayMetrics().density;
        MaterialButton options = (MaterialButton) holder.options;
        int text = palette.get(Palette.Role.TEXT_PRIMARY);
        options.setStrokeWidth(Math.round(density));
        options.setStrokeColor(ColorStateList.valueOf(ColorUtils.setAlphaComponent(text, 0x66)));
        options.setBackgroundTintList(ColorStateList.valueOf(
                ColorUtils.setAlphaComponent(palette.get(Palette.Role.BACKGROUND), 0x99)));
        options.setTextColor(text);
    }

    private void sizeRecent(TopHolder holder) {
        int width = games.getWidth() - games.getPaddingStart() - games.getPaddingEnd();
        if (width <= 0) {
            games.post(() -> {
                if (games.getWidth() > 0 && heroHolder == holder) {
                    sizeRecent(holder);
                }
            });
            return;
        }
        int tile = width / grid.getSpanCount() - Math.round(12 * getResources().getDisplayMetrics().density);
        if (holder.row.tileWidth != tile) {
            holder.row.tileWidth = tile;
            holder.recent.setAdapter(null);
            holder.recent.setAdapter(recentAdapter);
        }
    }

    private void bindHero(TopHolder holder, Program program) {
        holder.shown = program;
        holder.name.setText(program.name());
        CharSequence when = program.lastStarted() > 0
                ? getString(R.string.gaming_played, DateUtils.getRelativeTimeSpanString(program.lastStarted(),
                        System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS))
                : getString(R.string.gaming_not_played);
        SpannableStringBuilder detail = new SpannableStringBuilder(when);
        Drawable source = ProgramAdapter.sourceGlyph(this, program.store(), palette);
        if (source != null) {
            float density = getResources().getDisplayMetrics().density;
            int height = Math.round((StoreAccounts.EPIC.equals(program.store()) ? 18 : 20) * density);
            LayerDrawable box = new LayerDrawable(new Drawable[]{source});
            box.setLayerSize(0, Math.round(height * (float) source.getIntrinsicWidth() / source.getIntrinsicHeight()),
                    height);
            box.setLayerGravity(0, Gravity.CENTER);
            int side = Math.round(20 * density);
            box.setBounds(0, 0, side, side);
            source = box;
        }
        holder.detail.setCompoundDrawablesRelative(source, null, null, null);
        boolean failed = !program.lastFailure().isEmpty();
        if (failed || program.updateAvailable()) {
            detail.append(" \u00B7 ");
            int start = detail.length();
            detail.append(getString(failed ? R.string.program_last_run_failed : R.string.update_mark));
            detail.setSpan(new ForegroundColorSpan(palette.get(failed ? Palette.Role.WARNING : Palette.Role.ACCENT)),
                    start, detail.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        holder.detail.setText(detail);
        holder.play.setOnClickListener(button -> launch(program));
        holder.options.setOnClickListener(button -> openOptions(program));

        String url = recentAdapter.coverUrl(program);
        Bitmap cover = recentAdapter.cachedCover(url);
        showHeroArt(holder, program, cover);
        if (cover == null && !url.isEmpty()) {
            recentAdapter.loadCover(url, loaded -> {
                if (loaded != null && holder.shown == program) {
                    showHeroArt(holder, program, loaded);
                }
            });
        }
    }

    private void showHeroArt(TopHolder holder, Program program, Bitmap cover) {
        int background = palette.get(Palette.Role.SURFACE);
        if (cover != null) {
            holder.cover.setVisibility(View.VISIBLE);
            holder.cover.setImageBitmap(cover);
            GradientDrawable seam = new GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT,
                    new int[]{background, ColorUtils.setAlphaComponent(background, 0)});
            seam.setDither(true);
            holder.seam.setBackground(seam);
            holder.icon.setVisibility(View.GONE);
            holder.glow.setBackground(null);
            holder.backdrop.setBackgroundColor(background);
            return;
        }
        Bitmap icon = recentAdapter.cachedIcon(program);
        holder.cover.setVisibility(View.GONE);
        holder.cover.setImageDrawable(null);
        holder.seam.setBackground(null);
        holder.icon.setVisibility(View.VISIBLE);
        holder.icon.setImageTintList(null);
        boolean realIcon = icon != null && icon != recentAdapter.stockIcon();
        holder.icon.setBackground(realIcon ? holder.plate : null);
        if (realIcon) {
            if (icon != heroIconSource) {
                heroIconSource = icon;
                heroIconScaled = ProgramAdapter.sharpIcon(icon, holder.icon.getLayoutParams().width);
            }
            holder.icon.setImageBitmap(heroIconScaled);
        } else {
            holder.icon.setImageDrawable(recentAdapter.monogram(program.name()));
        }
        holder.backdrop.setBackgroundColor(palette.get(Palette.Role.SURFACE));
        holder.glow.setBackground(realIcon && ProgramAdapter.colourless(recentAdapter.tint(program, icon))
                ? ProgramAdapter.glow(palette, 160 * getResources().getDisplayMetrics().density) : null);
    }

    private void bindSearch() {
        search.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence text, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence text, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable text) {
                adapter.search(text.toString());
                epicAdapter.search(text.toString());
                showEmptyState();
            }
        });
    }

    private void toggleSearch() {
        InputMethodManager keyboard = getSystemService(InputMethodManager.class);
        if (search.getVisibility() == View.VISIBLE) {
            search.setText("");
            search.setVisibility(View.INVISIBLE);
            if (keyboard != null) {
                keyboard.hideSoftInputFromWindow(search.getWindowToken(), 0);
            }
            games.requestFocus();
            return;
        }
        search.setVisibility(View.VISIBLE);
        search.requestFocus();
        if (keyboard != null) {
            keyboard.showSoftInput(search, InputMethodManager.SHOW_IMPLICIT);
        }
    }

    private void openOptions(Program program) {
        startActivity(GameOptionsActivity.intentFor(this, program));
    }

    private void showIconName(View icon, boolean focused) {
        if (iconName != null) {
            iconName.dismiss();
            iconName = null;
        }
        if (!focused || icon.isInTouchMode() || !getLifecycle().getCurrentState().isAtLeast(Lifecycle.State.RESUMED)) {
            return;
        }
        if (!icon.isAttachedToWindow() || icon.getWindowToken() == null || icon.isLayoutRequested()) {
            icon.post(() -> showIconName(icon, icon.hasFocus()));
            return;
        }
        float density = getResources().getDisplayMetrics().density;
        TextView pill = new TextView(this);
        pill.setText(icon.getContentDescription());
        Drawable glyph = ((ImageView) icon).getDrawable().getConstantState().newDrawable(getResources()).mutate();
        int glyphSize = Math.round(16 * density);
        glyph.setBounds(0, 0, glyphSize, glyphSize);
        glyph.setTint(palette.get(Palette.Role.TEXT_PRIMARY));
        pill.setCompoundDrawablesRelative(glyph, null, null, null);
        pill.setCompoundDrawablePadding(Math.round(8 * density));
        pill.setTextColor(palette.get(Palette.Role.TEXT_PRIMARY));
        pill.setTextSize(12);
        pill.setGravity(Gravity.CENTER);
        pill.setMinHeight(Math.round(24 * density));
        int pad = Math.round(8 * density);
        pill.setPadding(pad, Math.round(4 * density), pad, Math.round(4 * density));
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(palette.get(Palette.Role.SURFACE));
        shape.setStroke(Math.max(1, Math.round(density)),
                ColorUtils.setAlphaComponent(palette.get(Palette.Role.ACCENT), 0x99));
        shape.setCornerRadius(12 * density);
        pill.setBackground(shape);
        pill.measure(View.MeasureSpec.UNSPECIFIED, View.MeasureSpec.UNSPECIFIED);
        int leftmost = Integer.MAX_VALUE;
        int[] at = new int[2];
        for (int id : new int[]{R.id.gaming_downloads, R.id.gaming_search_toggle, R.id.gaming_add, R.id.gaming_menu}) {
            View each = findViewById(id);
            if (each.isShown()) {
                each.getLocationInWindow(at);
                leftmost = Math.min(leftmost, at[0]);
            }
        }
        icon.getLocationInWindow(at);
        int x = Math.max(Math.round(20 * density), leftmost - Math.round(16 * density) - pill.getMeasuredWidth());
        if (icon.getId() == R.id.gaming_pad) {
            int[] tab = new int[2];
            tabs[tabs.length - 1].getLocationInWindow(tab);
            x = tab[0] + tabs[tabs.length - 1].getWidth() + Math.round(16 * density);
        }
        int y = at[1] + (icon.getHeight() - pill.getMeasuredHeight()) / 2;
        iconName = new PopupWindow(pill, ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, false);
        iconName.setTouchable(false);
        iconName.setAnimationStyle(0);
        iconName.showAtLocation(getWindow().getDecorView(), Gravity.NO_GRAVITY, x, y);
    }

    private void showMenu() {
        startActivity(new Intent(this, GamingSettingsActivity.class));
    }

    private void launch(Program program) {
        StoreLaunch.start(this, program, settings,
                player -> startActivity(player.putExtra(PlayerActivity.EXTRA_FROM_LIBRARY, true)), this::snack);
    }

    private void showHints() {
        boolean pad = false;
        for (int id : InputDevice.getDeviceIds()) {
            InputDevice device = InputDevice.getDevice(id);
            if (device != null && !device.isVirtual()
                    && ((device.getSources() & InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD
                    || (device.getSources() & InputDevice.SOURCE_JOYSTICK) == InputDevice.SOURCE_JOYSTICK)) {
                pad = true;
                break;
            }
        }
        hints.setVisibility(pad ? View.VISIBLE : View.GONE);
        findViewById(R.id.gaming_pad).setVisibility(pad ? View.VISIBLE : View.GONE);
        findViewById(R.id.gaming_pad_divider).setVisibility(pad ? View.VISIBLE : View.GONE);
    }

    private int columns() {
        float density = getResources().getDisplayMetrics().density;
        int widthDp = Math.round(getResources().getDisplayMetrics().widthPixels / density);
        return Math.max(2, Math.min(6, widthDp / CARD_DP));
    }

    private void snack(String message) {
        if (!isFinishing() && !isDestroyed()) {
            Snackbar.make(findViewById(R.id.gaming_root), message, Snackbar.LENGTH_LONG).show();
        }
    }

    private final class TopAdapter extends RecyclerView.Adapter<TopHolder> {
        private final boolean home;
        private int count;

        TopAdapter(boolean home) {
            this.home = home;
        }

        void refresh() {
            int wanted = (home ? adapter.getItemCount() : epicAdapter.getItemCount()) > 0 ? 1 : 0;
            if (wanted == count) {
                if (count == 1) {
                    notifyItemChanged(0);
                }
                return;
            }
            count = wanted;
            if (wanted == 1) {
                notifyItemInserted(0);
            } else {
                notifyItemRemoved(0);
            }
        }

        @Override
        public int getItemCount() {
            return count;
        }

        @NonNull
        @Override
        public TopHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.view_gaming_top, parent, false);
            Theming.apply(view, Palette.defaults(), palette);
            TopHolder holder = new TopHolder(view, GamingActivity.this);
            styleHeroButtons(holder);
            return holder;
        }

        @Override
        public void onViewRecycled(@NonNull TopHolder holder) {
            holder.recent.setAdapter(null);
            holder.shown = null;
            if (heroHolder == holder) {
                heroHolder = null;
            }
        }

        @Override
        public void onBindViewHolder(@NonNull TopHolder holder, int position) {
            bindTop(holder, home);
        }
    }

    private static final class TopHolder extends RecyclerView.ViewHolder {
        final View hero;
        Program shown;
        final View backdrop;
        final ImageView cover;
        final View seam;
        final View glow;
        final ImageView icon;
        final GradientDrawable plate;
        final TextView name;
        final TextView detail;
        final View play;
        final View options;
        final View recentLabel;
        final RecyclerView recent;
        final TextView section;
        final RowLayout row;

        TopHolder(View view, GamingActivity activity) {
            super(view);
            hero = view.findViewById(R.id.hero);
            backdrop = view.findViewById(R.id.hero_backdrop);
            cover = view.findViewById(R.id.hero_cover);
            seam = view.findViewById(R.id.hero_seam);
            glow = view.findViewById(R.id.hero_glow);
            icon = view.findViewById(R.id.hero_icon);
            name = view.findViewById(R.id.hero_name);
            detail = view.findViewById(R.id.hero_detail);
            play = view.findViewById(R.id.hero_play);
            options = view.findViewById(R.id.hero_options);
            recentLabel = view.findViewById(R.id.recent_label);
            recent = view.findViewById(R.id.recent);
            section = view.findViewById(R.id.section_label);
            float density = view.getResources().getDisplayMetrics().density;
            row = new RowLayout(activity, Math.round(168 * density));
            recent.setLayoutManager(row);
            recent.addItemDecoration(new ProgramAdapter.FocusRing(activity.palette, density));
            ((SimpleItemAnimator) recent.getItemAnimator()).setSupportsChangeAnimations(false);
            plate = new GradientDrawable();
            plate.setCornerRadius(24 * density);
            plate.setColor(0);
            plate.setStroke(Math.max(1, Math.round(density)), 0x33FFFFFF);
            icon.setClipToOutline(true);
        }
    }

    private static final class RowLayout extends LinearLayoutManager {
        int tileWidth;
        private int rowHeight;

        RowLayout(AppCompatActivity activity, int tileWidth) {
            super(activity, RecyclerView.HORIZONTAL, false);
            this.tileWidth = tileWidth;
        }

        @Override
        public boolean checkLayoutParams(RecyclerView.LayoutParams params) {
            return params.width == tileWidth;
        }

        @Override
        public RecyclerView.LayoutParams generateLayoutParams(ViewGroup.LayoutParams params) {
            RecyclerView.LayoutParams sized = params instanceof ViewGroup.MarginLayoutParams
                    ? new RecyclerView.LayoutParams((ViewGroup.MarginLayoutParams) params)
                    : new RecyclerView.LayoutParams(params);
            sized.width = tileWidth;
            return sized;
        }

        @Override
        public void measureChildWithMargins(@NonNull View child, int widthUsed, int heightUsed) {
            super.measureChildWithMargins(child, widthUsed, heightUsed);
            int height = child.getMeasuredHeight();
            if (height > rowHeight) {
                rowHeight = height;
                postOnAnimation(this::requestLayout);
            } else if (height < rowHeight) {
                child.measure(View.MeasureSpec.makeMeasureSpec(child.getMeasuredWidth(), View.MeasureSpec.EXACTLY),
                        View.MeasureSpec.makeMeasureSpec(rowHeight, View.MeasureSpec.EXACTLY));
            }
        }

        @Override
        public void onItemsChanged(@NonNull RecyclerView recyclerView) {
            rowHeight = 0;
        }

        @Override
        public void onAdapterChanged(RecyclerView.Adapter oldAdapter, RecyclerView.Adapter newAdapter) {
            rowHeight = 0;
        }
    }
}
