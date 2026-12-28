package dev.brovan.app;

import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Bitmap;
import android.graphics.Rect;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.LayerDrawable;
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
    private static final int HERO_NAME_SP = 32;
    private static final int HERO_LONG_NAME_SP = 23;
    private static final int TAB_ALL = 0;
    private static final int TAB_EPIC = 1;
    private static final int TAB_STEAM = 2;
    private static final int MAX_RESOLVE_BATCHES = 250;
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
    private ConcatAdapter allPage;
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
    private final List<StorePage> stores = new ArrayList<>();
    private TextView[] tabs;
    private TextView emptyNote;
    private CompanionView emptyCompanion;
    private int tab = TAB_ALL;
    private boolean resumed;
    private View downloadsBox;
    private TextView downloadsBadge;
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
            runOnUiThread(() -> {
                StorePage page = page(entry.store);
                if (page != null) {
                    page.adapter.progress(entry);
                }
            });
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
        tabs = new TextView[]{findViewById(R.id.gaming_tab_all), findViewById(R.id.gaming_tab_epic),
                findViewById(R.id.gaming_tab_steam)};
        for (int i = 0; i < tabs.length; i++) {
            int index = i;
            tabs[i].setOnClickListener(chip -> selectTab(index, true));
        }
        accounts = new StoreAccounts(this, worker);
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
        allTop = new TopAdapter(null);
        allPage = new ConcatAdapter(allTop, adapter);
        stores.add(new StorePage(StoreAccounts.EPIC, TAB_EPIC));
        stores.add(new StorePage(StoreAccounts.STEAM, TAB_STEAM));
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
                StorePage page = shownPage();
                int top = (page == null ? allTop : page.top).getItemCount();
                boolean wide = position < top || page != null && page.adapter.isSection(position - top);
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
            StorePage page = shownPage();
            if (page == null) {
                programImport.show();
            } else {
                StoreAccounts.showSignIn(this, accounts, page.store, () -> load(page, true));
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
        ClientSession.resume(this);
        ClientSession.watchRuns(updatesChanged);
        render();
        StoreDownloads.addListener(downloadsChanged);
        StoreDownloads.resumePending(this);
        StoreUpdates.wake(this);
        showDownloads();
        StorePage page = shownPage();
        if (page != null) {
            load(page, false);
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
        ClientSession.unwatchRuns(updatesChanged);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        worker.shutdownNow();
        sizer.shutdownNow();
        for (StorePage page : stores) {
            page.adapter.shutdown();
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
                StoreGameAdapter.Game game = program == null ? focusedStoreGame() : null;
                if (program != null) {
                    openOptions(program);
                } else if (game != null) {
                    storeActions(shownPage(), game);
                }
                return true;
            }
            case KeyEvent.KEYCODE_BUTTON_L1:
            case KeyEvent.KEYCODE_BUTTON_R1:
                if (event.getRepeatCount() == 0) {
                    selectTab(keyCode == KeyEvent.KEYCODE_BUTTON_L1 ? Math.max(TAB_ALL, tab - 1) : Math.min(TAB_STEAM, tab + 1), true);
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
        for (StorePage page : stores) {
            page.installed.clear();
        }
        for (Program program : programs) {
            if (!program.installed()) {
                shown.add(program);
            }
            StorePage page = page(program.store());
            if (page != null) {
                page.installed.put(program.storeApp(), program);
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
            for (StorePage page : stores) {
                page.adapter.installed(new HashSet<>(page.installed.keySet()));
            }
            actions.offerLowMemory(shown);
            actions.offerRetry(programs, this::launch);
        }
    }

    private void showDownloads() {
        if (isDestroyed()) {
            return;
        }
        Map<String, Map<String, StoreDownloads.Entry>> byStore = new HashMap<>();
        Set<String> ids = new HashSet<>();
        int listed = 0;
        int active = 0;
        boolean newlyDone = false;
        for (StoreDownloads.Entry entry : StoreDownloads.entries(this)) {
            ids.add(entry.id);
            if (StoreDownloads.CANCELED.equals(entry.state)) {
                continue;
            }
            StorePage page = page(entry.store);
            if (page == null) {
                continue;
            }
            byStore.computeIfAbsent(page.store, store -> new HashMap<>()).put(entry.app, entry);
            listed++;
            if (StoreDownloads.DONE.equals(entry.state)) {
                newlyDone |= page.finished.add(entry.id);
            } else {
                active++;
            }
        }
        for (StorePage page : stores) {
            page.finished.retainAll(ids);
            page.entries = byStore.getOrDefault(page.store, new HashMap<>());
            page.adapter.downloads(page.entries);
        }
        if (newlyDone) {
            render();
        }
        downloadsBox.setVisibility(listed == 0 && active == 0 ? View.GONE : View.VISIBLE);
        downloadsBadge.setVisibility(active == 0 ? View.GONE : View.VISIBLE);
        downloadsBadge.setText(Integer.toString(active));
        showCovers();
    }

    private void fillOlderInstalls(StorePage page, List<StoreGameAdapter.Game> games) {
        if (page.installed.isEmpty() && page.entries.isEmpty()) {
            return;
        }
        List<Program> installed = new ArrayList<>(page.installed.values());
        worker.execute(() -> {
            Map<String, StoreGameAdapter.Game> byApp = new HashMap<>();
            for (StoreGameAdapter.Game game : games) {
                byApp.put(game.app, game);
            }
            StoreDownloads.fillCovers(this, page.store, byApp);
            boolean filled = false;
            for (Program program : installed) {
                StoreGameAdapter.Game game = byApp.get(program.storeApp());
                if (game != null && !program.storeIdentified() && !game.space.isEmpty() && !game.item.isEmpty()) {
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

    private StorePage page(String store) {
        for (StorePage page : stores) {
            if (page.store.equals(store)) {
                return page;
            }
        }
        return null;
    }

    private StorePage shownPage() {
        for (StorePage page : stores) {
            if (page.tab == tab) {
                return page;
            }
        }
        return null;
    }

    private StoreGameAdapter.Game focusedStoreGame() {
        View focused = getCurrentFocus();
        StorePage page = shownPage();
        View card = focused == null || page == null ? null : games.findContainingItemView(focused);
        return card == null ? null : page.adapter.at(games.getChildAdapterPosition(card) - page.top.getItemCount());
    }

    private void storeActions(StorePage page, StoreGameAdapter.Game game) {
        Program installed = page.installed.get(game.app);
        if (installed != null) {
            openOptions(installed);
        } else {
            openStoreGame(page, game);
        }
    }

    private void openStoreGame(StorePage page, StoreGameAdapter.Game game) {
        Program installed = page.installed.get(game.app);
        if (installed != null) {
            launch(installed);
            return;
        }
        StoreDownloads.Entry entry = StoreDownloads.find(this, page.store, game.app);
        if (entry != null && (entry.runnable() || StoreDownloads.PAUSED.equals(entry.state)
                || StoreDownloads.FINISHING.equals(entry.state))) {
            startActivity(new Intent(this, DownloadsActivity.class));
            return;
        }
        InstallSheet.show(this, accounts, worker, library, page.store, game, page.adapter.cover(game), this::showDownloads);
    }

    private void showEmptyState() {
        allTop.refresh();
        for (StorePage page : stores) {
            page.top.refresh();
        }
        StorePage page = shownPage();
        int shown = page != null ? page.adapter.getItemCount() : adapter.getItemCount();
        boolean none = shown == 0;
        empty.setVisibility(none ? View.VISIBLE : View.GONE);
        emptyNote.setVisibility(View.GONE);
        boolean waiting = none && page == null && adapter.isLibraryEmpty() && settings.companion();
        emptyCompanion.setVisibility(waiting ? View.VISIBLE : View.GONE);
        if (!none) {
            return;
        }
        if (page != null) {
            showStoreEmpty(page);
            return;
        }
        boolean nothingAdded = adapter.isLibraryEmpty();
        emptyTitle.setText(nothingAdded ? R.string.gaming_empty_title : R.string.library_search_empty_title);
        emptyBody.setText(nothingAdded ? R.string.gaming_empty_body : R.string.library_search_empty_body);
        ((TextView) emptyAdd).setText(R.string.gaming_empty_action);
        emptyAdd.setVisibility(nothingAdded ? View.VISIBLE : View.GONE);
    }

    private void showStoreEmpty(StorePage page) {
        boolean signedIn = accounts.signedIn(page.store);
        boolean steam = StoreAccounts.STEAM.equals(page.store);
        emptyAdd.setVisibility(signedIn ? View.GONE : View.VISIBLE);
        emptyBody.setVisibility(View.VISIBLE);
        if (!signedIn) {
            emptyTitle.setText(steam ? R.string.steam_title : R.string.epic_title);
            emptyBody.setText(steam ? R.string.steam_body : R.string.epic_body);
            ((TextView) emptyAdd).setText(steam ? R.string.steam_sign_in : R.string.epic_sign_in);
            emptyNote.setText(steam ? R.string.steam_unofficial : R.string.epic_unofficial);
            emptyNote.setVisibility(View.VISIBLE);
        } else if (page.loading && page.adapter.isEmpty()) {
            emptyTitle.setText(steam ? R.string.steam_loading : R.string.epic_loading);
            emptyBody.setVisibility(View.GONE);
        } else if (page.adapter.isEmpty() && page.incomplete) {
            emptyTitle.setText(steam ? R.string.steam_incomplete : R.string.epic_incomplete);
            emptyBody.setVisibility(View.GONE);
        } else if (page.adapter.isEmpty()) {
            emptyTitle.setText(steam ? R.string.steam_empty : R.string.epic_empty);
            emptyBody.setVisibility(View.GONE);
        } else {
            emptyTitle.setText(R.string.library_search_empty_title);
            emptyBody.setText(R.string.library_search_empty_body);
        }
    }

    private void selectTab(int index, boolean byUser) {
        tab = index;
        for (int i = 0; i < tabs.length; i++) {
            Theming.paintTab(tabs[i], i == tab, palette);
        }
        emptyBody.setVisibility(View.VISIBLE);
        StorePage page = shownPage();
        games.setAdapter(page == null ? allPage : page.page);
        showEmptyState();
        if (page != null && byUser) {
            load(page, true);
        }
    }

    private void load(StorePage page, boolean force) {
        int signOuts = StoreAccounts.signOuts(page.store);
        if (signOuts != page.signOuts) {
            page.signOuts = signOuts;
            page.adapter.submit(new ArrayList<>());
        }
        if (!accounts.signedIn(page.store)) {
            page.adapter.submit(new ArrayList<>());
            showEmptyState();
            return;
        }
        if (page.loading) {
            page.refreshPending |= force;
            return;
        }
        page.loading = true;
        page.batches = 0;
        JSONObject request = new JSONObject();
        try {
            request.put("force", force);
        } catch (JSONException impossible) {
            page.loading = false;
            return;
        }
        int requested = page.signOuts;
        if (page.adapter.isEmpty()) {
            accounts.callCached(page.store, "libraryCached", null, reply -> {
                List<StoreGameAdapter.Game> saved = StoreGameAdapter.parse(reply);
                if (reply.optBoolean("ok") && !saved.isEmpty() && page.adapter.isEmpty()
                        && requested == StoreAccounts.signOuts(page.store)) {
                    page.adapter.submit(saved);
                }
                showEmptyState();
            });
        }
        showEmptyState();
        accounts.call(page.store, "library", request, reply -> showLibrary(page, reply, requested));
    }

    // A reply for a record removed since the request was made can hold another account's games.
    private void showLibrary(StorePage page, JSONObject reply, int requested) {
        boolean steam = StoreAccounts.STEAM.equals(page.store);
        if (requested != StoreAccounts.signOuts(page.store) && !"signedOut".equals(reply.optString("error"))) {
            page.loading = false;
            page.refreshPending = false;
            load(page, true);
            return;
        }
        page.incomplete = !reply.optBoolean("ok") ? !"signedOut".equals(reply.optString("error"))
                : reply.optInt("heldBack") > 0;
        if (reply.optBoolean("ok")) {
            List<StoreGameAdapter.Game> games = StoreGameAdapter.parse(reply);
            page.adapter.submit(games);
            showCovers();
            fillOlderInstalls(page, games);
            if (reply.optInt("unresolved") > 0 && resumed && tab == page.tab && !page.refreshPending
                    && ++page.batches <= MAX_RESOLVE_BATCHES) {
                showEmptyState();
                accounts.call(page.store, "libraryResolve", null, next -> showLibrary(page, next, requested));
                return;
            }
        } else if ("signedOut".equals(reply.optString("error"))) {
            page.adapter.submit(new ArrayList<>());
            snack(getString(steam ? R.string.steam_signed_out_again : R.string.epic_signed_out_again));
        } else if (page.adapter.isEmpty()) {
            snack(StoreAccounts.message(this, page.store, reply));
        }
        page.loading = false;
        showEmptyState();
        if (page.refreshPending) {
            page.refreshPending = false;
            load(page, true);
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
        for (StorePage page : stores) {
            List<Program> programs = new ArrayList<>(page.installed.values());
            if (programs.isEmpty() && page.unsized) {
                continue;
            }
            page.unsized = programs.isEmpty();
            sizer.execute(() -> {
                Map<String, Long> sizes = new HashMap<>();
                for (Program program : programs) {
                    sizes.put(program.storeApp(), Library.installedBytes(program));
                }
                runOnUiThread(() -> {
                    if (!isDestroyed()) {
                        page.adapter.sizes(sizes);
                    }
                });
            });
        }
    }

    private void showCovers() {
        Map<String, String> urls = new HashMap<>();
        for (StorePage page : stores) {
            for (Program program : page.installed.values()) {
                String url = page.adapter.coverOf(program.storeApp());
                StoreDownloads.Entry entry = page.entries.get(program.storeApp());
                if (url.isEmpty() && entry != null) {
                    url = entry.cover;
                }
                if (!url.isEmpty()) {
                    urls.put(program.id(), url);
                }
                StoreGameAdapter.Game game = page.adapter.gameOf(program.storeApp());
                if (StoreAccounts.STEAM.equals(page.store) && game != null) {
                    GameArtwork.fetch(this, program, game.hero, game.logo, url);
                }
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

    private static Program storeHero(StorePage page) {
        Program pick = null;
        for (Program program : page.installed.values()) {
            if (pick == null || program.lastStarted() > pick.lastStarted()
                    || program.lastStarted() == pick.lastStarted() && program.name().compareToIgnoreCase(pick.name()) < 0) {
                pick = program;
            }
        }
        return pick;
    }

    private void bindTop(TopHolder holder, StorePage page) {
        boolean home = page == null;
        Program top = home ? hero : storeHero(page);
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

    static void styleOutlined(Palette palette, MaterialButton... buttons) {
        int text = palette.get(Palette.Role.TEXT_PRIMARY);
        for (MaterialButton button : buttons) {
            button.setStrokeWidth(Math.round(button.getResources().getDisplayMetrics().density));
            button.setStrokeColor(ColorStateList.valueOf(ColorUtils.setAlphaComponent(text, 0x66)));
            button.setBackgroundTintList(ColorStateList.valueOf(
                    ColorUtils.setAlphaComponent(palette.get(Palette.Role.BACKGROUND), 0x99)));
            button.setTextColor(text);
        }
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
        holder.name.setTextSize(HERO_NAME_SP);
        if (holder.name.getPaint().measureText(program.name()) > holder.name.getMaxWidth()) {
            holder.name.setTextSize(HERO_LONG_NAME_SP);
        }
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
        holder.syncFrame.setVisibility(View.GONE);
        if (!failed && !program.cloud().isEmpty()) {
            showCloud(holder, program, when);
        }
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

    private void showCloud(TopHolder holder, Program program, CharSequence when) {
        boolean saving = ClientSession.CLOUD_SAVING.equals(program.cloud());
        boolean failed = ClientSession.CLOUD_FAILED.equals(program.cloud());
        int text = palette.get(Palette.Role.TEXT_PRIMARY);
        SpannableStringBuilder detail = new SpannableStringBuilder();
        if (!saving) {
            detail.append(failed ? getString(R.string.cloud_kept_here) : when);
            if (failed) {
                detail.setSpan(new ForegroundColorSpan(text), 0, detail.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
            detail.append(" \u00B7 ");
        }
        int start = detail.length();
        detail.append(getString(saving ? R.string.cloud_saving : failed ? R.string.cloud_failed : R.string.cloud_saved));
        detail.setSpan(new ForegroundColorSpan(failed ? palette.get(Palette.Role.WARNING) : text), start, detail.length(),
                Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
        Drawable cloud = getDrawable(saving ? R.drawable.ic_cloud_saving : failed ? R.drawable.ic_cloud_failed : R.drawable.ic_cloud_saved).mutate();
        cloud.setTint(palette.get(saving ? Palette.Role.TEXT_SECONDARY : failed ? Palette.Role.WARNING : Palette.Role.ACCENT));
        holder.detail.setText(detail);
        holder.detail.setCompoundDrawablesRelativeWithIntrinsicBounds(cloud, null, null, null);
        holder.syncFrame.setVisibility(failed ? View.VISIBLE : View.GONE);
        holder.sync.setOnClickListener(button ->
                StoreLaunch.steamUpdateThen(this, () -> ClientSession.sync(this, program), this::snack));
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
                for (StorePage page : stores) {
                    page.adapter.search(text.toString());
                }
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

    static boolean gamepadConnected() {
        for (int id : InputDevice.getDeviceIds()) {
            InputDevice device = InputDevice.getDevice(id);
            if (device != null && !device.isVirtual()
                    && ((device.getSources() & InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD
                    || (device.getSources() & InputDevice.SOURCE_JOYSTICK) == InputDevice.SOURCE_JOYSTICK)) {
                return true;
            }
        }
        return false;
    }

    private void showHints() {
        boolean pad = gamepadConnected();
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

    private final class StorePage {
        final String store;
        final int tab;
        final StoreGameAdapter adapter;
        final TopAdapter top;
        final ConcatAdapter page;
        final Map<String, Program> installed = new HashMap<>();
        final Set<String> finished = new HashSet<>();
        Map<String, StoreDownloads.Entry> entries = new HashMap<>();
        boolean loading;
        boolean refreshPending;
        boolean incomplete;
        int batches;
        int signOuts;
        boolean unsized = true;

        StorePage(String store, int tab) {
            this.store = store;
            this.tab = tab;
            signOuts = StoreAccounts.signOuts(store);
            adapter = new StoreGameAdapter(store, new File(getCacheDir(), "covers"), palette, new StoreGameAdapter.Listener() {
                @Override
                public void onOpen(StoreGameAdapter.Game game) {
                    openStoreGame(StorePage.this, game);
                }

                @Override
                public void onActions(StoreGameAdapter.Game game) {
                    storeActions(StorePage.this, game);
                }

                @Override
                public void onCover(String url) {
                    GamingActivity.this.adapter.coverReady(url);
                    recentAdapter.coverReady(url);
                    if (heroHolder != null && hero != null && url.equals(recentAdapter.coverUrl(hero))) {
                        bindHero(heroHolder, hero);
                    }
                }
            });
            top = new TopAdapter(this);
            page = new ConcatAdapter(top, adapter);
        }
    }

    private final class TopAdapter extends RecyclerView.Adapter<TopHolder> {
        private final StorePage store;
        private int count;

        TopAdapter(StorePage store) {
            this.store = store;
        }

        void refresh() {
            int wanted = (store == null ? adapter.getItemCount() : store.adapter.getItemCount()) > 0 ? 1 : 0;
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
            styleOutlined(palette, (MaterialButton) holder.options, (MaterialButton) holder.sync);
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
            bindTop(holder, store);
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
        final View sync;
        final View syncFrame;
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
            sync = view.findViewById(R.id.hero_sync);
            syncFrame = view.findViewById(R.id.hero_sync_frame);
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
