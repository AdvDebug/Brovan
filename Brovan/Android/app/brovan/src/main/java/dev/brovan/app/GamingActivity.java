package dev.brovan.app;

import android.content.Intent;
import android.graphics.drawable.GradientDrawable;
import android.hardware.input.InputManager;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.TextView;
import android.util.Log;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.ColorUtils;
import androidx.recyclerview.widget.GridLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.snackbar.Snackbar;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** The gaming mode home: the user's games as covers, playable with touch or a controller. */
public class GamingActivity extends AppCompatActivity implements InputManager.InputDeviceListener {

    private static final int CARD_DP = 160;
    private static final int TAB_ALL = 0;
    private static final int TAB_EPIC = 1;
    private static final int MAX_EPIC_BATCHES = 250;
    private static final String STATE_TAB = "tab";

    private static final String TAG = "BrovanGaming";
    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    private Settings settings;
    private Palette palette;
    private Library library;
    private ProgramActions actions;
    private ProgramImport programImport;
    private ProgramAdapter adapter;
    private RecyclerView games;
    private GridLayoutManager grid;
    private View empty;
    private TextView emptyTitle;
    private TextView emptyBody;
    private View emptyAdd;
    private TextView count;
    private EditText search;
    private View hints;
    private InputManager inputs;
    private boolean focusPlaced;
    private StoreAccounts accounts;
    private StoreGameAdapter epicAdapter;
    private TextView[] tabs;
    private TextView emptyNote;
    private int tab = TAB_ALL;
    private boolean epicLoading;
    private boolean epicRefreshPending;
    private boolean epicIncomplete;
    private int epicBatches;
    private boolean resumed;
    private TextView downloadsChip;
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

        count = findViewById(R.id.gaming_count);
        empty = findViewById(R.id.gaming_empty);
        emptyTitle = findViewById(R.id.gaming_empty_title);
        emptyBody = findViewById(R.id.gaming_empty_body);
        emptyAdd = findViewById(R.id.gaming_empty_add);
        hints = findViewById(R.id.gaming_hints);
        search = findViewById(R.id.gaming_search);
        games = findViewById(R.id.gaming_games);
        emptyNote = findViewById(R.id.gaming_empty_note);
        tabs = new TextView[]{findViewById(R.id.gaming_tab_all), findViewById(R.id.gaming_tab_epic)};
        for (int i = 0; i < tabs.length; i++) {
            int index = i;
            tabs[i].setOnClickListener(chip -> selectTab(index, true));
        }
        accounts = new StoreAccounts(this, worker);
        epicAdapter = new StoreGameAdapter(new File(getCacheDir(), "covers"), palette, this::openEpicGame);
        downloadsChip = findViewById(R.id.gaming_downloads);
        downloadsChip.setOnClickListener(chip -> startActivity(new Intent(this, DownloadsActivity.class)));

        adapter = new ProgramAdapter(new File(getCacheDir(), "icons"),
                GuestAssets.systemResource(this, "imageres.dll.mun"), palette, new ProgramAdapter.Listener() {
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
        });
        adapter.setStyle(ProgramAdapter.Style.CONSOLE);
        grid = new GridLayoutManager(this, columns());
        games.setLayoutManager(grid);
        games.setAdapter(adapter);

        findViewById(R.id.gaming_add).setOnClickListener(button -> programImport.show());
        emptyAdd.setOnClickListener(button -> {
            if (tab == TAB_EPIC) {
                EpicSignIn.show(this, accounts, () -> loadEpic(true));
            } else {
                programImport.show();
            }
        });
        findViewById(R.id.gaming_menu).setOnClickListener(button -> showMenu());
        findViewById(R.id.gaming_search_toggle).setOnClickListener(button -> toggleSearch());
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
                Program program = focusedProgram();
                if (program != null && event.getRepeatCount() == 0) {
                    openOptions(program);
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
        showEmptyState();
        if (tab == TAB_ALL && !focusPlaced) {
            focusLastPlayed(shown);
        }
        if (fullRefresh) {
            epicAdapter.installed(new HashSet<>(epicInstalled.keySet()));
            actions.offerLowMemory(shown);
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
        downloadsChip.setVisibility(epic.isEmpty() && active == 0 ? View.GONE : View.VISIBLE);
        downloadsChip.setText(active == 0 ? getString(R.string.downloads_title) : getString(R.string.downloads_chip, active));
        epicAdapter.downloads(epic);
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
        int shown = tab == TAB_EPIC ? epicAdapter.getItemCount() : adapter.getItemCount();
        count.setText(shown == 0 ? "" : Integer.toString(shown));
        boolean none = shown == 0;
        empty.setVisibility(none ? View.VISIBLE : View.GONE);
        emptyNote.setVisibility(View.GONE);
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
            GradientDrawable pill = new GradientDrawable();
            pill.setCornerRadius(16 * getResources().getDisplayMetrics().density);
            pill.setColor(selected ? ColorUtils.setAlphaComponent(palette.get(Palette.Role.ACCENT), 0x2E) : 0);
            tabs[i].setBackground(pill);
        }
        emptyBody.setVisibility(View.VISIBLE);
        games.setAdapter(tab == TAB_EPIC ? epicAdapter : adapter);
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

    private void focusLastPlayed(List<Program> shown) {
        Program last = null;
        for (Program program : shown) {
            if (last == null || program.lastStarted() > last.lastStarted()) {
                last = program;
            }
        }
        if (last == null) {
            return;
        }
        int position = adapter.positionOf(last.id());
        if (position == RecyclerView.NO_POSITION) {
            return;
        }
        focusPlaced = true;
        games.scrollToPosition(position);
        games.post(() -> {
            RecyclerView.ViewHolder holder = games.findViewHolderForAdapterPosition(position);
            if (holder != null) {
                holder.itemView.requestFocus();
            }
        });
    }

    private Program focusedProgram() {
        View focused = getCurrentFocus();
        if (focused == null || tab != TAB_ALL) {
            return null;
        }
        View card = games.findContainingItemView(focused);
        if (card == null) {
            return null;
        }
        return adapter.at(games.getChildAdapterPosition(card));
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

    private void showMenu() {
        startActivity(new Intent(this, GamingSettingsActivity.class));
    }

    private void launch(Program program) {
        StoreLaunch.start(this, program, settings, this::startActivity, this::snack);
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
}
