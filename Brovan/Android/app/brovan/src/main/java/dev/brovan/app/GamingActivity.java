package dev.brovan.app;

import android.content.Intent;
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

import androidx.appcompat.app.AppCompatActivity;
import androidx.recyclerview.widget.GridLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.snackbar.Snackbar;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** The gaming mode home: the user's games as covers, playable with touch or a controller. */
public class GamingActivity extends AppCompatActivity implements InputManager.InputDeviceListener {

    private static final int CARD_DP = 160;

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
        emptyAdd.setOnClickListener(button -> programImport.show());
        findViewById(R.id.gaming_menu).setOnClickListener(button -> showMenu());
        findViewById(R.id.gaming_search_toggle).setOnClickListener(button -> toggleSearch());
        bindSearch();

        inputs = getSystemService(InputManager.class);

        if (savedInstanceState == null && !WindowsInstall.filesPresent(this) && !settings.setupDismissed()) {
            startActivity(new Intent(this, SetupActivity.class));
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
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
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (inputs != null) {
            inputs.unregisterInputDeviceListener(this);
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        worker.shutdownNow();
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
        try {
            Set<Integer> active = Library.activeGuestPids(this);
            if (active != null) {
                library.checkRuns(this, active);
            }
            List<Program> shown = new ArrayList<>();
            for (Program program : library.list()) {
                if (!program.installed()) {
                    shown.add(program);
                }
            }
            shown.sort((a, b) -> a.name().toLowerCase(Locale.ROOT).compareTo(b.name().toLowerCase(Locale.ROOT)));
            adapter.submit(shown);
            count.setText(shown.isEmpty() ? "" : Integer.toString(shown.size()));
            showEmptyState();
            if (!focusPlaced) {
                focusLastPlayed(shown);
            }
            actions.offerLowMemory(shown);
        } catch (IOException failure) {
            snack(failure.getMessage());
        }
    }

    private void showEmptyState() {
        boolean none = adapter.getItemCount() == 0;
        empty.setVisibility(none ? View.VISIBLE : View.GONE);
        if (!none) {
            return;
        }
        boolean nothingAdded = adapter.isLibraryEmpty();
        emptyTitle.setText(nothingAdded ? R.string.gaming_empty_title : R.string.library_search_empty_title);
        emptyBody.setText(nothingAdded ? R.string.gaming_empty_body : R.string.library_search_empty_body);
        emptyAdd.setVisibility(nothingAdded ? View.VISIBLE : View.GONE);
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
        if (focused == null) {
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
        try {
            startActivity(PlayerActivity.intentFor(this, program, settings));
        } catch (IOException failure) {
            snack(failure.getMessage());
        }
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
        Snackbar.make(findViewById(R.id.gaming_root), message, Snackbar.LENGTH_LONG).show();
    }
}
