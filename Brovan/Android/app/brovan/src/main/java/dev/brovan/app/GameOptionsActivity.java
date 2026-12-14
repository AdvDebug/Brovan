package dev.brovan.app;

import android.content.Intent;
import android.graphics.Bitmap;
import android.os.Bundle;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.snackbar.Snackbar;

import java.io.IOException;
import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** One game's options in gaming mode: the per-game settings a player changes, saved as they change. */
public class GameOptionsActivity extends AppCompatActivity {

    private static final int REQUEST_CONTROLS = 1;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    private Settings defaults;
    private Palette palette;
    private Library library;
    private ProgramActions actions;
    private Program program;
    private LinearLayout list;
    private int revision;
    private final Runnable updatesChanged = StoreUpdates.redrawOnChange(this, this::reload);

    static Intent intentFor(AppCompatActivity activity, Program program) {
        return new Intent(activity, GameOptionsActivity.class).putExtra(ProgramSettings.EXTRA_PROFILE_ID, program.id());
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        defaults = new Settings(this);
        palette = defaults.palette();
        Theming.install(this, palette);

        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_game_options);
        Theming.apply(this, Palette.defaults(), palette);

        library = new Library(this);
        try {
            program = library.find(getIntent().getStringExtra(ProgramSettings.EXTRA_PROFILE_ID));
        } catch (IOException failure) {
            snack(failure.getMessage());
            finish();
            return;
        }
        actions = new ProgramActions(this, library, worker, palette, new ProgramActions.Host() {
            @Override
            public void message(String text) {
                snack(text);
            }

            @Override
            public void libraryChanged() {
                finish();
            }
        });

        list = findViewById(R.id.go_list);
        ((TextView) findViewById(R.id.go_name)).setText(program.name());
        findViewById(R.id.go_back).setOnClickListener(button -> finish());
        findViewById(R.id.go_pin).setOnClickListener(item -> actions.pinShortcut(program));
        View remove = findViewById(R.id.go_remove);
        remove.setVisibility(program.installed() ? View.GONE : View.VISIBLE);
        remove.setOnClickListener(item -> actions.confirmRemove(program));
        loadIcon();
        bindOptions();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        worker.shutdownNow();
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == REQUEST_CONTROLS && result == RESULT_OK) {
            reload();
        }
    }

    private void loadIcon() {
        ImageView icon = findViewById(R.id.go_icon);
        worker.execute(() -> {
            Bitmap art = ExeIcon.extract(program.executable());
            runOnUiThread(() -> {
                if (!isDestroyed() && art != null) {
                    icon.setImageBitmap(art);
                }
            });
        });
    }

    private void bindOptions() {
        list.removeAllViews();
        ProgramSettings own = new ProgramSettings(library, program, defaults);

        boolean ownLayout = program.values().containsKey("layout");
        View layout = GamingSettingsActivity.addRow(list, palette, getString(R.string.game_options_layout),
                getString(ownLayout ? R.string.game_options_layout_own : R.string.game_options_layout_default));
        layout.setOnClickListener(row -> startActivityForResult(new Intent(this, ControlsActivity.class)
                .putExtra(ProgramSettings.EXTRA_PROFILE_ID, program.id())
                .putExtra(ControlsActivity.EXTRA_LAYOUT, own.controlLayout()), REQUEST_CONTROLS));

        choice(R.string.settings_render_scale, "render_scale", getResources().getStringArray(R.array.render_scales),
                defaults.renderScale(), own.renderScale());
        toggle(R.string.settings_show_fps, "show_fps", defaults.showFps(), own.showFps());
        toggle(R.string.settings_sustained, "sustained", defaults.sustainedPerformance(), own.sustainedPerformance());

        if (!program.lastFailure().isEmpty() || !program.sessions().isEmpty()) {
            View runs = GamingSettingsActivity.addRow(list, palette, getString(R.string.program_last_run),
                    getString(R.string.program_last_run_failed));
            runs.setOnClickListener(row -> new RunsSheet(this, worker, program).show());
        }
        if (!program.store().isEmpty()) {
            bindStoreRows();
        }
    }

    private void bindStoreRows() {
        if (program.updateAvailable()) {
            View update = GamingSettingsActivity.addRow(list, palette, getString(R.string.update_button),
                    getString(R.string.update_available, program.storeLatestVersion()));
            update.setOnClickListener(row -> InstallSheet.showUpdate(this, new StoreAccounts(this, worker), worker, library,
                    program, () -> snack(getString(R.string.downloads_queued))));
        }
        if (program.storeItem().isEmpty() || program.storeNamespace().isEmpty()) {
            return;
        }
        View repair = GamingSettingsActivity.addRow(list, palette, getString(R.string.repair_row),
                getString(R.string.repair_row_body));
        repair.setOnClickListener(row -> Theming.dialog(this)
                .setTitle(R.string.repair_row)
                .setMessage(getString(R.string.repair_confirm, program.name()))
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.repair_button, (dialog, which) -> {
                    Program game = program;
                    worker.execute(() -> {
                        int problem = StoreUpdates.repair(this, game);
                        if (problem != 0) {
                            runOnUiThread(() -> {
                                if (!isFinishing() && !isDestroyed()) {
                                    snack(getString(problem));
                                }
                            });
                        }
                    });
                }).show());
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (program != null && !program.store().isEmpty()) {
            StoreUpdates.check(this, program, true, updatesChanged);
        }
    }

    private void choice(int title, String key, String[] labels, int defaultIndex, int currentIndex) {
        int safeDefault = Math.max(0, Math.min(defaultIndex, labels.length - 1));
        String inherited = getString(R.string.program_default_value, labels[safeDefault]);
        boolean overridden = program.values().containsKey(key);
        CharSequence[] options = new CharSequence[labels.length + 1];
        options[0] = inherited;
        System.arraycopy(labels, 0, options, 1, labels.length);
        pick(title, overridden ? labels[currentIndex] : inherited, options, overridden ? currentIndex + 1 : 0,
                index -> index == 0 ? null : Integer.toString(index - 1), key);
    }

    private void toggle(int title, String key, boolean fallback, boolean current) {
        String inherited = getString(R.string.program_default_value,
                getString(fallback ? R.string.setting_on : R.string.setting_off));
        boolean overridden = program.values().containsKey(key);
        CharSequence[] options = {inherited, getString(R.string.setting_on), getString(R.string.setting_off)};
        String shown = overridden ? getString(current ? R.string.setting_on : R.string.setting_off) : inherited;
        pick(title, shown, options, overridden ? (current ? 1 : 2) : 0,
                index -> index == 0 ? null : Boolean.toString(index == 1), key);
    }

    private interface Encode {
        String value(int index);
    }

    private void pick(int title, String shown, CharSequence[] options, int checked, Encode encode, String key) {
        View row = GamingSettingsActivity.addRow(list, palette, getString(title), shown);
        row.setOnClickListener(clicked -> Theming.dialog(this)
                .setTitle(title)
                .setSingleChoiceItems(options, checked, (dialog, index) -> {
                    dialog.dismiss();
                    save(key, encode.value(index));
                }).setNegativeButton(android.R.string.cancel, null).show());
    }

    private void save(String key, String value) {
        try {
            program = library.update(program.id(), Collections.singletonMap(key, value));
            revision++;
            bindOptions();
        } catch (IOException failure) {
            snack(failure.getMessage());
        }
    }

    private void reload() {
        String id = program.id();
        int request = ++revision;
        worker.execute(() -> {
            try {
                Program updated = library.find(id);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed() && request == revision) {
                        program = updated;
                        bindOptions();
                    }
                });
            } catch (IOException failure) {
                runOnUiThread(() -> snack(failure.getMessage()));
            }
        });
    }

    private void snack(String message) {
        if (!isFinishing() && !isDestroyed()) {
            Snackbar.make(findViewById(R.id.go_root), message, Snackbar.LENGTH_LONG).show();
        }
    }
}
