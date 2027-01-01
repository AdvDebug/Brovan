package dev.brovan.app;

import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Outline;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.LayerDrawable;
import android.os.Bundle;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.view.View;
import android.view.ViewOutlineProvider;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.snackbar.Snackbar;

import java.io.File;
import java.io.IOException;
import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class GameOptionsActivity extends AppCompatActivity {

    private static final int REQUEST_CONTROLS = 1;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    private Settings defaults;
    private Palette palette;
    private Library library;
    private ProgramActions actions;
    private Program program;
    private boolean launched;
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
        Theming.fullScreen(this, findViewById(R.id.go_root));
        View headerLine = findViewById(R.id.go_header_line);
        View leftPane = findViewById(R.id.go_left_scroll);
        View rightPane = findViewById(R.id.go_right_scroll);
        View leftShade = findViewById(R.id.go_left_shade);
        View rightShade = findViewById(R.id.go_right_shade);
        View leftFooter = findViewById(R.id.go_left_footer);
        View rightFooter = findViewById(R.id.go_right_footer);
        Runnable edges = () -> {
            boolean left = leftPane.canScrollVertically(-1);
            boolean right = rightPane.canScrollVertically(-1);
            leftShade.setVisibility(left ? View.VISIBLE : View.INVISIBLE);
            rightShade.setVisibility(right ? View.VISIBLE : View.INVISIBLE);
            headerLine.setVisibility(left || right ? View.VISIBLE : View.INVISIBLE);
            leftFooter.setVisibility(leftPane.canScrollVertically(1) ? View.VISIBLE : View.INVISIBLE);
            rightFooter.setVisibility(rightPane.canScrollVertically(1) ? View.VISIBLE : View.INVISIBLE);
        };
        leftPane.setOnScrollChangeListener((pane, x, y, oldX, oldY) -> edges.run());
        rightPane.setOnScrollChangeListener((pane, x, y, oldX, oldY) -> edges.run());
        leftPane.addOnLayoutChangeListener((pane, l, t, r, b, ol, ot, or, ob) -> edges.run());
        rightPane.addOnLayoutChangeListener((pane, l, t, r, b, ol, ot, or, ob) -> edges.run());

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
        findViewById(R.id.go_play).setOnClickListener(button -> {
            launched = true;
            StoreLaunch.start(this, program, defaults, this::startActivity, this::snack);
        });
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
        ImageView cover = findViewById(R.id.go_cover);
        View well = findViewById(R.id.go_art);
        float density = getResources().getDisplayMetrics().density;
        well.setOutlineProvider(new ViewOutlineProvider() {
            @Override
            public void getOutline(View view, Outline outline) {
                outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), 12 * density);
            }
        });
        well.setClipToOutline(true);
        GradientDrawable iconCorners = new GradientDrawable();
        iconCorners.setCornerRadius(16 * density);
        iconCorners.setColor(0);
        icon.setBackground(iconCorners);
        icon.setClipToOutline(true);
        StoreDownloads.Entry entry = program.store().isEmpty() ? null
                : StoreDownloads.find(this, program.store(), program.storeApp());
        String url = entry == null ? "" : entry.cover;
        File covers = new File(getCacheDir(), "covers");
        worker.execute(() -> {
            Bitmap stored = StoreGameAdapter.cachedCover(covers, url);
            Bitmap art = stored == null ? ExeIcon.extract(program.executable()) : null;
            runOnUiThread(() -> {
                if (isDestroyed()) {
                    return;
                }
                if (stored != null) {
                    cover.setVisibility(View.VISIBLE);
                    cover.setImageBitmap(stored);
                    icon.setVisibility(View.GONE);
                    return;
                }
                if (art != null) {
                    icon.setImageBitmap(ProgramAdapter.sharpIcon(art, icon.getLayoutParams().width));
                    int tint = ProgramAdapter.tintOf(art);
                    Drawable backdrop = ProgramAdapter.artBackdrop(palette, tint);
                    well.setBackground(ProgramAdapter.colourless(tint) ? new LayerDrawable(new Drawable[]{backdrop,
                            ProgramAdapter.glow(palette, 120 * getResources().getDisplayMetrics().density)}) : backdrop);
                } else {
                    icon.setImageDrawable(ProgramAdapter.monogram(palette, program.name()));
                    well.setBackground(ProgramAdapter.artBackdrop(palette, ProgramAdapter.nameTint(program.name())));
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
        GamingSettingsActivity.addChevron(layout, palette);
        layout.setOnClickListener(row -> startActivityForResult(new Intent(this, ControlsActivity.class)
                .putExtra(ProgramSettings.EXTRA_PROFILE_ID, program.id())
                .putExtra(ControlsActivity.EXTRA_LAYOUT, own.controlLayout()), REQUEST_CONTROLS));

        choice(R.string.settings_upscaling, "upscaler", getResources().getStringArray(R.array.upscalers),
                defaults.upscaler(), own.upscaler());
        choice(R.string.settings_render_scale, "render_scale", getResources().getStringArray(R.array.render_scales),
                defaults.renderScale(), own.renderScale());
        toggle(R.string.settings_show_fps, "show_fps", defaults.showFps(), own.showFps());
        toggle(R.string.settings_sustained, "sustained", defaults.sustainedPerformance(), own.sustainedPerformance());

        boolean failed = !program.lastFailure().isEmpty();
        if (failed || !program.sessions().isEmpty()) {
            View runs = GamingSettingsActivity.addRow(list, palette, getString(R.string.program_last_run),
                    getString(failed ? R.string.program_run_failed_short : R.string.runs_earlier));
            GamingSettingsActivity.addChevron(runs, palette);
            if (failed) {
                ((TextView) runs.findViewById(R.id.setting_summary)).setTextColor(palette.get(Palette.Role.WARNING));
            }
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
            GamingSettingsActivity.addChevron(update, palette);
            update.setOnClickListener(row -> InstallSheet.showUpdate(this, new StoreAccounts(this, worker), worker, library,
                    program, () -> snack(getString(R.string.downloads_queued))));
        }
        if (!program.storeIdentified()) {
            return;
        }
        View repair = GamingSettingsActivity.addRow(list, palette, getString(R.string.repair_row),
                getString(R.string.repair_row_body));
        GamingSettingsActivity.addChevron(repair, palette);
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
        if (launched && program != null) {
            launched = false;
            reload();
        }
    }

    private void choice(int title, String key, String[] labels, int defaultIndex, int currentIndex) {
        int safeDefault = Math.max(0, Math.min(defaultIndex, labels.length - 1));
        String inherited = getString(R.string.program_default_value, labels[safeDefault]);
        boolean overridden = program.values().containsKey(key);
        CharSequence[] options = new CharSequence[labels.length + 1];
        options[0] = inherited;
        System.arraycopy(labels, 0, options, 1, labels.length);
        pick(title, overridden ? ownValue(labels[currentIndex]) : inherited, options, overridden ? currentIndex + 1 : 0,
                index -> index == 0 ? null : Integer.toString(index - 1), key);
    }

    private void toggle(int title, String key, boolean fallback, boolean current) {
        String inherited = getString(R.string.program_default_value,
                getString(fallback ? R.string.setting_on : R.string.setting_off));
        boolean overridden = program.values().containsKey(key);
        CharSequence[] options = {inherited, getString(R.string.setting_on), getString(R.string.setting_off)};
        CharSequence shown = overridden ? ownValue(getString(current ? R.string.setting_on : R.string.setting_off)) : inherited;
        pick(title, shown, options, overridden ? (current ? 1 : 2) : 0,
                index -> index == 0 ? null : Boolean.toString(index == 1), key);
    }

    private CharSequence ownValue(String value) {
        SpannableStringBuilder text = new SpannableStringBuilder(getString(R.string.game_options_own_value, value));
        text.setSpan(new ForegroundColorSpan(palette.get(Palette.Role.TEXT_PRIMARY)), 0, value.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return text;
    }

    private interface Encode {
        String value(int index);
    }

    private void pick(int title, CharSequence shown, CharSequence[] options, int checked, Encode encode, String key) {
        View row = GamingSettingsActivity.addRow(list, palette, getString(title), shown);
        GamingSettingsActivity.addChevron(row, palette);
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
