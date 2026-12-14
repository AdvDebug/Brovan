package dev.brovan.app;

import android.content.Intent;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.ColorUtils;

import com.google.android.material.card.MaterialCardView;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.snackbar.Snackbar;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.function.IntConsumer;

/** The settings a player needs in gaming mode. Everything else stays in power user mode. */
public class GamingSettingsActivity extends AppCompatActivity {

    private static final String STATE_SECTION = "section";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    private Settings settings;
    private StoreAccounts accounts;
    private Palette palette;
    private FrameLayout pane;
    private TextView[] nav;
    private int section;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        settings = new Settings(this);
        palette = settings.palette();
        Theming.install(this, palette);

        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_gaming_settings);
        Theming.apply(this, Palette.defaults(), palette);

        accounts = new StoreAccounts(this, worker);
        pane = findViewById(R.id.gs_pane);
        nav = new TextView[]{
                findViewById(R.id.gs_controls),
                findViewById(R.id.gs_performance),
                findViewById(R.id.gs_look),
                findViewById(R.id.gs_accounts),
                findViewById(R.id.gs_about)};
        for (int i = 0; i < nav.length; i++) {
            int index = i;
            nav[i].setOnClickListener(item -> show(index));
        }

        findViewById(R.id.gs_back).setOnClickListener(button -> finish());
        findViewById(R.id.gs_power).setOnClickListener(item -> {
            settings.setMode(Settings.MODE_POWER);
            startActivity(new Intent(this, MainActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
            finish();
        });

        show(savedInstanceState == null ? 0 : savedInstanceState.getInt(STATE_SECTION));
        nav[section].requestFocus();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        worker.shutdownNow();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putInt(STATE_SECTION, section);
    }

    private void show(int index) {
        section = Math.max(0, Math.min(index, nav.length - 1));
        for (int i = 0; i < nav.length; i++) {
            nav[i].setBackground(i == section ? selectedBackground() : null);
        }

        pane.removeAllViews();
        switch (section) {
            case 0:
                showControls();
                break;
            case 1:
                showPerformance();
                break;
            case 2:
                showLook();
                break;
            case 3:
                showAccounts();
                break;
            default:
                showAbout();
                break;
        }
    }

    private void showControls() {
        LinearLayout list = list();
        View layout = row(list, R.string.program_control_layout, R.string.settings_control_layout_summary);
        layout.setOnClickListener(row -> startActivity(new Intent(this, ControlsActivity.class)));
        toggle(list, R.string.settings_rumble, R.string.settings_rumble_summary, settings.rumble(), settings::setRumble);
    }

    private void showPerformance() {
        LinearLayout list = list();
        toggle(list, R.string.settings_show_fps, R.string.settings_show_fps_summary, settings.showFps(),
                settings::setShowFps);
        toggle(list, R.string.settings_sustained, R.string.settings_sustained_summary, settings.sustainedPerformance(),
                settings::setSustainedPerformance);
        choice(list, R.string.settings_render_scale, getResources().getStringArray(R.array.render_scales),
                settings.renderScale(), settings::setRenderScale);
    }

    private void showLook() {
        LinearLayout list = list();
        TextView label = new TextView(this);
        label.setText(R.string.theme_presets);
        label.setTextColor(palette.get(Palette.Role.ACCENT));
        label.setTextSize(13);
        label.setPadding(dp(14), dp(4), dp(14), dp(10));
        list.addView(label);

        HorizontalScrollView strip = new HorizontalScrollView(this);
        strip.setHorizontalScrollBarEnabled(false);
        strip.setClipToPadding(false);
        strip.setPadding(dp(14), 0, dp(14), 0);
        LinearLayout chips = new LinearLayout(this);
        strip.addView(chips);
        list.addView(strip);

        for (Palette.Preset preset : Palette.Preset.values()) {
            Palette colors = preset.palette();
            MaterialCardView chip = (MaterialCardView) LayoutInflater.from(this)
                    .inflate(R.layout.item_theme_preset, chips, false);
            ((TextView) chip.findViewById(R.id.preset_name)).setText(preset.labelId);
            ((TextView) chip.findViewById(R.id.preset_name)).setTextColor(palette.get(Palette.Role.TEXT_PRIMARY));
            ColorPicker.swatch(chip.findViewById(R.id.preset_background), colors.get(Palette.Role.BACKGROUND));
            ColorPicker.swatch(chip.findViewById(R.id.preset_surface), colors.get(Palette.Role.SURFACE));
            ColorPicker.swatch(chip.findViewById(R.id.preset_accent), colors.get(Palette.Role.ACCENT));
            boolean current = palette.sameAs(colors);
            chip.setCardBackgroundColor(palette.get(Palette.Role.SURFACE));
            chip.setStrokeColor(palette.get(current ? Palette.Role.ACCENT : Palette.Role.OUTLINE));
            chip.setStrokeWidth(dp(current ? 2 : 1));
            chip.setOnClickListener(card -> {
                if (!palette.sameAs(colors)) {
                    settings.setPalette(colors);
                    recreate();
                }
            });
            chips.addView(chip);
        }
    }

    private void showAccounts() {
        LinearLayout list = list();
        View epic = addRow(list, palette, getString(R.string.account_epic), EpicSignIn.summary(this, accounts));
        epic.setOnClickListener(row -> EpicSignIn.accountRow(this, accounts, () -> show(section)));
        TextView note = new TextView(this);
        note.setText(R.string.epic_unofficial);
        note.setTextColor(palette.get(Palette.Role.TEXT_SECONDARY));
        note.setTextSize(12);
        note.setPadding(dp(14), dp(8), dp(14), 0);
        list.addView(note);
    }

    private void showAbout() {
        View about = LayoutInflater.from(this).inflate(R.layout.screen_about, pane, false);
        Theming.apply(about, Palette.defaults(), palette);
        AboutPage.bind(this, about, this::snack);
        pane.addView(about);
    }

    private LinearLayout list() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setPadding(dp(16), dp(12), dp(20), dp(16));
        scroll.addView(list, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        pane.addView(scroll);
        return list;
    }

    private View row(LinearLayout list, int title, int summary) {
        return addRow(list, palette, getString(title), getString(summary));
    }

    static View addRow(LinearLayout list, Palette palette, CharSequence title, CharSequence summary) {
        View row = LayoutInflater.from(list.getContext()).inflate(R.layout.item_gaming_setting, list, false);
        Theming.apply(row, Palette.defaults(), palette);
        ((TextView) row.findViewById(R.id.setting_title)).setText(title);
        ((TextView) row.findViewById(R.id.setting_summary)).setText(summary);
        list.addView(row);
        return row;
    }

    private void toggle(LinearLayout list, int title, int summary, boolean checked, Consumer<Boolean> onChange) {
        View row = row(list, title, summary);
        MaterialSwitch toggle = new MaterialSwitch(this);
        toggle.setChecked(checked);
        toggle.setClickable(false);
        toggle.setFocusable(false);
        ((ViewGroup) row.findViewById(R.id.setting_end)).addView(toggle);
        row.setOnClickListener(clicked -> {
            toggle.setChecked(!toggle.isChecked());
            onChange.accept(toggle.isChecked());
        });
    }

    private void choice(LinearLayout list, int title, String[] labels, int selected, IntConsumer onChange) {
        int initial = Math.max(0, Math.min(selected, labels.length - 1));
        View row = addRow(list, palette, getString(title), labels[initial]);
        TextView value = row.findViewById(R.id.setting_summary);
        value.setTag(initial);
        row.setOnClickListener(clicked -> Theming.dialog(this)
                .setTitle(title)
                .setSingleChoiceItems(labels, (int) value.getTag(), (dialog, position) -> {
                    value.setText(labels[position]);
                    value.setTag(position);
                    onChange.accept(position);
                    dialog.dismiss();
                }).setNegativeButton(android.R.string.cancel, null).show());
    }

    private GradientDrawable selectedBackground() {
        GradientDrawable fill = new GradientDrawable();
        fill.setColor(ColorUtils.setAlphaComponent(palette.get(Palette.Role.ACCENT), 0x2E));
        fill.setCornerRadius(dp(10));
        return fill;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void snack(String message) {
        Snackbar.make(findViewById(R.id.gs_root), message, Snackbar.LENGTH_LONG).show();
    }
}
