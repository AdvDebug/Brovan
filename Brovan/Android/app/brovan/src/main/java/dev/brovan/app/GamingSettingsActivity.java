package dev.brovan.app;

import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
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

public class GamingSettingsActivity extends AppCompatActivity {

    private static final String STATE_SECTION = "section";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    private Settings settings;
    private StoreAccounts accounts;
    private Palette palette;
    private FrameLayout pane;
    private TextView sectionTitle;
    private View headerLine;
    private View navShade;
    private View paneShade;
    private ScrollView navScroll;
    private ScrollView paneScroll;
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
        Theming.fullScreen(this, findViewById(R.id.gs_root));

        accounts = new StoreAccounts(this, worker);
        pane = findViewById(R.id.gs_pane);
        sectionTitle = findViewById(R.id.gs_section_title);
        headerLine = findViewById(R.id.gs_header_line);
        navShade = findViewById(R.id.gs_nav_shade);
        paneShade = findViewById(R.id.gs_pane_shade);
        navScroll = findViewById(R.id.gs_nav_scroll);
        navScroll.setOnScrollChangeListener((view, x, y, oldX, oldY) -> showEdges());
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
            startActivity(MainActivity.restartHome(this));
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
        paneScroll = null;
        sectionTitle.setText(nav[section].getText());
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
        addChevron(layout, palette);
        layout.setOnClickListener(row -> startActivity(new Intent(this, ControlsActivity.class)));
        toggle(list, R.string.settings_rumble, R.string.settings_rumble_summary, settings.rumble(), settings::setRumble);
    }

    private void showPerformance() {
        LinearLayout list = list();
        toggle(list, R.string.settings_show_fps, R.string.settings_show_fps_summary, settings.showFps(),
                settings::setShowFps);
        toggle(list, R.string.settings_sustained, R.string.settings_sustained_summary, settings.sustainedPerformance(),
                settings::setSustainedPerformance);
        choice(list, R.string.settings_upscaling, getResources().getStringArray(R.array.upscalers),
                settings.upscaler(), settings::setUpscaler);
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
            Theming.paintPreset(chip, colors, palette);
            chip.setOnClickListener(card -> {
                if (!palette.sameAs(colors)) {
                    settings.setPalette(colors);
                    recreate();
                }
            });
            chips.addView(chip);
        }
        toggle(list, R.string.companion_show, R.string.companion_show_summary, settings.companion(),
                settings::setCompanion);
    }

    private void showAccounts() {
        LinearLayout list = list();
        View epic = addRow(list, palette, getString(R.string.account_epic), accounts.summary(StoreAccounts.EPIC));
        epic.setOnClickListener(row -> StoreAccounts.accountRow(this, accounts, StoreAccounts.EPIC, () -> show(section)));
        View steam = addRow(list, palette, getString(R.string.account_steam), accounts.summary(StoreAccounts.STEAM));
        steam.setOnClickListener(row -> StoreAccounts.accountRow(this, accounts, StoreAccounts.STEAM, () -> show(section)));
        TextView note = new TextView(this);
        note.setText(getString(R.string.epic_unofficial) + "\n" + getString(R.string.steam_unofficial));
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
        paneScroll = (ScrollView) about;
        paneScroll.setOnScrollChangeListener((view, x, y, oldX, oldY) -> showEdges());
        showEdges();
    }

    private LinearLayout list() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setPadding(dp(16), 0, dp(6), dp(16));
        scroll.addView(list, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        pane.addView(scroll);
        paneScroll = scroll;
        scroll.setOnScrollChangeListener((view, x, y, oldX, oldY) -> showEdges());
        showEdges();
        return list;
    }

    private void showEdges() {
        boolean nav = navScroll.canScrollVertically(-1);
        boolean list = paneScroll != null && paneScroll.canScrollVertically(-1);
        navShade.setVisibility(nav ? View.VISIBLE : View.INVISIBLE);
        paneShade.setVisibility(list ? View.VISIBLE : View.INVISIBLE);
        headerLine.setVisibility(nav || list ? View.VISIBLE : View.INVISIBLE);
    }

    private View row(LinearLayout list, int title, int summary) {
        return addRow(list, palette, getString(title), getString(summary));
    }

    static void addChevron(View row, Palette palette) {
        ImageView chevron = new ImageView(row.getContext());
        chevron.setImageResource(R.drawable.ic_chevron_right);
        chevron.setImageTintList(ColorStateList.valueOf(palette.get(Palette.Role.TEXT_SECONDARY)));
        ((ViewGroup) row.findViewById(R.id.setting_end)).addView(chevron);
    }

    static View addRow(LinearLayout list, Palette palette, CharSequence title, CharSequence summary) {
        if (list.getChildCount() > 0) {
            View divider = new View(list.getContext());
            divider.setBackgroundColor(palette.get(Palette.Role.OUTLINE));
            LinearLayout.LayoutParams line = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,
                    Math.max(1, Math.round(list.getResources().getDisplayMetrics().density)));
            int inset = Math.round(14 * list.getResources().getDisplayMetrics().density);
            line.setMarginStart(inset);
            line.setMarginEnd(inset);
            list.addView(divider, line);
        }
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
        View row = addRow(list, palette, getString(title), "");
        Theming.bindChoice(row, row.findViewById(R.id.setting_summary), labels, selected, onChange,
                () -> Theming.dialog(this).setTitle(title));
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
