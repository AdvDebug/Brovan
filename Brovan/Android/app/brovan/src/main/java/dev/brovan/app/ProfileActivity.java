package dev.brovan.app;

import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.OnBackPressedCallback;
import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.slider.Slider;
import com.google.android.material.textfield.TextInputLayout;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;


public class ProfileActivity extends AppCompatActivity {

    private static final int REQUEST_CONTROLS = 1;
    private static final String STATE_CHANGES = "changes";
    private static final String STATE_BASELINE = "baseline";
    private static final String STATE_SPEED = "speed";

    private Library library;
    private Settings defaults;
    private Program program;
    private Bundle baseline;
    private final Map<String, String> changes = new HashMap<>();
    private EditText name;
    private EditText executable;
    private EditText arguments;
    private EditText workingDirectory;
    private Slider pointerSpeed;
    private TextView pointerSpeedValue;
    private View pointerSpeedDefault;
    private String speed;

    @Override
    protected void onCreate(Bundle state) {
        defaults = new Settings(this);
        Palette palette = defaults.palette();
        Theming.install(this, palette);
        super.onCreate(state);
        setContentView(R.layout.activity_profile);
        Theming.apply(this, Palette.defaults(), palette);
        library = new Library(this);
        try {
            program = library.find(getIntent().getStringExtra(ProgramSettings.EXTRA_PROFILE_ID));
        } catch (IOException failure) {
            Toast.makeText(this, failure.getMessage(), Toast.LENGTH_LONG).show();
            finish();
            return;
        }

        if (state != null) {
            Bundle saved = state.getBundle(STATE_CHANGES);
            if (saved != null) {
                for (String key : saved.keySet()) {
                    changes.put(key, saved.getString(key));
                }
            }
        }

        MaterialToolbar toolbar = findViewById(R.id.profile_toolbar);
        toolbar.setTitle(program.name());
        toolbar.setNavigationOnClickListener(view -> close());
        name = findViewById(R.id.profile_name);
        executable = findViewById(R.id.profile_executable);
        arguments = findViewById(R.id.profile_arguments);
        workingDirectory = findViewById(R.id.profile_directory);
        pointerSpeed = findViewById(R.id.profile_pointer_speed);
        pointerSpeedValue = findViewById(R.id.profile_pointer_speed_value);
        pointerSpeedDefault = findViewById(R.id.profile_pointer_speed_default);
        name.setText(program.name());
        executable.setText(program.executableName());
        executable.setEnabled(!program.installed() && program.store().isEmpty());
        arguments.setText(program.arguments());
        workingDirectory.setText(program.workingDirectory());
        speed = state != null && state.containsKey(STATE_SPEED)
                ? state.getString(STATE_SPEED, "")
                : currentValues().getProperty("pointer_speed", "");
        pointerSpeed.addOnChangeListener((slider, value, fromUser) -> {
            if (fromUser) {
                speed = Float.toString(ProgramSettings.snapSpeed(value));
                bindSpeed();
            }
        });
        pointerSpeedDefault.setOnClickListener(view -> {
            speed = "";
            bindSpeed();
        });
        bindSpeed();
        baseline = state == null ? null : state.getBundle(STATE_BASELINE);
        if (baseline == null) {
            baseline = new Bundle();
            baseline.putString(Library.KEY_NAME, program.name());
            baseline.putString(Library.KEY_EXECUTABLE, program.executableName());
            baseline.putString(Library.KEY_ARGUMENTS, program.arguments());
            baseline.putString(Library.KEY_WORKING_DIRECTORY, program.workingDirectory());
            baseline.putString("pointer_speed", program.values().getProperty("pointer_speed", ""));
        }

        findViewById(R.id.profile_save).setOnClickListener(view -> save());
        ((TextInputLayout) findViewById(R.id.profile_executable_container))
                .setEndIconOnClickListener(view -> pickExecutable());
        findViewById(R.id.profile_layout).setOnClickListener(view -> {
            Intent intent = new Intent(this, ControlsActivity.class)
                    .putExtra(ProgramSettings.EXTRA_PROFILE_ID, program.id())
                    .putExtra(ControlsActivity.EXTRA_LAYOUT, effective().controlLayout());
            startActivityForResult(intent, REQUEST_CONTROLS);
        });
        findViewById(R.id.profile_reset).setOnClickListener(view -> {
            for (String key : ProgramSettings.OVERRIDE_KEYS) {
                changes.put(key, null);
            }
            speed = "";
            bindSpeed();
            bindOptions();
        });

        bindOptions();
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                close();
            }
        });
    }

    private Properties currentValues() {
        Properties values = program.values();
        for (Map.Entry<String, String> change : changes.entrySet()) {
            if (change.getValue() == null) {
                values.remove(change.getKey());
            } else {
                values.setProperty(change.getKey(), change.getValue());
            }
        }
        return values;
    }

    private ProgramSettings effective() {
        return new ProgramSettings(library,
                new Program(program.id(), program.directory(), currentValues(), program.run()), defaults);
    }

    private void bindOptions() {
        ProgramSettings own = effective();
        choice(R.id.profile_controls, "controls", getResources().getStringArray(R.array.control_schemes),
                defaults.controlScheme(), own.controlScheme());
        choice(R.id.profile_pointer, "pointer", getResources().getStringArray(R.array.pointer_modes),
                defaults.pointerMode(), own.pointerMode());
        choice(R.id.profile_network, "network", getResources().getStringArray(R.array.network_modes),
                own.defaultNetwork(), own.network());
        choice(R.id.profile_upscaling, "upscaler", getResources().getStringArray(R.array.upscalers),
                defaults.upscaler(), own.upscaler());
        choice(R.id.profile_scale, "render_scale", getResources().getStringArray(R.array.render_scales),
                defaults.renderScale(), own.renderScale());
        choice(R.id.profile_display_scale, "display_scale", Settings.displayScaleLabels(this),
                defaults.displayScale(), own.displayScale());
        choice(R.id.profile_x87, "x87", getResources().getStringArray(R.array.x87_modes), defaults.x87(), own.x87());
        choice(R.id.profile_memory, "low_memory", getResources().getStringArray(R.array.low_memory_levels),
                defaults.lowMemory(), own.lowMemory());
        choice(R.id.profile_cores, "cores", Settings.coreLabels(), defaults.cores(), own.cores());
        bindEngine(own);
        toggle(R.id.profile_jit, "jit_cache", defaults.jitCache(), own.jitCache());
        toggle(R.id.profile_pipeline_cache, "pipeline_cache", defaults.pipelineCache(), own.pipelineCache());
        toggle(R.id.profile_background_compile, "background_compile", defaults.backgroundCompile(), own.backgroundCompile());
        toggle(R.id.profile_vulkan, "relax_vulkan", defaults.relaxVulkan(), own.relaxVulkan());
        toggle(R.id.profile_sustained, "sustained", defaults.sustainedPerformance(), own.sustainedPerformance());
        toggle(R.id.profile_show_fps, "show_fps", defaults.showFps(), own.showFps());
        toggle(R.id.profile_developer, "developer", defaults.developerMode(), own.developerMode());
    }

    private void choice(int id, String key, String[] labels, int defaultIndex, int currentIndex) {
        int safeDefault = Math.max(0, Math.min(defaultIndex, labels.length - 1));
        String inherited = getString(R.string.program_default_value, labels[safeDefault]);
        boolean overridden = currentValues().containsKey(key);
        TextView value = findViewById(id);
        value.setText(overridden ? labels[currentIndex] : inherited);
        CharSequence[] options = new CharSequence[labels.length + 1];
        options[0] = inherited;
        System.arraycopy(labels, 0, options, 1, labels.length);
        View.OnClickListener listener = view -> Theming.rowDialog(value)
                .setSingleChoiceItems(options, overridden ? currentIndex + 1 : 0, (dialog, index) -> {
                    changes.put(key, index == 0 ? null : Integer.toString(index - 1));
                    bindOptions();
                    dialog.dismiss();
                }).setNegativeButton(android.R.string.cancel, null).show();
        value.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        ((View) value.getParent()).setFocusable(true);
        ((View) value.getParent()).setOnClickListener(listener);
    }

    private void bindEngine(ProgramSettings own) {
        TextView value = findViewById(R.id.profile_engine);
        TextView summary = findViewById(R.id.profile_engine_summary);
        View row = (View) value.getParent();
        value.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        if (own.developerMode()) {
            value.setText(R.string.settings_engine_developer);
            summary.setText(R.string.settings_engine_developer_summary);
            row.setOnClickListener(null);
            row.setClickable(false);
            row.setFocusable(false);
            return;
        }

        String[] labels = getResources().getStringArray(R.array.engine_choices);
        String inherited = getString(R.string.program_default_value, labels[defaults.engine()]);
        boolean overridden = currentValues().containsKey("engine");
        int current = own.engine();
        value.setText(overridden ? labels[current] : inherited);
        summary.setText(R.string.settings_engine_summary);
        CharSequence[] options = new CharSequence[labels.length + 1];
        options[0] = inherited;
        System.arraycopy(labels, 0, options, 1, labels.length);
        row.setFocusable(true);
        row.setOnClickListener(view -> Theming.rowDialog(value)
                .setSingleChoiceItems(options, overridden ? current + 1 : 0, (dialog, index) -> {
                    dialog.dismiss();
                    String choice = index == 0 ? null : Integer.toString(index - 1);
                    if (index - 1 == Settings.ENGINE_FAST_UNPROTECTED && !own.unprotected()) {
                        confirmUnprotected(() -> {
                            changes.put("engine", choice);
                            bindOptions();
                        });
                        return;
                    }
                    changes.put("engine", choice);
                    bindOptions();
                }).setNegativeButton(android.R.string.cancel, null).show());
    }

    private void confirmUnprotected(Runnable onConfirm) {
        Theming.dialog(this).setTitle(R.string.engine_unprotect_title)
                .setMessage(R.string.engine_unprotect_text)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.engine_unprotect_confirm, (dialog, which) -> onConfirm.run())
                .show();
    }

    private void toggle(int id, String key, boolean fallback, boolean current) {
        String inherited = getString(R.string.program_default_value,
                getString(fallback ? R.string.setting_on : R.string.setting_off));
        boolean overridden = currentValues().containsKey(key);
        TextView value = findViewById(id);
        value.setText(overridden ? getString(current ? R.string.setting_on : R.string.setting_off) : inherited);
        CharSequence[] options = {inherited, getString(R.string.setting_on), getString(R.string.setting_off)};
        View.OnClickListener listener = view -> Theming.rowDialog(value)
                .setSingleChoiceItems(options, overridden ? (current ? 1 : 2) : 0, (dialog, index) -> {
                    changes.put(key, index == 0 ? null : Boolean.toString(index == 1));
                    bindOptions();
                    dialog.dismiss();
                }).setNegativeButton(android.R.string.cancel, null).show();
        value.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        ((View) value.getParent()).setFocusable(true);
        ((View) value.getParent()).setOnClickListener(listener);
    }

    private void bindSpeed() {
        float fallback = ProgramSettings.snapSpeed(defaults.pointerSpeed());
        float value = fallback;
        if (!speed.isEmpty()) {
            try {
                value = ProgramSettings.snapSpeed(Float.parseFloat(speed));
            } catch (NumberFormatException malformed) {
                speed = "";
            }
        }

        pointerSpeed.setValue(value);
        pointerSpeedValue.setText(speed.isEmpty()
                ? getString(R.string.program_default_value, ProgramSettings.formatSpeed(fallback))
                : ProgramSettings.formatSpeed(value));
        pointerSpeedDefault.setVisibility(speed.isEmpty() ? View.GONE : View.VISIBLE);
    }

    private void pickExecutable() {
        if (program.installed() || !program.store().isEmpty()) {
            return;
        }
        String[] choices = Library.findExecutables(program.directory()).toArray(new String[0]);
        if (choices.length == 0) {
            Toast.makeText(this, R.string.setup_no_executable, Toast.LENGTH_LONG).show();
            return;
        }
        Theming.dialog(this).setTitle(R.string.library_pick_executable)
                .setItems(choices, (dialog, index) -> executable.setText(choices[index])).show();
    }

    private void save() {
        Map<String, String> updates = new HashMap<>(changes);
        if (!name.getText().toString().equals(baseline.getString(Library.KEY_NAME))) {
            updates.put(Library.KEY_NAME, name.getText().toString().trim());
        }
        if (!executable.getText().toString().equals(baseline.getString(Library.KEY_EXECUTABLE))) {
            updates.put(Library.KEY_EXECUTABLE, executable.getText().toString().trim());
            // Each executable needs its own protection opt-out confirmation.
            String unprotected = Integer.toString(Settings.ENGINE_FAST_UNPROTECTED);
            if (!unprotected.equals(changes.get("engine")) && unprotected.equals(program.values().getProperty("engine"))) {
                updates.put("engine", null);
            }
        }
        if (!arguments.getText().toString().equals(baseline.getString(Library.KEY_ARGUMENTS))) {
            updates.put(Library.KEY_ARGUMENTS, arguments.getText().toString());
        }
        if (!workingDirectory.getText().toString().equals(baseline.getString(Library.KEY_WORKING_DIRECTORY))) {
            updates.put(Library.KEY_WORKING_DIRECTORY, workingDirectory.getText().toString().trim());
        }
        if (updates.containsKey("pointer_speed") || !speed.equals(baseline.getString("pointer_speed"))) {
            updates.put("pointer_speed", speed.isEmpty() ? null : speed);
        }
        try {
            program = library.update(program.id(), updates);
            changes.clear();
            finish();
        } catch (IOException failure) {
            Theming.dialog(this).setTitle(R.string.program_save_error)
                    .setMessage(failure.getMessage()).setPositiveButton(android.R.string.ok, null).show();
        }
    }

    private boolean dirty() {
        return !changes.isEmpty()
                || !name.getText().toString().equals(baseline.getString(Library.KEY_NAME))
                || !executable.getText().toString().equals(baseline.getString(Library.KEY_EXECUTABLE))
                || !arguments.getText().toString().equals(baseline.getString(Library.KEY_ARGUMENTS))
                || !workingDirectory.getText().toString().equals(baseline.getString(Library.KEY_WORKING_DIRECTORY))
                || !speed.equals(baseline.getString("pointer_speed"));
    }

    private void close() {
        if (!dirty()) {
            finish();
            return;
        }
        Theming.dialog(this).setTitle(R.string.program_discard)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.program_discard_action, (dialog, which) -> finish()).show();
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        Bundle saved = new Bundle();
        for (Map.Entry<String, String> change : changes.entrySet()) {
            saved.putString(change.getKey(), change.getValue());
        }
        state.putBundle(STATE_CHANGES, saved);
        state.putBundle(STATE_BASELINE, baseline);
        state.putString(STATE_SPEED, speed);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == REQUEST_CONTROLS && result == RESULT_OK) {
            try {
                program = library.find(program.id());
                changes.remove("layout");
                changes.remove("controls");
                bindOptions();
            } catch (IOException failure) {
                Toast.makeText(this, failure.getMessage(), Toast.LENGTH_LONG).show();
            }
        }
    }
}
