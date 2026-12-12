package dev.brovan.app;

import android.graphics.Point;
import android.net.Uri;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.OnBackPressedCallback;
import androidx.activity.result.ActivityResultCallback;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContract;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.slider.Slider;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.ObjIntConsumer;
import java.util.function.ToIntFunction;

import dev.brovan.BrovanNative;
import dev.brovan.input.ControlItem;
import dev.brovan.input.ControlLayout;
import dev.brovan.input.ControlOverlay;
import dev.brovan.input.PadInput;
import dev.brovan.input.VirtualKey;

final class ControlEditor implements ControlOverlay.EditListener {
    private static final String LAYOUT_FILE_TYPE = "application/json";
    private static final String[] LAYOUT_FILE_TYPES = {LAYOUT_FILE_TYPE, "text/plain", "application/octet-stream"};
    private static final String LAYOUT_FILE_NAME = "brovan-controls.json";
    private static final int MAX_LAYOUT_FILE_BYTES = 256 * 1024;

    private int filePicks;

    private int edits;

    interface Host {
        void onSave(ControlLayout layout);

        void onCancel();
    }

    private interface KeyChoice {
        void onChosen(VirtualKey key);
    }

    private static final int MARGIN_DP = 12;

    private final AppCompatActivity activity;
    private final ControlOverlay overlay;
    private final Palette palette;
    private final Host host;
    private final View root;
    private final View bar;
    private final View panel;
    private final View editor;
    private final TextView hint;
    private final ViewGroup keyRow;
    private final Slider size;
    private final Slider opacity;
    private final View fillSwatch;
    private final View strokeSwatch;
    private final View labelSwatch;
    private final Point spot = new Point();
    private final OnBackPressedCallback back;

    private ControlLayout layout;
    private boolean placementPending;

    ControlEditor(AppCompatActivity activity, ControlOverlay overlay, View root, Palette palette, Host host) {
        this.activity = activity;
        this.overlay = overlay;
        this.palette = palette;
        this.host = host;
        this.root = root;

        bar = root.findViewById(R.id.controls_bar);
        panel = root.findViewById(R.id.controls_panel);
        editor = root.findViewById(R.id.controls_editor);
        hint = root.findViewById(R.id.controls_hint);
        keyRow = root.findViewById(R.id.controls_keys);
        size = root.findViewById(R.id.controls_size);
        size.setValueFrom(ControlItem.MIN_SIZE);
        size.setValueTo(ControlItem.MAX_SIZE);
        opacity = root.findViewById(R.id.controls_opacity);
        fillSwatch = root.findViewById(R.id.controls_colour_fill);
        strokeSwatch = root.findViewById(R.id.controls_colour_stroke);
        labelSwatch = root.findViewById(R.id.controls_colour_label);

        size.addOnChangeListener((slider, value, fromUser) -> {
            ControlItem selected = overlay.selected();
            if (selected != null && fromUser) {
                selected.size = (int) value;
                overlay.requestLayout();
            }
        });

        opacity.addOnChangeListener((slider, value, fromUser) -> {
            ControlItem selected = overlay.selected();
            if (selected != null && fromUser) {
                selected.opacity = value / 100f;
                overlay.restyle();
            }
        });

        bindSwatch(fillSwatch, R.string.controls_colour_fill, item -> item.fill(overlay.accent()),
                (item, rgb) -> item.fillColor = rgb, true);
        bindSwatch(strokeSwatch, R.string.controls_colour_stroke, item -> item.strokeColor,
                (item, rgb) -> item.strokeColor = rgb, false);
        bindSwatch(labelSwatch, R.string.controls_colour_label, item -> item.labelColor,
                (item, rgb) -> item.labelColor = rgb, false);

        root.findViewById(R.id.controls_style_all).setOnClickListener(button -> applyStyleToAll());
        root.findViewById(R.id.controls_delete).setOnClickListener(button -> deleteSelected());
        root.findViewById(R.id.controls_add).setOnClickListener(button -> showAdd());
        root.findViewById(R.id.controls_preset).setOnClickListener(button -> showPresets());
        root.findViewById(R.id.controls_cancel).setOnClickListener(button -> host.onCancel());
        root.findViewById(R.id.controls_save).setOnClickListener(button -> host.onSave(layout));

        back = new OnBackPressedCallback(false) {
            @Override
            public void handleOnBackPressed() {
                host.onCancel();
            }
        };
        activity.getOnBackPressedDispatcher().addCallback(activity, back);
    }

    boolean editing() {
        return back.isEnabled();
    }

    void start(ControlLayout value) {
        edits++;
        layout = value.copy();
        root.setVisibility(View.VISIBLE);
        panel.setVisibility(View.INVISIBLE);
        overlay.render(layout);
        overlay.setEditing(true, this);
        back.setEnabled(true);
        showSelection();
        showPanel();
    }

    void stop() {
        edits++;
        back.setEnabled(false);
        overlay.setEditing(false, null);
        root.setVisibility(View.GONE);
    }

    /** The panel waits for the finger to lift, so it never jumps around under a drag. */
    @Override
    public void onSelected(ControlItem item) {
        showSelection();

        if (item == null) {
            showPanel();
        } else {
            panel.setVisibility(View.INVISIBLE);
        }
    }

    @Override
    public void onMoved(ControlItem item) {
        showPanel();
    }

    private void showPanel() {
        if (!editing()) {
            return;
        }

        // The search reads where the controls are, so it waits for a pending layout to place them.
        if (overlay.getWidth() == 0 || overlay.isLayoutRequested()) {
            if (!placementPending) {
                placementPending = true;
                overlay.addOnLayoutChangeListener(new View.OnLayoutChangeListener() {
                    @Override
                    public void onLayoutChange(View view, int left, int top, int right, int bottom,
                                               int oldLeft, int oldTop, int oldRight, int oldBottom) {
                        overlay.removeOnLayoutChangeListener(this);
                        placementPending = false;
                        if (editing()) {
                            placePanel();
                        }
                    }
                });
            }
            return;
        }

        placePanel();
    }

    private void placePanel() {
        int margin = dp(MARGIN_DP);
        bar.measure(View.MeasureSpec.makeMeasureSpec(overlay.getWidth(), View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED));
        panel.measure(View.MeasureSpec.makeMeasureSpec(panel.getLayoutParams().width, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(overlay.getHeight(), View.MeasureSpec.AT_MOST));
        overlay.findClearSpot(panel.getMeasuredWidth(), panel.getMeasuredHeight(), margin,
                bar.getMeasuredHeight() + margin, spot);
        panel.setTranslationX(spot.x);
        panel.setTranslationY(spot.y);
        panel.setVisibility(View.VISIBLE);
    }

    private void showSelection() {
        ControlItem selected = overlay.selected();
        keyRow.removeAllViews();

        if (selected == null) {
            editor.setVisibility(View.GONE);
            hint.setText(R.string.controls_hint);
            return;
        }

        editor.setVisibility(View.VISIBLE);
        hint.setText(activity.getString(R.string.controls_selected, selected.caption()));
        size.setValue(Math.max(size.getValueFrom(), Math.min(size.getValueTo(), selected.size)));
        opacity.setValue(snap(opacity, selected.opacity * 100f));
        showSwatches(selected);

        switch (selected.kind) {
            case BUTTON:
                addPadButton(selected);
                if (selected.pad != null) {
                    break;
                }

                addKeyButton(R.string.controls_key, selected.key, key -> {
                    selected.key = key;
                    refresh();
                });
                break;

            case JOYSTICK:
            case DPAD:
                addPadButton(selected);
                if (selected.pad != null) {
                    break;
                }

                addKeyButton(R.string.controls_up, selected.up, key -> {
                    selected.up = key;
                    refresh();
                });
                addKeyButton(R.string.controls_down, selected.down, key -> {
                    selected.down = key;
                    refresh();
                });
                addKeyButton(R.string.controls_left, selected.left, key -> {
                    selected.left = key;
                    refresh();
                });
                addKeyButton(R.string.controls_right, selected.right, key -> {
                    selected.right = key;
                    refresh();
                });
                break;

            case MOUSE:
                addMouseButton(selected);
                break;

            case SWITCHER:
                addSlotsButton(selected);
                addOrientationButton(selected);
                break;

            default:
                break;
        }
    }

    private void bindSwatch(View swatch, int titleId, ToIntFunction<ControlItem> current,
                            ObjIntConsumer<ControlItem> choose, boolean accentChoice) {
        swatch.setOnClickListener(view -> {
            ControlItem selected = overlay.selected();
            if (selected == null) {
                return;
            }

            ColorPicker.show(activity, titleId, current.applyAsInt(selected), palette, rgb -> {
                choose.accept(selected, rgb);
                applyStyle();
            }, R.string.controls_colour_accent, accentChoice ? () -> {
                choose.accept(selected, ControlItem.ACCENT_FILL);
                applyStyle();
            } : null);
        });
    }

    private void showSwatches(ControlItem selected) {
        ColorPicker.swatch(fillSwatch, selected.fill(overlay.accent()));
        ColorPicker.swatch(strokeSwatch, selected.strokeColor);
        ColorPicker.swatch(labelSwatch, selected.labelColor);
    }

    private void applyStyle() {
        overlay.restyle();
        ControlItem selected = overlay.selected();
        if (selected != null) {
            showSwatches(selected);
        }
    }

    private void applyStyleToAll() {
        ControlItem selected = overlay.selected();
        if (selected == null) {
            return;
        }

        for (ControlItem item : layout.items()) {
            selected.copyStyleTo(item);
        }

        overlay.restyle();
        Toast.makeText(activity, R.string.controls_style_all_done, Toast.LENGTH_SHORT).show();
    }

    private static float snap(Slider slider, float value) {
        float step = slider.getStepSize();
        float from = slider.getValueFrom();
        float snapped = from + Math.round((value - from) / step) * step;
        return Math.max(from, Math.min(slider.getValueTo(), snapped));
    }

    private void addChoice(CharSequence text, View.OnClickListener click) {
        MaterialButton button = new MaterialButton(activity, null,
                com.google.android.material.R.attr.materialButtonOutlinedStyle);
        button.setText(text);
        button.setOnClickListener(click);
        keyRow.addView(button, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
    }

    private void addKeyButton(int labelId, VirtualKey current, KeyChoice choice) {
        addChoice(activity.getString(labelId, current.label()), view -> pickKey(choice));
    }

    private void addPadButton(ControlItem selected) {
        String current = selected.pad != null ? selected.pad.label() : activity.getString(R.string.controls_pad_none);
        addChoice(activity.getString(R.string.controls_pad, current), view -> pickPad(selected));
    }

    private void pickPad(ControlItem selected) {
        List<PadInput> choices = new ArrayList<>();
        for (PadInput input : PadInput.values()) {
            if (ControlItem.fitsKind(selected.kind, input) != null) {
                choices.add(input);
            }
        }

        CharSequence[] labels = new CharSequence[choices.size() + 1];
        labels[0] = activity.getString(R.string.controls_pad_none);
        for (int i = 0; i < choices.size(); i++) {
            labels[i + 1] = choices.get(i).label();
        }

        Theming.dialog(activity)
                .setTitle(R.string.controls_pick_pad)
                .setItems(labels, (dialog, index) -> {
                    selected.pad = index == 0 ? null : choices.get(index - 1);
                    refresh();
                })
                .show();
    }

    private void addMouseButton(ControlItem selected) {
        boolean right = selected.mouseButton == BrovanNative.BUTTON_RIGHT;

        addChoice(activity.getString(right ? R.string.controls_mouse_right : R.string.controls_mouse_left), view -> {
            selected.mouseButton = right ? BrovanNative.BUTTON_LEFT : BrovanNative.BUTTON_RIGHT;
            selected.label = right ? "L" : "R";
            refresh();
        });
    }

    private void addSlotsButton(ControlItem selected) {
        String slots = selected.slots > 0
                ? Integer.toString(selected.slots)
                : activity.getString(R.string.controls_slots_wheel);

        addChoice(activity.getString(R.string.controls_slots, slots), view -> pickSlots(selected));
    }

    private void addOrientationButton(ControlItem selected) {
        addChoice(activity.getString(selected.horizontal ? R.string.controls_horizontal : R.string.controls_vertical),
                view -> {
                    selected.horizontal = !selected.horizontal;
                    refresh();
                });
    }

    private void pickSlots(ControlItem selected) {
        CharSequence[] labels = new CharSequence[ControlItem.MAX_SLOTS];
        labels[0] = activity.getString(R.string.controls_slots_wheel);
        for (int i = 1; i < labels.length; i++) {
            labels[i] = Integer.toString(i + 1);
        }

        Theming.dialog(activity)
                .setTitle(R.string.controls_slots_title)
                .setItems(labels, (dialog, index) -> {
                    selected.slots = index == 0 ? 0 : index + 1;
                    refresh();
                })
                .show();
    }

    private void pickKey(KeyChoice choice) {
        VirtualKey[] all = VirtualKey.values();
        CharSequence[] labels = new CharSequence[all.length];
        for (int i = 0; i < all.length; i++) {
            labels[i] = all[i].label();
        }

        Theming.dialog(activity)
                .setTitle(R.string.controls_pick_key)
                .setItems(labels, (dialog, index) -> choice.onChosen(all[index]))
                .show();
    }

    private void showAdd() {
        CharSequence[] options = {
                activity.getString(R.string.controls_add_button),
                activity.getString(R.string.controls_add_joystick),
                activity.getString(R.string.controls_add_dpad),
                activity.getString(R.string.controls_add_touchpad),
                activity.getString(R.string.controls_add_mouse),
                activity.getString(R.string.controls_add_switcher),
                activity.getString(R.string.controls_add_wheel),
                activity.getString(R.string.controls_add_pad_button),
                activity.getString(R.string.controls_add_pad_stick)};

        Theming.dialog(activity)
                .setTitle(R.string.controls_add)
                .setItems(options, (dialog, index) -> add(index))
                .show();
    }

    private void add(int index) {
        ControlItem item;

        switch (index) {
            case 1:
                item = ControlItem.stick(ControlItem.Kind.JOYSTICK,
                        VirtualKey.W, VirtualKey.S, VirtualKey.A, VirtualKey.D, 180);
                break;

            case 2:
                item = ControlItem.stick(ControlItem.Kind.DPAD,
                        VirtualKey.UP, VirtualKey.DOWN, VirtualKey.LEFT, VirtualKey.RIGHT, 190);
                break;

            case 3:
                item = ControlItem.touchpad(260);
                break;

            case 4:
                item = ControlItem.mouse(BrovanNative.BUTTON_LEFT, "L", 66);
                break;

            case 5:
                item = ControlItem.switcher(4, false, 190);
                break;

            case 6:
                item = ControlItem.switcher(0, false, 150);
                break;

            case 7:
                item = ControlItem.padButton(PadInput.A, 58);
                break;

            case 8:
                item = ControlItem.padStick(PadInput.LEFT_STICK, 150);
                break;

            default:
                item = ControlItem.button(VirtualKey.SPACE, 70);
                break;
        }

        item.anchorAt(overlay.widthDp() / 2f, overlay.heightDp() / 2f, overlay.widthDp(), overlay.heightDp());

        if (!layout.add(item)) {
            Toast.makeText(activity, activity.getString(R.string.controls_full, ControlLayout.MAX_ITEMS), Toast.LENGTH_SHORT).show();
            return;
        }

        overlay.render(layout);
        select(item);
    }

    private void deleteSelected() {
        ControlItem selected = overlay.selected();
        if (selected == null) {
            return;
        }

        layout.remove(selected);
        overlay.render(layout);
        select(null);
    }

    private void showPresets() {
        ControlOverlay.Scheme[] schemes = {ControlOverlay.Scheme.WASD, ControlOverlay.Scheme.ARROWS,
                ControlOverlay.Scheme.DPAD, ControlOverlay.Scheme.TOUCHPAD, ControlOverlay.Scheme.GAMEPAD};
        String[] names = activity.getResources().getStringArray(R.array.control_schemes);
        CharSequence[] labels = new CharSequence[schemes.length + 2];
        for (int i = 0; i < schemes.length; i++) {
            labels[i] = names[schemes[i].ordinal()];
        }
        labels[schemes.length] = activity.getString(R.string.controls_import);
        labels[schemes.length + 1] = activity.getString(R.string.controls_export);

        Theming.dialog(activity)
                .setTitle(R.string.controls_preset_title)
                .setItems(labels, (dialog, index) -> {
                    if (index == schemes.length) {
                        pickFile(new ActivityResultContracts.OpenDocument(), LAYOUT_FILE_TYPES, this::importLayout);
                    } else if (index == schemes.length + 1) {
                        pickFile(new ActivityResultContracts.CreateDocument(LAYOUT_FILE_TYPE), LAYOUT_FILE_NAME,
                                this::exportLayout);
                    } else {
                        layout = ControlLayout.forScheme(schemes[index]);
                        overlay.render(layout);
                        select(null);
                    }
                })
                .show();
    }

    // The editor lives in two activities that do not route results to it.
    private <I, O> void pickFile(ActivityResultContract<I, O> contract, I input, ActivityResultCallback<O> picked) {
        AtomicReference<ActivityResultLauncher<I>> launcher = new AtomicReference<>();
        launcher.set(activity.getActivityResultRegistry().register("controls_file_" + (++filePicks), contract, result -> {
            launcher.get().unregister();
            if (result != null) {
                picked.onActivityResult(result);
            }
        }));
        launcher.get().launch(input);
    }

    private void importLayout(Uri uri) {
        int edit = edits;
        new Thread(() -> {
            String json = readLayoutFile(uri);
            activity.runOnUiThread(() -> {
                if (edit != edits || activity.isDestroyed()) {
                    return;
                }

                ControlLayout imported = json == null ? null : ControlLayout.fromJson(json);
                if (imported == null || imported.items().isEmpty()) {
                    Toast.makeText(activity, R.string.controls_import_failed, Toast.LENGTH_LONG).show();
                    return;
                }

                layout = imported;
                overlay.render(layout);
                select(null);
                Toast.makeText(activity, R.string.controls_imported, Toast.LENGTH_SHORT).show();
            });
        }, "controls-import").start();
    }

    private void exportLayout(Uri uri) {
        String json = layout.toJson();
        new Thread(() -> {
            boolean written;
            try (OutputStream out = activity.getContentResolver().openOutputStream(uri, "wt")) {
                written = out != null;
                if (written) {
                    out.write(json.getBytes(StandardCharsets.UTF_8));
                }
            } catch (IOException | SecurityException failure) {
                written = false;
            }

            boolean done = written;
            activity.runOnUiThread(() -> Toast.makeText(activity,
                    done ? R.string.controls_exported : R.string.controls_export_failed, Toast.LENGTH_SHORT).show());
        }, "controls-export").start();
    }

    private String readLayoutFile(Uri uri) {
        try (InputStream in = activity.getContentResolver().openInputStream(uri)) {
            if (in == null) {
                return null;
            }

            ByteArrayOutputStream data = new ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            int read;
            while ((read = in.read(chunk)) > 0) {
                if (data.size() + read > MAX_LAYOUT_FILE_BYTES) {
                    return null;
                }
                data.write(chunk, 0, read);
            }
            return data.toString(StandardCharsets.UTF_8.name());
        } catch (IOException | SecurityException failure) {
            return null;
        }
    }

    private void refresh() {
        ControlItem selected = overlay.selected();
        overlay.render(layout);
        select(selected);
    }

    /** A selection made here, not by a finger, has no lift to wait for. */
    private void select(ControlItem item) {
        overlay.select(item);
        showPanel();
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }
}
