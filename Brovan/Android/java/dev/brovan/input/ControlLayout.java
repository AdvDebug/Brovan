package dev.brovan.input;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

import dev.brovan.BrovanNative;

/** An arrangement of controls: what the built-in schemes produce, and what the editor saves. */
public final class ControlLayout {

    public static final int MAX_ITEMS = 100;

    private final List<ControlItem> items = new ArrayList<>();

    public List<ControlItem> items() {
        return items;
    }

    public boolean add(ControlItem item) {
        if (items.size() >= MAX_ITEMS) {
            return false;
        }

        items.add(item);
        return true;
    }

    public void remove(ControlItem item) {
        items.remove(item);
    }

    public ControlLayout copy() {
        ControlLayout layout = new ControlLayout();
        for (ControlItem item : items) {
            layout.add(item.copy());
        }
        return layout;
    }

    public static ControlLayout forScheme(ControlOverlay.Scheme scheme) {
        ControlLayout layout = new ControlLayout();

        switch (scheme) {
            case WASD:
                layout.add(ControlItem.stick(ControlItem.Kind.JOYSTICK,
                        VirtualKey.W, VirtualKey.S, VirtualKey.A, VirtualKey.D, 180).at(false, 119, true, 132));
                addActions(layout);
                break;

            case ARROWS:
                layout.add(ControlItem.stick(ControlItem.Kind.JOYSTICK,
                        VirtualKey.UP, VirtualKey.DOWN, VirtualKey.LEFT, VirtualKey.RIGHT, 180).at(false, 119, true, 132));
                addActions(layout);
                break;

            case DPAD:
                layout.add(ControlItem.stick(ControlItem.Kind.DPAD,
                        VirtualKey.UP, VirtualKey.DOWN, VirtualKey.LEFT, VirtualKey.RIGHT, 190).at(false, 119, true, 132));
                addActions(layout);
                break;

            case TOUCHPAD:
                layout.add(ControlItem.touchpad(260).at(true, 165, true, 124));
                layout.add(ControlItem.mouse(BrovanNative.BUTTON_LEFT, "L", 66).at(true, 348, true, 66));
                layout.add(ControlItem.mouse(BrovanNative.BUTTON_RIGHT, "R", 66).at(true, 348, true, 165));
                break;

            case GAMEPAD:
                addGamepad(layout);
                break;

            case NONE:
            default:
                break;
        }

        return layout;
    }

    private static void addGamepad(ControlLayout layout) {
        layout.add(ControlItem.padButton(PadInput.LEFT_TRIGGER, 58).at(false, 60, false, 40));
        layout.add(ControlItem.padButton(PadInput.LEFT_BUMPER, 58).at(false, 60, false, 105));
        layout.add(ControlItem.padButton(PadInput.RIGHT_TRIGGER, 58).at(true, 60, false, 40));
        layout.add(ControlItem.padButton(PadInput.RIGHT_BUMPER, 58).at(true, 60, false, 105));
        layout.add(ControlItem.padButton(PadInput.VIEW, 48).at(false, 300, false, 40));
        layout.add(ControlItem.padButton(PadInput.MENU, 48).at(true, 300, false, 40));
        layout.add(ControlItem.padStick(PadInput.LEFT_STICK, 170).at(false, 150, true, 162));
        layout.add(ControlItem.padStick(PadInput.DPAD, 130).at(false, 300, true, 82));
        layout.add(ControlItem.padStick(PadInput.RIGHT_STICK, 130).at(true, 285, true, 82));
        layout.add(ControlItem.padButton(PadInput.Y, 58).at(true, 115, true, 237));
        layout.add(ControlItem.padButton(PadInput.X, 58).at(true, 170, true, 182));
        layout.add(ControlItem.padButton(PadInput.B, 58).at(true, 60, true, 182));
        layout.add(ControlItem.padButton(PadInput.A, 58).at(true, 115, true, 127));
    }

    private static void addActions(ControlLayout layout) {
        layout.add(ControlItem.button(VirtualKey.SPACE, 70).at(true, 110, true, 58));
        layout.add(ControlItem.button(VirtualKey.ENTER, 70).at(true, 55, true, 140));
        layout.add(ControlItem.button(VirtualKey.SHIFT, 70).at(true, 165, true, 140));
        layout.add(ControlItem.button(VirtualKey.ESCAPE, 70).at(true, 110, true, 222));
    }

    public String toJson() {
        JSONArray array = new JSONArray();

        for (ControlItem item : items) {
            try {
                array.put(item.toJson());
            } catch (JSONException broken) {
                // A control that cannot be written is dropped rather than losing the whole layout.
            }
        }

        return array.toString();
    }

    public static ControlLayout fromJson(String json) {
        ControlLayout layout = new ControlLayout();
        if (json == null || json.isEmpty()) {
            return layout;
        }

        try {
            JSONArray array = new JSONArray(json);

            for (int i = 0; i < array.length(); i++) {
                JSONObject entry = array.optJSONObject(i);
                if (entry == null) {
                    continue;
                }

                ControlItem item = ControlItem.fromJson(entry);
                if (item != null && !layout.add(item)) {
                    break;
                }
            }
        } catch (JSONException broken) {
            return new ControlLayout();
        }

        return layout;
    }
}
