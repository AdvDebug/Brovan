package dev.brovan.input;

import java.util.IdentityHashMap;
import java.util.Map;

import dev.brovan.BrovanNative;

public final class PadEmitter {

    public static final int TOUCH_PAD = -2;

    private static final float DPAD_DEAD_ZONE = 0.28f;

    private static final class Held {
        int buttons;
        boolean leftTrigger;
        boolean rightTrigger;
        PadInput stick;
        float x;
        float y;
    }

    private final Map<Object, Held> held = new IdentityHashMap<>();
    private boolean connected;
    private final int[] published = new int[7];
    private boolean publishedValid;
    private int buttons;
    private int leftTrigger;
    private int rightTrigger;
    private int leftX;
    private int leftY;
    private int rightX;
    private int rightY;

    public void setConnected(boolean value) {
        if (connected == value) {
            return;
        }

        connected = value;
        if (value) {
            BrovanNative.gamepadConnect(TOUCH_PAD);
            publishedValid = false;
            publish();
        } else {
            BrovanNative.gamepadDisconnect(TOUCH_PAD);
        }
    }

    public void press(Object owner, PadInput input, boolean down) {
        Held state = holder(owner);
        if (input == PadInput.LEFT_TRIGGER) {
            state.leftTrigger = down;
        } else if (input == PadInput.RIGHT_TRIGGER) {
            state.rightTrigger = down;
        } else if (down) {
            state.buttons |= input.bit();
        } else {
            state.buttons &= ~input.bit();
        }

        update();
    }

    public void stick(Object owner, PadInput stick, float x, float y) {
        Held state = holder(owner);
        if (stick == PadInput.DPAD) {
            state.buttons &= ~PadInput.DPAD_BITS;
            if (Math.hypot(x, y) >= DPAD_DEAD_ZONE) {
                if (y <= -DPAD_DEAD_ZONE) state.buttons |= PadInput.DPAD_UP.bit();
                if (y >= DPAD_DEAD_ZONE) state.buttons |= PadInput.DPAD_DOWN.bit();
                if (x <= -DPAD_DEAD_ZONE) state.buttons |= PadInput.DPAD_LEFT.bit();
                if (x >= DPAD_DEAD_ZONE) state.buttons |= PadInput.DPAD_RIGHT.bit();
            }
        } else {
            state.stick = stick;
            state.x = x;
            state.y = y;
        }

        update();
    }

    public void releaseAll() {
        held.clear();
        update();
    }

    private Held holder(Object owner) {
        Held state = held.get(owner);
        if (state == null) {
            state = new Held();
            held.put(owner, state);
        }

        return state;
    }

    private void update() {
        int nextButtons = 0;
        boolean left = false;
        boolean right = false;
        float leftStickX = 0f;
        float leftStickY = 0f;
        float rightStickX = 0f;
        float rightStickY = 0f;

        for (Held state : held.values()) {
            nextButtons |= state.buttons;
            left |= state.leftTrigger;
            right |= state.rightTrigger;
            if (state.stick == PadInput.LEFT_STICK) {
                leftStickX += state.x;
                leftStickY += state.y;
            } else if (state.stick == PadInput.RIGHT_STICK) {
                rightStickX += state.x;
                rightStickY += state.y;
            }
        }

        buttons = nextButtons;
        leftTrigger = left ? 255 : 0;
        rightTrigger = right ? 255 : 0;
        leftX = axis(leftStickX);
        leftY = axis(-leftStickY);
        rightX = axis(rightStickX);
        rightY = axis(-rightStickY);
        publish();
    }

    private void publish() {
        if (!connected) {
            return;
        }

        int[] next = {buttons, leftTrigger, rightTrigger, leftX, leftY, rightX, rightY};
        if (publishedValid && java.util.Arrays.equals(next, published)) {
            return;
        }

        System.arraycopy(next, 0, published, 0, next.length);
        publishedValid = true;
        BrovanNative.gamepadState(TOUCH_PAD, buttons, leftTrigger, rightTrigger, leftX, leftY, rightX, rightY);
    }

    static int axis(float value) {
        float clamped = Math.max(-1f, Math.min(1f, value));
        return clamped >= 0f ? Math.round(clamped * 32767f) : Math.round(clamped * 32768f);
    }
}
