package dev.brovan.input;

import android.content.Context;
import android.hardware.input.InputManager;
import android.os.Build;
import android.os.CombinedVibration;
import android.os.Handler;
import android.os.Looper;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.os.VibratorManager;
import android.util.SparseArray;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MotionEvent;

import dev.brovan.BrovanNative;

public final class GamepadInput implements InputManager.InputDeviceListener {

    public interface Listener {
        void onPhysicalPads(boolean present);
    }

    private static final float HAT_THRESHOLD = 0.5f;
    private static final long RUMBLE_SEGMENT_MS = 1000;

    private static final class Pad {
        int keys;
        int hat;
        int digitalLeftTrigger;
        int digitalRightTrigger;
        int leftTrigger;
        int rightTrigger;
        int leftX;
        int leftY;
        int rightX;
        int rightY;
    }

    private final InputManager input;
    private final Listener listener;
    private final SparseArray<Pad> pads = new SparseArray<>();

    public GamepadInput(Context context, Listener listener) {
        this.input = context.getSystemService(InputManager.class);
        this.listener = listener;
    }

    public void start() {
        input.registerInputDeviceListener(this, new Handler(Looper.getMainLooper()));
        for (int id : input.getInputDeviceIds()) {
            onInputDeviceAdded(id);
        }
    }

    public void stop() {
        input.unregisterInputDeviceListener(this);
        while (pads.size() > 0) {
            rumble(pads.keyAt(0), 0, 0);
            remove(pads.keyAt(0));
        }
    }

    public boolean present() {
        return pads.size() > 0;
    }

    // Android sends no release for what changed while another window had focus.
    public void releaseAll() {
        for (int i = 0; i < pads.size(); i++) {
            pads.setValueAt(i, new Pad());
            publish(pads.keyAt(i), pads.valueAt(i));
        }
    }

    @Override
    public void onInputDeviceAdded(int deviceId) {
        InputDevice device = input.getInputDevice(deviceId);
        if (device == null || device.isVirtual() || !isGamepad(device.getSources()) || pads.get(deviceId) != null) {
            return;
        }

        if (pads.size() == 0) {
            listener.onPhysicalPads(true);
        }

        pads.put(deviceId, new Pad());
        BrovanNative.gamepadConnect(deviceId);
    }

    @Override
    public void onInputDeviceRemoved(int deviceId) {
        remove(deviceId);
    }

    @Override
    public void onInputDeviceChanged(int deviceId) {
        InputDevice device = input.getInputDevice(deviceId);
        boolean pad = device != null && !device.isVirtual() && isGamepad(device.getSources());
        if (pad) {
            onInputDeviceAdded(deviceId);
        } else {
            remove(deviceId);
        }
    }

    private void remove(int deviceId) {
        if (pads.get(deviceId) == null) {
            return;
        }

        pads.remove(deviceId);
        BrovanNative.gamepadDisconnect(deviceId);
        if (pads.size() == 0) {
            listener.onPhysicalPads(false);
        }
    }

    private static boolean isGamepad(int sources) {
        return (sources & InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD
                || (sources & InputDevice.SOURCE_JOYSTICK) == InputDevice.SOURCE_JOYSTICK;
    }

    public boolean onKey(KeyEvent event) {
        Pad pad = pads.get(event.getDeviceId());
        if (pad == null) {
            return false;
        }

        boolean down = event.getAction() == KeyEvent.ACTION_DOWN;
        if (event.getAction() != KeyEvent.ACTION_DOWN && event.getAction() != KeyEvent.ACTION_UP) {
            return true;
        }

        switch (event.getKeyCode()) {
            case KeyEvent.KEYCODE_BUTTON_L2:
                pad.digitalLeftTrigger = down ? 255 : 0;
                break;
            case KeyEvent.KEYCODE_BUTTON_R2:
                pad.digitalRightTrigger = down ? 255 : 0;
                break;
            default: {
                int bit = buttonBit(event.getKeyCode());
                if (bit == 0) {
                    return false;
                }

                pad.keys = down ? pad.keys | bit : pad.keys & ~bit;
                break;
            }
        }

        publish(event.getDeviceId(), pad);
        return true;
    }

    public boolean onMotion(MotionEvent event) {
        Pad pad = pads.get(event.getDeviceId());
        if (pad == null || !isGamepad(event.getSource()) || event.getAction() != MotionEvent.ACTION_MOVE) {
            return false;
        }

        InputDevice device = event.getDevice();
        pad.leftX = PadEmitter.axis(centred(event, device, MotionEvent.AXIS_X));
        pad.leftY = PadEmitter.axis(-centred(event, device, MotionEvent.AXIS_Y));
        pad.rightX = PadEmitter.axis(centred(event, device, MotionEvent.AXIS_Z));
        pad.rightY = PadEmitter.axis(-centred(event, device, MotionEvent.AXIS_RZ));
        pad.leftTrigger = trigger(event, MotionEvent.AXIS_LTRIGGER, MotionEvent.AXIS_BRAKE);
        pad.rightTrigger = trigger(event, MotionEvent.AXIS_RTRIGGER, MotionEvent.AXIS_GAS);

        float hatX = event.getAxisValue(MotionEvent.AXIS_HAT_X);
        float hatY = event.getAxisValue(MotionEvent.AXIS_HAT_Y);
        int hat = 0;
        if (hatY <= -HAT_THRESHOLD) hat |= PadInput.DPAD_UP.bit();
        if (hatY >= HAT_THRESHOLD) hat |= PadInput.DPAD_DOWN.bit();
        if (hatX <= -HAT_THRESHOLD) hat |= PadInput.DPAD_LEFT.bit();
        if (hatX >= HAT_THRESHOLD) hat |= PadInput.DPAD_RIGHT.bit();
        pad.hat = hat;

        publish(event.getDeviceId(), pad);
        return true;
    }

    private static float centred(MotionEvent event, InputDevice device, int axis) {
        float value = event.getAxisValue(axis);
        InputDevice.MotionRange range = device == null ? null : device.getMotionRange(axis, event.getSource());
        return range != null && Math.abs(value) <= range.getFlat() ? 0f : value;
    }

    private static int trigger(MotionEvent event, int axis, int fallback) {
        float value = Math.max(event.getAxisValue(axis), event.getAxisValue(fallback));
        return Math.round(Math.max(0f, Math.min(1f, value)) * 255f);
    }

    private static void publish(int deviceId, Pad pad) {
        BrovanNative.gamepadState(deviceId, pad.keys | pad.hat,
                Math.max(pad.leftTrigger, pad.digitalLeftTrigger), Math.max(pad.rightTrigger, pad.digitalRightTrigger),
                pad.leftX, pad.leftY, pad.rightX, pad.rightY);
    }

    private static int buttonBit(int keyCode) {
        switch (keyCode) {
            case KeyEvent.KEYCODE_BUTTON_A:
                return PadInput.A.bit();
            case KeyEvent.KEYCODE_BUTTON_B:
                return PadInput.B.bit();
            case KeyEvent.KEYCODE_BUTTON_X:
                return PadInput.X.bit();
            case KeyEvent.KEYCODE_BUTTON_Y:
                return PadInput.Y.bit();
            case KeyEvent.KEYCODE_BUTTON_L1:
                return PadInput.LEFT_BUMPER.bit();
            case KeyEvent.KEYCODE_BUTTON_R1:
                return PadInput.RIGHT_BUMPER.bit();
            case KeyEvent.KEYCODE_BUTTON_SELECT:
            case KeyEvent.KEYCODE_BACK:
                return PadInput.VIEW.bit();
            case KeyEvent.KEYCODE_BUTTON_START:
                return PadInput.MENU.bit();
            case KeyEvent.KEYCODE_BUTTON_THUMBL:
                return PadInput.LEFT_STICK_PRESS.bit();
            case KeyEvent.KEYCODE_BUTTON_THUMBR:
                return PadInput.RIGHT_STICK_PRESS.bit();
            case KeyEvent.KEYCODE_BUTTON_MODE:
                return PadInput.GUIDE.bit();
            case KeyEvent.KEYCODE_DPAD_UP:
                return PadInput.DPAD_UP.bit();
            case KeyEvent.KEYCODE_DPAD_DOWN:
                return PadInput.DPAD_DOWN.bit();
            case KeyEvent.KEYCODE_DPAD_LEFT:
                return PadInput.DPAD_LEFT.bit();
            case KeyEvent.KEYCODE_DPAD_RIGHT:
                return PadInput.DPAD_RIGHT.bit();
            default:
                return 0;
        }
    }

    // Android lists the strong motor as vibrator 0 and the weak one as vibrator 1 (XInput low and high).
    public void rumble(int deviceId, int lowMotor, int highMotor) {
        InputDevice device = pads.get(deviceId) == null ? null : input.getInputDevice(deviceId);
        if (device == null) {
            return;
        }

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            vibrate(device.getVibrator(), Math.max(lowMotor, highMotor));
            return;
        }

        VibratorManager manager = device.getVibratorManager();
        int[] ids = manager.getVibratorIds();
        if (ids.length < 2) {
            vibrate(manager.getDefaultVibrator(), Math.max(lowMotor, highMotor));
            return;
        }

        if (lowMotor == 0 && highMotor == 0) {
            manager.cancel();
            return;
        }

        manager.vibrate(CombinedVibration.startParallel()
                .addVibrator(ids[0], motor(manager.getVibrator(ids[0]), lowMotor))
                .addVibrator(ids[1], motor(manager.getVibrator(ids[1]), highMotor))
                .combine());
    }

    private static VibrationEffect motor(Vibrator vibrator, int speed) {
        int amplitude = Math.min(255, speed >> 8);
        if (amplitude > 0 && !vibrator.hasAmplitudeControl()) {
            amplitude = VibrationEffect.DEFAULT_AMPLITUDE;
        }

        return VibrationEffect.createWaveform(new long[] {RUMBLE_SEGMENT_MS}, new int[] {amplitude}, 0);
    }

    public static void vibrate(Vibrator vibrator, int speed) {
        if (vibrator == null || !vibrator.hasVibrator()) {
            return;
        }

        int amplitude = Math.min(255, speed >> 8);
        if (amplitude <= 0) {
            vibrator.cancel();
            return;
        }

        vibrator.vibrate(motor(vibrator, speed));
    }
}
