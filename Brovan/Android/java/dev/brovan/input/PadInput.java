package dev.brovan.input;

public enum PadInput {
    A("A", 0x1000),
    B("B", 0x2000),
    X("X", 0x4000),
    Y("Y", 0x8000),
    LEFT_BUMPER("LB", 0x0100),
    RIGHT_BUMPER("RB", 0x0200),
    LEFT_TRIGGER("LT", 0),
    RIGHT_TRIGGER("RT", 0),
    VIEW("View", 0x0020),
    MENU("Menu", 0x0010),
    LEFT_STICK_PRESS("LS", 0x0040),
    RIGHT_STICK_PRESS("RS", 0x0080),
    DPAD_UP("Up", 0x0001),
    DPAD_DOWN("Down", 0x0002),
    DPAD_LEFT("Left", 0x0004),
    DPAD_RIGHT("Right", 0x0008),
    GUIDE("Guide", 0x0400),
    LEFT_STICK("Left stick", 0),
    RIGHT_STICK("Right stick", 0),
    DPAD("D-pad", 0);

    public static final int DPAD_BITS = 0x000F;

    private final String label;
    private final int bit;

    PadInput(String label, int bit) {
        this.label = label;
        this.bit = bit;
    }

    public String label() {
        return label;
    }

    public int bit() {
        return bit;
    }

    public boolean isTrigger() {
        return this == LEFT_TRIGGER || this == RIGHT_TRIGGER;
    }

    public boolean isStick() {
        return this == LEFT_STICK || this == RIGHT_STICK;
    }

    public boolean isButton() {
        return !isStick() && this != DPAD;
    }

    public static PadInput byName(String name) {
        if (name == null) {
            return null;
        }

        try {
            return valueOf(name);
        } catch (IllegalArgumentException unknown) {
            return null;
        }
    }
}
