package dev.brovan.app;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Rect;
import android.os.SystemClock;
import android.util.AttributeSet;
import android.view.View;

public final class CompanionView extends View {

    static final int PLAYING = 0;
    static final int WAITING = 1;
    static final int REPAIRING = 2;

    private static final int CELL_WIDTH = 100;
    private static final int CELL_HEIGHT = 60;
    private static final int CROP_LEFT = 12;
    private static final int CROP_WIDTH = 82;
    private static final int CROP_BOTTOM = 56;
    private static final int[] CROP_TOPS = {14, 22, 11};
    private static final int[] LOOP_STARTS = {0, 0, 4};
    private static final int[] NAMES = {R.string.companion_playing, R.string.companion_waiting,
            R.string.companion_repairing};
    private static final int[][] TIMES = {
            {170, 130, 130, 130, 110, 150, 130, 130, 120, 120, 330, 220, 220, 220, 300},
            {260, 260, 130, 130, 130, 260, 340, 340, 340, 120, 420, 420, 110},
            {420, 150, 260, 240, 230, 170, 120, 260, 230, 170, 120, 260, 230, 170, 120, 260, 420, 420, 110}};
    private static final int REST_AFTER_MILLIS = 30_000;
    private static final float PIXEL_DP = 2f;

    private final Paint paint = new Paint();
    private final Rect source = new Rect();
    private final Rect target = new Rect();
    private final int pixel;
    private final Runnable step = this::advance;
    private Bitmap sheet;
    private int scene;
    private int frame;
    private long restAt;

    public CompanionView(Context context, AttributeSet attributes) {
        super(context, attributes);
        paint.setFilterBitmap(false);
        pixel = Math.max(1, Math.round(PIXEL_DP * getResources().getDisplayMetrics().density));
        show(PLAYING);
    }

    void show(int value) {
        scene = value;
        frame = ValueAnimator.areAnimatorsEnabled() ? 0 : LOOP_STARTS[value];
        setContentDescription(getContext().getString(NAMES[value]));
        requestLayout();
        invalidate();
    }

    @Override
    protected void onMeasure(int widthSpec, int heightSpec) {
        setMeasuredDimension(resolveSize(CROP_WIDTH * pixel, widthSpec),
                resolveSize((CROP_BOTTOM - CROP_TOPS[scene]) * pixel, heightSpec));
    }

    @Override
    public void onVisibilityAggregated(boolean visible) {
        super.onVisibilityAggregated(visible);
        removeCallbacks(step);
        if (!visible) {
            sheet = null;
            return;
        }

        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inScaled = false;
        sheet = BitmapFactory.decodeResource(getResources(), R.drawable.companion_scenes, options);
        restAt = SystemClock.uptimeMillis() + REST_AFTER_MILLIS;
        if (ValueAnimator.areAnimatorsEnabled()) {
            postDelayed(step, TIMES[scene][frame]);
        }
    }

    private void advance() {
        frame = frame + 1 < TIMES[scene].length ? frame + 1 : LOOP_STARTS[scene];
        invalidate();
        boolean rests = scene != PLAYING && frame == LOOP_STARTS[scene] && SystemClock.uptimeMillis() > restAt;
        if (!rests) {
            postDelayed(step, TIMES[scene][frame]);
        }
    }

    @Override
    protected void onDraw(Canvas canvas) {
        if (sheet == null) {
            return;
        }

        int top = scene * CELL_HEIGHT + CROP_TOPS[scene];
        int left = frame * CELL_WIDTH + CROP_LEFT;
        source.set(left, top, left + CROP_WIDTH, scene * CELL_HEIGHT + CROP_BOTTOM);
        int width = source.width() * pixel;
        int height = source.height() * pixel;
        int x = (getWidth() - width) / 2;
        int y = getHeight() - height;
        target.set(x, y, x + width, y + height);
        canvas.drawBitmap(sheet, source, target, paint);
    }
}
