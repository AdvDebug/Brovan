package dev.brovan.app;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapShader;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.PorterDuff;
import android.graphics.PorterDuffXfermode;
import android.graphics.Rect;
import android.graphics.RectF;
import android.graphics.Shader;
import android.provider.Settings;
import android.util.AttributeSet;
import android.view.View;

import java.util.Arrays;
import java.util.Random;

public final class StartPictureView extends View {

    private static final float BANNER_LEFT = 72;
    private static final float BANNER_BOTTOM = 104;
    private static final float BANNER_WIDTH = 368;
    private static final float BANNER_HEIGHT = 172;
    private static final float BANNER_CORNER = 12;
    private static final float CENTER_X = 350;
    private static final float CENTER_Y = 210;
    private static final float SCATTER = 130;
    private static final int ROUNDS = 20;
    private static final long ROUND_MS = 38;

    private final float density = getResources().getDisplayMetrics().density;
    private final RectF whole = new RectF();
    private final RectF banner = new RectF();
    private final Rect source = new Rect();
    private final Paint flat = new Paint();
    private final Paint smooth = new Paint(Paint.FILTER_BITMAP_FLAG);
    private final Paint down = new Paint();
    private final Paint keep = new Paint();
    private final Random random = new Random();

    private StartPicture picture;
    private int step;
    private int next = -1;
    private Bitmap mask;
    private int[] order;
    private int opened;
    private int round;

    private final Runnable turn = new Runnable() {
        @Override
        public void run() {
            if (next < 0) {
                return;
            }
            round++;
            int until = order.length * round / ROUNDS;
            for (; opened < until; opened++) {
                mask.setPixel(order[opened] % mask.getWidth(), order[opened] / mask.getWidth(), Color.BLACK);
            }
            if (round < ROUNDS) {
                postOnAnimationDelayed(this, ROUND_MS);
            } else {
                settle(next);
            }
            invalidate();
        }
    };

    public StartPictureView(Context context, AttributeSet attributes) {
        super(context, attributes);
        keep.setXfermode(new PorterDuffXfermode(PorterDuff.Mode.DST_IN));
        // On by default in every Paint, and it turns blocks into fog.
        flat.setFilterBitmap(false);
        keep.setFilterBitmap(false);
    }

    void setPicture(StartPicture value, int shown) {
        picture = value;
        settle(shown);
        invalidate();
    }

    void sharpen(int wanted) {
        if (wanted <= Math.max(step, next)) {
            return;
        }
        settle(Math.max(step, next));
        if (picture == null || getWidth() == 0 || animationsOff()) {
            settle(wanted);
            invalidate();
            return;
        }
        next = wanted;
        open(StartPicture.GRIDS[step]);
        postOnAnimation(turn);
    }

    private void settle(int shown) {
        removeCallbacks(turn);
        step = shown;
        next = -1;
        mask = null;
        order = null;
    }

    private boolean animationsOff() {
        return Settings.Global.getFloat(getContext().getContentResolver(), Settings.Global.ANIMATOR_DURATION_SCALE, 1) == 0;
    }

    private void open(int[] grid) {
        mask = Bitmap.createBitmap(grid[0], grid[1], Bitmap.Config.ALPHA_8);
        long[] keyed = new long[grid[0] * grid[1]];
        for (int index = 0; index < keyed.length; index++) {
            int column = index % grid[0];
            int row = index / grid[0];
            float x = (float) column * getWidth() / grid[0] / density - CENTER_X;
            float y = (float) row * getHeight() / grid[1] / density - CENTER_Y;
            long distance = Math.round((Math.hypot(x, 1.3 * y) + random.nextFloat() * SCATTER) * 16);
            keyed[index] = distance << 32 | index;
        }
        Arrays.sort(keyed);
        order = new int[keyed.length];
        for (int index = 0; index < keyed.length; index++) {
            order[index] = (int) keyed[index];
        }
        opened = 0;
        round = 0;
    }

    @Override
    protected void onDetachedFromWindow() {
        super.onDetachedFromWindow();
        settle(Math.max(step, next));
    }

    @Override
    protected void onSizeChanged(int width, int height, int oldWidth, int oldHeight) {
        whole.set(0, 0, width, height);
        float bottom = height - BANNER_BOTTOM * density;
        banner.set(BANNER_LEFT * density, bottom - BANNER_HEIGHT * density, (BANNER_LEFT + BANNER_WIDTH) * density, bottom);
        int clear = StartPicture.SHADE & 0xFFFFFF;
        int knee = clear | Math.round(StartPicture.SHADE_KNEE_ALPHA * 255) << 24;
        int end = clear | Math.round(StartPicture.SHADE_END_ALPHA * 255) << 24;
        down.setShader(new LinearGradient(0, 0, 0, height, new int[]{clear, clear, knee, end},
                new float[]{0, StartPicture.SHADE_FROM, StartPicture.SHADE_KNEE, 1}, Shader.TileMode.CLAMP));
    }

    @Override
    protected void onDraw(Canvas canvas) {
        canvas.drawColor(StartPicture.SHADE);
        if (picture == null) {
            return;
        }
        if (picture.backdrop != null) {
            canvas.drawBitmap(picture.backdrop, null, whole, flat);
        }
        drawStep(canvas, step);
        if (next >= 0) {
            int layer = canvas.saveLayer(null, null);
            drawStep(canvas, next);
            canvas.drawBitmap(mask, null, whole, keep);
            canvas.restoreToCount(layer);
        }
    }

    private void drawStep(Canvas canvas, int shown) {
        boolean sharp = shown == picture.blocks.length;
        Bitmap bitmap = sharp ? picture.sharp : picture.blocks[shown];
        if (picture.backdrop != null) {
            Matrix place = new Matrix();
            place.setRectToRect(new RectF(0, 0, bitmap.getWidth(), bitmap.getHeight()), banner, Matrix.ScaleToFit.FILL);
            BitmapShader shader = new BitmapShader(bitmap, Shader.TileMode.CLAMP, Shader.TileMode.CLAMP);
            shader.setLocalMatrix(place);
            Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
            paint.setFilterBitmap(sharp);
            paint.setShader(shader);
            canvas.drawRoundRect(banner, BANNER_CORNER * density, BANNER_CORNER * density, paint);
            return;
        }
        if (!sharp) {
            canvas.drawBitmap(bitmap, null, whole, flat);
            return;
        }
        source.set(picture.left, picture.top, picture.right, picture.bottom);
        canvas.drawBitmap(bitmap, source, whole, smooth);
        canvas.drawRect(whole, down);
    }
}
