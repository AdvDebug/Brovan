package dev.brovan.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.util.AttributeSet;
import android.view.View;

/** A ring of segments, one per storage group, in proportion to their sizes. */
public final class StorageRing extends View {
    private static final float GAP_DEGREES = 2f;

    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF bounds = new RectF();
    private long[] values = new long[0];
    private int[] colors = new int[0];
    private int track;

    public StorageRing(Context context, AttributeSet attrs) {
        super(context, attrs);
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeCap(Paint.Cap.BUTT);
        paint.setStrokeWidth(getResources().getDisplayMetrics().density * 12);
        track = context.getColor(R.color.storage_track);
    }

    void setSegments(long[] values, int[] colors) {
        this.values = values;
        this.colors = colors;
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        float inset = paint.getStrokeWidth() / 2;
        bounds.set(inset, inset, getWidth() - inset, getHeight() - inset);
        paint.setColor(track);
        canvas.drawArc(bounds, 0, 360, false, paint);

        long total = 0;
        for (long value : values) {
            total += value;
        }
        if (total <= 0) {
            return;
        }

        float start = -90f;
        for (int i = 0; i < values.length; i++) {
            float sweep = 360f * values[i] / total;
            if (sweep > GAP_DEGREES) {
                paint.setColor(colors[i]);
                canvas.drawArc(bounds, start + GAP_DEGREES / 2, sweep - GAP_DEGREES, false, paint);
            }
            start += sweep;
        }
    }
}
