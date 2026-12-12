package dev.brovan.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.util.AttributeSet;
import android.util.TypedValue;
import android.view.View;

import java.util.Locale;

import dev.brovan.BrovanNative;

public final class FpsBadgeView extends View {

    private static final long POLL_MS = 250;
    private static final int BARS = 60;

    private final float[] summary = new float[3];
    private final int[] gaps = new int[BARS];
    private final Paint background = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint rate = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint time = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint bar = new Paint();
    private final Paint slowBar = new Paint();
    private final RectF bounds = new RectF();
    private final Runnable poll = this::poll;
    private final float density;
    private int count;
    private boolean running;

    public FpsBadgeView(Context context, AttributeSet attributes) {
        super(context, attributes);
        density = getResources().getDisplayMetrics().density;
        background.setColor(Color.argb(140, 0, 0, 0));
        rate.setColor(Color.WHITE);
        rate.setTypeface(Typeface.create(Typeface.MONOSPACE, Typeface.BOLD));
        rate.setTextSize(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 12, getResources().getDisplayMetrics()));
        time.set(rate);
        time.setTypeface(Typeface.MONOSPACE);
        time.setColor(Color.rgb(0xCF, 0xCF, 0xCF));
        bar.setColor(Color.rgb(0x7F, 0xD1, 0x8B));
        slowBar.setColor(Color.rgb(0xF0, 0xA3, 0x5A));
        setVisibility(GONE);
    }

    void start() {
        if (running) {
            return;
        }

        running = true;
        setVisibility(VISIBLE);
        post(poll);
    }

    void stop() {
        running = false;
        removeCallbacks(poll);
        setVisibility(GONE);
    }

    private void poll() {
        if (!running) {
            return;
        }

        count = Math.max(0, BrovanNative.frameRead(summary, gaps));
        invalidate();
        postDelayed(poll, POLL_MS);
    }

    @Override
    protected void onMeasure(int widthSpec, int heightSpec) {
        setMeasuredDimension(Math.round(150 * density), Math.round(42 * density));
    }

    @Override
    protected void onDraw(Canvas canvas) {
        float pad = 8 * density;
        bounds.set(0, 0, getWidth(), getHeight());
        canvas.drawRoundRect(bounds, 6 * density, 6 * density, background);

        String fps = String.format(Locale.US, "%d FPS", Math.round(summary[0]));
        float baseline = pad - rate.ascent();
        canvas.drawText(fps, pad, baseline, rate);
        canvas.drawText(String.format(Locale.US, "%.1f ms", summary[1]),
                pad + rate.measureText(fps) + pad, baseline, time);

        float graphBottom = getHeight() - pad * 0.75f;
        float graphHeight = graphBottom - (baseline + rate.descent() + 2 * density);
        float width = (getWidth() - 2 * pad) / BARS;
        float mean = summary[1] * 1000f;
        float scale = mean > 0 ? graphHeight / (2 * mean) : 0;
        for (int k = 0; k < count; k++) {
            float gap = Integer.toUnsignedLong(gaps[k]);
            float height = Math.max(density, Math.min(graphHeight, gap * scale));
            float left = pad + (BARS - count + k) * width;
            canvas.drawRect(left, graphBottom - height, left + Math.max(density, width - density * 0.5f),
                    graphBottom, gap > summary[2] ? slowBar : bar);
        }
    }
}
