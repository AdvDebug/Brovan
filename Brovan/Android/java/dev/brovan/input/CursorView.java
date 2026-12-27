package dev.brovan.input;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.Path;
import android.util.AttributeSet;
import android.view.View;

import java.util.function.IntSupplier;

import dev.brovan.BrovanNative;

public final class CursorView extends View implements PointerState.Listener, BrovanNative.CursorListener {

    private static final float SCALE = 1.2f;

    private static final float[] ARROW = {0, 0, 0, 16, 3.8f, 12.6f, 6.4f, 18.6f, 9, 17.5f, 6.4f, 11.6f, 11.5f, 11.4f};
    private static final float[] UP = {0, 0, 5, 6, 1.5f, 6, 1.5f, 18, -1.5f, 18, -1.5f, 6, -5, 6};
    private static final float[] PEN = {0, 0, 5, 1.5f, 17, 13.5f, 13.5f, 17, 1.5f, 5};
    private static final float[] SIZE = {0, -9, 4, -5, 1.2f, -5, 1.2f, 5, 4, 5, 0, 9, -4, 5, -1.2f, 5, -1.2f, -5, -4, -5};

    private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint edge = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint image = new Paint(Paint.FILTER_BITMAP_FLAG);
    private final Path solid = new Path();
    private final Path lines = new Path();
    private final Matrix imageScale = new Matrix();
    private final float unit = getResources().getDisplayMetrics().density * SCALE;

    private BrovanNative.Cursor cursor;
    private IntSupplier guestDpi = () -> 0;
    private int x;
    private int y;

    public CursorView(Context context, AttributeSet attrs) {
        super(context, attrs);
        edge.setStrokeJoin(Paint.Join.ROUND);
        edge.setStrokeCap(Paint.Cap.ROUND);
        edge.setStyle(Paint.Style.STROKE);
        setVisibility(GONE);
        onCursor(BrovanNative.cursor());
    }

    public void setGuestDpi(IntSupplier value) {
        guestDpi = value;
    }

    @Override
    public void onPointer(int px, int py, boolean trackpad) {
        x = px;
        y = py;
        setVisibility(trackpad ? VISIBLE : GONE);
        invalidate();
    }

    @Override
    public void onCursor(BrovanNative.Cursor value) {
        cursor = value;
        solid.reset();
        lines.reset();
        if (value != null && value.image == null) {
            outline(value.shape);
        }
        invalidate();
    }

    private void outline(int shape) {
        switch (shape) {
            case BrovanNative.CURSOR_IBEAM:
                line(-3, -8, 3, -8);
                line(0, -8, 0, 8);
                line(-3, 8, 3, 8);
                break;
            case BrovanNative.CURSOR_WAIT:
                lines.addCircle(0, 0, 8, Path.Direction.CW);
                line(0, -4.5f, 0, 0);
                line(0, 0, 3, 2);
                break;
            case BrovanNative.CURSOR_CROSS:
                line(-9, 0, 9, 0);
                line(0, -9, 0, 9);
                break;
            case BrovanNative.CURSOR_UP:
                polygon(UP, 0);
                break;
            case BrovanNative.CURSOR_SIZE_NWSE:
                polygon(SIZE, -45);
                break;
            case BrovanNative.CURSOR_SIZE_NESW:
                polygon(SIZE, 45);
                break;
            case BrovanNative.CURSOR_SIZE_WE:
                polygon(SIZE, 90);
                break;
            case BrovanNative.CURSOR_SIZE_NS:
                polygon(SIZE, 0);
                break;
            case BrovanNative.CURSOR_SIZE_ALL: {
                polygon(SIZE, 0);
                Path across = new Path(solid);
                Matrix turn = new Matrix();
                turn.setRotate(90);
                across.transform(turn);
                solid.op(across, Path.Op.UNION);
                break;
            }
            case BrovanNative.CURSOR_NO:
                lines.addCircle(0, 0, 8, Path.Direction.CW);
                line(-5.6f, -5.6f, 5.6f, 5.6f);
                break;
            case BrovanNative.CURSOR_APP_STARTING:
                polygon(ARROW, 0);
                lines.addCircle(17, 13, 4, Path.Direction.CW);
                break;
            case BrovanNative.CURSOR_HELP:
                polygon(ARROW, 0);
                lines.moveTo(14, 9);
                lines.cubicTo(14, 5, 20, 5, 20, 9);
                lines.cubicTo(20, 11.5f, 17, 11.5f, 17, 14);
                line(17, 17, 17, 17.1f);
                break;
            case BrovanNative.CURSOR_PEN:
                polygon(PEN, 0);
                break;
            case BrovanNative.CURSOR_HAND:
                solid.moveTo(-1.3f, 0.8f);
                solid.cubicTo(-1.3f, -0.8f, 1.3f, -0.8f, 1.3f, 0.8f);
                solid.lineTo(1.3f, 6.6f);
                solid.lineTo(8.2f, 8.2f);
                solid.cubicTo(9.7f, 8.6f, 10.1f, 9.6f, 9.9f, 11);
                solid.lineTo(8.9f, 17.1f);
                solid.lineTo(0.3f, 17.1f);
                solid.lineTo(-4.9f, 11);
                solid.cubicTo(-4.7f, 9.4f, -3.1f, 9.2f, -1.9f, 10.4f);
                solid.lineTo(-1.3f, 10.8f);
                solid.close();
                break;
            default:
                polygon(ARROW, 0);
                break;
        }
    }

    private void line(float x1, float y1, float x2, float y2) {
        lines.moveTo(x1, y1);
        lines.lineTo(x2, y2);
    }

    private void polygon(float[] points, float degrees) {
        Path shape = new Path();
        shape.moveTo(points[0], points[1]);
        for (int index = 2; index < points.length; index += 2) {
            shape.lineTo(points[index], points[index + 1]);
        }
        shape.close();

        Matrix turn = new Matrix();
        turn.setRotate(degrees);
        shape.transform(turn);
        solid.addPath(shape);
    }

    @Override
    protected void onDraw(Canvas canvas) {
        if (cursor == null) {
            return;
        }

        canvas.save();
        canvas.translate(x, y);
        Bitmap picture = cursor.image;
        if (picture != null) {
            // A program scales its own cursor for the DPI it sees.
            float scale = unit * 96f / Math.max(96, guestDpi.getAsInt());
            imageScale.setTranslate(-cursor.hotX, -cursor.hotY);
            imageScale.postScale(scale, scale);
            canvas.drawBitmap(picture, imageScale, image);
        } else {
            canvas.scale(unit, unit);
            edge.setColor(Color.BLACK);
            edge.setStrokeWidth(2f);
            canvas.drawPath(solid, edge);
            fill.setColor(Color.WHITE);
            canvas.drawPath(solid, fill);

            edge.setColor(Color.WHITE);
            edge.setStrokeWidth(3.6f);
            canvas.drawPath(lines, edge);
            edge.setColor(Color.BLACK);
            edge.setStrokeWidth(1.5f);
            canvas.drawPath(lines, edge);
        }
        canvas.restore();
    }
}
