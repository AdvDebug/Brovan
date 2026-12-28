package dev.brovan.app;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;

import java.io.File;
import java.util.Arrays;

final class StartPicture {

    static final int STEPS = 4;
    static final int[][] GRIDS = {{24, 11}, {46, 21}, {92, 41}};
    static final int SHADE = 0xFF08080A;
    static final float SHADE_FROM = .48f;
    static final float SHADE_KNEE = .78f;
    static final float SHADE_KNEE_ALPHA = .86f;
    static final float SHADE_END_ALPHA = .94f;

    private static final int[][] BANNER_GRIDS = {{14, 7}, {28, 13}, {56, 26}};
    private static final float[] LIFT = {1f, .85f, .6f};
    private static final int DARK_END = 170;
    private static final int DARK_MIDDLE = 62;
    private static final int BRIGHT_END = 215;
    private static final int OPAQUE = 235;
    private static final int INK_ALPHA = 96;
    private static final int INK_BRIGHTNESS = 50;

    final Bitmap[] blocks = new Bitmap[STEPS - 1];
    final Bitmap sharp;
    final Bitmap backdrop;
    final int left;
    final int top;
    final int right;
    final int bottom;

    private StartPicture(Bitmap sharp, Bitmap backdrop, int left, int top, int right, int bottom) {
        this.sharp = sharp;
        this.backdrop = backdrop;
        this.left = left;
        this.top = top;
        this.right = right;
        this.bottom = bottom;
    }

    static StartPicture load(File artwork, File banner, float widthDp, float heightDp) {
        StartPicture picture = artwork(artwork, widthDp, heightDp);
        return picture != null ? picture : banner(banner);
    }

    private static StartPicture artwork(File file, float widthDp, float heightDp) {
        Bitmap small = small(file);
        Bitmap sharp = small == null ? null : sharp(file);
        if (sharp == null) {
            return null;
        }
        float width = Math.min(sharp.getWidth(), sharp.getHeight() * widthDp / heightDp);
        float height = width * heightDp / widthDp;
        int left = Math.round((sharp.getWidth() - width) / 2);
        int top = Math.round((sharp.getHeight() - height) / 2);
        StartPicture picture = new StartPicture(sharp, null, left, top, left + Math.round(width), top + Math.round(height));

        float scale = (float) small.getWidth() / sharp.getWidth();
        float[] crop = {left * scale, top * scale, width * scale, height * scale};
        int[] first = average(small, crop, GRIDS[0]);
        int[] brightness = new int[first.length];
        for (int index = 0; index < first.length; index++) {
            brightness[index] = brightest(first[index]);
        }
        Arrays.sort(brightness);
        int end = Math.max(1, brightness[(int) (brightness.length * .95f)]);
        int middle = brightness[brightness.length / 2];
        boolean dark = end < DARK_END && middle < DARK_MIDDLE;
        float gain = Math.min(2.2f, (float) BRIGHT_END / end);
        double curve = Math.min(1, Math.max(.5, Math.log(DARK_MIDDLE / 255.0)
                / Math.log(Math.min(250, Math.max(3, middle * gain)) / 255.0)));

        for (int step = 0; step < GRIDS.length; step++) {
            int[] grid = GRIDS[step];
            int[] colors = step == 0 ? first : average(small, crop, grid);
            for (int index = 0; index < colors.length; index++) {
                int color = dark ? lifted(colors[index], 1 + (gain - 1) * LIFT[step], 1 - (1 - curve) * LIFT[step]) : colors[index];
                int row = index / grid[0];
                colors[index] = shaded(color, (row + .5f) / grid[1]);
            }
            picture.blocks[step] = Bitmap.createBitmap(colors, grid[0], grid[1], Bitmap.Config.ARGB_8888);
        }
        small.recycle();
        return picture;
    }

    private static StartPicture banner(File file) {
        Bitmap small = small(file);
        Bitmap sharp = small == null ? null : sharp(file);
        if (sharp == null) {
            return null;
        }
        float[] whole = {0, 0, small.getWidth(), small.getHeight()};
        Bitmap few = Bitmap.createBitmap(average(small, whole, new int[]{5, 3}), 5, 3, Bitmap.Config.ARGB_8888);
        int[] grid = GRIDS[0];
        int[] colors = new int[grid[0] * grid[1]];
        Bitmap.createScaledBitmap(few, grid[0], grid[1], true).getPixels(colors, 0, grid[0], 0, 0, grid[0], grid[1]);
        for (int index = 0; index < colors.length; index++) {
            colors[index] = mixed(colors[index], .62f);
        }
        StartPicture picture = new StartPicture(sharp, Bitmap.createBitmap(colors, grid[0], grid[1], Bitmap.Config.ARGB_8888),
                0, 0, sharp.getWidth(), sharp.getHeight());
        for (int step = 0; step < BANNER_GRIDS.length; step++) {
            int[] blocks = BANNER_GRIDS[step];
            picture.blocks[step] = Bitmap.createBitmap(average(small, whole, blocks), blocks[0], blocks[1], Bitmap.Config.ARGB_8888);
        }
        small.recycle();
        return picture;
    }

    // Steam's logos carry their own soft shadow, whose cut edge shows on a picture.
    static Bitmap logo(File file) {
        Bitmap source = BitmapFactory.decodeFile(file.getPath());
        if (source == null) {
            return null;
        }
        int width = source.getWidth();
        int height = source.getHeight();
        int[] pixels = new int[width * height];
        source.getPixels(pixels, 0, width, 0, 0, width, height);
        source.recycle();
        int left = width;
        int top = height;
        int right = -1;
        int bottom = -1;
        for (int index = 0; index < pixels.length; index++) {
            int color = pixels[index];
            int alpha = Color.alpha(color);
            if (alpha < OPAQUE) {
                alpha = Math.round(alpha * clampUnit((brightest(color) - 40) / 70f));
                pixels[index] = color & 0xFFFFFF | alpha << 24;
            }
            if (alpha > INK_ALPHA && brightest(color) > INK_BRIGHTNESS) {
                left = Math.min(left, index % width);
                right = Math.max(right, index % width);
                top = Math.min(top, index / width);
                bottom = Math.max(bottom, index / width);
            }
        }
        if (right < left) {
            return null;
        }
        return Bitmap.createBitmap(pixels, top * width + left, width, right - left + 1, bottom - top + 1, Bitmap.Config.ARGB_8888);
    }

    private static Bitmap small(File file) {
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inJustDecodeBounds = true;
        BitmapFactory.decodeFile(file.getPath(), options);
        if (options.outWidth <= 0 || options.outWidth > 8192 || options.outHeight > 8192) {
            return null;
        }
        options.inJustDecodeBounds = false;
        options.inSampleSize = Integer.highestOneBit(Math.max(1, options.outWidth / 480));
        return BitmapFactory.decodeFile(file.getPath(), options);
    }

    private static Bitmap sharp(File file) {
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inPreferredConfig = Bitmap.Config.HARDWARE;
        return BitmapFactory.decodeFile(file.getPath(), options);
    }

    private static int[] average(Bitmap source, float[] crop, int[] grid) {
        int width = source.getWidth();
        int height = source.getHeight();
        int[] pixels = new int[width * height];
        source.getPixels(pixels, 0, width, 0, 0, width, height);
        int[] colors = new int[grid[0] * grid[1]];
        for (int y = 0; y < grid[1]; y++) {
            int fromY = clamp((int) (crop[1] + crop[3] * y / grid[1]), height - 1);
            int toY = Math.max(fromY + 1, clamp(Math.round(crop[1] + crop[3] * (y + 1) / grid[1]), height));
            for (int x = 0; x < grid[0]; x++) {
                int fromX = clamp((int) (crop[0] + crop[2] * x / grid[0]), width - 1);
                int toX = Math.max(fromX + 1, clamp(Math.round(crop[0] + crop[2] * (x + 1) / grid[0]), width));
                int red = 0;
                int green = 0;
                int blue = 0;
                for (int row = fromY; row < toY; row++) {
                    for (int column = fromX; column < toX; column++) {
                        int pixel = pixels[row * width + column];
                        red += Color.red(pixel);
                        green += Color.green(pixel);
                        blue += Color.blue(pixel);
                    }
                }
                int count = (toY - fromY) * (toX - fromX);
                colors[y * grid[0] + x] = Color.rgb(red / count, green / count, blue / count);
            }
        }
        return colors;
    }

    private static int clamp(int value, int limit) {
        return Math.max(0, Math.min(limit, value));
    }

    private static float clampUnit(float value) {
        return Math.max(0, Math.min(1, value));
    }

    private static int brightest(int color) {
        return Math.max(Color.red(color), Math.max(Color.green(color), Color.blue(color)));
    }

    private static int lifted(int color, float gain, double curve) {
        int top = Math.max(2, brightest(color));
        double scale = Math.min(9, 255 * Math.pow(Math.min(1, top * gain / 255), curve) / top);
        return Color.rgb(clamp((int) (Color.red(color) * scale), 255), clamp((int) (Color.green(color) * scale), 255),
                clamp((int) (Color.blue(color) * scale), 255));
    }

    // The same shade that StartPictureView draws over the sharp picture.
    private static int shaded(int color, float down) {
        float first = clampUnit((down - SHADE_FROM) / (SHADE_KNEE - SHADE_FROM));
        float second = clampUnit((down - SHADE_KNEE) / (1 - SHADE_KNEE));
        return mixed(color, SHADE_KNEE_ALPHA * first + (SHADE_END_ALPHA - SHADE_KNEE_ALPHA) * second);
    }

    private static int mixed(int color, float shade) {
        return Color.rgb(Math.round(Color.red(color) * (1 - shade) + Color.red(SHADE) * shade),
                Math.round(Color.green(color) * (1 - shade) + Color.green(SHADE) * shade),
                Math.round(Color.blue(color) * (1 - shade) + Color.blue(SHADE) * shade));
    }
}
