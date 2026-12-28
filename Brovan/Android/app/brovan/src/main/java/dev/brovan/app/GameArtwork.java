package dev.brovan.app;

import android.content.Context;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

final class GameArtwork {

    private static final String TAG = "BrovanStores";
    private static final ExecutorService LOADER = Executors.newSingleThreadExecutor(task -> new Thread(task, "game-artwork"));

    private GameArtwork() {
    }

    static File hero(Context context, Program program) {
        return file(context, program, "hero");
    }

    static File logo(Context context, Program program) {
        return file(context, program, "logo");
    }

    static File banner(Context context, Program program) {
        return file(context, program, "banner");
    }

    private static File file(Context context, Program program, String kind) {
        return new File(new File(new StoreAccounts(context).directory(), "artwork"), program.store() + "-" + program.storeApp() + "-" + kind);
    }

    static void fetch(Context context, Program program, String hero, String logo, String banner) {
        File heroFile = hero(context, program);
        File logoFile = logo(context, program);
        File bannerFile = banner(context, program);
        if (has(heroFile, hero) && has(logoFile, logo) && has(bannerFile, banner)) {
            return;
        }
        LOADER.execute(() -> {
            load(heroFile, hero);
            load(logoFile, logo);
            load(bannerFile, banner);
        });
    }

    private static boolean has(File file, String url) {
        return url.isEmpty() || file.isFile();
    }

    private static void load(File file, String url) {
        if (has(file, url)) {
            return;
        }
        File temporary = new File(file.getPath() + ".tmp");
        try {
            byte[] data = StoreGameAdapter.download(url);
            if (data == null) {
                return;
            }
            file.getParentFile().mkdirs();
            try (FileOutputStream out = new FileOutputStream(temporary)) {
                out.write(data);
            }
            if (!temporary.renameTo(file)) {
                temporary.delete();
            }
        } catch (IOException failure) {
            Log.w(TAG, "artwork not loaded: " + failure.getClass().getSimpleName());
            temporary.delete();
        }
    }

    static void remove(Context context, Program program) {
        hero(context, program).delete();
        logo(context, program).delete();
        banner(context, program).delete();
    }
}
