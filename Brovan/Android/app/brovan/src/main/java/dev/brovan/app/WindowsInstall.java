package dev.brovan.app;

import android.app.Activity;
import android.content.Context;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.File;
import java.util.concurrent.Executor;

import dev.brovan.BrovanNative;

final class WindowsInstall {

    private static final Object INSTALL_GATE = new Object();

    interface Listener {
        void onProgress(long filesDone, long filesTotal, long bytesDone, long bytesTotal);

        void onFinished(int status);
    }

    private interface Step {
        int run();
    }

    private WindowsInstall() {
    }

    static boolean filesPresent(Context context) {
        File files = context.getFilesDir();
        File systemRoot = new File(files, "SystemRoot");

        // An import writes SystemRoot/layout last.
        return new File(files, "WindowsLibs").isDirectory()
                && (!systemRoot.exists() || new File(systemRoot, "layout").exists());
    }

    static boolean runtimesPresent(Context context) {
        return new File(context.getFilesDir(), "WindowsLibs/msvcp140.dll").exists();
    }

    static String failureText(Context context) {
        String reason = BrovanNative.installFailureText();
        return reason.isEmpty() ? context.getString(R.string.windows_failed) : reason;
    }

    static void windows(Activity activity, Executor worker, Uri iso, Listener listener) {
        run(activity, worker, listener, () -> {
            ParcelFileDescriptor descriptor = null;

            try {
                if (iso == null) {
                    return BrovanNative.STATUS_INVALID_ARGUMENT;
                }
                descriptor = activity.getContentResolver().openFileDescriptor(iso, "r");
                if (descriptor == null) {
                    return BrovanNative.STATUS_INVALID_ARGUMENT;
                }
                return BrovanNative.installWindows(descriptor.getFd(), true, 1);
            } catch (Exception failure) {
                Log.e("Brovan", "Could not import Windows media", failure);
                return BrovanNative.STATUS_FAILED;
            } finally {
                close(descriptor);
            }
        });
    }

    static void runtimes(Activity activity, Executor worker, Listener listener) {
        run(activity, worker, listener, () -> BrovanNative.installRuntimes(true));
    }

    static void dxvk(Activity activity, Executor worker, String version, Listener listener) {
        run(activity, worker, listener, () -> BrovanNative.installDxvk(version));
    }

    private static void run(Activity activity, Executor worker, Listener listener, Step step) {
        worker.execute(() -> {
            int status;
            synchronized (INSTALL_GATE) {
                BrovanNative.setInstallListener((filesDone, filesTotal, bytesDone, bytesTotal) ->
                        activity.runOnUiThread(() -> listener.onProgress(filesDone, filesTotal, bytesDone, bytesTotal)));
                try {
                    status = BrovanNative.init(activity.getFilesDir().getAbsolutePath());
                    if (status == BrovanNative.STATUS_OK || status == BrovanNative.STATUS_MISSING_WINDOWS_LIBS
                            || status == BrovanNative.STATUS_MISSING_REGISTRY) {
                        status = step.run();
                    }
                } finally {
                    BrovanNative.setInstallListener(null);
                }
            }
            int outcome = status;
            activity.runOnUiThread(() -> listener.onFinished(outcome));
        });
    }

    private static void close(ParcelFileDescriptor descriptor) {
        if (descriptor == null) {
            return;
        }

        try {
            descriptor.close();
        } catch (java.io.IOException failure) {
            Log.e("Brovan", "Could not close Windows media", failure);
        }
    }
}
