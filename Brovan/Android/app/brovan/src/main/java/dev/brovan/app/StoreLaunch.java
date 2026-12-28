package dev.brovan.app;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.Binder;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.IBinder;
import android.os.Parcel;
import android.os.Process;
import android.os.RemoteException;
import android.os.SystemClock;
import android.text.format.Formatter;
import android.util.Log;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

final class StoreLaunch {

    private static final String TAG = "BrovanStores";
    // The sign-in never goes into the player's intent, saved state, a child process or a log. A Binder hands it over.
    private static final String EXTRA_SIGN_IN = "store_sign_in";
    private static final int TAKE = IBinder.FIRST_CALL_TRANSACTION;
    private static final long DEFAULT_LIFETIME_S = 300;
    private static final long SIGN_IN_WAIT_MS = 2000;
    private static final long SIGN_IN_SLACK_MS = 500;
    private static final ExecutorService WORKER = Executors.newCachedThreadPool(
            task -> new Thread(task, "store-launch"));

    private StoreLaunch() {
    }

    static void start(Activity activity, Program program, Settings settings, Consumer<Intent> ready,
                      Consumer<String> failed) {
        if (!program.store().isEmpty()) {
            StoreDownloads.Entry staged = StoreDownloads.find(activity, program.store(), program.storeApp());
            if (staged != null && StoreDownloads.STAGED.equals(staged.state)) {
                Toast.makeText(activity, R.string.play_refused_switching, Toast.LENGTH_SHORT).show();
                String id = program.id();
                StoreUpdates.finishThen(activity, staged, () -> activity.runOnUiThread(() -> {
                    if (!activity.isFinishing() && !activity.isDestroyed()) {
                        startReserved(activity, id, settings, ready, failed);
                    }
                }));
                return;
            }
            if (StoreAccounts.STEAM.equals(program.store()) && !program.steamNeedKnown()) {
                StoreUpdates.learnSteamNeedThen(activity, program, () -> activity.runOnUiThread(() -> {
                    if (!activity.isFinishing() && !activity.isDestroyed()) {
                        startReserved(activity, program.id(), settings, ready, failed);
                    }
                }));
                return;
            }
            startReserved(activity, program.id(), settings, ready, failed);
            return;
        }
        startProgram(activity, program, settings, null, ready, failed);
    }

    // Steam loads its own updates at its start, on mobile data too.
    static void steamUpdateThen(Activity activity, Runnable go, Consumer<String> failed) {
        if (ClientSession.current() != null || !InstallSheet.savedWifiOnly(activity) || !onMobileData(activity)
                || !ClientSession.steamInstalled(activity)) {
            go.run();
            return;
        }
        WORKER.execute(() -> {
            long bytes = ClientSession.steamUpdateBytes(activity);
            activity.runOnUiThread(() -> {
                if (activity.isFinishing() || activity.isDestroyed()) {
                    return;
                }
                if (bytes == 0) {
                    go.run();
                    return;
                }
                boolean known = bytes > 0;
                String size = known ? Formatter.formatShortFileSize(activity, bytes) : "";
                if (activity instanceof AppCompatActivity) {
                    Theming.dialog(activity)
                            .setTitle(known ? R.string.steam_update_title : R.string.steam_update_maybe_title)
                            .setMessage(known ? activity.getString(R.string.steam_update_message, size)
                                    : activity.getString(R.string.steam_update_maybe_message))
                            .setPositiveButton(R.string.steam_update_go, (dialog, which) -> go.run())
                            .setNegativeButton(android.R.string.cancel, null)
                            .show();
                } else {
                    failed.accept(known ? activity.getString(R.string.steam_update_elsewhere, size)
                            : activity.getString(R.string.steam_update_maybe_elsewhere));
                }
            });
        });
    }

    private static void startReserved(Activity activity, String id, Settings settings, Consumer<Intent> ready,
                                      Consumer<String> failed) {
        try {
            if (new Library(activity).find(id).mayNeedSteam()) {
                steamUpdateThen(activity, () -> reserveAndStart(activity, id, settings, ready, failed), failed);
                return;
            }
        } catch (IOException failure) {
            failed.accept(failure.getMessage());
            return;
        }
        reserveAndStart(activity, id, settings, ready, failed);
    }

    // Reserve the build before reading its launch arguments.
    private static void reserveAndStart(Activity activity, String id, Settings settings, Consumer<Intent> ready,
                                        Consumer<String> failed) {
        Library library = new Library(activity);
        Program program;
        String reservation;
        try {
            reservation = library.reserveLaunch(id);
            program = library.find(id);
        } catch (Library.LaunchRefusedException refused) {
            failed.accept(activity.getString(StoreUpdates.refusalText(refused.state)));
            return;
        } catch (IOException failure) {
            failed.accept(failure.getMessage());
            return;
        }
        startProgram(activity, program, settings, reservation, ready, failed);
    }

    private static void startProgram(Activity activity, Program program, Settings settings, String reservation,
                                     Consumer<Intent> ready, Consumer<String> failed) {
        Intent player;
        try {
            player = PlayerActivity.intentFor(activity, program, settings);
        } catch (IOException failure) {
            release(activity, program.id(), reservation);
            failed.accept(failure.getMessage());
            return;
        }
        if (reservation != null) {
            player.putExtra(PlayerActivity.EXTRA_RESERVATION, reservation);
        }
        if (program.mayNeedSteam()) {
            if (!startThroughClient(activity, program, player, ready, failed)) {
                release(activity, program.id(), reservation);
            }
            return;
        }
        if (StoreAccounts.EPIC.equals(program.store())) {
            if (!fullNetwork(player)) {
                Toast.makeText(activity, R.string.store_launch_no_network, Toast.LENGTH_LONG).show();
            } else if (!online(activity)) {
                Toast.makeText(activity, R.string.store_launch_offline, Toast.LENGTH_LONG).show();
            } else {
                SignIn signIn = new SignIn();
                Bundle extras = new Bundle();
                extras.putBinder(EXTRA_SIGN_IN, signIn);
                player.putExtras(extras);
                StoreAccounts accounts = new StoreAccounts(activity.getApplicationContext());
                String app = program.storeApp();
                String space = program.storeNamespace();
                WORKER.execute(() -> fetch(accounts, app, space, signIn));
            }
        }
        ready.accept(player);
    }

    static void release(Context context, String programId, String reservation) {
        if (reservation == null) {
            return;
        }
        try {
            new Library(context).releaseLaunch(programId, reservation);
        } catch (IOException unwritable) {
            Log.w(TAG, "reservation not released: " + unwritable.getMessage());
        }
    }

    private static boolean startThroughClient(Activity activity, Program program, Intent player, Consumer<Intent> ready,
                                              Consumer<String> failed) {
        if (program.updateAvailable() && !ClientSession.clientOwns(activity, program)) {
            failed.accept(activity.getString(R.string.start_update_first));
        } else if (!fullNetwork(player)) {
            failed.accept(activity.getString(R.string.start_no_network));
        } else if (!ClientSession.steamInstalled(activity)) {
            offerClient(activity, program, failed);
        } else {
            ready.accept(StartActivity.intentFor(activity, program, player));
            return true;
        }
        return false;
    }

    private static void offerClient(Activity activity, Program program, Consumer<String> failed) {
        StoreDownloads.Entry loading = StoreDownloads.findSteam(activity);
        if (loading != null) {
            failed.accept(activity.getString(loading.runnable() ? R.string.start_client_loading : R.string.start_client_stopped));
        } else if (activity instanceof AppCompatActivity) {
            InstallSheet.showSteam((AppCompatActivity) activity, new StoreAccounts(activity, WORKER), WORKER, new Library(activity),
                    program.name(), () -> activity.startActivity(new Intent(activity, DownloadsActivity.class)));
        } else {
            failed.accept(activity.getString(R.string.start_client_missing));
        }
    }

    static IBinder detach(Intent settings) {
        Bundle extras = settings.getExtras();
        IBinder binder = extras == null ? null : extras.getBinder(EXTRA_SIGN_IN);
        settings.removeExtra(EXTRA_SIGN_IN);
        return binder;
    }

    // Only the Binder read runs off the main thread.
    static final class Pending {
        private final Handler main = new Handler(Looper.getMainLooper());
        private final List<Runnable> waiting = new ArrayList<>();
        private boolean settled;
        private String arguments;

        private Pending(IBinder binder) {
            // Allow time for Binder delivery before falling back to offline launch.
            main.postAtTime(() -> settle(null), SystemClock.uptimeMillis() + SIGN_IN_WAIT_MS + SIGN_IN_SLACK_MS);
            new Thread(() -> {
                String taken = take(binder);
                main.post(() -> settle(taken));
            }, "store-sign-in").start();
        }

        void whenSettled(Runnable then) {
            if (settled) {
                then.run();
            } else {
                waiting.add(then);
            }
        }

        String arguments() {
            return arguments;
        }

        private void settle(String taken) {
            if (settled) {
                return;
            }
            settled = true;
            arguments = taken;
            main.removeCallbacksAndMessages(null);
            for (Runnable then : waiting) {
                then.run();
            }
            waiting.clear();
        }
    }

    static Pending takeLater(IBinder binder) {
        return binder == null ? null : new Pending(binder);
    }

    private static String take(IBinder binder) {
        if (binder == null) {
            return null;
        }
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            binder.transact(TAKE, data, reply, 0);
            return reply.readString();
        } catch (RemoteException | RuntimeException gone) {
            Log.w(TAG, "store sign-in not available: " + gone.getClass().getSimpleName());
            return null;
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    private static boolean fullNetwork(Intent player) {
        try {
            String own = player.getStringExtra(PlayerActivity.EXTRA_SETTINGS);
            return own != null && "full".equals(new JSONObject(own).optString("net.mode"));
        } catch (JSONException unreadable) {
            return false;
        }
    }

    private static boolean onMobileData(Context context) {
        ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        NetworkCapabilities capabilities = connectivity == null ? null
                : connectivity.getNetworkCapabilities(connectivity.getActiveNetwork());
        return capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
    }

    private static boolean online(Context context) {
        ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        NetworkCapabilities capabilities = connectivity == null ? null
                : connectivity.getNetworkCapabilities(connectivity.getActiveNetwork());
        return capabilities != null && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
    }

    private static void fetch(StoreAccounts accounts, String app, String space, SignIn signIn) {
        JSONObject request = new JSONObject();
        try {
            request.put("app", app);
            request.put("namespace", space);
            request.put("locale", Locale.getDefault().toLanguageTag());
        } catch (JSONException failure) {
            signIn.complete(null, 0);
            return;
        }
        long asked = SystemClock.elapsedRealtime();
        JSONObject reply = accounts.callCached(StoreAccounts.EPIC, "launchCached", request);
        if ("refresh".equals(reply.optString("error"))) {
            try {
                request.put("refresh", reply.optBoolean("rejected"));
            } catch (JSONException impossible) {
                signIn.complete(null, 0);
                return;
            }
            reply = accounts.callNow(StoreAccounts.EPIC, "launch", request);
        }
        String arguments = reply.optBoolean("ok") ? reply.optString("arguments", "") : "";
        if (arguments.isEmpty()) {
            Log.w(TAG, "store sign-in for launch failed: " + reply.optString("error"));
            signIn.complete(null, 0);
            return;
        }
        long lifetime = Math.min(DEFAULT_LIFETIME_S, reply.optLong("expires", DEFAULT_LIFETIME_S));
        signIn.complete(arguments, asked + lifetime * 1000);
    }

    private static final class SignIn extends Binder {
        private final CountDownLatch done = new CountDownLatch(1);
        private final AtomicBoolean claimed = new AtomicBoolean();
        private boolean consumed;
        private String arguments;
        private long expires;

        void complete(String value, long expiresAt) {
            synchronized (this) {
                if (!consumed) {
                    arguments = value;
                    expires = expiresAt;
                }
            }
            done.countDown();
        }

        @Override
        protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
            if (code != TAKE) {
                return super.onTransact(code, data, reply, flags);
            }
            String result = null;
            if (Binder.getCallingUid() == Process.myUid() && claimed.compareAndSet(false, true)) {
                try {
                    done.await(SIGN_IN_WAIT_MS, TimeUnit.MILLISECONDS);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
                synchronized (this) {
                    consumed = true;
                    if (arguments != null && SystemClock.elapsedRealtime() < expires) {
                        result = arguments;
                    }
                    arguments = null;
                }
            }
            if (reply != null) {
                reply.writeString(result);
            }
            return true;
        }
    }
}
