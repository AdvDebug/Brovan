package dev.brovan.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.util.AtomicFile;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Predicate;

final class StoreDownloads {

    static final String QUEUED = "queued";
    static final String RUNNING = "running";
    static final String PAUSED = "paused";
    static final String FAILED = "failed";
    static final String CANCELED = "canceled";
    static final String FINISHING = "finishing";
    static final String STAGED = "staged";
    static final String DONE = "done";

    private static final String CLIENT_APP = "client";

    static final String KIND_INSTALL = "install";
    static final String KIND_UPDATE = "update";
    static final String KIND_REPAIR = "repair";

    static final int NOTIFICATION_PROGRESS = 7101;
    static final int JOB_ID = 7101;
    static final String EXTRA_ID = "id";

    interface Listener {
        void queueChanged();

        void progress(Entry entry);
    }

    private static final String TAG = "BrovanDownloads";
    private static final String CHANNEL = "downloads";
    private static final int MAX_FINISHED = 20;
    private static final long MINIMUM_CHUNK_BYTES = 8L << 20;
    private static final Object GATE = new Object();
    private static final CopyOnWriteArrayList<Listener> LISTENERS = new CopyOnWriteArrayList<>();
    private static final ExecutorService SIDE = Executors.newSingleThreadExecutor();
    private static List<Entry> cache;
    private static Object runnerOwner;
    private static long progressShown;
    private static final long PROGRESS_REPEAT_MS = 2000;
    private static volatile boolean saveFailing;
    private static volatile boolean channelReady;

    static final class Entry {
        String id;
        String store;
        String app;
        String space;
        String item;
        String title;
        String cover = "";
        boolean wifiOnly;
        String state = QUEUED;
        long applied;
        long total;
        long downloadBytes;
        long downloaded;
        String message = "";
        String kind = KIND_INSTALL;
        String directory = "";
        String target = "";
        boolean inPlace;

        static Entry fromProgram(Program program) {
            Entry entry = new Entry();
            entry.store = program.store();
            entry.app = program.storeApp();
            entry.space = program.storeNamespace();
            entry.item = program.storeItem();
            entry.title = program.name();
            entry.directory = program.directory().getName();
            return entry;
        }

        static Entry steam(Context context) {
            Entry entry = new Entry();
            entry.store = StoreAccounts.STEAM;
            entry.app = CLIENT_APP;
            entry.space = "";
            entry.item = "";
            entry.title = StoreAccounts.label(context, StoreAccounts.STEAM);
            return entry;
        }

        boolean isClient() {
            return StoreAccounts.STEAM.equals(store) && CLIENT_APP.equals(app);
        }

        int permille() {
            return total <= 0 ? 0 : (int) Math.min(1000, applied * 1000 / total);
        }

        boolean changesInPlace() {
            return KIND_REPAIR.equals(kind) || KIND_UPDATE.equals(kind) && inPlace;
        }

        boolean runnable() {
            return QUEUED.equals(state) || RUNNING.equals(state);
        }

        boolean finishing() {
            return STAGED.equals(state) || FINISHING.equals(state);
        }

        boolean holdsRoot() {
            return !DONE.equals(state);
        }

        String key() {
            return store + ":" + app + "#" + id;
        }

        String operation() {
            return id + ":" + kind;
        }

        File root(Library library) throws IOException {
            return directory.isEmpty() ? library.storeDirectory(store, app, id) : library.programFolder(directory);
        }

        JSONObject game() throws JSONException {
            JSONObject game = new JSONObject();
            game.put("namespace", space);
            game.put("item", item);
            game.put("app", app);
            game.put("title", title);
            return game;
        }

        Entry copy() {
            Entry copy = new Entry();
            copy.id = id;
            copy.store = store;
            copy.app = app;
            copy.space = space;
            copy.item = item;
            copy.title = title;
            copy.cover = cover;
            copy.wifiOnly = wifiOnly;
            copy.state = state;
            copy.applied = applied;
            copy.total = total;
            copy.downloadBytes = downloadBytes;
            copy.downloaded = downloaded;
            copy.message = message;
            copy.kind = kind;
            copy.directory = directory;
            copy.target = target;
            copy.inPlace = inPlace;
            return copy;
        }

        private JSONObject toJson() throws JSONException {
            JSONObject json = new JSONObject();
            json.put("id", id);
            json.put("store", store);
            json.put("app", app);
            json.put("namespace", space);
            json.put("item", item);
            json.put("title", title);
            json.put("cover", cover);
            json.put("wifiOnly", wifiOnly);
            json.put("state", state);
            json.put("applied", applied);
            json.put("total", total);
            json.put("downloadBytes", downloadBytes);
            json.put("message", message);
            json.put("kind", kind);
            json.put("directory", directory);
            json.put("target", target);
            json.put("inPlace", inPlace);
            return json;
        }

        private static Entry fromJson(JSONObject json) {
            Entry entry = new Entry();
            entry.id = json.optString("id");
            entry.store = json.optString("store");
            entry.app = json.optString("app");
            entry.space = json.optString("namespace");
            entry.item = json.optString("item");
            entry.title = json.optString("title");
            entry.cover = json.optString("cover");
            entry.wifiOnly = json.optBoolean("wifiOnly");
            entry.state = json.optString("state", QUEUED);
            entry.applied = json.optLong("applied");
            entry.total = json.optLong("total");
            entry.downloadBytes = json.optLong("downloadBytes");
            entry.message = json.optString("message");
            entry.kind = json.optString("kind", KIND_INSTALL);
            entry.directory = json.optString("directory");
            entry.target = json.optString("target");
            entry.inPlace = json.optBoolean("inPlace");
            return entry;
        }
    }

    private StoreDownloads() {
    }

    static void addListener(Listener listener) {
        LISTENERS.add(listener);
    }

    static void removeListener(Listener listener) {
        LISTENERS.remove(listener);
    }

    static List<Entry> entries(Context context) {
        synchronized (GATE) {
            List<Entry> copies = new ArrayList<>();
            for (Entry entry : load(context)) {
                copies.add(entry.copy());
            }
            return copies;
        }
    }

    static Entry find(Context context, String store, String app) {
        synchronized (GATE) {
            for (Entry entry : load(context)) {
                if (entry.store.equals(store) && entry.app.equals(app) && !CANCELED.equals(entry.state)) {
                    return entry.copy();
                }
            }
            return null;
        }
    }

    static Entry findSteam(Context context) {
        return find(context, StoreAccounts.STEAM, CLIENT_APP);
    }

    static String state(Context context, String id) {
        synchronized (GATE) {
            Entry entry = byId(load(context), id);
            return entry == null ? null : entry.state;
        }
    }

    static Entry findById(Context context, String id) {
        synchronized (GATE) {
            Entry entry = byId(load(context), id);
            return entry == null ? null : entry.copy();
        }
    }

    // Android schedules a user-initiated transfer only while the app is visible.
    static int enqueue(Context context, List<Entry> added) {
        boolean addedToQueue = false;
        boolean schedule;
        synchronized (GATE) {
            List<Entry> entries = new ArrayList<>(load(context));
            for (Entry one : added) {
                Entry previous = null;
                for (Entry entry : entries) {
                    if (entry.store.equals(one.store) && entry.app.equals(one.app) && !CANCELED.equals(entry.state)) {
                        if (entry.finishing()) {
                            return R.string.update_finish_first;
                        }
                        previous = entry;
                    }
                }
                if (previous != null && previous.runnable()) {
                    continue;
                }
                boolean unfinished = previous != null && previous.holdsRoot();
                boolean resume = unfinished && previous.kind.equals(one.kind)
                        && (KIND_INSTALL.equals(one.kind) || previous.target.equalsIgnoreCase(one.target));
                if (unfinished && !resume && previous.inPlace && KIND_UPDATE.equals(previous.kind)) {
                    return R.string.update_finish_first;
                }
                Entry entry = one.copy();
                entry.id = resume ? previous.id : UUID.randomUUID().toString();
                if (resume && previous.inPlace) {
                    entry.inPlace = true;
                }
                entry.state = QUEUED;
                entry.message = "";
                if (previous != null) {
                    if (entry.cover.isEmpty()) {
                        entry.cover = previous.cover;
                    }
                    entries.remove(previous);
                }
                entries.add(entry);
                addedToQueue = true;
            }
            if (addedToQueue) {
                if (!save(context, entries)) {
                    return R.string.downloads_not_saved;
                }
                cache = entries;
            }
            schedule = runnerOwner == null;
        }
        if (addedToQueue) {
            queueChanged();
        }
        return schedule && !start(context) ? R.string.downloads_not_started : 0;
    }

    static void pause(Context context, String id) {
        Entry entry = transition(context, id, PAUSED);
        if (entry != null) {
            SIDE.execute(() -> stopInstall(entry));
        }
    }

    static void resume(Context context, String id) {
        boolean schedule;
        synchronized (GATE) {
            List<Entry> entries = load(context);
            Entry entry = byId(entries, id);
            if (entry == null || !(PAUSED.equals(entry.state) || FAILED.equals(entry.state))) {
                return;
            }
            entry.state = QUEUED;
            entry.message = "";
            if (!save(context, entries)) {
                return;
            }
            schedule = runnerOwner == null;
        }
        queueChanged();
        if (schedule) {
            start(context);
        }
    }

    static boolean holdsRoot(Context context, String store, String app) {
        synchronized (GATE) {
            for (Entry entry : load(context)) {
                if (entry.store.equals(store) && entry.app.equals(app) && entry.holdsRoot()) {
                    return true;
                }
            }
            return false;
        }
    }

    static void cancel(Context context, String id) {
        Entry entry = transition(context, id, CANCELED);
        if (entry == null) {
            return;
        }
        Context appContext = context.getApplicationContext();
        SIDE.execute(() -> {
            stopInstall(entry);
            StoreDownloadRunner.discardCanceled(appContext);
        });
    }

    static void clearFinished(Context context, String id) {
        boolean removed;
        synchronized (GATE) {
            List<Entry> entries = load(context);
            Entry entry = byId(entries, id);
            removed = entry != null && DONE.equals(entry.state) && entries.remove(entry) && save(context, entries);
        }
        if (removed) {
            queueChanged();
        }
    }

    static void resumePending(Context context) {
        boolean runnable = false;
        boolean canceled = false;
        synchronized (GATE) {
            if (runnerOwner != null) {
                return;
            }
            for (Entry entry : load(context)) {
                runnable |= entry.runnable() || FINISHING.equals(entry.state);
                canceled |= CANCELED.equals(entry.state);
            }
        }
        if (runnable) {
            start(context);
        } else if (canceled) {
            Context appContext = context.getApplicationContext();
            SIDE.execute(() -> StoreDownloadRunner.discardCanceled(appContext));
        }
    }

    static void startIfRunnable(Context context) {
        synchronized (GATE) {
            if (runnerOwner != null) {
                return;
            }
            boolean runnable = false;
            for (Entry entry : load(context)) {
                runnable |= entry.runnable() || FINISHING.equals(entry.state);
            }
            if (!runnable) {
                return;
            }
        }
        start(context);
    }

    private static boolean start(Context context) {
        Context app = context.getApplicationContext();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            long bytes = 0;
            boolean wifiOnly = true;
            for (Entry entry : entries(app)) {
                if (entry.runnable()) {
                    bytes += Math.max(0, entry.downloadBytes);
                    wifiOnly &= entry.wifiOnly;
                }
            }
            // A mixed queue applies Wi-Fi requirements per game.
            NetworkRequest.Builder network = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            if (wifiOnly) {
                network.addTransportType(NetworkCapabilities.TRANSPORT_WIFI);
            }
            JobInfo.Builder job = new JobInfo.Builder(JOB_ID, new ComponentName(app, StoreDownloadJob.class))
                    .setUserInitiated(true)
                    .setPersisted(true)
                    .setRequiredNetwork(network.build());
            if (bytes > 0) {
                job.setEstimatedNetworkBytes(bytes, 0).setMinimumNetworkChunkBytes(Math.min(MINIMUM_CHUNK_BYTES, bytes));
            }
            try {
                if (app.getSystemService(JobScheduler.class).schedule(job.build()) == JobScheduler.RESULT_SUCCESS) {
                    return true;
                }
            } catch (RuntimeException refused) {
                Log.w(TAG, "download job refused: " + refused.getClass().getSimpleName());
            }
        }
        try {
            return app.startForegroundService(new Intent(app, StoreDownloadService.class)) != null;
        } catch (RuntimeException refused) {
            Log.w(TAG, "download service refused: " + refused.getClass().getSimpleName());
            return false;
        }
    }

    static void stopInstall(Entry entry) {
        JSONObject request = new JSONObject(Collections.singletonMap("key", entry.key()));
        StoreAccounts.callWithoutAccount(null, "installStop", request);
    }

    static Object claimRunner() {
        synchronized (GATE) {
            if (runnerOwner != null) {
                return null;
            }
            runnerOwner = new Object();
            return runnerOwner;
        }
    }

    // Check for work and release ownership under the same lock.
    static boolean releaseRunnerIfIdle(Context context, Object owner) {
        synchronized (GATE) {
            for (Entry entry : load(context)) {
                if (entry.runnable() || CANCELED.equals(entry.state)) {
                    return false;
                }
            }
            if (runnerOwner == owner) {
                runnerOwner = null;
            }
            return true;
        }
    }

    static void releaseRunner(Object owner) {
        synchronized (GATE) {
            if (runnerOwner == owner) {
                runnerOwner = null;
            }
        }
    }

    static boolean saveFailing() {
        return saveFailing;
    }

    static void clearSaveFailure() {
        saveFailing = false;
    }

    static void forgetGame(Context context, String store, String app) {
        boolean removed;
        synchronized (GATE) {
            List<Entry> entries = load(context);
            removed = entries.removeIf(entry -> entry.store.equals(store) && entry.app.equals(app) && DONE.equals(entry.state))
                    && save(context, entries);
        }
        if (removed) {
            queueChanged();
        }
    }

    static void fillCovers(Context context, String store, Map<String, StoreGameAdapter.Game> byApp) {
        synchronized (GATE) {
            List<Entry> entries = load(context);
            boolean changed = false;
            for (Entry entry : entries) {
                if (!entry.store.equals(store) || !entry.cover.isEmpty()) {
                    continue;
                }
                StoreGameAdapter.Game game = byApp.get(entry.app);
                if (game != null && !game.cover.isEmpty()) {
                    entry.cover = game.cover;
                    changed = true;
                }
            }
            if (!changed || !save(context, entries)) {
                return;
            }
        }
        queueChanged();
    }

    static Entry next(Context context, boolean online, boolean wifi, Predicate<String> ready) {
        synchronized (GATE) {
            if (!online) {
                return null;
            }
            for (Entry entry : load(context)) {
                if (entry.runnable() && (wifi || !entry.wifiOnly) && ready.test(entry.id)) {
                    return entry.copy();
                }
            }
            return null;
        }
    }

    static Entry nextCanceled(Context context) {
        synchronized (GATE) {
            for (Entry entry : load(context)) {
                if (CANCELED.equals(entry.state)) {
                    return entry.copy();
                }
            }
            return null;
        }
    }

    static boolean advance(Context context, Entry runner, String state, String message) {
        synchronized (GATE) {
            List<Entry> entries = load(context);
            Entry entry = byId(entries, runner.id);
            if (entry == null || DONE.equals(entry.state) || !entry.operation().equals(runner.operation())
                    || !entry.directory.equals(runner.directory)) {
                return false;
            }
            boolean samePhase = entry.state.equals(runner.state);
            boolean published = FINISHING.equals(state) || DONE.equals(state);
            boolean recovering = samePhase && (STAGED.equals(state) || FINISHING.equals(entry.state) && QUEUED.equals(state));
            boolean switching = samePhase && STAGED.equals(entry.state) && QUEUED.equals(state);
            boolean failed = FINISHING.equals(entry.state) && FAILED.equals(state);
            if (!entry.runnable() && !published && !recovering && !switching && !failed) {
                return false;
            }
            if (switching) {
                entry.inPlace = runner.inPlace;
            }
            entry.state = state;
            entry.message = message;
            entry.applied = runner.applied;
            entry.total = runner.total;
            if (DONE.equals(state)) {
                trimFinished(entries);
            }
            if (!save(context, entries)) {
                return false;
            }
        }
        queueChanged();
        return true;
    }

    static void progress(Entry runner) {
        Entry shown;
        synchronized (GATE) {
            Entry entry = cache == null ? null : byId(cache, runner.id);
            long now = android.os.SystemClock.elapsedRealtime();
            boolean unchanged = entry != null && entry.applied == runner.applied && entry.downloaded == runner.downloaded
                    && entry.total == runner.total;
            if (entry == null || unchanged && now - progressShown < PROGRESS_REPEAT_MS) {
                return;
            }
            progressShown = now;
            entry.applied = runner.applied;
            entry.total = runner.total;
            entry.downloaded = runner.downloaded;
            shown = entry.copy();
        }
        for (Listener listener : LISTENERS) {
            listener.progress(shown);
        }
    }

    static void remove(Context context, String id) {
        boolean removed;
        synchronized (GATE) {
            List<Entry> entries = load(context);
            Entry entry = byId(entries, id);
            removed = entry != null && entries.remove(entry) && save(context, entries);
        }
        if (removed) {
            queueChanged();
        }
    }

    private static Entry transition(Context context, String id, String state) {
        Entry changed;
        synchronized (GATE) {
            List<Entry> entries = load(context);
            Entry entry = byId(entries, id);
            boolean allowed = entry != null && !DONE.equals(entry.state) && !FINISHING.equals(entry.state)
                    && !CANCELED.equals(entry.state) && (CANCELED.equals(state) || entry.runnable());
            if (!allowed) {
                return null;
            }
            entry.state = state;
            entry.message = "";
            if (!save(context, entries)) {
                return null;
            }
            changed = entry.copy();
        }
        queueChanged();
        return changed;
    }

    // Called with GATE held.
    private static Entry byId(List<Entry> entries, String id) {
        for (Entry entry : entries) {
            if (entry.id.equals(id)) {
                return entry;
            }
        }
        return null;
    }

    private static void trimFinished(List<Entry> entries) {
        int finished = 0;
        for (int i = entries.size() - 1; i >= 0; i--) {
            if (DONE.equals(entries.get(i).state) && ++finished > MAX_FINISHED) {
                entries.remove(i);
            }
        }
    }

    private static void queueChanged() {
        for (Listener listener : LISTENERS) {
            listener.queueChanged();
        }
    }

    private static AtomicFile file(Context context) {
        return new AtomicFile(new File(new File(context.getNoBackupFilesDir(), "stores"), "downloads.json"));
    }

    // Called with GATE held.
    private static List<Entry> load(Context context) {
        if (cache != null) {
            return cache;
        }
        List<Entry> entries = new ArrayList<>();
        try {
            JSONArray array = new JSONArray(new String(file(context).readFully(), StandardCharsets.UTF_8));
            for (int i = 0; i < array.length(); i++) {
                JSONObject json = array.optJSONObject(i);
                if (json != null && !json.optString("store").isEmpty() && !json.optString("app").isEmpty()) {
                    Entry entry = Entry.fromJson(json);
                    if (entry.id.isEmpty()) {
                        entry.id = UUID.randomUUID().toString();
                    }
                    entries.add(entry);
                }
            }
        } catch (FileNotFoundException none) {
            // No queue file on first use.
        } catch (IOException | JSONException damaged) {
            Log.w(TAG, "download queue unreadable: " + damaged.getClass().getSimpleName());
        }
        cache = entries;
        return entries;
    }

    // Requires GATE.
    private static boolean save(Context context, List<Entry> entries) {
        AtomicFile file = file(context);
        File folder = file.getBaseFile().getParentFile();
        FileOutputStream out = null;
        try {
            if (!folder.isDirectory() && !folder.mkdirs()) {
                throw new IOException("Could not create " + folder);
            }
            JSONArray array = new JSONArray();
            for (Entry entry : entries) {
                array.put(entry.toJson());
            }
            out = file.startWrite();
            out.write(array.toString().getBytes(StandardCharsets.UTF_8));
            file.finishWrite(out);
            saveFailing = false;
            return true;
        } catch (IOException | JSONException failure) {
            if (out != null) {
                file.failWrite(out);
            }
            cache = null;
            saveFailing = true;
            Log.e(TAG, "download queue not saved: " + failure.getClass().getSimpleName());
            return false;
        }
    }

    static Notification.Builder progressBuilder(Context context) {
        channel(context);
        return new Notification.Builder(context, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setCategory(Notification.CATEGORY_PROGRESS)
                .setContentIntent(openLauncher(context))
                .setContentTitle(context.getString(R.string.download_starting));
    }

    static PendingIntent pauseIntent(Context context, Entry entry) {
        Intent pause = new Intent(context, StoreDownloadReceiver.class).putExtra(EXTRA_ID, entry.id);
        return PendingIntent.getBroadcast(context, entry.id.hashCode(), pause,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    static void notifyReady(Context context, Entry entry) {
        channel(context);
        Notification ready = new Notification.Builder(context, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentTitle(context.getString(R.string.download_ready, entry.title))
                .setAutoCancel(true)
                .setContentIntent(openLauncher(context))
                .build();
        notify(context, resultId(entry), ready);
    }

    static void notifyFailed(Context context, Entry entry) {
        channel(context);
        Notification failed = new Notification.Builder(context, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_notify_error)
                .setContentTitle(context.getString(R.string.download_failed, entry.title))
                .setContentText(entry.message)
                .setAutoCancel(true)
                .setContentIntent(openLauncher(context))
                .build();
        notify(context, resultId(entry), failed);
    }

    static void notify(Context context, int id, Notification notification) {
        try {
            context.getSystemService(NotificationManager.class).notify(id, notification);
        } catch (SecurityException hidden) {
            Log.w(TAG, "notification not shown: permission missing");
        }
    }

    private static int resultId(Entry entry) {
        return NOTIFICATION_PROGRESS + 1 + (entry.id.hashCode() & 0xFFFF);
    }

    private static PendingIntent openLauncher(Context context) {
        Intent open = context.getPackageManager().getLaunchIntentForPackage(context.getPackageName());
        if (open == null) {
            open = new Intent(context, MainActivity.class);
        }
        open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
        return PendingIntent.getActivity(context, 0, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private static void channel(Context context) {
        if (channelReady) {
            return;
        }
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager.getNotificationChannel(CHANNEL) == null) {
            manager.createNotificationChannel(new NotificationChannel(CHANNEL, context.getString(R.string.download_channel),
                    NotificationManager.IMPORTANCE_LOW));
        }
        channelReady = true;
    }
}
