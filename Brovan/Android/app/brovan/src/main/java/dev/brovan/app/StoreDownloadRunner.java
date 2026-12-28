package dev.brovan.app;

import android.app.Notification;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.SystemClock;
import android.text.format.Formatter;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

final class StoreDownloadRunner {

    interface Host {
        boolean stopping();

        void transferring();

        void waiting();
    }

    private static final String TAG = "BrovanDownloads";
    private static final long POLL_MS = 500;
    private static final long CLAIM_WAIT_MS = 30_000;
    private static final long IDLE_WAIT_MS = 60_000;
    private static final long CLEANUP_RETRY_MS = 60_000;
    private static final int CLEANUP_ATTEMPTS = 5;
    private static final long ADMISSION_RETRY_MS = 30_000;
    private static final int STOP_RESEND_POLLS = 10;
    private static final long FIRST_RETRY_MS = 15_000;
    private static final long LAST_RETRY_MS = 10 * 60_000;
    private static final int STATUS_FAILURES = 20;

    private final Context context;
    private final Host host;
    private final StoreAccounts accounts;
    private final Library library;
    private final Map<String, Long> retryAt = new HashMap<>();
    private final Map<String, Integer> failures = new HashMap<>();
    private final Map<String, Integer> cleanupFailures = new HashMap<>();
    private String claimId;
    private String claimToken;
    private long cleanupAt;
    private volatile DefaultNetwork activeNetwork;

    StoreDownloadRunner(Context context, Host host) {
        this.context = context.getApplicationContext();
        this.host = host;
        this.accounts = new StoreAccounts(this.context);
        this.library = new Library(this.context);
    }

    static void discardCanceled(Context context) {
        Object owner = StoreDownloads.claimRunner();
        if (owner == null) {
            return;
        }
        try {
            new StoreDownloadRunner(context, new Host() {
                @Override
                public boolean stopping() {
                    return false;
                }

                @Override
                public void transferring() {
                }

                @Override
                public void waiting() {
                }
            }).discardAll();
        } finally {
            StoreDownloads.releaseRunner(owner);
        }
        StoreDownloads.startIfRunnable(context);
    }

    void wake() {
        DefaultNetwork network = activeNetwork;
        if (network != null) {
            network.queueChanged();
        }
    }

    // Return false when the host must retry the queue.
    boolean run() {
        long giveUp = SystemClock.elapsedRealtime() + CLAIM_WAIT_MS;
        Object owner;
        while ((owner = StoreDownloads.claimRunner()) == null) {
            if (host.stopping() || SystemClock.elapsedRealtime() > giveUp) {
                return false;
            }
            sleep(POLL_MS);
        }
        StoreDownloads.clearSaveFailure();
        StoreUpdates.onLocal(() -> StoreUpdates.recover(context, library));
        DefaultNetwork network = new DefaultNetwork();
        activeNetwork = network;
        StoreDownloads.addListener(network);
        try {
            while (!host.stopping() && !StoreDownloads.saveFailing()) {
                long seen = network.changes();
                long now = SystemClock.elapsedRealtime();
                if (now >= cleanupAt && !discardAll()) {
                    cleanupAt = now + CLEANUP_RETRY_MS;
                }
                StoreDownloads.Entry entry = StoreDownloads.next(context, network.online(), network.wifi(),
                        id -> retryAt.getOrDefault(id, 0L) <= now);
                if (entry != null) {
                    install(entry, network);
                    continue;
                }
                if (StoreDownloads.releaseRunnerIfIdle(context, owner)) {
                    return true;
                }
                host.waiting();
                network.awaitChange(seen, nextWait(now));
            }
            return false;
        } finally {
            activeNetwork = null;
            StoreDownloads.removeListener(network);
            network.close();
            StoreDownloads.releaseRunner(owner);
        }
    }

    private long nextWait(long now) {
        long wait = IDLE_WAIT_MS;
        for (long at : retryAt.values()) {
            if (at > now) {
                wait = Math.min(wait, at - now);
            }
        }
        if (cleanupAt > now) {
            wait = Math.min(wait, cleanupAt - now);
        }
        return Math.max(POLL_MS, wait);
    }

    private boolean discardAll() {
        for (StoreDownloads.Entry canceled = StoreDownloads.nextCanceled(context); canceled != null;
             canceled = StoreDownloads.nextCanceled(context)) {
            if (!discard(canceled)) {
                return false;
            }
        }
        return true;
    }

    private void install(StoreDownloads.Entry entry, DefaultNetwork network) {
        if (!waitUntilIdle()) {
            return;
        }
        File root;
        try {
            File folder = entry.root(library);
            root = folder;
            if (entry.isClient() && StoreUpdates.onLocal(() -> StoreUpdates.placeClient(context, entry, folder))) {
                return;
            }
            if (Library.filesChanging(root) || entry.changesInPlace() && !admit(entry)) {
                retryAt.put(entry.id, SystemClock.elapsedRealtime() + ADMISSION_RETRY_MS);
                StoreDownloads.advance(context, entry, StoreDownloads.QUEUED, context.getString(R.string.download_close_game));
                return;
            }
        } catch (IOException unreadable) {
            settle(entry, "failed", context.getString(R.string.download_no_launch));
            return;
        }
        try {
            download(entry, network, root);
        } finally {
            release(entry, root);
        }
    }

    private void download(StoreDownloads.Entry entry, DefaultNetwork network, File root) {
        if (!StoreDownloads.advance(context, entry, StoreDownloads.RUNNING, "")) {
            return;
        }
        JSONObject reply;
        try {
            JSONObject request = new JSONObject();
            request.put("game", entry.game());
            request.put("request", entry.id);
            request.put("root", root.getAbsolutePath());
            request.put("kind", entry.kind);
            request.put("target", entry.target);
            request.put("allowInPlace", entry.changesInPlace());
            reply = accounts.callNow(entry.store, "install", request);
        } catch (JSONException impossible) {
            return;
        }
        if (reply.optBoolean("changed")) {
            entry.message = context.getString(R.string.update_changed, StoreAccounts.label(context, entry.store));
            StoreDownloads.advance(context, entry, StoreDownloads.FAILED, entry.message);
            return;
        }
        if (!reply.optBoolean("ok")) {
            settle(entry, reply.optString("error"), reply.optString("message"));
            return;
        }
        watch(entry, reply.optString("key"), root, network);
    }

    private boolean admit(StoreDownloads.Entry entry) throws IOException {
        Program program = library.findStoreGame(entry.store, entry.app);
        String token = program == null ? null
                : library.beginMutation(program.id(), Library.STATE_REPAIRING, entry.operation());
        if (token == null) {
            return false;
        }
        claimId = program.id();
        claimToken = token;
        return true;
    }

    private void release(StoreDownloads.Entry entry, File root) {
        if (claimToken == null) {
            return;
        }
        JSONObject folder = StoreUpdates.folderState(context, entry.store, root);
        String shown = folder == null || folder.optBoolean("busy") ? "unknown" : folder.optString("state");
        if ("published".equals(shown) && entry.operation().equals(folder.optString("operation"))) {
            finish(entry, root, Library.StoreBuild.from(folder));
            return;
        }
        String leave = "switching".equals(shown) ? Library.STATE_SWITCHING
                : "unpublished".equals(shown) || "unknown".equals(shown) ? Library.STATE_NEEDS_REPAIR : "";
        releaseClaim(leave);
    }

    private void releaseClaim(String leave) {
        if (claimToken == null) {
            return;
        }
        try {
            library.endMutation(claimId, claimToken, leave);
        } catch (IOException unreadable) {
            Log.e(TAG, "repair state not cleared: " + unreadable.getClass().getSimpleName());
        } finally {
            claimId = null;
            claimToken = null;
        }
    }

    private void watch(StoreDownloads.Entry entry, String key, File root, DefaultNetwork network) {
        Notification.Builder notification = StoreDownloads.progressBuilder(context)
                .setContentTitle(context.getString(R.string.download_title, entry.title))
                .addAction(new Notification.Action.Builder(null, context.getString(R.string.download_pause),
                        StoreDownloads.pauseIntent(context, entry)).build());
        int shownPermille = -2;
        int pollsSinceStop = -1;
        int statusFailures = 0;
        while (true) {
            JSONObject status = StoreAccounts.callWithoutAccount(null, "installStatus", null);
            if (!status.optBoolean("ok")) {
                if (++statusFailures >= STATUS_FAILURES) {
                    StoreDownloads.stopInstall(entry);
                    waitUntilIdle();
                    StoreDownloads.advance(context, entry, StoreDownloads.QUEUED, "");
                    return;
                }
                sleep(POLL_MS);
                continue;
            }
            statusFailures = 0;
            if (!key.equals(status.optString("key"))) {
                StoreDownloads.advance(context, entry, StoreDownloads.QUEUED, "");
                return;
            }
            entry.applied = status.optLong("applied");
            entry.total = status.optLong("total");
            entry.downloaded = status.optLong("downloaded");
            switch (status.optString("state")) {
                case "running": {
                    boolean wanted = StoreDownloads.RUNNING.equals(StoreDownloads.state(context, entry.id));
                    if (host.stopping() || !wanted || !network.allows(entry)) {
                        if (pollsSinceStop < 0 || pollsSinceStop >= STOP_RESEND_POLLS) {
                            StoreDownloads.stopInstall(entry);
                            pollsSinceStop = 0;
                        }
                        pollsSinceStop++;
                    }
                    host.transferring();
                    StoreDownloads.progress(entry);
                    int permille = entry.total <= 0 ? -1 : entry.permille();
                    if (permille != shownPermille) {
                        shownPermille = permille;
                        showProgress(notification, entry, permille);
                    }
                    break;
                }
                case "done":
                    retryAt.remove(entry.id);
                    failures.remove(entry.id);
                    finish(entry, root, Library.StoreBuild.from(status));
                    return;
                case "staged":
                    releaseClaim("");
                    retryAt.remove(entry.id);
                    failures.remove(entry.id);
                    if (StoreDownloads.advance(context, entry, StoreDownloads.STAGED, "")) {
                        entry.state = StoreDownloads.STAGED;
                        StoreUpdates.finishThen(context, entry, () -> { });
                    }
                    return;
                case "stopped":
                    StoreDownloads.advance(context, entry, StoreDownloads.QUEUED, network.allows(entry)
                            ? "" : context.getString(R.string.download_waiting_network));
                    return;
                default:
                    settle(entry, status.optString("error"), status.optString("message"));
                    return;
            }
            sleep(POLL_MS);
        }
    }

    private void showProgress(Notification.Builder notification, StoreDownloads.Entry entry, int permille) {
        if (permille < 0) {
            notification.setProgress(0, 0, true);
        } else {
            notification.setProgress(1000, permille, false)
                    .setContentText(context.getString(R.string.download_progress,
                            Formatter.formatShortFileSize(context, entry.applied),
                            Formatter.formatShortFileSize(context, entry.total)));
        }
        StoreDownloads.notify(context, StoreDownloads.NOTIFICATION_PROGRESS, notification.build());
    }

    // Publication wins over a pause or cancel between status polls.
    private void finish(StoreDownloads.Entry entry, File root, Library.StoreBuild build) {
        String leave = Library.STATE_NEEDS_REPAIR;
        try {
            StoreUpdates.commitPublished(context, library, entry, root, build);
            leave = "";
        } catch (IOException failure) {
            Log.e(TAG, "installed game not added: " + failure.getClass().getSimpleName());
            retryAt.put(entry.id, SystemClock.elapsedRealtime() + FIRST_RETRY_MS);
        } finally {
            releaseClaim(leave);
        }
    }

    private void settle(StoreDownloads.Entry entry, String error, String message) {
        if ("network".equals(error)) {
            int count = failures.merge(entry.id, 1, Integer::sum);
            long delay = Math.min(LAST_RETRY_MS, FIRST_RETRY_MS << Math.min(count - 1, 6));
            retryAt.put(entry.id, SystemClock.elapsedRealtime() + delay);
            StoreDownloads.advance(context, entry, StoreDownloads.QUEUED, context.getString(R.string.download_waiting_network));
            return;
        }
        entry.message = "signedOut".equals(error)
                ? context.getString(R.string.download_signed_out, StoreAccounts.label(context, entry.store))
                : message == null || message.isEmpty() ? context.getString(R.string.download_failed_unknown) : message;
        if (StoreDownloads.advance(context, entry, StoreDownloads.FAILED, entry.message)) {
            StoreDownloads.notifyFailed(context, entry);
        }
    }

    private boolean discard(StoreDownloads.Entry entry) {
        if (!waitUntilIdle()) {
            return false;
        }
        return StoreUpdates.onLocal(() -> discardStopped(entry));
    }

    private boolean discardStopped(StoreDownloads.Entry entry) {
        if (!StoreDownloads.CANCELED.equals(StoreDownloads.state(context, entry.id))) {
            return true;
        }
        File directory;
        try {
            directory = entry.root(library);
            if (Library.filesChanging(directory)) {
                return false;
            }
            JSONObject folder = StoreUpdates.folderState(context, entry.store, directory);
            if (folder == null || folder.optBoolean("busy")) {
                return false;
            }
            if (!entry.isClient() && "published".equals(folder.optString("state")) && entry.operation().equals(folder.optString("operation"))) {
                StoreUpdates.commitPublished(context, library, entry, directory, Library.StoreBuild.from(folder));
                return !StoreDownloads.saveFailing();
            }
        } catch (IOException unreadable) {
            Log.w(TAG, "download not canceled: " + unreadable.getClass().getSimpleName());
            return false;
        }
        if (!StoreDownloads.KIND_INSTALL.equals(entry.kind)) {
            return cancelChange(entry);
        }
        try {
            Program installed = library.findStoreGame(entry.store, entry.app);
            if (installed == null || !installed.directory().getCanonicalFile().equals(directory.getCanonicalFile())) {
                if (entry.isClient()) {
                    StoreUpdates.discardClient(context, entry, directory);
                }
                Library.delete(directory);
                if (directory.exists()) {
                    throw new IOException("files left behind");
                }
            }
        } catch (IOException failure) {
            Log.w(TAG, "partial download not removed: " + failure.getClass().getSimpleName());
            if (cleanupFailures.merge(entry.id, 1, Integer::sum) < CLEANUP_ATTEMPTS) {
                return false;
            }
            Log.e(TAG, "partial download left in " + directory.getName());
        }
        cleanupFailures.remove(entry.id);
        StoreDownloads.remove(context, entry.id);
        return !StoreDownloads.saveFailing();
    }

    private boolean cancelChange(StoreDownloads.Entry entry) {
        try {
            Program installed = library.findStoreGame(entry.store, entry.app);
            if (installed != null) {
                JSONObject request = new JSONObject();
                request.put("root", installed.directory().getAbsolutePath());
                request.put("operation", entry.operation());
                JSONObject reply = StoreAccounts.callWithoutAccount(entry.store, "installCancel", request);
                if (!reply.optBoolean("ok")) {
                    Log.w(TAG, "update not canceled: " + reply.optString("message"));
                    return false;
                }
                String result = reply.optString("result");
                if ("switching".equals(result)) {
                    if (!StoreDownloads.advance(context, entry, StoreDownloads.STAGED, "")) {
                        return false;
                    }
                    StoreUpdates.wake(context);
                    return true;
                }
                if ("repair".equals(result)) {
                    library.markNeedsRepair(installed.id(), entry.operation());
                }
            }
        } catch (JSONException | IOException failure) {
            Log.w(TAG, "update not canceled: " + failure.getClass().getSimpleName());
            return false;
        }
        StoreDownloads.remove(context, entry.id);
        return !StoreDownloads.saveFailing();
    }

    private boolean waitUntilIdle() {
        int unknown = 0;
        while (!host.stopping()) {
            JSONObject status = StoreAccounts.callWithoutAccount(null, "installStatus", null);
            if (status.optBoolean("ok")) {
                if (!"running".equals(status.optString("state"))) {
                    return true;
                }
            } else if (++unknown >= STATUS_FAILURES) {
                return false;
            }
            sleep(POLL_MS);
        }
        return false;
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private final class DefaultNetwork extends ConnectivityManager.NetworkCallback
            implements StoreDownloads.Listener, AutoCloseable {
        private final ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
        private boolean online;
        private boolean wifi;
        private long changes;

        DefaultNetwork() {
            connectivity.registerDefaultNetworkCallback(this);
        }

        synchronized boolean online() {
            return online;
        }

        synchronized boolean wifi() {
            return online && wifi;
        }

        synchronized boolean allows(StoreDownloads.Entry entry) {
            return online && (wifi || !entry.wifiOnly);
        }

        synchronized long changes() {
            return changes;
        }

        // Count changes that arrive before the wait starts.
        synchronized void awaitChange(long seen, long millis) {
            long until = SystemClock.elapsedRealtime() + millis;
            try {
                for (long left = millis; changes == seen && left > 0; left = until - SystemClock.elapsedRealtime()) {
                    wait(left);
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        }

        @Override
        public synchronized void onCapabilitiesChanged(Network network, NetworkCapabilities capabilities) {
            online = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            wifi = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
            changes++;
            notifyAll();
        }

        @Override
        public synchronized void onLost(Network network) {
            online = false;
            wifi = false;
            changes++;
            notifyAll();
        }

        @Override
        public synchronized void queueChanged() {
            changes++;
            notifyAll();
        }

        @Override
        public void progress(StoreDownloads.Entry entry) {
        }

        @Override
        public void close() {
            connectivity.unregisterNetworkCallback(this);
        }
    }
}
