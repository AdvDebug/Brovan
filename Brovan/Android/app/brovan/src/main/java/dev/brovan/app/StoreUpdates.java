package dev.brovan.app;

import android.app.Activity;
import android.content.Context;
import android.util.Log;
import android.view.Choreographer;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

final class StoreUpdates {

    private static final String TAG = "BrovanUpdates";
    private static final long CHECK_EVERY_MS = 6 * 60 * 60 * 1000L;
    private static final int FOLDER_TRIES = 10;
    private static final long FOLDER_WAIT_MS = 200;
    private static final long CHECK_PAGE_MS = 10 * 60 * 1000L;
    private static final ExecutorService LOCAL = Executors.newSingleThreadExecutor(task -> new Thread(task, "store-local"));
    private static final ExecutorService CHECKS = Executors.newSingleThreadExecutor(task -> new Thread(task, "store-check"));
    private static boolean recovered;
    private static final Map<String, List<Runnable>> CHECKING = new HashMap<>();

    private StoreUpdates() {
    }

    static int refusalText(String state) {
        switch (state) {
            case Library.STATE_SWITCHING:
                return R.string.play_refused_switching;
            case Library.STATE_REPAIRING:
                return R.string.play_refused_repairing;
            case Library.STATE_NEEDS_REPAIR:
                return R.string.play_refused_needs_repair;
            case Library.STATE_FILES:
                return R.string.store_folder_busy;
            default:
                return R.string.play_refused_expired;
        }
    }

    static void wake(Context context) {
        Context app = context.getApplicationContext();
        LOCAL.execute(() -> {
            Library library = new Library(app);
            recover(app, library);
            for (StoreDownloads.Entry entry : StoreDownloads.entries(app)) {
                if (StoreDownloads.STAGED.equals(entry.state)) {
                    finishStaged(app, library, entry);
                }
            }
        });
    }

    // Another reader can hold the folder for a moment.
    static void learnSteamNeedThen(Context context, Program program, Runnable then) {
        Context app = context.getApplicationContext();
        LOCAL.execute(() -> {
            try {
                Library library = new Library(app);
                for (int tries = 0; tries < FOLDER_TRIES && !library.find(program.id()).steamNeedKnown(); tries++) {
                    JSONObject folder = folderState(app, program.store(), program.directory());
                    if (folder != null && !folder.optBoolean("busy")) {
                        if ("published".equals(folder.optString("state")) && folder.has("mayNeedSteam")) {
                            library.commitStoreGame(program.directory(), Library.StoreBuild.from(folder), program.name(),
                                    program.store(), program.storeApp(), program.storeNamespace(), program.storeItem());
                        }
                        break;
                    }
                    Thread.sleep(FOLDER_WAIT_MS);
                }
            } catch (IOException unreadable) {
                Log.w(TAG, "steam need unknown: " + unreadable.getMessage());
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            }
            then.run();
        });
    }

    static void finishThen(Context context, StoreDownloads.Entry entry, Runnable then) {
        Context app = context.getApplicationContext();
        LOCAL.execute(() -> {
            finishStaged(app, new Library(app), entry);
            then.run();
        });
    }

    // Only the download worker waits on LOCAL.
    static boolean onLocal(Callable<Boolean> task) {
        try {
            return LOCAL.submit(task).get();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException failure) {
            Log.e(TAG, "folder operation failed", failure.getCause());
        }
        return false;
    }

    private static void finishStaged(Context context, Library library, StoreDownloads.Entry expected) {
        StoreDownloads.Entry entry = StoreDownloads.findById(context, expected.id);
        if (entry == null || !StoreDownloads.STAGED.equals(entry.state)
                || !entry.operation().equals(expected.operation()) || !entry.directory.equals(expected.directory)) {
            return;
        }
        Program program;
        String token;
        try {
            program = library.findStoreGame(entry.store, entry.app);
            if (program == null || !program.directory().getName().equals(entry.directory)) {
                return;
            }
            JSONObject folder = folderState(context, program.store(), program.directory());
            if (folder == null || folder.optBoolean("busy")) {
                return;
            }
            if ("published".equals(folder.optString("state")) && entry.operation().equals(folder.optString("operation"))) {
                commitPublished(context, library, entry, program.directory(), Library.StoreBuild.from(folder));
                return;
            }
            if (!StoreDownloads.STAGED.equals(StoreDownloads.state(context, entry.id))) {
                return;
            }
            token = library.beginMutation(program.id(), Library.STATE_SWITCHING, entry.operation());
            if (token == null) {
                return;
            }
        } catch (IOException unreadable) {
            Log.w(TAG, "update not finished: " + unreadable.getClass().getSimpleName());
            return;
        }

        String leave = Library.STATE_SWITCHING;
        boolean download = false;
        try {
            JSONObject request = new JSONObject();
            request.put("root", program.directory().getAbsolutePath());
            request.put("operation", entry.operation());
            JSONObject reply = StoreAccounts.callWithoutAccount(entry.store, "installSwitch", request);
            if (reply.optBoolean("ok") && "published".equals(reply.optString("result"))) {
                leave = Library.STATE_NEEDS_REPAIR;
                commitPublished(context, library, entry, program.directory(), Library.StoreBuild.from(reply));
                leave = "";
            } else {
                JSONObject folder = folderState(context, program.store(), program.directory());
                String state = folder == null || folder.optBoolean("busy") ? "unknown" : folder.optString("state");
                if (!"switching".equals(state) && !"unknown".equals(state) && !state.isEmpty()) {
                    leave = "";
                }
                download = ("downloading".equals(state) || "switching".equals(state) && reply.optBoolean("ok"))
                        && entry.operation().equals(folder.optString("operation"));
                entry.inPlace = "switching".equals(state);
                if (!download) {
                    StoreDownloads.advance(context, entry, StoreDownloads.STAGED, reply.optString("message"));
                }
            }
        } catch (JSONException | IOException failure) {
            Log.w(TAG, "update not finished: " + failure.getClass().getSimpleName());
        } finally {
            try {
                library.endMutation(program.id(), token, leave);
            } catch (IOException unreadable) {
                Log.e(TAG, "update state not cleared: " + unreadable.getClass().getSimpleName());
            }
        }
        if (download && StoreDownloads.advance(context, entry, StoreDownloads.QUEUED, "")) {
            StoreDownloads.startIfRunnable(context);
        }
    }

    static void commitPublished(Context context, Library library, StoreDownloads.Entry entry, File root,
                                Library.StoreBuild build) throws IOException {
        StoreDownloads.advance(context, entry, StoreDownloads.FINISHING, "");
        if (entry.isClient()) {
            if (!onLocal(() -> placeClient(context, entry, root))) {
                entry.state = StoreDownloads.FINISHING;
                if (StoreDownloads.FINISHING.equals(StoreDownloads.state(context, entry.id))) {
                    StoreDownloads.advance(context, entry, StoreDownloads.QUEUED, "");
                }
                throw new IOException("Steam is not in its place");
            }
            return;
        }
        try {
            Program program = library.commitStoreGame(root, build, entry.title, entry.store, entry.app, entry.space, entry.item);
            library.clearState(program.id(), entry.operation());
        } catch (IOException failure) {
            entry.message = context.getString(R.string.download_no_launch);
            if (StoreDownloads.advance(context, entry, StoreDownloads.FAILED, entry.message)) {
                StoreDownloads.notifyFailed(context, entry);
            }
            Program installed = library.findStoreGame(entry.store, entry.app);
            if (installed != null) {
                library.markNeedsRepair(installed.id(), entry.operation());
            }
            throw failure;
        }
        if (StoreDownloads.advance(context, entry, StoreDownloads.DONE, "")) {
            StoreDownloads.notifyReady(context, entry);
        }
    }

    private static JSONObject callClient(Context context, StoreDownloads.Entry entry, File root, String operation) throws IOException {
        JSONObject request = new JSONObject();
        try {
            request.put("root", root.getAbsolutePath());
            request.put("client", ClientSession.clientFolder(context).getAbsolutePath());
            request.put("dir", new StoreAccounts(context).directory().getAbsolutePath());
        } catch (JSONException impossible) {
            throw new IOException(impossible);
        }
        return StoreAccounts.callWithoutAccount(entry.store, operation, request);
    }

    static void discardClient(Context context, StoreDownloads.Entry entry, File root) throws IOException {
        JSONObject reply = callClient(context, entry, root, "clientDiscard");
        if (!reply.optBoolean("ok")) {
            throw new IOException(reply.optString("message"));
        }
    }

    // On the thread of onLocal only.
    static boolean placeClient(Context context, StoreDownloads.Entry entry, File root) throws IOException {
        JSONObject reply = callClient(context, entry, root, "clientPlace");
        if (reply.optBoolean("installed")) {
            StoreDownloads.remove(context, entry.id);
            return true;
        }
        if (!reply.optBoolean("ok")) {
            entry.message = reply.optString("message");
            if (StoreDownloads.advance(context, entry, StoreDownloads.FAILED, entry.message)) {
                StoreDownloads.notifyFailed(context, entry);
            }
        }
        return false;
    }

    private static boolean recoverQueue(Context context, Library library) {
        boolean complete = true;
        for (StoreDownloads.Entry entry : StoreDownloads.entries(context)) {
            if (StoreDownloads.DONE.equals(entry.state)) {
                continue;
            }
            try {
                File root = entry.root(library);
                if (Library.filesChanging(root)) {
                    complete = false;
                    continue;
                }
                if (entry.isClient()) {
                    if (!StoreDownloads.CANCELED.equals(entry.state) && !placeClient(context, entry, root)
                            && StoreDownloads.FINISHING.equals(StoreDownloads.state(context, entry.id))) {
                        StoreDownloads.advance(context, entry, StoreDownloads.QUEUED, "");
                    }
                    continue;
                }
                JSONObject folder = folderState(context, entry.store, root);
                if (folder == null || folder.optBoolean("busy")) {
                    complete = false;
                    continue;
                }
                String state = folder.optString("state");
                boolean matches = entry.operation().equals(folder.optString("operation"));
                if (matches && "published".equals(state)) {
                    commitPublished(context, library, entry, root, Library.StoreBuild.from(folder));
                } else if (StoreDownloads.CANCELED.equals(entry.state)) {
                    continue;
                } else if (matches && "staged".equals(state) && !StoreDownloads.STAGED.equals(entry.state)) {
                    StoreDownloads.advance(context, entry, StoreDownloads.STAGED, "");
                } else if (StoreDownloads.FINISHING.equals(entry.state)) {
                    Program installed = library.findStoreGame(entry.store, entry.app);
                    boolean recorded = installed != null && entry.operation().equals(installed.storeOperation());
                    StoreDownloads.advance(context, entry, recorded ? StoreDownloads.DONE : StoreDownloads.QUEUED, "");
                }
            } catch (IOException unreadable) {
                complete = false;
                Log.w(TAG, "download recovery skipped: " + unreadable.getClass().getSimpleName());
            }
        }
        return complete && !StoreDownloads.saveFailing();
    }

    static boolean recover(Context context, Library library) {
        if (recovered) {
            return true;
        }
        boolean complete = recoverQueue(context, library);
        try {
            for (Program program : library.list()) {
                if (program.store().isEmpty()) {
                    continue;
                }
                JSONObject folder = folderState(context, program.store(), program.directory());
                if (folder == null || folder.optBoolean("busy")) {
                    complete = false;
                    continue;
                }
                String shown = folder.optString("state");
                boolean unmarked = StoreAccounts.STEAM.equals(program.store()) && !program.steamNeedKnown() && folder.has("mayNeedSteam");
                if ("published".equals(shown) && !folder.optBoolean("legacy")
                        && (unmarked || !folder.optString("operation").equals(program.storeOperation()))) {
                    library.commitStoreGame(program.directory(), Library.StoreBuild.from(folder), program.name(),
                            program.store(), program.storeApp(), program.storeNamespace(), program.storeItem());
                }
                String state = program.storeState();
                if (!Library.abandoned(state)) {
                    continue;
                }
                switch (shown) {
                    case "switching":
                        break;
                    case "unpublished":
                        library.settleAbandoned(program.id(), state, Library.STATE_NEEDS_REPAIR);
                        break;
                    default:
                        library.settleAbandoned(program.id(), state, "");
                        break;
                }
            }
        } catch (IOException unreadable) {
            Log.w(TAG, "store recovery skipped: " + unreadable.getClass().getSimpleName());
            return false;
        }
        recovered = complete;
        return complete;
    }

    static JSONObject folderState(Context context, String store, File root) {
        try {
            JSONObject request = new JSONObject();
            request.put("root", root.getAbsolutePath());
            request.put("dir", new StoreAccounts(context).directory().getAbsolutePath());
            JSONObject reply = StoreAccounts.callWithoutAccount(store, "folderState", request);
            return reply.optBoolean("ok") ? reply : null;
        } catch (JSONException impossible) {
            return null;
        }
    }

    static Runnable redrawOnChange(Activity screen, Runnable redraw) {
        Choreographer frames = Choreographer.getInstance();
        AtomicBoolean pending = new AtomicBoolean();
        return () -> {
            if (pending.compareAndSet(false, true)) {
                frames.postFrameCallback(time -> {
                    pending.set(false);
                    if (!screen.isFinishing() && !screen.isDestroyed()) {
                        redraw.run();
                    }
                });
            }
        };
    }

    static void check(Context context, Program program, boolean fromPage, Runnable changed) {
        if (program.store().isEmpty()) {
            return;
        }
        String id = program.id();
        synchronized (CHECKING) {
            boolean pending = CHECKING.containsKey(id);
            if (!pending && !checkDue(program, fromPage)) {
                return;
            }
            List<Runnable> waiting = CHECKING.computeIfAbsent(id, key -> new ArrayList<>());
            if (changed != null && !waiting.contains(changed)) {
                waiting.add(changed);
            }
            if (pending) {
                return;
            }
        }
        Context app = context.getApplicationContext();
        CHECKS.execute(() -> {
            List<Runnable> callbacks;
            boolean updated;
            try {
                updated = checkNow(app, id, fromPage);
            } finally {
                synchronized (CHECKING) {
                    callbacks = CHECKING.remove(id);
                }
            }
            if (updated) {
                for (Runnable callback : callbacks) {
                    callback.run();
                }
            }
        });
    }

    private static boolean checkDue(Program program, boolean fromPage) {
        long age = System.currentTimeMillis() - program.storeChecked();
        return age < 0 || age >= (fromPage ? CHECK_PAGE_MS : CHECK_EVERY_MS);
    }

    private static boolean checkNow(Context context, String id, boolean fromPage) {
        Library library = new Library(context);
        StoreAccounts accounts = new StoreAccounts(context);
        try {
            Program program = library.find(id);
            if (program == null || !checkDue(program, fromPage) || !program.storeState().isEmpty()) {
                return false;
            }
            if (!program.storeLaunchKnown()) {
                JSONObject folder = folderState(context, program.store(), program.directory());
                if (folder != null && folder.optBoolean("launchKnown") && "published".equals(folder.optString("state"))) {
                    library.fillLaunch(id, program.directory().getName(), folder.optString("hash"),
                            folder.optString("launchExe"), folder.optString("launchCommand"));
                    program = library.find(id);
                }
            }
            if (program == null || !program.storeIdentified()) {
                return false;
            }
            long check = library.beginCheck(id);
            JSONObject game = new JSONObject();
            game.put("namespace", program.storeNamespace());
            game.put("item", program.storeItem());
            game.put("app", program.storeApp());
            game.put("title", program.name());
            JSONObject request = new JSONObject();
            request.put("game", game);
            request.put("root", program.directory().getAbsolutePath());
            JSONObject reply = accounts.callCached(program.store(), "updates", request);
            if (!reply.optBoolean("ok") || "unknown".equals(reply.optString("state"))
                    || !reply.optString("account").equals(accounts.accountId(program.store()))) {
                return false;
            }
            return library.finishCheck(id, check, program.directory().getName(), reply.optString("installed"),
                    reply.optString("latest"), reply.optString("latestVersion"));
        } catch (JSONException | IOException failure) {
            Log.w(TAG, "update check skipped: " + failure.getClass().getSimpleName());
            return false;
        }
    }

    static int repair(Context context, Program program) {
        StoreDownloads.Entry entry = StoreDownloads.Entry.fromProgram(program);
        entry.wifiOnly = InstallSheet.savedWifiOnly(context);
        entry.kind = StoreDownloads.KIND_REPAIR;
        entry.target = program.storeHash();
        return StoreDownloads.enqueue(context, Collections.singletonList(entry));
    }
}
