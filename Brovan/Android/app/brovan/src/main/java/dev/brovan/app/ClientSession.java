package dev.brovan.app;

import android.content.Context;
import android.content.Intent;
import android.os.FileObserver;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.AtomicFile;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

// Main thread only, but for the statics that a guest's process calls.
final class ClientSession {

    interface Listener {
        void sessionChanged();
    }

    static final String STARTING = "starting";
    static final String UPDATING = "updating";
    static final String SIGNING_IN = "signingIn";
    static final String CHECKING = "checking";
    static final String LAUNCHING = "launching";
    static final String RUNNING = "running";
    private static final String SAVING = "saving";
    private static final String FINISHED = "finished";

    static final String NOTICE_OFFLINE = "offline";
    static final String NOTICE_SLOW = "slow";
    private static final String NOTICE_SIGN_IN = "signIn";
    private static final String NOTICE_QUESTION = "question";

    private static final String TAG = "BrovanClient";
    private static final String STEAM_FOLDER = "VirtualFS/C/Program Files (x86)/Steam";
    private static final String FILE = "session";
    private static final long ASK_DELAY_MS = 150;
    private static final long GONE_DELAY_MS = 2_000;
    private static final long FIRST_LOOK_MS = 15_000;
    private static final long CLOSE_GRACE_MS = 15_000;
    private static final long END_GRACE_MS = 5_000;
    private static final long FIRST_ERROR_STATUS = 0xC0000000L;

    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor(task -> new Thread(task, "client-session"));
    private static ClientSession current;
    private static Runnable waiting;
    private static String waitingId;

    private final Context context;
    private final Library library;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final String programId;
    private final Intent player;

    private JSONObject saved = new JSONObject();
    private FileObserver logs;
    private GuestSpawner.Wake wake;
    private Listener listener;
    private long begun = SystemClock.elapsedRealtime();
    private String step = STARTING;
    private String notice = "";
    private String failure;
    private long doneKb;
    private long totalKb;
    private int stamp = -1;
    private long stampSince = begun;
    private boolean asking;
    private boolean askAgain;
    private boolean askedToShow;
    private boolean gameEnded;
    private boolean closing;
    private boolean cancelled;
    private boolean over;

    private final Runnable ask = this::ask;
    private final Runnable look = this::lookForGuests;

    private ClientSession(Context context, String programId, Intent player) {
        this.context = context.getApplicationContext();
        this.library = new Library(this.context);
        this.programId = programId;
        this.player = player;
    }

    static ClientSession current() {
        return current;
    }

    static boolean waitsFor(String programId) {
        return programId.equals(waitingId);
    }

    static ClientSession begin(Context context, String programId, String reservation, Intent player) {
        if (current != null) {
            if (current.programId.equals(programId) && !current.closing && !current.gameEnded && !current.over) {
                return current;
            }
            Context app = context.getApplicationContext();
            waitingId = programId;
            waiting = () -> begin(app, programId, null, player);
            return current;
        }
        forgetWaiting();
        current = new ClientSession(context, programId, player);
        current.prepare(reservation);
        return current;
    }

    static void forgetWaiting() {
        waiting = null;
        waitingId = null;
    }

    // Android can end the library's process while the game is on the screen.
    static void resume(Context context) {
        if (current != null) {
            return;
        }
        JSONObject saved = read(context);
        if (saved == null) {
            return;
        }
        try {
            Program program = new Library(context).find(saved.optString("program"));
            Intent player = program == null ? new Intent() : PlayerActivity.intentFor(context, program, new Settings(context));
            current = new ClientSession(context, saved.optString("program"), player);
        } catch (IOException missing) {
            Log.w(TAG, "the game of the last session is gone");
            file(context).delete();
            return;
        }
        current.saved = saved;
        current.begun = SystemClock.elapsedRealtime() - Math.max(0, System.currentTimeMillis() - saved.optLong("started"));
        current.closing = saved.optBoolean("closing");
        if (GuestSpawner.slotsOf(context, saved.optString("session")).isEmpty()) {
            current.settle();
        } else {
            current.follow();
            if (current.closing) {
                current.expectEnd();
            }
        }
    }

    String programId() {
        return programId;
    }

    String step() {
        return step;
    }

    String notice() {
        return notice;
    }

    String failure() {
        return failure;
    }

    boolean over() {
        return over;
    }

    boolean gameEnded() {
        return gameEnded;
    }

    long elapsedMs() {
        return SystemClock.elapsedRealtime() - begun;
    }

    long doneKb() {
        return doneKb;
    }

    long totalKb() {
        return totalKb;
    }

    void listen(Listener value) {
        listener = value;
    }

    private void changed() {
        if (listener != null) {
            listener.sessionChanged();
        }
    }

    static File clientFolder(Context context) {
        return new File(context.getFilesDir(), STEAM_FOLDER);
    }

    private void prepare(String reservation) {
        Program program;
        JSONObject request = new JSONObject();
        try {
            program = library.find(programId);
            StoreAccounts accounts = new StoreAccounts(context);
            request.put("root", program.directory().getAbsolutePath());
            request.put("client", clientFolder(context).getAbsolutePath());
            request.put("app", program.storeApp());
            request.put("title", program.name());
            request.put("account", accounts.accountId(program.store()));
            request.put("arguments", program.arguments());
            request.put("dir", accounts.directory().getAbsolutePath());
            saved.put("program", programId);
            saved.put("store", program.store());
            saved.put("app", program.storeApp());
            saved.put("root", request.getString("root"));
            saved.put("client", request.getString("client"));
            saved.put("dir", request.getString("dir"));
        } catch (IOException | JSONException | RuntimeException missing) {
            fail(missing.getMessage());
            return;
        }
        WORKER.execute(() -> {
            JSONObject reply = StoreAccounts.callWithoutAccount(program.store(), "clientPrepare", request);
            main.post(() -> prepared(reply, reservation));
        });
    }

    private void prepared(JSONObject reply, String reservation) {
        if (!reply.optBoolean("ok")) {
            fail(reply.optString("message"));
            return;
        }
        try {
            String session = String.format(Locale.ROOT, "%X-%X", android.os.Process.myPid(), System.currentTimeMillis());
            for (String key : new String[]{"image", "close", "directory", "games", "marks"}) {
                saved.put(key, reply.get(key));
            }
            saved.put("guestRoot", reply.isNull("guestRoot") ? "" : reply.optString("guestRoot"));
            saved.put("session", session);
            saved.put("started", System.currentTimeMillis() - elapsedMs());
            if (cancelled) {
                end();
                return;
            }
            String kept = reservation != null ? reservation : library.reserveLaunch(programId);
            save();
            saved.put("token", library.beginRun(programId, 0, kept, session));
            save();
            library.recordSession(programId, saved.optString("token"), session);
        } catch (Library.LaunchRefusedException refused) {
            fail(context.getString(StoreUpdates.refusalText(refused.state)));
            return;
        } catch (IOException | JSONException broken) {
            fail(broken.getMessage());
            return;
        }
        if (!spawn(reply.optString("arguments"))) {
            fail(context.getString(R.string.start_no_room));
            return;
        }
        follow();
    }

    private boolean spawn(String arguments) {
        String guestRoot = saved.optString("guestRoot");
        Intent parent = new Intent(player)
                .putExtra(PlayerActivity.EXTRA_CLIENT_FOLDER, saved.optString("client"))
                .putExtra(PlayerActivity.EXTRA_CLIENT_GAMES, saved.optString("games"))
                .putExtra(PlayerActivity.EXTRA_PROGRAM_ROOT, guestRoot.isEmpty() ? null : saved.optString("root"))
                .putExtra(PlayerActivity.EXTRA_PROGRAM_GUEST_PATH, guestRoot.isEmpty() ? null : guestRoot)
                .putExtra(PlayerActivity.EXTRA_DEVELOPER, false);
        parent.removeExtra(PlayerActivity.EXTRA_RESERVATION);
        return GuestSpawner.spawn(context, parent, saved.optString("image"), arguments, saved.optString("directory"),
                saved.optString("session"), 0, 0);
    }

    private void fail(String text) {
        failure = text == null || text.isEmpty() ? context.getString(R.string.start_failed) : text;
        end();
    }

    private void follow() {
        File folder = new File(saved.optString("client"), "logs");
        folder.mkdirs();
        logs = new FileObserver(folder, FileObserver.MODIFY | FileObserver.CREATE | FileObserver.MOVED_TO) {
            @Override
            public void onEvent(int event, String path) {
                if (path != null && path.endsWith("_log.txt")) {
                    main.post(ClientSession.this::askSoon);
                }
            }
        };
        logs.startWatching();
        wake = new GuestSpawner.Wake(context, () -> lookLater(GONE_DELAY_MS));
        wake.start();
        lookLater(FIRST_LOOK_MS);
        ask();
    }

    private void askSoon() {
        if (!main.hasCallbacks(ask) || asking) {
            main.removeCallbacks(ask);
            main.postDelayed(ask, ASK_DELAY_MS);
        }
    }

    private void ask() {
        if (over) {
            return;
        }
        if (asking) {
            askAgain = true;
            return;
        }
        asking = true;
        long same = SystemClock.elapsedRealtime() - stampSince;
        WORKER.execute(() -> {
            JSONObject reply = progress(same);
            main.post(() -> {
                asking = false;
                if (!over) {
                    take(reply);
                }
                if (askAgain) {
                    askAgain = false;
                    askSoon();
                }
            });
        });
    }

    private JSONObject progress(long same) {
        JSONObject request = new JSONObject();
        try {
            request.put("root", saved.optString("client"));
            request.put("app", saved.optString("app"));
            request.put("marks", saved.optJSONArray("marks") == null ? new JSONArray() : saved.optJSONArray("marks"));
            request.put("same", same);
        } catch (JSONException impossible) {
            Log.e(TAG, "no request", impossible);
        }
        return StoreAccounts.callWithoutAccount(saved.optString("store"), "clientProgress", request);
    }

    private void take(JSONObject reply) {
        if (!reply.optBoolean("ok")) {
            Log.w(TAG, "the client's progress is not readable: " + reply.optString("message"));
            return;
        }
        if (reply.optInt("stamp") != stamp) {
            stamp = reply.optInt("stamp");
            stampSince = SystemClock.elapsedRealtime();
        }
        step = reply.optString("step");
        notice = reply.optString("notice");
        doneKb = reply.optLong("doneKb");
        totalKb = reply.optLong("totalKb");
        main.removeCallbacks(ask);
        if (reply.optInt("again") > 0) {
            main.postDelayed(ask, reply.optInt("again") + 1);
        }
        if ((SAVING.equals(step) || FINISHED.equals(step)) && !gameEnded) {
            gameEnded = true;
            long code = reply.optLong("exitCode") & 0xFFFFFFFFL;
            finishRun(code >= FIRST_ERROR_STATUS && !cancelled
                    ? context.getString(R.string.start_game_crashed, String.format(Locale.ROOT, "0x%08X", code)) : null);
        }
        showClient(askedToShow || NOTICE_SIGN_IN.equals(notice) || NOTICE_QUESTION.equals(notice));
        if (reply.optBoolean("close")) {
            close();
        }
        changed();
    }

    private void showClient(boolean show) {
        if (saved.optBoolean("show") == show) {
            return;
        }
        try {
            saved.put("show", show);
            save();
        } catch (JSONException impossible) {
            Log.e(TAG, "no request", impossible);
        }
    }

    void askToShow() {
        askedToShow = true;
        showClient(true);
    }

    void gameShown() {
        try {
            library.recordClientStart(programId, saved.optString("token"), elapsedMs());
        } catch (IOException unwritable) {
            Log.w(TAG, "start time not kept: " + unwritable.getMessage());
        }
    }

    void cancel() {
        cancelled = true;
        forgetWaiting();
        if (!saved.has("token")) {
            return;
        }
        close();
    }

    private void close() {
        if (closing || over) {
            return;
        }
        closing = true;
        try {
            saved.put("closing", true);
            save();
        } catch (JSONException impossible) {
            Log.e(TAG, "no request", impossible);
        }
        if (!spawn(saved.optString("close"))) {
            Log.w(TAG, "the client was not asked to close");
        }
        expectEnd();
    }

    private void expectEnd() {
        main.postDelayed(() -> sendToGuests(GuestService.ACTION_CLOSE), CLOSE_GRACE_MS);
        main.postDelayed(() -> sendToGuests(GuestService.ACTION_END), CLOSE_GRACE_MS + END_GRACE_MS);
        lookLater(GONE_DELAY_MS);
    }

    private void sendToGuests(String action) {
        if (over) {
            return;
        }
        for (int slot : GuestSpawner.slotsOf(context, saved.optString("session"))) {
            GuestSpawner.send(context, slot, action, saved.optString("session"));
        }
        lookLater(GONE_DELAY_MS);
    }

    private void lookLater(long delay) {
        main.removeCallbacks(look);
        main.postDelayed(look, delay);
    }

    private void lookForGuests() {
        if (over) {
            return;
        }
        if (!GuestSpawner.slotsOf(context, saved.optString("session")).isEmpty()) {
            if (closing) {
                lookLater(GONE_DELAY_MS);
            }
            return;
        }
        settle();
    }

    private void settle() {
        WORKER.execute(() -> {
            JSONObject reply = progress(Long.MAX_VALUE / 2);
            main.post(() -> {
                if (over) {
                    return;
                }
                closing = true;
                take(reply);
                end();
            });
        });
    }

    private void end() {
        over = true;
        main.removeCallbacksAndMessages(null);
        if (logs != null) {
            logs.stopWatching();
        }
        if (wake != null) {
            wake.stop();
        }
        if (!gameEnded) {
            finishRun(null);
        }
        JSONObject request = saved;
        WORKER.execute(() -> {
            if (request.has("session")) {
                JSONObject reply = StoreAccounts.callWithoutAccount(request.optString("store"), "clientFinish", request);
                if (!reply.optBoolean("ok")) {
                    Log.w(TAG, "the game stays with the client: " + reply.optString("message"));
                }
            }
            main.post(() -> {
                file(context).delete();
                if (current == this) {
                    current = null;
                }
                Runnable next = waiting;
                if (next != null) {
                    forgetWaiting();
                    next.run();
                }
                changed();
            });
        });
    }

    private void finishRun(String text) {
        String token = saved.optString("token");
        if (token.isEmpty()) {
            return;
        }
        try {
            library.finishRun(programId, token, text);
        } catch (IOException unwritable) {
            Log.w(TAG, "run not recorded: " + unwritable.getMessage());
        }
    }

    private static File file(Context context) {
        return new File(new File(context.getNoBackupFilesDir(), "client"), FILE);
    }

    private void save() {
        AtomicFile target = new AtomicFile(file(context));
        target.getBaseFile().getParentFile().mkdirs();
        FileOutputStream out = null;
        try {
            out = target.startWrite();
            out.write(saved.toString().getBytes(StandardCharsets.UTF_8));
            target.finishWrite(out);
        } catch (IOException unwritable) {
            Log.e(TAG, "session not kept", unwritable);
            if (out != null) {
                target.failWrite(out);
            }
        }
    }

    private static JSONObject read(Context context) {
        try {
            return new JSONObject(new String(new AtomicFile(file(context)).readFully(), StandardCharsets.UTF_8));
        } catch (IOException | JSONException none) {
            return null;
        }
    }

    static boolean owns(Context context, String session) {
        JSONObject saved = session.isEmpty() ? null : read(context);
        return saved != null && session.equals(saved.optString("session"));
    }

    static boolean showsClient(Context context) {
        JSONObject saved = read(context);
        return saved != null && saved.optBoolean("show");
    }

    static FileObserver watch(Context context, Runnable changed) {
        FileObserver observer = new FileObserver(file(context).getParentFile(), FileObserver.MOVED_TO | FileObserver.CLOSE_WRITE) {
            @Override
            public void onEvent(int event, String path) {
                changed.run();
            }
        };
        observer.startWatching();
        return observer;
    }

    static boolean isClient(Intent settings, String image) {
        String folder = settings.getStringExtra(PlayerActivity.EXTRA_CLIENT_FOLDER);
        String games = settings.getStringExtra(PlayerActivity.EXTRA_CLIENT_GAMES);
        return folder != null && games != null && image != null && within(image, folder) && !within(image, games);
    }

    private static boolean within(String path, String folder) {
        try {
            return new File(path).getCanonicalPath().startsWith(new File(folder).getCanonicalPath() + "/");
        } catch (IOException unreadable) {
            return false;
        }
    }
}
