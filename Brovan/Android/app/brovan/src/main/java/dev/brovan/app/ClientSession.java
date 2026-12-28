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
import java.nio.file.Files;
import java.util.Collections;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

// Main thread only, but for the statics that a guest's process calls.
final class ClientSession {

    interface Listener {
        void sessionChanged();
    }

    static final String STARTING = "starting";
    static final String UPDATING = "updating";
    static final String INSTALLING = "installing";
    static final String SIGNING_IN = "signingIn";
    static final String CHECKING = "checking";
    static final String PREPARING = "preparing";
    static final String LAUNCHING = "launching";
    static final String RUNNING = "running";
    private static final String SAVING = "saving";
    private static final String FINISHED = "finished";

    static final String CLOUD_SAVING = "saving";
    static final String CLOUD_SAVED = "saved";
    static final String CLOUD_FAILED = "failed";

    private static final String PLAY = "play";
    private static final String AGAIN = "again";
    private static final String SYNC = "sync";

    static final String NOTICE_OFFLINE = "offline";
    static final String NOTICE_SLOW = "slow";
    static final String NOTICE_SIGN_IN = "signIn";
    static final String NOTICE_SAVES = "saves";
    static final String NOTICE_QUESTION = "question";
    static final String NOTICE_REFUSED = "refused";

    private static final String TAG = "BrovanClient";
    private static final String STEAM_FOLDER = "VirtualFS/C/Program Files (x86)/Steam";
    private static final String FILE = "session";
    private static final String QUIT_FILE = "quit";
    private static final String SETUP_FILE = "setup";
    private static final String SETUP_FOLDER = "/_CommonRedist/";
    private static final long ASK_DELAY_MS = 150;
    private static final long GONE_DELAY_MS = 2_000;
    private static final long FIRST_LOOK_MS = 15_000;
    private static final long CLOSE_GRACE_MS = 15_000;
    private static final long END_GRACE_MS = 5_000;
    private static final long FIRST_ERROR_STATUS = 0xC0000000L;

    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor(task -> new Thread(task, "client-session"));
    private static ClientSession current;
    private static final Set<Runnable> watchers = new CopyOnWriteArraySet<>();
    private static Runnable waiting;
    private static String waitingId;
    private static boolean lostSavesEnded;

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
    private String cloud = "";
    private int part;
    private String failure;
    private String reservation;
    private long doneKb;
    private long totalKb;
    private boolean firstInstall;
    private int stamp = -1;
    private long stampSince = begun;
    private boolean asking;
    private boolean askAgain;
    private boolean askedToShow;
    private boolean prepared;
    private boolean gameEnded;
    private boolean closing;
    private boolean cancelled;
    private boolean over;

    private final Runnable ask = this::ask;
    private final Runnable askLater = this::ask;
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
            if (current.programId.equals(programId) && !current.closing && !current.gameEnded && !current.over && !current.syncs()) {
                current.reserve(reservation);
                return current;
            }
            if (current.programId.equals(programId) && !current.closing && !current.over && !current.syncs()) {
                current.playAgain(reservation);
                return current;
            }
            Context app = context.getApplicationContext();
            waitingId = programId;
            waiting = () -> begin(app, programId, null, player);
            StoreLaunch.release(app, programId, reservation);
            return current;
        }
        forgetWaiting();
        current = new ClientSession(context, programId, player);
        current.reservation = reservation;
        current.prepare();
        return current;
    }

    private void reserve(String taken) {
        if (reservation == null) {
            StoreLaunch.release(context, programId, taken);
        } else if (taken != null) {
            // The record of the game holds the last reservation only.
            reservation = taken;
        }
    }

    static void sync(Context context, Program program) {
        if (current != null) {
            return;
        }
        try {
            ClientSession session = new ClientSession(context, program.id(), PlayerActivity.intentFor(context, program, new Settings(context)));
            session.saved.put("purpose", SYNC);
            session.saved.put("token", session.library.runToken(program.id()));
            current = session;
            session.recordCloud(CLOUD_SAVING);
            session.prepare();
            ClientSaveService.start(context, program.name());
        } catch (IOException | JSONException broken) {
            Log.w(TAG, "no sync: " + broken.getMessage());
        }
    }

    static void watchRuns(Runnable changed) {
        watchers.add(changed);
    }

    static void unwatchRuns(Runnable changed) {
        watchers.remove(changed);
    }

    private static void runsChanged() {
        for (Runnable watcher : watchers) {
            watcher.run();
        }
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
            endLostSaves(context);
            return;
        }
        try {
            Program program = new Library(context).find(saved.optString("program"));
            Intent player = program == null ? new Intent() : PlayerActivity.intentFor(context, program, new Settings(context));
            current = new ClientSession(context, saved.optString("program"), player);
            current.cloud = program == null ? "" : program.cloud();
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

    // A process that dies before its session is on the disk leaves the save of a sync open.
    private static void endLostSaves(Context context) {
        if (lostSavesEnded) {
            return;
        }
        lostSavesEnded = true;
        Library library = new Library(context);
        try {
            for (Program program : library.list()) {
                if (CLOUD_SAVING.equals(program.cloud())) {
                    library.recordCloud(program.id(), library.runToken(program.id()), CLOUD_FAILED);
                }
            }
        } catch (IOException unreadable) {
            Log.w(TAG, "save states not checked: " + unreadable.getMessage());
        }
    }

    static boolean saves() {
        return current != null && (current.gameEnded || current.syncs());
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

    boolean prepared() {
        return prepared;
    }

    boolean firstInstall() {
        return firstInstall;
    }

    void listen(Listener value) {
        listener = value;
    }

    private void changed() {
        if (listener != null) {
            listener.sessionChanged();
        }
    }

    static boolean clientOwns(Context context, Program program) {
        try {
            JSONObject request = new JSONObject();
            request.put("root", clientFolder(context).getAbsolutePath());
            request.put("app", program.storeApp());
            return StoreAccounts.callWithoutAccount(program.store(), "clientOwns", request).optBoolean("owns");
        } catch (IOException | JSONException unreadable) {
            return false;
        }
    }

    static boolean steamInstalled(Context context) {
        try {
            JSONObject request = new JSONObject(Collections.singletonMap("root", clientFolder(context).getAbsolutePath()));
            return StoreAccounts.callWithoutAccount(StoreAccounts.STEAM, "clientInstalled", request).optBoolean("installed");
        } catch (IOException unreadable) {
            return false;
        }
    }

    // -1 when nobody knows.
    static long steamUpdateBytes(Context context) {
        try {
            JSONObject request = new JSONObject(Collections.singletonMap("root", clientFolder(context).getAbsolutePath()));
            return StoreAccounts.callWithoutAccount(StoreAccounts.STEAM, "clientUpdate", request).optLong("bytes", -1);
        } catch (IOException unreadable) {
            return -1;
        }
    }

    // Android names the files folder through a link. The guest knows only the path behind it as its drive.
    static File clientFolder(Context context) throws IOException {
        return new File(context.getFilesDir(), STEAM_FOLDER).getCanonicalFile();
    }

    private void prepare() {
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
            request.put("purpose", purpose());
            request.put("dir", accounts.directory().getAbsolutePath());
            saved.put("program", programId);
            saved.put("name", program.name());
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
            main.post(() -> prepared(reply));
        });
    }

    private void prepared(JSONObject reply) {
        if (!reply.optBoolean("ok")) {
            fail(reply.optString("message"));
            return;
        }
        try {
            String session = String.format(Locale.ROOT, "%X-%X", android.os.Process.myPid(), System.currentTimeMillis());
            for (String key : new String[]{"image", "close", "directory", "games", "marks"}) {
                saved.put(key, reply.get(key));
            }
            saved.put("open", reply.optString("open"));
            saved.put("guestRoot", reply.isNull("guestRoot") ? "" : reply.optString("guestRoot"));
            saved.put("session", session);
            saved.put("started", System.currentTimeMillis() - elapsedMs());
            if (cancelled) {
                end();
                return;
            }
            save();
            if (!syncs()) {
                beginRun();
                save();
            }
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

    private void beginRun() throws IOException, JSONException {
        quitFile(context).delete();
        setupFile(context).delete();
        String session = saved.optString("session");
        String kept = reservation != null ? reservation : library.reserveLaunch(programId);
        saved.put("token", library.beginRun(programId, 0, kept, session));
        reservation = null;
        library.recordSession(programId, saved.optString("token"), session);
    }

    private String purpose() {
        return saved.optString("purpose", PLAY);
    }

    private boolean syncs() {
        return SYNC.equals(purpose());
    }

    private void playAgain(String taken) {
        reservation = taken;
        part++;
        main.removeCallbacks(ask);
        main.removeCallbacks(askLater);
        gameEnded = false;
        ClientSaveService.stopWhenDone();
        step = CHECKING;
        prepared = false;
        notice = "";
        stamp = -1;
        begun = SystemClock.elapsedRealtime();
        stampSince = begun;
        JSONObject request = new JSONObject();
        try {
            saved.put("purpose", AGAIN);
            saved.put("started", System.currentTimeMillis());
            request.put("root", saved.optString("root"));
            request.put("client", saved.optString("client"));
            request.put("app", saved.optString("app"));
            request.put("arguments", library.find(programId).arguments());
            request.put("purpose", AGAIN);
        } catch (IOException | JSONException broken) {
            Log.w(TAG, "not started again: " + broken.getMessage());
            close();
            return;
        }
        WORKER.execute(() -> {
            JSONObject reply = StoreAccounts.callWithoutAccount(saved.optString("store"), "clientPrepare", request);
            main.post(() -> startAgain(reply));
        });
    }

    private void startAgain(JSONObject reply) {
        if (over || closing) {
            return;
        }
        try {
            saved.put("marks", reply.getJSONArray("marks"));
            beginRun();
            cloud = "";
            save();
        } catch (IOException | JSONException broken) {
            Log.w(TAG, "not started again: " + broken.getMessage());
            close();
            return;
        }
        if (!spawn(reply.optString("arguments"))) {
            close();
            return;
        }
        part++;
        ask();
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
        if (!main.hasCallbacks(ask)) {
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
        int asked = part;
        int last = stamp;
        long same = SystemClock.elapsedRealtime() - stampSince;
        WORKER.execute(() -> {
            JSONObject reply = progress(same, last);
            main.post(() -> {
                asking = false;
                if (!over && asked == part) {
                    take(reply);
                }
                if (askAgain) {
                    askAgain = false;
                    askSoon();
                }
            });
        });
    }

    // last is null when no line can come any more.
    private JSONObject progress(long same, Integer last) {
        JSONObject request = new JSONObject();
        try {
            request.put("root", saved.optString("client"));
            request.put("app", saved.optString("app"));
            request.put("marks", saved.optJSONArray("marks") == null ? new JSONArray() : saved.optJSONArray("marks"));
            request.put("same", same);
            request.put("last", last);
            request.put("purpose", purpose());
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
        prepared |= PREPARING.equals(step) || INSTALLING.equals(step);
        notice = reply.optString("notice");
        doneKb = reply.optLong("doneKb");
        totalKb = reply.optLong("totalKb");
        firstInstall = reply.optBoolean("first");
        main.removeCallbacks(askLater);
        if (reply.optInt("again") > 0) {
            main.postDelayed(askLater, reply.optInt("again") + 1);
        }
        if ((SAVING.equals(step) || FINISHED.equals(step)) && !gameEnded && !syncs()) {
            gameEnded = true;
            long code = reply.optLong("exitCode") & 0xFFFFFFFFL;
            finishRun(code >= FIRST_ERROR_STATUS && !cancelled && !quitFile(context).exists()
                    ? context.getString(R.string.start_game_crashed, String.format(Locale.ROOT, "0x%08X", code)) : null);
            runsChanged();
            ClientSaveService.start(context, saved.optString("name"));
        }
        if (gameEnded || syncs() && (SAVING.equals(step) || FINISHED.equals(step))) {
            recordCloud(reply.optString("cloud"));
        }
        if (syncs() && (NOTICE_OFFLINE.equals(notice) || NOTICE_SIGN_IN.equals(notice))) {
            close();
        }
        if (RUNNING.equals(step)) {
            askedToShow = false;
        }
        showClient(!syncs() && !cancelled && !closing && (askedToShow || asks()));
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
        if (!spawn(saved.optString("open"))) {
            Log.w(TAG, "the client was not asked to show itself");
        }
        changed();
    }

    void hideClient() {
        askedToShow = false;
        showClient(asks());
        changed();
    }

    private boolean asks() {
        return NOTICE_SIGN_IN.equals(notice) || NOTICE_SAVES.equals(notice) || NOTICE_QUESTION.equals(notice)
                || NOTICE_REFUSED.equals(notice);
    }

    boolean showsClient() {
        return saved.optBoolean("show");
    }

    // Android drops the start of an activity while no screen of the app is visible.
    void wakeGuests() {
        for (int slot : GuestSpawner.slotsOf(context, saved.optString("session"))) {
            GuestSpawner.send(context, slot, GuestService.ACTION_WAKE, saved.optString("session"));
        }
    }

    // Runs in the process of the game. An end that the player asked for is not a crash, whatever the exit code says.
    static void playerQuits(Context context, String session) {
        if (session == null || !owns(context, session)) {
            return;
        }
        try {
            quitFile(context).createNewFile();
        } catch (IOException unwritable) {
            Log.w(TAG, "quit not noted: " + unwritable.getMessage());
        }
    }

    static void noteSetup(Context context, String session, String image) {
        int at = image == null ? -1 : image.indexOf(SETUP_FOLDER);
        if (at < 0 || session == null || !owns(context, session)) {
            return;
        }
        String folder = image.substring(at + SETUP_FOLDER.length()).split("/", 2)[0];
        try (FileOutputStream out = new FileOutputStream(setupFile(context))) {
            out.write(setupName(folder).getBytes(StandardCharsets.UTF_8));
        } catch (IOException unwritable) {
            Log.w(TAG, "setup not noted: " + unwritable.getMessage());
        }
    }

    private static String setupName(String folder) {
        switch (folder.toLowerCase(Locale.ROOT)) {
            case "vcredist":
                return "Visual C++";
            case "directx":
                return "DirectX";
            case "dotnet":
                return ".NET Framework";
            default:
                return folder;
        }
    }

    String setup() {
        try {
            return new String(Files.readAllBytes(setupFile(context).toPath()), StandardCharsets.UTF_8);
        } catch (IOException none) {
            return "";
        }
    }

    private static File setupFile(Context context) {
        return new File(file(context).getParentFile(), SETUP_FILE);
    }

    private static File quitFile(Context context) {
        return new File(file(context).getParentFile(), QUIT_FILE);
    }

    void gameShown() {
        if (prepared) {
            return;
        }
        try {
            library.recordClientStart(programId, saved.optString("token"), elapsedMs());
        } catch (IOException unwritable) {
            Log.w(TAG, "start time not kept: " + unwritable.getMessage());
        }
    }

    void cancel() {
        cancelled = true;
        forgetWaiting();
        showClient(false);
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
            JSONObject reply = progress(Long.MAX_VALUE / 2, null);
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
        StoreLaunch.release(context, programId, reservation);
        main.removeCallbacksAndMessages(null);
        if (logs != null) {
            logs.stopWatching();
        }
        if (wake != null) {
            wake.stop();
        }
        if (!gameEnded && !syncs()) {
            finishRun(null);
        }
        if (CLOUD_SAVING.equals(cloud)) {
            recordCloud(CLOUD_FAILED);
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
                quitFile(context).delete();
                setupFile(context).delete();
                if (current == this) {
                    current = null;
                }
                Runnable next = waiting;
                if (next != null) {
                    forgetWaiting();
                    next.run();
                }
                changed();
                runsChanged();
                ClientSaveService.stopWhenDone();
            });
        });
    }

    private void recordCloud(String state) {
        String known = CLOUD_SAVING.equals(state) || CLOUD_SAVED.equals(state) || CLOUD_FAILED.equals(state) ? state : "";
        if (known.equals(cloud)) {
            return;
        }
        cloud = known;
        try {
            library.recordCloud(programId, saved.optString("token"), known);
        } catch (IOException unwritable) {
            Log.w(TAG, "save state not kept: " + unwritable.getMessage());
        }
        runsChanged();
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
        FileObserver observer = new FileObserver(file(context).getParentFile(), FileObserver.MOVED_TO | FileObserver.DELETE) {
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
