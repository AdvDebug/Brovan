package dev.brovan.app;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.SystemClock;
import android.os.Environment;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;
import android.provider.DocumentsContract;
import android.text.format.Formatter;
import android.util.AtomicFile;
import android.util.LruCache;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import androidx.documentfile.provider.DocumentFile;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.channels.FileLock;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.HashSet;
import java.util.HashMap;
import java.util.UUID;
import java.util.function.BooleanSupplier;

final class Library {

    private static final String ROOT = "programs";
    static final String INSTALL_STATE = ".brovan-install";
    private static final LruCache<String, Long> installedBytes = new LruCache<>(64);
    private static long sizeRevision;
    private static final String MANIFEST = "program.properties";
    static final String KEY_NAME = "name";
    static final String KEY_EXECUTABLE = "executable";
    static final String KEY_ARGUMENTS = "arguments";
    static final String KEY_WORKING_DIRECTORY = "working_directory";
    private static final String KEY_DIRECTORY = "directory";
    static final String KEY_SOURCE = "source";
    private static final String KEY_INSTALLED_PATH = "installed_path";
    private static final String KEY_INSTALLED_ID = "installed_id";
    private static final String KEY_LINKED_PATH = "linked_path";
    static final String SOURCE_LINKED = "Linked";
    static final String KEY_STORE = "store";
    static final String KEY_STORE_APP = "store_app";
    static final String KEY_STORE_ARGUMENTS = "store_arguments";
    static final String KEY_STORE_LAUNCH = "store_launch";
    static final String KEY_STORE_DIRECTORY = "store_directory";
    static final String KEY_STORE_MAY_NEED_STEAM = "store_may_need_steam";
    static final String KEY_STORE_NAMESPACE = "store_namespace";
    static final String KEY_STORE_ITEM = "store_item";
    static final String KEY_STORE_HASH = "store_hash";
    static final String KEY_STORE_VERSION = "store_version";
    static final String KEY_STORE_OPERATION = "store_op";
    static final String KEY_STORE_LATEST_HASH = "store_latest_hash";
    static final String KEY_STORE_LATEST_VERSION = "store_latest_version";
    static final String KEY_STORE_CHECKED = "store_checked";
    private static final String KEY_STORE_CHECK = "store_check";
    static final String KEY_STORE_STATE = "store_state";
    private static final String RUN_CLIENT_SESSION = "client_session";
    private static final String RUN_CLIENT_START = "client_start_ms";
    static final String RUN_CLOUD = "cloud";
    static final String STATE_SWITCHING = "switching";
    static final String STATE_REPAIRING = "repairing";
    static final String STATE_NEEDS_REPAIR = "needs-repair";
    private static final String RUN_RESERVATION = "reservation";
    private static final String RUN_RESERVED_AT = "reserved_at";
    private static final String RUN_RESERVED_HASH = "reserved_hash";
    static final String STATE_FILES = "files";
    private static final String REMOVE = "remove";
    private static final long RESERVATION_MS = 60_000;
    private static final int MAX_TREE_DEPTH = 64;
    static final String KEY_SESSIONS = "sessions";
    private static final int MAX_SESSIONS = 10;
    private static final int COPY_BUFFER = 256 * 1024;
    static final String KEY_REMOVED = "installed_removed";
    static final String KEY_NO_TARGET = "installed_no_target";
    private static final String CATALOG_PREFIX = "catalog_";
    private static final int MAX_REMOVED_INSTALLED = 128;
    private static final int MAX_INSTALLED = 3072;
    private static final long REMOVAL_DELAY_MS = 10000;
    private static final int MIN_NAME_KEY = 3;
    private static final Object STORE_GATE = new Object();
    private static final Map<String, File[]> FILES_CHANGES = new HashMap<>();

    private final Context context;
    private final File root;
    private final File store;
    private final File virtualRoot;
    private final Map<String, Long> installedMissing = new HashMap<>();
    private volatile long installedConfirmation = Long.MAX_VALUE;

    Library(Context context) {
        this.context = context.getApplicationContext();
        root = new File(context.getFilesDir(), ROOT);
        virtualRoot = new File(context.getFilesDir(), "VirtualFS");
        store = context.getDir("launcher", Context.MODE_PRIVATE);
    }

    List<Program> list() throws IOException {
        return locked(() -> {
            migrate();
            List<Program> programs = readPrograms();
            programs.removeIf(program -> !program.installed() && !program.linked() && !program.directory().isDirectory());
            programs.sort(Comparator.comparing(program -> program.name().toLowerCase(Locale.ROOT)));
            return programs;
        });
    }

    Program find(String id) throws IOException {
        return locked(() -> readProgram(id));
    }

    private List<Program> readPrograms() throws IOException {
        List<Program> programs = new ArrayList<>();
        for (String id : profileIds()) {
            Properties values = read(record(id));
            if (!values.containsKey(KEY_REMOVED)) {
                programs.add(readProgram(id, values));
            }
        }
        return programs;
    }

    private Set<String> profileIds() throws IOException {
        String[] names = store.list();
        if (names == null) {
            throw new IOException("Could not read the program library.");
        }
        Set<String> ids = new HashSet<>();
        for (String name : names) {
            String suffix = name.endsWith(".properties.bak") ? ".properties.bak" : ".properties";
            if (name.endsWith(suffix)) {
                ids.add(name.substring(0, name.length() - suffix.length()));
            }
        }
        return ids;
    }

    private Program readProgram(String id) throws IOException {
        return readProgram(id, read(record(id)));
    }

    private Program readProgram(String id, Properties values) throws IOException {
        if (installed(values)) {
            File executable = child(virtualRoot, values.getProperty(KEY_INSTALLED_PATH, ""));
            values.setProperty(KEY_EXECUTABLE, executable.getName());
            return new Program(id, executable.getParentFile(), values, readRun(id));
        }
        if (linked(values)) {
            if (values.getProperty(KEY_EXECUTABLE) == null) {
                throw new IOException("The program profile is incomplete.");
            }
            return new Program(id, linkedDirectory(values), values, readRun(id));
        }
        String directory = values.getProperty(KEY_DIRECTORY);
        if (directory == null || values.getProperty(KEY_EXECUTABLE) == null) {
            throw new IOException("The program profile is incomplete.");
        }
        return new Program(id, child(root, directory), values, readRun(id));
    }

    private static boolean installed(Properties values) {
        return "Installed".equals(values.getProperty(KEY_SOURCE));
    }

    private static boolean linked(Properties values) {
        return SOURCE_LINKED.equals(values.getProperty(KEY_SOURCE));
    }

    private static File linkedDirectory(Properties values) throws IOException {
        File directory = new File(values.getProperty(KEY_LINKED_PATH, ""));
        if (!directory.isAbsolute()) {
            throw new IOException("The program profile is incomplete.");
        }
        return directory;
    }

    private File programDirectory(Properties values) throws IOException {
        return linked(values) ? linkedDirectory(values) : child(root, values.getProperty(KEY_DIRECTORY, ""));
    }

    boolean reconcileInstalled(JSONObject catalog, long now, BooleanSupplier isCurrent) throws IOException, JSONException {
        JSONArray entries = catalog.getJSONArray("entries");
        boolean complete = catalog.getBoolean("complete");
        return locked(() -> isCurrent.getAsBoolean() && applyInstalled(entries, complete, now, isCurrent));
    }

    boolean installedConfirmationDue(long now) {
        return now >= installedConfirmation;
    }

    private boolean applyInstalled(JSONArray entries, boolean complete, long now, BooleanSupplier isCurrent) throws IOException {
        Map<String, Properties> installed = new HashMap<>();
        Map<String, String> profilesByCatalogId = new HashMap<>();
        int active = 0;
        for (String id : profileIds()) {
            Properties values = read(record(id));
            if (installed(values)) {
                installed.put(id, values);
                String catalogId = values.getProperty(KEY_INSTALLED_ID);
                if (catalogId != null) {
                    profilesByCatalogId.put(catalogId, id);
                }
                if (!values.containsKey(KEY_REMOVED)) {
                    active++;
                }
            }
        }

        Set<String> presentProfiles = new HashSet<>();
        List<Map.Entry<String, Properties>> updates = new ArrayList<>();
        try {
            Set<String> seen = new HashSet<>();
            for (int index = 0; index < entries.length(); index++) {
                JSONObject entry = entries.getJSONObject(index);
                String view = entry.getString("view");
                String key = entry.getString("key");
                String identity = entry.getString("id");
                if (view.isEmpty() || key.isEmpty() || identity.isEmpty()) {
                    throw new JSONException("An installed entry is missing its identity.");
                }
                if (!seen.add(identity)) {
                    throw new JSONException("Duplicate installed entry.");
                }
            }

            for (int index = 0; index < entries.length(); index++) {
                JSONObject entry = entries.getJSONObject(index);
                String identity = entry.getString("id");
                String id = profilesByCatalogId.get(identity);
                boolean matched = id != null;
                if (!matched) {
                    id = installedProfileId(identity);
                    if (installed.containsKey(id)) {
                        id = UUID.randomUUID().toString();
                    }
                }
                presentProfiles.add(id);
                JSONArray targets = entry.getJSONArray("targets");
                Properties previous = matched ? installed.get(id) : null;
                boolean wasActive = previous != null && !previous.containsKey(KEY_REMOVED);
                if (targets.length() == 0 && (!complete || !wasActive)) {
                    continue;
                }
                if (!wasActive && active >= MAX_INSTALLED) {
                    continue;
                }
                if (!wasActive) {
                    active++;
                }
                Properties next = new Properties();
                if (previous != null) {
                    next.putAll(previous);
                }
                next.setProperty(KEY_INSTALLED_ID, identity);
                if (targets.length() == 0) {
                    next.setProperty(KEY_NO_TARGET, "true");
                    if (!next.equals(previous)) {
                        updates.add(new java.util.AbstractMap.SimpleImmutableEntry<>(id, next));
                    }
                    continue;
                }
                JSONObject target = targets.getJSONObject(0);
                File image = new File(target.getString("executable"));
                if (!image.isAbsolute()) {
                    throw new JSONException("An installed executable path is relative.");
                }
                next.setProperty(KEY_SOURCE, "Installed");
                next.setProperty(KEY_INSTALLED_PATH, relative(virtualRoot, image));
                next.remove(KEY_REMOVED);
                next.remove(KEY_NO_TARGET);
                String title = entry.isNull("displayName") ? "" : entry.optString("displayName");
                applyCatalogValue(next, KEY_NAME, title.trim().isEmpty() ? target.getString("name") : title);
                applyCatalogValue(next, KEY_ARGUMENTS, target.getString("arguments"));
                String working = target.isNull("workingDirectory") ? "" : target.optString("workingDirectory");
                if (!working.isEmpty()) {
                    String relative = relative(virtualRoot, new File(working));
                    working = relative.charAt(0) + ":\\" + (relative.length() == 1 ? "" : relative.substring(2).replace('/', '\\'));
                }
                applyCatalogValue(next, KEY_WORKING_DIRECTORY, working);
                if (!next.equals(previous)) {
                    updates.add(new java.util.AbstractMap.SimpleImmutableEntry<>(id, next));
                }
            }
        } catch (JSONException failure) {
            throw new IOException("Brovan returned an invalid installed-program catalog.", failure);
        }

        if (!isCurrent.getAsBoolean()) {
            return false;
        }
        boolean changed = !updates.isEmpty();
        for (Map.Entry<String, Properties> update : updates) {
            write(record(update.getKey()), update.getValue());
            installed.put(update.getKey(), update.getValue());
        }
        installedMissing.keySet().removeAll(presentProfiles);

        List<String> removed = new ArrayList<>();
        for (Map.Entry<String, Properties> entry : installed.entrySet()) {
            String id = entry.getKey();
            Properties values = entry.getValue();
            if (values.containsKey(KEY_REMOVED)) {
                removed.add(id);
            } else if (complete && !presentProfiles.contains(id)) {
                Long first = installedMissing.putIfAbsent(id, now);
                if (first != null && now - first >= REMOVAL_DELAY_MS) {
                    values.setProperty(KEY_REMOVED, Long.toString(System.currentTimeMillis()));
                    write(record(id), values);
                    installedMissing.remove(id);
                    removed.add(id);
                    changed = true;
                }
            }
        }
        long nextConfirmation = Long.MAX_VALUE;
        for (long since : installedMissing.values()) {
            nextConfirmation = Math.min(nextConfirmation, since + REMOVAL_DELAY_MS);
        }
        installedConfirmation = nextConfirmation;

        removed.sort(Comparator.comparing(id -> installed.get(id).getProperty(KEY_REMOVED)));
        for (int index = 0; index < removed.size() - MAX_REMOVED_INSTALLED; index++) {
            String id = removed.get(index);
            record(id).delete();
            runRecord(id).delete();
        }
        return changed;
    }

    private static String installedProfileId(String identity) {
        return UUID.nameUUIDFromBytes(identity.getBytes(StandardCharsets.UTF_8)).toString();
    }

    private static void applyCatalogValue(Properties values, String key, String value) {
        String catalogKey = CATALOG_PREFIX + key;
        if (values.getProperty(key, "").equals(values.getProperty(catalogKey, ""))) {
            values.setProperty(key, value);
        }
        values.setProperty(catalogKey, value);
    }

    Program update(String id, Map<String, String> changes) throws IOException {
        return locked(() -> {
            Properties values = read(record(id));
            for (Map.Entry<String, String> change : changes.entrySet()) {
                if (KEY_DIRECTORY.equals(change.getKey()) || KEY_LINKED_PATH.equals(change.getKey())
                        || KEY_SOURCE.equals(change.getKey())
                        || (installed(values) && KEY_EXECUTABLE.equals(change.getKey()))) {
                    throw new IOException("The program directory cannot be changed here.");
                }
                if (!values.getProperty(KEY_STORE, "").isEmpty() && (KEY_EXECUTABLE.equals(change.getKey())
                        || change.getKey().startsWith(KEY_STORE))) {
                    throw new IOException("A store game's program is set by its store.");
                }
                if (change.getValue() == null) {
                    values.remove(change.getKey());
                } else {
                    values.setProperty(change.getKey(), change.getValue());
                }
            }
            File executable = installed(values) ? child(virtualRoot, values.getProperty(KEY_INSTALLED_PATH, ""))
                    : child(programDirectory(values), values.getProperty(KEY_EXECUTABLE, ""));
            if (!executable.isFile()) {
                throw new IOException("Choose an executable in the program folder.");
            }
            String workingDirectory = values.getProperty(KEY_WORKING_DIRECTORY, "");
            if (!workingDirectory.isEmpty() && !workingDirectory.equals(".") && !isGuestPath(workingDirectory)
                    && !child(executable.getParentFile(), workingDirectory).isDirectory()) {
                throw new IOException("The start-in folder does not exist.");
            }
            if (values.getProperty(KEY_NAME, "").trim().isEmpty()) {
                throw new IOException("Enter a program name.");
            }
            write(record(id), values);
            return readProgram(id);
        });
    }

    private void migrate() throws IOException {
        File done = new File(store, "migrated");
        if (done.exists()) {
            return;
        }
        List<Program> existing = readPrograms();
        File[] directories = root.listFiles(File::isDirectory);
        if (directories == null) {
            if (root.exists()) {
                throw new IOException("Could not read imported program folders.");
            }
            directories = new File[0];
        }
        for (File directory : directories) {
            File legacy = new File(directory, MANIFEST);
            if (!legacy.isFile() && !new File(directory, MANIFEST + ".bak").isFile()) {
                continue;
            }
            Properties values = read(new AtomicFile(legacy));
            String executable = values.getProperty(KEY_EXECUTABLE);
            if (executable == null || !child(directory, executable).isFile()) {
                continue;
            }
            Program previous = null;
            for (Program program : existing) {
                if (program.directory().getCanonicalFile().equals(directory.getCanonicalFile())) {
                    previous = program;
                    break;
                }
            }
            String id = previous == null ? UUID.randomUUID().toString() : previous.id();
            File backup = new File(store, id + ".legacy");
            if (!backup.exists() && !new File(store, id + ".legacy.bak").exists()) {
                copyBackup(legacy, new AtomicFile(backup));
            }
            if (previous == null) {
                Properties migrated = new Properties();
                migrated.putAll(values);
                migrated.setProperty(KEY_DIRECTORY, directory.getName());
                write(record(id), migrated);
                existing.add(readProgram(id));
            }
            values.remove(KEY_NAME);
            values.remove(KEY_EXECUTABLE);
            values.remove(KEY_ARGUMENTS);
            values.remove(KEY_WORKING_DIRECTORY);
            for (String key : ProgramSettings.OVERRIDE_KEYS) {
                values.remove(key);
            }
            if (values.isEmpty()) {
                new AtomicFile(legacy).delete();
                if (legacy.exists()) {
                    throw new IOException("Could not remove the old program settings.");
                }
            } else {
                stripLegacySettings(legacy);
            }
        }
        if (!done.createNewFile() && !done.exists()) {
            throw new IOException("Could not finish migrating the program library.");
        }
    }

    static boolean hasStorageAccess(Context context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            return Environment.isExternalStorageManager();
        }
        return context.checkSelfPermission(android.Manifest.permission.READ_EXTERNAL_STORAGE)
                == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }

    ImportResult importFolder(Context context, Uri treeUri, boolean inPlace, ImportProgress progress) throws IOException {
        DocumentFile source = DocumentFile.fromTreeUri(context, treeUri);
        if (source == null || !source.isDirectory()) {
            throw new IOException("That is not a folder.");
        }

        if (inPlace) {
            File shared = sharedStoragePath(context, treeUri.getAuthority(), DocumentsContract.getTreeDocumentId(treeUri));
            if (shared == null || !shared.isDirectory() || shared.list() == null) {
                throw new IOException(context.getString(R.string.import_in_place_unavailable));
            }
            return new ImportResult(shared, findExecutables(shared), true, false);
        }

        List<TreeEntry> entries = new ArrayList<>();
        long total = scanTree(context.getContentResolver(), treeUri, DocumentsContract.getTreeDocumentId(treeUri),
                "", 0, entries, progress);
        checkSpace(context, total);

        File destination = allocate(source.getName());
        boolean complete = false;
        try {
            createDirectory(destination);
            Copier copier = new Copier(progress, total);
            for (TreeEntry item : entries) {
                File target = child(destination, item.path);
                if (item.uri == null) {
                    createDirectory(target);
                } else {
                    copier.copy(context, item.uri, target);
                }
            }
            complete = true;
        } finally {
            if (!complete) {
                delete(destination);
            }
        }
        return new ImportResult(destination, findExecutables(destination), false, false);
    }

    ImportResult importExecutable(Context context, Uri fileUri, boolean inPlace, ImportProgress progress) throws IOException {
        DocumentFile source = DocumentFile.fromSingleUri(context, fileUri);
        if (source == null || !source.isFile()) {
            throw new IOException("That is not a file.");
        }

        String fileName = source.getName();
        if (fileName == null) {
            throw new IOException("That file has no name.");
        }

        if (inPlace) {
            File shared = sharedStoragePath(context, fileUri.getAuthority(), DocumentsContract.getDocumentId(fileUri));
            File folder = shared == null ? null : shared.getParentFile();
            if (folder == null || !shared.isFile()) {
                throw new IOException(context.getString(R.string.import_in_place_unavailable));
            }
            List<String> executable = new ArrayList<>();
            executable.add(shared.getName());
            return new ImportResult(folder, executable, true, true);
        }

        long size = Math.max(0, source.length());
        checkSpace(context, size);

        File destination = allocate(stripExtension(fileName));
        boolean complete = false;
        try {
            createDirectory(destination);
            new Copier(progress, size).copy(context, source.getUri(), entry(destination, fileName));
            complete = true;
        } finally {
            if (!complete) {
                delete(destination);
            }
        }
        return new ImportResult(destination, findExecutables(destination), false, true);
    }

    Program commit(ImportResult result, String executableRelativePath) throws IOException {
        return locked(() -> {
            migrate();
            File directory = result.directory;
            if ((!result.linked && !child(root, directory.getName()).equals(directory.getCanonicalFile()))
                    || !child(directory, executableRelativePath).isFile()) {
                throw new IOException("The imported program is not in the library.");
            }
            String id = UUID.randomUUID().toString();
            Properties values = new Properties();
            if (result.linked) {
                values.setProperty(KEY_SOURCE, SOURCE_LINKED);
                values.setProperty(KEY_LINKED_PATH, directory.getCanonicalPath());
            } else {
                values.setProperty(KEY_DIRECTORY, directory.getName());
            }
            String fallback = result.singleFile ? stripExtension(new File(executableRelativePath).getName()) : directory.getName();
            values.setProperty(KEY_NAME, displayName(directory, executableRelativePath, fallback));
            values.setProperty(KEY_EXECUTABLE, executableRelativePath);
            write(record(id), values);
            return readProgram(id);
        });
    }

    private static String sizeKey(String directory, String hash, String operation) {
        return directory + "|" + hash + "|" + operation;
    }

    static long installedBytes(Program program) {
        String key = sizeKey(program.directory().getName(), program.storeHash(), program.storeOperation());
        long revision;
        synchronized (installedBytes) {
            Long known = installedBytes.get(key);
            if (known != null) {
                return known;
            }
            revision = sizeRevision;
        }
        long measured = walk(program.directory(), true);
        synchronized (installedBytes) {
            if (measured >= 0 && revision == sizeRevision) {
                installedBytes.put(key, measured);
            }
        }
        return measured;
    }

    static long folderBytes(File root) {
        return Math.max(0, walk(root, false));
    }

    private static long walk(File root, boolean installedOnly) {
        long total = 0;
        boolean complete = true;
        ArrayDeque<File> pending = new ArrayDeque<>();
        pending.add(root);
        while (!pending.isEmpty()) {
            File directory = pending.poll();
            File[] children = directory.listFiles();
            if (children == null) {
                complete = false;
                continue;
            }
            for (File child : children) {
                if (child.isDirectory()) {
                    if (!installedOnly || directory != root || !INSTALL_STATE.equalsIgnoreCase(child.getName())) {
                        pending.add(child);
                    }
                } else {
                    total += child.length();
                }
            }
        }
        return complete || !installedOnly ? total : -1;
    }

    // Imported folder names never contain '+', so a store game's folder cannot be an imported program's.
    File storeDirectory(String store, String app, String request) {
        return new File(root, store + "+" + sanitize(app) + "+" + request.substring(0, Math.min(8, request.length())));
    }

    File programFolder(String name) throws IOException {
        File folder = child(root, name);
        if (!folder.getParentFile().getCanonicalFile().equals(root.getCanonicalFile())) {
            throw new IOException("The game folder is outside the library.");
        }
        return folder;
    }

    Program findStoreGame(String store, String app) throws IOException {
        for (Program program : list()) {
            if (store.equals(program.store()) && app.equals(program.storeApp())) {
                return program;
            }
        }
        return null;
    }

    static final class StoreBuild {
        String executable = "";
        String arguments = "";
        String directory = "";
        String mayNeedSteam = "";
        String space = "";
        String item = "";
        String hash = "";
        String version = "";
        String operation = "";

        static StoreBuild from(org.json.JSONObject reply) {
            StoreBuild build = new StoreBuild();
            build.executable = reply.optString("launchExe");
            build.arguments = reply.optString("launchCommand");
            build.directory = reply.optString("launchDirectory");
            build.mayNeedSteam = reply.optString("mayNeedSteam");
            build.space = reply.optString("namespace");
            build.item = reply.optString("item");
            build.hash = reply.optString("hash");
            build.version = reply.optString("version");
            build.operation = reply.optString("operation");
            return build;
        }
    }

    Program commitStoreGame(File directory, StoreBuild build, String title, String store, String app, String space,
                            String item) throws IOException {
        return locked(() -> {
            migrate();
            if (!child(root, directory.getName()).equals(directory.getCanonicalFile())
                    || !child(directory, build.executable).isFile()) {
                throw new IOException("The installed game is not in the library.");
            }
            String id = null;
            for (Program existing : readPrograms()) {
                if (store.equals(existing.store()) && app.equals(existing.storeApp())) {
                    id = existing.id();
                    break;
                }
            }
            Properties values = id == null ? new Properties() : read(record(id));
            if (id == null) {
                values.setProperty(KEY_NAME, title);
            }
            values.setProperty(KEY_DIRECTORY, directory.getName());
            values.setProperty(KEY_EXECUTABLE, build.executable);
            values.setProperty(KEY_STORE, store);
            values.setProperty(KEY_STORE_APP, app);
            values.setProperty(KEY_STORE_ARGUMENTS, build.arguments);
            values.setProperty(KEY_STORE_LAUNCH, "true");
            values.setProperty(KEY_STORE_DIRECTORY, build.directory);
            values.setProperty(KEY_STORE_MAY_NEED_STEAM, build.mayNeedSteam);
            values.setProperty(KEY_STORE_NAMESPACE, build.space.isEmpty() ? space : build.space);
            values.setProperty(KEY_STORE_ITEM, build.item.isEmpty() ? item : build.item);
            if (!build.version.isEmpty() || !build.hash.equalsIgnoreCase(values.getProperty(KEY_STORE_HASH, ""))) {
                values.setProperty(KEY_STORE_VERSION, build.version);
            }
            values.setProperty(KEY_STORE_HASH, build.hash);
            values.setProperty(KEY_STORE_OPERATION, build.operation);
            if (build.hash.equalsIgnoreCase(values.getProperty(KEY_STORE_LATEST_HASH, ""))) {
                values.remove(KEY_STORE_LATEST_HASH);
                values.remove(KEY_STORE_LATEST_VERSION);
            }
            id = id == null ? UUID.randomUUID().toString() : id;
            write(record(id), values);
            return readProgram(id);
        });
    }

    static final class LaunchRefusedException extends IOException {
        final String state;

        LaunchRefusedException(String state) {
            super(state);
            this.state = state;
        }
    }

    static String stateKind(String state) {
        int space = state.indexOf(' ');
        return space < 0 ? state : state.substring(0, space);
    }

    String reserveLaunch(String id) throws IOException {
        return locked(() -> {
            Properties values = read(record(id));
            String state = values.getProperty(KEY_STORE_STATE, "");
            if (!state.isEmpty()) {
                throw new LaunchRefusedException(stateKind(state));
            }
            Properties run = readRun(id);
            String token = UUID.randomUUID().toString();
            run.setProperty(RUN_RESERVATION, token);
            run.setProperty(RUN_RESERVED_AT, Long.toString(System.currentTimeMillis()));
            run.setProperty(RUN_RESERVED_HASH, values.getProperty(KEY_STORE_HASH, ""));
            write(runRecord(id), run);
            return token;
        });
    }

    void releaseLaunch(String id, String reservation) throws IOException {
        locked(() -> {
            Properties run = readRun(id);
            if (reservation.equals(run.getProperty(RUN_RESERVATION))) {
                run.remove(RUN_RESERVATION);
                write(runRecord(id), run);
            }
            return null;
        });
    }

    private static boolean reservedNow(Properties run) {
        long at = parseLong(run.getProperty(RUN_RESERVED_AT, "0"));
        long age = System.currentTimeMillis() - at;
        return run.containsKey(RUN_RESERVATION) && age >= 0 && age <= RESERVATION_MS;
    }

    // kind operation token pid start. A dash means the operation holds no live claim.
    private static String stateOf(String kind, String operation, String token) {
        return kind + " " + operation + " " + token + " " + owner();
    }

    private static String statePart(String state, int index) {
        String[] parts = state.split(" ");
        return index < parts.length ? parts[index] : "";
    }

    private boolean guestsGone(String id) throws IOException {
        Set<Integer> guests = allGuestPids(context);
        return guests != null && guests.isEmpty() && !reservedNow(readRun(id));
    }

    private static boolean unclaimed(String state) {
        return "-".equals(statePart(state, 2)) || abandoned(state);
    }

    String beginMutation(String id, String kind, String operation) throws IOException {
        return locked(() -> {
            Properties values = read(record(id));
            String state = values.getProperty(KEY_STORE_STATE, "");
            boolean free = state.isEmpty()
                    || STATE_NEEDS_REPAIR.equals(stateKind(state))
                    && (STATE_REPAIRING.equals(kind) || REMOVE.equals(operation))
                    || operation.equals(statePart(state, 1)) && unclaimed(state);
            if (!free || !guestsGone(id)) {
                return null;
            }
            String token = UUID.randomUUID().toString();
            values.setProperty(KEY_STORE_STATE, stateOf(kind, operation, token));
            write(record(id), values);
            return token;
        });
    }

    void endMutation(String id, String token, String leave) throws IOException {
        locked(() -> {
            Properties values = read(record(id));
            String state = values.getProperty(KEY_STORE_STATE, "");
            if (!token.equals(statePart(state, 2))) {
                return null;
            }
            if (leave.isEmpty()) {
                values.remove(KEY_STORE_STATE);
            } else {
                values.setProperty(KEY_STORE_STATE, stateOf(leave, statePart(state, 1), "-"));
            }
            write(record(id), values);
            return null;
        });
    }

    void clearState(String id, String operation) throws IOException {
        locked(() -> {
            Properties values = read(record(id));
            String state = values.getProperty(KEY_STORE_STATE, "");
            if (operation.equals(statePart(state, 1)) && unclaimed(state)) {
                values.remove(KEY_STORE_STATE);
                write(record(id), values);
            }
            return null;
        });
    }

    void markNeedsRepair(String id, String operation) throws IOException {
        locked(() -> {
            Properties values = read(record(id));
            String state = values.getProperty(KEY_STORE_STATE, "");
            if (state.isEmpty() || STATE_NEEDS_REPAIR.equals(stateKind(state)) || abandoned(state)
                    || operation.equals(statePart(state, 1)) && unclaimed(state)) {
                values.setProperty(KEY_STORE_STATE, stateOf(STATE_NEEDS_REPAIR, operation, "-"));
                write(record(id), values);
            }
            return null;
        });
    }

    static boolean abandoned(String state) {
        return !state.isEmpty() && !state.endsWith(" " + owner()) && !STATE_NEEDS_REPAIR.equals(stateKind(state));
    }

    private static boolean installRecord(File path) {
        for (File part = path; part != null; part = part.getParentFile()) {
            if (INSTALL_STATE.equalsIgnoreCase(part.getName())) {
                return true;
            }
        }
        return false;
    }

    private static boolean overlaps(File root, File[] paths) throws IOException {
        for (File path : paths) {
            if (within(root, path) || within(path, root)) {
                return true;
            }
        }
        return false;
    }

    static boolean filesChanging(File root) throws IOException {
        synchronized (STORE_GATE) {
            for (File[] paths : FILES_CHANGES.values()) {
                if (overlaps(root, paths)) {
                    return true;
                }
            }
            return false;
        }
    }

    String beginFilesChange(File path, File destination) throws IOException {
        return locked(() -> {
            File[] paths = destination == null ? new File[] { path } : new File[] { path, destination };
            for (File affected : paths) {
                if (installRecord(affected) || installRecord(affected.getCanonicalFile())) {
                    return null;
                }
            }
            for (StoreDownloads.Entry entry : StoreDownloads.entries(context)) {
                if (entry.holdsRoot() && overlaps(entry.root(this), paths)) {
                    return null;
                }
            }
            List<String> claimed = new ArrayList<>();
            for (Program program : readPrograms()) {
                if (program.store().isEmpty()) {
                    continue;
                }
                File directory = program.directory();
                boolean holds = within(directory, path);
                if (!holds && !within(path, directory)) {
                    continue;
                }
                if (holds && destination != null) {
                    return null;
                }
                if (!read(record(program.id())).getProperty(KEY_STORE_STATE, "").isEmpty() || !guestsGone(program.id())) {
                    return null;
                }
                claimed.add(program.id());
            }
            String token = UUID.randomUUID().toString();
            try {
                for (String id : claimed) {
                    Properties values = read(record(id));
                    values.setProperty(KEY_STORE_STATE, stateOf(STATE_FILES, STATE_FILES, token));
                    write(record(id), values);
                }
            } catch (IOException | RuntimeException failure) {
                try {
                    releaseFiles(claimed, token);
                } catch (IOException rollback) {
                    failure.addSuppressed(rollback);
                }
                throw failure;
            }
            FILES_CHANGES.put(token, paths);
            return token;
        });
    }

    private void releaseFiles(Iterable<String> ids, String token) throws IOException {
        IOException problem = null;
        for (String id : ids) {
            try {
                Properties values = read(record(id));
                if (token.equals(statePart(values.getProperty(KEY_STORE_STATE, ""), 2))) {
                    synchronized (installedBytes) {
                        sizeRevision++;
                        installedBytes.remove(sizeKey(values.getProperty(KEY_DIRECTORY), values.getProperty(KEY_STORE_HASH, ""),
                                values.getProperty(KEY_STORE_OPERATION, "")));
                    }
                    values.remove(KEY_STORE_STATE);
                    write(record(id), values);
                }
            } catch (IOException failure) {
                problem = failure;
            }
        }
        if (problem != null) {
            throw problem;
        }
    }

    void endFilesChange(String token) throws IOException {
        synchronized (STORE_GATE) {
            FILES_CHANGES.remove(token);
        }
        locked(() -> {
            releaseFiles(profileIds(), token);
            return null;
        });
    }

    void settleAbandoned(String id, String seen, String replacement) throws IOException {
        locked(() -> {
            Properties values = read(record(id));
            if (!seen.equals(values.getProperty(KEY_STORE_STATE, ""))) {
                return null;
            }
            if (replacement.isEmpty()) {
                values.remove(KEY_STORE_STATE);
            } else {
                values.setProperty(KEY_STORE_STATE, stateOf(replacement, statePart(seen, 1), "-"));
            }
            write(record(id), values);
            return null;
        });
    }

    private static String owner() {
        return android.os.Process.myPid() + " " + android.os.Process.getStartElapsedRealtime();
    }

    boolean storeFolderBusy(File programRoot) throws IOException {
        return locked(() -> {
            for (Program program : readPrograms()) {
                if (!program.store().isEmpty() && program.directory().getCanonicalFile().equals(programRoot.getCanonicalFile())) {
                    return !read(record(program.id())).getProperty(KEY_STORE_STATE, "").isEmpty();
                }
            }
            return false;
        });
    }

    long beginCheck(String id) throws IOException {
        return locked(() -> {
            Properties values = read(record(id));
            long next = parseLong(values.getProperty(KEY_STORE_CHECK, "0")) + 1;
            values.setProperty(KEY_STORE_CHECK, Long.toString(next));
            write(record(id), values);
            return next;
        });
    }

    boolean finishCheck(String id, long check, String directory, String installed, String latest, String latestVersion)
            throws IOException {
        return locked(() -> {
            Properties values = read(record(id));
            if (parseLong(values.getProperty(KEY_STORE_CHECK, "0")) != check
                    || !directory.equals(values.getProperty(KEY_DIRECTORY, ""))
                    || !values.getProperty(KEY_STORE_STATE, "").isEmpty() || installed.isEmpty()) {
                return false;
            }
            String recorded = values.getProperty(KEY_STORE_HASH, "");
            if (recorded.isEmpty()) {
                values.setProperty(KEY_STORE_HASH, installed);
            } else if (!recorded.equalsIgnoreCase(installed)) {
                return false;
            }
            values.setProperty(KEY_STORE_CHECKED, Long.toString(System.currentTimeMillis()));
            if (latest.isEmpty() || latest.equalsIgnoreCase(installed)) {
                values.remove(KEY_STORE_LATEST_HASH);
                values.remove(KEY_STORE_LATEST_VERSION);
                if (!latestVersion.isEmpty() && values.getProperty(KEY_STORE_VERSION, "").isEmpty()) {
                    values.setProperty(KEY_STORE_VERSION, latestVersion);
                }
            } else {
                values.setProperty(KEY_STORE_LATEST_HASH, latest);
                values.setProperty(KEY_STORE_LATEST_VERSION, latestVersion);
            }
            write(record(id), values);
            return true;
        });
    }

    void fillLaunch(String id, String directory, String hash, String executable, String arguments) throws IOException {
        locked(() -> {
            Properties values = read(record(id));
            String recorded = values.getProperty(KEY_STORE_HASH, "");
            if (!directory.equals(values.getProperty(KEY_DIRECTORY, "")) || !values.getProperty(KEY_STORE_STATE, "").isEmpty()
                    || values.containsKey(KEY_STORE_LAUNCH) || hash.isEmpty() || executable.isEmpty()
                    || !recorded.isEmpty() && !recorded.equalsIgnoreCase(hash)
                    || !child(child(root, directory), executable).isFile()) {
                return null;
            }
            values.setProperty(KEY_EXECUTABLE, executable);
            values.setProperty(KEY_STORE_ARGUMENTS, arguments);
            values.setProperty(KEY_STORE_LAUNCH, "true");
            values.setProperty(KEY_STORE_HASH, hash);
            write(record(id), values);
            return null;
        });
    }

    void fillStoreDetails(String id, String space, String item) throws IOException {
        locked(() -> {
            Properties values = read(record(id));
            boolean changed = false;
            if (values.getProperty(KEY_STORE_NAMESPACE, "").isEmpty() && !space.isEmpty()) {
                values.setProperty(KEY_STORE_NAMESPACE, space);
                changed = true;
            }
            if (values.getProperty(KEY_STORE_ITEM, "").isEmpty() && !item.isEmpty()) {
                values.setProperty(KEY_STORE_ITEM, item);
                changed = true;
            }
            if (changed) {
                write(record(id), values);
            }
            return null;
        });
    }

    void remove(Program program) throws IOException {
        if (program.installed()) {
            throw new IOException("Installed programs are managed by the Windows guest.");
        }
        if (!program.store().isEmpty()) {
            removeStoreGame(program);
            return;
        }
        if (program.linked()) {
            locked(() -> {
                deleteRecords(program.id());
                return null;
            });
            return;
        }
        delete(program.directory());
        if (program.directory().exists()) {
            throw new IOException("Some program files could not be deleted.");
        }
        filesRemoved(program.directory());
    }

    private void removeStoreGame(Program program) throws IOException {
        if (StoreDownloads.holdsRoot(context, program.store(), program.storeApp())) {
            throw new IOException(context.getString(R.string.store_remove_download));
        }
        String token = beginMutation(program.id(), STATE_FILES, REMOVE);
        if (token == null) {
            throw new IOException(context.getString(R.string.store_folder_busy));
        }
        delete(program.directory());
        if (program.directory().exists()) {
            endMutation(program.id(), token, STATE_NEEDS_REPAIR);
            throw new IOException("Some program files could not be deleted.");
        }
        filesRemoved(program.directory());
    }

    void discard(ImportResult result) {
        if (!result.linked) {
            delete(result.directory);
        }
    }

    void filesRemoved(File target) throws IOException {
        locked(() -> {
            for (Program program : readPrograms()) {
                if (!program.installed() && within(program.directory(), target) && !program.directory().exists()) {
                    deleteRecords(program.id());
                }
            }
            return null;
        });
    }

    private void deleteRecords(String id) throws IOException {
        record(id).delete();
        runRecord(id).delete();
        new AtomicFile(new File(store, id + ".legacy")).delete();
    }

    void renamed(File source, File destination) throws IOException {
        locked(() -> {
            for (String id : profileIds()) {
                AtomicFile record = record(id);
                Properties values = read(record);
                if (installed(values) || linked(values)) {
                    continue;
                }
                File directory = child(root, values.getProperty(KEY_DIRECTORY, ""));
                File executable = child(directory, values.getProperty(KEY_EXECUTABLE, ""));
                boolean changed = false;
                if (within(directory, source)) {
                    values.setProperty(KEY_DIRECTORY, relative(root, replaceRoot(directory, source, destination)));
                    changed = true;
                } else {
                    if (within(executable, source)) {
                        values.setProperty(KEY_EXECUTABLE,
                                relative(directory, replaceRoot(executable, source, destination)));
                        changed = true;
                    }
                    String start = values.getProperty(KEY_WORKING_DIRECTORY, "");
                    File imageDirectory = executable.getParentFile();
                    if (!start.isEmpty() && !start.equals(".") && !isGuestPath(start)
                            && !within(imageDirectory, source) && within(child(imageDirectory, start), source)) {
                        values.setProperty(KEY_WORKING_DIRECTORY,
                                relative(imageDirectory, replaceRoot(child(imageDirectory, start), source, destination)));
                        changed = true;
                    }
                }
                if (changed) {
                    write(record, values);
                }
            }
            return null;
        });
    }

    private static File replaceRoot(File path, File source, File destination) throws IOException {
        String tail = path.getCanonicalPath().substring(source.getCanonicalPath().length());
        return new File(destination.getCanonicalPath() + tail);
    }

    static boolean isGuestPath(String path) {
        return path.startsWith("\\\\") || (path.length() >= 3 && Character.isLetter(path.charAt(0))
                && path.charAt(1) == ':' && (path.charAt(2) == '\\' || path.charAt(2) == '/'));
    }

    static File child(File directory, String relative) throws IOException {
        File base = directory.getCanonicalFile();
        File result = new File(base, relative).getCanonicalFile();
        if (relative.isEmpty() || !within(result, base) || result.equals(base)) {
            throw new IOException("The path must stay inside the program folder.");
        }
        return result;
    }

    private static File entry(File directory, String name) throws IOException {
        checkPlainName(name);
        return child(directory, name);
    }

    private static void checkPlainName(String name) throws IOException {
        if (name.isEmpty() || name.equals(".") || name.equals("..")
                || name.indexOf('/') >= 0 || name.indexOf('\0') >= 0) {
            throw new IOException("The name " + name + " is not a plain file name.");
        }
    }

    private static boolean within(File file, File parent) throws IOException {
        String path = file.getCanonicalPath();
        String base = parent.getCanonicalPath();
        return path.equals(base) || path.startsWith(base + File.separator);
    }

    private static String relative(File root, File child) throws IOException {
        if (!within(child, root) || child.getCanonicalFile().equals(root.getCanonicalFile())) {
            throw new IOException("The path is outside the library.");
        }
        return child.getCanonicalPath().substring(root.getCanonicalPath().length() + 1);
    }

    String beginRun(String id, int pid, String reservation) throws IOException {
        return beginRun(id, pid, reservation, "");
    }

    // A run through a store's client has no process of its own, its session stands for it.
    String beginRun(String id, int pid, String reservation, String clientSession) throws IOException {
        return locked(() -> {
            Properties values = read(record(id));
            Properties previous = readRun(id);
            if (!values.getProperty(KEY_STORE, "").isEmpty()) {
                String reservedHash = previous.getProperty(RUN_RESERVED_HASH, "");
                if (reservation == null || !reservation.equals(previous.getProperty(RUN_RESERVATION))
                        || !reservedNow(previous)
                        || !reservedHash.isEmpty() && !reservedHash.equals(values.getProperty(KEY_STORE_HASH, ""))) {
                    throw new LaunchRefusedException("expired");
                }
                String state = values.getProperty(KEY_STORE_STATE, "");
                if (!state.isEmpty()) {
                    throw new LaunchRefusedException(stateKind(state));
                }
            }
            String token = UUID.randomUUID().toString();
            Properties run = new Properties();
            run.setProperty("token", token);
            run.setProperty("pid", Integer.toString(pid));
            run.setProperty("started", Long.toString(System.currentTimeMillis()));
            run.setProperty("running", "true");
            run.setProperty(KEY_SESSIONS, previous.getProperty(KEY_SESSIONS, ""));
            run.setProperty(RUN_CLIENT_SESSION, clientSession);
            run.setProperty(RUN_CLIENT_START, previous.getProperty(RUN_CLIENT_START, ""));
            write(runRecord(id), run);
            return token;
        });
    }

    void recordSession(String id, String token, String session) throws IOException {
        if (session == null || session.isEmpty() || session.indexOf(',') >= 0) {
            return;
        }
        locked(() -> {
            Properties run = readRun(id);
            if (!token.equals(run.getProperty("token"))) {
                return null;
            }
            List<String> sessions = new ArrayList<>();
            sessions.add(session);
            for (String earlier : run.getProperty(KEY_SESSIONS, "").split(",")) {
                if (!earlier.isEmpty() && !earlier.equals(session) && sessions.size() < MAX_SESSIONS) {
                    sessions.add(earlier);
                }
            }
            run.setProperty(KEY_SESSIONS, String.join(",", sessions));
            write(runRecord(id), run);
            return null;
        });
    }

    String runToken(String id) throws IOException {
        return locked(() -> readRun(id).getProperty("token", ""));
    }

    void recordCloud(String id, String token, String state) throws IOException {
        locked(() -> {
            Properties run = readRun(id);
            if (token.equals(run.getProperty("token"))) {
                run.setProperty(RUN_CLOUD, state);
                write(runRecord(id), run);
            }
            return null;
        });
    }

    long clientStartMs(String id) throws IOException {
        return locked(() -> parseLong(readRun(id).getProperty(RUN_CLIENT_START)));
    }

    void recordClientStart(String id, String token, long milliseconds) throws IOException {
        locked(() -> {
            Properties run = readRun(id);
            if (token.equals(run.getProperty("token"))) {
                run.setProperty(RUN_CLIENT_START, Long.toString(milliseconds));
                write(runRecord(id), run);
            }
            return null;
        });
    }

    void finishRun(String id, String token, String failure) throws IOException {
        locked(() -> {
            Properties run = readRun(id);
            if (!token.equals(run.getProperty("token"))) {
                return null;
            }
            run.setProperty("running", "false");
            run.setProperty("failure", failure == null ? "" : failure);
            if (failure != null) {
                run.setProperty(KEY_NEW_FAILURE, Long.toString(System.currentTimeMillis()));
            }
            write(runRecord(id), run);
            return null;
        });
    }

    static final String KEY_LOW_MEMORY_EXIT = "low_memory_exit";
    static final String KEY_NEW_FAILURE = "new_failure";

    static ApplicationExitInfo exitInfo(Context context, int pid, long since) {
        ActivityManager manager = context.getSystemService(ActivityManager.class);
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R || pid == 0 || manager == null) {
            return null;
        }
        for (ApplicationExitInfo info : manager.getHistoricalProcessExitReasons(null, 0, 32)) {
            if (info.getPid() == pid && info.getTimestamp() >= since) {
                return info;
            }
        }
        return null;
    }

    static Set<Integer> activeGuestPids(Context context) {
        return guestPids(context, false);
    }

    static Set<Integer> allGuestPids(Context context) {
        return guestPids(context, true);
    }

    private static Set<Integer> guestPids(Context context, boolean children) {
        ActivityManager manager = context.getSystemService(ActivityManager.class);
        List<ActivityManager.RunningAppProcessInfo> running = manager == null ? null : manager.getRunningAppProcesses();
        if (running == null) {
            return null;
        }

        String guestName = context.getPackageName() + ":guest";
        Set<Integer> active = new HashSet<>();
        for (ActivityManager.RunningAppProcessInfo process : running) {
            if (guestName.equals(process.processName)
                    || (children && process.processName != null && process.processName.startsWith(guestName))) {
                active.add(process.pid);
            }
        }
        return active;
    }

    void checkRuns() throws IOException {
        locked(() -> {
            Set<Integer> activePids = activeGuestPids(context);
            if (activePids == null) {
                return null;
            }
            for (Program program : readPrograms()) {
                Properties run = readRun(program.id());
                if (!Boolean.parseBoolean(run.getProperty("running"))
                        || ClientSession.owns(context, run.getProperty(RUN_CLIENT_SESSION, ""))) {
                    continue;
                }
                int pid;
                try {
                    pid = Integer.parseInt(run.getProperty("pid", "0"));
                } catch (NumberFormatException invalid) {
                    throw new IOException("The last run record could not be read.", invalid);
                }
                if (!activePids.contains(pid)) {
                    run.setProperty("running", "false");
                    run.setProperty("failure", "The program stopped without reporting an exit.");
                    ApplicationExitInfo exit = exitInfo(context, pid, parseLong(run.getProperty("started")));
                    if (exit != null && exit.getReason() == ApplicationExitInfo.REASON_LOW_MEMORY
                            && exit.getImportance() <= ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE) {
                        run.setProperty(KEY_LOW_MEMORY_EXIT, "true");
                    } else if (exit != null) {
                        run.setProperty(KEY_NEW_FAILURE, Long.toString(exit.getTimestamp()));
                    } else if (parseLong(run.getProperty("started")) > System.currentTimeMillis() - SystemClock.elapsedRealtime()) {
                        run.setProperty(KEY_NEW_FAILURE, Long.toString(System.currentTimeMillis()));
                    }
                    write(runRecord(program.id()), run);
                }
            }
            return null;
        });
    }

    boolean clearRunMark(String id, String key) throws IOException {
        return locked(() -> {
            Properties run = readRun(id);
            if (run.remove(key) == null) {
                return false;
            }
            write(runRecord(id), run);
            return true;
        });
    }

    static long parseLong(String value) {
        try {
            return value == null ? 0 : Long.parseLong(value);
        } catch (NumberFormatException damaged) {
            return 0;
        }
    }

    private Properties readRun(String id) throws IOException {
        AtomicFile file = runRecord(id);
        try {
            return read(file);
        } catch (FileNotFoundException absent) {
            File base = file.getBaseFile();
            if (base.exists() || new File(base.getPath() + ".bak").exists()) {
                throw absent;
            }
            return new Properties();
        }
    }

    private AtomicFile record(String id) throws IOException {
        checkId(id);
        return new AtomicFile(new File(store, id + ".properties"));
    }

    private AtomicFile runRecord(String id) throws IOException {
        checkId(id);
        return new AtomicFile(new File(store, id + ".run"));
    }

    private static void checkId(String id) throws IOException {
        try {
            if (id == null || !UUID.fromString(id).toString().equals(id)) {
                throw new IllegalArgumentException();
            }
        } catch (IllegalArgumentException invalid) {
            throw new IOException("The program ID is invalid.", invalid);
        }
    }

    private static Properties read(AtomicFile file) throws IOException {
        Properties values = new Properties();
        try (InputStream input = file.openRead()) {
            values.load(input);
        } catch (IllegalArgumentException invalid) {
            throw new IOException("The program profile could not be read.", invalid);
        }
        return values;
    }

    private static void write(AtomicFile file, Properties values) throws IOException {
        FileOutputStream output = file.startWrite();
        try {
            values.store(output, null);
            file.finishWrite(output);
        } catch (IOException | RuntimeException failure) {
            file.failWrite(output);
            throw failure;
        }
        if (!read(file).equals(values)) {
            throw new IOException("The program settings were not saved.");
        }
    }

    private static void copyBackup(File source, AtomicFile destination) throws IOException {
        FileOutputStream output = destination.startWrite();
        try (InputStream input = new FileInputStream(source)) {
            byte[] buffer = new byte[8192];
            int count;
            while ((count = input.read(buffer)) != -1) {
                output.write(buffer, 0, count);
            }
            destination.finishWrite(output);
        } catch (IOException | RuntimeException failure) {
            destination.failWrite(output);
            throw failure;
        }
    }

    private static void stripLegacySettings(File source) throws IOException {
        Set<String> keys = new HashSet<>();
        keys.add(KEY_NAME);
        keys.add(KEY_EXECUTABLE);
        keys.add(KEY_ARGUMENTS);
        keys.add(KEY_WORKING_DIRECTORY);
        java.util.Collections.addAll(keys, ProgramSettings.OVERRIDE_KEYS);
        String text = new String(Files.readAllBytes(source.toPath()), StandardCharsets.ISO_8859_1);
        String[] lines = text.split("(?<=\\n)|(?<=\\r)(?!\\n)");
        StringBuilder kept = new StringBuilder();
        for (int index = 0; index < lines.length; index++) {
            StringBuilder block = new StringBuilder(lines[index]);
            String trimmed = lines[index].trim();
            if (!trimmed.isEmpty() && !trimmed.startsWith("#") && !trimmed.startsWith("!")) {
                while (continued(lines[index]) && index + 1 < lines.length) {
                    block.append(lines[++index]);
                }
            }
            Properties entry = new Properties();
            entry.load(new StringReader(block.toString()));
            if (java.util.Collections.disjoint(entry.stringPropertyNames(), keys)) {
                kept.append(block);
            }
        }
        AtomicFile file = new AtomicFile(source);
        FileOutputStream output = file.startWrite();
        try {
            output.write(kept.toString().getBytes(StandardCharsets.ISO_8859_1));
            file.finishWrite(output);
        } catch (IOException | RuntimeException failure) {
            file.failWrite(output);
            throw failure;
        }
    }

    private static boolean continued(String line) {
        int end = line.length();
        while (end != 0 && (line.charAt(end - 1) == '\r' || line.charAt(end - 1) == '\n')) {
            end--;
        }
        int start = end;
        while (start != 0 && line.charAt(start - 1) == '\\') {
            start--;
        }
        return (end - start) % 2 != 0;
    }

    private interface StoreAction<T> {
        T run() throws IOException;
    }

    private <T> T locked(StoreAction<T> action) throws IOException {
        synchronized (STORE_GATE) {
            try (RandomAccessFile lockFile = new RandomAccessFile(new File(store, ".lock"), "rw");
                 FileLock held = lockFile.getChannel().lock()) {
                return action.run();
            }
        }
    }

    private File allocate(String preferredName) {
        String base = sanitize(preferredName);
        File candidate = new File(root, base);

        for (int suffix = 2; candidate.exists(); suffix++) {
            candidate = new File(root, base + " (" + suffix + ")");
        }

        return candidate;
    }

    private static void createDirectory(File directory) throws IOException {
        if (!directory.mkdirs() && !directory.isDirectory()) {
            throw new IOException("Could not create " + directory);
        }
    }

    private static void checkSpace(Context context, long bytes) throws IOException {
        long free = context.getFilesDir().getUsableSpace();
        if (bytes > free) {
            throw new IOException("Not enough storage. The program needs " + Formatter.formatShortFileSize(context, bytes)
                    + " and " + Formatter.formatShortFileSize(context, free) + " is free.");
        }
    }

    private static final String EXTERNAL_STORAGE_AUTHORITY = "com.android.externalstorage.documents";
    private static final String DOWNLOADS_AUTHORITY = "com.android.providers.downloads.documents";

    private static File sharedStoragePath(Context context, String authority, String document) throws IOException {
        File path = null;
        if (EXTERNAL_STORAGE_AUTHORITY.equals(authority)) {
            int colon = document.indexOf(':');
            File volume = colon < 0 ? null : storageVolume(context, document.substring(0, colon));
            if (volume != null) {
                String relative = document.substring(colon + 1);
                path = relative.isEmpty() ? volume : new File(volume, relative);
            }
        } else if (DOWNLOADS_AUTHORITY.equals(authority) && document.startsWith("raw:")) {
            path = new File(document.substring(4));
        }
        return path == null || !path.isAbsolute() ? null : path.getCanonicalFile();
    }

    private static File storageVolume(Context context, String id) {
        if ("primary".equalsIgnoreCase(id)) {
            return Environment.getExternalStorageDirectory();
        }
        StorageManager storage = context.getSystemService(StorageManager.class);
        if (storage == null) {
            return null;
        }
        for (StorageVolume volume : storage.getStorageVolumes()) {
            if (id.equalsIgnoreCase(volume.getUuid())) {
                return Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                        ? volume.getDirectory() : new File("/storage", volume.getUuid());
            }
        }
        return null;
    }

    private static long scanTree(ContentResolver resolver, Uri treeUri, String documentId, String prefix, int depth,
                                 List<TreeEntry> into, ImportProgress progress) throws IOException {
        if (depth > MAX_TREE_DEPTH) {
            throw new IOException("The folder is nested too deeply.");
        }
        if (!progress.proceed(0, -1)) {
            throw new ImportCancelled();
        }
        Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, documentId);
        String[] columns = {DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.COLUMN_SIZE};
        long total = 0;
        List<String[]> folders = new ArrayList<>();
        try (Cursor cursor = resolver.query(children, columns, null, null, null)) {
            if (cursor == null) {
                throw new IOException("Could not read the folder.");
            }
            while (cursor.moveToNext()) {
                String id = cursor.getString(0);
                String name = cursor.getString(1);
                if (id == null || name == null) {
                    continue;
                }
                checkPlainName(name);
                String path = prefix.isEmpty() ? name : prefix + "/" + name;
                if (DocumentsContract.Document.MIME_TYPE_DIR.equals(cursor.getString(2))) {
                    into.add(new TreeEntry(path, null));
                    folders.add(new String[]{id, path});
                } else {
                    into.add(new TreeEntry(path, DocumentsContract.buildDocumentUriUsingTree(treeUri, id)));
                    total += cursor.isNull(3) ? 0 : Math.max(0, cursor.getLong(3));
                }
            }
        }
        for (String[] folder : folders) {
            total += scanTree(resolver, treeUri, folder[0], folder[1], depth + 1, into, progress);
        }
        return total;
    }

    static void copyFile(Context context, Uri source, File destination) throws IOException {
        new Copier((done, total) -> true, 0).copy(context, source, destination);
    }

    interface ImportProgress {
        boolean proceed(long done, long total);
    }

    static final class ImportCancelled extends IOException {
        ImportCancelled() {
            super("The import was cancelled.");
        }
    }

    private static final class TreeEntry {
        final String path;
        final Uri uri;

        TreeEntry(String path, Uri uri) {
            this.path = path;
            this.uri = uri;
        }
    }

    private static final class Copier {
        private final ImportProgress progress;
        private final long total;
        private final byte[] buffer = new byte[COPY_BUFFER];
        private long done;

        Copier(ImportProgress progress, long total) {
            this.progress = progress;
            this.total = total;
        }

        void copy(Context context, Uri source, File destination) throws IOException {
            try (InputStream input = context.getContentResolver().openInputStream(source);
                 OutputStream output = new FileOutputStream(destination)) {
                if (input == null) {
                    throw new IOException("Could not read " + source);
                }

                int read;
                while ((read = input.read(buffer)) > 0) {
                    output.write(buffer, 0, read);
                    done += read;
                    report();
                }
            }
            report();
        }

        private void report() throws ImportCancelled {
            if (!progress.proceed(done, Math.max(total, done))) {
                throw new ImportCancelled();
            }
        }
    }

    static List<String> findExecutables(File directory) {
        List<String> executables = new ArrayList<>();
        collectExecutables(directory, "", 0, executables);
        executables.sort(Comparator.naturalOrder());
        return executables;
    }

    private static void collectExecutables(File directory, String prefix, int depth, List<String> into) {
        File[] entries = depth > MAX_TREE_DEPTH ? null : directory.listFiles();
        if (entries == null) {
            return;
        }

        for (File entry : entries) {
            String relative = prefix.isEmpty() ? entry.getName() : prefix + "/" + entry.getName();
            if (entry.isDirectory()) {
                collectExecutables(entry, relative, depth + 1, into);
            } else {
                String name = entry.getName().toLowerCase(Locale.ROOT);
                if (name.endsWith(".exe") || name.endsWith(".msi")) {
                    into.add(relative);
                }
            }
        }
    }

    private static String sanitize(String name) {
        if (name == null || name.trim().isEmpty()) {
            return "Program";
        }

        return name.replaceAll("[^A-Za-z0-9 ._-]", "_").trim();
    }

    // A launcher can carry its engine's name, so a resource name is used only when it matches the folder or file name.
    private static String displayName(File directory, String executableRelativePath, String fallback) throws IOException {
        String folder = nameKey(directory.getName());
        String file = nameKey(stripExtension(new File(executableRelativePath).getName()));
        String chosen = null;

        for (String candidate : ExeIcon.versionNames(child(directory, executableRelativePath))) {
            String key = candidate == null ? "" : nameKey(candidate);
            boolean same = key.length() >= MIN_NAME_KEY && (related(key, folder) || related(key, file));
            if (same && (chosen == null || candidate.length() < chosen.length())) {
                chosen = candidate;
            }
        }

        return chosen != null ? chosen : readableFolderName(fallback);
    }

    // Release folders use dots or underscores for spaces and end in a version, as in Name.Of.Game.v1.0.5.
    static String readableFolderName(String folder) {
        if (folder.indexOf(' ') >= 0) {
            return folder;
        }

        String[] words = folder.split("[._]+");
        if (words.length < 2) {
            return folder;
        }

        int end = words.length;
        for (int i = words.length - 1; i > 0; i--) {
            if (words[i].matches("[vV][0-9]+")) {
                end = i;
                break;
            }
        }

        StringBuilder name = new StringBuilder();
        for (int i = 0; i < end; i++) {
            if (words[i].isEmpty()) {
                continue;
            }
            if (name.length() > 0) {
                name.append(' ');
            }
            name.append(words[i]);
        }

        return name.length() > 0 ? name.toString() : folder;
    }

    private static boolean related(String key, String other) {
        return other.length() >= MIN_NAME_KEY && (key.startsWith(other) || other.startsWith(key));
    }

    private static String nameKey(String name) {
        StringBuilder key = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isLetterOrDigit(c)) {
                key.append(Character.toLowerCase(c));
            }
        }
        return key.toString();
    }

    private static String stripExtension(String name) {
        int dot = name.lastIndexOf('.');
        return dot > 0 ? name.substring(0, dot) : name;
    }

    static void delete(File file) {
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) {
                delete(child);
            }
        }

        file.delete();
    }

    static final class ImportResult {
        final File directory;
        final List<String> executables;
        final boolean linked;
        final boolean singleFile;

        ImportResult(File directory, List<String> executables, boolean linked, boolean singleFile) {
            this.directory = directory;
            this.executables = executables;
            this.linked = linked;
            this.singleFile = singleFile;
        }
    }
}
