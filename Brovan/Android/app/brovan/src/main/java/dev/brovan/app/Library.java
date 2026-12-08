package dev.brovan.app;

import android.content.Context;
import android.net.Uri;
import android.util.AtomicFile;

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
    private static final String MANIFEST = "program.properties";
    static final String KEY_NAME = "name";
    static final String KEY_EXECUTABLE = "executable";
    static final String KEY_ARGUMENTS = "arguments";
    static final String KEY_WORKING_DIRECTORY = "working_directory";
    private static final String KEY_DIRECTORY = "directory";
    static final String KEY_SOURCE = "source";
    private static final String KEY_INSTALLED_PATH = "installed_path";
    private static final String KEY_INSTALLED_ID = "installed_id";
    static final String KEY_REMOVED = "installed_removed";
    static final String KEY_NO_TARGET = "installed_no_target";
    private static final String CATALOG_PREFIX = "catalog_";
    private static final int MAX_REMOVED_INSTALLED = 128;
    private static final int MAX_INSTALLED = 3072;
    private static final long REMOVAL_DELAY_MS = 10000;
    private static final int MIN_NAME_KEY = 3;
    private static final Object STORE_GATE = new Object();

    private final File root;
    private final File store;
    private final File virtualRoot;
    private final Map<String, Long> installedMissing = new HashMap<>();
    private volatile long installedConfirmation = Long.MAX_VALUE;

    Library(Context context) {
        root = new File(context.getFilesDir(), ROOT);
        virtualRoot = new File(context.getFilesDir(), "VirtualFS");
        store = context.getDir("launcher", Context.MODE_PRIVATE);
    }

    List<Program> list() throws IOException {
        return locked(() -> {
            migrate();
            List<Program> programs = readPrograms();
            programs.removeIf(program -> !program.installed() && !program.directory().isDirectory());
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
            return new Program(id, executable.getParentFile(), values, readRun(id).getProperty("failure", ""));
        }
        String directory = values.getProperty(KEY_DIRECTORY);
        if (directory == null || values.getProperty(KEY_EXECUTABLE) == null) {
            throw new IOException("The program profile is incomplete.");
        }
        return new Program(id, child(root, directory), values, readRun(id).getProperty("failure", ""));
    }

    private static boolean installed(Properties values) {
        return "Installed".equals(values.getProperty(KEY_SOURCE));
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
                if (KEY_DIRECTORY.equals(change.getKey()) || (installed(values) && KEY_EXECUTABLE.equals(change.getKey()))) {
                    throw new IOException("The program directory cannot be changed here.");
                }
                if (change.getValue() == null) {
                    values.remove(change.getKey());
                } else {
                    values.setProperty(change.getKey(), change.getValue());
                }
            }
            File executable = installed(values) ? child(virtualRoot, values.getProperty(KEY_INSTALLED_PATH, ""))
                    : child(child(root, values.getProperty(KEY_DIRECTORY, "")), values.getProperty(KEY_EXECUTABLE, ""));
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

    /** Copies a whole folder, then reports the executables it contains so the caller can pick the entry. */
    ImportResult importFolder(Context context, Uri treeUri) throws IOException {
        DocumentFile source = DocumentFile.fromTreeUri(context, treeUri);
        if (source == null || !source.isDirectory()) {
            throw new IOException("That is not a folder.");
        }

        File destination = allocate(source.getName());
        copyTree(context, source, destination);
        return new ImportResult(destination, findExecutables(destination));
    }

    ImportResult importExecutable(Context context, Uri fileUri) throws IOException {
        DocumentFile source = DocumentFile.fromSingleUri(context, fileUri);
        if (source == null || !source.isFile()) {
            throw new IOException("That is not a file.");
        }

        String fileName = source.getName();
        if (fileName == null) {
            throw new IOException("That file has no name.");
        }

        File destination = allocate(stripExtension(fileName));
        if (!destination.mkdirs() && !destination.isDirectory()) {
            throw new IOException("Could not create " + destination);
        }

        copyFile(context, source.getUri(), entry(destination, fileName));
        return new ImportResult(destination, findExecutables(destination));
    }

    Program commit(File directory, String executableRelativePath) throws IOException {
        return locked(() -> {
            migrate();
            if (!child(root, directory.getName()).equals(directory.getCanonicalFile())
                    || !child(directory, executableRelativePath).isFile()) {
                throw new IOException("The imported program is not in the library.");
            }
            String id = UUID.randomUUID().toString();
            Properties values = new Properties();
            values.setProperty(KEY_DIRECTORY, directory.getName());
            values.setProperty(KEY_NAME, displayName(directory, executableRelativePath));
            values.setProperty(KEY_EXECUTABLE, executableRelativePath);
            write(record(id), values);
            return readProgram(id);
        });
    }

    void remove(Program program) throws IOException {
        if (program.installed()) {
            throw new IOException("Installed programs are managed by the Windows guest.");
        }
        delete(program.directory());
        if (program.directory().exists()) {
            throw new IOException("Some program files could not be deleted.");
        }
        filesRemoved(program.directory());
    }

    void discard(File directory) {
        delete(directory);
    }

    void filesRemoved(File target) throws IOException {
        locked(() -> {
            for (Program program : readPrograms()) {
                if (!program.installed() && within(program.directory(), target) && !program.directory().exists()) {
                    record(program.id()).delete();
                    runRecord(program.id()).delete();
                    new AtomicFile(new File(store, program.id() + ".legacy")).delete();
                }
            }
            return null;
        });
    }

    void renamed(File source, File destination) throws IOException {
        locked(() -> {
            for (String id : profileIds()) {
                AtomicFile record = record(id);
                Properties values = read(record);
                if (installed(values)) {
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
        if (name.indexOf('/') >= 0 || name.indexOf('\0') >= 0) {
            throw new IOException("The name " + name + " is not a plain file name.");
        }
        return child(directory, name);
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

    String beginRun(String id, int pid) throws IOException {
        return locked(() -> {
            read(record(id));
            String token = UUID.randomUUID().toString();
            Properties run = new Properties();
            run.setProperty("token", token);
            run.setProperty("pid", Integer.toString(pid));
            run.setProperty("started", Long.toString(System.currentTimeMillis()));
            run.setProperty("running", "true");
            write(runRecord(id), run);
            return token;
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
            write(runRecord(id), run);
            return null;
        });
    }

    void checkRuns(Set<Integer> activePids) throws IOException {
        locked(() -> {
            for (Program program : readPrograms()) {
                Properties run = readRun(program.id());
                if (!Boolean.parseBoolean(run.getProperty("running"))) {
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
                    write(runRecord(program.id()), run);
                }
            }
            return null;
        });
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

    private static void copyTree(Context context, DocumentFile source, File destination) throws IOException {
        if (!destination.mkdirs() && !destination.isDirectory()) {
            throw new IOException("Could not create " + destination);
        }

        for (DocumentFile child : source.listFiles()) {
            String name = child.getName();
            if (name == null) {
                continue;
            }

            File target = entry(destination, name);
            if (child.isDirectory()) {
                copyTree(context, child, target);
            } else {
                copyFile(context, child.getUri(), target);
            }
        }
    }

    static void copyFile(Context context, Uri source, File destination) throws IOException {
        try (InputStream input = context.getContentResolver().openInputStream(source);
             OutputStream output = new FileOutputStream(destination)) {
            if (input == null) {
                throw new IOException("Could not read " + source);
            }

            byte[] buffer = new byte[64 * 1024];
            int read;
            while ((read = input.read(buffer)) > 0) {
                output.write(buffer, 0, read);
            }
        }
    }

    static List<String> findExecutables(File directory) {
        List<String> executables = new ArrayList<>();
        collectExecutables(directory, "", executables);
        executables.sort(Comparator.naturalOrder());
        return executables;
    }

    private static void collectExecutables(File directory, String prefix, List<String> into) {
        File[] entries = directory.listFiles();
        if (entries == null) {
            return;
        }

        for (File entry : entries) {
            String relative = prefix.isEmpty() ? entry.getName() : prefix + "/" + entry.getName();
            if (entry.isDirectory()) {
                collectExecutables(entry, relative, into);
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
    private static String displayName(File directory, String executableRelativePath) throws IOException {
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

        return chosen != null ? chosen : readableFolderName(directory.getName());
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

        ImportResult(File directory, List<String> executables) {
            this.directory = directory;
            this.executables = executables;
        }
    }
}
