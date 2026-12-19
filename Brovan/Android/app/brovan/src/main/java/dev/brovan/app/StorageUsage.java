package dev.brovan.app;

import android.content.Context;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;

/** What Brovan keeps on this phone, grouped by what deleting it would mean. */
final class StorageUsage {
    private static final String TAG = "BrovanStorage";

    enum Group { PROGRAMS, CACHES, NEEDED, UNKNOWN }

    static final class Item {
        final Group group;
        final String name;
        final int summary;
        final int confirmTitle;
        final int confirmMessage;
        final long bytes;
        final File path;
        final Program program;

        Item(Group group, String name, int summary, int confirmTitle, int confirmMessage, long bytes, File path, Program program) {
            this.group = group;
            this.name = name;
            this.summary = summary;
            this.confirmTitle = confirmTitle;
            this.confirmMessage = confirmMessage;
            this.bytes = bytes;
            this.path = path;
            this.program = program;
        }
    }

    static final class Report {
        final List<Item> items = new ArrayList<>();
        long total;

        long total(Group group) {
            long sum = 0;
            for (Item item : items) {
                if (item.group == group) {
                    sum += item.bytes;
                }
            }
            return sum;
        }

        List<Item> of(Group group) {
            List<Item> found = new ArrayList<>();
            for (Item item : items) {
                if (item.group == group) {
                    found.add(item);
                }
            }
            return found;
        }
    }

    // Folders Brovan writes at the top of its files directory, as the native side and the launcher name them.
    private static final String[] SYSTEM = {"WindowsLibs", "SystemRoot", "WinReg", "apisetmap.bin"};
    private static final String[] WORKING = {"programs", "VirtualFS", "WindowsLibs", "SystemRoot", "WinReg", "apisetmap.bin",
            ".imagecache", ".jitcache", ".pipelinecache", "logs", "Sessions"};
    private static final Set<String> APP_FILES = new HashSet<>(Arrays.asList(
            "Sessions", "tmp", "profileInstalled", "settings.json", "brovan.env", "d3d-picks.json", "steam-approvals.json",
            "epic-library.json", "steam-library.json", "error_log.log", "Dump.txt", "dxvk.version", "dxvk.files",
            "virtualfs-assets.stamp"));

    private StorageUsage() {
    }

    // Off the main thread. Stops early, with a partial report, once cancelled says so.
    static Report measure(Context context, Library library, BooleanSupplier cancelled) {
        Report report = new Report();
        File files = context.getFilesDir();

        List<Program> listed;
        try {
            listed = library.list();
        } catch (IOException error) {
            Log.w(TAG, "The library could not be read: " + error.getMessage());
            listed = new ArrayList<>();
        }

        File programs = new File(files, "programs");
        Map<String, Program> byFolder = new HashMap<>();
        long installed = 0;
        for (Program program : listed) {
            if (program.installed()) {
                long bytes = size(program.directory(), cancelled);
                installed += bytes;
                report.items.add(new Item(Group.PROGRAMS, program.name(), 0, 0, 0, bytes, program.directory(), program));
            } else if (!program.linked()) {
                byFolder.put(canonical(program.directory()), program);
            }
        }
        // A folder in programs is a game's even without a record, so it is never offered for deletion here.
        File[] folders = programs.listFiles();
        for (File folder : folders == null ? new File[0] : folders) {
            Program program = byFolder.get(canonical(folder));
            report.items.add(new Item(Group.PROGRAMS, program != null ? program.name() : folder.getName(), 0, 0, 0,
                    size(folder, cancelled), folder, program));
        }

        report.items.add(cache(files, ".imagecache", R.string.storage_image_layouts, R.string.storage_image_layouts_summary,
                R.string.storage_image_layouts_title, R.string.storage_image_layouts_confirm, context, cancelled));
        report.items.add(cache(files, ".jitcache", R.string.storage_translated_code, R.string.storage_translated_code_summary,
                R.string.storage_translated_code_title, R.string.storage_translated_code_confirm, context, cancelled));
        report.items.add(cache(files, ".pipelinecache", R.string.storage_pipelines, R.string.storage_pipelines_summary,
                R.string.storage_pipelines_title, R.string.storage_pipelines_confirm, context, cancelled));
        report.items.add(cache(files, "logs", R.string.storage_logs, R.string.storage_logs_summary,
                R.string.storage_logs_title, R.string.storage_logs_confirm, context, cancelled));

        long system = 0;
        for (String name : SYSTEM) {
            system += size(new File(files, name), cancelled);
        }
        report.items.add(new Item(Group.NEEDED, context.getString(R.string.storage_windows), R.string.storage_windows_summary, 0, 0,
                system, null, null));
        long programData = Math.max(0, size(new File(files, "VirtualFS"), cancelled) - installed);
        report.items.add(new Item(Group.NEEDED, context.getString(R.string.storage_program_data), R.string.storage_program_data_summary,
                0, 0, programData, null, null));

        File apk = new File(context.getApplicationInfo().sourceDir);
        long app = Math.max(size(apk.getParentFile(), cancelled), apk.length());
        File data = files.getParentFile();
        File[] dataChildren = data == null ? null : data.listFiles();
        for (File child : dataChildren == null ? new File[0] : dataChildren) {
            if (!child.equals(files)) {
                app += size(child, cancelled);
            }
        }

        long copies = 0;
        File[] children = files.listFiles();
        if (children != null) {
            Arrays.sort(children, (a, b) -> a.getName().compareTo(b.getName()));
        }
        for (File child : children == null ? new File[0] : children) {
            String name = child.getName();
            if (Arrays.asList(WORKING).contains(name) && !APP_FILES.contains(name)) {
                continue;
            }
            long bytes = size(child, cancelled);
            if (APP_FILES.contains(name) || name.endsWith(".lock") || name.startsWith("profileinstaller")) {
                app += bytes;
            } else if (copyOfWorking(name)) {
                copies += bytes;
            } else {
                report.items.add(new Item(Group.UNKNOWN, name, 0, R.string.storage_delete_title, R.string.storage_delete_message,
                        bytes, child, null));
            }
        }
        if (copies > 0) {
            report.items.add(new Item(Group.NEEDED, context.getString(R.string.storage_copies), R.string.storage_copies_summary, 0, 0,
                    copies, null, null));
        }
        report.items.add(new Item(Group.NEEDED, context.getString(R.string.storage_app), R.string.storage_app_summary, 0, 0,
                app, null, null));

        report.items.sort((a, b) -> a.group != b.group ? Integer.compare(a.group.ordinal(), b.group.ordinal())
                : a.group == Group.PROGRAMS || a.group == Group.UNKNOWN ? Long.compare(b.bytes, a.bytes) : 0);
        for (Item item : report.items) {
            report.total += item.bytes;
        }
        return report;
    }

    // A backup, staging or older copy of one of Brovan's own folders, such as WinReg.old during an import.
    private static boolean copyOfWorking(String name) {
        for (String working : WORKING) {
            if (name.startsWith(working + ".")) {
                return true;
            }
        }
        return false;
    }

    private static String canonical(File file) {
        try {
            return file.getCanonicalPath();
        } catch (IOException ignored) {
            return file.getAbsolutePath();
        }
    }

    private static Item cache(File files, String name, int label, int summary, int title, int confirm, Context context,
                              BooleanSupplier cancelled) {
        File folder = new File(files, name);
        return new Item(Group.CACHES, context.getString(label), summary, title, confirm, size(folder, cancelled), folder, null);
    }

    // Links are counted as themselves and never followed.
    static long size(File root, BooleanSupplier cancelled) {
        if (root == null) {
            return 0;
        }
        Path start = root.toPath();
        if (!Files.exists(start, LinkOption.NOFOLLOW_LINKS)) {
            return 0;
        }
        long[] total = {0};
        try {
            Files.walkFileTree(start, new SimpleFileVisitor<Path>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) {
                    total[0] += attributes.size();
                    return cancelled.getAsBoolean() ? FileVisitResult.TERMINATE : FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException error) {
                    return FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException error) {
            Log.w(TAG, "Not all of " + root + " was measured: " + error.getMessage());
        }
        return total[0];
    }

    // A cache is moved aside first, so a program that starts meanwhile finds an empty folder, not one emptying.
    static void remove(Item item) throws IOException {
        if (item.group == Group.CACHES) {
            String prefix = item.path.getName() + ".clearing";
            File[] earlier = item.path.getParentFile().listFiles((directory, name) -> name.startsWith(prefix));
            for (File left : earlier == null ? new File[0] : earlier) {
                deleteTree(left.toPath());
            }
            File aside = new File(item.path.getParentFile(), prefix + System.nanoTime());
            if (!item.path.renameTo(aside)) {
                throw new IOException("The folder could not be moved aside.");
            }
            deleteTree(aside.toPath());
        } else if (item.group == Group.UNKNOWN) {
            deleteTree(item.path.toPath());
        }
    }

    // Deletes a link itself, never what it points to.
    private static void deleteTree(Path root) throws IOException {
        Files.walkFileTree(root, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) throws IOException {
                Files.deleteIfExists(file);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path directory, IOException error) throws IOException {
                Files.deleteIfExists(directory);
                return FileVisitResult.CONTINUE;
            }
        });
    }
}
