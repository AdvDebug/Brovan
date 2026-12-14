package dev.brovan.app;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Properties;

public final class Program {

    private final String id;
    private final File directory;
    private final Properties values;
    private final Properties run;
    private final String name;

    Program(String id, File directory, Properties values, Properties run) {
        this.id = id;
        this.directory = directory;
        this.values = new Properties();
        this.values.putAll(values);
        this.run = new Properties();
        this.run.putAll(run);

        String stored = values.getProperty(Library.KEY_NAME, directory.getName());
        this.name = stored.equals(directory.getName()) ? Library.readableFolderName(stored) : stored;
    }

    public boolean installed() { return "Installed".equals(values.getProperty(Library.KEY_SOURCE)); }
    public boolean linked() { return Library.SOURCE_LINKED.equals(values.getProperty(Library.KEY_SOURCE)); }
    boolean hasLaunchTarget() { return !values.containsKey(Library.KEY_NO_TARGET) && !values.containsKey(Library.KEY_REMOVED); }
    public String id() { return id; }
    String store() { return values.getProperty(Library.KEY_STORE, ""); }
    String storeApp() { return values.getProperty(Library.KEY_STORE_APP, ""); }
    String storeArguments() { return values.getProperty(Library.KEY_STORE_ARGUMENTS, ""); }
    String storeNamespace() { return values.getProperty(Library.KEY_STORE_NAMESPACE, ""); }
    public File directory() { return directory; }
    public File executable() { return new File(directory, executableName()); }
    public String name() { return name; }
    public String executableName() { return values.getProperty(Library.KEY_EXECUTABLE, ""); }
    public String arguments() { return values.getProperty(Library.KEY_ARGUMENTS, ""); }
    public String workingDirectory() { return values.getProperty(Library.KEY_WORKING_DIRECTORY, ""); }
    public String lastFailure() { return run.getProperty("failure", ""); }

    boolean lowMemoryExit() { return Boolean.parseBoolean(run.getProperty(Library.KEY_LOW_MEMORY_EXIT)); }

    long lastStarted() {
        try {
            return Long.parseLong(run.getProperty("started", "0"));
        } catch (NumberFormatException damaged) {
            return 0;
        }
    }

    public List<String> sessions() {
        String stored = run.getProperty(Library.KEY_SESSIONS, "");
        if (stored.isEmpty()) {
            return Collections.emptyList();
        }
        List<String> sessions = new ArrayList<>();
        for (String session : stored.split(",")) {
            if (!session.isEmpty()) {
                sessions.add(session);
            }
        }
        return sessions;
    }

    String startDirectory() throws IOException {
        String value = workingDirectory();
        File directory = executable().getParentFile();
        if (value.isEmpty() || value.equals(".")) {
            return directory.getAbsolutePath();
        }
        return Library.isGuestPath(value) ? value : Library.child(directory, value).getAbsolutePath();
    }

    Properties values() {
        Properties copy = new Properties();
        copy.putAll(values);
        return copy;
    }

    Properties run() {
        Properties copy = new Properties();
        copy.putAll(run);
        return copy;
    }
}
