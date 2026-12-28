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
    String storeDirectory() { return values.getProperty(Library.KEY_STORE_DIRECTORY, ""); }
    // Games of other stores can hold Steam's files too.
    boolean mayNeedSteam() {
        return StoreAccounts.STEAM.equals(store()) && Boolean.parseBoolean(values.getProperty(Library.KEY_STORE_MAY_NEED_STEAM));
    }
    boolean steamNeedKnown() { return !values.getProperty(Library.KEY_STORE_MAY_NEED_STEAM, "").isEmpty(); }
    boolean storeLaunchKnown() { return values.containsKey(Library.KEY_STORE_LAUNCH); }
    String storeNamespace() { return values.getProperty(Library.KEY_STORE_NAMESPACE, ""); }
    String storeItem() { return values.getProperty(Library.KEY_STORE_ITEM, ""); }
    boolean storeIdentified() {
        return StoreAccounts.EPIC.equals(store()) ? !storeItem().isEmpty() && !storeNamespace().isEmpty() : !storeApp().isEmpty();
    }
    String storeHash() { return values.getProperty(Library.KEY_STORE_HASH, ""); }
    String storeVersion() { return values.getProperty(Library.KEY_STORE_VERSION, ""); }
    String storeOperation() { return values.getProperty(Library.KEY_STORE_OPERATION, ""); }
    String storeLatestHash() { return values.getProperty(Library.KEY_STORE_LATEST_HASH, ""); }
    String storeLatestVersion() { return values.getProperty(Library.KEY_STORE_LATEST_VERSION, ""); }
    String storeState() { return values.getProperty(Library.KEY_STORE_STATE, ""); }
    boolean updateAvailable() { return !storeLatestHash().isEmpty() && !storeLatestHash().equalsIgnoreCase(storeHash()); }

    long storeChecked() { return Library.parseLong(values.getProperty(Library.KEY_STORE_CHECKED)); }

    public File directory() { return directory; }
    public File executable() { return new File(directory, executableName()); }
    public String name() { return name; }
    public String executableName() { return values.getProperty(Library.KEY_EXECUTABLE, ""); }
    public String arguments() { return values.getProperty(Library.KEY_ARGUMENTS, ""); }
    public String workingDirectory() { return values.getProperty(Library.KEY_WORKING_DIRECTORY, ""); }
    public String lastFailure() { return run.getProperty("failure", ""); }

    long newFailure() { return Library.parseLong(run.getProperty(Library.KEY_NEW_FAILURE)); }

    String cloud() { return run.getProperty(Library.RUN_CLOUD, ""); }

    boolean lowMemoryExit() { return Boolean.parseBoolean(run.getProperty(Library.KEY_LOW_MEMORY_EXIT)); }

    long lastStarted() { return Library.parseLong(run.getProperty("started")); }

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
        if (value.isEmpty() && !storeDirectory().isEmpty()) {
            return (storeDirectory().equals(".") ? this.directory : Library.child(this.directory, storeDirectory())).getAbsolutePath();
        }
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
