package dev.brovan.app;

import android.app.ActivityManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.IBinder;
import android.os.Process;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * One emulator per process, and Android fixes the processes at build time, so the pool is a fixed set of
 * slots with one process each. Slot 0 is the program started from the library.
 */
final class GuestSpawner {

    /** Each must match the android:process of its activity and service in the manifest. */
    private static final Slot[] SLOTS = {
            new Slot(PlayerActivity.class, GuestService0.class),
            new Slot(GuestActivity1.class, GuestService1.class),
            new Slot(GuestActivity2.class, GuestService2.class),
            new Slot(GuestActivity3.class, GuestService3.class),
            new Slot(GuestActivity4.class, GuestService4.class),
            new Slot(GuestActivity5.class, GuestService5.class),
            new Slot(GuestActivity6.class, GuestService6.class),
            new Slot(GuestActivity7.class, GuestService7.class),
            new Slot(GuestActivity8.class, GuestService8.class),
            new Slot(GuestActivity9.class, GuestService9.class),
            new Slot(GuestActivity10.class, GuestService10.class),
            new Slot(GuestActivity11.class, GuestService11.class),
            new Slot(GuestActivity12.class, GuestService12.class),
    };

    private static final String TAG = "Brovan";
    private static final long START_MS = 10_000;
    // A row holds the time its slot was taken, the session it was taken for, and 1 for a guest that is a store's client.
    private static final int ROW_BYTES = 3 * Long.BYTES;

    private static final class Slot {
        final Class<?> activity;
        final Class<?> service;

        Slot(Class<?> activity, Class<?> service) {
            this.activity = activity;
            this.service = service;
        }
    }

    static final class Guest {
        final int slot;
        final int pid;
        final CharSequence label;
        final ActivityManager.AppTask task;

        Guest(int slot, int pid, CharSequence label, ActivityManager.AppTask task) {
            this.slot = slot;
            this.pid = pid;
            this.label = label;
            this.task = task;
        }
    }

    private GuestSpawner() {
    }

    static boolean spawn(Context context, Intent parent, String image, String arguments, String guestDirectory,
                         String sessionId, int spawnToken, int depth) {
        if (context == null || image == null || image.isEmpty()) {
            return false;
        }

        File program = new File(image).getParentFile();
        if (program == null) {
            return false;
        }

        int slot = takeSlot(context, sessionId, ClientSession.isClient(parent, image));
        if (slot < 0) {
            Log.e(TAG, "[spawn] every guest process of the pool is in use");
            return false;
        }

        Intent intent = PlayerActivity.spawnIntent(context, SLOTS[slot].service, parent, program,
                new File(image), arguments, guestDirectory, sessionId, spawnToken, depth);

        try {
            if (context.startService(intent) != null) {
                return true;
            }
        } catch (RuntimeException refused) {
            Log.e(TAG, "[spawn] could not start " + SLOTS[slot].service.getSimpleName(), refused);
        }

        releaseSlot(context, slot);
        return false;
    }

    static Class<?> activityOf(int slot) {
        return SLOTS[slot].activity;
    }

    static int slotOfService(Class<?> service) {
        for (int index = 1; index < SLOTS.length; index++) {
            if (SLOTS[index].service == service) {
                return index;
            }
        }

        return -1;
    }

    // Android returns app tasks in most recently used order.
    static List<Guest> running(Context context) {
        return running(context, runningProcesses(context));
    }

    private static List<Guest> running(Context context, Map<String, Integer> processes) {
        List<Guest> guests = new ArrayList<>();
        ActivityManager manager = context.getSystemService(ActivityManager.class);
        if (manager == null) {
            return guests;
        }

        boolean[] listed = new boolean[SLOTS.length];

        for (ActivityManager.AppTask task : manager.getAppTasks()) {
            ActivityManager.RecentTaskInfo info;
            try {
                info = task.getTaskInfo();
            } catch (IllegalArgumentException gone) {
                continue;
            }

            int slot = info.topActivity == null ? -1 : slotOf(info.topActivity.getClassName());
            if (slot < 0 || listed[slot]) {
                continue;
            }

            Integer pid = processes.get(processName(context, slot));
            if (pid == null) {
                continue;
            }

            listed[slot] = true;
            guests.add(new Guest(slot, pid, info.taskDescription == null ? null : info.taskDescription.getLabel(),
                    task));
        }

        return guests;
    }

    // Moving a dead guest's task to the front would restart it.
    static boolean show(Context context, Guest guest) {
        for (Guest live : running(context)) {
            if (live.slot == guest.slot && live.pid == guest.pid) {
                return moveToFront(live.task);
            }
        }

        return false;
    }

    static void showNext(Context context, boolean hiddenToo) {
        int self = Process.myPid();
        for (Guest guest : running(context)) {
            if (guest.pid != self && moveToFront(guest.task)) {
                return;
            }
        }

        int hidden = hiddenToo ? hiddenSlot(context) : -1;
        if (hidden > 0) {
            context.startActivity(new Intent(context, SLOTS[hidden].activity).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        }
    }

    static int hiddenSlot(Context context) {
        Map<String, Integer> processes = runningProcesses(context);
        boolean[] shown = clients(context);
        for (Guest guest : running(context, processes)) {
            shown[guest.slot] = true;
        }

        for (int index = 1; index < SLOTS.length; index++) {
            Integer pid = processes.get(processName(context, index));
            if (!shown[index] && pid != null && pid != Process.myPid()) {
                return index;
            }
        }

        return -1;
    }

    private static boolean moveToFront(ActivityManager.AppTask task) {
        try {
            task.moveToFront();
            return true;
        } catch (IllegalArgumentException gone) {
            return false;
        }
    }

    /**
     * The emulator refuses a second guest in a process, and a hidden guest has a process but no task. A taken slot has no
     * process until its service starts, so guests in all processes share a table with the time each slot was taken.
     */
    private static synchronized int takeSlot(Context context, String session, boolean client) {
        try (RandomAccessFile table = slotTable(context); FileLock ignored = table.getChannel().lock()) {
            Map<String, Integer> busy = runningProcesses(context);
            long now = SystemClock.elapsedRealtime();

            for (int index = 1; index < SLOTS.length; index++) {
                table.seek((long) index * ROW_BYTES);
                if (!starting(table.readLong(), now) && !busy.containsKey(processName(context, index))) {
                    table.seek((long) index * ROW_BYTES);
                    table.writeLong(now);
                    table.writeLong(sessionKey(session));
                    table.writeLong(client ? 1 : 0);
                    return index;
                }
            }
        } catch (IOException failure) {
            Log.e(TAG, "[spawn] could not use the slot table", failure);
        }

        return -1;
    }

    private static boolean starting(long taken, long now) {
        return taken != 0 && taken <= now && now - taken < START_MS;
    }

    private static long sessionKey(String session) {
        return session == null || session.isEmpty() ? 0
                : UUID.nameUUIDFromBytes(session.getBytes(StandardCharsets.UTF_8)).getMostSignificantBits();
    }

    static synchronized List<Integer> slotsOf(Context context, String session) {
        List<Integer> slots = new ArrayList<>();
        Map<String, Integer> processes = runningProcesses(context);
        long now = SystemClock.elapsedRealtime();
        try (RandomAccessFile table = slotTable(context); FileLock ignored = table.getChannel().lock()) {
            for (int index = 1; index < SLOTS.length; index++) {
                table.seek((long) index * ROW_BYTES);
                boolean starting = starting(table.readLong(), now);
                if (table.readLong() == sessionKey(session) && (starting || processes.containsKey(processName(context, index)))) {
                    slots.add(index);
                }
            }
        } catch (IOException failure) {
            Log.e(TAG, "[spawn] could not use the slot table", failure);
        }
        return slots;
    }

    // A store's client runs behind its game and never comes to the front by itself.
    private static synchronized boolean[] clients(Context context) {
        boolean[] clients = new boolean[SLOTS.length];
        try (RandomAccessFile table = slotTable(context); FileLock ignored = table.getChannel().lock()) {
            for (int index = 1; index < SLOTS.length; index++) {
                table.seek((long) index * ROW_BYTES + 2 * Long.BYTES);
                clients[index] = table.readLong() == 1;
            }
        } catch (IOException failure) {
            Log.e(TAG, "[spawn] could not use the slot table", failure);
        }
        return clients;
    }

    // A null session means whatever guest the slot has.
    static void send(Context context, int slot, String action, String session) {
        try {
            context.startService(new Intent(context, SLOTS[slot].service).setAction(action).putExtra(PlayerActivity.EXTRA_SESSION, session));
        } catch (RuntimeException refused) {
            Log.e(TAG, "[spawn] " + SLOTS[slot].service.getSimpleName() + " refused " + action, refused);
        }
    }

    static synchronized void releaseSlot(Context context, int slot) {
        try (RandomAccessFile table = slotTable(context); FileLock ignored = table.getChannel().lock()) {
            table.seek((long) slot * ROW_BYTES);
            table.writeLong(0);
        } catch (IOException failure) {
            Log.e(TAG, "[spawn] could not use the slot table", failure);
        }
    }

    private static RandomAccessFile slotTable(Context context) throws IOException {
        RandomAccessFile table = new RandomAccessFile(new File(context.getCacheDir(), "guest_slots"), "rw");
        table.setLength((long) SLOTS.length * ROW_BYTES);
        return table;
    }

    private static int slotOf(String activity) {
        for (int index = 0; index < SLOTS.length; index++) {
            if (SLOTS[index].activity.getName().equals(activity)) {
                return index;
            }
        }

        return -1;
    }

    private static String processName(Context context, int slot) {
        String root = context.getPackageName() + ":guest";
        return slot == 0 ? root : root + slot;
    }

    static Map<String, Integer> runningProcesses(Context context) {
        Map<String, Integer> processes = new HashMap<>();
        ActivityManager manager = context.getSystemService(ActivityManager.class);

        if (manager == null) {
            return processes;
        }

        List<ActivityManager.RunningAppProcessInfo> running = manager.getRunningAppProcesses();
        if (running == null) {
            return processes;
        }

        for (ActivityManager.RunningAppProcessInfo process : running) {
            if (process.processName != null) {
                processes.put(process.processName, process.pid);
            }
        }

        return processes;
    }

    static final class Wake {
        private final Context context;
        private final ServiceConnection[] connections = new ServiceConnection[SLOTS.length];

        private final Runnable ended;

        Wake(Context context) {
            this(context, null);
        }

        Wake(Context context, Runnable ended) {
            this.context = context.getApplicationContext();
            this.ended = ended;
        }

        void start() {
            Map<String, Integer> processes = runningProcesses(context);
            for (int index = 0; index < SLOTS.length; index++) {
                if (processes.containsKey(processName(context, index))) {
                    wake(index);
                }

                bind(index);
            }
        }

        void stop() {
            for (int index = 0; index < SLOTS.length; index++) {
                unbind(index);
            }
        }

        // Android stops a started service about a minute after the app leaves the screen, so it is started again.
        private void wake(int slot) {
            send(context, slot, GuestService.ACTION_WAKE, null);
        }

        // The binding keeps a guest without a visible screen from being frozen. Flags 0, so it never starts one.
        private void bind(int slot) {
            if (connections[slot] != null) {
                return;
            }

            ServiceConnection connection = new ServiceConnection() {
                @Override
                public void onServiceConnected(ComponentName name, IBinder service) {
                }

                @Override
                public void onServiceDisconnected(ComponentName name) {
                    if (ended != null) {
                        ended.run();
                    }
                }

                // A slot used again by a later guest needs a new binding.
                @Override
                public void onBindingDied(ComponentName name) {
                    unbind(slot);
                    bind(slot);
                }
            };

            if (context.bindService(new Intent(context, SLOTS[slot].service), connection, 0)) {
                connections[slot] = connection;
            }
        }

        private void unbind(int slot) {
            ServiceConnection connection = connections[slot];
            if (connection != null) {
                connections[slot] = null;
                context.unbindService(connection);
            }
        }
    }
}
