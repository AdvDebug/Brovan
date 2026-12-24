package dev.brovan.app;

import android.app.Activity;
import android.app.ApplicationExitInfo;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.text.format.DateUtils;
import android.util.TypedValue;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.FileProvider;
import androidx.lifecycle.Lifecycle;

import dev.brovan.BrovanNative;

import com.google.android.material.bottomsheet.BottomSheetBehavior;
import com.google.android.material.bottomsheet.BottomSheetDialog;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;

final class RunsSheet {

    private static final int LOG_PART_BYTES = 32 * 1024;
    private static final String REPORTS_DIRECTORY = "reports";

    private final AppCompatActivity activity;
    private final Executor worker;
    private final Program program;
    private final List<JSONObject> runs = new ArrayList<>();
    private View body;

    RunsSheet(AppCompatActivity activity, Executor worker, Program program) {
        this.activity = activity;
        this.worker = worker;
        this.program = program;
    }

    void show() {
        load(this::present);
    }

    void offerRetry(BooleanSupplier take, Runnable retry) {
        load((found, readable) -> {
            if (!activity.getLifecycle().getCurrentState().isAtLeast(Lifecycle.State.RESUMED) || found.isEmpty()) {
                return;
            }

            JSONObject run = found.get(0);
            JSONObject outcome = run.optJSONObject("outcome");
            boolean ending = outcome == null && run.optBoolean("running");
            if (ending || !take.getAsBoolean() || !stoppedByItself(run)) {
                return;
            }

            BottomSheetDialog sheet = new BottomSheetDialog(activity);
            View crash = LayoutInflater.from(sheet.getContext()).inflate(R.layout.sheet_crash, null, false);
            CompanionView companion = crash.findViewById(R.id.crash_companion);
            companion.show(CompanionView.REPAIRING);
            companion.setVisibility(new Settings(activity).companion() ? View.VISIBLE : View.GONE);
            ((TextView) crash.findViewById(R.id.crash_title)).setText(activity.getString(
                    outcome != null && outcome.has("message") ? R.string.crash_title_start : R.string.crash_title, program.name()));
            ((TextView) crash.findViewById(R.id.crash_reason)).setText(reason(run, outcome));
            crash.findViewById(R.id.crash_details).setOnClickListener(button -> {
                sheet.dismiss();
                show();
            });
            crash.findViewById(R.id.crash_retry).setOnClickListener(button -> {
                sheet.dismiss();
                retry.run();
            });
            sheet.setContentView(crash);
            sheet.getBehavior().setState(BottomSheetBehavior.STATE_EXPANDED);
            sheet.getBehavior().setSkipCollapsed(true);
            sheet.show();
            crash.findViewById(R.id.crash_retry).requestFocus();
        });
    }

    private String reason(JSONObject run, JSONObject outcome) {
        String message = outcome == null ? "" : outcome.optString("message").trim();
        String text = message.isEmpty() ? phrase(run, outcome, false) : message;
        int offset = text.indexOf("+0x");
        if (offset >= 0) {
            text = text.substring(0, offset);
        }
        if (!text.endsWith(".")) {
            text += ".";
        }
        boolean missing = outcome != null && outcome.optString("name").equals("STATUS_DLL_NOT_FOUND");
        return missing && !WindowsInstall.runtimesPresent(activity)
                ? text + " " + activity.getString(R.string.crash_runtimes) : text;
    }

    // A program chooses its own exit code. An NTSTATUS error, an exception code such as 0xE0434352 or a signal is not its choice.
    private boolean stoppedByItself(JSONObject run) {
        JSONObject outcome = run.optJSONObject("outcome");
        if (outcome == null) {
            ApplicationExitInfo info = Library.exitInfo(activity, run.optInt("rootPid"), startedMillis(run));
            return info == null || info.getReason() == ApplicationExitInfo.REASON_CRASH
                    || info.getReason() == ApplicationExitInfo.REASON_CRASH_NATIVE
                    || info.getReason() == ApplicationExitInfo.REASON_ANR
                    || info.getReason() == ApplicationExitInfo.REASON_SIGNALED;
        }

        String name = outcome.optString("name");
        String status = outcome.optString("status");
        return !outcome.optBoolean("clean") && !outcome.optBoolean("messageShown") && !name.equals("STATUS_CONTROL_C_EXIT")
                && (!outcome.optString("kind").equals("guest-exit") || name.startsWith("signal ")
                || status.startsWith("0xC") || status.startsWith("0xE") || name.equals("STATUS_BREAKPOINT"));
    }

    private void load(BiConsumer<List<JSONObject>, Boolean> loaded) {
        String base = activity.getFilesDir().getAbsolutePath();
        worker.execute(() -> {
            String json = BrovanNative.listRuns(base);
            List<JSONObject> found = new ArrayList<>();
            boolean readable = json != null;
            if (readable) {
                try {
                    Map<String, JSONObject> bySession = new HashMap<>();
                    JSONArray all = new JSONArray(json);
                    for (int i = 0; i < all.length(); i++) {
                        JSONObject run = all.getJSONObject(i);
                        bySession.put(run.optString("session"), run);
                    }
                    for (String session : program.sessions()) {
                        JSONObject run = bySession.get(session);
                        if (run != null) {
                            found.add(run);
                        }
                    }
                } catch (JSONException failure) {
                    readable = false;
                }
            }
            boolean listed = readable;
            activity.runOnUiThread(() -> loaded.accept(found, listed));
        });
    }

    private void present(List<JSONObject> found, boolean readable) {
        if (activity.isFinishing() || activity.isDestroyed()) {
            return;
        }
        if (found.isEmpty()) {
            String message = activity.getString(readable ? R.string.runs_none : R.string.runs_unreadable);
            if (!program.lastFailure().isEmpty()) {
                message = program.lastFailure() + "\n\n" + message;
            }
            Theming.dialog(activity).setTitle(program.name()).setMessage(message)
                    .setPositiveButton(android.R.string.ok, null).show();
            return;
        }

        runs.addAll(found);
        BottomSheetDialog sheet = new BottomSheetDialog(activity);
        body = LayoutInflater.from(sheet.getContext()).inflate(R.layout.sheet_runs, null, false);
        ((TextView) body.findViewById(R.id.runs_title)).setText(program.name());
        bind(0);
        sheet.setContentView(body);
        sheet.getBehavior().setState(BottomSheetBehavior.STATE_EXPANDED);
        sheet.getBehavior().setSkipCollapsed(true);
        sheet.show();
    }

    private void bind(int index) {
        JSONObject run = runs.get(index);
        JSONObject outcome = run.optJSONObject("outcome");
        boolean running = run.optBoolean("running");
        boolean clean = !running && outcome != null && outcome.optBoolean("clean");

        ((TextView) body.findViewById(R.id.runs_phrase)).setText(phrase(run, outcome, running));
        TextView detail = body.findViewById(R.id.runs_detail);
        String detailText = detail(outcome);
        detail.setText(detailText);
        detail.setVisibility(detailText.isEmpty() ? View.GONE : View.VISIBLE);
        ((TextView) body.findViewById(R.id.runs_meta)).setText(activity.getString(R.string.runs_meta,
                run.optString("build", "?"), run.optString("guest", "?"), startedText(run)));

        ImageView icon = body.findViewById(R.id.runs_icon);
        icon.setImageResource(clean || running ? R.drawable.ic_message_info : R.drawable.ic_message_error);
        icon.setImageTintList(ColorStateList.valueOf(activity.getColor(clean || running ? R.color.accent : R.color.log_error)));

        body.findViewById(R.id.runs_view_log).setOnClickListener(button -> viewLog(run));
        body.findViewById(R.id.runs_share).setOnClickListener(button -> share(run));

        LinearLayout earlier = body.findViewById(R.id.runs_earlier);
        earlier.removeAllViews();
        for (int i = 0; i < runs.size(); i++) {
            if (i == index) {
                continue;
            }
            JSONObject other = runs.get(i);
            TextView row = new TextView(activity);
            row.setText(startedText(other) + " \u00B7 " + phrase(other, other.optJSONObject("outcome"), other.optBoolean("running")));
            row.setTextColor(activity.getColor(R.color.text_primary));
            row.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
            int padding = dp(10);
            row.setPadding(0, padding, 0, padding);
            TypedValue ripple = new TypedValue();
            activity.getTheme().resolveAttribute(android.R.attr.selectableItemBackground, ripple, true);
            row.setBackgroundResource(ripple.resourceId);
            int target = i;
            row.setOnClickListener(view -> bind(target));
            earlier.addView(row);
        }
        int visibility = runs.size() > 1 ? View.VISIBLE : View.GONE;
        body.findViewById(R.id.runs_earlier_label).setVisibility(visibility);
        earlier.setVisibility(visibility);
    }

    private String phrase(JSONObject run, JSONObject outcome, boolean running) {
        if (running) {
            return activity.getString(R.string.runs_running);
        }
        if (outcome == null) {
            String exit = androidExitReason(run);
            return exit != null ? exit : activity.getString(R.string.runs_no_outcome);
        }
        String summary = outcome.optString("summary");
        return summary.isEmpty() ? activity.getString(R.string.runs_status, outcome.optString("status")) : summary;
    }

    private static String detail(JSONObject outcome) {
        if (outcome == null || outcome.optBoolean("clean")) {
            return "";
        }
        String status = outcome.optString("status");
        String name = outcome.optString("name");
        return name.isEmpty() ? status : name + " (" + status + ")";
    }

    private String androidExitReason(JSONObject run) {
        ApplicationExitInfo info = Library.exitInfo(activity, run.optInt("rootPid"), startedMillis(run));
        if (info != null) {
            switch (info.getReason()) {
                case ApplicationExitInfo.REASON_LOW_MEMORY:
                    return activity.getString(R.string.runs_exit_low_memory);
                case ApplicationExitInfo.REASON_CRASH:
                case ApplicationExitInfo.REASON_CRASH_NATIVE:
                    return activity.getString(R.string.runs_exit_crash);
                case ApplicationExitInfo.REASON_ANR:
                    return activity.getString(R.string.runs_exit_anr);
                case ApplicationExitInfo.REASON_USER_REQUESTED:
                case ApplicationExitInfo.REASON_USER_STOPPED:
                    return activity.getString(R.string.runs_exit_user);
                default:
                    String description = info.getDescription();
                    return activity.getString(R.string.runs_exit_other,
                            description == null || description.isEmpty() ? Integer.toString(info.getReason()) : description);
            }
        }
        return null;
    }

    private static long startedMillis(JSONObject run) {
        try {
            return Instant.parse(run.optString("processStart")).toEpochMilli();
        } catch (DateTimeParseException failure) {
            return 0;
        }
    }

    private String startedText(JSONObject run) {
        long started = startedMillis(run);
        if (started == 0) {
            return "?";
        }
        return DateUtils.formatDateTime(activity, started,
                DateUtils.FORMAT_SHOW_DATE | DateUtils.FORMAT_SHOW_TIME | DateUtils.FORMAT_ABBREV_MONTH);
    }

    private void viewLog(JSONObject run) {
        File directory = new File(new File(activity.getFilesDir(), "logs/runs"), run.optString("session"));
        int pid = run.optInt("rootPid");
        worker.execute(() -> {
            String text = readLog(directory, pid);
            activity.runOnUiThread(() -> {
                if (activity.isFinishing() || activity.isDestroyed()) {
                    return;
                }
                if (text == null) {
                    Toast.makeText(activity, R.string.runs_no_log, Toast.LENGTH_SHORT).show();
                    return;
                }
                TextView log = new TextView(activity);
                log.setText(text);
                log.setTypeface(Typeface.MONOSPACE);
                log.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
                log.setTextColor(activity.getColor(R.color.text_primary));
                log.setTextIsSelectable(true);
                int padding = dp(16);
                log.setPadding(padding, padding / 2, padding, padding / 2);
                ScrollView scroll = new ScrollView(activity);
                scroll.addView(log);
                Theming.dialog(activity).setTitle(R.string.runs_view_log).setView(scroll)
                        .setPositiveButton(android.R.string.ok, null).show();
            });
        });
    }

    private static String readLog(File directory, int pid) {
        File head = new File(directory, pid + ".log");
        if (!head.isFile()) {
            File[] logs = directory.listFiles((dir, name) -> name.matches("\\d+\\.log"));
            if (logs == null || logs.length == 0) {
                return null;
            }
            head = logs[0];
            pid = Integer.parseInt(head.getName().substring(0, head.getName().length() - 4));
        }
        File tail = null;
        for (int part = 1; part <= 2; part++) {
            File candidate = new File(directory, pid + "." + part + ".log");
            if (candidate.isFile() && (tail == null || candidate.lastModified() > tail.lastModified())) {
                tail = candidate;
            }
        }
        try {
            StringBuilder text = new StringBuilder(readPart(head, false));
            if (tail != null) {
                text.append("\n\u2026\n").append(readPart(tail, true));
            }
            return text.toString();
        } catch (IOException failure) {
            return null;
        }
    }

    private static String readPart(File file, boolean end) throws IOException {
        try (RandomAccessFile input = new RandomAccessFile(file, "r")) {
            long length = input.length();
            int count = (int) Math.min(length, LOG_PART_BYTES);
            input.seek(end ? length - count : 0);
            byte[] bytes = new byte[count];
            input.readFully(bytes);
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    private void share(JSONObject run) {
        String session = run.optString("session");
        String base = activity.getFilesDir().getAbsolutePath();
        File reports = new File(activity.getCacheDir(), REPORTS_DIRECTORY);
        File zip = new File(reports, "brovan-report-" + session + ".zip");
        String facts = deviceFacts();
        Toast.makeText(activity, R.string.runs_exporting, Toast.LENGTH_SHORT).show();
        worker.execute(() -> {
            File[] old = reports.listFiles();
            if (old != null) {
                for (File file : old) {
                    file.delete();
                }
            }
            boolean ready = (reports.isDirectory() || reports.mkdirs())
                    && BrovanNative.exportReport(base, session, zip.getAbsolutePath(), facts) == BrovanNative.STATUS_OK;
            activity.runOnUiThread(() -> {
                if (activity.isFinishing() || activity.isDestroyed()) {
                    return;
                }
                if (!ready) {
                    Toast.makeText(activity, R.string.runs_export_failed, Toast.LENGTH_LONG).show();
                    return;
                }
                Uri uri = FileProvider.getUriForFile(activity, activity.getPackageName() + ".reports", zip);
                Intent send = new Intent(Intent.ACTION_SEND)
                        .setType("application/zip")
                        .putExtra(Intent.EXTRA_STREAM, uri)
                        .putExtra(Intent.EXTRA_SUBJECT, program.name() + " - Brovan report")
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                activity.startActivity(Intent.createChooser(send, activity.getString(R.string.runs_share_title)));
            });
        });
    }

    private String deviceFacts() {
        StringBuilder facts = new StringBuilder();
        facts.append("device: ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL).append('\n');
        facts.append("android: ").append(Build.VERSION.RELEASE).append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            facts.append("soc: ").append(Build.SOC_MANUFACTURER).append(' ').append(Build.SOC_MODEL).append('\n');
        }
        facts.append("app: ").append(appVersion(activity)).append('\n');
        facts.append("program: ").append(program.executableName()).append('\n');
        return facts.toString();
    }

    static String appVersion(Activity activity) {
        try {
            String name = activity.getPackageManager().getPackageInfo(activity.getPackageName(), 0).versionName;
            return name == null ? "?" : name;
        } catch (PackageManager.NameNotFoundException failure) {
            return "?";
        }
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }
}
