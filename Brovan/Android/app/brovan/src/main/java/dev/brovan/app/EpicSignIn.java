package dev.brovan.app;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class EpicSignIn {

    private static final Pattern FIELD = Pattern.compile("\"authorizationCode\"\\s*:\\s*\"([0-9a-fA-F]{32})\"");
    private static final Pattern BARE = Pattern.compile("^\"?([0-9a-fA-F]{32})\"?$");

    private EpicSignIn() {
    }

    static String summary(AppCompatActivity activity, StoreAccounts accounts) {
        String name = accounts.accountName(StoreAccounts.EPIC);
        return name == null ? activity.getString(R.string.account_signed_out)
                : activity.getString(R.string.account_signed_in, name.isEmpty() ? "?" : name);
    }

    static void accountRow(AppCompatActivity activity, StoreAccounts accounts, Runnable changed) {
        if (!accounts.signedIn(StoreAccounts.EPIC)) {
            show(activity, accounts, changed);
            return;
        }
        Theming.dialog(activity)
                .setTitle(R.string.account_sign_out_title)
                .setMessage(R.string.account_sign_out_body)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.account_sign_out, (dialog, which) ->
                        accounts.signOut(StoreAccounts.EPIC, changed))
                .show();
    }

    static void show(AppCompatActivity activity, StoreAccounts accounts, Runnable signedIn) {
        View content = LayoutInflater.from(activity).inflate(R.layout.dialog_epic_sign_in, null, false);
        Theming.apply(content, Palette.defaults(), new Settings(activity).palette());
        EditText code = content.findViewById(R.id.epic_code);
        TextView status = content.findViewById(R.id.epic_status);

        AlertDialog dialog = Theming.dialog(activity)
                .setTitle(R.string.epic_sign_in_title)
                .setView(content)
                .setNeutralButton(R.string.epic_open_site, null)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.epic_sign_in, null)
                .create();
        dialog.setOnShowListener(shown -> {
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(button -> openSite(activity, accounts, status));
            Button submit = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            submit.setOnClickListener(button -> {
                String found = extract(code.getText().toString());
                if (found == null) {
                    showStatus(status, activity.getString(R.string.epic_not_code));
                    return;
                }
                submit.setEnabled(false);
                showStatus(status, activity.getString(R.string.epic_signing_in));
                JSONObject request = new JSONObject();
                try {
                    request.put("code", found);
                } catch (JSONException impossible) {
                    return;
                }
                accounts.call(StoreAccounts.EPIC, "signIn", request, reply -> {
                    submit.setEnabled(true);
                    if (reply.optBoolean("ok")) {
                        code.setText("");
                        dialog.dismiss();
                        signedIn.run();
                        return;
                    }
                    showStatus(status, message(activity, reply));
                });
            });
        });
        dialog.setOnDismissListener(gone -> code.setText(""));
        dialog.show();
    }

    static String message(AppCompatActivity activity, JSONObject reply) {
        switch (reply.optString("error")) {
            case "badCode":
                return activity.getString(R.string.epic_bad_code);
            case "network":
                return activity.getString(R.string.epic_offline);
            case "signedOut":
                return activity.getString(R.string.epic_signed_out_again);
            default:
                return activity.getString(R.string.epic_failed, reply.optString("message"));
        }
    }

    private static void openSite(AppCompatActivity activity, StoreAccounts accounts, TextView status) {
        accounts.call(StoreAccounts.EPIC, "signInUrl", null, reply -> {
            String url = reply.optString("url", "");
            if (url.isEmpty()) {
                showStatus(status, message(activity, reply));
                return;
            }
            try {
                activity.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
            } catch (ActivityNotFoundException missing) {
                showStatus(status, activity.getString(R.string.no_browser));
            }
        });
    }

    private static String extract(String pasted) {
        String text = pasted.trim();
        Matcher field = FIELD.matcher(text);
        if (field.find()) {
            return field.group(1).toLowerCase(Locale.ROOT);
        }
        Matcher bare = BARE.matcher(text);
        return bare.matches() ? bare.group(1).toLowerCase(Locale.ROOT) : null;
    }

    private static void showStatus(TextView status, String text) {
        status.setText(text);
        status.setVisibility(View.VISIBLE);
    }
}
