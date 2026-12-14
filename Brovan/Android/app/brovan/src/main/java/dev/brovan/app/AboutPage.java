package dev.brovan.app;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.view.View;
import android.widget.TextView;

import java.util.function.Consumer;

import dev.brovan.BrovanNative;

final class AboutPage {

    private AboutPage() {
    }

    static void bind(Activity activity, View view, Consumer<String> message) {
        String build = BrovanNative.build();
        ((TextView) view.findViewById(R.id.about_build)).setText(
                activity.getString(R.string.about_build, build != null ? build : "?"));

        ((TextView) view.findViewById(R.id.about_github_link)).setText(displayLink(activity, R.string.about_github));
        ((TextView) view.findViewById(R.id.about_linkedin_link)).setText(displayLink(activity, R.string.about_linkedin));

        view.findViewById(R.id.report_issue).setOnClickListener(row -> openLink(activity, R.string.about_issues, message));
        view.findViewById(R.id.open_github).setOnClickListener(button -> openLink(activity, R.string.about_github, message));
        view.findViewById(R.id.open_linkedin).setOnClickListener(button ->
                openLink(activity, R.string.about_linkedin, message));
        view.findViewById(R.id.open_discord).setOnClickListener(button -> copyDiscord(activity, message));
    }

    private static String displayLink(Activity activity, int urlId) {
        return activity.getString(urlId).replaceFirst("^https://(www\\.)?", "");
    }

    private static void openLink(Activity activity, int urlId, Consumer<String> message) {
        String url = activity.getString(urlId);

        try {
            activity.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (ActivityNotFoundException missing) {
            message.accept(url);
        }
    }

    private static void copyDiscord(Activity activity, Consumer<String> message) {
        String name = activity.getString(R.string.about_discord);
        ClipboardManager clipboard = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);

        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText(activity.getString(R.string.about_open_discord), name));
        }

        message.accept(activity.getString(R.string.about_discord_copied, name));
    }
}
