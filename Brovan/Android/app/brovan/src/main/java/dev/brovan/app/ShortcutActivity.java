package dev.brovan.app;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.widget.Toast;

import java.io.IOException;

public final class ShortcutActivity extends Activity {
    private static final String EXTRA_PROGRAM_ID = "dev.brovan.app.extra.PROGRAM_ID";

    static Intent intentFor(Context context, Program program) {
        return new Intent(Intent.ACTION_VIEW, null, context, ShortcutActivity.class)
                .putExtra(EXTRA_PROGRAM_ID, program.id());
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String id = getIntent().getStringExtra(EXTRA_PROGRAM_ID);
        Program program = null;
        try {
            program = id == null ? null : new Library(this).find(id);
        } catch (IOException missing) {
            program = null;
        }

        if (program == null) {
            Toast.makeText(this, R.string.shortcut_program_gone, Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        StoreLaunch.start(this, program, new Settings(this), intent -> {
            startActivity(intent);
            finish();
        }, message -> {
            Toast.makeText(this, message, Toast.LENGTH_LONG).show();
            finish();
        });
    }
}
