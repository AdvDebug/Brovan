package dev.brovan.app;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.drawable.BitmapDrawable;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.util.Base64;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.function.Consumer;

import javax.crypto.Cipher;

final class SteamSignIn {

    private static final int QR_SCALE = 8;
    private static final int QR_QUIET = 4;
    private static final int MAX_QR_SIZE = 177;

    private final AppCompatActivity activity;
    private final StoreAccounts accounts;
    private final Runnable signedIn;
    private final Palette palette;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable poll = this::poll;

    private AlertDialog dialog;
    private TextView passwordTab;
    private TextView qrTab;
    private View passwordPage;
    private View qrPage;
    private View guardPage;
    private EditText account;
    private EditText password;
    private EditText code;
    private ImageView qr;
    private TextView qrText;
    private TextView guardText;
    private TextView status;
    private Button submit;

    private boolean qrMode;
    private int generation;
    private String attempt;
    private String codeKind;
    private int interval = 5;
    private String drawnQr = "";

    private SteamSignIn(AppCompatActivity activity, StoreAccounts accounts, Runnable signedIn) {
        this.activity = activity;
        this.accounts = accounts;
        this.signedIn = signedIn;
        this.palette = new Settings(activity).palette();
    }

    static void show(AppCompatActivity activity, StoreAccounts accounts, Runnable signedIn) {
        new SteamSignIn(activity, accounts, signedIn).open();
    }

    static String message(Context context, JSONObject reply) {
        switch (reply.optString("error")) {
            case "badPassword":
                return context.getString(R.string.steam_bad_password);
            case "badCode":
                return context.getString(R.string.steam_bad_code);
            case "rateLimited":
                return context.getString(R.string.steam_rate_limited);
            case "network":
                return context.getString(R.string.steam_offline);
            case "signedOut":
                return context.getString(R.string.steam_signed_out_again);
            default:
                return context.getString(R.string.steam_failed, reply.optString("message"));
        }
    }

    private void open() {
        View content = LayoutInflater.from(activity).inflate(R.layout.dialog_steam_sign_in, null, false);
        Theming.apply(content, Palette.defaults(), palette);
        passwordTab = content.findViewById(R.id.steam_tab_password);
        qrTab = content.findViewById(R.id.steam_tab_qr);
        passwordPage = content.findViewById(R.id.steam_password_page);
        qrPage = content.findViewById(R.id.steam_qr_page);
        guardPage = content.findViewById(R.id.steam_guard_page);
        account = content.findViewById(R.id.steam_account);
        password = content.findViewById(R.id.steam_password);
        code = content.findViewById(R.id.steam_code);
        qr = content.findViewById(R.id.steam_qr);
        qrText = content.findViewById(R.id.steam_qr_text);
        guardText = content.findViewById(R.id.steam_guard_text);
        status = content.findViewById(R.id.steam_status);

        dialog = Theming.dialog(activity)
                .setTitle(R.string.steam_sign_in)
                .setView(content)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.steam_continue, null)
                .create();
        dialog.setOnShowListener(shown -> {
            submit = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            submit.setOnClickListener(button -> submit());
            passwordTab.setOnClickListener(tab -> selectMode(false));
            qrTab.setOnClickListener(tab -> selectMode(true));
            selectMode(false);
        });
        dialog.setOnDismissListener(gone -> {
            stop();
            password.getText().clear();
            code.getText().clear();
        });
        dialog.show();
    }

    private void selectMode(boolean qrMode) {
        stop();
        password.getText().clear();
        setFormEnabled(true);
        this.qrMode = qrMode;
        Theming.paintTab(passwordTab, !qrMode, palette);
        Theming.paintTab(qrTab, qrMode, palette);
        passwordPage.setVisibility(qrMode ? View.GONE : View.VISIBLE);
        qrPage.setVisibility(qrMode ? View.VISIBLE : View.GONE);
        guardPage.setVisibility(View.GONE);
        status.setVisibility(View.GONE);
        submit.setEnabled(true);
        submit.setVisibility(qrMode ? View.GONE : View.VISIBLE);
        if (qrMode) {
            startQr();
        }
    }

    private void stop() {
        generation++;
        main.removeCallbacks(poll);
        if (attempt != null) {
            cancel(attempt);
            attempt = null;
        }
        codeKind = null;
    }

    private boolean gone() {
        return activity.isFinishing() || activity.isDestroyed();
    }

    private void cancel(String id) {
        if (gone()) {
            return;
        }
        accounts.call(StoreAccounts.STEAM, "steamSignInCancel", json("attempt", id), reply -> {
        });
    }

    private Consumer<JSONObject> current(Consumer<JSONObject> handler) {
        int expected = generation;
        return reply -> {
            if (gone()) {
                return;
            }
            if (expected == generation && dialog.isShowing()) {
                handler.accept(reply);
                return;
            }
            if (reply.optBoolean("ok") && "done".equals(reply.optString("state"))) {
                if (dialog.isShowing()) {
                    dialog.dismiss();
                }
                signedIn.run();
                return;
            }
            String late = reply.optString("attempt", "");
            if (!late.isEmpty() && !late.equals(attempt)) {
                cancel(late);
            }
        };
    }

    private void submit() {
        if (guardPage.getVisibility() == View.VISIBLE && codeKind != null) {
            submitCode();
        } else {
            submitPassword();
        }
    }

    private void submitPassword() {
        String name = account.getText().toString().trim();
        if (name.isEmpty() || password.length() == 0) {
            showStatus(activity.getString(R.string.steam_missing));
            return;
        }
        stop();
        setFormEnabled(false);
        submit.setEnabled(false);
        showProgress(activity.getString(R.string.steam_signing_in));
        accounts.call(StoreAccounts.STEAM, "steamPasswordKey", json("account", name), current(key -> {
            if (!key.optBoolean("ok")) {
                fail(key);
                return;
            }
            attempt = key.optString("attempt");
            String encrypted;
            try {
                encrypted = encrypt(password.getText(), key.optString("modulus"), key.optString("exponent"));
            } catch (GeneralSecurityException | CharacterCodingException | NumberFormatException failure) {
                failWith(activity.getString(R.string.steam_failed, failure.getClass().getSimpleName()));
                return;
            } finally {
                password.getText().clear();
            }
            JSONObject request = json("attempt", attempt);
            try {
                request.put("account", name);
                request.put("encrypted", encrypted);
                request.put("timestamp", key.optString("timestamp"));
            } catch (JSONException impossible) {
                return;
            }
            accounts.call(StoreAccounts.STEAM, "steamSignIn", request, current(this::guarded));
        }));
    }

    private void guarded(JSONObject reply) {
        if (!reply.optBoolean("ok")) {
            fail(reply);
            return;
        }
        attempt = reply.optString("attempt", attempt);
        interval = Math.max(1, Math.min(30, reply.optInt("interval", 5)));
        JSONArray guards = reply.optJSONArray("guards");
        boolean email = has(guards, "emailCode");
        boolean app = has(guards, "appCode");
        boolean approve = has(guards, "appApproval");
        codeKind = email ? "email" : app ? "app" : null;
        String text;
        if (email) {
            text = activity.getString(R.string.steam_guard_email);
        } else if (app) {
            text = activity.getString(R.string.steam_guard_app);
            if (approve) {
                text += "\n" + activity.getString(R.string.steam_guard_approve);
            }
        } else if (approve) {
            text = activity.getString(R.string.steam_guard_wait);
        } else if (has(guards, "emailLink")) {
            text = activity.getString(R.string.steam_guard_link);
        } else {
            text = activity.getString(R.string.steam_signing_in);
        }
        passwordPage.setVisibility(View.GONE);
        guardPage.setVisibility(View.VISIBLE);
        guardText.setText(text);
        code.setVisibility(codeKind == null ? View.GONE : View.VISIBLE);
        submit.setVisibility(codeKind == null ? View.GONE : View.VISIBLE);
        submit.setEnabled(true);
        status.setVisibility(View.GONE);
        if (codeKind != null) {
            code.requestFocus();
        }
        schedulePoll();
    }

    private void submitCode() {
        String value = code.getText().toString().trim();
        if (value.isEmpty()) {
            showStatus(activity.getString(R.string.steam_bad_code));
            return;
        }
        JSONObject request = json("attempt", attempt);
        try {
            request.put("code", value);
            request.put("kind", codeKind);
        } catch (JSONException impossible) {
            return;
        }
        submit.setEnabled(false);
        showProgress(activity.getString(R.string.steam_signing_in));
        accounts.call(StoreAccounts.STEAM, "steamSignInCode", request, current(reply -> {
            submit.setEnabled(true);
            if (reply.optBoolean("ok")) {
                main.removeCallbacks(poll);
                poll();
            } else if ("badCode".equals(reply.optString("error"))) {
                code.getText().clear();
                showStatus(message(activity, reply));
            } else {
                fail(reply);
            }
        }));
    }

    private void startQr() {
        qr.setImageDrawable(null);
        drawnQr = "";
        qrText.setText(R.string.steam_qr_loading);
        accounts.call(StoreAccounts.STEAM, "steamSignInQr", null, current(reply -> {
            if (!reply.optBoolean("ok")) {
                fail(reply);
                return;
            }
            attempt = reply.optString("attempt");
            interval = Math.max(1, Math.min(30, reply.optInt("interval", 5)));
            drawQr(reply);
            schedulePoll();
        }));
    }

    private void schedulePoll() {
        main.removeCallbacks(poll);
        main.postDelayed(poll, interval * 1000L);
    }

    private void poll() {
        if (attempt == null || !dialog.isShowing() || gone()) {
            return;
        }
        accounts.call(StoreAccounts.STEAM, "steamSignInPoll", json("attempt", attempt), current(reply -> {
            if (!reply.optBoolean("ok") && "network".equals(reply.optString("error"))) {
                schedulePoll();
            } else if (!reply.optBoolean("ok")) {
                fail(reply);
            } else if ("done".equals(reply.optString("state"))) {
                attempt = null;
                stop();
                dialog.dismiss();
                signedIn.run();
            } else {
                if (qrMode) {
                    drawQr(reply);
                }
                schedulePoll();
            }
        }));
    }

    private void fail(JSONObject reply) {
        failWith(message(activity, reply));
    }

    private void failWith(String text) {
        stop();
        password.getText().clear();
        setFormEnabled(true);
        submit.setEnabled(true);
        if (qrMode) {
            qr.setImageDrawable(null);
            drawnQr = "";
            qrText.setText(text);
            return;
        }
        passwordPage.setVisibility(View.VISIBLE);
        guardPage.setVisibility(View.GONE);
        submit.setVisibility(View.VISIBLE);
        showStatus(text);
    }

    private void drawQr(JSONObject reply) {
        int size = reply.optInt("qrSize");
        String modules = reply.optString("qr", "");
        if (size <= 0 || size > MAX_QR_SIZE || modules.length() != size * size || modules.equals(drawnQr)) {
            return;
        }
        drawnQr = modules;
        int side = (size + 2 * QR_QUIET) * QR_SCALE;
        int[] pixels = new int[side * side];
        Arrays.fill(pixels, 0xFFFFFFFF);
        for (int row = 0; row < size; row++) {
            for (int column = 0; column < size; column++) {
                if (modules.charAt(row * size + column) != '1') {
                    continue;
                }
                int top = (row + QR_QUIET) * QR_SCALE;
                int left = (column + QR_QUIET) * QR_SCALE;
                for (int y = top; y < top + QR_SCALE; y++) {
                    Arrays.fill(pixels, y * side + left, y * side + left + QR_SCALE, 0xFF000000);
                }
            }
        }
        BitmapDrawable drawable = new BitmapDrawable(activity.getResources(),
                Bitmap.createBitmap(pixels, side, side, Bitmap.Config.ARGB_8888));
        drawable.setFilterBitmap(false);
        qr.setImageDrawable(drawable);
        qrText.setText(R.string.steam_qr_steps);
    }

    // Only Steam's RSA ciphertext of the password crosses JNI.
    private static String encrypt(Editable field, String modulus, String exponent)
            throws GeneralSecurityException, CharacterCodingException {
        char[] chars = new char[field.length()];
        field.getChars(0, chars.length, chars, 0);
        ByteBuffer encoded = null;
        byte[] plain = null;
        try {
            encoded = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(chars));
            plain = new byte[encoded.remaining()];
            encoded.get(plain);
            PublicKey key = KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(new BigInteger(modulus, 16), new BigInteger(exponent, 16)));
            Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            return Base64.encodeToString(cipher.doFinal(plain), Base64.NO_WRAP);
        } finally {
            Arrays.fill(chars, '\0');
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
            if (encoded != null && encoded.hasArray()) {
                Arrays.fill(encoded.array(), (byte) 0);
            }
        }
    }

    private static boolean has(JSONArray values, String wanted) {
        if (values == null) {
            return false;
        }
        for (int i = 0; i < values.length(); i++) {
            if (wanted.equals(values.optString(i))) {
                return true;
            }
        }
        return false;
    }

    private static JSONObject json(String key, String value) {
        JSONObject object = new JSONObject();
        try {
            object.put(key, value);
        } catch (JSONException impossible) {
            return object;
        }
        return object;
    }

    private void setFormEnabled(boolean enabled) {
        account.setEnabled(enabled);
        password.setEnabled(enabled);
    }

    private void showProgress(String text) {
        Theming.showStatus(status, text, true);
    }

    private void showStatus(String text) {
        Theming.showStatus(status, text, false);
    }
}
