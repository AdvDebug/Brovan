package dev.brovan.app;

import android.app.Activity;
import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import android.util.Log;

import androidx.appcompat.app.AppCompatActivity;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;
import java.util.function.Supplier;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import dev.brovan.BrovanNative;

final class StoreAccounts {

    static final String EPIC = "epic";
    static final String STEAM = "steam";

    private static final String TAG = "BrovanStores";
    private static final String KEY_ALIAS = "brovan_store_accounts";
    private static final int TAG_BITS = 128;

    // Calls that can rotate a store's account record run one at a time across the launcher and the download job.
    private static final Map<String, Object> RECORD_GATES = new ConcurrentHashMap<>();
    // An AtomicFile read can discard a pending write.
    private static final Object FILE_GATE = new Object();
    // Both stores seal their records with the one Keystore key.
    private static final Object KEY_GATE = new Object();
    private static final Map<String, Integer> SIGN_OUTS = new ConcurrentHashMap<>();

    private final Context context;
    private final Activity activity;
    private final ExecutorService worker;

    StoreAccounts(Activity activity, ExecutorService worker) {
        this.context = activity;
        this.activity = activity;
        this.worker = worker;
    }

    StoreAccounts(Context context) {
        this.context = context.getApplicationContext();
        this.activity = null;
        this.worker = null;
    }

    File directory() {
        return new File(context.getNoBackupFilesDir(), "stores");
    }

    String accountName(String store) {
        String record = record(store);
        if (record == null) {
            return null;
        }
        try {
            return new JSONObject(record).optString("name", "");
        } catch (JSONException damaged) {
            return null;
        }
    }

    String accountId(String store) {
        String record = record(store);
        if (record == null) {
            return "";
        }
        try {
            return new JSONObject(record).optString("account", "");
        } catch (JSONException damaged) {
            return "";
        }
    }

    boolean signedIn(String store) {
        return accountFile(store).getBaseFile().exists();
    }

    String summary(String store) {
        String name = accountName(store);
        return name == null ? context.getString(R.string.account_signed_out)
                : context.getString(R.string.account_signed_in, name.isEmpty() ? "?" : name);
    }

    static String label(Context context, String store) {
        return context.getString(STEAM.equals(store) ? R.string.gaming_tab_steam : R.string.gaming_tab_epic);
    }

    static String message(Context context, String store, JSONObject reply) {
        return STEAM.equals(store) ? SteamSignIn.message(context, reply) : EpicSignIn.message(context, reply);
    }

    static String failure(Context context, String store, JSONObject reply) {
        if ("network".equals(reply.optString("error"))) {
            return context.getString(STEAM.equals(store) ? R.string.steam_offline : R.string.epic_offline);
        }
        String message = reply.optString("message");
        return message.isEmpty() ? context.getString(R.string.download_failed_unknown) : message;
    }

    static void showSignIn(AppCompatActivity activity, StoreAccounts accounts, String store, Runnable signedIn) {
        if (STEAM.equals(store)) {
            SteamSignIn.show(activity, accounts, signedIn);
        } else {
            EpicSignIn.show(activity, accounts, signedIn);
        }
    }

    static void accountRow(AppCompatActivity activity, StoreAccounts accounts, String store, Runnable changed) {
        boolean steam = STEAM.equals(store);
        if (!accounts.signedIn(store)) {
            showSignIn(activity, accounts, store, changed);
            return;
        }
        Theming.dialog(activity)
                .setTitle(steam ? R.string.account_sign_out_steam_title : R.string.account_sign_out_title)
                .setMessage(R.string.account_sign_out_body)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.account_sign_out, (dialog, which) -> accounts.signOut(store, changed))
                .show();
    }

    void call(String store, String op, JSONObject extra, Consumer<JSONObject> onReply) {
        post(() -> callNow(store, op, extra), onReply);
    }

    void callCached(String store, String op, JSONObject extra, Consumer<JSONObject> onReply) {
        post(() -> callCached(store, op, extra), onReply);
    }

    private void post(Supplier<JSONObject> work, Consumer<JSONObject> onReply) {
        worker.execute(() -> {
            JSONObject reply = work.get();
            activity.runOnUiThread(() -> {
                if (!activity.isDestroyed()) {
                    onReply.accept(reply);
                }
            });
        });
    }

    private static Object recordGate(String store) {
        return RECORD_GATES.computeIfAbsent(store, name -> new Object());
    }

    void signOut(String store, Runnable done) {
        worker.execute(() -> {
            synchronized (recordGate(store)) {
                executeLocked(store, "signOut", null);
                deleteRecord(store);
            }
            activity.runOnUiThread(() -> {
                if (!activity.isDestroyed()) {
                    done.run();
                }
            });
        });
    }

    // Needs no record gate: the store side never refreshes the sign-in for these calls.
    JSONObject callCached(String store, String op, JSONObject extra) {
        try {
            String record = record(store);
            if (record == null) {
                return failure("signedOut", "No account");
            }
            JSONObject request = makeRequest(store, op, extra);
            request.put("dir", directory().getAbsolutePath());
            request.put("record", record);
            return invoke(request);
        } catch (JSONException failure) {
            return failure("failed", failure.getClass().getSimpleName());
        }
    }

    static JSONObject callWithoutAccount(String store, String op, JSONObject extra) {
        try {
            return invoke(makeRequest(store, op, extra));
        } catch (JSONException failure) {
            return failure("failed", failure.getClass().getSimpleName());
        }
    }

    private static JSONObject makeRequest(String store, String op, JSONObject extra) throws JSONException {
        JSONObject request = extra == null ? new JSONObject() : new JSONObject(extra.toString());
        request.put("op", op);
        request.put("store", store);
        return request;
    }

    private static JSONObject invoke(JSONObject request) throws JSONException {
        String text = BrovanNative.storeCall(request.toString());
        return text == null ? failure("failed", "No reply") : new JSONObject(text);
    }

    JSONObject callNow(String store, String op, JSONObject extra) {
        synchronized (recordGate(store)) {
            return executeLocked(store, op, extra);
        }
    }

    private JSONObject executeLocked(String store, String op, JSONObject extra) {
        try {
            String record = record(store);
            JSONObject reply = execute(store, op, extra, record);
            String rotated = reply.optString("record", "");
            if (!rotated.isEmpty()) {
                reply.remove("record");
                byte[] sealed = null;
                try {
                    sealed = seal(rotated);
                    writeRecord(store, sealed);
                } catch (IOException | GeneralSecurityException unsaved) {
                    Log.w(TAG, "store account record not saved: " + unsaved.getClass().getSimpleName());
                    // A refresh that is not saved runs again next time; a new sign-in would be lost.
                    if ("signIn".equals(op)) {
                        return failure("failed", unsaved.getClass().getSimpleName());
                    }
                    if ("done".equals(reply.optString("state"))) {
                        execute(store, "signOut", null, null);
                        if (sealed != null) {
                            deleteRecordIfUnchanged(store, sealed);
                        }
                        return failure("failed", unsaved.getClass().getSimpleName());
                    }
                }
            }
            if ("signedOut".equals(reply.optString("error")) && record != null) {
                deleteRecord(store);
            }
            return reply;
        } catch (JSONException failure) {
            Log.e(TAG, "store call failed: " + failure.getClass().getSimpleName());
            return failure("failed", failure.getClass().getSimpleName());
        }
    }

    private JSONObject execute(String store, String op, JSONObject extra, String record) throws JSONException {
        JSONObject request = makeRequest(store, op, extra);
        request.put("dir", directory().getAbsolutePath());
        request.put("lowMemory", Settings.LOW_MEMORY_LEVELS[new Settings(context).lowMemory()]);
        if (record != null) {
            request.put("record", record);
        }
        return invoke(request);
    }

    private static JSONObject failure(String error, String message) {
        Map<String, Object> values = new HashMap<>();
        values.put("ok", false);
        values.put("error", error);
        values.put("message", message);
        return new JSONObject(values);
    }

    private AtomicFile accountFile(String store) {
        return new AtomicFile(new File(directory(), store + ".account"));
    }

    private String record(String store) {
        AtomicFile file = accountFile(store);
        byte[] sealed;
        synchronized (FILE_GATE) {
            if (!file.getBaseFile().exists()) {
                return null;
            }
            try {
                sealed = file.readFully();
            } catch (IOException unreadable) {
                Log.w(TAG, "store account record unreadable: " + unreadable.getClass().getSimpleName());
                return null;
            }
        }
        try {
            int ivLength = sealed.length > 0 ? sealed[0] : 0;
            if (ivLength <= 0 || sealed.length <= 1 + ivLength) {
                throw new GeneralSecurityException("short record");
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(TAG_BITS, sealed, 1, ivLength));
            byte[] plain = cipher.doFinal(sealed, 1 + ivLength, sealed.length - 1 - ivLength);
            String record = new String(plain, StandardCharsets.UTF_8);
            Arrays.fill(plain, (byte) 0);
            return record;
        } catch (IOException | GeneralSecurityException unreadable) {
            // Keystore keys stay on one device, so a record restored elsewhere cannot be opened.
            Log.w(TAG, "store account record unreadable: " + unreadable.getClass().getSimpleName());
            deleteRecordIfUnchanged(store, sealed);
            return null;
        }
    }

    private void deleteRecordIfUnchanged(String store, byte[] sealed) {
        synchronized (FILE_GATE) {
            AtomicFile file = accountFile(store);
            try {
                if (Arrays.equals(file.readFully(), sealed)) {
                    file.delete();
                    SIGN_OUTS.merge(store, 1, Integer::sum);
                }
            } catch (IOException gone) {
                Log.w(TAG, "store account record already gone: " + gone.getClass().getSimpleName());
            }
        }
    }

    static int signOuts(String store) {
        return SIGN_OUTS.getOrDefault(store, 0);
    }

    private void deleteRecord(String store) {
        synchronized (FILE_GATE) {
            accountFile(store).delete();
        }
        SIGN_OUTS.merge(store, 1, Integer::sum);
    }

    private static byte[] seal(String record) throws IOException, GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        byte[] iv = cipher.getIV();
        byte[] plain = record.getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = cipher.doFinal(plain);
        Arrays.fill(plain, (byte) 0);
        byte[] sealed = new byte[1 + iv.length + encrypted.length];
        sealed[0] = (byte) iv.length;
        System.arraycopy(iv, 0, sealed, 1, iv.length);
        System.arraycopy(encrypted, 0, sealed, 1 + iv.length, encrypted.length);
        return sealed;
    }

    private void writeRecord(String store, byte[] sealed) throws IOException {
        File folder = directory();
        if (!folder.isDirectory() && !folder.mkdirs()) {
            throw new IOException("Could not create " + folder);
        }
        AtomicFile file = accountFile(store);
        synchronized (FILE_GATE) {
            FileOutputStream out = file.startWrite();
            try {
                out.write(sealed);
                file.finishWrite(out);
            } catch (IOException failure) {
                file.failWrite(out);
                throw failure;
            }
            // AtomicFile.finishWrite logs a failed rename instead of throwing it.
            if (!Arrays.equals(file.readFully(), sealed)) {
                throw new IOException("store account record not committed");
            }
        }
    }

    private static SecretKey key() throws GeneralSecurityException, IOException {
        synchronized (KEY_GATE) {
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            KeyStore.Entry entry = store.getEntry(KEY_ALIAS, null);
            if (entry instanceof KeyStore.SecretKeyEntry) {
                return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            }

            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());
            return generator.generateKey();
        }
    }
}
