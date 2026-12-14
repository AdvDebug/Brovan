package dev.brovan.app;

import android.app.Activity;
import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;
import java.util.function.Supplier;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import dev.brovan.BrovanNative;

/**
 * Store accounts on this device. The account record, which holds the store's refresh token, is encrypted with a
 * key that never leaves the Android Keystore and lives outside backups and the file browser's root.
 */
final class StoreAccounts {

    static final String EPIC = "epic";

    private static final String TAG = "BrovanStores";
    private static final String KEY_ALIAS = "brovan_store_accounts";
    private static final int TAG_BITS = 128;

    // Calls that can rotate an account record run one at a time across the launcher and the download job.
    private static final Object RECORD_GATE = new Object();
    // AtomicFile is not safe for a read during a write: a read can delete the write's pending file. Held only for
    // the file operation itself, never across a store call.
    private static final Object FILE_GATE = new Object();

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

    boolean signedIn(String store) {
        return accountFile(store).getBaseFile().exists();
    }

    void call(String store, String op, JSONObject extra, Consumer<JSONObject> onReply) {
        post(() -> execute(store, op, extra), onReply);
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

    void signOut(String store, Runnable done) {
        worker.execute(() -> {
            synchronized (RECORD_GATE) {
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

    JSONObject callNow(String store, String op, JSONObject extra) {
        return execute(store, op, extra);
    }

    // Needs no RECORD_GATE: the store side never refreshes the sign-in for these calls.
    JSONObject callCached(String store, String op, JSONObject extra) {
        try {
            String record = record(store);
            if (record == null) {
                return failure("signedOut", "No account");
            }
            JSONObject request = extra == null ? new JSONObject() : new JSONObject(extra.toString());
            request.put("op", op);
            request.put("store", store);
            request.put("dir", directory().getAbsolutePath());
            request.put("record", record);
            String text = BrovanNative.storeCall(request.toString());
            return text == null ? failure("failed", "No reply") : new JSONObject(text);
        } catch (JSONException failure) {
            return failure("failed", failure.getClass().getSimpleName());
        }
    }

    static JSONObject callWithoutAccount(String op, JSONObject extra) {
        try {
            JSONObject request = extra == null ? new JSONObject() : new JSONObject(extra.toString());
            request.put("op", op);
            request.put("store", EPIC);
            String text = BrovanNative.storeCall(request.toString());
            return text == null ? failure("failed", "No reply") : new JSONObject(text);
        } catch (JSONException failure) {
            return failure("failed", failure.getClass().getSimpleName());
        }
    }

    private JSONObject execute(String store, String op, JSONObject extra) {
        synchronized (RECORD_GATE) {
            return executeLocked(store, op, extra);
        }
    }

    private JSONObject executeLocked(String store, String op, JSONObject extra) {
        try {
            JSONObject request = extra == null ? new JSONObject() : new JSONObject(extra.toString());
            request.put("op", op);
            request.put("store", store);
            request.put("dir", directory().getAbsolutePath());
            request.put("lowMemory", Settings.LOW_MEMORY_LEVELS[new Settings(context).lowMemory()]);
            String record = record(store);
            if (record != null) {
                request.put("record", record);
            }

            String text = BrovanNative.storeCall(request.toString());
            JSONObject reply = text == null ? failure("failed", "No reply") : new JSONObject(text);
            String rotated = reply.optString("record", "");
            if (!rotated.isEmpty()) {
                reply.remove("record");
                try {
                    saveRecord(store, rotated);
                } catch (IOException | GeneralSecurityException unsaved) {
                    Log.w(TAG, "store account record not saved: " + unsaved.getClass().getSimpleName());
                    // A refreshed sign-in that is not saved is refreshed again next time; a new one is lost.
                    if ("signIn".equals(op)) {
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

    private static JSONObject failure(String error, String message) {
        JSONObject reply = new JSONObject();
        try {
            reply.put("ok", false);
            reply.put("error", error);
            reply.put("message", message);
        } catch (JSONException ignored) {
        }
        return reply;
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
            // A record the Keystore key cannot open, such as one restored onto another device, is a signed-out account.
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
                }
            } catch (IOException gone) {
                Log.w(TAG, "store account record already gone: " + gone.getClass().getSimpleName());
            }
        }
    }

    private void deleteRecord(String store) {
        synchronized (FILE_GATE) {
            accountFile(store).delete();
        }
    }

    private void saveRecord(String store, String record) throws IOException, GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        byte[] iv = cipher.getIV();
        byte[] plain = record.getBytes(StandardCharsets.UTF_8);
        byte[] sealed = cipher.doFinal(plain);
        Arrays.fill(plain, (byte) 0);

        File folder = directory();
        if (!folder.isDirectory() && !folder.mkdirs()) {
            throw new IOException("Could not create " + folder);
        }
        AtomicFile file = accountFile(store);
        synchronized (FILE_GATE) {
            FileOutputStream out = file.startWrite();
            try {
                out.write(iv.length);
                out.write(iv);
                out.write(sealed);
                file.finishWrite(out);
            } catch (IOException failure) {
                file.failWrite(out);
                throw failure;
            }
        }
    }

    private static SecretKey key() throws GeneralSecurityException, IOException {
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
