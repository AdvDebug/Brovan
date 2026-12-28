#include <jni.h>
#include <android/bitmap.h>
#include <android/log.h>
#include <android/native_window.h>
#include <android/native_window_jni.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

#define TAG "BrovanJni"
#define METHOD(name) Java_dev_brovan_BrovanNative_native##name

extern int brovan_init(const char *baseDirectory);
extern int brovan_install_windows(int mediaDescriptor, int acceptLicense, int imageIndex);
extern jchar *brovan_list_installed(const jchar *directory, int length);
extern jchar *brovan_installed_fingerprint(const jchar *directory, int length);
extern void brovan_free_installed_json(jchar *json);
extern int brovan_session_id(char *buffer, int capacity);
extern int brovan_start_failure_text(int status, char *buffer, int capacity);
extern int brovan_build(char *buffer, int capacity);
extern jchar *brovan_list_runs(const char *baseDirectory);
extern int brovan_export_report(const char *baseDirectory, const char *session, const char *zipPath,
                                const char *deviceFacts);
extern int brovan_install_runtimes(int acceptLicense);
extern int brovan_install_dxvk(const char *version);
extern jchar *brovan_store_call(const char *request);
extern void brovan_set_log_sink(void *sink);
extern void brovan_set_exit_sink(void *sink);
extern void brovan_set_install_progress_sink(void *sink);
extern void brovan_set_text_sink(void *sink);
extern void brovan_set_spawn_sink(void *sink);
extern void brovan_join_session(const char *sessionId, unsigned int spawnToken, int depth);
extern void brovan_set_surface(void *nativeWindow, int width, int height, int densityDpi);
extern void brovan_clear_surface(void);
extern int brovan_top_levels_enabled(void);
extern void brovan_keep_window_sizes(void);
extern int brovan_start(const char *binaryPath, const char *guestCommandLine, const char *workingDirectory,
                        const char *commands, const char *settingsJson, const char *programRoot,
                        const char *programGuestPath);
extern int brovan_is_running(void);
extern void brovan_send_command(const char *command);
extern void brovan_request_close(void);
extern void brovan_stop(void);
extern void brovan_request_repaint(void);
extern void brovan_inject_pointer(int action, int button, int x, int y, int buttons);
extern void brovan_inject_mouse_travel(int deltaX, int deltaY);
extern void brovan_inject_scroll(int delta, int x, int y, int buttons);
extern void brovan_inject_key(int down, int virtualKey, int scanCode);
extern void brovan_inject_focus(int focused);
extern void brovan_gamepad_connect(int id);
extern void brovan_gamepad_disconnect(int id);
extern void brovan_gamepad_state(int id, int buttons, int leftTrigger, int rightTrigger, int leftX, int leftY,
                                 int rightX, int rightY);
extern void brovan_set_rumble_sink(void *sink);
extern void brovan_set_cursor_sink(void *sink);
extern int brovan_get_window_title(char *buffer, int capacity);
extern int brovan_install_failure_text(char *buffer, int capacity);
extern int brovan_list_windows(char *buffer, int capacity);
extern void brovan_select_window(unsigned long long hwnd);
extern int brovan_debug_query(const char *request, char *buffer, int capacity);
extern void brovan_debug_pause(void);
extern void brovan_set_player_sink(void *sink);
extern void brovan_set_message_sink(void *sink);
extern void brovan_set_layer_sinks(void *create, void *apply, void *release);
extern void brovan_terminal_key(int down, int virtualKey, int character, int controlKeyState);
extern void brovan_terminal_resize(int columns, int rows);
extern int brovan_terminal_snapshot(int *buffer, int capacity, int scrollBack);
extern int brovan_frame_read(float *summary, unsigned int *gaps, int capacity);

static JavaVM *g_vm;
static jclass g_callbacks;
static jmethodID g_onLog;
static jmethodID g_onExit;
static jmethodID g_onInstallProgress;
static jmethodID g_onTextMetrics;
static jmethodID g_onTextBitmap;
static jmethodID g_onSpawn;
static jmethodID g_onPlayer;
static jmethodID g_onMessageBox;
static jmethodID g_onRumble;
static jmethodID g_onCursor;
static jclass g_layers;
static jmethodID g_layerCreate;
static jmethodID g_layerApply;
static jmethodID g_layerRelease;
static pthread_key_t g_attachment_key;
static int g_attachment_key_ready;

typedef struct {
    JNIEnv *env;
    int attached;
} Attachment;

/* ART aborts a thread that exits while still attached, so a thread kept attached across calls must
   detach from here. */
static void detach_at_thread_exit(void *value) {
    (void)value;

    if (g_vm != NULL) {
        (*g_vm)->DetachCurrentThread(g_vm);
    }
}

static Attachment attach(void) {
    Attachment attachment = {NULL, 0};

    if (g_vm == NULL) {
        return attachment;
    }

    if ((*g_vm)->GetEnv(g_vm, (void **)&attachment.env, JNI_VERSION_1_6) == JNI_OK) {
        return attachment;
    }

    /* Guest and emulator threads are created by the .NET runtime and are unknown to the JVM until
       attached; any JNI call from them without this crashes the process. */
    if ((*g_vm)->AttachCurrentThread(g_vm, &attachment.env, NULL) != JNI_OK) {
        return attachment;
    }

    /* Developer mode sends thousands of trace lines down this path, and an attach/detach pair per line
       costs far more than the call itself, so the attachment is kept for the life of the thread. */
    if (g_attachment_key_ready && pthread_setspecific(g_attachment_key, attachment.env) == 0) {
        return attachment;
    }

    attachment.attached = 1;
    return attachment;
}

static void detach(Attachment attachment) {
    if (attachment.attached) {
        (*g_vm)->DetachCurrentThread(g_vm);
    }
}

static void on_log(const char *text) {
    if (text == NULL || g_callbacks == NULL || g_onLog == NULL) {
        return;
    }

    Attachment attachment = attach();
    if (attachment.env == NULL) {
        return;
    }

    jstring line = (*attachment.env)->NewStringUTF(attachment.env, text);
    if (line != NULL) {
        (*attachment.env)->CallStaticVoidMethod(attachment.env, g_callbacks, g_onLog, line);
        (*attachment.env)->DeleteLocalRef(attachment.env, line);
    }

    detach(attachment);
}

static void on_install_progress(long long filesDone, long long filesTotal,
                                long long bytesDone, long long bytesTotal) {
    if (g_callbacks == NULL || g_onInstallProgress == NULL) {
        return;
    }

    Attachment attachment = attach();
    if (attachment.env == NULL) {
        return;
    }

    (*attachment.env)->CallStaticVoidMethod(attachment.env, g_callbacks, g_onInstallProgress,
                                            (jlong)filesDone, (jlong)filesTotal,
                                            (jlong)bytesDone, (jlong)bytesTotal);
    detach(attachment);
}

static void on_exit_guest(int reason) {
    if (g_callbacks == NULL || g_onExit == NULL) {
        return;
    }

    Attachment attachment = attach();
    if (attachment.env == NULL) {
        return;
    }

    (*attachment.env)->CallStaticVoidMethod(attachment.env, g_callbacks, g_onExit, (jint)reason);
    detach(attachment);
}

/* The calling guest thread blocks until the new process reports itself, so this only asks for the launch. */
static int on_spawn(const char *image, const char *arguments, const char *workingDirectory,
                    const char *sessionId, unsigned int spawnToken, int depth) {
    if (image == NULL || g_callbacks == NULL || g_onSpawn == NULL) {
        return 0;
    }

    Attachment attachment = attach();
    JNIEnv *env = attachment.env;
    if (env == NULL) {
        return 0;
    }

    jstring imageText = (*env)->NewStringUTF(env, image);
    jstring argumentsText = (*env)->NewStringUTF(env, arguments == NULL ? "" : arguments);
    jstring directoryText = (*env)->NewStringUTF(env, workingDirectory == NULL ? "" : workingDirectory);
    jstring sessionText = (*env)->NewStringUTF(env, sessionId == NULL ? "" : sessionId);

    jboolean accepted = JNI_FALSE;

    if (imageText != NULL && argumentsText != NULL && directoryText != NULL && sessionText != NULL) {
        accepted = (*env)->CallStaticBooleanMethod(env, g_callbacks, g_onSpawn, imageText, argumentsText,
                                                   directoryText, sessionText, (jint)spawnToken, (jint)depth);

        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionDescribe(env);
            (*env)->ExceptionClear(env);
            accepted = JNI_FALSE;
        }
    }

    if (imageText != NULL) {
        (*env)->DeleteLocalRef(env, imageText);
    }
    if (argumentsText != NULL) {
        (*env)->DeleteLocalRef(env, argumentsText);
    }
    if (directoryText != NULL) {
        (*env)->DeleteLocalRef(env, directoryText);
    }
    if (sessionText != NULL) {
        (*env)->DeleteLocalRef(env, sessionText);
    }

    detach(attachment);
    return accepted == JNI_TRUE ? 1 : 0;
}

/* Runs on a guest thread. */
static void on_rumble(int id, int lowMotor, int highMotor) {
    if (g_callbacks == NULL || g_onRumble == NULL) {
        return;
    }

    Attachment attachment = attach();
    JNIEnv *env = attachment.env;
    if (env == NULL) {
        return;
    }

    (*env)->CallStaticVoidMethod(env, g_callbacks, g_onRumble, (jint)id, (jint)lowMotor, (jint)highMotor);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
    }

    detach(attachment);
}

static void on_cursor(int shape, const int *pixels, int width, int height, int hotX, int hotY) {
    if (g_callbacks == NULL || g_onCursor == NULL) {
        return;
    }

    Attachment attachment = attach();
    JNIEnv *env = attachment.env;
    if (env == NULL) {
        return;
    }

    jintArray array = pixels == NULL ? NULL : (*env)->NewIntArray(env, width * height);
    if (array != NULL) {
        (*env)->SetIntArrayRegion(env, array, 0, width * height, (const jint *)pixels);
    }

    if (pixels == NULL || array != NULL) {
        (*env)->CallStaticVoidMethod(env, g_callbacks, g_onCursor, (jint)shape, array, (jint)width, (jint)height,
                                     (jint)hotX, (jint)hotY);
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
    }
    if (array != NULL) {
        (*env)->DeleteLocalRef(env, array);
    }

    detach(attachment);
}

/* Attached threads carry pending exceptions into later JNI calls. */
static void on_player(int event) {
    if (g_callbacks == NULL || g_onPlayer == NULL) {
        return;
    }

    Attachment attachment = attach();
    JNIEnv *env = attachment.env;
    if (env == NULL) {
        return;
    }

    (*env)->CallStaticVoidMethod(env, g_callbacks, g_onPlayer, (jint)event);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
    }

    detach(attachment);
}

static int on_message_box(const jchar *caption, int captionLength, const jchar *text, int textLength,
                          const jchar *buttons, int buttonsLength, const int *ids, int count, int defaultIndex,
                          int escapeId, int icon) {
    if (g_callbacks == NULL || g_onMessageBox == NULL || count <= 0 || caption == NULL || text == NULL ||
        buttons == NULL || ids == NULL) {
        return 0;
    }

    Attachment attachment = attach();
    JNIEnv *env = attachment.env;
    if (env == NULL) {
        return 0;
    }

    jint answer = 0;
    jstring captionText = (*env)->NewString(env, caption, captionLength);
    jstring bodyText = (*env)->NewString(env, text, textLength);
    jstring buttonText = (*env)->NewString(env, buttons, buttonsLength);
    jintArray idArray = (*env)->NewIntArray(env, count);

    if (captionText != NULL && bodyText != NULL && buttonText != NULL && idArray != NULL) {
        (*env)->SetIntArrayRegion(env, idArray, 0, count, (const jint *)ids);
        answer = (*env)->CallStaticIntMethod(env, g_callbacks, g_onMessageBox, captionText, bodyText, buttonText,
                                             idArray, (jint)defaultIndex, (jint)escapeId, (jint)icon);
    }

    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
        answer = 0;
    }

    if (captionText != NULL) {
        (*env)->DeleteLocalRef(env, captionText);
    }
    if (bodyText != NULL) {
        (*env)->DeleteLocalRef(env, bodyText);
    }
    if (buttonText != NULL) {
        (*env)->DeleteLocalRef(env, buttonText);
    }
    if (idArray != NULL) {
        (*env)->DeleteLocalRef(env, idArray);
    }

    detach(attachment);
    return (int)answer;
}

static int clear_exception(JNIEnv *env) {
    if (!(*env)->ExceptionCheck(env)) {
        return 0;
    }

    (*env)->ExceptionDescribe(env);
    (*env)->ExceptionClear(env);
    return 1;
}

static void *layer_create(int id) {
    Attachment attachment = attach();
    JNIEnv *env = attachment.env;
    if (env == NULL) {
        return NULL;
    }

    ANativeWindow *window = NULL;
    jobject surface = (*env)->CallStaticObjectMethod(env, g_layers, g_layerCreate, (jint)id);
    if (!clear_exception(env) && surface != NULL) {
        window = ANativeWindow_fromSurface(env, surface);
    }

    if (surface != NULL) {
        (*env)->DeleteLocalRef(env, surface);
    }

    if (window == NULL) {
        (*env)->CallStaticVoidMethod(env, g_layers, g_layerRelease, (jint)id);
        clear_exception(env);
    }

    detach(attachment);
    return window;
}

static void layer_apply(int id, int x, int y, int width, int height, int z, int shown, float alpha) {
    Attachment attachment = attach();
    JNIEnv *env = attachment.env;
    if (env == NULL) {
        return;
    }

    (*env)->CallStaticVoidMethod(env, g_layers, g_layerApply, (jint)id, (jint)x, (jint)y, (jint)width, (jint)height,
                                 (jint)z, shown != 0 ? JNI_TRUE : JNI_FALSE, (jfloat)alpha);
    clear_exception(env);
    detach(attachment);
}

static void layer_release(int id) {
    Attachment attachment = attach();
    JNIEnv *env = attachment.env;
    if (env == NULL) {
        return;
    }

    (*env)->CallStaticVoidMethod(env, g_layers, g_layerRelease, (jint)id);
    clear_exception(env);
    detach(attachment);
}

static void find_layers(JNIEnv *env) {
    jclass layers = (*env)->FindClass(env, "dev/brovan/GuestLayers");
    if (clear_exception(env) || layers == NULL) {
        return;
    }

    jmethodID available = (*env)->GetStaticMethodID(env, layers, "available", "()Z");
    if (!clear_exception(env) && available != NULL && (*env)->CallStaticBooleanMethod(env, layers, available)
        && !clear_exception(env)) {
        g_layerCreate = (*env)->GetStaticMethodID(env, layers, "create", "(I)Landroid/view/Surface;");
        g_layerApply = (*env)->GetStaticMethodID(env, layers, "apply", "(IIIIIIZF)V");
        g_layerRelease = (*env)->GetStaticMethodID(env, layers, "release", "(I)V");
        if (!clear_exception(env) && g_layerCreate != NULL && g_layerApply != NULL && g_layerRelease != NULL) {
            g_layers = (jclass)(*env)->NewGlobalRef(env, layers);
        }
    }

    (*env)->DeleteLocalRef(env, layers);
}

static void register_layers(JNIEnv *env) {
    if (g_layers == NULL) {
        find_layers(env);
    }

    if (g_layers != NULL) {
        brovan_set_layer_sinks((void *)&layer_create, (void *)&layer_apply, (void *)&layer_release);
    }
}

#define TEXT_FIELD_COUNT 8

/* Mirrors AndroidText.TextRequest. */
typedef struct {
    unsigned char *coverage;
    int capacity;
    int width;
    int height;
    int ascent;
    int descent;
    int leading;
    int average;
    int maximum;
    int padding;
} BrovanText;

static int copy_coverage(JNIEnv *env, jstring text, BrovanText *request) {
    jobject bitmap = (*env)->CallStaticObjectMethod(env, g_callbacks, g_onTextBitmap, text);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return 0;
    }

    if (bitmap == NULL) {
        return 0;
    }

    AndroidBitmapInfo info;
    void *pixels = NULL;
    int copied = 0;

    if (AndroidBitmap_getInfo(env, bitmap, &info) == ANDROID_BITMAP_RESULT_SUCCESS &&
        info.format == ANDROID_BITMAP_FORMAT_A_8 &&
        (int)info.width >= request->width && (int)info.height >= request->height &&
        AndroidBitmap_lockPixels(env, bitmap, &pixels) == ANDROID_BITMAP_RESULT_SUCCESS) {

        for (int row = 0; row < request->height; row++) {
            memcpy(request->coverage + (size_t)row * (size_t)request->width,
                   (unsigned char *)pixels + (size_t)row * (size_t)info.stride,
                   (size_t)request->width);
        }

        AndroidBitmap_unlockPixels(env, bitmap);
        copied = 1;
    }

    (*env)->DeleteLocalRef(env, bitmap);
    return copied;
}

/* A NULL text asks for the font metrics alone, and a NULL coverage buffer for a measurement. Filling the
   dimensions and reporting failure is how a buffer that is too small asks the caller to grow it. */
static int on_text(const char *utf8, BrovanText *request) {
    if (request == NULL || g_callbacks == NULL || g_onTextMetrics == NULL || g_onTextBitmap == NULL) {
        return 0;
    }

    Attachment attachment = attach();
    JNIEnv *env = attachment.env;
    if (env == NULL) {
        return 0;
    }

    int result = 0;
    jstring text = utf8 == NULL ? NULL : (*env)->NewStringUTF(env, utf8);
    jintArray fields = (*env)->CallStaticObjectMethod(env, g_callbacks, g_onTextMetrics, text);

    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        fields = NULL;
    }

    if (fields != NULL) {
        jint values[TEXT_FIELD_COUNT];
        (*env)->GetIntArrayRegion(env, fields, 0, TEXT_FIELD_COUNT, values);
        (*env)->DeleteLocalRef(env, fields);

        request->width = values[0];
        request->height = values[1];
        request->ascent = values[2];
        request->descent = values[3];
        request->leading = values[4];
        request->average = values[5];
        request->maximum = values[6];
        request->padding = values[7];

        if (request->coverage == NULL) {
            result = 1;
        } else if (request->width > 0 && request->height > 0 &&
                   (long long)request->capacity >= (long long)request->width * (long long)request->height) {
            result = copy_coverage(env, text, request);
        }
    }

    if (text != NULL) {
        (*env)->DeleteLocalRef(env, text);
    }

    detach(attachment);
    return result;
}

/* Borrowed UTF-8 view of a jstring; release() must be called with the same jstring. */
static const char *borrow(JNIEnv *env, jstring value) {
    return value == NULL ? NULL : (*env)->GetStringUTFChars(env, value, NULL);
}

static void release(JNIEnv *env, jstring value, const char *borrowed) {
    if (value != NULL && borrowed != NULL) {
        (*env)->ReleaseStringUTFChars(env, value, borrowed);
    }
}

static jstring read_into_string(JNIEnv *env, int (*reader)(char *, int), int capacity) {
    char *buffer = malloc((size_t)capacity);
    if (buffer == NULL) {
        return (*env)->NewStringUTF(env, "");
    }

    buffer[0] = '\0';
    reader(buffer, capacity);

    jstring result = (*env)->NewStringUTF(env, buffer);
    free(buffer);
    return result;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_vm = vm;
    g_attachment_key_ready = pthread_key_create(&g_attachment_key, detach_at_thread_exit) == 0;
    return JNI_VERSION_1_6;
}

/* Android keeps its trust store as an OpenSSL hashed directory, but not where OpenSSL looks by default
   (/etc/ssl/certs is empty here), so TLS fails to validate anything until SSL_CERT_DIR points at it. This has to
   go through the real setenv: .NET's Environment.SetEnvironmentVariable does not touch the native environment on
   Unix, so OpenSSL would never see it. */
static void use_system_certificates(void) {
    if (getenv("SSL_CERT_DIR") != NULL) {
        return;
    }

    static const char *const directories[] = {
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    };

    char combined[256];
    size_t used = 0;

    for (size_t i = 0; i < sizeof(directories) / sizeof(directories[0]); i++) {
        struct stat info;
        if (stat(directories[i], &info) != 0 || !S_ISDIR(info.st_mode)) {
            continue;
        }

        size_t length = strlen(directories[i]);
        if (used + length + 2 > sizeof(combined)) {
            break;
        }

        if (used != 0) {
            combined[used++] = ':';
        }

        memcpy(combined + used, directories[i], length);
        used += length;
    }

    if (used == 0) {
        __android_log_print(ANDROID_LOG_WARN, TAG, "no system certificate directory; HTTPS will fail");
        return;
    }

    combined[used] = '\x00';
    setenv("SSL_CERT_DIR", combined, 0);
}

/* The tombstone does not carry the words around the faulting address, which say whether the thread ran
   into never-written buffer or into the middle of another block. BROVAN_TRAP_SIGILL opts in. */
static int sigill_readable(uintptr_t address) {
    size_t page = (size_t)getpagesize();
    void *base = (void *)(address & ~(uintptr_t)(page - 1));
    return msync(base, page, MS_ASYNC) == 0;
}

static void report_sigill(int signal_number, siginfo_t *info, void *context) {
    (void)info;

    const ucontext_t *state = (const ucontext_t *)context;
    uintptr_t pc = (uintptr_t)state->uc_mcontext.pc;
    char text[320];
    int used = 0;

    /* The faulting page is mapped, the ones around it need not be, and a fault here would replace the
       tombstone. */
    uintptr_t first = sigill_readable(pc - 32) ? pc - 32 : pc;
    uintptr_t last = sigill_readable(pc + 32) ? pc + 32 : pc + 4;

    for (uintptr_t at = first; at < last && used < (int)sizeof(text) - 12; at += 4) {
        used += snprintf(text + used, sizeof(text) - (size_t)used, "%s%08x", at == pc ? " | " : " ",
                         *(const uint32_t *)at);
    }

    __android_log_print(ANDROID_LOG_ERROR, TAG, "[sigill] pc=%p lr=%p words:%s", (void *)pc,
                        (void *)(uintptr_t)state->uc_mcontext.regs[30], text);

    FILE *maps = fopen("/proc/self/maps", "re");
    if (maps != NULL) {
        char line[256];
        while (fgets(line, sizeof(line), maps) != NULL) {
            unsigned long long low = 0, high = 0;
            if (sscanf(line, "%llx-%llx", &low, &high) == 2 && pc >= low && pc < high) {
                __android_log_print(ANDROID_LOG_ERROR, TAG, "[sigill] mapping %s", line);
                break;
            }
        }
        fclose(maps);
    }

    struct sigaction restore;
    memset(&restore, 0, sizeof(restore));
    restore.sa_handler = SIG_DFL;
    sigaction(signal_number, &restore, NULL);
}

static void trap_sigill(void) {
    if (getenv("BROVAN_TRAP_SIGILL") == NULL) {
        return;
    }

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = &report_sigill;
    action.sa_flags = SA_SIGINFO;
    sigaction(SIGILL, &action, NULL);
}

JNIEXPORT jint JNICALL METHOD(Init)(JNIEnv *env, jclass clazz, jstring baseDirectory) {
    if (g_callbacks == NULL) {
        g_callbacks = (jclass)(*env)->NewGlobalRef(env, clazz);
        g_onLog = (*env)->GetStaticMethodID(env, clazz, "onNativeLog", "(Ljava/lang/String;)V");
        g_onExit = (*env)->GetStaticMethodID(env, clazz, "onNativeExit", "(I)V");
        g_onInstallProgress = (*env)->GetStaticMethodID(env, clazz, "onNativeInstallProgress", "(JJJJ)V");
        g_onTextMetrics = (*env)->GetStaticMethodID(env, clazz, "onNativeTextMetrics", "(Ljava/lang/String;)[I");
        g_onTextBitmap = (*env)->GetStaticMethodID(env, clazz, "onNativeRasterizeText",
                                                   "(Ljava/lang/String;)Landroid/graphics/Bitmap;");
        g_onSpawn = (*env)->GetStaticMethodID(env, clazz, "onNativeSpawn",
                                              "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;II)Z");
        g_onPlayer = (*env)->GetStaticMethodID(env, clazz, "onNativePlayer", "(I)V");
        g_onMessageBox = (*env)->GetStaticMethodID(env, clazz, "onNativeMessageBox",
                                                   "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;[IIII)I");
        g_onRumble = (*env)->GetStaticMethodID(env, clazz, "onNativeRumble", "(III)V");
        g_onCursor = (*env)->GetStaticMethodID(env, clazz, "onNativeCursor", "(I[IIIII)V");
        (*env)->ExceptionClear(env);
    }

    const char *path = borrow(env, baseDirectory);
    if (path == NULL) {
        return -3;
    }

    use_system_certificates();

    int status = brovan_init(path);
    release(env, baseDirectory, path);

    if (status == 0) {
        brovan_set_log_sink((void *)&on_log);
        brovan_set_exit_sink((void *)&on_exit_guest);
        brovan_set_install_progress_sink((void *)&on_install_progress);
        brovan_set_text_sink((void *)&on_text);
        brovan_set_spawn_sink((void *)&on_spawn);
        brovan_set_player_sink((void *)&on_player);
        brovan_set_message_sink((void *)&on_message_box);
        brovan_set_rumble_sink((void *)&on_rumble);
        brovan_set_cursor_sink((void *)&on_cursor);
        register_layers(env);
        trap_sigill();
    } else {
        __android_log_print(ANDROID_LOG_ERROR, TAG, "brovan_init failed: %d", status);
    }

    return status;
}

static jstring take_json(JNIEnv *env, jchar *json) {
    if (json == NULL) {
        return NULL;
    }

    jsize count = 0;
    while (json[count] != 0) {
        count++;
    }
    jstring result = (*env)->NewString(env, json, count);
    brovan_free_installed_json(json);
    return result;
}

static jstring installed_json(JNIEnv *env, jstring directory, jchar *(*read_json)(const jchar *, int)) {
    if (directory == NULL) {
        return NULL;
    }

    jsize length = (*env)->GetStringLength(env, directory);
    if (length == 0 || length > 4096) {
        return NULL;
    }
    const jchar *path = (*env)->GetStringChars(env, directory, NULL);
    if (path == NULL) {
        return NULL;
    }

    jchar *json = read_json(path, length);
    (*env)->ReleaseStringChars(env, directory, path);
    return take_json(env, json);
}

JNIEXPORT jstring JNICALL METHOD(ListInstalled)(JNIEnv *env, jclass clazz, jstring directory) {
    (void)clazz;
    return installed_json(env, directory, brovan_list_installed);
}

JNIEXPORT jstring JNICALL METHOD(InstalledFingerprint)(JNIEnv *env, jclass clazz, jstring directory) {
    (void)clazz;
    return installed_json(env, directory, brovan_installed_fingerprint);
}

JNIEXPORT jstring JNICALL METHOD(SessionId)(JNIEnv *env, jclass clazz) {
    (void)clazz;
    char buffer[128];
    if (brovan_session_id(buffer, sizeof(buffer)) < 0 || buffer[0] == 0) {
        return NULL;
    }
    return (*env)->NewStringUTF(env, buffer);
}

JNIEXPORT jstring JNICALL METHOD(StartFailureText)(JNIEnv *env, jclass clazz, jint status) {
    (void)clazz;
    char buffer[512];
    if (brovan_start_failure_text(status, buffer, sizeof(buffer)) < 0 || buffer[0] == 0) {
        return NULL;
    }
    return (*env)->NewStringUTF(env, buffer);
}

JNIEXPORT jstring JNICALL METHOD(Build)(JNIEnv *env, jclass clazz) {
    (void)clazz;
    char buffer[128];
    if (brovan_build(buffer, sizeof(buffer)) < 0 || buffer[0] == 0) {
        return NULL;
    }
    return (*env)->NewStringUTF(env, buffer);
}

JNIEXPORT jstring JNICALL METHOD(ListRuns)(JNIEnv *env, jclass clazz, jstring baseDirectory) {
    (void)clazz;
    if (baseDirectory == NULL) {
        return NULL;
    }
    const char *base = (*env)->GetStringUTFChars(env, baseDirectory, NULL);
    if (base == NULL) {
        return NULL;
    }
    jchar *json = brovan_list_runs(base);
    (*env)->ReleaseStringUTFChars(env, baseDirectory, base);
    return take_json(env, json);
}

JNIEXPORT jstring JNICALL METHOD(StoreCall)(JNIEnv *env, jclass clazz, jstring request) {
    (void)clazz;
    if (request == NULL) {
        return NULL;
    }
    const char *text = (*env)->GetStringUTFChars(env, request, NULL);
    if (text == NULL) {
        return NULL;
    }
    use_system_certificates();
    jchar *json = brovan_store_call(text);
    (*env)->ReleaseStringUTFChars(env, request, text);
    return take_json(env, json);
}

JNIEXPORT jint JNICALL METHOD(ExportReport)(JNIEnv *env, jclass clazz, jstring baseDirectory, jstring session,
                                            jstring zipPath, jstring deviceFacts) {
    (void)clazz;
    if (baseDirectory == NULL || session == NULL || zipPath == NULL) {
        return -3;
    }

    const char *baseText = (*env)->GetStringUTFChars(env, baseDirectory, NULL);
    const char *sessionText = (*env)->GetStringUTFChars(env, session, NULL);
    const char *zipText = (*env)->GetStringUTFChars(env, zipPath, NULL);
    const char *factsText = deviceFacts == NULL ? NULL : (*env)->GetStringUTFChars(env, deviceFacts, NULL);
    int status = baseText != NULL && sessionText != NULL && zipText != NULL
            ? brovan_export_report(baseText, sessionText, zipText, factsText)
            : -3;
    if (factsText != NULL) {
        (*env)->ReleaseStringUTFChars(env, deviceFacts, factsText);
    }
    if (zipText != NULL) {
        (*env)->ReleaseStringUTFChars(env, zipPath, zipText);
    }
    if (sessionText != NULL) {
        (*env)->ReleaseStringUTFChars(env, session, sessionText);
    }
    if (baseText != NULL) {
        (*env)->ReleaseStringUTFChars(env, baseDirectory, baseText);
    }
    return status;
}

JNIEXPORT jint JNICALL METHOD(InstallWindows)(JNIEnv *env, jclass clazz, jint mediaDescriptor,
                                              jint acceptLicense, jint imageIndex) {
    (void)env;
    (void)clazz;

    return brovan_install_windows(mediaDescriptor, acceptLicense, imageIndex);
}

JNIEXPORT jint JNICALL METHOD(InstallRuntimes)(JNIEnv *env, jclass clazz, jint acceptLicense) {
    (void)env;
    (void)clazz;

    return brovan_install_runtimes(acceptLicense);
}

JNIEXPORT jint JNICALL METHOD(InstallDxvk)(JNIEnv *env, jclass clazz, jstring version) {
    (void)clazz;

    const char *tag = version == NULL ? NULL : borrow(env, version);
    int status = brovan_install_dxvk(tag);

    if (tag != NULL) {
        release(env, version, tag);
    }

    return status;
}

JNIEXPORT void JNICALL METHOD(SetSurface)(JNIEnv *env, jclass clazz, jobject surface, jint densityDpi) {
    (void)clazz;

    if (surface == NULL) {
        brovan_clear_surface();
        return;
    }

    ANativeWindow *window = ANativeWindow_fromSurface(env, surface);
    if (window == NULL) {
        __android_log_print(ANDROID_LOG_ERROR, TAG, "ANativeWindow_fromSurface returned NULL");
        return;
    }

    /* brovan_set_surface takes its own reference, so the one fromSurface returned is ours to drop. */
    brovan_set_surface(window, ANativeWindow_getWidth(window), ANativeWindow_getHeight(window), densityDpi);
    ANativeWindow_release(window);
}

JNIEXPORT void JNICALL METHOD(ClearSurface)(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    brovan_clear_surface();
}

JNIEXPORT void JNICALL METHOD(SetDisplayMetrics)(JNIEnv *env, jclass clazz, jint width, jint height, jint densityDpi) {
    (void)env;
    (void)clazz;
    brovan_set_surface(NULL, width, height, densityDpi);
}

JNIEXPORT jboolean JNICALL METHOD(TopLevelsEnabled)(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return brovan_top_levels_enabled() != 0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL METHOD(KeepWindowSizes)(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    brovan_keep_window_sizes();
}

JNIEXPORT jint JNICALL METHOD(Start)(JNIEnv *env, jclass clazz, jstring binaryPath, jstring guestCommandLine,
                                     jstring workingDirectory, jstring commands, jstring settingsJson,
                                     jstring programRoot, jstring programGuestPath) {
    (void)clazz;

    const char *path = borrow(env, binaryPath);
    const char *cmdline = borrow(env, guestCommandLine);
    const char *cwd = borrow(env, workingDirectory);
    const char *debuggerCommands = borrow(env, commands);
    const char *settings = borrow(env, settingsJson);
    const char *root = borrow(env, programRoot);
    const char *guestPath = borrow(env, programGuestPath);

    int status = path != NULL ? brovan_start(path, cmdline, cwd, debuggerCommands, settings, root, guestPath) : -3;

    release(env, binaryPath, path);
    release(env, guestCommandLine, cmdline);
    release(env, workingDirectory, cwd);
    release(env, commands, debuggerCommands);
    release(env, settingsJson, settings);
    release(env, programRoot, root);
    release(env, programGuestPath, guestPath);

    return status;
}

JNIEXPORT void JNICALL METHOD(JoinSession)(JNIEnv *env, jclass clazz, jstring sessionId, jint spawnToken,
                                           jint depth) {
    (void)clazz;

    const char *session = borrow(env, sessionId);
    if (session == NULL) {
        return;
    }

    brovan_join_session(session, (unsigned int)spawnToken, depth);
    release(env, sessionId, session);
}

/* No sink stops the emulator encoding and marshalling lines that nothing reads. */
JNIEXPORT void JNICALL METHOD(SetLogSink)(JNIEnv *env, jclass clazz, jint enabled) {
    (void)env;
    (void)clazz;
    brovan_set_log_sink(enabled ? (void *)&on_log : NULL);
}

JNIEXPORT void JNICALL METHOD(SendCommand)(JNIEnv *env, jclass clazz, jstring command) {
    (void)clazz;

    const char *text = borrow(env, command);
    if (text == NULL) {
        return;
    }

    brovan_send_command(text);
    release(env, command, text);
}

JNIEXPORT jint JNICALL METHOD(IsRunning)(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return brovan_is_running();
}

JNIEXPORT void JNICALL METHOD(RequestClose)(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    brovan_request_close();
}

JNIEXPORT void JNICALL METHOD(Stop)(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    brovan_stop();
}

JNIEXPORT void JNICALL METHOD(RequestRepaint)(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    brovan_request_repaint();
}

JNIEXPORT void JNICALL METHOD(InjectPointer)(JNIEnv *env, jclass clazz, jint action, jint button,
                                             jint x, jint y, jint buttons) {
    (void)env;
    (void)clazz;
    brovan_inject_pointer(action, button, x, y, buttons);
}

JNIEXPORT void JNICALL METHOD(InjectMouseTravel)(JNIEnv *env, jclass clazz, jint deltaX, jint deltaY) {
    (void)env;
    (void)clazz;
    brovan_inject_mouse_travel(deltaX, deltaY);
}

JNIEXPORT void JNICALL METHOD(InjectScroll)(JNIEnv *env, jclass clazz, jint delta, jint x, jint y, jint buttons) {
    (void)env;
    (void)clazz;
    brovan_inject_scroll(delta, x, y, buttons);
}

JNIEXPORT void JNICALL METHOD(InjectKey)(JNIEnv *env, jclass clazz, jint down, jint virtualKey, jint scanCode) {
    (void)env;
    (void)clazz;
    brovan_inject_key(down, virtualKey, scanCode);
}

JNIEXPORT void JNICALL METHOD(InjectFocus)(JNIEnv *env, jclass clazz, jint focused) {
    (void)env;
    (void)clazz;
    brovan_inject_focus(focused);
}

JNIEXPORT void JNICALL METHOD(GamepadConnect)(JNIEnv *env, jclass clazz, jint id) {
    (void)env;
    (void)clazz;
    brovan_gamepad_connect(id);
}

JNIEXPORT void JNICALL METHOD(GamepadDisconnect)(JNIEnv *env, jclass clazz, jint id) {
    (void)env;
    (void)clazz;
    brovan_gamepad_disconnect(id);
}

JNIEXPORT void JNICALL METHOD(GamepadState)(JNIEnv *env, jclass clazz, jint id, jint buttons, jint leftTrigger,
                                            jint rightTrigger, jint leftX, jint leftY, jint rightX, jint rightY) {
    (void)env;
    (void)clazz;
    brovan_gamepad_state(id, buttons, leftTrigger, rightTrigger, leftX, leftY, rightX, rightY);
}

JNIEXPORT void JNICALL METHOD(TerminalKey)(JNIEnv *env, jclass clazz, jint down, jint virtualKey, jint character,
                                           jint controlKeyState) {
    (void)env;
    (void)clazz;
    brovan_terminal_key(down, virtualKey, character, controlKeyState);
}

JNIEXPORT void JNICALL METHOD(TerminalResize)(JNIEnv *env, jclass clazz, jint columns, jint rows) {
    (void)env;
    (void)clazz;
    brovan_terminal_resize(columns, rows);
}

/* UI thread only. */
JNIEXPORT jint JNICALL METHOD(TerminalSnapshot)(JNIEnv *env, jclass clazz, jintArray buffer, jint scrollBack) {
    (void)clazz;

    static int *scratch;
    static jsize scratch_length;

    jsize length = buffer == NULL ? 0 : (*env)->GetArrayLength(env, buffer);
    if (length <= 0) {
        return -3;
    }

    if (scratch_length < length) {
        int *grown = realloc(scratch, (size_t)length * sizeof(int));
        if (grown == NULL) {
            return -8;
        }

        scratch = grown;
        scratch_length = length;
    }

    int written = brovan_terminal_snapshot(scratch, length, scrollBack);
    if (written > 0) {
        (*env)->SetIntArrayRegion(env, buffer, 0, written, (const jint *)scratch);
    }

    return written;
}

JNIEXPORT jint JNICALL METHOD(FrameRead)(JNIEnv *env, jclass clazz, jfloatArray summary, jintArray gaps) {
    (void)clazz;

    unsigned int scratch[256];
    float values[3] = { 0, 0, 0 };
    jsize length = gaps == NULL ? 0 : (*env)->GetArrayLength(env, gaps);
    if (summary == NULL || (*env)->GetArrayLength(env, summary) < 3 || length <= 0) {
        return -3;
    }

    if (length > (jsize)(sizeof(scratch) / sizeof(scratch[0]))) {
        length = (jsize)(sizeof(scratch) / sizeof(scratch[0]));
    }

    int written = brovan_frame_read(values, scratch, (int)length);
    (*env)->SetFloatArrayRegion(env, summary, 0, 3, values);
    if (written > 0) {
        (*env)->SetIntArrayRegion(env, gaps, 0, written, (const jint *)scratch);
    }

    return written;
}

JNIEXPORT void JNICALL METHOD(SelectWindow)(JNIEnv *env, jclass clazz, jlong hwnd) {
    (void)env;
    (void)clazz;
    brovan_select_window((unsigned long long)hwnd);
}

JNIEXPORT jstring JNICALL METHOD(ListWindows)(JNIEnv *env, jclass clazz) {
    (void)clazz;
    return read_into_string(env, brovan_list_windows, 16384);
}

JNIEXPORT jstring JNICALL METHOD(GetWindowTitle)(JNIEnv *env, jclass clazz) {
    (void)clazz;
    return read_into_string(env, brovan_get_window_title, 512);
}

JNIEXPORT jstring JNICALL METHOD(InstallFailureText)(JNIEnv *env, jclass clazz) {
    (void)clazz;
    return read_into_string(env, brovan_install_failure_text, 1024);
}

JNIEXPORT void JNICALL METHOD(DebugPause)(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    brovan_debug_pause();
}

JNIEXPORT jstring JNICALL METHOD(DebugQuery)(JNIEnv *env, jclass clazz, jstring request) {
    (void)clazz;

    const char *text = borrow(env, request);
    if (text == NULL) {
        return (*env)->NewStringUTF(env, "");
    }

    /* Region and disassembly listings are the large ones; anything past this is dropped by the emulator
       at a record boundary. */
    const int capacity = 256 * 1024;
    char *buffer = malloc((size_t)capacity);
    if (buffer == NULL) {
        release(env, request, text);
        return (*env)->NewStringUTF(env, "");
    }

    buffer[0] = '\0';
    brovan_debug_query(text, buffer, capacity);
    release(env, request, text);

    jstring result = (*env)->NewStringUTF(env, buffer);
    free(buffer);
    return result;
}
