// Android-only (compiled solely for GOOS=android via the _android.c filename
// suffix). JNI wrappers for notification stats, the underlying network and
// same-tunnel session changes.
//
// This lives in a .c file rather than a Go cgo preamble so that <jni.h> never
// reaches the cgo-generated C header (libglitchcore.h): a //export function's
// preamble is copied verbatim into that header, and dragging jni.h in there
// makes ffigen try to bind all of jni.h (a 250k-line, broken output). The Go
// side (notif_stats_android.go) exposes only plain C types.

#include <jni.h>
#include <pthread.h>
#include <stdlib.h>

// Defined in Go via //export glitchEngineTraffic. Returns a malloc'd "rx,tx,link",
// "starting" or "", which we must free().
extern char *glitchEngineTraffic(void);
extern void glitchEngineUnderlyingNetwork(int transport, long long networkID, int notice, int reset);

// com.glitch_vpn.core.GlitchVpnService.nativeEngineTraffic(): String
//
// The `1` in glitch_1vpn is the JNI mangling of the underscore in the package
// name com.glitch_vpn.core. JNIEXPORT forces default symbol visibility so the
// JVM's dynamic lookup finds this in libglitchcore.so.
JNIEXPORT jstring JNICALL
Java_com_glitch_1vpn_core_GlitchVpnService_nativeEngineTraffic(JNIEnv *env, jobject thiz) {
    (void)thiz;
    char *s = glitchEngineTraffic();
    jstring r = (*env)->NewStringUTF(env, s ? s : "");
    if (s) {
        free(s);
    }
    return r;
}

// transport, notice and reset are the codes NoteUnderlyingNetwork documents.
JNIEXPORT void JNICALL
Java_com_glitch_1vpn_core_GlitchVpnService_nativeEngineUnderlyingNetwork(
    JNIEnv *env, jobject thiz, jint transport, jlong networkId, jint notice, jint reset) {
    (void)env;
    (void)thiz;
    glitchEngineUnderlyingNetwork((int)transport, (long long)networkId, (int)notice, (int)reset);
}

static pthread_mutex_t guardMutex = PTHREAD_MUTEX_INITIALIZER;
static JavaVM *guardVM;
static jclass guardClass;
static jmethodID guardMethod;
static jmethodID finishGuardMethod;

static int clearException(JNIEnv *env) {
    if (!(*env)->ExceptionCheck(env)) {
        return 0;
    }
    (*env)->ExceptionClear(env);
    return 1;
}

JNIEXPORT jboolean JNICALL
Java_com_glitch_1vpn_core_GlitchVpnService_nativeBindSessionGuard(JNIEnv *env, jobject service) {
    JavaVM *vm;
    if ((*env)->GetJavaVM(env, &vm) != JNI_OK) {
        return JNI_FALSE;
    }
    jclass local = (*env)->GetObjectClass(env, service);
    if (clearException(env) || !local) {
        return JNI_FALSE;
    }
    jmethodID method = (*env)->GetStaticMethodID(env, local, "confirmSessionGuard",
                                               "(Ljava/lang/String;)Z");
    if (clearException(env) || !method) {
        return JNI_FALSE;
    }
    jmethodID finish = (*env)->GetStaticMethodID(env, local, "finishSessionGuard",
                                               "(Ljava/lang/String;)V");
    if (clearException(env) || !finish) {
        return JNI_FALSE;
    }
    jclass global = (*env)->NewGlobalRef(env, local);
    if (clearException(env) || !global) {
        return JNI_FALSE;
    }
    pthread_mutex_lock(&guardMutex);
    if (!guardClass) {
        guardVM = vm;
        guardClass = global;
        guardMethod = method;
        finishGuardMethod = finish;
        global = NULL;
    }
    pthread_mutex_unlock(&guardMutex);
    if (global) {
        (*env)->DeleteGlobalRef(env, global);
    }
    return JNI_TRUE;
}

static int callSessionGuard(const char *swapId, int terminal) {
    pthread_mutex_lock(&guardMutex);
    JavaVM *vm = guardVM;
    jclass klass = guardClass;
    jmethodID method = terminal ? finishGuardMethod : guardMethod;
    pthread_mutex_unlock(&guardMutex);
    if (!klass) {
        return 0;
    }
    JNIEnv *env = NULL;
    jint status = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
    int attached = status == JNI_EDETACHED;
    if (attached) {
        status = (*vm)->AttachCurrentThread(vm, &env, NULL);
    }
    if (status != JNI_OK) {
        return 0;
    }
    jboolean allowed = JNI_FALSE;
    jstring id = (*env)->NewStringUTF(env, swapId);
    if (!clearException(env) && id) {
        if (terminal) {
            (*env)->CallStaticVoidMethod(env, klass, method, id);
        } else {
            allowed = (*env)->CallStaticBooleanMethod(env, klass, method, id);
        }
        if (clearException(env)) {
            allowed = JNI_FALSE;
        }
        (*env)->DeleteLocalRef(env, id);
    }
    if (attached) {
        (*vm)->DetachCurrentThread(vm);
    }
    return allowed == JNI_TRUE;
}

int confirmAndroidSessionGuard(const char *swapId) {
    return callSessionGuard(swapId, 0);
}

void finishAndroidSessionGuard(const char *swapId) {
    callSessionGuard(swapId, 1);
}
