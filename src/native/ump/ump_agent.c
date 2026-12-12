#include <jvmti.h>
#include <stdio.h>
#include <string.h>

static int ump_seen = 0;

static void JNICALL ump_class_hook(jvmtiEnv *jvmti, JNIEnv *env,
        jclass class_being_redefined, jobject loader,
        const char *name, jobject protection_domain, jint class_data_len,
        const unsigned char *class_data, jint *new_class_data_len,
        unsigned char **new_class_data) {
    (void)jvmti; (void)env; (void)class_being_redefined; (void)loader; (void)protection_domain;
    (void)class_data_len; (void)class_data; (void)new_class_data_len; (void)new_class_data;
    if (name != NULL) {
        if (ump_seen < 5) fprintf(stderr, "UMP_AGENT seen=%s\n", name);
        ump_seen++;
        if (strncmp(name, "java/", 5) != 0
                && strncmp(name, "jdk/", 4) != 0
                && strncmp(name, "sun/", 4) != 0) {
            fprintf(stderr, "UMP_AGENT class=%s\n", name);
        }
    }
}

JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM *vm, char *options, void *reserved) {
    jvmtiEnv *jvmti = NULL;
    jvmtiCapabilities capabilities;
    jvmtiEventCallbacks callbacks;
    jvmtiError error;
    (void)options; (void)reserved;
    if ((*vm)->GetEnv(vm, (void **)&jvmti, JVMTI_VERSION_1_2) != JNI_OK || jvmti == NULL) return JNI_ERR;
    memset(&capabilities, 0, sizeof(capabilities));
    capabilities.can_generate_all_class_hook_events = 1;
    error = (*jvmti)->AddCapabilities(jvmti, &capabilities);
    if (error != JVMTI_ERROR_NONE) return JNI_ERR;
    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.ClassFileLoadHook = ump_class_hook;
    error = (*jvmti)->SetEventCallbacks(jvmti, &callbacks, sizeof(callbacks));
    if (error != JVMTI_ERROR_NONE) return JNI_ERR;
    error = (*jvmti)->SetEventNotificationMode(jvmti, JVMTI_ENABLE,
            JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, NULL);
    if (error != JVMTI_ERROR_NONE) return JNI_ERR;
    fprintf(stderr, "UMP_AGENT ready\n");
    return JNI_OK;
}
