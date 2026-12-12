#include "ump_runtime.h"
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

typedef jint (JNICALL *UmpCreateVm)(JavaVM **, void **, void *);

static int ump_file_exists(const char *path) {
    DWORD attributes = GetFileAttributesA(path);
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

static int ump_find_jvm(const char *requested, char *out, size_t capacity) {
    const char *home;
    if (requested != NULL && requested[0] != 0) {
        snprintf(out, capacity, "%s", requested);
        return ump_file_exists(out);
    }
    home = getenv("JAVA_HOME");
    if (home != NULL && home[0] != 0) {
        snprintf(out, capacity, "%s\\jre\\bin\\server\\jvm.dll", home);
        if (ump_file_exists(out)) return 1;
        snprintf(out, capacity, "%s\\bin\\server\\jvm.dll", home);
        if (ump_file_exists(out)) return 1;
    }
    snprintf(out, capacity, "C:\\Program Files\\Zulu\\zulu-8\\jre\\bin\\server\\jvm.dll");
    return ump_file_exists(out);
}

int main(int argc, char **argv) {
    const char *module = NULL;
    const char *jvm_path = NULL;
    const char *agent_path = NULL;
    int verbose_classes = 0;
    char jvm[MAX_PATH * 2];
    HMODULE library;
    UmpCreateVm create_vm;
    JavaVM *vm = NULL;
    JNIEnv *env = NULL;
    JavaVMInitArgs args;
    JavaVMOption options[4];
    int option_count = 0;
    char class_path[] = "-Djava.class.path=";
    char agent_option[MAX_PATH * 2 + 32];
    char verbose_option[] = "-verbose:class";
    int result;
    int index;
    for (index = 1; index < argc; index++) {
        if (strcmp(argv[index], "--jvm") == 0 && index + 1 < argc) {
            jvm_path = argv[++index];
        } else if (strcmp(argv[index], "--agent") == 0 && index + 1 < argc) {
            agent_path = argv[++index];
        } else if (strcmp(argv[index], "--verbose-classes") == 0) {
            verbose_classes = 1;
        } else if (module == NULL) {
            module = argv[index];
        }
    }
    if (module == NULL) {
        fprintf(stderr, "usage: ump.exe <module.ump> [--jvm path] [--agent path] [--verbose-classes]\n");
        return 2;
    }
    if (!ump_find_jvm(jvm_path, jvm, sizeof(jvm))) {
        fprintf(stderr, "ump: jvm.dll not found\n");
        return 3;
    }
    library = LoadLibraryA(jvm);
    if (library == NULL) {
        fprintf(stderr, "ump: cannot load %s\n", jvm);
        return 3;
    }
    create_vm = (UmpCreateVm)GetProcAddress(library, "JNI_CreateJavaVM");
    if (create_vm == NULL) {
        fprintf(stderr, "ump: JNI_CreateJavaVM missing\n");
        FreeLibrary(library);
        return 3;
    }
    options[option_count++].optionString = class_path;
    if (verbose_classes) options[option_count++].optionString = verbose_option;
    if (agent_path != NULL) {
        snprintf(agent_option, sizeof(agent_option), "-agentpath:%s", agent_path);
        options[option_count++].optionString = agent_option;
    }
    memset(&args, 0, sizeof(args));
    args.version = JNI_VERSION_1_6;
    args.nOptions = option_count;
    args.options = options;
    args.ignoreUnrecognized = JNI_FALSE;
    if (create_vm(&vm, (void **)&env, &args) != JNI_OK || env == NULL) {
        fprintf(stderr, "ump: JVM creation failed\n");
        FreeLibrary(library);
        return 4;
    }
    result = ump_run_module_file(module, env);
    if ((*env)->ExceptionCheck(env) != JNI_FALSE) {
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
        result = 5;
    }
    (*vm)->DestroyJavaVM(vm);
    FreeLibrary(library);
    return result;
}
