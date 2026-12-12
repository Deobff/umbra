#include "ump_runtime.h"
#include "ump_vm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int ump_run_module_file(const char *path, JNIEnv *env) {
    FILE *file;
    long length;
    unsigned char *data;
    int result;
    file = fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "ump: cannot open %s\n", path);
        return 1;
    }
    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return 1; }
    length = ftell(file);
    if (length <= 0) { fclose(file); return 1; }
    rewind(file);
    data = (unsigned char *)malloc((size_t)length);
    if (data == NULL) { fclose(file); return 1; }
    if (fread(data, 1, (size_t)length, file) != (size_t)length) {
        fclose(file); free(data); return 1;
    }
    fclose(file);
    result = ump_vm_run(data, (size_t)length, env);
    memset(data, 0, (size_t)length);
    free(data);
    return result;
}
