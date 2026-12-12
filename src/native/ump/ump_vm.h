#ifndef UMP_VM_H
#define UMP_VM_H

#include <jni.h>
#include <stddef.h>

int ump_vm_run(const unsigned char *module, size_t size, JNIEnv *env);

#endif
