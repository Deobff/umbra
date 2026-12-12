#include "ump_vm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define UMP_HEADER 64u

typedef struct {
    int tag;
    int64_t i;
    void *ref;
} UmpVal;

static UmpVal ump_ref(void *value);

typedef struct UmpFrame {
    UmpVal *stack;
    UmpVal *local;
    struct UmpFrame *next;
} UmpFrame;

typedef struct {
    int class_id;
    int field_count;
    UmpVal fields[16];
} UmpObj;

typedef struct {
    int type;
    int length;
    int64_t *data;
} UmpArr;

typedef struct {
    int class_id;
    int name;
    int flags;
    int max_stack;
    int max_locals;
    int argc;
    uint32_t code_offset;
    uint32_t code_size;
} UmpMethod;

typedef struct {
    int name;
    int super_id;
    int field_count;
    int flags;
} UmpClass;

typedef struct {
    uint32_t start;
    uint32_t end;
    uint32_t handler;
} UmpHandler;

typedef struct UmpAlloc {
    void *pointer;
    int kind;
    int mark;
    struct UmpAlloc *next;
} UmpAlloc;

typedef struct {
    UmpAlloc *pointer;
    int mark;
} UmpGCHeader;

typedef struct {
    JNIEnv *env;
    jobject out;
    jmethodID println_string;
    jmethodID println_int;
    const unsigned char *module;
    size_t size;
    uint32_t code_offset;
    uint32_t code_size;
    UmpClass *classes;
    int class_count;
    UmpMethod *methods;
    int method_count;
    char **strings;
    int string_count;
    UmpAlloc *allocs;
    UmpFrame *frames;
    int gc_live;
    int gc_threshold;
    int depth;
    const char *error;
    const char *thrown;
} UmpVm;

static uint32_t u32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int64_t i64(const unsigned char *p) {
    uint64_t v = (uint64_t)u32(p) | ((uint64_t)u32(p + 4) << 32);
    return (int64_t)v;
}

static void *ump_alloc(UmpVm *vm, size_t bytes) {
    void *pointer = calloc(1, bytes == 0 ? 1 : bytes);
    UmpAlloc *entry;
    if (pointer == NULL) return NULL;
    entry = (UmpAlloc *)malloc(sizeof(UmpAlloc));
    if (entry == NULL) { free(pointer); return NULL; }
    entry->pointer = pointer;
    entry->kind = 0;
    entry->mark = 0;
    entry->next = vm->allocs;
    vm->allocs = entry;
    return pointer;
}

static void ump_gc_mark(UmpVm *vm, UmpVal value) {
    UmpAlloc *entry;
    if (value.tag != 1 || value.ref == NULL) return;
    for (entry = vm->allocs; entry != NULL; entry = entry->next) {
        if (entry->kind != 0) {
            UmpGCHeader *header = (UmpGCHeader *)entry->pointer;
            void *object = (void *)(header + 1);
            if (object == value.ref) {
                int index;
                if (header->mark) return;
                header->mark = 1;
                if (entry->kind == 2) {
                    UmpArr *array = (UmpArr *)object;
                    if (array->type == 1) {
                        for (index = 0; index < array->length; index++) {
                            ump_gc_mark(vm, ump_ref((void *)(intptr_t)array->data[index]));
                        }
                    }
                } else {
                    UmpObj *value_object = (UmpObj *)object;
                    for (index = 0; index < 16; index++) ump_gc_mark(vm, value_object->fields[index]);
                }
                return;
            }
        }
    }
}

static void ump_gc(UmpVm *vm) {
    UmpFrame *frame;
    UmpAlloc *entry;
    UmpAlloc **link;
    for (frame = vm->frames; frame != NULL; frame = frame->next) {
        int index;
        for (index = 0; index < 64; index++) ump_gc_mark(vm, frame->stack[index]);
        for (index = 0; index < 32; index++) ump_gc_mark(vm, frame->local[index]);
    }
    link = &vm->allocs;
    while (*link != NULL) {
        entry = *link;
        if (entry->kind != 0) {
            UmpGCHeader *header = (UmpGCHeader *)entry->pointer;
            if (!header->mark) {
                *link = entry->next;
                free(entry->pointer);
                free(entry);
                vm->gc_live--;
                continue;
            }
            header->mark = 0;
        }
        link = &entry->next;
    }
}

static void *ump_gc_alloc(UmpVm *vm, size_t bytes, int kind) {
    UmpGCHeader *header;
    if (vm->gc_threshold <= 0) vm->gc_threshold = 1024;
    if (vm->gc_live >= vm->gc_threshold) ump_gc(vm);
    header = (UmpGCHeader *)ump_alloc(vm, sizeof(UmpGCHeader) + bytes);
    if (header == NULL) return NULL;
    header->pointer = vm->allocs;
    header->mark = 0;
    vm->allocs->kind = kind;
    vm->gc_live++;
    return (void *)(header + 1);
}

static void ump_free_all(UmpVm *vm) {
    UmpAlloc *entry = vm->allocs;
    while (entry != NULL) {
        UmpAlloc *next = entry->next;
        free(entry->pointer);
        free(entry);
        entry = next;
    }
    vm->allocs = NULL;
}

static int ump_push(UmpVal *stack, int *sp, int max, UmpVal value) {
    if (*sp >= max) return 0;
    stack[(*sp)++] = value;
    return 1;
}

static UmpVal ump_int(int64_t value) {
    UmpVal result;
    result.tag = 0;
    result.i = value;
    result.ref = NULL;
    return result;
}

static UmpVal ump_ref(void *value) {
    UmpVal result;
    result.tag = 1;
    result.i = 0;
    result.ref = value;
    return result;
}

static int ump_host_init(UmpVm *vm, JNIEnv *env) {
    jclass system_class;
    jclass stream_class;
    jfieldID out_field;
    vm->env = env;
    system_class = (*env)->FindClass(env, "java/lang/System");
    if (system_class == NULL) return 0;
    out_field = (*env)->GetStaticFieldID(env, system_class, "out", "Ljava/io/PrintStream;");
    if (out_field == NULL) return 0;
    vm->out = (*env)->GetStaticObjectField(env, system_class, out_field);
    if (vm->out == NULL) return 0;
    stream_class = (*env)->GetObjectClass(env, vm->out);
    if (stream_class == NULL) return 0;
    vm->println_string = (*env)->GetMethodID(env, stream_class, "println", "(Ljava/lang/String;)V");
    vm->println_int = (*env)->GetMethodID(env, stream_class, "println", "(I)V");
    return vm->println_string != NULL && vm->println_int != NULL;
}

static int ump_load(UmpVm *vm, const unsigned char *module, size_t size) {
    uint32_t class_offset;
    uint32_t method_offset;
    uint32_t string_offset;
    uint32_t cursor;
    int index;
    if (size < UMP_HEADER || memcmp(module, "UMP!", 4) != 0) return 0;
    vm->module = module;
    vm->size = size;
    vm->code_offset = u32(module + 28);
    vm->code_size = u32(module + 24);
    vm->class_count = (int)u32(module + 12);
    vm->method_count = (int)u32(module + 16);
    vm->string_count = (int)u32(module + 20);
    class_offset = u32(module + 32);
    method_offset = u32(module + 36);
    string_offset = u32(module + 40);
    if (vm->class_count <= 0 || vm->class_count > 4096
            || vm->method_count <= 0 || vm->method_count > 65536
            || vm->string_count < 0 || vm->string_count > 65536) return 0;
    if (class_offset + (uint32_t)vm->class_count * 16u > size) return 0;
    if (method_offset + (uint32_t)vm->method_count * 24u > size) return 0;
    if (string_offset > size) return 0;
    vm->classes = (UmpClass *)calloc((size_t)vm->class_count, sizeof(UmpClass));
    vm->methods = (UmpMethod *)calloc((size_t)vm->method_count, sizeof(UmpMethod));
    vm->strings = (char **)calloc((size_t)vm->string_count + 1, sizeof(char *));
    if (vm->classes == NULL || vm->methods == NULL || vm->strings == NULL) return 0;
    cursor = class_offset;
    for (index = 0; index < vm->class_count; index++) {
        vm->classes[index].name = (int)u32(module + cursor);
        vm->classes[index].super_id = (int)u32(module + cursor + 4);
        vm->classes[index].field_count = (int)u32(module + cursor + 8);
        vm->classes[index].flags = (int)u32(module + cursor + 12);
        cursor += 16;
        if (vm->classes[index].field_count < 0 || vm->classes[index].field_count > 16) return 0;
    }
    cursor = method_offset;
    for (index = 0; index < vm->method_count; index++) {
        vm->methods[index].class_id = (int)u32(module + cursor);
        vm->methods[index].name = (int)u32(module + cursor + 4);
        vm->methods[index].flags = (int)u32(module + cursor + 8);
        vm->methods[index].max_stack = module[cursor + 12];
        vm->methods[index].max_locals = module[cursor + 13];
        vm->methods[index].argc = module[cursor + 14];
        vm->methods[index].code_offset = u32(module + cursor + 16);
        vm->methods[index].code_size = u32(module + cursor + 20);
        if (vm->methods[index].code_offset > size
                || vm->methods[index].code_size > size - vm->methods[index].code_offset) return 0;
        cursor += 24;
    }
    cursor = string_offset;
    for (index = 0; index < vm->string_count; index++) {
        uint32_t length;
        if (cursor + 4 > size) return 0;
        length = u32(module + cursor);
        cursor += 4;
        if (length > size - cursor) return 0;
        vm->strings[index] = (char *)malloc((size_t)length + 1);
        if (vm->strings[index] == NULL) return 0;
        memcpy(vm->strings[index], module + cursor, length);
        vm->strings[index][length] = 0;
        cursor += length;
    }
    return 1;
}

static UmpObj *ump_new_object(UmpVm *vm, int class_id) {
    UmpObj *object;
    if (class_id < 0 || class_id >= vm->class_count) return NULL;
    object = (UmpObj *)ump_gc_alloc(vm, sizeof(UmpObj), 1);
    if (object == NULL) return NULL;
    object->class_id = class_id;
    object->field_count = vm->classes[class_id].field_count;
    return object;
}

static UmpArr *ump_new_array(UmpVm *vm, int type, int length) {
    UmpArr *array;
    if (length < 0 || length > 1048576) return NULL;
    array = (UmpArr *)ump_gc_alloc(vm, sizeof(UmpArr)
            + sizeof(int64_t) * (size_t)(length == 0 ? 1 : length), 2);
    if (array == NULL) return NULL;
    array->type = type;
    array->length = length;
    array->data = (int64_t *)(array + 1);
    return array;
}

static int ump_catch(UmpVm *vm, UmpHandler *handlers, int count,
        uint32_t body_start, uint32_t relative_pc, uint32_t *pc,
        UmpVal *stack, int *sp, int max_stack) {
    int index;
    for (index = 0; index < count; index++) {
        if (relative_pc >= handlers[index].start && relative_pc < handlers[index].end) {
            if (*sp >= max_stack) return 0;
            stack[(*sp)++] = ump_ref((void *)vm->thrown);
            *pc = body_start + handlers[index].handler;
            vm->thrown = NULL;
            vm->error = NULL;
            return 1;
        }
    }
    return 0;
}

static int ump_find_method(UmpVm *vm, int class_id, int name, int argc) {
    int cursor = class_id;
    while (cursor >= 0 && cursor < vm->class_count) {
        int index;
        for (index = 0; index < vm->method_count; index++) {
            if (vm->methods[index].class_id == cursor
                    && vm->methods[index].name == name
                    && vm->methods[index].argc == argc) {
                return index;
            }
        }
        cursor = vm->classes[cursor].super_id;
    }
    return -1;
}

static int ump_exec(UmpVm *vm, int method_id, UmpVal *args, int argc, UmpVal *result) {
    UmpMethod *method;
    UmpVal stack[64];
    UmpVal local[32];
    UmpHandler handlers[16];
    int handler_count = 0;
    uint32_t body_start;
    int sp = 0;
    uint32_t pc;
    uint32_t end;
    int index;
    if (vm->depth > 64) { vm->error = "call depth exceeded"; return 0; }
    if (method_id < 0 || method_id >= vm->method_count) { vm->error = "bad method"; return 0; }
    method = &vm->methods[method_id];
    if (method->max_stack <= 0 || method->max_stack > 64
            || method->max_locals <= 0 || method->max_locals > 32) {
        vm->error = "bad frame limits";
        return 0;
    }
    if (argc > method->argc || argc > 32) { vm->error = "bad argc"; return 0; }
    memset(local, 0, sizeof(local));
    memset(stack, 0, sizeof(stack));
    for (index = 0; index < argc; index++) local[index] = args[index];
    body_start = method->code_offset;
    pc = body_start;
    end = method->code_offset + method->code_size;
    if (method->code_size >= 2 && vm->module[body_start] == 0x50) {
        handler_count = vm->module[body_start + 1];
        if (handler_count > 16) { vm->error = "too many handlers"; return 0; }
        pc = body_start + 2;
        for (index = 0; index < handler_count; index++) {
            if (pc + 12 > end) { vm->error = "truncated handlers"; return 0; }
            handlers[index].start = u32(vm->module + pc);
            handlers[index].end = u32(vm->module + pc + 4);
            handlers[index].handler = u32(vm->module + pc + 8);
            pc += 12;
        }
        body_start = pc;
    }
    {
        UmpFrame frame;
        frame.stack = stack;
        frame.local = local;
        frame.next = vm->frames;
        vm->frames = &frame;
        vm->depth++;
        while (pc < end) {
        unsigned char op = vm->module[pc++];
        if (op == 0x00) {
            continue;
        } else if (op == 0x01) {
            if (pc + 4 > end) { vm->error = "truncated push"; break; }
            if (!ump_push(stack, &sp, method->max_stack, ump_int((int32_t)u32(vm->module + pc)))) break;
            pc += 4;
        } else if (op == 0x02) {
            if (pc + 1 > end) { vm->error = "truncated load"; break; }
            index = vm->module[pc++];
            if (index < 0 || index >= method->max_locals) { vm->error = "bad local"; break; }
            if (!ump_push(stack, &sp, method->max_stack, local[index])) break;
        } else if (op == 0x03) {
            if (pc + 1 > end || sp <= 0) { vm->error = "truncated store"; break; }
            index = vm->module[pc++];
            if (index < 0 || index >= method->max_locals) { vm->error = "bad local"; break; }
            local[index] = stack[--sp];
        } else if (op == 0x04) {
            if (sp <= 0 || sp >= method->max_stack) { vm->error = "dup overflow"; break; }
            stack[sp] = stack[sp - 1];
            sp++;
        } else if (op == 0x05) {
            if (sp <= 0) { vm->error = "pop underflow"; break; }
            sp--;
        } else if (op == 0x06 || op == 0x07 || op == 0x08 || op == 0x09) {
            UmpVal right;
            UmpVal left;
            if (sp < 2) { vm->error = "arithmetic underflow"; break; }
            right = stack[--sp];
            left = stack[sp - 1];
            if (left.tag != 0 || right.tag != 0) { vm->error = "arithmetic type"; break; }
            if (op == 0x06) left.i += right.i;
            else if (op == 0x07) left.i -= right.i;
            else if (op == 0x08) left.i *= right.i;
            else { if (right.i == 0) { vm->error = "divide by zero"; break; } left.i /= right.i; }
            stack[sp - 1] = left;
        } else if (op == 0x0A) {
            int32_t delta;
            if (pc + 4 > end) { vm->error = "truncated goto"; break; }
            delta = (int32_t)u32(vm->module + pc);
            pc += 4;
            pc = (uint32_t)((int64_t)pc + delta);
        } else if (op == 0x0B || op == 0x0C) {
            int32_t delta;
            UmpVal condition;
            if (pc + 4 > end || sp <= 0) { vm->error = "truncated branch"; break; }
            delta = (int32_t)u32(vm->module + pc);
            pc += 4;
            condition = stack[--sp];
            if (condition.tag != 0) { vm->error = "branch type"; break; }
            if ((op == 0x0B && condition.i == 0) || (op == 0x0C && condition.i != 0)) {
                pc = (uint32_t)((int64_t)pc + delta);
            }
        } else if (op >= 0x60 && op <= 0x65) {
            int32_t delta;
            UmpVal right;
            UmpVal left;
            int take = 0;
            if (pc + 4 > end || sp < 2) { vm->error = "truncated compare branch"; break; }
            delta = (int32_t)u32(vm->module + pc);
            pc += 4;
            right = stack[--sp];
            left = stack[--sp];
            if (left.tag != 0 || right.tag != 0) { vm->error = "compare type"; break; }
            if (op == 0x60) take = left.i == right.i;
            else if (op == 0x61) take = left.i != right.i;
            else if (op == 0x62) take = left.i < right.i;
            else if (op == 0x63) take = left.i >= right.i;
            else if (op == 0x64) take = left.i > right.i;
            else take = left.i <= right.i;
            if (take) pc = (uint32_t)((int64_t)pc + delta);
        } else if (op == 0x10) {
            UmpObj *object;
            if (pc + 1 > end) { vm->error = "truncated new"; break; }
            index = vm->module[pc++];
            object = ump_new_object(vm, index);
            if (object == NULL) { vm->error = "new failed"; break; }
            if (!ump_push(stack, &sp, method->max_stack, ump_ref(object))) break;
        } else if (op == 0x11) {
            UmpObj *object;
            if (pc + 1 > end || sp <= 0) { vm->error = "truncated getfield"; break; }
            index = vm->module[pc++];
            if (index < 0 || index >= 16) { vm->error = "bad field"; break; }
            if (stack[sp - 1].tag != 1 || stack[sp - 1].ref == NULL) { vm->error = "field receiver"; break; }
            object = (UmpObj *)stack[sp - 1].ref;
            if (index >= object->field_count) { vm->error = "field range"; break; }
            stack[sp - 1] = object->fields[index];
        } else if (op == 0x12) {
            UmpObj *object;
            UmpVal value;
            if (pc + 1 > end || sp < 2) { vm->error = "truncated putfield"; break; }
            index = vm->module[pc++];
            value = stack[--sp];
            if (stack[sp - 1].tag != 1 || stack[sp - 1].ref == NULL) { vm->error = "field receiver"; break; }
            object = (UmpObj *)stack[sp - 1].ref;
            if (index < 0 || index >= object->field_count) { vm->error = "field range"; break; }
            object->fields[index] = value;
            sp--;
        } else if (op == 0x13) {
            UmpVal length;
            UmpArr *array;
            if (pc + 1 > end || sp <= 0) { vm->error = "truncated newarray"; break; }
            index = vm->module[pc++];
            length = stack[--sp];
            if (length.tag != 0) { vm->error = "array length type"; break; }
            array = ump_new_array(vm, index, (int)length.i);
            if (array == NULL) { vm->error = "array allocation"; break; }
            if (!ump_push(stack, &sp, method->max_stack, ump_ref(array))) break;
        } else if (op == 0x14) {
            UmpVal index_value;
            UmpArr *array;
            if (pc + 1 > end || sp < 2) { vm->error = "truncated array load"; break; }
            index = vm->module[pc++];
            index_value = stack[--sp];
            if (index_value.tag != 0 || stack[sp - 1].tag != 1
                    || stack[sp - 1].ref == NULL || index < 0) { vm->error = "array load type"; break; }
            array = (UmpArr *)stack[sp - 1].ref;
            if (index_value.i < 0 || index_value.i >= array->length) { vm->error = "array bounds"; break; }
            if (index == 1) {
                if (array->type != 1) { vm->error = "array type"; break; }
                stack[sp - 1] = ump_ref((void *)(intptr_t)array->data[index_value.i]);
            } else {
                if (array->type != 0) { vm->error = "array type"; break; }
                stack[sp - 1] = ump_int(array->data[index_value.i]);
            }
        } else if (op == 0x15) {
            UmpVal index_value;
            UmpVal value;
            UmpArr *array;
            if (pc + 1 > end || sp < 3) { vm->error = "truncated array store"; break; }
            index = vm->module[pc++];
            value = stack[--sp];
            index_value = stack[--sp];
            if (((index == 0) ? (value.tag != 0) : (value.tag != 1))
                    || index_value.tag != 0 || stack[sp - 1].tag != 1
                    || stack[sp - 1].ref == NULL) { vm->error = "array store type"; break; }
            array = (UmpArr *)stack[sp - 1].ref;
            if (index_value.i < 0 || index_value.i >= array->length) { vm->error = "array bounds"; break; }
            if (index == 1) {
                if (array->type != 1 || value.tag != 1) { vm->error = "array store type"; break; }
                array->data[index_value.i] = (int64_t)(intptr_t)value.ref;
            } else {
                if (array->type != 0 || value.tag != 0) { vm->error = "array store type"; break; }
                array->data[index_value.i] = value.i;
            }
            sp--;
        } else if (op == 0x16) {
            UmpArr *array;
            if (sp <= 0 || stack[sp - 1].tag != 1 || stack[sp - 1].ref == NULL) { vm->error = "array length type"; break; }
            array = (UmpArr *)stack[sp - 1].ref;
            stack[sp - 1] = ump_int(array->length);
        } else if (op == 0x20 || op == 0x24) {
            int callee;
            int callee_argc;
            int name_id = -1;
            UmpVal args[32];
            UmpVal value;
            int arg_index;
            if (op == 0x24) {
                if (pc + 5 > end) { vm->error = "truncated invoke"; break; }
                name_id = (int)u32(vm->module + pc);
                pc += 4;
                callee_argc = vm->module[pc++];
            } else {
                if (pc + 4 > end) { vm->error = "truncated invoke"; break; }
                callee = (int)u32(vm->module + pc);
                pc += 4;
                if (callee < 0 || callee >= vm->method_count) { vm->error = "bad callee"; break; }
                callee_argc = vm->methods[callee].argc;
            }
            if (callee_argc > sp || callee_argc > 32) { vm->error = "invoke argc"; break; }
            for (arg_index = callee_argc - 1; arg_index >= 0; arg_index--) args[arg_index] = stack[--sp];
            if (op == 0x24) {
                UmpObj *receiver;
                if (callee_argc <= 0 || args[0].tag != 1 || args[0].ref == NULL) {
                    vm->error = "virtual receiver";
                    break;
                }
                receiver = (UmpObj *)args[0].ref;
                callee = ump_find_method(vm, receiver->class_id, name_id, callee_argc);
                if (callee < 0) { vm->error = "virtual method not found"; break; }
            }
            if (!ump_exec(vm, callee, args, callee_argc, &value)) {
                if (vm->thrown != NULL && ump_catch(vm, handlers, handler_count,
                        body_start, pc - body_start, &pc, stack, &sp, method->max_stack)) {
                    continue;
                }
                break;
            }
            if (!ump_push(stack, &sp, method->max_stack, value)) break;
        } else if (op == 0x21) {
            UmpVal value;
            UmpVal out;
            if (pc + 1 > end || sp < 2) { vm->error = "truncated host print"; break; }
            index = vm->module[pc++];
            value = stack[--sp];
            out = stack[--sp];
            if (out.tag != 1 || out.ref == NULL) { vm->error = "host out missing"; break; }
            if (index == 0) {
                jstring text;
                if (value.tag != 1 || value.ref == NULL) { vm->error = "host string type"; break; }
                text = (*vm->env)->NewStringUTF(vm->env, (const char *)value.ref);
                if (text != NULL) {
                    (*vm->env)->CallVoidMethod(vm->env, vm->out, vm->println_string, text);
                    (*vm->env)->DeleteLocalRef(vm->env, text);
                }
            } else {
                if (value.tag != 0) { vm->error = "host int type"; break; }
                (*vm->env)->CallVoidMethod(vm->env, vm->out, vm->println_int, (jint)value.i);
            }
        } else if (op == 0x22) {
            if (!ump_push(stack, &sp, method->max_stack, ump_ref((void *)1))) break;
        } else if (op == 0x25) {
            if (!ump_push(stack, &sp, method->max_stack, ump_ref(NULL))) break;
        } else if (op == 0x40) {
            UmpVal value;
            if (sp <= 0) { vm->error = "throw underflow"; break; }
            value = stack[--sp];
            if (value.tag != 1 || value.ref == NULL) { vm->error = "throw type"; break; }
            vm->thrown = (const char *)value.ref;
            if (ump_catch(vm, handlers, handler_count, body_start,
                    pc - 1 - body_start, &pc, stack, &sp, method->max_stack)) {
                continue;
            }
            vm->error = "exception";
            break;
        } else if (op == 0x23) {
            if (pc + 4 > end) { vm->error = "truncated string"; break; }
            index = (int)u32(vm->module + pc);
            pc += 4;
            if (index < 0 || index >= vm->string_count) { vm->error = "string range"; break; }
            if (!ump_push(stack, &sp, method->max_stack, ump_ref(vm->strings[index]))) break;
        } else if (op == 0x30) {
            if (sp <= 0) { vm->error = "return underflow"; break; }
            *result = stack[--sp];
            vm->frames = vm->frames->next;
            vm->depth--;
            return 1;
        } else if (op == 0x31) {
            *result = ump_int(0);
            vm->frames = vm->frames->next;
            vm->depth--;
            return 1;
        } else {
            vm->error = "unknown opcode";
            break;
        }
        if (vm->error != NULL) break;
    }
        }
        vm->frames = vm->frames->next;
        vm->depth--;
        if (vm->error == NULL) vm->error = "method ended without return";
        return 0;
}

int ump_vm_run(const unsigned char *module, size_t size, JNIEnv *env) {
    UmpVm vm;
    uint32_t entry;
    UmpVal result;
    int code;
    memset(&vm, 0, sizeof(vm));
    if (!ump_load(&vm, module, size)) {
        fprintf(stderr, "ump2: bad module\n");
        return 2;
    }
    if (!ump_host_init(&vm, env)) {
        fprintf(stderr, "ump2: host bridge failed\n");
        return 5;
    }
    entry = u32(module + 8);
    if (entry >= (uint32_t)vm.method_count) {
        fprintf(stderr, "ump2: bad entry\n");
        return 2;
    }
    code = ump_exec(&vm, (int)entry, NULL, 0, &result);
    if (!code && vm.thrown != NULL) {
        fprintf(stderr, "ump2: uncaught: %s\n", vm.thrown);
    } else if (!code) {
        fprintf(stderr, "ump2: %s\n", vm.error == NULL ? "runtime failure" : vm.error);
    }
    ump_free_all(&vm);
    {
        int index;
        for (index = 0; index < vm.string_count; index++) free(vm.strings[index]);
        free(vm.strings);
        free(vm.classes);
        free(vm.methods);
    }
    return code ? 0 : 6;
}
