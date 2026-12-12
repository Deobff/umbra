package io.umbra.core.jni.guard;

import io.umbra.core.jni.JniNames;

public final class GuardCodeGenerator {

    public static final String NATIVE_INIT_DESCRIPTOR =
            "(IJLjava/lang/String;Ljava/lang/String;Ljava/lang/String;)I";

    public static final int CODE_SAMPLE_COUNT = 12;

    public static final int CODE_SAMPLE_WINDOW = 8;

    private GuardCodeGenerator() {
    }

    public static String exportSymbol(String guardClassInternalName, String method) {
        return JniNames.shortName(guardClassInternalName, method);
    }

    public static String generate(String guardClassInternalName, long secret,
                                  boolean fridaEnabled, boolean hashEnabled) {
        return generate(guardClassInternalName, secret,
                GuardFeatures.legacy(fridaEnabled, hashEnabled), null);
    }

    public static String generate(String guardClassInternalName, long secret,
                                  GuardFeatures features) {
        return generate(guardClassInternalName, secret, features, null);
    }

    public static String generate(String guardClassInternalName, long secret,
                                  GuardFeatures features, PeImage.CodeSample[] codeSamples) {
        return generate(guardClassInternalName, secret, features, codeSamples, null);
    }

    public static String generate(String guardClassInternalName, long secret,
                                  GuardFeatures features, PeImage.CodeSample[] codeSamples,
                                  String otpClass) {
        GuardFeatures active = features == null ? GuardFeatures.legacy(true, true) : features;
        String initSymbol = "umbra_native_init";
        String checkSymbol = "umbra_native_check";
        String selfTestSymbol = "umbra_native_self";
        String tokenSymbol = "umbra_native_token";
        StringBuilder out = new StringBuilder(1 << 14);
        out.append("#include <jni.h>\n");
        out.append("#include <stdio.h>\n");
        out.append("#include <string.h>\n");
        out.append("#include <stdlib.h>\n");
        out.append("#ifdef _WIN32\n");
        out.append("#include <windows.h>\n");
        out.append("#include <tlhelp32.h>\n");
        out.append("#include <cpuid.h>\n");
        out.append("#elif defined(__linux__)\n");
        out.append("#include <sys/ptrace.h>\n");
        out.append("#include <errno.h>\n");
        out.append("#include <dlfcn.h>\n");
        out.append("#include <unistd.h>\n");
        out.append("#include <time.h>\n");
        out.append("#endif\n\n");
        out.append("#define UMBRA_DETECT_DEBUGGER ").append(GuardOptions.DETECT_DEBUGGER).append("\n");
        out.append("#define UMBRA_DETECT_REMOTE ").append(GuardOptions.DETECT_REMOTE_DEBUGGER).append("\n");
        out.append("#define UMBRA_DETECT_PEB ").append(GuardOptions.DETECT_PEB).append("\n");
        out.append("#define UMBRA_DETECT_DEBUG_PORT ").append(GuardOptions.DETECT_DEBUG_PORT).append("\n");
        out.append("#define UMBRA_DETECT_DEBUG_FLAGS ").append(GuardOptions.DETECT_DEBUG_FLAGS).append("\n");
        out.append("#define UMBRA_DETECT_DEBUG_OBJECT ").append(GuardOptions.DETECT_DEBUG_OBJECT).append("\n");
        out.append("#define UMBRA_DETECT_BREAKPOINTS ").append(GuardOptions.DETECT_BREAKPOINTS).append("\n");
        out.append("#define UMBRA_DETECT_FRIDA_MODULE ").append(GuardOptions.DETECT_FRIDA_MODULE).append("\n");
        out.append("#define UMBRA_DETECT_FRIDA_PIPE ").append(GuardOptions.DETECT_FRIDA_PIPE).append("\n");
        out.append("#define UMBRA_DETECT_FRIDA_THREAD ").append(GuardOptions.DETECT_FRIDA_THREAD).append("\n");
        out.append("#define UMBRA_DETECT_FRIDA_ENV ").append(GuardOptions.DETECT_FRIDA_ENV).append("\n");
        out.append("#define UMBRA_DETECT_JDWP ").append(GuardOptions.DETECT_JDWP).append("\n");
        out.append("#define UMBRA_DETECT_HASH ").append(GuardOptions.DETECT_HASH).append("\n");
        out.append("#define UMBRA_DETECT_HOOK ").append(GuardOptions.DETECT_HOOK).append("\n");
        out.append("#define UMBRA_DETECT_TOKEN ").append(GuardOptions.DETECT_TOKEN).append("\n");
        out.append("#define UMBRA_DETECT_AGENT ").append(GuardOptions.DETECT_AGENT).append("\n");
        out.append("#define UMBRA_DETECT_REMOTE_THREAD ").append(GuardOptions.DETECT_REMOTE_THREAD).append("\n");
        out.append("#define UMBRA_DETECT_EXEC_MEMORY ").append(GuardOptions.DETECT_EXEC_MEMORY).append("\n");
        out.append("#define UMBRA_DETECT_IMAGE_BP ").append(GuardOptions.DETECT_IMAGE_BP).append("\n");
        out.append("#define UMBRA_DETECT_MODULE ").append(GuardOptions.DETECT_MODULE).append("\n");
        out.append("#define UMBRA_DETECT_TIMING ").append(GuardOptions.DETECT_TIMING).append("\n");
        out.append("#define UMBRA_DETECT_HANDLE_DUMP ").append(GuardOptions.DETECT_HANDLE_DUMP).append("\n");
        out.append("#define UMBRA_DETECT_CODE_SAMPLE ").append(GuardOptions.DETECT_CODE_SAMPLE).append("\n");
        out.append("#define UMBRA_DETECT_LINUX ").append(GuardOptions.DETECT_LINUX).append("\n");
        out.append("#define UMBRA_DETECT_CODE_CRC ").append(GuardOptions.DETECT_CODE_CRC).append("\n");
        out.append("#define UMBRA_DETECT_PAGE_GUARD ").append(GuardOptions.DETECT_PAGE_GUARD).append("\n");
        out.append("#define UMBRA_DETECT_TEXT_RWX ").append(GuardOptions.DETECT_TEXT_RWX).append("\n");
        out.append("#define UMBRA_DETECT_GUARD_PROBE ").append(GuardOptions.DETECT_GUARD_PROBE).append("\n");
        out.append("#define UMBRA_DETECT_VM ").append(GuardOptions.DETECT_VM).append("\n");
        out.append("#define UMBRA_DETECT_DMA ").append(GuardOptions.DETECT_DMA).append("\n");
        out.append("\n");
        out.append("static JavaVM* g_vm;\n");
        out.append("static jclass g_guard_class;\n");
        out.append("static jmethodID g_on_detect;\n");
        out.append("static volatile long g_tick_count;\n");
        out.append("static unsigned long long g_secret = ").append(hex64(secret)).append("ULL;\n");
        out.append("static unsigned long long g_expected_hash;\n");
        out.append("static unsigned char g_prologue_check[16];\n");
        out.append("static unsigned char g_prologue_token[16];\n");
        out.append("static int g_prologue_check_len;\n");
        out.append("static int g_prologue_token_len;\n");
        out.append("static int g_frida = ").append(active.frida ? 1 : 0).append(";\n");
        out.append("static int g_hash_check = ").append(active.hash ? 1 : 0).append(";\n");
        out.append("static int g_initialized;\n");
        out.append("static volatile long g_last_mask;\n");

        out.append("static volatile int g_action;\n");

        out.append('\n');

        out.append("typedef union { unsigned long long u; double d; void* p; } umbra_u64;\n\n");
        out.append("static unsigned long long umbra_fnv1a(const unsigned char* data, size_t length) {\n");
        out.append("    unsigned long long hash = 0xcbf29ce484222325ULL;\n");
        out.append("    size_t i;\n");
        out.append("    for (i = 0; i < length; i++) {\n");
        out.append("        hash ^= (unsigned long long)data[i];\n");
        out.append("        hash *= 0x100000001b3ULL;\n");
        out.append("    }\n");
        out.append("    return hash;\n");
        out.append("}\n\n");
        out.append("static unsigned long long umbra_mix_token(int challenge, unsigned long long file_hash) {\n");
        out.append("    unsigned long long hash = 0xcbf29ce484222325ULL ^ g_secret ^ file_hash;\n");
        out.append("    hash ^= (unsigned long long)(unsigned int)challenge;\n");
        out.append("    hash *= 0x100000001b3ULL;\n");
        out.append("    hash ^= hash >> 33;\n");
        out.append("    hash *= 0xff51afd7ed558ccdULL;\n");
        out.append("    hash ^= hash >> 33;\n");
        out.append("    return hash;\n");
        out.append("}\n\n");
        out.append("static int umbra_hex_value(char c) {\n");
        out.append("    if (c >= '0' && c <= '9') return c - '0';\n");
        out.append("    if (c >= 'a' && c <= 'f') return c - 'a' + 10;\n");
        out.append("    if (c >= 'A' && c <= 'F') return c - 'A' + 10;\n");
        out.append("    return -1;\n");
        out.append("}\n\n");
        out.append("static int umbra_parse_hex(const char* text, unsigned char* out, int capacity) {\n");
        out.append("    int length = 0;\n");
        out.append("    if (text == 0) return 0;\n");
        out.append("    while (text[0] != 0 && text[1] != 0 && length < capacity) {\n");
        out.append("        int high = umbra_hex_value(text[0]);\n");
        out.append("        int low = umbra_hex_value(text[1]);\n");
        out.append("        if (high < 0 || low < 0) break;\n");
        out.append("        out[length++] = (unsigned char)((high << 4) | low);\n");
        out.append("        text += 2;\n");
        out.append("    }\n");
        out.append("    return length;\n");
        out.append("}\n\n");
        out.append("static int umbra_lower_contains_n(const char* text, const char* needle, size_t needle_length) {\n");
        out.append("    size_t i;\n");
        out.append("    size_t length = 0;\n");
        out.append("    if (text == 0 || needle == 0) return 0;\n");
        out.append("    length = strlen(text);\n");
        out.append("    if (needle_length == 0 || length < needle_length) return 0;\n");
        out.append("    for (i = 0; i + needle_length <= length; i++) {\n");
        out.append("        size_t j;\n");
        out.append("        int match = 1;\n");
        out.append("        for (j = 0; j < needle_length; j++) {\n");
        out.append("            char a = text[i + j];\n");
        out.append("            char b = needle[j];\n");
        out.append("            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');\n");
        out.append("            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');\n");
        out.append("            if (a != b) { match = 0; break; }\n");
        out.append("        }\n");
        out.append("        if (match) return 1;\n");
        out.append("    }\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_lower_contains(const char* text, const char* needle) {\n");
        out.append("    if (needle == 0) return 0;\n");
        out.append("    return umbra_lower_contains_n(text, needle, strlen(needle));\n");
        out.append("}\n\n");
        out.append("static void umbra_notify(int mask) {\n");
        out.append("    JNIEnv* env = NULL;\n");
        out.append("    if (g_vm == NULL || g_guard_class == NULL || g_on_detect == NULL) return;\n");
        out.append("    if ((*g_vm)->GetEnv(g_vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK || env == NULL) return;\n");
        out.append("    (*env)->CallStaticVoidMethod(env, g_guard_class, g_on_detect, (jint)mask);\n");
        out.append("}\n\n");

        GuardLiterals literals = new GuardLiterals(secret, active.execWhitelist);
        GuardImports imports = new GuardImports(literals);
        StringBuilder body = new StringBuilder(1 << 14);
        GuardDynamicCode.emitCommon(body, active);
        GuardDynamicCode.emitCodeSamples(body, CODE_SAMPLE_COUNT, CODE_SAMPLE_WINDOW,
                sampleMagic(secret));
        body.append("#ifdef _WIN32\n");
        imports.emit(body);
        appendWindowsChecks(body, literals, imports);
        GuardDynamicCode.windows(body, active, literals, imports);
        body.append("#elif defined(__linux__)\n");
        GuardDynamicCode.linux(body, active, literals);
        body.append("#else\n");
        GuardDynamicCode.portable(body);
        body.append("#endif\n\n");
        appendNativeDeclarations(body);
        appendIntegrity(body, checkSymbol, tokenSymbol);
        appendNativeMethods(body, initSymbol, checkSymbol, selfTestSymbol, tokenSymbol, active);
        appendFunctionTable(body, secret, initSymbol, checkSymbol, selfTestSymbol, tokenSymbol);
        if (otpClass != null) {
            appendOtpNative(body);
        }
        appendOnLoad(body, guardClassInternalName, secret, active, initSymbol, checkSymbol,
                selfTestSymbol, tokenSymbol, otpClass);
        literals.emit(out);
        out.append('\n').append(body);
        return out.toString();
    }

    private static void appendWindowsChecks(StringBuilder out, GuardLiterals literals,
                                            GuardImports imports) {
        out.append("static int umbra_is_debugger_present(void) {\n");
        out.append("    return IsDebuggerPresent() ? 1 : 0;\n");
        out.append("}\n\n");
        out.append("typedef BOOL (__stdcall *umbra_check_remote_debugger)(HANDLE, BOOL*);\n");
        out.append("static int umbra_remote_debugger(void) {\n");
        out.append("    static umbra_check_remote_debugger check;\n");
        out.append("    BOOL present = FALSE;\n");
        out.append("    if (check == NULL) {\n");
        out.append("        check = (umbra_check_remote_debugger)")
                .append(imports.ref("CheckRemoteDebuggerPresent")).append(";\n");
        out.append("    }\n");
        out.append("    if (check == NULL) return 0;\n");
        out.append("    if (check(GetCurrentProcess(), &present) && present) return 1;\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static unsigned char* umbra_peb(void) {\n");
        out.append("#if defined(_M_X64) || defined(__x86_64__)\n");
        out.append("    unsigned char* peb = NULL;\n");
        out.append("    __asm__ __volatile__(\"movq %%gs:0x60, %0\" : \"=r\"(peb));\n");
        out.append("    return peb;\n");
        out.append("#elif defined(_M_IX86) || defined(__i386__)\n");
        out.append("    unsigned char* peb = NULL;\n");
        out.append("    __asm__ __volatile__(\"movl %%fs:0x30, %0\" : \"=r\"(peb));\n");
        out.append("    return peb;\n");
        out.append("#else\n");
        out.append("    return NULL;\n");
        out.append("#endif\n");
        out.append("}\n\n");
        out.append("static int umbra_peb_flags(void) {\n");
        out.append("    unsigned char* peb = umbra_peb();\n");
        out.append("    unsigned long global_flag;\n");
        out.append("    if (peb == NULL) return 0;\n");
        out.append("    if (peb[2] != 0) return 1;\n");
        out.append("#if defined(_M_X64) || defined(__x86_64__)\n");
        out.append("    global_flag = *(unsigned long*)(peb + 0xBC);\n");
        out.append("#elif defined(_M_IX86) || defined(__i386__)\n");
        out.append("    global_flag = *(unsigned long*)(peb + 0x68);\n");
        out.append("#else\n");
        out.append("    global_flag = 0;\n");
        out.append("#endif\n");
        out.append("    if ((global_flag & 0x70UL) != 0) return 1;\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("typedef long (__stdcall *umbra_nt_query_process)(HANDLE, unsigned long, void*, unsigned long, unsigned long*);\n");
        out.append("static umbra_nt_query_process umbra_nt_query_process_ptr;\n\n");
        out.append("static umbra_nt_query_process umbra_nt_query_process_get(void) {\n");
        out.append("    if (umbra_nt_query_process_ptr == NULL) {\n");
        out.append("        umbra_nt_query_process_ptr = (umbra_nt_query_process)\n");
        out.append("            ").append(imports.ref("NtQueryInformationProcess")).append(";\n");
        out.append("    }\n");
        out.append("    return umbra_nt_query_process_ptr;\n");
        out.append("}\n\n");
        out.append("static int umbra_debug_port(void) {\n");
        out.append("    umbra_nt_query_process query = umbra_nt_query_process_get();\n");
        out.append("    unsigned long long port = 0;\n");
        out.append("    unsigned long returned = 0;\n");
        out.append("    if (query == NULL) return 0;\n");
        out.append("    if (query(GetCurrentProcess(), 7 /*ProcessDebugPort*/, &port, sizeof(port), &returned) >= 0\n");
        out.append("            && port != 0) return 1;\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_debug_flags(void) {\n");
        out.append("    umbra_nt_query_process query = umbra_nt_query_process_get();\n");
        out.append("    unsigned long flags = 1;\n");
        out.append("    unsigned long returned = 0;\n");
        out.append("    if (query == NULL) return 0;\n");
        out.append("    if (query(GetCurrentProcess(), 31 /*ProcessDebugFlags*/, &flags, sizeof(flags), &returned) >= 0\n");
        out.append("            && flags == 0) return 1;\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_debug_object(void) {\n");
        out.append("    umbra_nt_query_process query = umbra_nt_query_process_get();\n");
        out.append("    HANDLE handle = NULL;\n");
        out.append("    unsigned long returned = 0;\n");
        out.append("    if (query == NULL) return 0;\n");
        out.append("    if (query(GetCurrentProcess(), 30 /*ProcessDebugObjectHandle*/, &handle, sizeof(handle), &returned) >= 0\n");
        out.append("            && handle != NULL) return 1;\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_context_has_breakpoints(const CONTEXT* context) {\n");
        out.append("    if (context->Dr0 != 0 || context->Dr1 != 0 || context->Dr2 != 0 || context->Dr3 != 0) return 1;\n");
        out.append("    if ((context->Dr7 & 0x000000FFUL) != 0) return 1;\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("typedef HANDLE (__stdcall *umbra_create_snapshot)(unsigned long, unsigned long);\n");
        out.append("/* Hash-resolved import: a failed resolution degrades to no snapshot,\n");
        out.append("   which every caller already treats as 'cannot verify, never flag'. */\n");
        out.append("static HANDLE umbra_snapshot(unsigned long flags, unsigned long process) {\n");
        out.append("    static umbra_create_snapshot fn;\n");
        out.append("    if (fn == NULL) {\n");
        out.append("        fn = (umbra_create_snapshot)")
                .append(imports.ref("CreateToolhelp32Snapshot")).append(";\n");
        out.append("    }\n");
        out.append("    if (fn == NULL) return INVALID_HANDLE_VALUE;\n");
        out.append("    return fn(flags, process);\n");
        out.append("}\n\n");
        out.append("static int umbra_hardware_breakpoints(void) {\n");
        out.append("    CONTEXT context;\n");
        out.append("    HANDLE snapshot;\n");
        out.append("    THREADENTRY32 entry;\n");
        out.append("    memset(&context, 0, sizeof(context));\n");
        out.append("    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;\n");
        out.append("    if (GetThreadContext(GetCurrentThread(), &context) && umbra_context_has_breakpoints(&context)) {\n");
        out.append("        return 1;\n");
        out.append("    }\n");
        out.append("    snapshot = umbra_snapshot(TH32CS_SNAPTHREAD, 0);\n");
        out.append("    if (snapshot == INVALID_HANDLE_VALUE) return 0;\n");
        out.append("    memset(&entry, 0, sizeof(entry));\n");
        out.append("    entry.dwSize = sizeof(entry);\n");
        out.append("    if (Thread32First(snapshot, &entry)) {\n");
        out.append("        do {\n");
        out.append("            HANDLE thread;\n");
        out.append("            if (entry.th32OwnerProcessID != GetCurrentProcessId()) continue;\n");
        out.append("            thread = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, entry.th32ThreadID);\n");
        out.append("            if (thread == NULL) continue;\n");
        out.append("            memset(&context, 0, sizeof(context));\n");
        out.append("            context.ContextFlags = CONTEXT_DEBUG_REGISTERS;\n");
        out.append("            if (GetThreadContext(thread, &context) && umbra_context_has_breakpoints(&context)) {\n");
        out.append("                CloseHandle(thread);\n");
        out.append("                CloseHandle(snapshot);\n");
        out.append("                return 1;\n");
        out.append("            }\n");
        out.append("            CloseHandle(thread);\n");
        out.append("        } while (Thread32Next(snapshot, &entry));\n");
        out.append("    }\n");
        out.append("    CloseHandle(snapshot);\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_frida_module(void) {\n");
        out.append("    HANDLE snapshot = umbra_snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());\n");
        out.append("    MODULEENTRY32 entry;\n");
        out.append("    int found = 0;\n");
        out.append("    if (snapshot == INVALID_HANDLE_VALUE) return 0;\n");
        out.append("    memset(&entry, 0, sizeof(entry));\n");
        out.append("    entry.dwSize = sizeof(entry);\n");
        out.append("    if (Module32First(snapshot, &entry)) {\n");
        out.append("        do {\n");
        out.append("            if (umbra_lower_contains(entry.szModule, ").append(literals.ref("frida")).append(")\n");
        out.append("                    || umbra_lower_contains(entry.szModule, ").append(literals.ref("gum-")).append(")) { found = 1; break; }\n");
        out.append("        } while (Module32Next(snapshot, &entry));\n");
        out.append("    }\n");
        out.append("    CloseHandle(snapshot);\n");
        out.append("    return found;\n");
        out.append("}\n\n");
        out.append("static int umbra_jdwp_module(void) {\n");
        out.append("    HANDLE snapshot = umbra_snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());\n");
        out.append("    MODULEENTRY32 entry;\n");
        out.append("    int found = 0;\n");
        out.append("    if (snapshot == INVALID_HANDLE_VALUE) return 0;\n");
        out.append("    memset(&entry, 0, sizeof(entry));\n");
        out.append("    entry.dwSize = sizeof(entry);\n");
        out.append("    if (Module32First(snapshot, &entry)) {\n");
        out.append("        do {\n");
        out.append("            if (umbra_lower_contains(entry.szModule, ").append(literals.ref("jdwp")).append(")\n");
        out.append("                    || umbra_lower_contains(entry.szModule, ").append(literals.ref("dt_socket")).append(")\n");
        out.append("                    || umbra_lower_contains(entry.szModule, ").append(literals.ref("dt_shmem")).append(")\n");

        out.append("                    || umbra_lower_contains(entry.szModule, ").append(literals.ref("attach.dll")).append(")\n");
        out.append("                    || umbra_lower_contains(entry.szModule, ").append(literals.ref("instrument.dll")).append(")) { found = 1; break; }\n");
        out.append("        } while (Module32Next(snapshot, &entry));\n");
        out.append("    }\n");
        out.append("    CloseHandle(snapshot);\n");
        out.append("    return found;\n");
        out.append("}\n\n");
        out.append("static int umbra_frida_pipe(void) {\n");
        out.append("    WIN32_FIND_DATAA data;\n");
        out.append("    HANDLE handle = FindFirstFileA(").append(literals.ref("\\\\.\\pipe\\*")).append(", &data);\n");
        out.append("    int found = 0;\n");
        out.append("    if (handle == INVALID_HANDLE_VALUE) return 0;\n");
        out.append("    do {\n");
        out.append("        if (umbra_lower_contains(data.cFileName, ").append(literals.ref("frida-")).append(")\n");
        out.append("                || umbra_lower_contains(data.cFileName, ").append(literals.ref("gum-")).append(")) { found = 1; break; }\n");
        out.append("    } while (FindNextFileA(handle, &data));\n");
        out.append("    FindClose(handle);\n");
        out.append("    return found;\n");
        out.append("}\n\n");
        out.append("typedef HRESULT (__stdcall *umbra_get_thread_description)(HANDLE, wchar_t**);\n");
        out.append("static int umbra_frida_thread(void) {\n");
        out.append("    static umbra_get_thread_description get_description;\n");
        out.append("    HANDLE snapshot;\n");
        out.append("    THREADENTRY32 entry;\n");
        out.append("    if (get_description == NULL) {\n");
        out.append("        get_description = (umbra_get_thread_description)")
                .append(imports.ref("GetThreadDescription")).append(";\n");
        out.append("    }\n");
        out.append("    if (get_description == NULL) return 0;\n");
        out.append("    snapshot = umbra_snapshot(TH32CS_SNAPTHREAD, 0);\n");
        out.append("    if (snapshot == INVALID_HANDLE_VALUE) return 0;\n");
        out.append("    memset(&entry, 0, sizeof(entry));\n");
        out.append("    entry.dwSize = sizeof(entry);\n");
        out.append("    if (Thread32First(snapshot, &entry)) {\n");
        out.append("        do {\n");
        out.append("            HANDLE thread;\n");
        out.append("            wchar_t* description = NULL;\n");
        out.append("            char buffer[256];\n");
        out.append("            int i;\n");
        out.append("            if (entry.th32OwnerProcessID != GetCurrentProcessId()) continue;\n");
        out.append("            thread = OpenThread(0x0800 /*THREAD_QUERY_LIMITED_INFORMATION*/, FALSE, entry.th32ThreadID);\n");
        out.append("            if (thread == NULL) continue;\n");
        out.append("            if (SUCCEEDED(get_description(thread, &description)) && description != NULL) {\n");
        out.append("                for (i = 0; i < 255 && description[i] != 0; i++) {\n");
        out.append("                    unsigned int c = (unsigned int)description[i];\n");
        out.append("                    buffer[i] = (c >= 32 && c < 127) ? (char)c : '?';\n");
        out.append("                }\n");
        out.append("                buffer[i] = 0;\n");
        out.append("                if (umbra_lower_contains(buffer, ").append(literals.ref("gum-js-loop")).append(")\n");
        out.append("                        || umbra_lower_contains(buffer, ").append(literals.ref("gmain")).append(")\n");
        out.append("                        || umbra_lower_contains(buffer, ").append(literals.ref("gdbus")).append(")\n");
        out.append("                        || umbra_lower_contains(buffer, ").append(literals.ref("frida")).append(")) {\n");
        out.append("                    LocalFree(description);\n");
        out.append("                    CloseHandle(thread);\n");
        out.append("                    CloseHandle(snapshot);\n");
        out.append("                    return 1;\n");
        out.append("                }\n");
        out.append("                LocalFree(description);\n");
        out.append("            }\n");
        out.append("            CloseHandle(thread);\n");
        out.append("        } while (Thread32Next(snapshot, &entry));\n");
        out.append("    }\n");
        out.append("    CloseHandle(snapshot);\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_environment_name_is(const char* name, const char* expected) {\n");
        out.append("    return umbra_lower_contains(name, expected);\n");
        out.append("}\n\n");
        out.append("static int umbra_frida_environment(void) {\n");
        out.append("    char* environment = GetEnvironmentStringsA();\n");
        out.append("    char* entry;\n");
        out.append("    int found = 0;\n");
        out.append("    if (environment == NULL) return 0;\n");
        out.append("    entry = environment;\n");
        out.append("    while (entry != NULL && entry[0] != 0) {\n");
        out.append("        const char* equals = strchr(entry, '=');\n");
        out.append("        if (equals != NULL) {\n");
        out.append("            char name[128];\n");
        out.append("            size_t name_length = (size_t)(equals - entry);\n");
        out.append("            if (name_length >= sizeof(name)) name_length = sizeof(name) - 1;\n");
        out.append("            memcpy(name, entry, name_length);\n");
        out.append("            name[name_length] = 0;\n");
        out.append("            if (umbra_lower_contains(name, ").append(literals.ref("frida")).append(")\n");
        out.append("                    || umbra_lower_contains(name, ").append(literals.ref("gadget")).append(")) { found = 1; break; }\n");
        out.append("            if ((umbra_lower_contains(name, ").append(literals.ref("ld_preload")).append(")\n");
        out.append("                    || umbra_lower_contains(name, ").append(literals.ref("dyld_insert_libraries")).append(")\n");
        out.append("                    || umbra_lower_contains(name, ").append(literals.ref("java_tool_options")).append(")\n");
        out.append("                    || umbra_lower_contains(name, ").append(literals.ref("_java_options")).append("))\n");
        out.append("                    && umbra_lower_contains(equals + 1, ").append(literals.ref("frida")).append(")) { found = 1; break; }\n");
        out.append("        }\n");
        out.append("        entry += strlen(entry) + 1;\n");
        out.append("    }\n");
        out.append("    FreeEnvironmentStringsA(environment);\n");
        out.append("    return found;\n");
        out.append("}\n\n");
        out.append("static int umbra_jdwp_environment(void) {\n");
        out.append("    char* environment = GetEnvironmentStringsA();\n");
        out.append("    char* entry;\n");
        out.append("    int found = 0;\n");
        out.append("    if (environment == NULL) return 0;\n");
        out.append("    entry = environment;\n");
        out.append("    while (entry != NULL && entry[0] != 0) {\n");
        out.append("        const char* equals = strchr(entry, '=');\n");
        out.append("        if (equals != NULL) {\n");
        out.append("            char name[128];\n");
        out.append("            size_t name_length = (size_t)(equals - entry);\n");
        out.append("            if (name_length >= sizeof(name)) name_length = sizeof(name) - 1;\n");
        out.append("            memcpy(name, entry, name_length);\n");
        out.append("            name[name_length] = 0;\n");
        out.append("            if (umbra_lower_contains(name, ").append(literals.ref("java_tool_options")).append(")\n");
        out.append("                    || umbra_lower_contains(name, ").append(literals.ref("_java_options")).append(")\n");
        out.append("                    || umbra_lower_contains(name, ").append(literals.ref("jdk_java_options")).append(")) {\n");
        out.append("                if (umbra_lower_contains(equals + 1, ").append(literals.ref("jdwp")).append(")\n");
        out.append("                        || umbra_lower_contains(equals + 1, ").append(literals.ref("dt_socket")).append(")\n");
        out.append("                        || umbra_lower_contains(equals + 1, ").append(literals.ref("dt_shmem")).append(")) { found = 1; break; }\n");
        out.append("            }\n");
        out.append("        }\n");
        out.append("        entry += strlen(entry) + 1;\n");
        out.append("    }\n");
        out.append("    FreeEnvironmentStringsA(environment);\n");
        out.append("    return found;\n");
        out.append("}\n\n");
        out.append("static int umbra_debugger_marker(void) {\n");
        out.append("    int mask = 0;\n");
        out.append("    if (umbra_is_debugger_present()) mask |= UMBRA_DETECT_DEBUGGER;\n");
        out.append("    if (umbra_remote_debugger()) mask |= UMBRA_DETECT_REMOTE;\n");
        out.append("    if (umbra_peb_flags()) mask |= UMBRA_DETECT_PEB;\n");
        out.append("    if (umbra_debug_port()) mask |= UMBRA_DETECT_DEBUG_PORT;\n");
        out.append("    if (umbra_debug_flags()) mask |= UMBRA_DETECT_DEBUG_FLAGS;\n");
        out.append("    if (umbra_debug_object()) mask |= UMBRA_DETECT_DEBUG_OBJECT;\n");
        out.append("    if (umbra_hardware_breakpoints()) mask |= UMBRA_DETECT_BREAKPOINTS;\n");
        out.append("    return mask;\n");
        out.append("}\n\n");
        out.append("static int umbra_instrumentation_marker(void) {\n");
        out.append("    int mask = 0;\n");
        out.append("    if (!g_frida) return 0;\n");
        out.append("    if (umbra_frida_module()) mask |= UMBRA_DETECT_FRIDA_MODULE;\n");
        out.append("    if (umbra_frida_pipe()) mask |= UMBRA_DETECT_FRIDA_PIPE;\n");
        out.append("    if (umbra_frida_thread()) mask |= UMBRA_DETECT_FRIDA_THREAD;\n");
        out.append("    if (umbra_frida_environment()) mask |= UMBRA_DETECT_FRIDA_ENV;\n");
        out.append("    return mask;\n");
        out.append("}\n\n");
        out.append("static int umbra_jdwp_marker(void) {\n");
        out.append("    int mask = 0;\n");
        out.append("    if (umbra_jdwp_module()) mask |= UMBRA_DETECT_JDWP;\n");
        out.append("    if (umbra_jdwp_environment()) mask |= UMBRA_DETECT_JDWP;\n");
        out.append("    return mask;\n");
        out.append("}\n\n");
        out.append("static int umbra_classic_marker(void) {\n");
        out.append("    return umbra_debugger_marker() | umbra_instrumentation_marker() | umbra_jdwp_marker();\n");
        out.append("}\n\n");
        out.append("static int umbra_classic_quick(void) {\n");
        out.append("    int mask = 0;\n");
        out.append("    if (IsDebuggerPresent()) mask |= UMBRA_DETECT_DEBUGGER;\n");
        out.append("    if (umbra_peb_flags()) mask |= UMBRA_DETECT_PEB;\n");
        out.append("    return mask;\n");
        out.append("}\n\n");
        out.append("static int umbra_self_module_path(char* buffer, unsigned long capacity) {\n");
        out.append("    HMODULE module = NULL;\n");
        out.append("    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS\n");
        out.append("            | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,\n");
        out.append("            (LPCSTR)&umbra_frida_module, &module) == 0 || module == NULL) return 0;\n");
        out.append("    if (GetModuleFileNameA(module, buffer, capacity) == 0) return 0;\n");
        out.append("    buffer[capacity - 1] = 0;\n");
        out.append("    return 1;\n");
        out.append("}\n");
    }

    private static void appendIntegrity(StringBuilder out, String checkSymbol, String tokenSymbol) {
        out.append("static unsigned long long umbra_hash_file(const char* path) {\n");
        out.append("    unsigned long long hash = 0xcbf29ce484222325ULL;\n");
        out.append("    FILE* file = fopen(path, \"rb\");\n");
        out.append("    unsigned char buffer[8192];\n");
        out.append("    size_t read;\n");
        out.append("    size_t i;\n");
        out.append("    if (file == NULL) return 0;\n");
        out.append("    while ((read = fread(buffer, 1, sizeof(buffer), file)) > 0) {\n");
        out.append("        for (i = 0; i < read; i++) {\n");
        out.append("            hash ^= (unsigned long long)buffer[i];\n");
        out.append("            hash *= 0x100000001b3ULL;\n");
        out.append("        }\n");
        out.append("    }\n");
        out.append("    fclose(file);\n");
        out.append("    return hash;\n");
        out.append("}\n\n");
        out.append("static int umbra_prologue_ok(const void* function, const unsigned char* expected, int expected_length) {\n");
        out.append("#ifdef _WIN32\n");
        out.append("    if (function == NULL) return 0;\n");
        out.append("    if (expected_length <= 0) return 1;\n");
        out.append("    return memcmp(function, expected, (size_t)expected_length) == 0 ? 1 : 0;\n");
        out.append("#else\n");
        out.append("    (void)function; (void)expected; (void)expected_length;\n");
        out.append("    return 1;\n");
        out.append("#endif\n");
        out.append("}\n\n");
        out.append("static int umbra_self_test(void) {\n");
        out.append("    int mask = 0;\n");
        out.append("    char path[1024];\n");
        out.append("    if (g_hash_check && g_expected_hash != 0) {\n");
        out.append("        if (!umbra_self_module_path(path, sizeof(path))) {\n");
        out.append("            mask |= UMBRA_DETECT_HASH;\n");
        out.append("        } else if (umbra_hash_file(path) != g_expected_hash) {\n");
        out.append("            mask |= UMBRA_DETECT_HASH;\n");
        out.append("        }\n");
        out.append("    }\n");
        out.append("    if (!umbra_prologue_ok((const void*)&umbra_native_check, g_prologue_check, g_prologue_check_len)) {\n");
        out.append("        mask |= UMBRA_DETECT_HOOK;\n");
        out.append("    }\n");
        out.append("    if (!umbra_prologue_ok((const void*)&umbra_native_token, g_prologue_token, g_prologue_token_len)) {\n");
        out.append("        mask |= UMBRA_DETECT_HOOK;\n");
        out.append("    }\n");
        out.append("    return mask;\n");
        out.append("}\n\n");
    }

    private static void appendNativeDeclarations(StringBuilder out) {
        out.append("static jint JNICALL umbra_native_init(JNIEnv*, jclass, jint, jlong, jstring, jstring, jstring);\n");
        out.append("static jint JNICALL umbra_native_check(JNIEnv*, jclass);\n");
        out.append("static jint JNICALL umbra_native_self(JNIEnv*, jclass);\n");
        out.append("static jlong JNICALL umbra_native_token(JNIEnv*, jclass, jint);\n\n");
    }

    private static void appendNativeMethods(StringBuilder out, String initSymbol, String checkSymbol,
                                            String selfTestSymbol, String tokenSymbol,
                                            GuardFeatures features) {
        out.append("static jint JNICALL ").append(initSymbol)
                .append("(JNIEnv* env, jclass cls, jint action, jlong secret,\n");
        out.append("        jstring hash_hex, jstring prologue_check_hex, jstring prologue_token_hex) {\n");
        out.append("    const char* text;\n");
        out.append("    g_action = (int)action;\n");
        out.append("    g_secret = (unsigned long long)secret;\n");
        out.append("    if (g_guard_class == NULL) g_guard_class = (jclass)(*env)->NewGlobalRef(env, cls);\n");
        out.append("    if (g_on_detect == NULL) {\n");
        out.append("        g_on_detect = (*env)->GetStaticMethodID(env, cls, \"onDetection\", \"(I)V\");\n");
        out.append("        if (g_on_detect == NULL) return UMBRA_DETECT_TOKEN;\n");
        out.append("    }\n");
        out.append("    g_expected_hash = 0;\n");
        out.append("    if (hash_hex != NULL) {\n");
        out.append("        text = (*env)->GetStringUTFChars(env, hash_hex, NULL);\n");
        out.append("        if (text != NULL) {\n");
        out.append("            g_expected_hash = strtoull(text, NULL, 16);\n");
        out.append("            (*env)->ReleaseStringUTFChars(env, hash_hex, text);\n");
        out.append("        }\n");
        out.append("    }\n");
        out.append("    g_prologue_check_len = 0;\n");
        out.append("    if (prologue_check_hex != NULL) {\n");
        out.append("        text = (*env)->GetStringUTFChars(env, prologue_check_hex, NULL);\n");
        out.append("        if (text != NULL) {\n");
        out.append("            g_prologue_check_len = umbra_parse_hex(text, g_prologue_check, 16);\n");
        out.append("            (*env)->ReleaseStringUTFChars(env, prologue_check_hex, text);\n");
        out.append("        }\n");
        out.append("    }\n");
        out.append("    g_prologue_token_len = 0;\n");
        out.append("    if (prologue_token_hex != NULL) {\n");
        out.append("        text = (*env)->GetStringUTFChars(env, prologue_token_hex, NULL);\n");
        out.append("        if (text != NULL) {\n");
        out.append("            g_prologue_token_len = umbra_parse_hex(text, g_prologue_token, 16);\n");
        out.append("            (*env)->ReleaseStringUTFChars(env, prologue_token_hex, text);\n");
        out.append("        }\n");
        out.append("    }\n");
        out.append("    umbra_capture_handle_baseline();\n");
        out.append("    g_initialized = 1;\n");
        out.append("    return umbra_self_test();\n");
        out.append("}\n\n");
        out.append("static int umbra_vm_vendor(void) {\n");
        out.append("    unsigned int a; unsigned int b; unsigned int c; unsigned int d;\n");
        out.append("    char vendor[13];\n");
        out.append("    if (__get_cpuid(0x40000000u, &a, &b, &c, &d) == 0) return 0;\n");
        out.append("    memcpy(vendor, &b, 4); memcpy(vendor + 4, &c, 4); memcpy(vendor + 8, &d, 4);\n");
        out.append("    vendor[12] = 0;\n");
        out.append("    if (strstr(vendor, \"VMware\") != NULL || strstr(vendor, \"VBox\") != NULL) return 1;\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_path_exists(const char* path) {\n");
        out.append("    typedef unsigned long (__stdcall *umbra_attr_fn)(const char*);\n");
        out.append("    static umbra_attr_fn fn;\n");
        out.append("    if (fn == NULL) fn = (umbra_attr_fn)umbra_api_get_file_attributes_a();\n");
        out.append("    if (fn == NULL) return 0;\n");
        out.append("    return fn(path) != 0xFFFFFFFFu;\n");
        out.append("}\n\n");
        out.append("static int umbra_vm_artifacts(void) {\n");
        out.append("    static const char* paths[] = {\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\VBoxGuest.sys\",\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\VBoxSF.sys\",\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\VBoxMouse.sys\",\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\vmhgfs.sys\",\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\vmmouse.sys\",\n");
        out.append("        \"C:\\\\Program Files\\\\Oracle\\\\VirtualBox Guest Additions\\\\VBoxService.exe\",\n");
        out.append("        \"C:\\\\Program Files\\\\VMware\\\\VMware Tools\\\\vmtoolsd.exe\"\n");
        out.append("    };\n");
        out.append("    int i;\n");
        out.append("    for (i = 0; i < (int)(sizeof(paths) / sizeof(paths[0])); i++) {\n");
        out.append("        if (umbra_path_exists(paths[i])) return 1;\n");
        out.append("    }\n");
        out.append("    if (getenv(\"VBOX_MSI_INSTALL_PATH\") != NULL) return 1;\n");
        out.append("    if (getenv(\"VMWARE_TOOLS_PATH\") != NULL) return 1;\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_dma_artifacts(void) {\n");
        out.append("    static const char* paths[] = {\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\WinRing0x64.sys\",\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\inpoutx64.sys\",\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\PCILeech.sys\",\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\dbk64.sys\",\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\EneIo64.sys\"\n");
        out.append("    };\n");
        out.append("    int i;\n");
        out.append("    for (i = 0; i < (int)(sizeof(paths) / sizeof(paths[0])); i++) {\n");
        out.append("        if (umbra_path_exists(paths[i])) return 1;\n");
        out.append("    }\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_dma_processes(void) {\n");
        out.append("    HANDLE snapshot = umbra_snapshot(TH32CS_SNAPPROCESS, 0);\n");
        out.append("    PROCESSENTRY32 entry;\n");
        out.append("    int found = 0;\n");
        out.append("    if (snapshot == INVALID_HANDLE_VALUE) return 0;\n");
        out.append("    memset(&entry, 0, sizeof(entry));\n");
        out.append("    entry.dwSize = sizeof(entry);\n");
        out.append("    if (Process32First(snapshot, &entry)) {\n");
        out.append("        do {\n");
        out.append("            if (umbra_lower_contains(entry.szExeFile, \"pcileech\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"winpmem\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"ftkimager\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"ftk imager\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"dumpit\")) { found = 1; break; }\n");
        out.append("        } while (Process32Next(snapshot, &entry));\n");
        out.append("    }\n");
        out.append("    CloseHandle(snapshot);\n");
        out.append("    return found;\n");
        out.append("}\n\n");
        out.append("static int umbra_dma_modules(void) {\n");
        out.append("    HANDLE snapshot = umbra_snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());\n");
        out.append("    MODULEENTRY32 entry;\n");
        out.append("    int found = 0;\n");
        out.append("    if (snapshot == INVALID_HANDLE_VALUE) return 0;\n");
        out.append("    memset(&entry, 0, sizeof(entry));\n");
        out.append("    entry.dwSize = sizeof(entry);\n");
        out.append("    if (Module32First(snapshot, &entry)) {\n");
        out.append("        do {\n");
        out.append("            if (umbra_lower_contains(entry.szModule, \"winring0\")\n");
        out.append("                    || umbra_lower_contains(entry.szModule, \"inpout\")\n");
        out.append("                    || umbra_lower_contains(entry.szModule, \"pcileech\")\n");
        out.append("                    || umbra_lower_contains(entry.szModule, \"dbk64\")) { found = 1; break; }\n");
        out.append("        } while (Module32Next(snapshot, &entry));\n");
        out.append("    }\n");
        out.append("    CloseHandle(snapshot);\n");
        out.append("    return found;\n");
        out.append("}\n\n");
        out.append("static int umbra_iommu_present(void) {\n");
        out.append("    UINT size = GetSystemFirmwareTable('ACPI', 'DMAR', NULL, 0);\n");
        out.append("    return size >= 36 ? 1 : 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_thunderbolt_present(void) {\n");
        out.append("    static const char* paths[] = {\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\Thunderbolt.sys\",\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\ThunderboltPcie.sys\",\n");
        out.append("        \"C:\\\\Windows\\\\System32\\\\drivers\\\\USB4.sys\"\n");
        out.append("    };\n");
        out.append("    int i;\n");
        out.append("    for (i = 0; i < (int)(sizeof(paths) / sizeof(paths[0])); i++) {\n");
        out.append("        if (umbra_path_exists(paths[i])) return 1;\n");
        out.append("    }\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("#ifdef _WIN32\n");
        out.append("static int umbra_iat_hooks(void) {\n");
        out.append("    HMODULE self = NULL;\n");
        out.append("    IMAGE_DOS_HEADER* dos;\n");
        out.append("    IMAGE_NT_HEADERS64* nt;\n");
        out.append("    IMAGE_IMPORT_DESCRIPTOR* descriptor;\n");
        out.append("    unsigned char* base;\n");
        out.append("    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,\n");
        out.append("            (LPCSTR)(const void*)&umbra_iat_hooks, &self)) return 0;\n");
        out.append("    base = (unsigned char*)self;\n");
        out.append("    dos = (IMAGE_DOS_HEADER*)base;\n");
        out.append("    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;\n");
        out.append("    nt = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);\n");
        out.append("    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;\n");
        out.append("    if (nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress == 0) return 0;\n");
        out.append("    descriptor = (IMAGE_IMPORT_DESCRIPTOR*)(base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);\n");
        out.append("    while (descriptor->Name != 0) {\n");
        out.append("        HMODULE library = GetModuleHandleA((const char*)(base + descriptor->Name));\n");
        out.append("        IMAGE_THUNK_DATA* original;\n");
        out.append("        IMAGE_THUNK_DATA* thunk;\n");
        out.append("        if (library == NULL) library = LoadLibraryA((const char*)(base + descriptor->Name));\n");
        out.append("        if (library == NULL) { descriptor++; continue; }\n");
        out.append("        original = (IMAGE_THUNK_DATA*)(base + (descriptor->OriginalFirstThunk != 0 ? descriptor->OriginalFirstThunk : descriptor->FirstThunk));\n");
        out.append("        thunk = (IMAGE_THUNK_DATA*)(base + descriptor->FirstThunk);\n");
        out.append("        while (original->u1.AddressOfData != 0) {\n");
        out.append("            FARPROC real;\n");
        out.append("            if (IMAGE_SNAP_BY_ORDINAL(original->u1.Ordinal)) {\n");
        out.append("                real = GetProcAddress(library, (LPCSTR)IMAGE_ORDINAL(original->u1.Ordinal));\n");
        out.append("            } else {\n");
        out.append("                IMAGE_IMPORT_BY_NAME* name = (IMAGE_IMPORT_BY_NAME*)(base + original->u1.AddressOfData);\n");
        out.append("                real = GetProcAddress(library, (const char*)name->Name);\n");
        out.append("            }\n");
        out.append("            if (real != NULL && (FARPROC)thunk->u1.Function != real) return 1;\n");
        out.append("            original++; thunk++;\n");
        out.append("        }\n");
        out.append("        descriptor++;\n");
        out.append("    }\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_inline_hooks(void) {\n");
        out.append("    static const char* names[] = { \"GetProcAddress\", \"LoadLibraryA\", \"VirtualProtect\", \"CreateFileA\" };\n");
        out.append("    HMODULE kernel = GetModuleHandleA(\"kernel32.dll\");\n");

        out.append("    int i;\n");
        out.append("    for (i = 0; i < (int)(sizeof(names) / sizeof(names[0])); i++) {\n");
        out.append("        HMODULE owner = kernel;\n");
        out.append("        unsigned char* code;\n");
        out.append("        if (owner == NULL) continue;\n");
        out.append("        code = (unsigned char*)GetProcAddress(owner, names[i]);\n");
        out.append("        if (code == NULL) continue;\n");
        out.append("        if (code[0] == 0xE9 || code[0] == 0xEB) return 1;\n");
        out.append("    }\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        out.append("static int umbra_capture_tools(void) {\n");
        out.append("    HANDLE snapshot = umbra_snapshot(TH32CS_SNAPPROCESS, 0);\n");
        out.append("    PROCESSENTRY32 entry;\n");
        out.append("    int found = 0;\n");
        out.append("    if (snapshot == INVALID_HANDLE_VALUE) return 0;\n");
        out.append("    memset(&entry, 0, sizeof(entry));\n");
        out.append("    entry.dwSize = sizeof(entry);\n");
        out.append("    if (Process32First(snapshot, &entry)) {\n");
        out.append("        do {\n");
        out.append("            if (umbra_lower_contains(entry.szExeFile, \"fiddler\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"charles\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"mitmproxy\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"mitmdump\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"burpsuite\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"wireshark\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"proxifier\")\n");
        out.append("                    || umbra_lower_contains(entry.szExeFile, \"httpdebugger\")) { found = 1; break; }\n");
        out.append("        } while (Process32Next(snapshot, &entry));\n");
        out.append("    }\n");
        out.append("    CloseHandle(snapshot);\n");
        out.append("    return found;\n");
        out.append("}\n\n");
        out.append("static int umbra_hook_mask(void) {\n");
        out.append("    int mask = 0;\n");
        out.append("    if (umbra_iat_hooks() || umbra_inline_hooks()) mask |= UMBRA_DETECT_HOOK;\n");
        out.append("    return mask;\n");
        out.append("}\n");
        out.append("#else\n");
        out.append("static int umbra_hook_mask(void) { return 0; }\n");
        out.append("static int umbra_capture_tools(void) { return 0; }\n");
        out.append("#endif\n\n");
        out.append("#ifdef _WIN32\n");
        out.append("typedef struct { unsigned short Length; unsigned short MaximumLength; wchar_t* Buffer; } umbra_unicode_string;\n");
        out.append("typedef struct { unsigned long Flags; const umbra_unicode_string* FullDllName; const umbra_unicode_string* BaseDllName; void* Reserved; } umbra_ldr_data;\n");
        out.append("typedef void (CALLBACK *umbra_ldr_callback)(unsigned long, const umbra_ldr_data*, void*);\n");
        out.append("typedef long (__stdcall *umbra_ldr_register)(unsigned long, umbra_ldr_callback, void*, void**);\n");
        out.append("static volatile long umbra_untrusted_module = 0;\n");
        out.append("static void CALLBACK umbra_module_loaded(unsigned long reason, const umbra_ldr_data* data, void* context) {\n");
        out.append("    char path[1024]; int length;\n");
        out.append("    (void)context;\n");
        out.append("    if (reason != 1 || data == NULL || data->FullDllName == NULL || data->FullDllName->Buffer == NULL) return;\n");
        out.append("    length = WideCharToMultiByte(CP_ACP, 0, data->FullDllName->Buffer, data->FullDllName->Length / 2, path, (int)sizeof(path) - 1, NULL, NULL);\n");
        out.append("    if (length <= 0) return;\n");
        out.append("    path[length] = 0;\n");
        out.append("    if (!umbra_lower_contains(path, \"\\\\windows\\\\\")\n");
        out.append("            && !umbra_lower_contains(path, \"\\\\jre\\\\\")\n");
        out.append("            && !umbra_lower_contains(path, \"\\\\jdk\")\n");
        out.append("            && !umbra_lower_contains(path, \"\\\\zulu\")\n");
        out.append("            && !umbra_lower_contains(path, \"\\\\temp\\\\\")\n");
        out.append("            && !umbra_lower_contains(path, \"\\\\liberica\")) {\n");
        out.append("        InterlockedExchange(&umbra_untrusted_module, 1);\n");
        out.append("    }\n");
        out.append("}\n");
        out.append("static void umbra_monitor_modules(void) {\n");
        out.append("    static long registered = 0;\n");
        out.append("    umbra_ldr_register function;\n");
        out.append("    HMODULE ntdll;\n");
        out.append("    if (InterlockedCompareExchange(&registered, 1, 0) != 0) return;\n");
        out.append("    ntdll = GetModuleHandleA(\"ntdll.dll\");\n");
        out.append("    if (ntdll == NULL) return;\n");
        out.append("    function = (umbra_ldr_register)GetProcAddress(ntdll, \"LdrRegisterDllNotification\");\n");
        out.append("    if (function != NULL) function(0, umbra_module_loaded, NULL, NULL);\n");
        out.append("}\n");
        out.append("#else\n");
        out.append("static void umbra_monitor_modules(void) { }\n");
        out.append("static volatile long umbra_untrusted_module;\n");
        out.append("#endif\n\n");
        out.append("#ifdef _WIN32\n");
        out.append("static void umbra_patch_export(const char* module, const char* name) {\n");
        out.append("    HMODULE library = GetModuleHandleA(module);\n");
        out.append("    FARPROC function;\n");
        out.append("    DWORD old_protect = 0;\n");
        out.append("    unsigned char stub[3];\n");
        out.append("    if (library == NULL) return;\n");
        out.append("    function = GetProcAddress(library, name);\n");
        out.append("    if (function == NULL) return;\n");
        out.append("    stub[0] = 0x33; stub[1] = 0xC0; stub[2] = 0xC3;\n");
        out.append("    if (!VirtualProtect((void*)function, sizeof(stub), PAGE_EXECUTE_READWRITE, &old_protect)) return;\n");
        out.append("    memcpy((void*)function, stub, sizeof(stub));\n");
        out.append("    VirtualProtect((void*)function, sizeof(stub), old_protect, &old_protect);\n");
        out.append("    FlushInstructionCache(GetCurrentProcess(), (void*)function, sizeof(stub));\n");
        out.append("}\n\n");
        out.append("static void umbra_block_dump_apis(void) {\n");
        out.append("    umbra_patch_export(\"dbghelp.dll\", \"MiniDumpWriteDump\");\n");
        out.append("    umbra_patch_export(\"DbgCore.dll\", \"MiniDumpWriteDump\");\n");
        out.append("}\n");
        out.append("#else\n");
        out.append("static void umbra_block_dump_apis(void) { }\n");
        out.append("#endif\n\n");
        out.append("#ifdef _WIN32\n");
        out.append("static int umbra_untrusted_modules(void) {\n");
        out.append("    char jdk[MAX_PATH]; char app[MAX_PATH]; char self[MAX_PATH];\n");
        out.append("    HMODULE jvm = GetModuleHandleA(\"jvm.dll\");\n");
        out.append("    HMODULE guard = NULL;\n");
        out.append("    HANDLE snapshot;\n");
        out.append("    MODULEENTRY32 entry;\n");
        out.append("    char* slash;\n");
        out.append("    if (jvm == NULL) return 0;\n");
        out.append("    if (GetModuleFileNameA(jvm, jdk, MAX_PATH) == 0) return 0;\n");
        out.append("    slash = strstr(jdk, \"\\\\jre\\\\\");\n");
        out.append("    if (slash == NULL) slash = strstr(jdk, \"\\\\bin\\\\\");\n");
        out.append("    if (slash == NULL) slash = strrchr(jdk, '\\\\');\n");
        out.append("    if (slash == NULL || slash == jdk) return 0;\n");
        out.append("    *slash = 0;\n");
        out.append("    if (GetModuleFileNameA(NULL, app, MAX_PATH) == 0) return 0;\n");
        out.append("    slash = strrchr(app, '\\\\');\n");
        out.append("    if (slash != NULL) *slash = 0;\n");
        out.append("    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,\n");
        out.append("            (LPCSTR)(const void*)&umbra_untrusted_modules, &guard) == 0 || guard == NULL) return 0;\n");
        out.append("    if (GetModuleFileNameA(guard, self, MAX_PATH) == 0) return 0;\n");
        out.append("    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());\n");
        out.append("    if (snapshot == INVALID_HANDLE_VALUE) return 0;\n");
        out.append("    memset(&entry, 0, sizeof(entry));\n");
        out.append("    entry.dwSize = sizeof(entry);\n");
        out.append("    if (Module32First(snapshot, &entry)) {\n");
        out.append("        do {\n");
        out.append("            const char* path = entry.szExePath;\n");
        out.append("            const char* base = strrchr(path, '\\\\');\n");
        out.append("            base = base == NULL ? path : base + 1;\n");
        out.append("            if (umbra_lower_contains(base, \"dump\")\n");
        out.append("                    || umbra_lower_contains(base, \"agent\")\n");
        out.append("                    || umbra_lower_contains(base, \"inject\")\n");
        out.append("                    || umbra_lower_contains(base, \"jvmti\")\n");
        out.append("                    || umbra_lower_contains(base, \"xhook\")\n");
        out.append("                    || umbra_lower_contains(base, \"detour\")) { CloseHandle(snapshot); return 1; }\n");
        out.append("        } while (Module32Next(snapshot, &entry));\n");
        out.append("    }\n");
        out.append("    CloseHandle(snapshot);\n");
        out.append("    return 0;\n");
        out.append("}\n");
        out.append("#else\n");
        out.append("static int umbra_untrusted_modules(void) { return 0; }\n");
        out.append("#endif\n\n");
        out.append("#ifdef _WIN32\n");
        out.append("static int umbra_launcher_ok(void) {\n");
        out.append("    char path[MAX_PATH];\n");
        out.append("    DWORD length = GetModuleFileNameA(NULL, path, MAX_PATH);\n");
        out.append("    if (length == 0 || length >= MAX_PATH) return 0;\n");
        out.append("    path[length] = 0;\n");
        out.append("    if (umbra_lower_contains(path, \"\\\\java.exe\") || umbra_lower_contains(path, \"\\\\javaw.exe\")) {\n");
        out.append("        typedef DWORD (WINAPI *umbra_version_size)(LPCSTR, LPDWORD);\n");
        out.append("        HMODULE version = LoadLibraryA(\"version.dll\");\n");
        out.append("        umbra_version_size size_fn = NULL;\n");
        out.append("        DWORD size;\n");
        out.append("        if (version != NULL) size_fn = (umbra_version_size)GetProcAddress(version, \"GetFileVersionInfoSizeA\");\n");
        out.append("        size = size_fn == NULL ? 0 : size_fn(path, NULL);\n");
        out.append("        if (version != NULL) FreeLibrary(version);\n");
        out.append("        return size > 0 ? 1 : 0;\n");
        out.append("    }\n");
        out.append("    return 0;\n");
        out.append("}\n");
        out.append("#else\n");
        out.append("static int umbra_launcher_ok(void) { return 1; }\n");
        out.append("#endif\n\n");
        out.append("static int umbra_environment_mask(void) {\n");
        out.append("    int mask = 0;\n");
        out.append("    int vendor = umbra_vm_vendor();\n");
        out.append("    int artifacts = umbra_vm_artifacts();\n");
        out.append("    int tools = umbra_dma_processes();\n");
        out.append("    int modules = umbra_dma_modules();\n");
        out.append("    if (vendor || artifacts) mask |= UMBRA_DETECT_VM;\n");
        out.append("    int dmaArtifacts = umbra_dma_artifacts();\n");
        out.append("    int iommu = umbra_iommu_present();\n");
        out.append("    int thunderbolt = umbra_thunderbolt_present();\n");
        out.append("    if (tools || modules || dmaArtifacts || (thunderbolt && !iommu)) mask |= UMBRA_DETECT_DMA;\n");
        out.append("    mask |= umbra_hook_mask();\n");
        out.append("    umbra_monitor_modules();\n");
        out.append("    if (InterlockedCompareExchange(&umbra_untrusted_module, 0, 0) != 0) mask |= UMBRA_DETECT_AGENT;\n");
        out.append("    umbra_block_dump_apis();\n");
        out.append("    if (!umbra_launcher_ok()) mask |= UMBRA_DETECT_AGENT;\n");
        out.append("    if (umbra_untrusted_modules()) mask |= UMBRA_DETECT_AGENT;\n");
        out.append("    if (umbra_capture_tools()) mask |= UMBRA_DETECT_AGENT;\n");
        out.append("    return mask;\n");
        out.append("}\n\n");
        out.append("static jint JNICALL ").append(checkSymbol)
                .append("(JNIEnv* env, jclass cls) {\n");
        out.append("    int mask = 0;\n");
        out.append("    (void)env; (void)cls;\n");
        out.append("    if (!g_initialized) return 0;\n");
        out.append("    g_check_counter++;\n");
        out.append("    mask = umbra_detect_quick() | umbra_self_test() | umbra_environment_mask();\n");
        out.append("    /* Deep checks enumerate threads/modules/memory or the system handle\n");
        out.append("       table: only run them on startup and on every 8th watchdog pass. */\n");
        out.append("    if (g_check_counter == 1UL || (g_check_counter & 7UL) == 3UL) {\n");
        out.append("        mask |= umbra_detect_deep();\n");
        out.append("    }\n");
        out.append("    if (mask != 0) {\n");
        out.append("        g_last_mask = mask;\n");
        out.append("        umbra_notify(mask);\n");
        out.append("    }\n");
        out.append("    return mask;\n");
        out.append("}\n\n");
        out.append("static jint JNICALL ").append(selfTestSymbol)
                .append("(JNIEnv* env, jclass cls) {\n");
        out.append("    (void)env; (void)cls;\n");
        out.append("    return umbra_self_test();\n");
        out.append("}\n\n");
        out.append("static jlong JNICALL ").append(tokenSymbol)
                .append("(JNIEnv* env, jclass cls, jint challenge) {\n");
        out.append("    unsigned long long hash;\n");
        out.append("    (void)env; (void)cls;\n");
        out.append("    if (umbra_self_test() != 0) return 0;\n");
        out.append("    hash = umbra_mix_token(challenge, g_expected_hash);\n");
        out.append("    return (jlong)hash;\n");
        out.append("}\n\n");
        out.append("JNIEXPORT int umbra_guard_tick(void) {\n");
        out.append("    long count;\n");
        out.append("    int mask;\n");
        out.append("    if (!g_initialized) return 0;\n");
        out.append("    count = ++g_tick_count;\n");
        out.append("    if ((count & 31) != 0) return 0;\n");
        out.append("    mask = umbra_detect_quick() | umbra_self_test() | umbra_environment_mask();\n");
        out.append("    if (mask != 0) {\n");
        out.append("        g_last_mask = mask;\n");
        out.append("        umbra_notify(mask);\n");
        out.append("        /* corrupt: silently poison the result of every translated method\n");
        out.append("           (the caller returns a zero/NULL default); any other action lets\n");
        out.append("           the Java guard's exception or halt take effect. */\n");
        out.append("        return g_action == 3 ? 1 : 0;\n");
        out.append("    }\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
    }

    private static int classNameKey(long secret) {
        int key = (int) ((secret >>> 8) & 0xFF);
        return key == 0 ? 0x5A : key;
    }

    private static void appendClassNameLookup(StringBuilder out, String functionName,
                                              String internalName, int key) {
        byte[] encoded = new byte[internalName.length()];
        for (int i = 0; i < encoded.length; i++) {
            encoded[i] = (byte) (internalName.charAt(i) ^ key);
        }
        out.append("static int ").append(functionName).append("(JNIEnv* env, jclass* out) {\n");
        out.append("    static const unsigned char enc[] = {");
        for (int i = 0; i < encoded.length; i++) {
            if (i > 0) {
                out.append(',');
            }
            out.append("0x").append(Integer.toHexString(encoded[i] & 0xFF));
        }
        out.append("};\n");
        out.append("    char name[").append(encoded.length + 1).append("];\n");
        out.append("    int i;\n");
        out.append("    for (i = 0; i < ").append(encoded.length)
                .append("; i++) name[i] = (char)(enc[i] ^ 0x")
                .append(Integer.toHexString(key & 0xFF)).append(");\n");
        out.append("    name[").append(encoded.length).append("] = 0;\n");
        out.append("    *out = (*env)->FindClass(env, name);\n");
        out.append("    if (*out == NULL) { (*env)->ExceptionClear(env); return -1; }\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
    }

    private static void appendFunctionTable(StringBuilder out, long secret, String initSymbol,
                                            String checkSymbol, String selfTestSymbol,
                                            String tokenSymbol) {
        out.append("typedef struct { unsigned long long magic; void* fn[4]; } umbra_fn_table_t;\n");
        out.append("static volatile umbra_fn_table_t umbra_fn_table = {\n");
        out.append("    0x").append(java.lang.Long.toHexString(functionTableMagic(secret)))
                .append("ULL,\n");
        out.append("    { (void*)&").append(initSymbol).append(", (void*)&").append(checkSymbol)
                .append(", (void*)&").append(selfTestSymbol).append(", (void*)&")
                .append(tokenSymbol).append(" }\n");
        out.append("};\n\n");
    }

    private static void appendOtpNative(StringBuilder out) {
        out.append("static jlong JNICALL umbra_native_otp(JNIEnv* env, jclass cls, jlong state) {\n");
        out.append("    unsigned long long value = (unsigned long long)state;\n");
        out.append("    (void)env;\n");
        out.append("    (void)cls;\n");
        out.append("    value ^= value << 13;\n");
        out.append("    value ^= value >> 7;\n");
        out.append("    value ^= value << 17;\n");
        out.append("    value ^= g_secret;\n");
        out.append("    if (value == 0ULL) value = 0x2545F4914F6CDD1DULL;\n");
        out.append("    return (jlong)value;\n");
        out.append("}\n\n");
    }

    private static void appendOnLoad(StringBuilder out, String guardClassInternalName, long secret,
                                     GuardFeatures features, String initSymbol, String checkSymbol,
                                     String selfTestSymbol, String tokenSymbol, String otpClass) {
        int key = classNameKey(secret);
        appendClassNameLookup(out, "umbra_find_guard", guardClassInternalName, key);
        out.append("static int umbra_register_natives(JNIEnv* env) {\n");
        out.append("    jclass cls;\n");
        out.append("    JNINativeMethod methods[4];\n");
        out.append("    if (umbra_find_guard(env, &cls) != 0) return -1;\n");
        out.append("    methods[0].name = (char*)\"nativeInit\";\n");
        out.append("    methods[0].signature = (char*)\"").append(NATIVE_INIT_DESCRIPTOR)
                .append("\";\n");
        out.append("    methods[0].fnPtr = (void*)&").append(initSymbol).append(";\n");
        out.append("    methods[1].name = (char*)\"nativeCheck\";\n");
        out.append("    methods[1].signature = (char*)\"()I\";\n");
        out.append("    methods[1].fnPtr = (void*)&").append(checkSymbol).append(";\n");
        out.append("    methods[2].name = (char*)\"nativeSelfTest\";\n");
        out.append("    methods[2].signature = (char*)\"()I\";\n");
        out.append("    methods[2].fnPtr = (void*)&").append(selfTestSymbol).append(";\n");
        out.append("    methods[3].name = (char*)\"nativeToken\";\n");
        out.append("    methods[3].signature = (char*)\"(I)J\";\n");
        out.append("    methods[3].fnPtr = (void*)&").append(tokenSymbol).append(";\n");
        out.append("    if ((*env)->RegisterNatives(env, cls, methods, 4) != 0) {\n");
        out.append("        (*env)->ExceptionClear(env);\n");
        out.append("        return -1;\n");
        out.append("    }\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
        if (features.testHooks && features.testHookClass != null) {
            appendHookRegistration(out, features.testHookClass, key);
        }
        if (otpClass != null) {
            appendClassNameLookup(out, "umbra_find_otp", otpClass, key);
            out.append("static int umbra_register_otp(JNIEnv* env) {\n");
            out.append("    jclass cls;\n");
            out.append("    JNINativeMethod method[1];\n");
            out.append("    if (umbra_find_otp(env, &cls) != 0) return -1;\n");
            out.append("    method[0].name = (char*)\"nativeNext\";\n");
            out.append("    method[0].signature = (char*)\"(J)J\";\n");
            out.append("    method[0].fnPtr = (void*)&umbra_native_otp;\n");
            out.append("    if ((*env)->RegisterNatives(env, cls, method, 1) != 0) {\n");
            out.append("        (*env)->ExceptionClear(env);\n");
            out.append("        return -1;\n");
            out.append("    }\n");
            out.append("    return 0;\n");
            out.append("}\n\n");
        }
        out.append("JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {\n");
        out.append("    JNIEnv* env = NULL;\n");
        out.append("    (void)reserved;\n");
        out.append("    g_vm = vm;\n");
        out.append("    if (umbra_fn_table.fn[0] == NULL || umbra_fn_table.fn[3] == NULL)\n");
        out.append("        return JNI_VERSION_1_6;\n");
        out.append("    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK\n");
        out.append("            || env == NULL) return JNI_VERSION_1_6;\n");
        out.append("    umbra_register_natives(env);\n");
        if (otpClass != null) {
            out.append("    umbra_register_otp(env);\n");
        }
        if (features.testHooks && features.testHookClass != null) {
            out.append("    umbra_register_hooks(env);\n");
        }
        out.append("    return JNI_VERSION_1_6;\n");
        out.append("}\n");
    }

    private static void appendHookRegistration(StringBuilder out, String hookClassInternalName,
                                               int key) {
        appendClassNameLookup(out, "umbra_find_hooks", hookClassInternalName, key);
        String[] names = {"testAllocExec", "testRemoteThread", "testPatchSample", "testAgeTiming",
                "testSampleMismatch", "testSampleCount", "testReadByte", "testQuick", "testDeep",
                "testExecScan", "testRemoteScan", "testPatchCode", "testCodeCrc", "testTamperPage",
                "testPageRotation", "testSealAligned", "testTextGuard", "testTamperText",
                "testGuardProbe", "testTamperProbe", "testCodeSegments"};
        String[] signatures = {"()J", "()I", "()I", "(J)I", "()I", "()I", "(I)I", "()I", "()I",
                "()I", "()I", "()I", "()I", "()I", "()I", "()I", "()I", "()I", "()I", "()I", "()I"};
        out.append("static int umbra_register_hooks(JNIEnv* env) {\n");
        out.append("    jclass cls;\n");
        out.append("    JNINativeMethod methods[").append(names.length).append("];\n");
        out.append("    if (umbra_find_hooks(env, &cls) != 0) return -1;\n");
        for (int i = 0; i < names.length; i++) {
            out.append("    methods[").append(i).append("].name = (char*)\"").append(names[i])
                    .append("\";\n");
            out.append("    methods[").append(i).append("].signature = (char*)\"")
                    .append(signatures[i]).append("\";\n");
            out.append("    methods[").append(i).append("].fnPtr = (void*)&umbra_hook_")
                    .append(names[i]).append(";\n");
        }
        out.append("    if ((*env)->RegisterNatives(env, cls, methods, ")
                .append(names.length).append(") != 0) {\n");
        out.append("        (*env)->ExceptionClear(env);\n");
        out.append("        return -1;\n");
        out.append("    }\n");
        out.append("    return 0;\n");
        out.append("}\n\n");
    }

    private static long magic(long secret, long salt) {
        long hash = 0xcbf29ce484222325L;
        long value = secret ^ salt;
        for (int i = 0; i < 8; i++) {
            hash ^= (value >>> (i * 8)) & 0xFFL;
            hash *= 0x100000001b3L;
        }
        return hash;
    }

    public static long sampleMagic(long secret) {
        return magic(secret, 0x53414D504C454D41L);
    }

    public static long functionTableMagic(long secret) {
        return magic(secret, 0x464E54424C4D4147L);
    }
    private static String hex64(long value) {
        return "0x" + GuardOptions.hex(value, 16);
    }

    private static String cString(String value) {
        StringBuilder out = new StringBuilder(value.length() + 8);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
