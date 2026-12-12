#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <string.h>

#define UMP_PAGE 4096u
#define UMP_MAX_PAGES 65536
#define UMP_KEY_SIZE 32

typedef struct {
    unsigned char *address;
    DWORD old_protect;
    int active;
    uint32_t index;
} UmpPage;

static UmpPage g_pages[UMP_MAX_PAGES];
static int g_page_count;
static CRITICAL_SECTION g_lock;
static HANDLE g_worker;
static volatile LONG g_running = 1;
static const unsigned char g_key[UMP_KEY_SIZE] = {
    0x91,0x3a,0x5c,0x27,0x88,0x11,0xde,0x42,0x6f,0x03,0xa7,0x55,0x19,0xc4,0x7e,0x21,
    0x0b,0xf3,0x64,0x98,0x2d,0x5a,0xb1,0x47,0xce,0x30,0x76,0x0f,0x9d,0x82,0x6b,0xe5
};

static uint32_t rotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

static void chacha_block(const unsigned char *nonce, uint32_t counter, unsigned char *out) {
    uint32_t s[16];
    uint32_t x[16];
    int i;
    s[0] = 0x61707865u; s[1] = 0x3320646eu; s[2] = 0x79622d32u; s[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) {
        s[4 + i] = (uint32_t)g_key[i * 4] | ((uint32_t)g_key[i * 4 + 1] << 8)
                | ((uint32_t)g_key[i * 4 + 2] << 16) | ((uint32_t)g_key[i * 4 + 3] << 24);
    }
    s[12] = counter;
    for (i = 0; i < 3; i++) {
        s[13 + i] = (uint32_t)nonce[i * 4] | ((uint32_t)nonce[i * 4 + 1] << 8)
                | ((uint32_t)nonce[i * 4 + 2] << 16) | ((uint32_t)nonce[i * 4 + 3] << 24);
    }
    for (i = 0; i < 16; i++) x[i] = s[i];
    for (i = 0; i < 10; i++) {
        x[0] += x[4]; x[12] ^= x[0]; x[12] = rotl(x[12], 16);
        x[8] += x[12]; x[4] ^= x[8]; x[4] = rotl(x[4], 12);
        x[0] += x[4]; x[12] ^= x[0]; x[12] = rotl(x[12], 8);
        x[8] += x[12]; x[4] ^= x[8]; x[4] = rotl(x[4], 7);
        x[1] += x[5]; x[13] ^= x[1]; x[13] = rotl(x[13], 16);
        x[9] += x[13]; x[5] ^= x[9]; x[5] = rotl(x[5], 12);
        x[1] += x[5]; x[13] ^= x[1]; x[13] = rotl(x[13], 8);
        x[9] += x[13]; x[5] ^= x[9]; x[5] = rotl(x[5], 7);
        x[2] += x[6]; x[14] ^= x[2]; x[14] = rotl(x[14], 16);
        x[10] += x[14]; x[6] ^= x[10]; x[6] = rotl(x[6], 12);
        x[2] += x[6]; x[14] ^= x[2]; x[14] = rotl(x[14], 8);
        x[10] += x[14]; x[6] ^= x[10]; x[6] = rotl(x[6], 7);
        x[3] += x[7]; x[15] ^= x[3]; x[15] = rotl(x[15], 16);
        x[11] += x[15]; x[7] ^= x[11]; x[7] = rotl(x[7], 12);
        x[3] += x[7]; x[15] ^= x[3]; x[15] = rotl(x[15], 8);
        x[11] += x[15]; x[7] ^= x[11]; x[7] = rotl(x[7], 7);
        x[0] += x[5]; x[15] ^= x[0]; x[15] = rotl(x[15], 16);
        x[10] += x[15]; x[5] ^= x[10]; x[5] = rotl(x[5], 12);
        x[0] += x[5]; x[15] ^= x[0]; x[15] = rotl(x[15], 8);
        x[10] += x[15]; x[5] ^= x[10]; x[5] = rotl(x[5], 7);
        x[1] += x[6]; x[12] ^= x[1]; x[12] = rotl(x[12], 16);
        x[11] += x[12]; x[6] ^= x[11]; x[6] = rotl(x[6], 12);
        x[1] += x[6]; x[12] ^= x[1]; x[12] = rotl(x[12], 8);
        x[11] += x[12]; x[6] ^= x[11]; x[6] = rotl(x[6], 7);
        x[2] += x[7]; x[13] ^= x[2]; x[13] = rotl(x[13], 16);
        x[8] += x[13]; x[7] ^= x[8]; x[7] = rotl(x[7], 12);
        x[2] += x[7]; x[13] ^= x[2]; x[13] = rotl(x[13], 8);
        x[8] += x[13]; x[7] ^= x[8]; x[7] = rotl(x[7], 7);
        x[3] += x[4]; x[14] ^= x[3]; x[14] = rotl(x[14], 16);
        x[9] += x[14]; x[4] ^= x[9]; x[4] = rotl(x[4], 12);
        x[3] += x[4]; x[14] ^= x[3]; x[14] = rotl(x[14], 8);
        x[9] += x[14]; x[4] ^= x[9]; x[4] = rotl(x[4], 7);
    }
    for (i = 0; i < 16; i++) {
        uint32_t v = x[i] + s[i];
        out[i * 4] = (unsigned char)(v & 255u);
        out[i * 4 + 1] = (unsigned char)((v >> 8) & 255u);
        out[i * 4 + 2] = (unsigned char)((v >> 16) & 255u);
        out[i * 4 + 3] = (unsigned char)((v >> 24) & 255u);
    }
}

static void page_crypt(unsigned char *page, uint32_t index, int encrypt) {
    unsigned char nonce[12];
    unsigned char stream[64];
    uint32_t offset = 0;
    uint32_t counter = 0;
    nonce[0] = (unsigned char)(index & 255u);
    nonce[1] = (unsigned char)((index >> 8) & 255u);
    nonce[2] = (unsigned char)((index >> 16) & 255u);
    nonce[3] = (unsigned char)((index >> 24) & 255u);
    memset(nonce + 4, 0, 8);
    while (offset < UMP_PAGE) {
        int i;
        chacha_block(nonce, counter, stream);
        for (i = 0; i < 64 && offset < UMP_PAGE; i++, offset++) page[offset] ^= stream[i];
        counter++;
    }
    (void)encrypt;
}

static UmpPage *find_page(void *address) {
    unsigned char *value = (unsigned char *)address;
    int index;
    for (index = 0; index < g_page_count; index++) {
        unsigned char *page = g_pages[index].address;
        if (value >= page && value < page + UMP_PAGE) return &g_pages[index];
    }
    return NULL;
}

static int page_in_use(UmpPage *page) {
    HANDLE snapshot;
    THREADENTRY32 entry;
    DWORD self = GetCurrentThreadId();
    int used = 0;
    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 1;
    memset(&entry, 0, sizeof(entry));
    entry.dwSize = sizeof(entry);
    if (Thread32First(snapshot, &entry)) {
        do {
            HANDLE thread;
            CONTEXT context;
            DWORD previous;
            if (entry.th32ThreadID == self) continue;
            thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                    FALSE, entry.th32ThreadID);
            if (thread == NULL) continue;
            previous = SuspendThread(thread);
            if (previous == (DWORD)-1) { CloseHandle(thread); continue; }
            memset(&context, 0, sizeof(context));
            context.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(thread, &context)) {
                unsigned char *rip = (unsigned char *)(uintptr_t)context.Rip;
                if (rip >= page->address && rip < page->address + UMP_PAGE) used = 1;
            }
            ResumeThread(thread);
            CloseHandle(thread);
            if (used) break;
        } while (Thread32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return used;
}

static LONG CALLBACK page_exception(EXCEPTION_POINTERS *info) {
    DWORD code = info->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_GUARD_PAGE) {
        void *address = (void *)info->ExceptionRecord->ExceptionInformation[1];
        UmpPage *page = find_page(address);
        if (page != NULL) {
            DWORD ignored;
            EnterCriticalSection(&g_lock);
            if (!page->active) {
                VirtualProtect(page->address, UMP_PAGE, PAGE_EXECUTE_READWRITE, &ignored);
                page_crypt(page->address, page->index, 0);
                FlushInstructionCache(GetCurrentProcess(), page->address, UMP_PAGE);
                page->active = 1;
            }
            LeaveCriticalSection(&g_lock);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    } else if (code == EXCEPTION_SINGLE_STEP) {
        info->ContextRecord->EFlags &= ~0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI page_worker(LPVOID parameter) {
    (void)parameter;
    while (g_running) {
        int index;
        Sleep(100);
        EnterCriticalSection(&g_lock);
        for (index = 0; index < g_page_count; index++) {
            if (g_pages[index].active && !page_in_use(&g_pages[index])) {
                DWORD ignored;
                page_crypt(g_pages[index].address, g_pages[index].index, 1);
                VirtualProtect(g_pages[index].address, UMP_PAGE,
                        PAGE_EXECUTE_READ | PAGE_GUARD, &ignored);
                FlushInstructionCache(GetCurrentProcess(), g_pages[index].address, UMP_PAGE);
                g_pages[index].active = 0;
            }
        }
        LeaveCriticalSection(&g_lock);
    }
    return 0;
}

static void protect_host(void) {
    HMODULE host = GetModuleHandleA(NULL);
    unsigned char *base = (unsigned char *)host;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS64 *nt;
    IMAGE_SECTION_HEADER *section;
    int count;
    int i;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    nt = (IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    section = IMAGE_FIRST_SECTION(nt);
    count = nt->FileHeader.NumberOfSections;
    InitializeCriticalSection(&g_lock);
    AddVectoredExceptionHandler(1, page_exception);
    for (i = 0; i < count && g_page_count < UMP_MAX_PAGES; i++) {
        unsigned char *start;
        unsigned char *end;
        unsigned char *cursor;
        if ((section[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
        if ((section[i].Characteristics & IMAGE_SCN_CNT_CODE) == 0) continue;
        start = base + section[i].VirtualAddress;
        end = start + (section[i].Misc.VirtualSize == 0 ? section[i].SizeOfRawData : section[i].Misc.VirtualSize);
        cursor = (unsigned char *)((uintptr_t)start & ~(uintptr_t)(UMP_PAGE - 1));
        while (cursor < end && g_page_count < UMP_MAX_PAGES) {
            UmpPage *page = &g_pages[g_page_count];
            DWORD old;
            page->address = cursor;
            page->index = (uint32_t)g_page_count;
            page->active = 0;
            if (VirtualProtect(cursor, UMP_PAGE, PAGE_EXECUTE_READWRITE, &old)) {
                page_crypt(cursor, page->index, 1);
                VirtualProtect(cursor, UMP_PAGE, PAGE_EXECUTE_READ | PAGE_GUARD, &old);
                page->old_protect = old;
                g_page_count++;
            }
            cursor += UMP_PAGE;
        }
    }
    g_worker = CreateThread(NULL, 0, page_worker, NULL, 0, NULL);
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)instance;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(instance);
        protect_host();
    }
    return TRUE;
}
