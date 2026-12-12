#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define UMP_KEY_SIZE 32
#define UMP_TRAILER 40

static const unsigned char g_key[UMP_KEY_SIZE] = {
    0x91,0x3a,0x5c,0x27,0x88,0x11,0xde,0x42,0x6f,0x03,0xa7,0x55,0x19,0xc4,0x7e,0x21,
    0x0b,0xf3,0x64,0x98,0x2d,0x5a,0xb1,0x47,0xce,0x30,0x76,0x0f,0x9d,0x82,0x6b,0xe5
};

static uint32_t rotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

static void chacha(const unsigned char *nonce, uint32_t counter, unsigned char *out) {
    uint32_t s[16], x[16];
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

static void decrypt(unsigned char *data, uint32_t size, const unsigned char *nonce) {
    unsigned char stream[64];
    uint32_t counter = 0;
    uint32_t offset = 0;
    while (offset < size) {
        int i;
        chacha(nonce, counter, stream);
        for (i = 0; i < 64 && offset < size; i++, offset++) data[offset] ^= stream[i];
        counter++;
    }
}

static int read_file(const char *path, unsigned char **data, uint32_t *size) {
    FILE *file = fopen(path, "rb");
    long length;
    if (file == NULL) return 0;
    fseek(file, 0, SEEK_END);
    length = ftell(file);
    rewind(file);
    if (length <= 0) { fclose(file); return 0; }
    *data = (unsigned char *)malloc((size_t)length);
    if (*data == NULL) { fclose(file); return 0; }
    if (fread(*data, 1, (size_t)length, file) != (size_t)length) { fclose(file); free(*data); return 0; }
    fclose(file);
    *size = (uint32_t)length;
    return 1;
}

static int write_file(const char *path, const unsigned char *data, uint32_t size) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) return 0;
    if (fwrite(data, 1, size, file) != size) { fclose(file); return 0; }
    fclose(file);
    return 1;
}

static void temp_path(const char *suffix, char *out, DWORD capacity) {
    char directory[MAX_PATH];
    char name[MAX_PATH];
    GetTempPathA(MAX_PATH, directory);
    GetTempFileNameA(directory, "ump", 0, name);
    snprintf(out, capacity, "%s%s", name, suffix);
    MoveFileA(name, out);
}

static int inject_run(const char *target, const char *dll_path, int argc, char **argv) {
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    char command[8192];
    char dll_full[MAX_PATH];
    SIZE_T path_size;
    void *remote_path;
    FARPROC load_library;
    HANDLE thread;
    DWORD result = 1;
    int i;
    snprintf(command, sizeof(command), "\"%s\"", target);
    for (i = 1; i < argc; i++) {
        strncat(command, " ", sizeof(command) - strlen(command) - 1);
        strncat(command, argv[i], sizeof(command) - strlen(command) - 1);
    }
    if (!GetFullPathNameA(dll_path, MAX_PATH, dll_full, NULL)) return 1;
    memset(&startup, 0, sizeof(startup));
    startup.cb = sizeof(startup);
    if (!CreateProcessA(NULL, command, NULL, NULL, FALSE, CREATE_SUSPENDED,
            NULL, NULL, &startup, &process)) return 1;
    path_size = strlen(dll_full) + 1;
    remote_path = VirtualAllocEx(process.hProcess, NULL, path_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote_path == NULL || !WriteProcessMemory(process.hProcess, remote_path, dll_full, path_size, NULL)) {
        TerminateProcess(process.hProcess, 1);
        return 1;
    }
    load_library = GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    thread = CreateRemoteThread(process.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)load_library, remote_path, 0, NULL);
    if (thread == NULL) { TerminateProcess(process.hProcess, 1); return 1; }
    WaitForSingleObject(thread, INFINITE);
    GetExitCodeThread(thread, &result);
    CloseHandle(thread);
    if (result == 0) { TerminateProcess(process.hProcess, 1); return 1; }
    ResumeThread(process.hThread);
    WaitForSingleObject(process.hProcess, INFINITE);
    GetExitCodeProcess(process.hProcess, &result);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return (int)result;
}

int main(int argc, char **argv) {
    char self[MAX_PATH];
    unsigned char *file = NULL;
    uint32_t file_size = 0;
    unsigned char *trailer;
    uint64_t image_offset, dll_offset;
    uint32_t image_size, dll_size;
    unsigned char nonce[12];
    unsigned char *image;
    unsigned char *dll;
    char image_path[MAX_PATH];
    char dll_path[MAX_PATH];
    int result;
    if (!GetModuleFileNameA(NULL, self, MAX_PATH)) return 2;
    if (!read_file(self, &file, &file_size) || file_size < UMP_TRAILER) return 2;
    trailer = file + file_size - UMP_TRAILER;
    memcpy(&image_offset, trailer, 8);
    memcpy(&image_size, trailer + 8, 4);
    memcpy(&dll_offset, trailer + 12, 8);
    memcpy(&dll_size, trailer + 20, 4);
    memcpy(nonce, trailer + 24, 12);
    if (memcmp(trailer + 36, "UMPP", 4) != 0) return 2;
    if (image_offset + image_size > file_size || dll_offset + dll_size > file_size) return 2;
    image = (unsigned char *)malloc(image_size);
    dll = (unsigned char *)malloc(dll_size);
    if (image == NULL || dll == NULL) return 2;
    memcpy(image, file + image_offset, image_size);
    memcpy(dll, file + dll_offset, dll_size);
    decrypt(image, image_size, nonce);
    nonce[0] ^= 0xFFu;
    decrypt(dll, dll_size, nonce);
    temp_path(".exe", image_path, sizeof(image_path));
    temp_path(".dll", dll_path, sizeof(dll_path));
    if (!write_file(image_path, image, image_size) || !write_file(dll_path, dll, dll_size)) return 3;
    result = inject_run(image_path, dll_path, argc, argv);
    DeleteFileA(image_path);
    DeleteFileA(dll_path);
    free(image);
    free(dll);
    free(file);
    return result;
}
