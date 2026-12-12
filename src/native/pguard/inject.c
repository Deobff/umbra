#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    char command[4096];
    SIZE_T path_size;
    void *remote_path;
    HMODULE kernel;
    FARPROC load_library;
    HANDLE thread;
    DWORD result;
    if (argc != 3) {
        fprintf(stderr, "usage: inject <target.exe> <pguard.dll>\n");
        return 2;
    }
    snprintf(command, sizeof(command), "\"%s\"", argv[1]);
    memset(&startup, 0, sizeof(startup));
    startup.cb = sizeof(startup);
    if (!CreateProcessA(NULL, command, NULL, NULL, FALSE, CREATE_SUSPENDED,
            NULL, NULL, &startup, &process)) {
        fprintf(stderr, "CreateProcess failed: %lu\n", GetLastError());
        return 3;
    }
    path_size = strlen(argv[2]) + 1;
    remote_path = VirtualAllocEx(process.hProcess, NULL, path_size, MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE);
    if (remote_path == NULL || !WriteProcessMemory(process.hProcess, remote_path,
            argv[2], path_size, NULL)) {
        fprintf(stderr, "remote path failed: %lu\n", GetLastError());
        TerminateProcess(process.hProcess, 4);
        return 4;
    }
    kernel = GetModuleHandleA("kernel32.dll");
    load_library = GetProcAddress(kernel, "LoadLibraryA");
    thread = CreateRemoteThread(process.hProcess, NULL, 0,
            (LPTHREAD_START_ROUTINE)load_library, remote_path, 0, NULL);
    if (thread == NULL) {
        fprintf(stderr, "remote thread failed: %lu\n", GetLastError());
        TerminateProcess(process.hProcess, 5);
        return 5;
    }
    WaitForSingleObject(thread, INFINITE);
    GetExitCodeThread(thread, &result);
    CloseHandle(thread);
    if (result == 0) {
        fprintf(stderr, "LoadLibrary failed in target\n");
        TerminateProcess(process.hProcess, 6);
        return 6;
    }
    ResumeThread(process.hThread);
    WaitForSingleObject(process.hProcess, INFINITE);
    GetExitCodeProcess(process.hProcess, &result);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return (int)result;
}
