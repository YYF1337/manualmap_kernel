// ============================================================================
// Injector - 用户态手动映射（控制台入口）
// ManualMapDll 见 Injector.hpp，与示例项目 Injector/Injector.hpp 一致。
// ============================================================================

#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>

#include "Injector.hpp"

static BYTE* ReadFileBuffer(const char* path, SIZE_T* outSize)
{
    HANDLE hFile = INVALID_HANDLE_VALUE;
    LARGE_INTEGER size = { 0 };
    BYTE* buffer = NULL;

    hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        printf("[!] CreateFileA failed: %lu\n", GetLastError());
        return NULL;
    }

    if (!GetFileSizeEx(hFile, &size) || size.QuadPart <= 0 || size.QuadPart > 0x4000000)
    {
        printf("[!] invalid file size\n");
        CloseHandle(hFile);
        return NULL;
    }

    buffer = (BYTE*)malloc((size_t)size.QuadPart);
    if (!buffer)
    {
        CloseHandle(hFile);
        return NULL;
    }

    if (!ReadFile(hFile, buffer, (DWORD)size.QuadPart, NULL, NULL))
    {
        printf("[!] ReadFile failed: %lu\n", GetLastError());
        free(buffer);
        CloseHandle(hFile);
        return NULL;
    }

    CloseHandle(hFile);
    *outSize = (SIZE_T)size.QuadPart;
    return buffer;
}

static DWORD FindProcessId(const char* name)
{
    HANDLE snapshot = INVALID_HANDLE_VALUE;
    PROCESSENTRY32 entry = { 0 };
    DWORD pid = 0;

    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
    {
        return 0;
    }

    entry.dwSize = sizeof(entry);
    if (Process32First(snapshot, &entry))
    {
        do
        {
            if (_stricmp(entry.szExeFile, name) == 0)
            {
                pid = entry.th32ProcessID;
                break;
            }
        } while (Process32Next(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return pid;
}

int main(int argc, char** argv)
{
    HANDLE hProcess = NULL;
    BYTE* fileBuffer = NULL;
    SIZE_T fileSize = 0;
    DWORD pid = 0;
    int result = 1;

    if (argc < 3)
    {
        printf("usage: %s <dll> <pid|name>\n", argv[0]);
        return 1;
    }

    pid = isdigit((unsigned char)argv[2][0])
        ? (DWORD)strtoul(argv[2], NULL, 10)
        : FindProcessId(argv[2]);

    if (pid == 0)
    {
        printf("[!] process not found: %s\n", argv[2]);
        return 1;
    }

    fileBuffer = ReadFileBuffer(argv[1], &fileSize);
    if (!fileBuffer)
    {
        return 1;
    }

    hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hProcess)
    {
        printf("[!] OpenProcess failed: %lu\n", GetLastError());
        free(fileBuffer);
        return 1;
    }

    printf("[*] pid=%lu size=%zu\n", pid, fileSize);

    if (ManualMapDll(hProcess, fileBuffer, fileSize))
    {
        printf("[+] mapped\n");
        result = 0;
    }
    else
    {
        printf("[-] failed\n");
    }

    free(fileBuffer);
    CloseHandle(hProcess);
    return result;
}
