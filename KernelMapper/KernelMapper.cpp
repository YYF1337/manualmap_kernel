// ============================================================================
// KernelMapper - 客户端
// 读取 DLL 文件、解析目标 PID，经 IOCTL 提交给驱动，映射由内核完成。
// ============================================================================

#include <windows.h>
#include <winioctl.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>

#include "KernelMapper.h"

static BYTE* ReadFileBuffer(const char* path, DWORD* outSize)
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
    *outSize = (DWORD)size.QuadPart;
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

static DWORD ResolvePid(const char* text)
{
    return isdigit((unsigned char)text[0]) ? (DWORD)strtoul(text, NULL, 10) : FindProcessId(text);
}

int main(int argc, char** argv)
{
    HANDLE device = INVALID_HANDLE_VALUE;
    DWORD bytesReturned = 0;

    device = CreateFileA("\\\\.\\KmMapDrv", GENERIC_READ | GENERIC_WRITE, 0, NULL,
                         OPEN_EXISTING, 0, NULL);
    if (device == INVALID_HANDLE_VALUE)
    {
        printf("[!] CreateFileA device failed: %lu\n", GetLastError());
        return 1;
    }

    if (argc >= 4 && _stricmp(argv[1], "--unmap") == 0)
    {
        KM_UNMAP_REQUEST request = { 0 };

        request.pid = ResolvePid(argv[2]);
        if (request.pid == 0)
        {
            printf("[!] process not found: %s\n", argv[2]);
            CloseHandle(device);
            return 1;
        }

        request.base = _strtoui64(argv[3], NULL, 16);

        if (DeviceIoControl(device, IOCTL_KM_UNMAP, &request, sizeof(request), NULL, 0, &bytesReturned, NULL))
        {
            printf("[+] released 0x%llX\n", request.base);
        }
        else
        {
            printf("[-] release failed: %lu\n", GetLastError());
        }

        CloseHandle(device);
        return 0;
    }

    if (argc < 3)
    {
        printf("usage: %s <dll> <pid|name>\n", argv[0]);
        printf("       %s --unmap <pid|name> <base-hex>\n", argv[0]);
        CloseHandle(device);
        return 1;
    }

    {
        DWORD fileSize = 0;
        BYTE* fileBuffer = NULL;
        BYTE* input = NULL;
        DWORD inputSize = 0;
        KM_MAP_REQUEST* request = NULL;
        KM_MAP_RESPONSE response = { 0 };
        BOOL ok = FALSE;
        DWORD pid = ResolvePid(argv[2]);

        if (pid == 0)
        {
            printf("[!] process not found: %s\n", argv[2]);
            CloseHandle(device);
            return 1;
        }

        fileBuffer = ReadFileBuffer(argv[1], &fileSize);
        if (!fileBuffer)
        {
            CloseHandle(device);
            return 1;
        }

        inputSize = (DWORD)(sizeof(KM_MAP_REQUEST) + fileSize);
        input = (BYTE*)malloc(inputSize);
        if (!input)
        {
            free(fileBuffer);
            CloseHandle(device);
            return 1;
        }

        request = (KM_MAP_REQUEST*)input;
        request->pid = pid;
        request->dllSize = fileSize;
        memcpy(input + sizeof(KM_MAP_REQUEST), fileBuffer, fileSize);

        printf("[*] pid=%lu size=%lu\n", pid, fileSize);

        ok = DeviceIoControl(device, IOCTL_KM_MAP, input, inputSize,
                             &response, sizeof(response), &bytesReturned, NULL);

        if (!ok)
        {
            printf("[-] DeviceIoControl failed: %lu\n", GetLastError());
        }
        else if (response.status == 0)
        {
            printf("[+] mapped base=0x%llX\n", response.base);
        }
        else
        {
            printf("[-] status=0x%08X\n", (unsigned)response.status);
        }

        free(input);
        free(fileBuffer);
        CloseHandle(device);

        return (ok && response.status == 0) ? 0 : 1;
    }
}
