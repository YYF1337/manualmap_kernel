// ============================================================================
// TestDLL - 手动映射验证目标
// DllMain 写 %TEMP%\mmap_test.txt，不阻塞注入流程。
// ============================================================================

#include <windows.h>

static void WriteMarker(void)
{
    char path[MAX_PATH] = { 0 };
    DWORD length = GetTempPathA(MAX_PATH, path);
    HANDLE hFile = INVALID_HANDLE_VALUE;
    DWORD written = 0;

    if (length == 0 || length + 16 >= MAX_PATH)
    {
        return;
    }

    lstrcatA(path, "mmap_test.txt");

    hFile = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        return;
    }

    WriteFile(hFile, "mapped\r\n", 8, &written, NULL);
    CloseHandle(hFile);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    UNREFERENCED_PARAMETER(lpReserved);

    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
        WriteMarker();
        DisableThreadLibraryCalls(hModule);
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }

    return TRUE;
}
