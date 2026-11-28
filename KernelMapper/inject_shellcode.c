// ============================================================================
// MemoryDriver V2 - Manual Map Shellcode (位置无关, 运行在目标进程内)
//
// 移植自 V1 Injector.hpp 的 Shellcode 函数。编译为独立 .obj，提取 .text
// 段机器码，由驱动写入目标进程分配的内存后 CreateRemoteThread 执行。
// Shellcode 与具体 payload 无关 —— 任何 PE 都由它完成映射。
//
// 本函数在目标进程内运行，负责:
//   1. PE 重定位 (修复 ImageBase 差值)
//   2. 导入表解析 (通过参数传入的 LoadLibraryA + GetProcAddress)
//   3. TLS 回调
//   4. SEH 异常表注册 (RtlAddFunctionTable)
//   5. 调用 DllMain (启动 overlay 线程)
//
// 位置无关保证:
//   - 无全局变量
//   - 无直接调用其他函数 (全部经 MANUAL_MAPPING_DATA 间接调用)
//   - 无字符串常量
//   - 编译: /O2 /GS- /Zl (不链 CRT)
// ============================================================================

typedef unsigned long ULONG;
typedef unsigned long long ULONG64;
typedef unsigned short USHORT;
typedef unsigned char UCHAR;
typedef void* PVOID;
typedef void* HINSTANCE;
typedef void* HMODULE;
typedef long LONG;
typedef unsigned int UINT;
typedef long long LONG64;
typedef unsigned long long ULONG_PTR;
typedef unsigned long long UINT_PTR;
typedef int BOOL;
typedef void* FARPROC;
typedef void* LPVOID;
typedef void* HANDLE;

#define TRUE  1
#define FALSE 0
#define DLL_PROCESS_ATTACH 1

// PE 结构 (本地定义, 无 ntimage.h)
#pragma pack(push, 4)
typedef struct _IMAGE_DOS_HEADER {
    USHORT e_magic;
    USHORT e_cblp;
    USHORT e_cp;
    USHORT e_crlc;
    USHORT e_cparhdr;
    USHORT e_minalloc;
    USHORT e_maxalloc;
    USHORT e_ss;
    USHORT e_sp;
    USHORT e_csum;
    USHORT e_ip;
    USHORT e_cs;
    USHORT e_lfarlc;
    USHORT e_ovno;
    USHORT e_res[4];
    USHORT e_oemid;
    USHORT e_oeminfo;
    USHORT e_res2[10];
    LONG e_lfanew;
} IMAGE_DOS_HEADER;

typedef struct _IMAGE_FILE_HEADER {
    USHORT Machine;
    USHORT NumberOfSections;
    ULONG TimeDateStamp;
    ULONG PointerToSymbolTable;
    ULONG NumberOfSymbols;
    USHORT SizeOfOptionalHeader;
    USHORT Characteristics;
} IMAGE_FILE_HEADER;

typedef struct _IMAGE_DATA_DIRECTORY {
    ULONG VirtualAddress;
    ULONG Size;
} IMAGE_DATA_DIRECTORY;

typedef struct _IMAGE_OPTIONAL_HEADER64 {
    USHORT Magic;
    UCHAR MajorLinkerVersion;
    UCHAR MinorLinkerVersion;
    ULONG SizeOfCode;
    ULONG SizeOfInitializedData;
    ULONG SizeOfUninitializedData;
    ULONG AddressOfEntryPoint;
    ULONG BaseOfCode;
    ULONG64 ImageBase;
    ULONG SectionAlignment;
    ULONG FileAlignment;
    USHORT MajorOperatingSystemVersion;
    USHORT MinorOperatingSystemVersion;
    USHORT MajorImageVersion;
    USHORT MinorImageVersion;
    USHORT MajorSubsystemVersion;
    USHORT MinorSubsystemVersion;
    ULONG Win32VersionValue;
    ULONG SizeOfImage;
    ULONG SizeOfHeaders;
    ULONG CheckSum;
    USHORT Subsystem;
    USHORT DllCharacteristics;
    ULONG64 SizeOfStackReserve;
    ULONG64 SizeOfStackCommit;
    ULONG64 SizeOfHeapReserve;
    ULONG64 SizeOfHeapCommit;
    ULONG LoaderFlags;
    ULONG NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER64;

typedef struct _IMAGE_NT_HEADERS64 {
    ULONG Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64;

typedef struct _IMAGE_SECTION_HEADER {
    UCHAR Name[8];
    ULONG VirtualSize;
    ULONG VirtualAddress;
    ULONG SizeOfRawData;
    ULONG PointerToRawData;
    ULONG PointerToRelocations;
    ULONG PointerToLinenumbers;
    USHORT NumberOfRelocations;
    USHORT NumberOfLinenumbers;
    ULONG Characteristics;
} IMAGE_SECTION_HEADER;

typedef struct _IMAGE_BASE_RELOCATION {
    ULONG VirtualAddress;
    ULONG SizeOfBlock;
} IMAGE_BASE_RELOCATION;

typedef struct _IMAGE_IMPORT_DESCRIPTOR {
    ULONG OriginalFirstThunk;
    ULONG TimeDateStamp;
    ULONG ForwarderChain;
    ULONG Name;
    ULONG FirstThunk;
} IMAGE_IMPORT_DESCRIPTOR;

typedef struct _IMAGE_IMPORT_BY_NAME {
    USHORT Hint;
    UCHAR Name[1];
} IMAGE_IMPORT_BY_NAME;

typedef struct _IMAGE_TLS_DIRECTORY64 {
    ULONG64 StartAddressOfRawData;
    ULONG64 EndAddressOfRawData;
    ULONG64 AddressOfIndex;
    ULONG64 AddressOfCallBacks;
    ULONG SizeOfZeroFill;
    ULONG Characteristics;
} IMAGE_TLS_DIRECTORY64, *PIMAGE_TLS_DIRECTORY64;

typedef void (*PIMAGE_TLS_CALLBACK)(PVOID, ULONG, PVOID);

typedef struct _IMAGE_RUNTIME_FUNCTION_ENTRY {
    ULONG BeginAddress;
    ULONG EndAddress;
    ULONG UnwindData;
} IMAGE_RUNTIME_FUNCTION_ENTRY, *PRUNTIME_FUNCTION_ENTRY;
#pragma pack(pop)

// 目录索引
#define IMAGE_DIRECTORY_ENTRY_EXPORT      0
#define IMAGE_DIRECTORY_ENTRY_IMPORT      1
#define IMAGE_DIRECTORY_ENTRY_TLS         9
#define IMAGE_DIRECTORY_ENTRY_BASERELOC   5
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION   3

#define IMAGE_SNAP_BY_ORDINAL(Ordinal) (((ULONG_PTR)(Ordinal) & 0x80000000ULL) != 0)
#define IMAGE_REL_BASED_DIR64 10
#define IMAGE_SCN_MEM_EXECUTE 0x20000000
#define IMAGE_SCN_MEM_WRITE   0x80000000

// ---- MANUAL_MAPPING_DATA: 与内核侧共享定义 (inject_map_data.h) ----
#include "inject_map_data.h"

typedef HINSTANCE (*f_LoadLibraryA)(const char*);
typedef FARPROC (*f_GetProcAddress)(HMODULE, const char*);
typedef BOOL (*f_DLL_ENTRY_POINT)(void*, ULONG, void*);
typedef BOOL (*f_RtlAddFunctionTable)(PRUNTIME_FUNCTION_ENTRY, ULONG, ULONG64);

// ---- Shellcode 主体 (移植自 V1, 位置无关) ----

void Shellcode(MANUAL_MAPPING_DATA* pData)
{
    if (!pData) {
        pData->hMod = (void*)(ULONG_PTR)0x404040;
        return;
    }

    UCHAR* pBase = pData->pbase;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)pBase;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(pBase + dos->e_lfanew);
    IMAGE_OPTIONAL_HEADER64* opt = &nt->OptionalHeader;

    f_LoadLibraryA _LoadLibraryA = (f_LoadLibraryA)pData->pLoadLibraryA;
    f_GetProcAddress _GetProcAddress = (f_GetProcAddress)pData->pGetProcAddress;
    f_RtlAddFunctionTable _RtlAddFunctionTable = (f_RtlAddFunctionTable)pData->pRtlAddFunctionTable;
    f_DLL_ENTRY_POINT _DllMain = (f_DLL_ENTRY_POINT)(pBase + opt->AddressOfEntryPoint);

    // ---- 1. 重定位 ----
    LONG64 LocationDelta = (LONG64)(pBase - opt->ImageBase);
    if (LocationDelta) {
        if (opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
            IMAGE_BASE_RELOCATION* pRelocData =
                (IMAGE_BASE_RELOCATION*)(pBase + opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
            IMAGE_BASE_RELOCATION* pRelocEnd =
                (IMAGE_BASE_RELOCATION*)((ULONG64)pRelocData + opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);

            while ((ULONG64)pRelocData < (ULONG64)pRelocEnd && pRelocData->SizeOfBlock) {
                UINT AmountOfEntries = (pRelocData->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(USHORT);
                USHORT* pRelativeInfo = (USHORT*)((ULONG64)pRelocData + sizeof(IMAGE_BASE_RELOCATION));

                for (UINT i = 0; i != AmountOfEntries; ++i, ++pRelativeInfo) {
                    if ((*pRelativeInfo >> 0x0C) == IMAGE_REL_BASED_DIR64) {
                        UINT_PTR* pPatch = (UINT_PTR*)
                            (pBase + pRelocData->VirtualAddress + (*pRelativeInfo & 0xFFF));
                        *pPatch += (UINT_PTR)LocationDelta;
                    }
                }
                pRelocData = (IMAGE_BASE_RELOCATION*)((ULONG64)pRelocData + pRelocData->SizeOfBlock);
            }
        }
    }

    // ---- 2. 导入表解析 ----
    if (opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {
        IMAGE_IMPORT_DESCRIPTOR* pImportDescr = (IMAGE_IMPORT_DESCRIPTOR*)
            (pBase + opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);

        while (pImportDescr->Name) {
            char* szMod = (char*)(pBase + pImportDescr->Name);
            HINSTANCE hDll = _LoadLibraryA(szMod);

            ULONG_PTR* pThunkRef = (ULONG_PTR*)(pBase + pImportDescr->OriginalFirstThunk);
            ULONG_PTR* pFuncRef = (ULONG_PTR*)(pBase + pImportDescr->FirstThunk);

            if (!pThunkRef)
                pThunkRef = pFuncRef;

            for (; *pThunkRef; ++pThunkRef, ++pFuncRef) {
                if (IMAGE_SNAP_BY_ORDINAL(*pThunkRef)) {
                    *pFuncRef = (ULONG_PTR)_GetProcAddress((HMODULE)hDll, (const char*)(*pThunkRef & 0xFFFF));
                } else {
                    IMAGE_IMPORT_BY_NAME* pImport = (IMAGE_IMPORT_BY_NAME*)(pBase + (*pThunkRef));
                    *pFuncRef = (ULONG_PTR)_GetProcAddress((HMODULE)hDll, (const char*)pImport->Name);
                }
            }
            ++pImportDescr;
        }
    }

    // ---- 3. TLS 回调 ----
    if (opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size) {
        PIMAGE_TLS_DIRECTORY64 pTLS = (PIMAGE_TLS_DIRECTORY64)
            (pBase + opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
        PIMAGE_TLS_CALLBACK* pCallback = (PIMAGE_TLS_CALLBACK*)(ULONG_PTR)pTLS->AddressOfCallBacks;
        for (; pCallback && *pCallback; ++pCallback)
            (*pCallback)(pBase, DLL_PROCESS_ATTACH, 0);
    }

    // ---- 4. SEH 异常表 ----
    BOOL ExceptionSupportFailed = FALSE;
    if (pData->SEHSupport) {
        IMAGE_DATA_DIRECTORY excep = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (excep.Size) {
            if (!_RtlAddFunctionTable(
                (PRUNTIME_FUNCTION_ENTRY)(pBase + excep.VirtualAddress),
                excep.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY),
                (ULONG64)pBase)) {
                ExceptionSupportFailed = TRUE;
            }
        }
    }

    // ---- 5. 调用 DllMain ----
    _DllMain(pBase, pData->fdwReasonParam, pData->reservedParam);

    if (ExceptionSupportFailed)
        pData->hMod = (void*)(ULONG_PTR)0x505050;
    else
        pData->hMod = (void*)pBase;
}

// Shellcode 大小标记 (编译器保留字节, 不被优化掉)
// 与 Shellcode 必须相邻: 内核取 [Shellcode, ShellcodeEnd) 区间机器码写入目标进程
void ShellcodeEnd(void) { return; }
