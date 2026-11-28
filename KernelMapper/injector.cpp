// ============================================================================
// injector.cpp - 内核态手动映射
// ============================================================================

#include <ntifs.h>
#include <ntstrsafe.h>
#include <ntimage.h>
#include "injector.h"
#include "memory.h"
#include "inject_map_data.h"

// ============================================================================
// ManualMapDll 实现
//
// 公开接口仅 injector.h 的 ManualMapDll 一个函数, 其余全部 internal static。
//
// 依赖的内存原语:
//   mem::AllocateMemory / mem::VirtualFreeEx / mem::VirtualProtectEx
//   mem::Mdv2MemGetAllocSystemView / TranslateGvaToGpa / ReadPhysicalRaw / WritePhysicalRaw
//   mem::Mdv2MemGetModuleBase / mem::Mdv2MemGetDirBase
//
// 本文件与 GUI/Overlay 无关: 任何 PE 都可以映射进任何进程。
// ============================================================================

#include <ntifs.h>
#include <ntstrsafe.h>
#include <ntimage.h>
#include "injector.h"
#include "inject_map_data.h"

namespace mem {

#define MDV2_INJECT_TAG         ((ULONG32)('JNIT'))

// 内核头无 winnt.h 的 DLL 通知常量
#ifndef DLL_PROCESS_ATTACH
#define DLL_PROCESS_ATTACH      1
#endif

// KTHREAD.PreviousMode 偏移 (x64, Win10 19041 起; 26100 待 kd 实测确认)
// 仅在调用方处于用户模式上下文时才写它 (见 SeCreateThreadEx), 系统线程调用不触碰
#define MDV2_KTHREAD_PREVIOUS_MODE  0x232

// SSDT 服务
typedef NTSTATUS(NTAPI* LPFN_NTCREATETHREADEX)(
    OUT PHANDLE ThreadHandle,
    IN ACCESS_MASK DesiredAccess,
    IN PVOID ObjectAttributes,
    IN HANDLE ProcessHandle,
    IN PVOID StartAddress,
    IN PVOID Parameter,
    IN ULONG Flags,
    IN SIZE_T StackZeroBits,
    IN SIZE_T SizeOfStackCommit,
    IN SIZE_T SizeOfStackReserve,
    OUT PVOID AttributeList
    );

// NtCreateUserProcess 原型 (SSDT 直呼, 11 参数) —— explorer 补开用
// ---- 运行时缓存 (惰性解析, 幂等, 无需锁) ----
static ULONG g_NtCreateThreadExIndex = 0;                   // NtCreateThreadEx 系统调用号
static BOOLEAN g_IndexResolved = FALSE;
static ULONGLONG g_NtCreateThreadExAddr = 0;                // SSDT 当前函数地址

// ============================================================================
// 本地 CRT 替代: 统一使用 shared/str_util.h (Mdv2StrAcieq / Mdv2StrWcieq)
// 旧副本 Mdv2InjectStricmp / Mdv2InjectWstrieq 已删除 (代码最简原则)
// ============================================================================

// 文件读取 (NT 路径 → 内核缓冲)
// ============================================================================
// PE 文件映像工具 (内核内存中的"文件映像", RVA→FOA 转换)
// ============================================================================

// ============================================================================
// 远程线程
// ============================================================================

// 进程句柄获取 (与 memory.cpp 同逻辑)
static HANDLE
Mdv2InjectOpenProcess(
    _In_ HANDLE Pid
    )
{
    PEPROCESS process = NULL;
    if (!NT_SUCCESS(mem::Mdv2MemEprocRefByPid((ULONG)(ULONG_PTR)Pid, &process)) || !process) {
        return NULL;
    }

    HANDLE handle = NULL;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    NTSTATUS status = ObOpenObjectByPointer(
        process, OBJ_KERNEL_HANDLE, NULL, PROCESS_ALL_ACCESS,
        *PsProcessType, KernelMode, &handle);
    ObDereferenceObject(process);

    return NT_SUCCESS(status) ? handle : NULL;
}

// PreviousMode 伪装为 KernelMode 后直呼 NtCreateThreadEx。
// 防御: 仅当调用线程确实处于用户模式上下文时才改写 PreviousMode
// (本驱动的注入均发自系统线程, PreviousMode 本就是 KernelMode, 不触碰)。
static NTSTATUS
NTAPI
SeCreateThreadEx(
    _Out_ PHANDLE ThreadHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_opt_ PVOID ObjectAttributes,
    _In_ HANDLE ProcessHandle,
    _In_ PVOID StartAddress,
    _In_opt_ PVOID Parameter,
    _In_ ULONG Flags,
    _In_ SIZE_T StackZeroBits,
    _In_ SIZE_T SizeOfStackCommit,
    _In_ SIZE_T SizeOfStackReserve,
    _In_opt_ PVOID AttributeList
    )
{
    NTSTATUS status;

    if (!g_IndexResolved) {
        CHAR k_ncte[] = "NtCreateThreadEx";
        g_NtCreateThreadExIndex = proc::Mdv2ProcGetSyscallIndex((UCHAR*)k_ncte);
        g_IndexResolved = TRUE;
    }
    if (!g_NtCreateThreadExAddr) {
        g_NtCreateThreadExAddr = proc::Mdv2ProcGetSyscallAddr(g_NtCreateThreadExIndex);
        CHAR kn_cte[] = "NtCreateThreadEx";
    }

    LPFN_NTCREATETHREADEX nt_create_thread_ex = (LPFN_NTCREATETHREADEX)g_NtCreateThreadExAddr;
    if (!nt_create_thread_ex || !g_NtCreateThreadExIndex) {
        return STATUS_NOT_FOUND;
    }

    if (ExGetPreviousMode() != KernelMode) {
        PUCHAR prev_mode = (PUCHAR)PsGetCurrentThread() + MDV2_KTHREAD_PREVIOUS_MODE;
        UCHAR saved = *prev_mode;
        *prev_mode = (UCHAR)KernelMode;
        status = nt_create_thread_ex(ThreadHandle, DesiredAccess, ObjectAttributes,
                                    ProcessHandle, StartAddress, Parameter, Flags,
                                    StackZeroBits, SizeOfStackCommit, SizeOfStackReserve,
                                    AttributeList);
        *prev_mode = saved;
    } else {
        status = nt_create_thread_ex(ThreadHandle, DesiredAccess, ObjectAttributes,
                                    ProcessHandle, StartAddress, Parameter, Flags,
                                    StackZeroBits, SizeOfStackCommit, SizeOfStackReserve,
                                    AttributeList);
    }
    return status;
}

// 远程线程创建
static NTSTATUS
CreateRemoteThread(
    _In_ HANDLE ProcessId,
    _In_ PVOID StartAddress,
    _In_opt_ PVOID Parameter
    )
{
    // 防御: 线程起始必须是目标进程用户地址, 拒绝内核 VA (防映射失败后的野值)
    if (!StartAddress || (ULONGLONG)StartAddress >= (ULONGLONG)MmSystemRangeStart) {
        return STATUS_INVALID_PARAMETER;
    }

    HANDLE process_handle = Mdv2InjectOpenProcess(ProcessId);
    if (!process_handle) {
        return STATUS_UNSUCCESSFUL;
    }

    HANDLE thread_handle = NULL;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    NTSTATUS status = SeCreateThreadEx(&thread_handle, THREAD_ALL_ACCESS, &oa,
                                      process_handle, StartAddress, Parameter,
                                      0, 0, 0x1000, 0x100000, NULL);
    ZwClose(process_handle);

    if (NT_SUCCESS(status) && thread_handle) {
        ZwClose(thread_handle);
    }
    return status;
}

// ============================================================================
// 目标进程内模块/导出解析 (跨进程读, 不 attach)
// ============================================================================

// 注入目标的 CR3 单次获取后长期复用: 一次注入流程内所有远程读都走它动态算物理
// 地址 (不再每次读去查 DirBase 缓存)。目标进程变化时自动重取。
static ULONG64 g_inj_cr3 = 0;
static ULONG   g_inj_cr3_pid = 0;

// 远程读: 与写对称 (先试系统视图快路径, 不命中再走 CR3 逐页)。
// ⚠️ 2026-11-10 审查修复: 旧 ReadRemote 没有 WriteRemote 的系统视图快路径 ——
//    mapping_data/target_base 都是 AllocateMemory 的共享节双视图 (原型 PTE),
//    CR3 直译依赖 PFN 原型兜底, 而该兜底在 22000 上失效 (§13.46 H1 同源问题) →
//    第 8 步 hMod 轮询 500 次全失败 → 注入恒 TIMEOUT (实际 shellcode 已跑完)。
static BOOLEAN
Mdv2InjectReadRemote(
    _In_ ULONG Pid,
    _In_ PVOID Va,
    _Out_ PVOID Buffer,
    _In_ SIZE_T Size
    )
{
    // ---- 快路径: 自有分配块 → 系统视图直读 (与 Mdv2InjectWriteRemote 对称) ----
    {
        PVOID kv = NULL;
        // ⚠️ 传完整 Size: 区间校验要求整段落在跟踪区间内 (与写路径同判据)
        if (mem::Mdv2MemGetAllocSystemView(Pid, (ULONG64)Va, Size, &kv) && kv) {
            RtlCopyMemory(Buffer, kv, Size);
            return TRUE;
        }
    }

    if (g_inj_cr3_pid != Pid || !g_inj_cr3) {
        ULONG64 cr3 = 0;
        if (!NT_SUCCESS(mem::Mdv2MemGetDirBase(Pid, &cr3)) || !cr3) {
            return FALSE;
        }
        g_inj_cr3 = cr3;
        g_inj_cr3_pid = Pid;
    }

    // 底层原语组合读: 按页算物理地址 + 物理读 (不调 mem 的封装 Read)
    PUCHAR out = (PUCHAR)Buffer;
    SIZE_T done = 0;
    while (done < Size) {
        ULONG64 va = (ULONG64)Va + done;
        ULONG64 gpa = 0;
        if (!mem::Mdv2MemTranslateGvaToGpa(g_inj_cr3, va, &gpa, Pid)) {
            return FALSE;
        }
        ULONG64 chunk = 0x1000 - (va & 0xFFF);
        if (chunk > (ULONG64)(Size - done)) {
            chunk = (ULONG64)(Size - done);
        }
        if (!mem::Mdv2MemReadPhysicalRaw(gpa, out + done, (SIZE_T)chunk)) {
            return FALSE;
        }
        done += (SIZE_T)chunk;
    }
    return TRUE;
}

// 诊断 (定义在下方, 此处前置声明 —— Mdv2InjectWriteRemote 先用; 仅诊断构建)
#if MDV2_FILE_DIAG
static VOID Mdv2InjDiagAppend(_In_ const char* Text);
static VOID Mdv2InjDiagFlush(VOID);
#endif

// 远程写: 同上但走物理写 (与读共用同一 CR3 缓存)
// ⚠️ (2026-10-30) 写目标全部是本模块 AllocateMemory 的共享节双视图 —— 段视图是
// 原型 PTE, CR3 直译依赖 PFN 数据库的原型兜底, 而该兜底在 22000 上失效
// (真机: mmpfn 7/8, "wr translate FAIL" → 注入全断 → 无法呼出)。
// 按 §9.1 定案: 自有分配区间优先查系统视图内核 VA 直写 (LookupAllocRange 会
// 校验整段都在跟踪区间内, 不命中再退回 CR3 走页 —— 兼容非跟踪目标)。
static BOOLEAN
Mdv2InjectWriteRemote(
    _In_ ULONG Pid,
    _In_ PVOID Va,
    _In_ PVOID Buffer,
    _In_ SIZE_T Size
    )
{
    // ---- 快路径: 自有分配块 → 系统视图直写 (无页表遍历, 版本无关) ----
    {
        PVOID kv = NULL;
        // ⚠️ 传完整 Size: 区间校验要求 [Va, Va+Size] 整段落在跟踪区间内
        //    (旧实现只验起始 VA, 越界写内核视图 = AGENTS §13.46 H1)
        if (mem::Mdv2MemGetAllocSystemView(Pid, (ULONG64)Va, Size, &kv) && kv) {
            RtlCopyMemory((PUCHAR)kv, Buffer, Size);
#if MDV2_FILE_DIAG
            {
                CHAR k_d_sv[] = "wr sysview size=%lu va=%llx\r\n";
                CHAR dl[128];
                RtlStringCbPrintfA(dl, sizeof(dl), k_d_sv, (ULONG)Size, (ULONG64)Va);
                Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
            }
#endif
            return TRUE;
        }
    }

    if (g_inj_cr3_pid != Pid || !g_inj_cr3) {
        ULONG64 cr3 = 0;
        if (!NT_SUCCESS(mem::Mdv2MemGetDirBase(Pid, &cr3)) || !cr3) {
            return FALSE;
        }
        g_inj_cr3 = cr3;
        g_inj_cr3_pid = Pid;
    }

    PUCHAR src = (PUCHAR)Buffer;
    SIZE_T done = 0;
    while (done < Size) {
        ULONG64 va = (ULONG64)Va + done;
        ULONG64 gpa = 0;
        if (!mem::Mdv2MemTranslateGvaToGpaWrite(g_inj_cr3, va, &gpa, Pid)) {
#if MDV2_FILE_DIAG
            {
                CHAR k_d_tr[] = "wr translate FAIL va=%llx cr3=%llx done=%lu\r\n";
                CHAR dl[160];
                RtlStringCbPrintfA(dl, sizeof(dl), k_d_tr, va, g_inj_cr3, (ULONG)done);
                Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
            }
#endif
            return FALSE;
        }
        ULONG64 chunk = 0x1000 - (va & 0xFFF);
        if (chunk > (ULONG64)(Size - done)) {
            chunk = (ULONG64)(Size - done);
        }
        if (!mem::Mdv2MemWritePhysicalRaw(gpa, src + done, (SIZE_T)chunk)) {
#if MDV2_FILE_DIAG
            {
                CHAR k_d_pw[] = "wr physwrite FAIL va=%llx gpa=%llx chunk=%lu\r\n";
                CHAR dl[160];
                RtlStringCbPrintfA(dl, sizeof(dl), k_d_pw, va, gpa, (ULONG)chunk);
                Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
            }
#endif
            return FALSE;
        }
        done += (SIZE_T)chunk;
    }
#if MDV2_FILE_DIAG
    {
        CHAR k_d_ok[] = "wr done size=%lu va=%llx\r\n";
        CHAR dl[128];
        RtlStringCbPrintfA(dl, sizeof(dl), k_d_ok, (ULONG)Size, (ULONG64)Va);
        Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
    }
#endif
    return TRUE;
}


// ============================================================================
// 注入诊断 (落盘): 不依赖 DbgPrint/kd —— kd 串口链路不可靠 (真机实证)。
// 每次注入尝试把累计诊断写到 \SystemRoot\mdv2inj.txt (OVERWRITE, 后写覆盖前写,
// 最后一次 ResolveRemoteExport 调用的写入包含全部内容)。
// ============================================================================
#if MDV2_FILE_DIAG
static CHAR g_inj_diag[8192] = {0};

static VOID
Mdv2InjDiagAppend(_In_ const char* Text)
{
    size_t len = 0;
    while (g_inj_diag[len] && len < sizeof(g_inj_diag) - 1) len++;
    for (ULONG i = 0; Text[i] && len < sizeof(g_inj_diag) - 1; i++) {
        g_inj_diag[len++] = Text[i];
    }
    g_inj_diag[len] = 0;
}

static VOID
Mdv2InjDiagFlush(VOID)
{
#if MDV2_FILE_DIAG
    HANDLE fh = NULL;
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb = {0};
    RtlInitUnicodeString(&path, L"\\SystemRoot\\mdv2inj.txt");
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(ZwCreateFile(&fh, FILE_GENERIC_WRITE, &oa, &iosb, NULL,
            FILE_ATTRIBUTE_NORMAL, 0, FILE_OVERWRITE_IF,
            FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
        return;
    }
    size_t len = 0;
    while (g_inj_diag[len]) len++;
    if (len) {
        ZwWriteFile(fh, NULL, NULL, NULL, &iosb, g_inj_diag, (ULONG)len, NULL, NULL);
    }
    ZwClose(fh);
#endif
}
#endif  // MDV2_FILE_DIAG   (8KB 诊断缓冲与两个 helper 只在诊断构建存在; 调用点同样门控)

// 在目标进程内解析指定模块的导出函数地址
static PVOID
ResolveRemoteExport(
    _In_ ULONG Pid,
    _In_z_ PCWSTR ModuleName,
    _In_z_ const char* FuncName
    )
{
    // 用户态模块查找: Mdv2MemGetModuleBase 的 PFN 数据库直查
    // (不依赖 PEB/Ldr, 无法被 Unlink 隐藏; 失败即导出解析失败)
    ULONG64 base = 0;
    ULONG module_size = 0;
    NTSTATUS base_st = mem::Mdv2MemGetModuleBase(Pid, ModuleName, (PVOID*)&base, &module_size);
    #if MDV2_FILE_DIAG
    {
        CHAR line[160];
        CHAR k_fmt_res[] = "Resolve '%s' in %ws: st=0x%08X base=%p size=%lu\r\n";
        RtlStringCbPrintfA(line, sizeof(line), k_fmt_res,
            FuncName, ModuleName, base_st, (PVOID)base, module_size);
        Mdv2InjDiagAppend(line);
        Mdv2InjDiagFlush();
    }
    #endif
    if (!NT_SUCCESS(base_st) || !base) {
        return NULL;
    }

    // 读 DOS + NT 头
    UCHAR dos_buf[sizeof(IMAGE_DOS_HEADER)] = {0};
    if (!Mdv2InjectReadRemote(Pid, (PVOID)base, dos_buf, sizeof(dos_buf)))
        return NULL;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)dos_buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    UCHAR nt_buf[sizeof(IMAGE_NT_HEADERS64)] = {0};
    if (!Mdv2InjectReadRemote(Pid, (PVOID)(base + dos->e_lfanew), nt_buf, sizeof(nt_buf)))
        return NULL;
    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)nt_buf;
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;

    ULONG64 exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    ULONG64 exp_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    #if MDV2_FILE_DIAG
    {
        CHAR line[160];
        CHAR k_fmt_hdr[] = "  dos=%04X nt=%08X exp_rva=%llx exp_size=%llx\r\n";
        RtlStringCbPrintfA(line, sizeof(line), k_fmt_hdr,
            dos->e_magic, nt->Signature, exp_rva, exp_size);
        Mdv2InjDiagAppend(line);
        Mdv2InjDiagFlush();
    }
    #endif
    if (!exp_rva || !exp_size) return NULL;

    // IMAGE_EXPORT_DIRECTORY 关键字段 (头 40 字节)
    UCHAR dir_buf[0x28] = {0};
    if (!Mdv2InjectReadRemote(Pid, (PVOID)(base + exp_rva), dir_buf, sizeof(dir_buf)))
        return NULL;
    ULONG num_names = *(ULONG*)(dir_buf + 0x18);
    ULONG addr_functions = *(ULONG*)(dir_buf + 0x1C);
    ULONG addr_names = *(ULONG*)(dir_buf + 0x20);
    ULONG addr_ordinals = *(ULONG*)(dir_buf + 0x24);
    if (!num_names || num_names > 200000) return NULL;

    for (ULONG i = 0; i < num_names; i++) {
        ULONG name_rva = 0;
        if (!Mdv2InjectReadRemote(Pid, (PVOID)(base + addr_names + i * 4), &name_rva, 4))
            continue;

        CHAR name_buf[64] = {0};
        if (!Mdv2InjectReadRemote(Pid, (PVOID)(base + name_rva), name_buf, sizeof(name_buf) - 1))
            continue;
        name_buf[sizeof(name_buf) - 1] = 0;

        if (Mdv2StrAcieq(name_buf, FuncName)) {
            USHORT ordinal = 0;
            if (!Mdv2InjectReadRemote(Pid, (PVOID)(base + addr_ordinals + i * 2), &ordinal, 2))
                return NULL;
            ULONG func_rva = 0;
            if (!Mdv2InjectReadRemote(Pid, (PVOID)(base + addr_functions + (ULONG)ordinal * 4), &func_rva, 4))
                return NULL;
            // 转发导出 (RVA 落在导出目录内): LoadLibraryA/GetProcAddress/RtlAddFunctionTable 都不是
            if (func_rva >= exp_rva && func_rva < exp_rva + exp_size) return NULL;
            #if MDV2_FILE_DIAG
            {
                CHAR line[128];
                CHAR k_fmt_ok[] = "  '%s' resolved at %p\r\n";
                RtlStringCbPrintfA(line, sizeof(line), k_fmt_ok,
                    FuncName, (PVOID)(base + func_rva));
                Mdv2InjDiagAppend(line);
                Mdv2InjDiagFlush();
            }
            #endif
            return (PVOID)(base + func_rva);
        }
    }
    #if MDV2_FILE_DIAG
    {
        CHAR line[128];
        CHAR k_fmt_nf[] = "  '%s' NOT found (%lu names scanned)\r\n";
        RtlStringCbPrintfA(line, sizeof(line), k_fmt_nf, FuncName, num_names);
        Mdv2InjDiagAppend(line);
        Mdv2InjDiagFlush();
    }
    #endif
    return NULL;
}

// ============================================================================
// ManualMapDll (唯一公开函数)
// ============================================================================

// 擦除映射区 PE 头的全零页
static const UCHAR Mdv2InjectZeroPage[0x1000] = {0};

// Shellcode 机器码区间: [Shellcode, ShellcodeEnd) (inject_shellcode.c 编译产物)
static BOOLEAN
Mdv2InjectWriteShellcode(
    _In_ ULONG Pid,
    _Out_ PVOID* ShellcodeAddress
    )
{
    PVOID shellcode_addr = NULL;
    NTSTATUS status = mem::AllocateMemory(ULongToHandle(Pid), &shellcode_addr, 0x1000,
                                         MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
#if MDV2_FILE_DIAG
    {
        CHAR k_d_sc[] = "sc alloc st=%08X addr=%p\r\n";
        CHAR dl[128];
        RtlStringCbPrintfA(dl, sizeof(dl), k_d_sc, (ULONG)status, shellcode_addr);
        Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
    }
#endif
    if (!NT_SUCCESS(status)) return FALSE;

    ULONGLONG sc_start = (ULONGLONG)(PVOID)Shellcode;
    ULONGLONG sc_end = (ULONGLONG)(PVOID)ShellcodeEnd;
    SIZE_T sc_size = (SIZE_T)(sc_end - sc_start);
    if (!sc_size || sc_size > 0x1000) {
#if MDV2_FILE_DIAG
        {
            CHAR k_d_scbad[] = "sc BAD size=%llu start=%llx end=%llx\r\n";
            CHAR dl[160];
            RtlStringCbPrintfA(dl, sizeof(dl), k_d_scbad,
                               (ULONG64)sc_size, sc_start, sc_end);
            Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
        }
#endif
        mem::VirtualFreeEx(ULongToHandle(Pid), shellcode_addr, 0, MEM_RELEASE);
        return FALSE;
    }

    status = Mdv2InjectWriteRemote(Pid, shellcode_addr, (PVOID)sc_start, sc_size)
             ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
#if MDV2_FILE_DIAG
    {
        CHAR k_d_scw[] = "sc write st=%08X size=%lu\r\n";
        CHAR dl[128];
        RtlStringCbPrintfA(dl, sizeof(dl), k_d_scw, (ULONG)status, (ULONG)sc_size);
        Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
    }
#endif
    if (!NT_SUCCESS(status)) {
        mem::VirtualFreeEx(ULongToHandle(Pid), shellcode_addr, 0, MEM_RELEASE);
        return FALSE;
    }

    *ShellcodeAddress = shellcode_addr;
    return TRUE;
}

// 映射内核缓冲里的 PE 到目标进程 (ManualMapDll 主体)
static NTSTATUS
Mdv2InjectMapBuffer(
    _In_ HANDLE Pid,
    _In_ PVOID DllBuffer,
    _In_ SIZE_T DllSize,
    _Out_ PVOID* MappedBase
    )
{
    if (!MappedBase) return STATUS_INVALID_PARAMETER;
    *MappedBase = NULL;
    if (!DllBuffer || DllSize < sizeof(IMAGE_DOS_HEADER)) return STATUS_INVALID_PARAMETER;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;

    ULONG pid = HandleToULong(Pid);
    PVOID target_base = NULL;
    PVOID mapping_data = NULL;
    PVOID shellcode_addr = NULL;
    NTSTATUS status = STATUS_UNSUCCESSFUL;

    do {
        // ---- 1. 解析 PE 头 ----
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)DllBuffer;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) { status = STATUS_INVALID_IMAGE_FORMAT; break; }
        if ((SIZE_T)dos->e_lfanew >= DllSize || dos->e_lfanew < 0) {
            status = STATUS_INVALID_IMAGE_FORMAT; break;
        }

        PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)DllBuffer + dos->e_lfanew);
        if ((SIZE_T)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > DllSize) {
            status = STATUS_INVALID_IMAGE_FORMAT; break;
        }
        if (nt->Signature != IMAGE_NT_SIGNATURE) { status = STATUS_INVALID_IMAGE_FORMAT; break; }
        if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
            status = STATUS_INVALID_IMAGE_FORMAT; break;
        }
        // 节表收口 (AGENTS §13.46 H2): 两处节循环都按 NumberOfSections 走,
        // 表本身越界 = 读缓冲外的垃圾节头 → 下游写校验全被绕过
        if ((SIZE_T)dos->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                nt->FileHeader.SizeOfOptionalHeader +
                (SIZE_T)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER)
                > DllSize) {
            status = STATUS_INVALID_IMAGE_FORMAT; break;
        }

        PIMAGE_OPTIONAL_HEADER64 opt = &nt->OptionalHeader;
        if (!opt->SizeOfImage || opt->SizeOfImage > 0x10000000) {
            status = STATUS_INVALID_IMAGE_FORMAT; break;
        }

        // ---- 2. 分配 DLL 映射区 (SizeOfImage, RWX) ----
        status = mem::AllocateMemory(Pid, &target_base, opt->SizeOfImage,
                                     MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
#if MDV2_FILE_DIAG
        {
            CHAR k_d_alloc[] = "mb alloc st=%08X base=%p size=%lu\r\n";
            CHAR dl[128];
            RtlStringCbPrintfA(dl, sizeof(dl), k_d_alloc,
                               (ULONG)status, target_base, (ULONG)opt->SizeOfImage);
            Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
        }
#endif
        if (!NT_SUCCESS(status)) break;

        // ---- 3. 写 PE 头 + 逐节写 ----
        {
            SIZE_T header_bytes = 0x1000;                    // 写前 0x1000
            if (header_bytes > DllSize) header_bytes = DllSize;
            if (header_bytes > opt->SizeOfImage) header_bytes = opt->SizeOfImage;

            status = Mdv2InjectWriteRemote(pid, target_base, DllBuffer, header_bytes)
                     ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
            if (!NT_SUCCESS(status)) break;

            PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
            BOOLEAN section_ok = TRUE;
            for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
                if (!sec->SizeOfRawData) continue;
                if ((SIZE_T)sec->PointerToRawData + sec->SizeOfRawData > DllSize ||
                    (SIZE_T)sec->VirtualAddress + sec->SizeOfRawData > opt->SizeOfImage) {
                    status = STATUS_INVALID_IMAGE_FORMAT;
                    section_ok = FALSE;
                    break;
                }
                status = Mdv2InjectWriteRemote(pid,
                    (PUCHAR)target_base + sec->VirtualAddress,
                    (PUCHAR)DllBuffer + sec->PointerToRawData,
                    sec->SizeOfRawData) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
                if (!NT_SUCCESS(status)) { section_ok = FALSE; break; }
            }
            if (!section_ok) break;
        }

        // ---- 4. 分配参数块 ----
        status = mem::AllocateMemory(Pid, &mapping_data, sizeof(MANUAL_MAPPING_DATA),
                                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#if MDV2_FILE_DIAG
        {
            CHAR k_d_alloc2[] = "mb alloc2 st=%08X base=%p\r\n";
            CHAR dl[128];
            RtlStringCbPrintfA(dl, sizeof(dl), k_d_alloc2,
                               (ULONG)status, mapping_data);
            Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
        }
#endif
        if (!NT_SUCCESS(status)) break;

        // ---- 5. 解析目标进程 kernel32 导出 + 写参数块 ----
        {
            WCHAR k_k32[] = L"kernel32.dll";
            CHAR k_lla[] = "LoadLibraryA";
            PVOID pLoadLibraryA = ResolveRemoteExport(pid, k_k32, k_lla);
            CHAR k_gapa[] = "GetProcAddress";
            PVOID pGetProcAddress = ResolveRemoteExport(pid, k_k32, k_gapa);
            CHAR k_raft[] = "RtlAddFunctionTable";
            PVOID pRtlAddFunctionTable = ResolveRemoteExport(pid, k_k32, k_raft);
            if (!pLoadLibraryA || !pGetProcAddress || !pRtlAddFunctionTable) {
                status = STATUS_PROCEDURE_NOT_FOUND;
                break;
            }

            MANUAL_MAPPING_DATA data;
            RtlZeroMemory(&data, sizeof(data));
            data.pLoadLibraryA = pLoadLibraryA;
            data.pGetProcAddress = pGetProcAddress;
            data.pRtlAddFunctionTable = pRtlAddFunctionTable;
            data.pbase = (UCHAR*)target_base;
            data.fdwReasonParam = DLL_PROCESS_ATTACH;
            data.reservedParam = NULL;
            data.SEHSupport = TRUE;

            status = Mdv2InjectWriteRemote(pid, mapping_data, &data, sizeof(data))
                     ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
            if (!NT_SUCCESS(status)) break;
        }

        // ---- 6. 写 Shellcode ----
        if (!Mdv2InjectWriteShellcode(pid, &shellcode_addr)) {
            shellcode_addr = NULL;
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        // ---- 7. CreateRemoteThread → Shellcode 完成重定位/导入/TLS/SEH + DllMain ----
        status = CreateRemoteThread(Pid, shellcode_addr, mapping_data);
#if MDV2_FILE_DIAG
        {
            CHAR k_d_crt2[] = "mb crt st=%08X sc=%p\r\n";
            CHAR dl[128];
            RtlStringCbPrintfA(dl, sizeof(dl), k_d_crt2, (ULONG)status, shellcode_addr);
            Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
        }
#endif
        if (!NT_SUCCESS(status)) break;

        // ---- 8. 轮询 hMod (最多 ~5s) ----
        {
            PVOID hMod = NULL;
            ULONG polls = 0;
            for (ULONG retry = 0; retry < 500; retry++) {
                LARGE_INTEGER delay;
                delay.QuadPart = -10 * 1000 * 10;   // 10ms
                KeDelayExecutionThread(KernelMode, FALSE, &delay);

                MANUAL_MAPPING_DATA check;
                RtlZeroMemory(&check, sizeof(check));
                if (Mdv2InjectReadRemote(pid, mapping_data, &check, sizeof(check))) {
                    hMod = check.hMod;
                    if (hMod == (PVOID)0x404040 || hMod == (PVOID)0x505050) {
                        status = STATUS_UNSUCCESSFUL;      // Shellcode 自报错误
                        polls = retry + 1;
                        break;
                    }
                    if (hMod) { polls = retry + 1; break; }
                }
            }
#if MDV2_FILE_DIAG
            {
                CHAR k_d_hmod[] = "mb hmod st=%08X polls=%lu hmod=%p\r\n";
                CHAR dl[128];
                RtlStringCbPrintfA(dl, sizeof(dl), k_d_hmod,
                                   (ULONG)status, polls, hMod);
                Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
            }
#endif
            if (!NT_SUCCESS(status)) break;
            if (!hMod) {
                // 超时: Shellcode 可能仍在执行, 任何区域都不能释放 (释放 = 目标进程崩溃)
                // 已分配资源依赖进程退出清理回收。
                return STATUS_TIMEOUT;
            }
        }

        // ---- 9. 收尾: 擦 PE 头 + 节权限回收 + 释放 shellcode/参数块 ----
        {
            // 擦映射区头部
            (VOID)Mdv2InjectWriteRemote(pid, target_base, (PVOID)Mdv2InjectZeroPage, 0x1000);

            // 按节 Characteristics 回收权限 (W→RW, X→ER, 其余 R)
            PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);
            for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
                if (!sec->Misc.VirtualSize) continue;
                ULONG new_protect = PAGE_READONLY;
                if (sec->Characteristics & IMAGE_SCN_MEM_WRITE) {
                    new_protect = PAGE_READWRITE;
                } else if (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) {
                    new_protect = PAGE_EXECUTE_READ;
                }
                ULONG old = 0;
                mem::VirtualProtectEx(Pid, (PUCHAR)target_base + sec->VirtualAddress,
                                      sec->Misc.VirtualSize, new_protect, &old);
            }

            // 头部区 → 只读
            {
                ULONG old = 0;
                mem::VirtualProtectEx(Pid, target_base,
                                      IMAGE_FIRST_SECTION(nt)->VirtualAddress,
                                      PAGE_READONLY, &old);
            }

            // 擦 + 释放 shellcode 区与参数块
            (VOID)Mdv2InjectWriteRemote(pid, shellcode_addr, (PVOID)Mdv2InjectZeroPage, 0x1000);
            mem::VirtualFreeEx(Pid, shellcode_addr, 0, MEM_RELEASE);
            shellcode_addr = NULL;
            mem::VirtualFreeEx(Pid, mapping_data, 0, MEM_RELEASE);
            mapping_data = NULL;
        }

        *MappedBase = target_base;
        return STATUS_SUCCESS;
    } while (FALSE);

    // ---- 失败清理 ----
    if (shellcode_addr) {
        mem::VirtualFreeEx(Pid, shellcode_addr, 0, MEM_RELEASE);
    }
    if (mapping_data) {
        mem::VirtualFreeEx(Pid, mapping_data, 0, MEM_RELEASE);
    }
    if (target_base) {
        mem::VirtualFreeEx(Pid, target_base, 0, MEM_RELEASE);
    }
    return status;
}

NTSTATUS
ManualMapDll(
    _In_ HANDLE Pid,
    _In_reads_bytes_(DllSize) PVOID DllBuffer,
    _In_ SIZE_T DllSize,
    _In_opt_z_ PCSTR EntryExport,
    _In_opt_ PVOID EntryParam,
    _Out_opt_ PVOID* MappedBase
    )
{
    if (!DllBuffer || !DllSize) return STATUS_INVALID_PARAMETER;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;

    PVOID file_buffer = DllBuffer;      // 调用方缓冲, 本函数不释放
    SIZE_T file_size = DllSize;

    // ---- 2. 入口导出 RVA (在镜像缓冲里解析, 与目标进程无关) ----
    ULONG64 entry_rva = 0;
    if (EntryExport) {
        entry_rva = proc::Mdv2ProcGetExportRvaFromBuffer(file_buffer, file_size, EntryExport);
#if MDV2_FILE_DIAG
        {
            CHAR k_d_entry[] = "mmd entry=%llx name=%s\r\n";
            CHAR dl[128];
            RtlStringCbPrintfA(dl, sizeof(dl), k_d_entry, entry_rva, EntryExport);
            Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
        }
#endif
        if (!entry_rva) {
            return STATUS_PROCEDURE_NOT_FOUND;
        }
    }

    // ---- 3. 映射 ----
    PVOID mapped_base = NULL;
    NTSTATUS status = Mdv2InjectMapBuffer(Pid, file_buffer, file_size, &mapped_base);
#if MDV2_FILE_DIAG
    {
        CHAR k_d_map[] = "mmd map st=%08X base=%p\r\n";
        CHAR dl[128];
        RtlStringCbPrintfA(dl, sizeof(dl), k_d_map, (ULONG)status, mapped_base);
        Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
    }
#endif
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // ---- 4. 以远程线程启动入口导出 (DllMain 保持空操作时由它拉起工作线程;
    //         线程起始地址不受 CFG 检查) ----
    if (EntryExport) {
        status = CreateRemoteThread(Pid, (PVOID)((PUCHAR)mapped_base + entry_rva), EntryParam);
#if MDV2_FILE_DIAG
        {
            CHAR k_d_crt[] = "mmd crt st=%08X start=%p\r\n";
            CHAR dl[128];
            RtlStringCbPrintfA(dl, sizeof(dl), k_d_crt,
                               (ULONG)status, (PVOID)((PUCHAR)mapped_base + entry_rva));
            Mdv2InjDiagAppend(dl); Mdv2InjDiagFlush();
        }
#endif
        if (!NT_SUCCESS(status)) {
            // 映射区不回收: 目标进程内 DllMain 已跑过, 依赖进程退出清理
            return status;
        }
    }

    if (MappedBase) {
        *MappedBase = mapped_base;
    }
    return STATUS_SUCCESS;
}

}  // namespace mem
