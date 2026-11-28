// ============================================================================
// memory.cpp - 内核侧内存原语
// 内容: 物理内存读写、GVA→GPA 翻译、DirBase 解析、跨进程分配与跟踪、
//       模块/导出查找、SSDT 解析、VAD 原型 PTE 兜底。
// ============================================================================

#include <ntifs.h>
#include <ntimage.h>
#include <ntstrsafe.h>
#include <intrin.h>
#include "memory.h"

namespace mem {

// 注: PTE 标志 / 地址掩码 / 页表索引提取宏 (MDV2_PTE_* / MDV2_ADDR_MASK_* /
//     MDV2_PML4_INDEX 等) 已统一收拢到 shared/kernel_types.h，此处不再重复定义。

static BOOLEAN g_memory_initialized = FALSE;
static ULONG64 g_kernel_base = 0;
static ULONG64 g_mm_pfn_database = 0;
static ULONG64 g_qword = 0;
static ULONG g_dtb_offset = 0;   // _KPROCESS.DirectoryTableBase 偏移 (初始化时探测)

// 已缓存的物理内存范围 (初始化时填充)
static PPHYSICAL_MEMORY_RANGE g_mem_ranges = NULL;

// ---- PTE 重映射写窗口 (§13.51 ④: MmMapIoSpaceEx 对 RAM 页 = 0x1A 0x1233 的替代) ----
static BOOLEAN  g_pte_window_ok = FALSE;   // 初始化成功闩锁 (失败则退回旧路径)
static PUCHAR   g_pte_win_va  = NULL;      // 池分配 4KB 草稿页 (写经它透传)
static PULONG64 g_pte_win_pte = NULL;      // 草稿页 PTE 的自映射内核 VA
static ULONG64  g_pte_win_old = 0;         // 草稿页 PTE 原值 (属性模板 + 恢复)
static KSPIN_LOCK g_pte_win_lock;          // 序列化窗口使用 (防多线程同刻改 PTE)

// Forward declarations
static ULONG64 Mdv2MemGetKernelBase(VOID);
static ULONG64 Mdv2MemSearchPattern(PVOID ModuleBase, PCSTR Section, PCSTR Pattern);
static VOID Mdv2MemInitializePageTables(VOID);
static ULONG64 Mdv2MemDecodePfnEprocess(ULONG64 Raw, ULONG64 Base);
BOOLEAN Mdv2MemReadPhysicalRaw(ULONG64 PhysAddr, PVOID Buffer, SIZE_T Size);
BOOLEAN Mdv2MemWritePhysicalRaw(ULONG64 PhysAddr, PVOID Buffer, SIZE_T Size);
BOOLEAN Mdv2MemTranslateGvaToGpa(ULONG64 RawCr3, ULONG64 Gva, PULONG64 Gpa, ULONG Pid);

static ULONG64 Mdv2MemNormalizeCr3(ULONG64 RawCr3);
static VOID Mdv2MemInitPteWindow(VOID);
static BOOLEAN Mdv2MemPteWindowWrite(ULONG64 PhysAddr, const VOID* Buffer, SIZE_T Size);
static ULONG64 Mdv2MemResolveDirBaseByEprocess(PEPROCESS Target);
static VOID Mdv2MemProbeDirectoryTableBaseOffset(VOID);
static ULONG64 Mdv2MemResolveDirBaseByDtb(PEPROCESS Target);
static BOOLEAN Mdv2PfnReadKernelVa(_In_ PVOID Address, _Out_ PVOID Buffer, _In_ SIZE_T Size);
VOID Mdv2DirbaseCacheUninitialize(VOID);
static BOOLEAN LookupAllocRange(HANDLE pid, ULONG64 va, SIZE_T size, PVOID* kernelAddr);

#ifndef MAXSIZE_T
#define MAXSIZE_T ((SIZE_T)~0)
#endif

NTSTATUS
Mdv2MemoryInitialize(VOID)
{
#if MDV2_DBG_PRINT_ENABLED
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[KM] Memory initializing (manual CR3 + page walk)...\n");
#endif

    g_memory_initialized = TRUE;

    // 缓存有效物理内存范围 (供页表遍历/物理读写校验使用)
    // ⚠️ 必须先于 GetKernelBase: IsKernelVaReadable 的物理读走范围校验,
    //    ranges 未就绪时校验恒 FALSE → 内核基址下探首轮即断 (§13.51 回归修复)
    g_mem_ranges = MmGetPhysicalMemoryRanges();
    if (!g_mem_ranges) {
        g_memory_initialized = FALSE;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    g_kernel_base = Mdv2MemGetKernelBase();

    // Initialize page table self-map index and PFN database
    Mdv2MemInitializePageTables();

    // PTE 重映射写窗口 (物理写的 RAM 页通道, 见 §13.51 ④)
    KeInitializeSpinLock(&g_pte_win_lock);
    Mdv2MemInitPteWindow();

    // ---- _MMPFN 布局自检 (换版本防线) ----
    // 抽若干有效 RAM 范围的 PFN, 校验其 PteAddress(+0x08) 是规范内核地址。
    // 布局错 (跨版本变化) 则整个 PFN 模块链 (模块枚举/注入导出解析) 失效;
    // 这里检测并落盘, 让调用方/自测可显式识别, 而不是拿错布局静默跑。
    {
        ULONG ok_cnt = 0, tot = 0;
        for (ULONG i = 0; g_mem_ranges[i].BaseAddress.QuadPart != 0 && tot < 8; i++) {
            ULONG64 base_pfn = g_mem_ranges[i].BaseAddress.QuadPart >> 12;
            ULONG64 pages    = g_mem_ranges[i].NumberOfBytes.QuadPart >> 12;
            for (ULONG64 k = 0; k < pages && k < 3 && tot < 8; k++) {
                ULONG64 pfn = base_pfn + k;
                if (pfn == 0) continue;
                ULONG64 pteaddr = 0;
                tot++;
                if (Mdv2PfnReadKernelVa(
                        (PVOID)(g_mm_pfn_database + ((ULONG32)(0x30)) * pfn + ((ULONG32)(0x08))),
                        &pteaddr, sizeof(pteaddr)) &&
                    pteaddr >= 0xFFFF800000000000ULL) {
                    ok_cnt++;
                }
            }
        }
        BOOLEAN mmpfn_ok = (tot >= 3 && ok_cnt * 2 >= tot);
#if MDV2_FILE_DIAG
        {
            CHAR line[96];
            size_t len = 0;
            RtlStringCbPrintfA(line, sizeof(line), "mmpfn-verify=%u (%u/%u)\r\n",
                              (unsigned)mmpfn_ok, ok_cnt, tot);
            if (NT_SUCCESS(RtlStringCbLengthA(line, sizeof(line), &len))) {
                HANDLE fh = NULL;
                UNICODE_STRING pth;
                OBJECT_ATTRIBUTES oa;
                IO_STATUS_BLOCK iosb = {0};
                RtlInitUnicodeString(&pth, L"\\SystemRoot\\mdv2verify.txt");
                InitializeObjectAttributes(&oa, &pth, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
                if (NT_SUCCESS(ZwCreateFile(&fh, FILE_APPEND_DATA | SYNCHRONIZE, &oa, &iosb, NULL,
                        FILE_ATTRIBUTE_NORMAL, 0, FILE_OPEN_IF,
                        FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
                    ZwWriteFile(fh, NULL, NULL, NULL, &iosb, (PVOID)line, (ULONG)len, NULL, NULL);
                    ZwClose(fh);
                }
            }
        }
#endif
    }

    // 探测 _KPROCESS.DirectoryTableBase 偏移 (PFN 扫描无命中时的回退路径)
    Mdv2MemProbeDirectoryTableBaseOffset();

    // 注册分配跟踪的进程退出清理回调 (失败不影响主功能)
    RegisterAllocCleanup();

#if MDV2_DBG_PRINT_ENABLED
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[KM] Memory initialized\n");
#endif

    return STATUS_SUCCESS;
}

VOID
Mdv2MemoryUninitialize(VOID)
{
    // 注销进程退出回调 + 释放全部跟踪的系统视图/节引用, 再解除 DirBase 缓存
    UnregisterAllocCleanup();
    CleanupAllocTracking();

    // DirBase 按进程缓存的 EPROCESS 引用全部解除
    Mdv2DirbaseCacheUninitialize();

    if (g_mem_ranges) {
        ExFreePool(g_mem_ranges);
        g_mem_ranges = NULL;
    }
    g_memory_initialized = FALSE;
}

static ULONG64
Mdv2MemGetKernelBase(VOID)
{
    ULONG64 idt_base = *(PULONG64)(__readgsqword(0x18) + 0x38);
    ULONG64 desc0 = *(PULONG64)(idt_base);
    ULONG64 desc1 = *(PULONG64)(idt_base + 8);
    ULONG64 isr_base = ((desc0 >> 32) & 0xFFFF0000) + (desc0 & 0xFFFF) + (desc1 << 32);
    ULONG64 align_base = isr_base & 0xFFFFFFFFFFFFF000;

    // 下探边界: ntoskrnl 基址必在 ISR 之下, 距离远小于 32MB; 且逐页校验可读,
    // 避免无界下探至未映射内存触发缺页蓝屏 (原实现为 for(;;) 无终止条件)。
    const ULONG64 kMaxDescend = 0x2000000;
    ULONG64 floor_base = (isr_base > kMaxDescend) ? (isr_base - kMaxDescend) : 0;

    for (; align_base > floor_base; align_base -= 0x1000) {
        if (!Mdv2MemIsKernelVaReadable((PVOID)align_base)) {
            break;
        }
        for (PUCHAR search = (PUCHAR)align_base; search < (PUCHAR)align_base + 0xFF9; search++) {
            // 匹配 lea rbx,[rip+disp32] (48 8D 1D) —— 操作码编译期加密，去明文特征
            if (search[0] == ((UCHAR)(0x48)) && search[1] == ((UCHAR)(0x8D)) &&
                search[2] == ((UCHAR)(0x1D)) && search[6] == ((UCHAR)(0xFF))) {
                LONG rel_offset = *(PLONG)(search + 3);
                ULONG64 address = (ULONG64)(search + rel_offset + 7);
                if ((address & 0xFFF) == 0) {
                    if (*(PUSHORT)address == MDV2_PROT_MAGIC_MZ) {   // 'MZ' DOS 魔数 (编译期加密)
                        return address;
                    }
                }
            }
        }
    }
    return 0;
}

static ULONG64
Mdv2MemSearchPattern(PVOID ModuleBase, PCSTR Section, PCSTR Pattern)
{
    if (!ModuleBase) return 0;

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ModuleBase;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((ULONG_PTR)ModuleBase + dos->e_lfanew);
    PIMAGE_SECTION_HEADER sections = (PIMAGE_SECTION_HEADER)(nt + 1);

    ULONG_PTR range_start = 0, range_end = 0;
    for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (RtlCompareMemory(sections[i].Name, Section, sizeof(sections[i].Name)) == sizeof(sections[i].Name)
            || Mdv2StrAeq((PCSTR)sections[i].Name, Section)) {
            range_start = (ULONG_PTR)ModuleBase + sections[i].VirtualAddress;
            range_end = range_start + sections[i].Misc.VirtualSize;
            break;
        }
    }

    if (range_start == 0) return 0;

    for (ULONG_PTR cur = range_start; cur < range_end; cur++) {
        PCSTR pat = Pattern;
        ULONG_PTR first_match = 0;

        while (*pat) {
            if (*(PUCHAR)pat == '?') {
                if (!first_match) first_match = cur;
                pat += 3;
                cur++;
                continue;
            }

            UCHAR expected = (UCHAR)((((pat[0] >= 'A' && pat[0] <= 'F') || (pat[0] >= 'a' && pat[0] <= 'f')) ? 
                                    (pat[0] & ~0x20) - 'A' + 0xA : 
                                    (pat[0] - '0')) << 4 |
                                   (((pat[1] >= 'A' && pat[1] <= 'F') || (pat[1] >= 'a' && pat[1] <= 'f')) ? 
                                    (pat[1] & ~0x20) - 'A' + 0xA : 
                                    (pat[1] - '0')));

            if (*(PUCHAR)cur == expected) {
                if (!first_match) first_match = cur;
                if (!pat[2]) return first_match;
                pat += 3;
                cur++;
            } else {
                // 失配: 回退到本轮匹配起点, 交由外层 for 前进一个字节重新开始。
                // 原实现仅重置 pat/first_match 而不推进 cur, 会在首个失配字节上永久自旋。
                if (first_match) cur = first_match;
                break;
            }
        }
    }
    return 0;
}

static VOID
Mdv2MemInitializePageTables(VOID)
{
    if (!g_kernel_base) return;

    // Find MmPfnDatabase pattern: B9 ? ? ? ? 48 8B 05 ? ? ? ? 48 89 43 18
    // 文本 pattern 编译期 XOR 加密，镜像内无明文特征串，运行时解码到栈。
    ULONG64 search = Mdv2MemSearchPattern((PVOID)g_kernel_base,
        ".text",
        "B9 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 48 89 43 18");
    if (search) {
        search += 5;
        ULONG64 resolved = search + *(PLONG)(search + 3) + 7;
        g_mm_pfn_database = *(PULONG64)resolved;
    }

    // Find MiState offset pattern: 20 41 5E C3 CC 48 2B 1D ? ? ? ? 48 C1 EB 04 48 FF C3 EB 81
    ULONG64 qword_func = Mdv2MemSearchPattern((PVOID)g_kernel_base,
        ".text",
        "20 41 5E C3 CC 48 2B 1D ?? ?? ?? ?? 48 C1 EB 04 48 FF C3 EB 81");
    if (qword_func) {
        qword_func += 8;
        if (Mdv2MemIsKernelVaReadable((PVOID)qword_func)) {
            LONG offset = *(PLONG)qword_func;
            g_qword = *(PULONG64)(qword_func + offset + 4);
        }
    }
}

// 解码 _MMPFN.ListEntry 首 qword 中编码的 EPROCESS。
// 依据 24H2 实测 (nt!MiSetPageTablePfnBuddy+0x59 写入逻辑):
//     A   = v << 1              (v = ((Eprocess - Base) >> 4) + 1)
//     new = ((A ^ old) & 0xFFFFFFFF00000001) ^ A
// 展开后: 位 0 与位 32-63 保留该项旧值, 只有位 1-31 承载 v。
// 故解码必须先掩掉 24H2 新增的这一保留区再右移。旧实现额外用 "big" 分支
// OR 位 32 —— 位 32 已属保留区, 会污染结果, 已删除。
// Base = *(MiState + 0xC078), 由 Mdv2MemInitializePageTables 解析进 g_qword。
static ULONG64
Mdv2MemDecodePfnEprocess(ULONG64 Raw, ULONG64 Base)
{
    if (!Raw || !Base) {
        return 0;
    }

    ULONG64 v = (Raw & ~0xFFFFFFFF00000001ULL) >> 1;
    if (v == 0) {
        return 0;
    }

    return ((v - 1) << 4) + Base;
}

// 探测 _KPROCESS.DirectoryTableBase 偏移:
// 内核态 __readcr3() 取到的就是当前进程的 DirectoryTableBase, 故在当前进程
// _KPROCESS 头部扫出等于该值的字段即为偏移 (26100 实测 = 0x28)。
static VOID
Mdv2MemProbeDirectoryTableBaseOffset(VOID)
{
    ULONG64 cr3 = Mdv2MemNormalizeCr3(__readcr3());
    if (!cr3) {
        return;
    }

    PEPROCESS cur = PsGetCurrentProcess();
    for (ULONG off = 0; off + sizeof(ULONG64) <= 0x400; off += sizeof(ULONG64)) {
        if (*(PULONG64)((PUCHAR)cur + off) == cr3) {
            g_dtb_offset = off;
            return;
        }
    }
}

// 回退路径: 直读 _KPROCESS.DirectoryTableBase。
// 必要性 (26100 实测): System (pid 4) 走的是系统共享的内核页表, 其 PML4 页的
// _MMPFN.ListEntry 只编码哨兵值 1、不编码 EPROCESS, PFN 扫描对它必然无命中。
static ULONG64
Mdv2MemResolveDirBaseByDtb(PEPROCESS Target)
{
    if (!Target || !g_dtb_offset) {
        return 0;
    }
    return Mdv2MemNormalizeCr3(*(PULONG64)((PUCHAR)Target + g_dtb_offset));
}

// 手动从 PFN 数据库遍历，解码 _MMPFN.ListEntry 得到 EPROCESS，
// 与目标 EPROCESS 比对，命中即返回 pfn << 12 作为规范化 DirBase
// (页表页的归属 EPROCESS 就编码在该页自身的 PFN 项里)。
// 自身 CR3 与指定 Pid 的 CR3 共用此核心逻辑，仅目标 EPROCESS 来源不同。
static ULONG64
Mdv2MemResolveDirBaseByEprocess(PEPROCESS Target)
{
    if (!Target) {
        return 0;
    }

    PPHYSICAL_MEMORY_RANGE mem_ranges = g_mem_ranges;
    if (mem_ranges && g_mm_pfn_database && g_qword) {
        // PFN 库是非分页连续内存, 首元素可读即整库可读 (pfn 由物理内存范围收口)
        // —— 逐项 MmIsAddressValid 的百万级调用改一次性判读 (§13.50 ②)
        if (!Mdv2MemIsKernelVaReadable((PVOID)g_mm_pfn_database)) {
            return FALSE;
        }
        for (ULONG i = 0; mem_ranges[i].BaseAddress.QuadPart != 0 || mem_ranges[i].NumberOfBytes.QuadPart != 0; i++) {
            ULONG64 start_pfn = mem_ranges[i].BaseAddress.QuadPart >> 12;
            ULONG64 end_pfn = start_pfn + (mem_ranges[i].NumberOfBytes.QuadPart >> 12);

            for (ULONG64 pfn = start_pfn; pfn < end_pfn; pfn++) {
                PVOID mmpfn = (PVOID)(g_mm_pfn_database + ((ULONG32)(0x30)) * pfn);

                ULONG64 flink = *(PULONG64)mmpfn; // ListEntry.Flink
                if (flink == 0) continue;

                if ((ULONG64)Target == Mdv2MemDecodePfnEprocess(flink, g_qword)) {
                    return pfn << 12;  // DirBase 已是规范化的物理基址
                }
            }
        }
    }

    // PFN 扫描无命中 (页表页不编码归属进程, 如 System) → 回退直读 DTB
    return Mdv2MemResolveDirBaseByDtb(Target);
}

// ---------------------------------------------------------------------------
// DirBase 按进程缓存
//
// ResolveDirBaseByEprocess 要扫整个 PFN 数据库 (百万级条目 × MmIsAddressValid),
// 每次自取 DirBase 都会调本函数 —— 不缓存则高频读路径 (对象图遍历/
// 帧诊断) 实际不可用。
// 语义: 进程不重启 DirBase 不变 → 每个 Pid 解析一次后永久缓存。
// 条目持有 EPROCESS 引用: 引用存活期间对象不会被回收, 天然排除「Pid 复用导
// 致新旧进程撞同一个缓存项」的脏读; 进程退出后由替换/LRU 解除引用。
// ---------------------------------------------------------------------------

#define MDV2_DIRBASE_CACHE_SLOTS 64

typedef struct _MDV2_DIRBASE_CACHE_ENTRY {
    ULONG     pid;
    ULONG64   dirbase;
    PEPROCESS process;   // 引用持有 (NULL = 空槽)
} MDV2_DIRBASE_CACHE_ENTRY;

static MDV2_DIRBASE_CACHE_ENTRY s_dirbase_cache[MDV2_DIRBASE_CACHE_SLOTS] = {0};
static ULONG s_dirbase_cache_next = 0;   // 环形替换游标
// (审查并发.2 修正) 缓存表自旋锁: Get (主循环/dump)/Put/Invalidate (进程退出回调)
// 三侧并发 —— 无锁时引用移交与失效可对同一 EPROCESS 双重解引用 (UAF)。
// Find 本身不加锁, 由调用方持锁调用。ObDereference 在 DISPATCH 合法。
static KSPIN_LOCK s_dirbase_cache_lock = 0;

// 前置声明 (死进程标记表, 定义在 DirbaseCacheUninitialize 之后)
static BOOLEAN Mdv2IsProcessDead(ULONG Pid);

// 命中返回槽位下标, 未命中返回 -1
static LONG
Mdv2DirbaseCacheFind(ULONG Pid)
{
    for (ULONG i = 0; i < MDV2_DIRBASE_CACHE_SLOTS; i++) {
        if (s_dirbase_cache[i].process && s_dirbase_cache[i].pid == Pid) {
            return (LONG)i;
        }
    }
    return -1;
}

// 写入/更新槽位。process 的引用所有权移交给缓存 (调用方不再解引用)。
// 返回 FALSE = 拒绝缓存 (死进程), 引用仍归调用方 (须自行解引用)。
static BOOLEAN
Mdv2DirbaseCachePut(ULONG Pid, ULONG64 DirBase, PEPROCESS Process)
{
    // 死进程的 CR3 是野指针 (地址空间已拆除), 拒绝入缓存
    if (Mdv2IsProcessDead(Pid)) {
        return FALSE;
    }

    KIRQL db_irql;
    KeAcquireSpinLock(&s_dirbase_cache_lock, &db_irql);
    LONG idx = Mdv2DirbaseCacheFind(Pid);

    if (idx >= 0) {
        // 已有同 Pid 条目 (不同 EPROCESS 理论不可能, 引用保证): 直接刷新
        if (s_dirbase_cache[idx].process != Process) {
            ObDereferenceObject(s_dirbase_cache[idx].process);
            s_dirbase_cache[idx].process = Process;   // 引用移交
        }
        s_dirbase_cache[idx].dirbase = DirBase;
        KeReleaseSpinLock(&s_dirbase_cache_lock, db_irql);
        return TRUE;
    }

    // 空槽优先, 满则环形替换最老条目
    ULONG slot = MDV2_DIRBASE_CACHE_SLOTS;
    for (ULONG i = 0; i < MDV2_DIRBASE_CACHE_SLOTS; i++) {
        if (!s_dirbase_cache[i].process) {
            slot = i;
            break;
        }
    }
    if (slot == MDV2_DIRBASE_CACHE_SLOTS) {
        slot = s_dirbase_cache_next % MDV2_DIRBASE_CACHE_SLOTS;
        s_dirbase_cache_next++;
        if (s_dirbase_cache[slot].process) {
            ObDereferenceObject(s_dirbase_cache[slot].process);
            s_dirbase_cache[slot].process = NULL;
        }
    }
    s_dirbase_cache[slot].pid = Pid;
    s_dirbase_cache[slot].dirbase = DirBase;
    s_dirbase_cache[slot].process = Process;   // 引用移交
    KeReleaseSpinLock(&s_dirbase_cache_lock, db_irql);
    return TRUE;
}

VOID
Mdv2DirbaseCacheUninitialize(VOID)
{
    KIRQL db_irql;
    KeAcquireSpinLock(&s_dirbase_cache_lock, &db_irql);
    for (ULONG i = 0; i < MDV2_DIRBASE_CACHE_SLOTS; i++) {
        if (s_dirbase_cache[i].process) {
            ObDereferenceObject(s_dirbase_cache[i].process);
            s_dirbase_cache[i].process = NULL;
        }
        s_dirbase_cache[i].pid = 0;
        s_dirbase_cache[i].dirbase = 0;
    }
    s_dirbase_cache_next = 0;
    KeReleaseSpinLock(&s_dirbase_cache_lock, db_irql);
}

// ============================================================================
// 死进程标记表 (AllocProcessNotify 维护)
//
// 必要性: 进程退出后地址空间被拆除, 但 EPROCESS 对象因引用滞留 (缓存持有的
// 引用也滞留)。此时对该 pid 的 GetDirBase 会命中缓存/新鲜查找, 交付已拆除
// 地址空间的陈旧 CR3 —— 用它走表 = 读已释放/被复用的页表页 = 野读/野写。
// 实测: explorer 注入后 explorer 退出, 帧循环继续经陈旧 CR3 写帧。
//
// 时序: PsSetCreateProcessNotifyRoutine 的 create=FALSE 回调在 PspExitProcess
// (最后线程退出, 地址空间拆除之前) 触发 —— 回调里失效缓存 + 标记死 pid,
// 之后对该 pid 的一切 GetDirBase 拒绝, 窗口闭合。
// create=TRUE 回调清死标记 (pid 可能被新进程复用)。
// ============================================================================
#define MDV2_DEAD_PID_SLOTS  64
static struct {
    ULONG pid;
    ULONG epoch;      // pid 复用区分: 新进程创建时 epoch++, 同 epoch 的死标记才有效
} s_dead_pids[MDV2_DEAD_PID_SLOTS] = {0};
static ULONG s_dead_pids_next = 0;
static volatile ULONG s_create_epoch = 0;

static VOID
Mdv2MarkProcessDead(ULONG Pid){
    ULONG idx = s_dead_pids_next % MDV2_DEAD_PID_SLOTS;
    s_dead_pids_next++;
    s_dead_pids[idx].pid = Pid;
    s_dead_pids[idx].epoch = s_create_epoch;
}

static VOID
Mdv2UnmarkProcessDead(ULONG Pid)
{
    for (ULONG i = 0; i < MDV2_DEAD_PID_SLOTS; i++) {
        if (s_dead_pids[i].pid == Pid && s_dead_pids[i].epoch == s_create_epoch) {
            s_dead_pids[i].pid = 0;
        }
    }
}

static BOOLEAN
Mdv2IsProcessDead(ULONG Pid)
{
    ULONG epoch = s_create_epoch;
    for (ULONG i = 0; i < MDV2_DEAD_PID_SLOTS; i++) {
        if (s_dead_pids[i].pid == Pid && s_dead_pids[i].epoch == epoch) {
            return TRUE;
        }
    }
    return FALSE;
}

// 进程退出: DirBase 缓存条目失效 (引用一并释放)
static VOID
Mdv2DirbaseCacheInvalidate(ULONG Pid)
{
    KIRQL db_irql;
    KeAcquireSpinLock(&s_dirbase_cache_lock, &db_irql);
    LONG idx = Mdv2DirbaseCacheFind(Pid);
    if (idx >= 0) {
        if (s_dirbase_cache[idx].process) {
            ObDereferenceObject(s_dirbase_cache[idx].process);
        }
        s_dirbase_cache[idx].process = NULL;
        s_dirbase_cache[idx].pid = 0;
        s_dirbase_cache[idx].dirbase = 0;
    }
    KeReleaseSpinLock(&s_dirbase_cache_lock, db_irql);
}

// 死 pid 查询 (dump 层自己的 CR3 缓存用它做命中校验: pid 复用后不校验会 dump
// 错进程 —— mem 层的拒绝被 dump 层缓存整个绕过了, 审查并发.4)
BOOLEAN
Mdv2MemIsPidDead(_In_ ULONG Pid)
{
    return Pid != 0 ? Mdv2IsProcessDead(Pid) : FALSE;
}

NTSTATUS
Mdv2MemGetDirBase(
    _In_ ULONG Pid,
    _Out_ PULONG64 DirBase
    )
{
    if (!DirBase) {
        return STATUS_INVALID_PARAMETER;
    }

    // 死进程: 已退出进程的地址空间已拆除, 其 CR3 (无论缓存还是新鲜解析) 都是
    // 野指针 —— 拒绝交付, 走表 = 野读/野写 (见死进程标记表注释)
    if (Pid != 0 && Mdv2IsProcessDead(Pid)) {
        return STATUS_PROCESS_IS_TERMINATING;
    }

    // 命中: 进程不重启 DirBase 不变, 直接返回缓存值 (零内核内存读)
    {
        KIRQL db_irql;
        KeAcquireSpinLock(&s_dirbase_cache_lock, &db_irql);
        LONG idx = Mdv2DirbaseCacheFind(Pid);
        NTSTATUS hit = STATUS_NOT_FOUND;
        if (idx >= 0) {
            *DirBase = s_dirbase_cache[idx].dirbase;
            hit = STATUS_SUCCESS;
        }
        KeReleaseSpinLock(&s_dirbase_cache_lock, db_irql);
        if (NT_SUCCESS(hit)) {
            return hit;
        }
    }

    PEPROCESS target_eprocess = NULL;
    BOOLEAN need_deref = FALSE;

    if (Pid == 0) {
        // 当前进程 (System): 直接用 PsGetCurrentProcess，无需查找/解引用
        target_eprocess = PsGetCurrentProcess();
    } else {
        // 手动引擎查 EPROCESS (ActiveProcessLinks 直走, 天然免疫 hook ——
        // 原「检测→还原→调用」封装已无必要, §13.50 审计项③)
        NTSTATUS status = Mdv2MemEprocRefByPid(Pid, &target_eprocess);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        need_deref = TRUE;
    }

    ULONG64 cr3 = Mdv2MemResolveDirBaseByEprocess(target_eprocess);

    // 首次解析成功 → 永久缓存 (引用移交给缓存, 不计 need_deref)
    if (cr3 && Pid != 0 && target_eprocess) {
        if (Mdv2DirbaseCachePut(Pid, cr3, target_eprocess)) {
            need_deref = FALSE;
        }
        // Put 拒绝 (死进程竞态): 引用仍归本函数, 走 need_deref 路径释放
    }

    if (need_deref) {
        ObDereferenceObject(target_eprocess);
    }

    if (!cr3) {
        return STATUS_NOT_FOUND;
    }

    *DirBase = cr3;
    return STATUS_SUCCESS;
}

// 校验物理地址是否落在有效物理内存范围内
static BOOLEAN
Mdv2MemIsValidPhysicalRange(ULONG64 PhysAddr, SIZE_T Size)
{
    if (!g_mem_ranges) {
        return FALSE;
    }

    for (ULONG i = 0;
         g_mem_ranges[i].BaseAddress.QuadPart != 0 ||
         g_mem_ranges[i].NumberOfBytes.QuadPart != 0;
         i++) {
        ULONG64 base = g_mem_ranges[i].BaseAddress.QuadPart;
        ULONG64 end = base + g_mem_ranges[i].NumberOfBytes.QuadPart;

        if (PhysAddr >= base && (PhysAddr + Size) <= end) {
            return TRUE;
        }
    }
    return FALSE;
}

// ---------------------------------------------------------------------------
// PTE 重映射写窗口 (§13.51 ④ 根因修复)
//
// 事故 (v7 真机 dump 定案): 帧写目标是 explorer 的【用户页 = 普通 RAM】,
// WritePhysicalRaw 快路径 (MmGetVirtualForPhysical) 对用户页返回用户 VA 被拒
// → 回退 MmMapIoSpaceEx。而 MmMapIoSpaceEx 的契约是【设备 I/O 空间】, 拿它
// 映射普通 RAM 页 = 26100 MM 的 bad-mapper 检测目标 → ShowBadMapper →
// 0x1A MEMORY_MANAGEMENT (Arg1=0x1233, Arg2=违例 PFN)。映射频繁 (每帧几十页)
// 故"时好时坏", v9 (NtWriteVirtualMemory) 不崩是因为完全绕开了该回退路径。
//
// 手动替代 = 自映射 PTE 窗口:
//   1) 池分配一页做草稿窗; 扫当前 PML4 找【自映射项】(PML4E 的 PFN == CR3 的
//      PFN) —— 该项使整张页表自身映射进内核 VA, 任意 VA 的 PTE 地址 = 纯算术;
//   2) 双重印证: 草稿页 PTE (自映射直读) 的 PFN 必须等于 CR3 四级译址的 PFN;
//   3) 每次写: 改草稿 PTE 的物理页框 (保留属性位) → invlpg → 经草稿 VA 拷贝
//      → 恢复原 PTE → invlpg。spinlock 序列化, 全程零新内核 API。
// ---------------------------------------------------------------------------

// 初始化: 建立草稿窗 + 解析自映射 PTE 地址 (仅 PASSIVE, core init 调一次)
static VOID
Mdv2MemInitPteWindow(VOID)
{
    ULONG step = 0;                                 // 诊断: 在哪一步退出
    ULONG64 d_cr3 = 0, d_pml4e1ed = 0;
    LONG d_self_idx = -2;                           // -2 = 未走到扫描, -1 = 扫描未命中
    ULONG d_self_cand = 0;                          // 候选数 (PFN == CR3 的 PML4E 个数)
    ULONG64 d_cand_pte = 0, d_cand_pfn = 0;         // 首候选的 PTE 读数 / CR3 译址 PFN

    do {
        g_pte_win_va = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, PAGE_SIZE, MDV2_MEM_TAG);
        if (!g_pte_win_va) {
            step = 1;
            break;
        }

        // 1. 读当前 PML4 页 (RAM, MmCopyMemory 合法), 找自映射项
        ULONG64 cr3 = Mdv2MemNormalizeCr3(__readcr3());
        if (!cr3) {
            step = 2;
            break;
        }
        ULONG64 pml4_page[512];
        if (!Mdv2MemReadPhysicalRaw(cr3, pml4_page, sizeof(pml4_page))) {
            step = 3;
            break;
        }
        ULONG64 cr3_pfn = cr3 >> 12;
        LONG self_idx = -1;
        d_cr3 = cr3;
        d_pml4e1ed = pml4_page[0x1ED];              // 诊断: 规范位点的原始值 (扫描未命中也要看)
        // 2. 候选必须是【高半区】的自映射项, 且逐个做完整双重印证
        //
        //    ⚠️ 26200 真机教训: 旧实现"第一个 PFN == CR3 命中的就信" → 命中
        //    idx=443 是撞出来的假阳性 (该 PML4E 的页框恰好与 PML4 同页), 直读
        //    PTE 的 PFN 与 CR3 四级译址不一致 (step=9) → 整个写窗口被废 →
        //    Mdv2MemWritePhysicalRaw 恒 FALSE → 帧/水印全写不进去 (GUI 不显示)。
        //    现在: 收集全部 PFN 命中项, 每个都验"PTE present + PFN == 译址 PFN",
        //    第一个通过的才算自映射。诊断把候选数与首候选读数一起落盘。
        for (ULONG i = 0x100; i < 512; i++) {
            if (!(pml4_page[i] & 1)) {
                continue;
            }
            if (((pml4_page[i] & MDV2_ADDR_MASK_4K) >> 12) != cr3_pfn) {
                continue;
            }
            d_self_cand++;
            ULONG64 cand_pte = 0xFFFF000000000000ULL + ((ULONG64)i << 39) +
                (((ULONG64)(ULONG_PTR)g_pte_win_va >> 9) & 0x7FFFFFFFF8ULL);
            ULONG64 cand_val = 0;
            __try {
                cand_val = *(PULONG64)cand_pte;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                continue;
            }
            if (!(cand_val & 1)) {
                continue;
            }
            ULONG64 cand_gpa = 0;
            if (!Mdv2MemTranslateGvaToGpa(cr3, (ULONG64)(ULONG_PTR)g_pte_win_va, &cand_gpa, 0)) {
                continue;
            }
            if (d_self_cand == 1) {                 // 只留首候选读数 (诊断)
                d_cand_pte = cand_val;
                d_cand_pfn = cand_gpa >> 12;
            }
            if (((cand_val & MDV2_ADDR_MASK_4K) >> 12) != (cand_gpa >> 12)) {
                continue;
            }
            self_idx = (LONG)i;
            g_pte_win_pte = (PULONG64)cand_pte;
            g_pte_win_old = cand_val;
            g_pte_window_ok = TRUE;
            break;
        }
        d_self_idx = self_idx;
        if (self_idx < 0) {
            // 无任何可用自映射 (或全部印证失败): 窗口不启用, 上层拒绝物理写
            step = (d_self_cand == 0) ? 4 : 9;
            break;
        }
        break;
    } while (FALSE);

    if (!g_pte_window_ok && g_pte_win_va) {
        ExFreePoolWithTag(g_pte_win_va, MDV2_MEM_TAG);
        g_pte_win_va = NULL;
    }

#if MDV2_FILE_DIAG
    {
        CHAR line[192];
        size_t len = 0;
        // step: 0=成功 1=alloc 2=cr3 3=pml4读 4=无候选 9=候选全印证失败
        RtlStringCbPrintfA(line, sizeof(line),
                          "ptewin-ok=%u pte=%p old=%llx step=%u cr3=%llx idx=%ld "
                          "pml4e1ed=%llx cand=%lu cpte=%llx cpfn=%llx\r\n",
                          (unsigned)g_pte_window_ok, (PVOID)g_pte_win_pte, g_pte_win_old,
                          step, d_cr3, d_self_idx, d_pml4e1ed,
                          d_self_cand, d_cand_pte, d_cand_pfn);
        if (NT_SUCCESS(RtlStringCbLengthA(line, sizeof(line), &len))) {
            HANDLE fh = NULL;
            UNICODE_STRING pth;
            OBJECT_ATTRIBUTES oa;
            IO_STATUS_BLOCK iosb = {0};
            RtlInitUnicodeString(&pth, L"\\SystemRoot\\mdv2verify.txt");
            InitializeObjectAttributes(&oa, &pth, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
            if (NT_SUCCESS(ZwCreateFile(&fh, FILE_APPEND_DATA | SYNCHRONIZE, &oa, &iosb, NULL,
                    FILE_ATTRIBUTE_NORMAL, 0, FILE_OPEN_IF,
                    FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
                ZwWriteFile(fh, NULL, NULL, NULL, &iosb, (PVOID)line, (ULONG)len, NULL, NULL);
                ZwClose(fh);
            }
        }
    }
#endif
}

// 窗口写: 逐 4KB 页重映射草稿 PTE 后拷贝。调用前必须已过物理范围校验。
// IRQL: spinlock 自动升 DISPATCH (兼防线程迁移); 窗内只碰非分页内存。
static BOOLEAN
Mdv2MemPteWindowWrite(
    _In_ ULONG64 PhysAddr,
    _In_ const VOID* Buffer,
    _In_ SIZE_T Size
    )
{
    const UCHAR* src = (const UCHAR*)Buffer;
    SIZE_T done = 0;
    BOOLEAN ok = TRUE;

    KIRQL old_irql;
    KeAcquireSpinLock(&g_pte_win_lock, &old_irql);

    while (done < Size) {
        ULONG64 page_base = (PhysAddr + done) & ~0xFFFULL;   // 物理页基址
        ULONG  page_off   = (ULONG)((PhysAddr + done) & 0xFFF);
        SIZE_T chunk      = PAGE_SIZE - page_off;
        if (chunk > Size - done) {
            chunk = Size - done;
        }

        // 只换物理页框, 保留草稿页 PTE 的属性位 (P/RW/U-S/缓存/NX)
        *g_pte_win_pte = page_base | (g_pte_win_old & 0xFFF);
        KeMemoryBarrier();
        __invlpg(g_pte_win_va);

        __try {
            RtlCopyMemory(g_pte_win_va + page_off, src + done, chunk);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            ok = FALSE;
        }

        *g_pte_win_pte = g_pte_win_old;                      // 恢复草稿页
        KeMemoryBarrier();
        __invlpg(g_pte_win_va);

        if (!ok) {
            break;
        }
        done += chunk;
    }

    KeReleaseSpinLock(&g_pte_win_lock, old_irql);
    return ok;
}

// 只读物理内存: 使用 MmCopyMemory (MM_COPY_MEMORY_PHYSICAL)
// 避免 MmMapIoSpace 映射页表页导致 STATUS_CONFLICTING_ADDRESSES / 0x1233
BOOLEAN
Mdv2MemReadPhysicalRaw(
    _In_ ULONG64 PhysAddr,
    _Out_ PVOID Buffer,
    _In_ SIZE_T Size
    )
{
    if (!Buffer || Size == 0) {
        return FALSE;
    }

    // ⚠️ 物理地址范围校验: 调用方 (模块枚举/全量 dump) 的物理地址是【从 PTE 推出来的】,
    //    只要有一个是垃圾 (transition 标记但内容为垃圾位), MmCopyMemory 读它就会
    //    MiSystemFault → 直接 0x50 (__try 挡不住, 真机 dump 实证)。读和写一样必须
    //    先卡范围 —— 这是全项目物理读的唯一咽喉点。
    if (!Mdv2MemIsValidPhysicalRange(PhysAddr, Size)) {
        return FALSE;
    }

    // 页表页、MMIO/固件区域读取需要谨慎，先做范围校验
    // 注: 页表页属于普通物理内存，范围校验放行；MMIO 由 MmCopyMemory 返回错误处理
    MM_COPY_ADDRESS addr = {0};
    addr.PhysicalAddress.QuadPart = PhysAddr;

    SIZE_T bytes_read = 0;
    NTSTATUS status = MmCopyMemory(Buffer, addr, Size, MM_COPY_MEMORY_PHYSICAL, &bytes_read);

    return (NT_SUCCESS(status) && bytes_read == Size);
}

// 写物理内存: 内核 VA 快路径 (MmGetVirtualForPhysical) → PTE 重映射窗口。
// RAM 页一律不落 MmMapIoSpaceEx (0x1A 0x1233, v7 定案); 窗口不可用即拒绝。
BOOLEAN
Mdv2MemWritePhysicalRaw(
    _In_ ULONG64 PhysAddr,
    _In_ PVOID Buffer,
    _In_ SIZE_T Size
    )
{
    if (!Buffer || Size == 0) {
        return FALSE;
    }

    // 写操作必须限定在有效物理内存内，禁止写页表页以外的任意 MMIO
    if (!Mdv2MemIsValidPhysicalRange(PhysAddr, Size)) {
        return FALSE;
    }

    // 快速路径: 该物理页在【内核系统空间】有映射时直接写 —— 不占系统 PTE、
    // 不做 map/unmap、无 TLB 抖动。
    //
    // ⚠️ 必须校验返回的是内核 VA! 对目标进程的用户页 (我们的帧/控制块页就是),
    //    MmGetVirtualForPhysical 会返回该页在【那个进程地址空间里】的用户 VA;
    //    内核此刻跑在系统进程上下文, 直接写这个地址 = 往系统进程的用户空间写
    //    → 0x1A MEMORY_MANAGEMENT (Arg1=0x4477, 真机 dump 实证, 首次部署即崩)。
    //    只接受半区以上的内核地址, 其余 (用户页) 走下面的 PTE 窗口。
    {
        PVOID direct = MmGetVirtualForPhysical(*(PHYSICAL_ADDRESS*)&PhysAddr);
        if (direct != NULL && (ULONG64)direct >= 0xFFFF800000000000ULL) {
            BOOLEAN ok = TRUE;
            __try {
                RtlCopyMemory(direct, Buffer, Size);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                ok = FALSE;
            }
            if (ok) return TRUE;
        }
    }

    // PTE 重映射窗口: RAM 页的唯一手写通道 (§13.51 ④)。
    // 上面 IsValidPhysicalRange 已确保目标是普通 RAM —— MmMapIoSpaceEx 对 RAM 页
    // 是契约违规 (ShowBadMapper → 0x1A 0x1233, v7 真机 dump 定案), 旧兜底等于
    // 把崩溃路径留在代码里。窗口不可用 (初始化失败) 时宁可拒绝写, 让上层
    // 重试/降级, 绝不带病写。
    if (g_pte_window_ok) {
        return Mdv2MemPteWindowWrite(PhysAddr, Buffer, Size);
    }
    return FALSE;
}

// 规范化 CR3: 清除低 12 位 (PCID/控制位)，保留物理基址 (兼容 LA57)
static ULONG64
Mdv2MemNormalizeCr3(
    _In_ ULONG64 RawCr3
    )
{
    ULONG64 cr3 = RawCr3;
    cr3 &= ~0xFFFULL;                    // 清除低 12 位
    cr3 &= MDV2_ADDR_MASK_4K;            // 保留物理基址范围，兼容 LA57
    return cr3;
}

// GVA -> GPA 完整四级页表遍历
// 显式处理 LA57 掩码、1GB/2MB 大页、Present 位；最终地址用 | 合成
// ---------------------------------------------------------------------------
// 原型 PTE 兜底:
// 硬件走表失败 (PTE 未建/prototype/transition) 时经 VAD 树走 prototype PTE。
// 覆盖 section 映射内存 (含刚提交、目标进程未触碰的页); 私有 demand-zero 页
// 无 prototype PTE, 失败是正确行为。Pid==0 (纯 CR3 场景) 不走兜底。
// ---------------------------------------------------------------------------
static PVOID Mdv2MemGetProcessVadRoot(HANDLE Pid);
static ULONG64 Mdv2MemTranslateByPrototypePte(PMMVAD VadRoot, ULONG64 VirtualAddress, ULONG64 PageOffset);

// 取目标进程 VAD 树根。偏移取档位表唯一真值 (vad_root==0 = 本档未定值 → 跳过兜底)。
// ⚠️ 2026-11-09: 旧实现自带 ">=22000 ? 0x558 : 0x7d8" 的硬编码判断 —— 但 22000 的
//    0x558 是 Session 指针, 拿它当 VAD 根去走树 = 在随机对象上按 MMVAD 布局读写,
//    轻则读失败, 重则踩坏页蓝屏。现在偏移只认档位表, 且取出后还要过【结构校验】:
//    根必须是可读内核 VA, 且首个节点形似 MMVAD_SHORT (VPN 区间自洽、左右子树是
//    0 或内核 VA) —— 档位值万一漂移, 这里直接放弃兜底而不是带病走树。
static BOOLEAN
Mdv2MemVadNodeLooksSane(
    _In_ PMMVAD Node
    )
{
    if (!Node || (ULONG64)Node < 0xFFFF800000000000ULL ||
        !mem::Mdv2MemIsKernelVaReadable(Node)) {
        return FALSE;
    }
    ULONG64 start = ((ULONG64)Node->Core.StartingVpn |
                     ((ULONG64)Node->Core.StartingVpnHigh << 32));
    ULONG64 end   = ((ULONG64)Node->Core.EndingVpn |
                     ((ULONG64)Node->Core.EndingVpnHigh << 32));
    if (start > end || end > 0x40000000ULL) {     // 1TB / 4K = 0x40000000 页
        return FALSE;
    }
    PVOID left  = Node->Core.VadNode.Left;
    PVOID right = Node->Core.VadNode.Right;
    if (left && ((ULONG64)left < 0xFFFF800000000000ULL)) {
        return FALSE;
    }
    if (right && ((ULONG64)right < 0xFFFF800000000000ULL)) {
        return FALSE;
    }
    return TRUE;
}

static PVOID
Mdv2MemGetProcessVadRoot(HANDLE Pid)
{
    PEPROCESS proc = NULL;
    PVOID root = NULL;
    MDV2_EPROCESS_OFFSETS off = { 0 };
    __try {
        if (!NT_SUCCESS(Mdv2GetEprocessOffsets(&off)))
            return NULL;
        if (!off.vad_root)
            return NULL;                 // 本版本未定值 → 不做 prototype PTE 兜底
        if (!NT_SUCCESS(Mdv2MemEprocRefByPid((ULONG)(ULONG_PTR)Pid, &proc)))
            return NULL;
        root = *(PVOID*)((PUCHAR)proc + off.vad_root);
        ObDereferenceObject(proc);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        root = NULL;                     // 引用泄漏一次 (进程对象, 退出即回收)
    }
    // 结构校验: 不过就放弃兜底 (错档/空地址树/半初始化一律不碰)
    if (!Mdv2MemVadNodeLooksSane((PMMVAD)root)) {
        return NULL;
    }
    return root;
}

static ULONG64
Mdv2MemTranslateByPrototypePte(PMMVAD VadRoot, ULONG64 VirtualAddress, ULONG64 PageOffset)
{
    // 树遍历要读多个池节点 (根/子节点) —— 根虽已验可读, 节点仍可能是
    // 复用中的旧地址 → 整段包 __try, 任何异常都退化为"兜底失败"。
    PMMVAD vad = NULL;
    PVOID firstPte = NULL;
    __try {
        vad = FindVadByAddress(VadRoot, VirtualAddress);
        if (vad) {
            firstPte = vad->FirstPrototypePte;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
    if (!vad || !firstPte)
        return 0;

    ULONG64 startVpn = ((ULONG64)vad->Core.StartingVpn | ((ULONG64)vad->Core.StartingVpnHigh << 32));
    ULONG64 vpn = VirtualAddress >> 12;
    if (vpn < startVpn)
        return 0;

    ULONG64* protoPte = (ULONG64*)((ULONG64)firstPte + (vpn - startVpn) * 8);
    // 防御: proto PTE 地址必须是内核空间且 8 字节对齐, 否则视为解析失败
    if ((ULONG64)protoPte < 0xFFFF800000000000ULL || ((ULONG64)protoPte & 7))
        return 0;

    ULONG64 proto = 0;
    __try {
        proto = *protoPte;   // prototype PTE 在系统空间, 内核 VA 直接读, 无需 attach
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }

    if (proto & 1)                          // proto PTE valid: 物理页在位
        return (proto & MDV2_ADDR_MASK_4K) + PageOffset;
    if (proto & PTE_TRANSITION_FLAG)   // standby/modified 链, 数据仍在内存
        return (proto & MDV2_ADDR_MASK_4K) + PageOffset;
    return 0;                               // demand-zero / 未读入, 无内容
}

static BOOLEAN
Mdv2MemTranslateGvaToGpaInternal(
    _In_ ULONG64 RawCr3,
    _In_ ULONG64 Gva,
    _Out_ PULONG64 Gpa,
    _In_ ULONG Pid,
    _In_ BOOLEAN AcceptTransition
    )
{
    if (!Gpa) {
        return FALSE;
    }

    // ⚠️ 死进程门 (2026-11-10 审查修复, 根治"陈旧 CR3 野写"整类问题):
    //    调用方各自持有本地 CR3 缓存 (injector/present_hook/overlay_host/dump),
    //    pid 不变时永不重取 —— 目标进程退出后页表页被回收复用, 用陈旧 CR3 译址
    //    可"成功"得到指向他人页的 GPA (写路径 = 野写)。在原语入口统一拒绝:
    //    一处改动同时封死四个调用方的缓存 (memory.h 契约同步)。
    //    Pid==0 (内核自身页表/PT 窗口等) 不检查。
    if (Pid != 0 && Mdv2IsProcessDead(Pid)) {
        return FALSE;
    }

    ULONG64 cr3 = Mdv2MemNormalizeCr3(RawCr3);
    ULONG64 pml4e = 0, pdpte = 0, pde = 0, pte = 0;
    ULONG64 phys = 0;

    // PML4E
    phys = cr3 + MDV2_PML4_INDEX(Gva) * 8;
    if (!Mdv2MemReadPhysicalRaw(phys, &pml4e, sizeof(pml4e))) return FALSE;
    if (!(pml4e & MDV2_PTE_PRESENT)) return FALSE;

    // PDPTE
    phys = (pml4e & MDV2_ADDR_MASK_4K) + MDV2_PDPT_INDEX(Gva) * 8;
    if (!Mdv2MemReadPhysicalRaw(phys, &pdpte, sizeof(pdpte))) return FALSE;
    if (!(pdpte & MDV2_PTE_PRESENT)) return FALSE;

    // 1GB 大页
    if (pdpte & MDV2_PTE_PS) {
        *Gpa = (pdpte & MDV2_ADDR_MASK_1G) | (Gva & 0x3FFFFFFFULL);
        return TRUE;
    }

    // PDE
    phys = (pdpte & MDV2_ADDR_MASK_4K) + MDV2_PD_INDEX(Gva) * 8;
    if (!Mdv2MemReadPhysicalRaw(phys, &pde, sizeof(pde))) return FALSE;
    if (!(pde & MDV2_PTE_PRESENT)) return FALSE;

    // 2MB 大页
    if (pde & MDV2_PTE_PS) {
        *Gpa = (pde & MDV2_ADDR_MASK_2M) | (Gva & 0x1FFFFFULL);
        return TRUE;
    }

    // PTE
    phys = (pde & MDV2_ADDR_MASK_4K) + MDV2_PT_INDEX(Gva) * 8;
    if (!Mdv2MemReadPhysicalRaw(phys, &pte, sizeof(pte))) return FALSE;

    if (pte & MDV2_PTE_PRESENT) {
        *Gpa = (pte & MDV2_ADDR_MASK_4K) | MDV2_PAGE_OFFSET(Gva);
        return TRUE;
    }
    if (pte & MDV2_PTE_TRANSITION_FLAG) {   // transition: 页在 standby/modified 链, 数据仍在
        // ⚠️ 写路径必须拒绝: transition 页随时可被 MM 复用给任意分配, 对它做
        //    物理写 = 竞争写进别人的内核池页 (0x13A 机理定罪, AGENTS §13.46)。
        //    读路径接受 (数据仍在, 读竞争无害)。
        if (!AcceptTransition) {
            return FALSE;
        }
        *Gpa = (pte & MDV2_ADDR_MASK_4K) | MDV2_PAGE_OFFSET(Gva);
        return TRUE;
    }
    // P=0 且非 transition: prototype 或 demand-zero → VAD 原型 PTE 兜底
    if (Pid != 0) {
        PMMVAD vad_root = (PMMVAD)Mdv2MemGetProcessVadRoot(ULongToHandle(Pid));
        ULONG64 proto = Mdv2MemTranslateByPrototypePte(vad_root, Gva, MDV2_PAGE_OFFSET(Gva));
        if (proto) {
            *Gpa = proto;
            return TRUE;
        }
    }
    return FALSE;
}

BOOLEAN
Mdv2MemTranslateGvaToGpa(
    _In_ ULONG64 Cr3,
    _In_ ULONG64 Gva,
    _Out_ PULONG64 Gpa,
    _In_ ULONG Pid
    )
{
    return Mdv2MemTranslateGvaToGpaInternal(Cr3, Gva, Gpa, Pid, TRUE);
}

BOOLEAN
Mdv2MemTranslateGvaToGpaWrite(
    _In_ ULONG64 Cr3,
    _In_ ULONG64 Gva,
    _Out_ PULONG64 Gpa,
    _In_ ULONG Pid
    )
{
    return Mdv2MemTranslateGvaToGpaInternal(Cr3, Gva, Gpa, Pid, FALSE);
}

// 内部针对性读: 读目标模块 PE 头取 SizeOfImage。
// (mem 不再提供通用 Read/Write 封装 —— 这里按需要组合底层原语: CR3 + 译址 + 物理读)
static BOOLEAN
Mdv2MemReadTargetPeSize(
    _In_ ULONG    Pid,
    _In_ ULONG64  ModuleBase,
    _Out_ PULONG  SizeOfImage
    )
{
    if (!ModuleBase || !SizeOfImage) {
        return FALSE;
    }
    ULONG64 cr3 = 0;
    if (!NT_SUCCESS(Mdv2MemGetDirBase(Pid, &cr3)) || !cr3) {
        return FALSE;
    }

    UCHAR dos_buf[sizeof(IMAGE_DOS_HEADER)];
    UCHAR nt_buf[sizeof(IMAGE_NT_HEADERS64)];

    ULONG64 gpa = 0;
    if (!Mdv2MemTranslateGvaToGpa(cr3, ModuleBase, &gpa, Pid) ||
        !Mdv2MemReadPhysicalRaw(gpa, dos_buf, sizeof(dos_buf))) {
        return FALSE;
    }
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)dos_buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || (SIZE_T)dos->e_lfanew >= 0x400) {
        return FALSE;
    }

    if (!Mdv2MemTranslateGvaToGpa(cr3, ModuleBase + dos->e_lfanew, &gpa, Pid) ||
        !Mdv2MemReadPhysicalRaw(gpa, nt_buf, sizeof(nt_buf))) {
        return FALSE;
    }
    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)nt_buf;
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return FALSE;
    }
    *SizeOfImage = nt->OptionalHeader.SizeOfImage;
    return TRUE;
}

// (通用 Read/Write 封装已删除 —— mem 对外只提供底层原语, 调用方按需自行组合;
//  本文件内部需要时用上面的 Mdv2MemReadTargetPeSize 这类针对性助手。)

NTSTATUS
Mdv2MemReadPhysical(
    _In_ PHYSICAL_ADDRESS Address,
    _Out_ PVOID Buffer,
    _In_ SIZE_T Size
    )
{
    if (!Buffer || Size == 0) return STATUS_INVALID_PARAMETER;

    // 读同样收口到有效物理内存 (与 WritePhysical 对齐; MmCopyMemory 对越界地址
    // 虽返回失败, 但范围校验让调用方拿到确定性错误而非部分读语义)
    if (!Mdv2MemIsValidPhysicalRange(Address.QuadPart, Size)) {
        return STATUS_INVALID_ADDRESS;
    }

    SIZE_T bytes_read = 0;
    MM_COPY_ADDRESS addr = {0};
    addr.PhysicalAddress = Address;
    NTSTATUS status = MmCopyMemory(Buffer, addr, Size, MM_COPY_MEMORY_PHYSICAL, &bytes_read);

    if (!NT_SUCCESS(status)) return status;
    return (bytes_read == Size) ? STATUS_SUCCESS : STATUS_PARTIAL_COPY;
}

// (§13.51 ④: 旧 Mdv2MemWritePhysical 已删除 —— 全项目零调用者的孤儿, 且其
//  MmMapIoSpaceEx 落盘路径对 RAM 页 = ShowBadMapper 0x1A 0x1233 同源隐患。
//  物理写唯一通道 = Mdv2MemWritePhysicalRaw, RAM 页走 PTE 重映射窗口。)

// ============================================================================
// 用户态模块 PFN 数据库直查 (Mdv2MemGetModuleBase 的 pid!=0 路径)
//
// 思路: 不走 PEB→Ldr (可被反作弊 Unlink 隐藏), 由物理页归属关系反推模块:
//   四级页表(批量整页物理读) → present/transition PTE → PFN
//   → _MMPFN.OriginalPte (子节格式) → _SUBSECTION → _CONTROL_AREA.FilePointer
//   → _FILE_OBJECT.FileName → 模块文件名
//   模块基址 = 任意命中页的 VA − 该页文件偏移 (两者均 4K 对齐, 单页即可定位)
//
// 26100 实测配方 (kd 端到端验证 2026-10-02, 见 AGENTS.md):
//   _MMPFN              条目 0x30, PteAddress +0x08, OriginalPte +0x10
//   _MMPTE_SUBSECTION   Prototype bit 10 (0x400); SubsectionAddress = Pos 16,
//                       48 位字段 (内核 VA 恰为 48 位, 符号扩展即得指针)
//   _SUBSECTION         ControlArea +0x00, SubsectionBase +0x08,
//                       StartingSector +0x24 (512B 扇区单位)
//   _CONTROL_AREA       FilePointer +0x40 (EX_FAST_REF, 低 4 位为引用计数)
//   _FILE_OBJECT        FileName +0x58 (UNICODE_STRING, Buffer 为内核 VA)
// ============================================================================

#define MDV2_MMPFN_STRIDE            ((ULONG32)(0x30))
#define MDV2_MMPFN_PTEADDR_OFF       ((ULONG32)(0x08))
#define MDV2_MMPFN_ORIGPTE_OFF       ((ULONG32)(0x10))
#define MDV2_SUBSECT_PROTO_BIT       ((ULONG32)(0x400))
#define MDV2_SUBSECT_ADDR_SHIFT      16
#define MDV2_SUBSECT_CTRLAREA_OFF    ((ULONG32)(0x00))
#define MDV2_SUBSECT_BASE_OFF       ((ULONG32)(0x08))
#define MDV2_SUBSECT_SECTOR_OFF     ((ULONG32)(0x24))
#define MDV2_CTRLAREA_FILEPTR_OFF    ((ULONG32)(0x40))
#define MDV2_FILEOBJ_NAME_OFF        ((ULONG32)(0x58))

// 去重表容量 (= 单进程可枚举的唯一映像数上限)。64KB 池, 足够覆盖任何真实进程。
#define MDV2_PFN_MAX_UNIQUE_AREAS    8192

// 宽字符大小写不敏感比较: 统一使用 shared/str_util.h Mdv2StrWcieq
// (旧副本 Mdv2PfnWstrieq 已删除 —— 代码最简原则)

// 文件名末段比较: "\Device\HarddiskVolume3\...\kernel32.dll" == "kernel32.dll"
static BOOLEAN
Mdv2PfnNameMatches(_In_z_ const wchar_t* FullPath, _In_z_ PCWSTR ModuleName)
{
    const wchar_t* last = FullPath;
    for (const wchar_t* p = FullPath; *p; p++) {
        if (*p == L'\\' || *p == L'/') last = p + 1;
    }
    if (!*last) return FALSE;
    return Mdv2StrWcieq(last, ModuleName, 0xFFFFFFFF) ? TRUE : FALSE;
}

// 枚举模式过滤: 只收 .dll 模块 (GUI 下拉框 / dump 只要 DLL；.exe/.sys 不进列表)
static BOOLEAN
Mdv2PfnIsDllName(_In_z_ const wchar_t* Name)
{
    size_t n = 0;
    while (Name[n]) n++;
    if (n < 4) return FALSE;
    WCHAR k_dll[] = L".dll";
    return Mdv2StrWcieq(Name + n - 4, k_dll, 0xFFFFFFFF) ? TRUE : FALSE;
}

// 内核 VA 安全读 (子节/控制区/文件对象链全部在系统空间)
//
// ⚠️ 历史教训 (2026-10-03): 曾两次改写本函数 —— MmIsAddressValid 逐页预校验 /
//    MmCopyMemory —— 结果 explorer kernel32 的 FileName 缓冲 (分页池) 被误判/
//    读取失败 → 模块基址查不到 → 注入导出解析 C000007A (真机回归实证)。
//    两个 0x50 蓝屏的真凶都是 win32k 句柄表遍历越界 (见 Mdv2W32KCollectWnds),
//    本函数的 __try+RtlCopyMemory 在 10-02 起真机长期运行从未出事, 保持原样。
//    PASSIVE_LEVEL 下分页池换出页会正常按需调页, 无 0x50 风险。
static BOOLEAN
Mdv2PfnReadKernelVa(_In_ PVOID Address, _Out_ PVOID Buffer, _In_ SIZE_T Size)
{
    __try {
        RtlCopyMemory(Buffer, Address, Size);
        return TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

// PFN 直查页处理 → 模块记录 (名称 + 基址)。命名匹配可空 = 收集所有镜像模块
static BOOLEAN
Mdv2PfnPageToModuleInfo(
    _In_ ULONG64 PageVa,
    _In_ ULONG64 PteValue,
    _In_opt_z_ PCWSTR ModuleName,     // NULL = 不过滤名, 收集任意镜像页
    _Out_ PWSTR NameOut,              // 输出文件名末段 (调用方缓冲 >= 64 wchar)
    _Out_ PULONG64 BaseOut,
    _Out_opt_ PULONG64 ControlAreaOut
    )
{
    if (!(PteValue & (MDV2_PTE_PRESENT | PTE_TRANSITION_FLAG))) {
        return FALSE;
    }
    ULONG64 pfn = (PteValue & MDV2_ADDR_MASK_4K) >> 12;
    if (!pfn) return FALSE;

    // ⚠️ PFN 必须先做【物理范围校验】: PTE 里混进垃圾位 (transition/系统页) 时 pfn
    //    会是天文数字, g_mm_pfn_database + 0x30*pfn 会绕到任意内核 VA, 随后
    //    Mdv2PfnReadKernelVa 的 memcpy 直接 0x50 (真机 dump: 崩在 xcpy00, 读
    //    ffffbf44`48db5800 —— 就是这么绕出来的地址)。
    if (!Mdv2MemIsValidPhysicalRange(pfn << 12, MDV2_MMPFN_STRIDE)) {
        return FALSE;
    }

    UCHAR mmpfn[0x30];      // _MMPFN 条目大小 (MDV2_MMPFN_STRIDE)
    if (!Mdv2PfnReadKernelVa((PVOID)(g_mm_pfn_database + (ULONG64)MDV2_MMPFN_STRIDE * pfn),
                             mmpfn, sizeof(mmpfn))) {
        return FALSE;
    }
    ULONG64 orig_pte = *(ULONG64*)(mmpfn + MDV2_MMPFN_ORIGPTE_OFF);
    if (!(orig_pte & MDV2_SUBSECT_PROTO_BIT)) {
        return FALSE;      // 非子节格式 (pagefile/demand-zero 页): 与镜像无关
    }

    // 子节指针: 48 位字段符号扩展
    ULONG64 subsection = orig_pte >> MDV2_SUBSECT_ADDR_SHIFT;
    if (subsection & 0x800000000000ULL) {
        subsection |= 0xFFFF000000000000ULL;
    }
    if (!subsection) return FALSE;

    UCHAR sub[0x28];
    if (!Mdv2PfnReadKernelVa((PVOID)subsection, sub, sizeof(sub))) {
        return FALSE;
    }
    ULONG64 control_area = *(ULONG64*)(sub + MDV2_SUBSECT_CTRLAREA_OFF);
    ULONG64 subsection_base = *(ULONG64*)(sub + MDV2_SUBSECT_BASE_OFF);
    ULONG32 starting_sector = *(ULONG32*)(sub + MDV2_SUBSECT_SECTOR_OFF);
    if (!control_area || !subsection_base) return FALSE;

    // 文件对象
    ULONG64 file_fastref;
    if (!Mdv2PfnReadKernelVa((PVOID)(control_area + MDV2_CTRLAREA_FILEPTR_OFF),
                             &file_fastref, sizeof(file_fastref))) {
        return FALSE;
    }
    ULONG64 file_object = file_fastref & ~0xFULL;   // EX_FAST_REF 低 4 位是引用计数
    if (!file_object) return FALSE;

    // 文件名
    struct { USHORT len, maxlen; ULONG64 buf; } name;
    if (!Mdv2PfnReadKernelVa((PVOID)(file_object + MDV2_FILEOBJ_NAME_OFF),
                             &name, sizeof(name))) {
        return FALSE;
    }
    // (审查 §四.3 修正) len==520 时写 full_path[260] 越界 2 字节 —— >= 收口
    if (!name.buf || name.len == 0 || name.len >= 520) return FALSE;

    wchar_t full_path[260];
    if (!Mdv2PfnReadKernelVa((PVOID)name.buf, full_path, name.len)) {
        return FALSE;
    }
    full_path[name.len / sizeof(wchar_t)] = 0;

    // 命名过滤 (可选)
    if (ModuleName && !Mdv2PfnNameMatches(full_path, ModuleName)) {
        return FALSE;
    }

    // 基址 = 页 VA − 页文件偏移
    ULONG64 proto_pte = *(ULONG64*)(mmpfn + MDV2_MMPFN_PTEADDR_OFF);
    if (proto_pte < subsection_base) return FALSE;
    ULONG64 file_offset = (ULONG64)starting_sector * 512 +
                          ((proto_pte - subsection_base) / 8) * 0x1000;
    if (file_offset & 0xFFF) return FALSE;

    // 输出文件名末段
    const wchar_t* last = full_path;
    for (const wchar_t* p = full_path; *p; p++) {
        if (*p == L'\\' || *p == L'/') last = p + 1;
    }
    ULONG n = 0;
    while (last[n] && n < 63) { NameOut[n] = last[n]; n++; }
    NameOut[n] = 0;

    *BaseOut = PageVa - file_offset;
    if (ControlAreaOut) *ControlAreaOut = control_area;
    return TRUE;
}

// PFN 直查主路: 四级页表批量走表 (整页物理读)
// 命名查找 → 命中即返回; 枚举 → 控制区去重收集全部镜像模块
static NTSTATUS
Mdv2PfnWalkUserModules(
    _In_ ULONG Pid,
    _In_opt_z_ PCWSTR ModuleName,     // NULL = 枚举模式
    _Out_writes_to_(*Count, *Count) PMDV2_USER_MODULE_INFO Modules,   // 枚举输出 (可为 NULL)
    _Inout_ PULONG Count,             // 枚举容量; 查找模式忽略
    _Out_opt_ PVOID* FoundBase        // 查找模式的基址
    )
{
    ULONG64 cr3 = 0;
    NTSTATUS status = Mdv2MemGetDirBase(Pid, &cr3);
    if (!NT_SUCCESS(status) || !cr3) {
        return status ? status : STATUS_NOT_FOUND;
    }

    ULONG out_count = 0;
    ULONG cap = (Modules && Count) ? *Count : 0;

    // ⚠️ 4 个页表页原先放在栈上 (合计 16KB) —— 而 PsCreateSystemThread 的内核栈只有
    //    12KB: GUI worker 线程一调用本函数就【栈溢出】(真机实证: 模块列表一直 loading、
    //    老 dump 拿不到模块、全量 dump 必蓝屏 —— 全都是这一个根因)。改为池分配。
    PUCHAR pgbuf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, 4 * 0x1000, MDV2_MEM_TAG);
    if (!pgbuf) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // 控制区去重表: 也必须池分配 + 足够大。原先 128 项的栈表在模块多的进程里会溢出,
    // 之后重复项一路灌满调用方缓冲 → 遍历提前收敛在高地址模块之前 →
    // ntdll/kernel32 这类主模块根本进不了列表 (真机实证: 512 项里 4x 重复)。
    ULONG64* seen_areas = (ULONG64*)ExAllocatePoolWithTag(
        NonPagedPool, sizeof(ULONG64) * MDV2_PFN_MAX_UNIQUE_AREAS, MDV2_MEM_TAG);
    if (!seen_areas) {
        ExFreePoolWithTag(pgbuf, MDV2_MEM_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

#define MDV2_PFN_WALK_FREE()                                            \
    do {                                                                \
        ExFreePoolWithTag(seen_areas, MDV2_MEM_TAG);                    \
        ExFreePoolWithTag(pgbuf, MDV2_MEM_TAG);                         \
    } while (0)

    PUCHAR pml4 = pgbuf;
    PUCHAR pdpt = pgbuf + 0x1000;
    PUCHAR pd   = pgbuf + 0x2000;
    PUCHAR pt   = pgbuf + 0x3000;

    if (!Mdv2MemReadPhysicalRaw(cr3 & MDV2_ADDR_MASK_4K, pml4, 0x1000)) {
        MDV2_PFN_WALK_FREE();
        return STATUS_UNSUCCESSFUL;
    }

    for (ULONG pml4_i = 0; pml4_i < 256; pml4_i++) {
        ULONG64 pml4e = ((ULONG64*)pml4)[pml4_i];
        if (!(pml4e & (MDV2_PTE_PRESENT | PTE_TRANSITION_FLAG))) continue;

        if (!Mdv2MemReadPhysicalRaw(pml4e & MDV2_ADDR_MASK_4K, pdpt, 0x1000)) {
            continue;
        }
        for (ULONG pdpt_i = 0; pdpt_i < 512; pdpt_i++) {
            ULONG64 pdpte = ((ULONG64*)pdpt)[pdpt_i];
            if (!(pdpte & (MDV2_PTE_PRESENT | PTE_TRANSITION_FLAG))) continue;
            if (pdpte & MDV2_PTE_LARGE) continue;

            if (!Mdv2MemReadPhysicalRaw(pdpte & MDV2_ADDR_MASK_4K, pd, 0x1000)) {
                continue;
            }
            for (ULONG pd_i = 0; pd_i < 512; pd_i++) {
                ULONG64 pde = ((ULONG64*)pd)[pd_i];
                if (!(pde & (MDV2_PTE_PRESENT | PTE_TRANSITION_FLAG))) continue;
                if (pde & MDV2_PTE_LARGE) continue;

                if (!Mdv2MemReadPhysicalRaw(pde & MDV2_ADDR_MASK_4K, pt, 0x1000)) {
                    continue;
                }
                for (ULONG pt_i = 0; pt_i < 512; pt_i++) {
                    ULONG64 pte = ((ULONG64*)pt)[pt_i];
                    if (!(pte & (MDV2_PTE_PRESENT | PTE_TRANSITION_FLAG))) continue;

                    ULONG64 page_va = ((ULONG64)pml4_i << 39) | ((ULONG64)pdpt_i << 30) |
                                      ((ULONG64)pd_i << 21) | ((ULONG64)pt_i << 12);

                    WCHAR name_out[64];
                    ULONG64 base = 0, control_area = 0;
                    if (!Mdv2PfnPageToModuleInfo(page_va, pte, ModuleName,
                                                 name_out, &base, &control_area)) {
                        continue;
                    }

                    if (ModuleName) {
                        // 查找模式: 名字命中还不够 —— 该页算出的基址必须是真正的
                        // 映像头 (MZ/PE)。数据文件映射/多映像节的情形会算出垃圾基址,
                        // 放过去只会让调用方拿着废地址去读 (dump 必失败)。
                        ULONG img_size = 0;
                        if (!Mdv2MemReadTargetPeSize(Pid, base, &img_size) || !img_size) {
                            continue;
                        }
                        if (FoundBase) *FoundBase = (PVOID)base;
                        MDV2_PFN_WALK_FREE();
                        return STATUS_SUCCESS;
                    }

                    // 枚举模式: 只要 .dll (GUI 下拉框/dump 不需要 .exe/.sys)
                    if (!Mdv2PfnIsDllName(name_out)) {
                        continue;
                    }

                    // 枚举模式: 控制区去重 (全表比对; 表满则不再新增, 见下)
                    BOOLEAN dup = FALSE;
                    for (ULONG k = 0; k < out_count; k++) {
                        if (seen_areas[k] == control_area) { dup = TRUE; break; }
                    }
                    if (dup) continue;

                    // 只收真正的 PE 映像: 该基址必须有 MZ/PE 头。数据文件映射
                    // (无映像节) 也会走到这里, 它的 "基址" 是垃圾 → dump 必失败。
                    // 顺带把 SizeOfImage 填好 (省掉调用方的第二遍 PE 头读)。
                    ULONG img_size = 0;
                    if (out_count >= MDV2_PFN_MAX_UNIQUE_AREAS) {
                        continue;
                    }
                    if (!Mdv2MemReadTargetPeSize(Pid, base, &img_size) || !img_size) {
                        continue;
                    }
                    seen_areas[out_count] = control_area;

                    if (Modules && out_count < cap) {
                        Modules[out_count].base = base;
                        RtlCopyMemory(Modules[out_count].name, name_out, sizeof(name_out));
                        Modules[out_count].size = img_size;
                    }
                    out_count++;

                    // 调用方缓冲已填满: 停止遍历 (继续走只会更慢, 且 Count 必须收敛)
                    if (Modules && out_count >= cap) {
                        if (Count) *Count = cap;
                        MDV2_PFN_WALK_FREE();
                        return STATUS_SUCCESS;
                    }
                }
            }
        }
    }

    if (ModuleName) {
        MDV2_PFN_WALK_FREE();
        return STATUS_NOT_FOUND;      // 查找模式未命中
    }

    if (Count) *Count = (out_count < cap) ? out_count : cap;   // 收敛到调用方容量
    MDV2_PFN_WALK_FREE();
#undef MDV2_PFN_WALK_FREE
    return STATUS_SUCCESS;
}

// 枚举目标进程全部用户态模块 (名称 + 基址 + PE 头大小)
NTSTATUS
Mdv2MemEnumUserModules(
    _In_ ULONG Pid,
    _Out_writes_to_(*Count, *Count) PMDV2_USER_MODULE_INFO Modules,
    _Inout_ PULONG Count
    )
{
    if (!Modules || !Count || *Count == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    ULONG n = *Count;
    NTSTATUS status = Mdv2PfnWalkUserModules(Pid, NULL, Modules, &n, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // SizeOfImage 已在遍历时按 PE 头填好 (顺带做映像校验), 此处无需再读一遍
    *Count = n;
    return STATUS_SUCCESS;
}

NTSTATUS
Mdv2MemGetModuleBase(
    _In_ ULONG Pid,                 // 0 = 内核模块表; != 0 = 目标进程用户态模块 (PFN 直查)
    _In_z_ PCWSTR ModuleName,
    _Out_ PVOID* Base,
    _Out_ PULONG Size
    )
{
    if (Pid != 0) {
        // ---- 用户态: PFN 数据库直查 (主路) ----
        PVOID base = NULL;
        NTSTATUS status = Mdv2PfnWalkUserModules(Pid, ModuleName, NULL, NULL, &base);
        if (!NT_SUCCESS(status)) {
            return status;
        }

        // 大小 = PE 头 SizeOfImage (跨进程读, 一次头部即可)
        ULONG size = 0;
        (VOID)Mdv2MemReadTargetPeSize(Pid, (ULONG64)base, &size);

        *Base = base;
        *Size = size;
        return STATUS_SUCCESS;
    }

    // ---- 内核态: PsLoadedModuleList (原路径不变) ----
    PLIST_ENTRY list_head = NULL;
    if (!NT_SUCCESS(Mdv2ResolveKernelLists(NULL, &list_head)) || !list_head) {
        return STATUS_NOT_FOUND;
    }
    PLIST_ENTRY entry = list_head->Flink;

    KIRQL old_irql = KeRaiseIrqlToDpcLevel();

    // 构造目标名 (避免在 DISPATCH_LEVEL 下调用分页 CRT 的 _wcsicmp)
    UNICODE_STRING target_name;
    RtlInitUnicodeString(&target_name, ModuleName);

    // (审查 H4 护栏) 无锁遍历内核链表 + 分页 Buffer: __try 挡无效内核 VA
    __try {
        while (entry != list_head) {
            PLDR_DATA_TABLE_ENTRY ldr = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
            // RtlEqualUnicodeString 为非分页内核函数，TRUE = 大小写不敏感
            if (ldr->BaseDllName.Buffer &&
                RtlEqualUnicodeString(&ldr->BaseDllName, &target_name, TRUE)) {
                *Base = ldr->DllBase;
                *Size = ldr->SizeOfImage;
                KeLowerIrql(old_irql);
                return STATUS_SUCCESS;
            }
            entry = entry->Flink;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // 异常 = 链表被并发改动/Buffer 失效 → 按未找到处理
    }
    KeLowerIrql(old_irql);
    return STATUS_NOT_FOUND;
}

// (Mdv2GetEprocessOffsets / Mdv2ReadProcessSessionId / Mdv2ResolveKernelLists
//  实现在文件尾 —— 它们在 kernel_types.h 以全局符号声明 (不带 namespace mem)，
//  必须以全局函数实现，否则 C++ 修饰名不匹配导致 LNK2019。首次链接实测发现。)

// ============================================================================
// PFN 直读封装 (Mdv2MemDumpByCr3 / Mdv2PfnReadPhysical / Mdv2PfnReadVirtual 及其
// 私有帮手 Mdv2MemTranslateGvaToPfn / Mdv2MemPfnIsValid) 已于 2026-10-04 审计删除:
// §九 定案后全项目零调用 —— 各模块自取 CR3 (Mdv2MemGetDirBase) 后直接组合底层
// 原语 (Mdv2MemTranslateGvaToGpa + Mdv2MemReadPhysicalRaw / WritePhysicalRaw)。
// 完整封装只会多一条可被枚举的导出面; 需要 PFN 校验/Diverged 检测时由调用方
// 按需本地实现 (当时实现见 git 历史)。
// ⚠️ Mdv2MemPfnWalk + MDV2_PFN_WALK_CB 同批删除 (零调用者)。
// ============================================================================

// ============================================================================
// [已删除] Mdv2MemRunInProcessCr3 —— CR3 切换执行 (2026-09-25 A 方案定案)
//
// 删除原因 (正确性 + 暴露面双重否决):
//   1. TEB 不跟随 CR3: gs:[0x30] 仍是原线程 TEB, 用户态 COM 内部的
//      TLS / 堆锁 / 异常链全部错乱, 调用结果不可信;
//   2. 关中断 + DISPATCH_LEVEL 下执行数十万条用户态指令 → DPC watchdog
//      超时 (0x133 蓝屏);
//   3. 内核上下文无法正确分发用户态 SEH, __try 无法兜底 COM 内部异常;
//   4. __writecr3 是 hypervisor 型反作弊的重点监控特征 (高危暴露面)。
//
// 替代架构 (A 方案): 内核 GUI 线程只写共享帧页 + 置 ready 标志 (见
// render_dwm_bridge.cpp); 真正的 Map → memcpy → Unmap 由 DWM Present
// hook 载荷在 DWM 自己的渲染线程里执行 —— 那是 Map 的唯一合法调用上下文。
// ============================================================================

// ============================================================================
// 跨进程内存分配 + 分配跟踪
//
// AllocateMemory: 共享节双映射 —— 目标进程 EXECUTE 视图 + 内核系统视图共享
// 原型 PTE; 系统视图写清零驱动 demand-zero 落地; 系统视图保留并登记跟踪。
// 跟踪命中区间: Read/WriteVirtual 直接走系统视图内核 VA 拷贝 (由 MM 管理
// 分页, 页被裁剪自动重解析, 无过期物理地址风险)。
// 进程退出: 进程通知回调自动解除该进程全部跟踪 (防长驻泄漏)。
// ============================================================================

// 分配内存的系统视图跟踪表
typedef struct _ALLOC_TRACK {
    HANDLE                     Pid;
    ULONG64                    Base;        // 目标进程 VA, 页对齐
    ULONG64                    Size;        // 页对齐
    PVOID                      KernelView;  // 系统空间映射(与目标视图共享物理页)
    PVOID                      SectionObject;
    struct _ALLOC_TRACK*  Next;
    ULONG                      Tag;         // 分配时的池标签 (释放配对用, 审查 §四.2)
} ALLOC_TRACK, *PALLOC_TRACK;

static PALLOC_TRACK g_AllocList = NULL;
static EX_SPIN_LOCK      g_AllocLock = 0;

// 命中且整个范围落在同一分配区间内 → 返回系统视图中对应地址
static BOOLEAN
LookupAllocRange(HANDLE pid, ULONG64 va, SIZE_T size, PVOID* kernelAddr)
{    BOOLEAN found = FALSE;
    KIRQL oldIrql = ExAcquireSpinLockShared(&g_AllocLock);
    for (PALLOC_TRACK t = g_AllocList; t; t = t->Next) {
        if (t->Pid == pid && va >= t->Base && va + size <= t->Base + t->Size) {
            *kernelAddr = (PUCHAR)t->KernelView + (va - t->Base);
            found = TRUE;
            break;
        }
    }
    ExReleaseSpinLockShared(&g_AllocLock, oldIrql);
    return found;
}

// 释放跟踪的 section 视图(命中返回 TRUE): 解除系统视图 + 解引用节对象
static BOOLEAN
UnregisterAlloc(HANDLE pid, ULONG64 base)
{
    BOOLEAN found = FALSE;
    KIRQL oldIrql = ExAcquireSpinLockExclusive(&g_AllocLock);
    for (PALLOC_TRACK* link = &g_AllocList; *link; link = &(*link)->Next) {
        PALLOC_TRACK t = *link;
        if (t->Pid == pid && t->Base == base) {
            *link = t->Next;
            ExReleaseSpinLockExclusive(&g_AllocLock, oldIrql);
            MmUnmapViewInSystemSpace(t->KernelView);
            ObDereferenceObject(t->SectionObject);
            ExFreePoolWithTag(t, t->Tag);
            return TRUE;
        }
    }
    ExReleaseSpinLockExclusive(&g_AllocLock, oldIrql);
    return found;
}

// 公开底层原语: 查询本模块分配的跟踪区间对应的系统视图内核 VA。
// 调用方拿到后可直接读写该内核 VA (段视图是原型 PTE, CR3 直译走不通)。
BOOLEAN
Mdv2MemGetAllocSystemView(
    _In_ ULONG Pid,
    _In_ ULONG64 Va,
    _In_ SIZE_T Size,
    _Out_ PVOID* KernelView
    )
{
    if (!KernelView) {
        return FALSE;
    }
    *KernelView = NULL;
    // ⚠️ Size 必须传完整访问长度: 只验起始 VA (旧实现硬编码 1) 而调用方整段
    //    拷贝时, Va+Size 可越出跟踪区间 → 内核系统视图越界写 (AGENTS §13.46 H1)。
    return LookupAllocRange(ULongToHandle(Pid), Va, Size, KernelView);
}

VOID
CleanupAllocTracking(void)
{
    KIRQL oldIrql = ExAcquireSpinLockExclusive(&g_AllocLock);
    PALLOC_TRACK t = g_AllocList;
    g_AllocList = NULL;
    ExReleaseSpinLockExclusive(&g_AllocLock, oldIrql);
    while (t) {
        PALLOC_TRACK next = t->Next;
        MmUnmapViewInSystemSpace(t->KernelView);
        ObDereferenceObject(t->SectionObject);
        ExFreePoolWithTag(t, t->Tag);
        t = next;
    }
}

// 进程退出时清理其全部跟踪条目(系统视图/节对象引用随进程消亡回收, 防长驻泄漏)
// 并失效 DirBase 缓存 + 标记死进程 (防陈旧 CR3 继续交付 → 野读/野写)
static VOID
AllocProcessNotify(HANDLE ParentId, HANDLE ProcessId, BOOLEAN Create)
{
    UNREFERENCED_PARAMETER(ParentId);
    if (Create) {
        Mdv2UnmarkProcessDead(HandleToULong(ProcessId));   // pid 复用: 清同 pid 死标记
        return;
    }

    // 死进程: 缓存失效 + 标记 (先于地址空间拆除, 见死进程标记表注释)
    Mdv2DirbaseCacheInvalidate(HandleToULong(ProcessId));
    Mdv2MarkProcessDead(HandleToULong(ProcessId));

    if (KeGetCurrentIrql() > PASSIVE_LEVEL) return;   // 宁可泄漏也不在高 IRQL 做解除映射

    PALLOC_TRACK dying = NULL;
    KIRQL oldIrql = ExAcquireSpinLockExclusive(&g_AllocLock);
    for (PALLOC_TRACK* link = &g_AllocList; *link; ) {
        if ((*link)->Pid == ProcessId) {
            PALLOC_TRACK t = *link;
            *link = t->Next;
            t->Next = dying;
            dying = t;
        }
        else {
            link = &(*link)->Next;
        }
    }
    ExReleaseSpinLockExclusive(&g_AllocLock, oldIrql);

    while (dying) {
        PALLOC_TRACK next = dying->Next;
        MmUnmapViewInSystemSpace(dying->KernelView);
        ObDereferenceObject(dying->SectionObject);
        ExFreePoolWithTag(dying, dying->Tag);
        dying = next;
    }
}

static BOOLEAN g_ProcessNotifyRegistered = FALSE;

NTSTATUS
RegisterAllocCleanup(void)
{
    NTSTATUS st = proc::Mdv2ProcSetCreateProcessNotifyRoutine(AllocProcessNotify, FALSE);
    if (NT_SUCCESS(st)) {
        g_ProcessNotifyRegistered = TRUE;
    }
    return st;   // 失败不影响主功能, 只是放弃进程退出自动清理
}

VOID
UnregisterAllocCleanup(void)
{
    if (g_ProcessNotifyRegistered) {
        proc::Mdv2ProcSetCreateProcessNotifyRoutine(AllocProcessNotify, TRUE);
        g_ProcessNotifyRegistered = FALSE;
    }
}

// 打开进程 (PROCESS_ALL_ACCESS)
static HANDLE
GetProcessHandleByPid(HANDLE pid)
{
    PEPROCESS pEprocess;
    NTSTATUS NtRet = Mdv2MemEprocRefByPid((ULONG)(ULONG_PTR)pid, &pEprocess);
    if (!NT_SUCCESS(NtRet)) return NULL;

    HANDLE hProcess = NULL;
    OBJECT_ATTRIBUTES objAttr = { 0 };
    InitializeObjectAttributes(&objAttr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    NtRet = ObOpenObjectByPointer(
        pEprocess,
        OBJ_KERNEL_HANDLE,
        NULL,
        PROCESS_ALL_ACCESS,
        *PsProcessType,
        KernelMode,
        &hProcess
    );

    ObDereferenceObject(pEprocess);
    return NT_SUCCESS(NtRet) ? hProcess : NULL;
}

// ZwProtectVirtualMemory: ntifs.h 无声明, 手工 extern
extern "C" NTSTATUS NTAPI ZwProtectVirtualMemory(
    _In_ HANDLE ProcessHandle,
    _Inout_ PVOID* BaseAddress,
    _Inout_ PSIZE_T RegionSize,
    _In_ ULONG NewProtect,
    _Out_ PULONG OldProtect
    );

// 跨进程内存分配 (共享节双映射 + 系统视图保留跟踪)
NTSTATUS
AllocateMemory(HANDLE pid, PVOID* Address, SIZE_T Size, ULONG AllocationType, ULONG Protect)
{
    NTSTATUS NtRet = STATUS_SUCCESS;
    HANDLE hTargetProc = NULL, hSection = NULL;
    PEPROCESS process = NULL;
    PVOID baseAddress = NULL, sectionObject = NULL, kernelView = NULL;
    SIZE_T allocationSize, viewSize, kernelSize;
    LARGE_INTEGER maxSize;
    OBJECT_ATTRIBUTES oa;
    ULONG sectionProtect, sectionAttributes, mapAllocationType;
    BOOLEAN targetViewMapped = FALSE, reservedOnly = FALSE;

    __try
    {
        if (!Address || !Size)
            NtRet = STATUS_INVALID_PARAMETER;
        else if (KeGetCurrentIrql() != PASSIVE_LEVEL)
            NtRet = STATUS_INVALID_DEVICE_STATE;
        else if (Size > MAXSIZE_T - (PAGE_SIZE - 1))
            NtRet = STATUS_INVALID_PARAMETER;
        else if (AllocationType & ~(MEM_COMMIT | MEM_RESERVE))
            NtRet = STATUS_NOT_SUPPORTED;
        else if (!(AllocationType & (MEM_COMMIT | MEM_RESERVE)))
            NtRet = STATUS_INVALID_PARAMETER;
        else if ((Protect & PAGE_GUARD) || (Protect & PAGE_NOCACHE) || (Protect & PAGE_WRITECOMBINE))
            NtRet = STATUS_NOT_SUPPORTED;

        if (!NT_SUCCESS(NtRet)) {
            return NtRet;
        }

        switch (Protect & 0xFF)
        {
        case PAGE_NOACCESS:
        case PAGE_READONLY:
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            break;
        default:
            return STATUS_INVALID_PAGE_PROTECTION;
        }

        allocationSize = (Size + PAGE_SIZE - 1) & ~(SIZE_T)(PAGE_SIZE - 1);
        baseAddress = *Address;
        viewSize = allocationSize;
        reservedOnly = (AllocationType & MEM_RESERVE) && !(AllocationType & MEM_COMMIT);
        sectionAttributes = reservedOnly ? SEC_RESERVE : SEC_COMMIT;
        mapAllocationType = reservedOnly ? MEM_RESERVE : 0;
        // 节与视图都以调用方请求的保护(含执行位)创建, RWX 页直接可用
        sectionProtect = reservedOnly ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE;

        NtRet = Mdv2MemEprocRefByPid((ULONG)(ULONG_PTR)pid, &process);
        if (!NT_SUCCESS(NtRet))
            return NtRet;

        InitializeObjectAttributes(&oa, NULL, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

        NtRet = ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE, NULL, 0x0008UL,
            *PsProcessType, KernelMode, &hTargetProc);
        ObDereferenceObject(process);
        process = NULL;
        if (!NT_SUCCESS(NtRet))
            return NtRet;

        maxSize.QuadPart = (LONGLONG)allocationSize;

        NtRet = ZwCreateSection(&hSection,
            SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_MAP_EXECUTE | SECTION_QUERY,
            &oa, &maxSize, sectionProtect, sectionAttributes, NULL);
        if (!NT_SUCCESS(NtRet))
        {
            ZwClose(hTargetProc);
            return NtRet;
        }

        // 视图统一按 PAGE_EXECUTE_READWRITE 映射(非保留分配):
        // 24H2 上对 RW 映射的节页做 VirtualProtect 提权到 X 会失败(C000004E),
        // 映射时就给足 RWX, 调用方的提权调用变成无害的幂等操作。
        NtRet = ZwMapViewOfSection(hSection, hTargetProc, &baseAddress, 0, 0, NULL,
            &viewSize, ViewUnmap, mapAllocationType, reservedOnly ? Protect : PAGE_EXECUTE_READWRITE);
        if (!NT_SUCCESS(NtRet))
        {
            ZwClose(hSection);
            ZwClose(hTargetProc);
            *Address = NULL;
            return NtRet;
        }

        targetViewMapped = TRUE;

        if (!reservedOnly)
        {
            NtRet = ObReferenceObjectByHandle(hSection, SECTION_MAP_READ, NULL,
                KernelMode, &sectionObject, NULL);
            if (!NT_SUCCESS(NtRet))
            {
                ZwUnmapViewOfSection(hTargetProc, baseAddress);
                ZwClose(hSection);
                ZwClose(hTargetProc);
                *Address = NULL;
                return NtRet;
            }

            kernelSize = allocationSize;
            NtRet = MmMapViewInSystemSpace(sectionObject, &kernelView, &kernelSize);
            if (!NT_SUCCESS(NtRet))
            {
                ObDereferenceObject(sectionObject);
                ZwUnmapViewOfSection(hTargetProc, baseAddress);
                ZwClose(hSection);
                ZwClose(hTargetProc);
                *Address = NULL;
                return NtRet;
            }

            // 写清零: 驱动 MM 的 demand-zero 流程落地物理页 (读触碰只映射全局零页, 不提交)
            RtlZeroMemory(kernelView, kernelSize);

            // 保留系统视图映射并登记跟踪: 之后对该区间的读写直接走系统视图内核 VA
            {
                // ExAllocatePoolWithTag: 全版本可用 (ExAllocatePool2 19041 才有,
                // 1507-1909 加载即失败); tag 走运行时伪造 (最小暴露面)
                PALLOC_TRACK t = (PALLOC_TRACK)ExAllocatePoolWithTag(
                    NonPagedPool, sizeof(ALLOC_TRACK), 'pMkK');
                if (t) {
                    t->Tag = 'pMkK';   // 释放侧配对 (同值, 同次加载内稳定)
                    t->Pid = pid;
                    t->Base = (ULONG64)baseAddress;
                    t->Size = kernelSize;
                    t->KernelView = kernelView;
                    t->SectionObject = sectionObject;
                    KIRQL oldIrql = ExAcquireSpinLockExclusive(&g_AllocLock);
                    t->Next = g_AllocList;
                    g_AllocList = t;
                    ExReleaseSpinLockExclusive(&g_AllocLock, oldIrql);
                    kernelView = NULL;          // 所有权移交给跟踪表
                    sectionObject = NULL;       // 引用同样由跟踪表持有
                }
                else {
                    // 跟踪登记失败则退回解映射(该区间之后只能走物理翻译)
                }
            }

            if (kernelView) {
                // 仅在登记失败时才走这里(该内存将无法通过系统视图读写)
                NtRet = MmUnmapViewInSystemSpace(kernelView);
                kernelView = NULL;
                ObDereferenceObject(sectionObject);
                sectionObject = NULL;
                if (!NT_SUCCESS(NtRet))
                {
                    ZwUnmapViewOfSection(hTargetProc, baseAddress);
                    ZwClose(hSection);
                    ZwClose(hTargetProc);
                    *Address = NULL;
                    return NtRet;
                }
            }
        }

        ZwClose(hSection);
        ZwClose(hTargetProc);
        *Address = baseAddress;
        return STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        NtRet = GetExceptionCode();
    }

    if (kernelView)
        MmUnmapViewInSystemSpace(kernelView);
    if (sectionObject)
        ObDereferenceObject(sectionObject);
    if (targetViewMapped && hTargetProc)
        ZwUnmapViewOfSection(hTargetProc, baseAddress);
    if (hSection)
        ZwClose(hSection);
    if (hTargetProc)
        ZwClose(hTargetProc);
    if (process)
        ObDereferenceObject(process);

    *Address = NULL;
    return NtRet;
}

NTSTATUS
VirtualProtectEx(HANDLE pid, PVOID BaseAddress, SIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect)
{
    NTSTATUS NtRet = STATUS_SUCCESS;
    __try {
        if (BaseAddress == NULL)
            return STATUS_UNSUCCESSFUL;

        // (审查 §四.1 修正) GetProcessHandleByPid 每次新建句柄 —— 用完必须关,
        // 旧实现内联传参后丢弃 = 每次调用泄漏一个内核进程句柄
        HANDLE hProc = GetProcessHandleByPid(pid);
        NtRet = ZwProtectVirtualMemory(hProc, &BaseAddress, &RegionSize, NewProtect, OldProtect);
        ZwClose(hProc);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        NtRet = GetExceptionCode();
    }
    return NtRet;
}

NTSTATUS
VirtualFreeEx(HANDLE pid, PVOID BaseAddress, SIZE_T RegionSize, ULONG FreeType)
{
    NTSTATUS NtRet;
    __try {
        if (BaseAddress == NULL)
            return STATUS_UNSUCCESSFUL;

        // (审查 §四.1 修正) 同上: 句柄用完即关
        HANDLE hProc = GetProcessHandleByPid(pid);
        // 跟踪的 section 视图用 ZwUnmapViewOfSection 释放(私有内存才走 ZwFreeVirtualMemory)
        if (UnregisterAlloc(pid, (ULONG64)BaseAddress)) {
            NtRet = ZwUnmapViewOfSection(hProc, BaseAddress);
        }
        else {
            NtRet = ZwFreeVirtualMemory(hProc, &BaseAddress, &RegionSize, FreeType);
        }
        ZwClose(hProc);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        NtRet = GetExceptionCode();
    }
    return NtRet;
}

}  // namespace mem

// ============================================================================
// 全局函数 (kernel_types.h 以全局符号声明，不带 namespace mem —— 详见上方注释)
// ============================================================================

// VadRoot 偏移随 Windows 版本变化，提供多版本偏移表 + 运行时探测
// 统一 EPROCESS 偏移解析，供全项目使用 (见 kernel_types.h)
// ============================================================================
// EPROCESS 偏移运行时自检 (换版本防线, 2026-10-05)
// ----------------------------------------------------------------------------
// 版本表按 build 号选偏移, 但中间档从未逐一真机验证 —— 换到错档时拿错偏移
// 静默腐蚀内存是最坏结局。这里用系统不变量自检:
//   ① ActiveProcessLinks: 从 System 进程出发, 沿 Flink 回推基址, 应回到
//      PID==4 的 System —— 偏移错则回推地址不合法或 PID 不是 4;
//   ② Peb: System 进程没有用户 PEB, 该偏移处读出来必须是 0 —— 非 0 即偏移错。
// 结果缓存: 一次失败永久失败 (版本偏移是系统级常量, 运行中不会变)。
// 失败时 Mdv2GetEprocessOffsets 返回错误 → 调用方显式降级 (枚举/模块/dump
// 报错), 绝不在错偏移上继续跑。
// ============================================================================
static BOOLEAN g_eproc_offsets_ok = FALSE;
static BOOLEAN g_eproc_offsets_checked = FALSE;

// 名字形状判据: 可打印 ASCII、长度 1..15、以 "exe" 结尾 (不分大小写) 或 == "System"。
// 服务自检的「多进程交叉验证」—— 单一 System 锚点可能被诱饵串骗过 (22000 的
// 0x450 就有别人的 "System"), 但链上 3 个以上真实进程同时命中的概率几乎为零。
static BOOLEAN
Mdv2MemNameLooksLegit(
    _In_reads_bytes_(16) const UCHAR* Name
    )
{
    ULONG len = 0;
    while (len < 15 && Name[len] != 0) {
        if (Name[len] < 0x20 || Name[len] > 0x7E) {
            return FALSE;
        }
        len++;
    }
    if (len < 3) {
        return FALSE;
    }
    if (len == 6 && Name[0] == 'S' && Name[1] == 'y' && Name[2] == 's' &&
        Name[3] == 't' && Name[4] == 'e' && Name[5] == 'm') {
        return TRUE;
    }
    UCHAR a = (UCHAR)(Name[len - 3] | 0x20);
    UCHAR b = (UCHAR)(Name[len - 2] | 0x20);
    UCHAR c = (UCHAR)(Name[len - 1] | 0x20);
    return (a == 'e' && b == 'x' && c == 'e');
}

// 在 ActiveProcessLinks 链上前 64 个进程上验证候选 image_file_name 偏移:
// 返回「名字形状合法」的进程数, *OutWalked = 实际走过的进程数 (链路是否健康)。
static ULONG
Mdv2MemCountLegitNamesAt(
    _In_ PEPROCESS System,
    _In_ const MDV2_EPROCESS_OFFSETS* Off,
    _In_ ULONG CandidateOffset,
    _Out_ PULONG OutWalked
    )
{
    ULONG good = 0;
    ULONG walked = 0;
    PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)System + Off->active_process_links);
    PLIST_ENTRY cur = head->Flink;
    while (cur != head && walked < 64) {
        if (!mem::Mdv2MemIsKernelVaReadable(cur) || !mem::Mdv2MemIsKernelVaReadable(cur->Flink)) {
            break;
        }
        PEPROCESS proc = (PEPROCESS)((PUCHAR)cur - Off->active_process_links);
        walked++;
        if (mem::Mdv2MemIsKernelVaReadable(proc)) {
            UCHAR name[16];
            RtlZeroMemory(name, sizeof(name));
            RtlCopyMemory(name, (PUCHAR)proc + CandidateOffset, 15);
            name[15] = 0;
            if (Mdv2MemNameLooksLegit(name)) {
                good++;
            }
        }
        cur = cur->Flink;
    }
    *OutWalked = walked;
    return good;
}

static BOOLEAN
Mdv2MemVerifyEprocessOffsets(
    _In_ MDV2_EPROCESS_OFFSETS* Off      // 非 const: ImageFileName 扫描兜底会回填
    )
{
    if (g_eproc_offsets_checked) {
        return g_eproc_offsets_ok;
    }

    // 高位 IRQL: 不验证也不把 checked 置位 (2026-11-10 审查修复, 旧代码在这里
    // fail-open —— 一次高位 IRQL 首调就永久关掉自检, 与下方"绝不静默腐蚀"矛盾)。
    // 语义: 校验前的高 IRQL 调用一律 fail closed (返回 FALSE, 调用方降级);
    // 校验过的状态照常返回。首个 PASSIVE 调用会完成真正校验。
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }
    g_eproc_offsets_checked = TRUE;

    BOOLEAN ok = FALSE;
    ULONG64 dbg_sys = 0, dbg_entry = 0, dbg_f = 0, dbg_fbl = 0;
    ULONG   dbg_pid_ok = 0, dbg_peb_ok = 0;
    ULONG   dbg_walked = 0, dbg_name_good = 0, dbg_name_off = 0;
    __try {
        PEPROCESS system = PsInitialSystemProcess;
        dbg_sys = (ULONG64)system;
        if (system && mem::Mdv2MemIsKernelVaReadable(system)) {
            PLIST_ENTRY entry = (PLIST_ENTRY)((PUCHAR)system + Off->active_process_links);
            dbg_entry = (ULONG64)entry;
            // 双向自反不变量 (正确性核心):
            //   System 自身 entry 的 Flink 指向下一进程的 entry, 该 entry 的 Blink
            //   必须指回 System 的 entry —— 偏移正确时链表结构保证成立; 偏移错误时
            //   entry 不是真 LIST_ENTRY, 两个方向的指针不可能互指自身。
            //   (旧版曾误判 "Flink 反推的进程 PID==4" —— Flink 指向的是链表下一
            //    个进程, 其 PID 通常不是 4, 该检查在真机 26100 上必然失败 →
            //    所有 EPROCESS 依赖操作被自检拦死, overlay host stage 1 找不到
            //    explorer。2026-10-05 修正。)
            if (mem::Mdv2MemIsKernelVaReadable(entry) &&
                mem::Mdv2MemIsKernelVaReadable(entry->Flink) &&
                mem::Mdv2MemIsKernelVaReadable(entry->Blink)) {
                PLIST_ENTRY f = entry->Flink;
                PLIST_ENTRY b = entry->Blink;
                dbg_f = (ULONG64)f;
                ok = (f->Blink == entry) && (b->Flink == entry);
                if (ok) {
                    // 邻居反推的 EPROCESS 必须可读, 且二跳结构仍自洽
                    PEPROCESS next = (PEPROCESS)((PUCHAR)f - Off->active_process_links);
                    PEPROCESS prev = (PEPROCESS)((PUCHAR)b - Off->active_process_links);
                    if (mem::Mdv2MemIsKernelVaReadable(next) && mem::Mdv2MemIsKernelVaReadable(prev)) {
                        PLIST_ENTRY f2 = (PLIST_ENTRY)((PUCHAR)next + Off->active_process_links);
                        ok = mem::Mdv2MemIsKernelVaReadable(f2) &&
                             mem::Mdv2MemIsKernelVaReadable(f2->Flink) &&
                             (f2->Flink->Blink == f2);
                        dbg_fbl = (ULONG64)(mem::Mdv2MemIsKernelVaReadable(f2) ? f2->Flink : 0);
                    } else {
                        ok = FALSE;
                    }
                }
                if (ok) {
                    // 手动 UPID 读 (AL-8 派生偏移): System 的 PID 必须是 4。
                    // (原来这里调 PsGetProcessId —— 2026-11-07 起自检全手动引擎化)
                    ULONG64 upid = *(ULONG64*)((PUCHAR)system + Off->unique_process_id);
                    dbg_pid_ok = (upid == 4) ? 1 : 0;
                    ok = (dbg_pid_ok != 0);
                }
            }
            // System 无用户 PEB: 该偏移读出非 0 即偏移错 (独立第二信号)
            if (ok) {
                PVOID peb = *(PVOID*)((PUCHAR)system + Off->peb);
                dbg_peb_ok = (peb == NULL) ? 1 : 0;
                if (peb != NULL) {
                    ok = FALSE;
                }
            }
            // ImageFileName: System 的名字串必须 == "System\0"。档位值错时在
            // System EPROCESS 头 0x800 字节内 4 对齐扫描兜底 (命中即采纳回填)。
            // ⚠️ 2026-11-09 加固: 单一 System 锚点【不足以】判定偏移正确 ——
            //    22000 的 System 在 0x450 处恰有别的 "System" 串, 旧自检照样通过,
            //    但任意进程真名在 0x5A8 → 名字全不匹配 → 注入 stage=1 C0000225。
            //    现在每个候选 (档位值 ∪ 扫描命中) 都必须在链上多个真实进程上验
            //    名字形状, 且链路至少数出 8 个进程; 无一通过则显式失败降级。
            if (ok) {
                PUCHAR base = (PUCHAR)system;
                ULONG cand[17];
                ULONG ncand = 0;
                cand[ncand++] = Off->image_file_name;
                for (ULONG o = 0x100; o + 7 <= 0x800 && ncand < 17; o += 4) {
                    if (base[o]     == 'S' && base[o + 1] == 'y' && base[o + 2] == 's' &&
                        base[o + 3] == 't' && base[o + 4] == 'e' && base[o + 5] == 'm' &&
                        base[o + 6] == '\0') {
                        BOOLEAN dup = FALSE;
                        for (ULONG i = 0; i < ncand; i++) {
                            if (cand[i] == o) {
                                dup = TRUE;
                                break;
                            }
                        }
                        if (!dup) {
                            cand[ncand++] = o;
                        }
                    }
                }
                BOOLEAN name_ok = FALSE;
                for (ULONG i = 0; i < ncand && !name_ok; i++) {
                    ULONG walked = 0;
                    ULONG good = Mdv2MemCountLegitNamesAt(system, Off, cand[i], &walked);
                    dbg_walked = walked;
                    dbg_name_good = good;
                    dbg_name_off = cand[i];
                    if (walked >= 8 && good >= 3) {
                        Off->image_file_name = cand[i];
                        name_ok = TRUE;
                    }
                }
                if (!name_ok) {
                    ok = FALSE;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = FALSE;
    }

    g_eproc_offsets_ok = ok;
#if MDV2_FILE_DIAG
    {
        CHAR line[224];
        size_t len = 0;
        RtlStringCbPrintfA(line, sizeof(line),
            "eproc-offset-verify=%u sys=%I64x entry=%I64x flink=%I64x f2bl=%I64x pidok=%u pebok=%u al=%lx peb=%lx imgn=%lx walk=%lu ngood=%lu noff=%lx\r\n",
            (unsigned)ok, dbg_sys, dbg_entry, dbg_f, dbg_fbl, dbg_pid_ok, dbg_peb_ok,
            (unsigned long)Off->active_process_links, (unsigned long)Off->peb,
            (unsigned long)Off->image_file_name,
            (unsigned long)dbg_walked, (unsigned long)dbg_name_good,
            (unsigned long)dbg_name_off);
        if (NT_SUCCESS(RtlStringCbLengthA(line, sizeof(line), &len))) {
            HANDLE fh = NULL;
            UNICODE_STRING pth;
            OBJECT_ATTRIBUTES oa;
            IO_STATUS_BLOCK iosb = {0};
            RtlInitUnicodeString(&pth, L"\\SystemRoot\\mdv2verify.txt");
            InitializeObjectAttributes(&oa, &pth, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
            if (NT_SUCCESS(ZwCreateFile(&fh, FILE_APPEND_DATA | SYNCHRONIZE, &oa, &iosb, NULL,
                    FILE_ATTRIBUTE_NORMAL, 0, FILE_OPEN_IF,
                    FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
                ZwWriteFile(fh, NULL, NULL, NULL, &iosb, (PVOID)line, (ULONG)len, NULL, NULL);
                ZwClose(fh);
            }
        }
    }
#endif
    return ok;
}

NTSTATUS
Mdv2GetEprocessOffsets(
    _Out_ PMDV2_EPROCESS_OFFSETS OutOffsets
    )
{
    if (!OutOffsets) {
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = STATUS_NOT_SUPPORTED;
    do {
        // ============================================================================
        // EPROCESS 版本档位表 (x64)。覆盖 Win10 1507 → Win11 24H2+。
        // 每档标注来源等级: [实测]=本机(26100/26200)或用户机真机验证; [静态]=由该版本
        //   ntoskrnl.exe 导出函数立即数 (lea/mov reg,[rcx+disp]) 定值; [资料]=公开
        //   结构资料; [推断]=社区惯例值, 风险最高。
        // ⚠️ 用户硬性要求 (2026-11-09, AGENTS §二 规则 10): 版本覆盖按【最大范围】做,
        //   档位区间必须首尾相接不留整段空白 —— 相邻/未知 build 统一归到最近的档位,
        //   安全性由 Mdv2MemVerifyEprocessOffsets 兜底 (错档 = 显式拒绝降级, 绝不静默
        //   腐蚀)。用户提供的任何出问题的版本文件, 查清后的偏移【一律入库】。
        // ------------------------------------------------------------------------
        RTL_OSVERSIONINFOW ver = {0};
        ver.dwOSVersionInfoSize = sizeof(ver);
        if (!NT_SUCCESS(RtlGetVersion(&ver))) {
            ver.dwBuildNumber = WIN10_20H1;
        }

        RtlZeroMemory(OutOffsets, sizeof(*OutOffsets));

        // [资料] Win10 1507/1511
        if (ver.dwBuildNumber >= 10240 && ver.dwBuildNumber <= 10586) {
            OutOffsets->vad_root      = ((ULONG32)(0x7D8));
            OutOffsets->session_id    = ((ULONG32)(0x3C8));
            OutOffsets->inherited_pid = ((ULONG32)(0x2E0));
            OutOffsets->image_file_name = ((ULONG32)(0x2DC));
            OutOffsets->wow64_process = ((ULONG32)(0x6B0));
            OutOffsets->peb           = ((ULONG32)(0x2F8));
            OutOffsets->active_process_links = ((ULONG32)(0x2F0));
            OutOffsets->session_is_pointer   = FALSE;
            status = STATUS_SUCCESS;
            break;
        }

        // [资料] Win10 1607-1709 (+ 其间 insider build, 区间连续)
        if (ver.dwBuildNumber >= 10587 && ver.dwBuildNumber <= 16299) {
            OutOffsets->vad_root      = ((ULONG32)(0x7D8));
            OutOffsets->session_id    = ((ULONG32)(0x3C8));
            OutOffsets->inherited_pid = ((ULONG32)(0x2E0));
            OutOffsets->image_file_name = ((ULONG32)(0x2DC));
            OutOffsets->wow64_process = ((ULONG32)(0x6B0));
            OutOffsets->peb           = ((ULONG32)(0x2F8));
            OutOffsets->active_process_links = ((ULONG32)(0x2E8));
            OutOffsets->session_is_pointer   = FALSE;
            status = STATUS_SUCCESS;
            break;
        }

        // [资料] Win10 1803-1909 (项目的"旧布局"档位值)
        if (ver.dwBuildNumber >= 16300 && ver.dwBuildNumber <= 19040) {
            OutOffsets->vad_root      = ((ULONG32)(0x7D8));
            OutOffsets->session_id    = ((ULONG32)(0x3C8));
            OutOffsets->inherited_pid = ((ULONG32)(0x5F0));
            OutOffsets->image_file_name = ((ULONG32)(0x450));
            OutOffsets->wow64_process = ((ULONG32)(0x6B0));
            OutOffsets->peb           = ((ULONG32)(0x5B0));
            OutOffsets->active_process_links = ((ULONG32)(0x2E8));
            OutOffsets->session_is_pointer   = FALSE;
            status = STATUS_SUCCESS;
            break;
        }

        // [实测] Win10 2004-22H2 (19041-19045) + 20xxx insider (区间连续)
        //   (Vergilius 19041/20H2/21H1/21H2/22H2 一致; 本项目 19045 真机验证)
        if (ver.dwBuildNumber >= 19041 && ver.dwBuildNumber <= 21999) {
            OutOffsets->vad_root      = ((ULONG32)(0x7D8));
            OutOffsets->session_id    = ((ULONG32)(0x3C8));
            OutOffsets->inherited_pid = ((ULONG32)(0x5F0));
            OutOffsets->image_file_name = ((ULONG32)(0x450));
            OutOffsets->wow64_process = ((ULONG32)(0x6B0));
            OutOffsets->peb           = ((ULONG32)(0x550));
            OutOffsets->active_process_links = ((ULONG32)(0x448));
            OutOffsets->session_is_pointer   = FALSE;
            status = STATUS_SUCCESS;
            break;
        }

        // [静态] Win11 21H2-23H2 (22000-22631) + 其间 insider (区间连续) ——
        //   与 Win10 19041 布局【不同】。2026-11-09 由 22000.2600 的 ntoskrnl.exe
        //   导出函数立即数逐项定值:
        //     PsGetProcessImageFileName   lea rax,[rcx+5A8]  ← 0x450 是假锚点
        //     PsGetProcessId              mov rax,[rcx+440]
        //     PsGetProcessPeb             mov rax,[rcx+550]
        //     PsGetProcessInheritedFromUniqueProcessId  [rcx+540]
        //     PsGetProcessWow64Process    mov rax,[rcx+580]
        //     PsGetProcessSessionId(+Ex)  helper [rcx+558] = Session 指针, SessionId 在 +8
        //   VadRoot 0x7D8: 与 26200 逐字段对照得两个平移群 —— 低区 (Id/Peb/Session/
        //     imgn/inherited/wow64) +0x270, 高区 (ExitStatus 0x554/ServerSilo 0x5F0/
        //     IsSystemProcess 0x5FC/DxgProcess 0x6E0) +0x280。两群差 0x10 = 24H2 把
        //     VadRoot+VadHint (0x558/0x560) 换成了 Vm 指针。VadRoot 紧邻高区的
        //     ExitStatus (0x554→0x7D4), 故 22000 = 0x554+0x280+4 = 0x7D8 (= 家族值)。
        //   ⚠️ 历史事故: 旧版把 19041-22631 合成一档 (沿用 19041 的 imgn 0x450 /
        //      session 内联 0x3C8)。22000 的 System EPROCESS 在 0x450 处恰有别的
        //      "System" 串 → 自检照样过, 但任意进程真名在 0x5A8 → 名字全不匹配 →
        //      找不到 explorer → 注入 stage=1 恒 C0000225, GUI 不显示
        //      (鼠标捕获走 input hook, 与注入解耦, 所以"鼠标正常但没画面")。
        //   2026-11-14 复验: 用户提供 22000 ntoskrnl.exe, tools/ntstatic.py
        //      (导出序号表修正后) 七项交叉复验全部一致: Id=0x440(=al-8✓)
        //      imgn=0x5A8 peb=0x550 inherited=0x540 wow64=0x580 ExitStatus=0x7D4
        //      session helper=[rcx+558]→SessionId=[Session+8]✓ —— 档位零漂移。
        if (ver.dwBuildNumber >= 22000 && ver.dwBuildNumber <= 26099) {
            OutOffsets->vad_root      = ((ULONG32)(0x7D8));
            OutOffsets->session_id    = ((ULONG32)(0x558));  // Session 指针偏移
            OutOffsets->inherited_pid = ((ULONG32)(0x540));
            OutOffsets->image_file_name = ((ULONG32)(0x5A8));
            OutOffsets->wow64_process = ((ULONG32)(0x580));
            OutOffsets->peb           = ((ULONG32)(0x550));
            OutOffsets->active_process_links = ((ULONG32)(0x448));
            OutOffsets->session_is_pointer   = TRUE;
            status = STATUS_SUCCESS;
            break;
        }

        // [实测] Win11 24H2+ (26100+) —— EPROCESS 重大重构 (Germanium R1)
        //   Vergilius (24H2/Server 2025) + borderGate 实测 `dt nt!_EPROCESS` 双重确认
        if (ver.dwBuildNumber >= 26100) {
            OutOffsets->vad_root      = ((ULONG32)(0x558));
            OutOffsets->session_id    = ((ULONG32)(0x2E8));   // Session 指针偏移, 非 SessionId
            OutOffsets->inherited_pid = ((ULONG32)(0x2D0));
            OutOffsets->image_file_name = ((ULONG32)(0x338)); // [实测 r12] 0x450 是假锚点:
                // System 的 EPROCESS 在 0x450 恰有别的 "System" 串, 自检照样过, 但
                // 任意进程的 ImageFileName 真身在 0x338 (F8 探针裸扫实测) → 名字
                // 全不匹配 → 注入 stage=1 恒 C0000225。错档值时扫描兜底取首个命中
                // (0x338 < 0x450, 先扫到真身)。
            OutOffsets->wow64_process = ((ULONG32)(0x310));
            OutOffsets->peb           = ((ULONG32)(0x2E0));
            OutOffsets->active_process_links = ((ULONG32)(0x1D8));
            OutOffsets->session_is_pointer   = TRUE;
            status = STATUS_SUCCESS;
            break;
        }

        // 不在任何档位 (或 RtlGetVersion 失败且 build 落空): 显式拒绝
        status = STATUS_NOT_SUPPORTED;
    } while (FALSE);

    if (NT_SUCCESS(status)) {
        // UniqueProcessId 紧邻 ActiveProcessLinks 前一个 qword (全部已知 x64 档位
        // 一致, 无需单独档值); 正确性由 verify 的 "System PID==4" 自检把关。
        OutOffsets->unique_process_id = OutOffsets->active_process_links - 8;
    }

    // 版本偏移运行时自检 (换版本防线): 错则显式拒绝, 调用方降级
    if (!Mdv2MemVerifyEprocessOffsets(OutOffsets)) {
        status = STATUS_UNSUCCESSFUL;
    }
    return status;
}

// 读取进程 SessionId (统一入口，屏蔽 24H2 结构变化，见 kernel_types.h 声明)
ULONG
Mdv2ReadProcessSessionId(
    _In_ PEPROCESS Process,
    _In_ const MDV2_EPROCESS_OFFSETS* Offsets
    )
{
    if (!Process || !Offsets) {
        return 0;
    }

    PVOID value = *(PVOID*)((PUCHAR)Process + Offsets->session_id);

    if (Offsets->session_is_pointer) {
        // 24H2: value 为 Session 指针，指向 _PSP_SESSION_SPACE，
        //       SessionId 位于 +8 处 (实测偏移，结构未公开)
        if (!value || !mem::Mdv2MemIsKernelVaReadable(value)) {
            return 0;
        }
        return *(PULONG)((PUCHAR)value + ((ULONG32)(8)));
    }

    // 旧版: session_id 偏移处直接就是 SessionId (ULONG)
    return (ULONG)(ULONG_PTR)value;
}

// ============================================================================
// 手动 EPROCESS 内省引擎 (§13.50 审计项③: Ps* API 手动等价)
// 全部走 Mdv2GetEprocessOffsets 档位偏移 + "System PID==4 / 名串 / 双向链表"
// 运行时自检 —— 换版本防线与引擎一体, 不引入任何 Ps* 外部调用。
// (memory.h 的声明在 namespace mem —— 本块定义与之一致, 调用方统一 mem::)
// ============================================================================

namespace mem {

// MmIsAddressValid 的手动替代: 内核 VA → 当前 CR3 译址, 全程物理读引擎。
// 内核半区在所有 CR3 中同映射 (KVA Shadow 只裁用户半区), 用 __readcr3() 即可,
// 不依赖 EPROCESS 偏移引擎 (无递归)。IRQL 上限 = 物理读引擎 (MmCopyMemory)。
BOOLEAN
Mdv2MemIsKernelVaReadable(
    _In_ const VOID* Va
    )
{
    ULONG64 va = (ULONG64)(ULONG_PTR)Va;
    if (va < 0xFFFF800000000000ULL) {
        return FALSE;
    }
    if (KeGetCurrentIrql() > APC_LEVEL) {
        return FALSE;
        // 门 = APC: 底下是四级译址 → MmCopyMemory 物理读, 其真机契约 ≤APC
        // (§13.49 铁证 tf=1110: DISPATCH 下恒失败, 不崩但全 FALSE)。所以
        // 【遍历调用方必须在 PASSIVE 跑, 不得 KeRaiseIrqlToDpcLevel】—— r1 轮
        // T1/T2b/stage=1 恒 C0000225 的根因就是枚举循环先升了 DPC, 门把每个
        // 地址都判成"不可读"。DPC 下需要读内核地址的地方用 __try 直读, 不走本门。
    }
    ULONG64 gpa = 0;
    return Mdv2MemTranslateGvaToGpa(__readcr3(), va, &gpa, 0);
}

// 读 EPROCESS.UniqueProcessId (PsGetProcessId 手动等价)
NTSTATUS
Mdv2MemEprocGetPid(
    _In_ PEPROCESS Process,
    _Out_ PULONG Pid
    )
{
    if (!Process || !Pid) return STATUS_INVALID_PARAMETER;
    *Pid = 0;
    MDV2_EPROCESS_OFFSETS off;
    if (!NT_SUCCESS(Mdv2GetEprocessOffsets(&off))) return STATUS_NOT_SUPPORTED;
    NTSTATUS st;
    __try {
        *Pid = (ULONG)(*(ULONG64*)((PUCHAR)Process + off.unique_process_id));
        st = STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        st = STATUS_ACCESS_VIOLATION;
    }
    return st;
}

// 读 EPROCESS.ImageFileName 15 字符短名 (PsGetProcessImageFileName 手动等价;
// 返回副本而非指针 —— 调用方缓冲 16 字节, [15] 恒 NUL)
NTSTATUS
Mdv2MemEprocGetImageName(
    _In_ PEPROCESS Process,
    _Out_writes_bytes_(16) UCHAR OutName[16]
    )
{
    if (!Process || !OutName) return STATUS_INVALID_PARAMETER;
    MDV2_EPROCESS_OFFSETS off;
    if (!NT_SUCCESS(Mdv2GetEprocessOffsets(&off))) return STATUS_NOT_SUPPORTED;
    NTSTATUS st;
    __try {
        RtlCopyMemory(OutName, (PUCHAR)Process + off.image_file_name, 15);
        OutName[15] = 0;
        st = STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        st = STATUS_ACCESS_VIOLATION;
    }
    return st;
}

// 读 EPROCESS.Wow64Process 指针 (PsGetProcessWow64Process 手动等价)
NTSTATUS
Mdv2MemEprocGetWow64(
    _In_ PEPROCESS Process,
    _Out_ PVOID* Wow64Process
    )
{
    if (!Process || !Wow64Process) return STATUS_INVALID_PARAMETER;
    *Wow64Process = NULL;
    MDV2_EPROCESS_OFFSETS off;
    if (!NT_SUCCESS(Mdv2GetEprocessOffsets(&off))) return STATUS_NOT_SUPPORTED;
    NTSTATUS st;
    __try {
        *Wow64Process = *(PVOID*)((PUCHAR)Process + off.wow64_process);
        st = STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        st = STATUS_ACCESS_VIOLATION;
    }
    return st;
}

// 按 PID 查 EPROCESS (PsLookupProcessByProcessId 手动等价):
// 手动走 ActiveProcessLinks (不可被 hook), 命中后 ObReferenceObjectByPointer
// 引用 —— 与 PsLookup 同语义返回【已引用】指针, 调用方既有 ObfDereference
// 配对零改动。
NTSTATUS
Mdv2MemEprocRefByPid(
    _In_ ULONG Pid,
    _Out_ PEPROCESS* OutProcess
    )
{
    if (!Pid || !OutProcess) return STATUS_INVALID_PARAMETER;
    *OutProcess = NULL;
    MDV2_EPROCESS_OFFSETS off;
    if (!NT_SUCCESS(Mdv2GetEprocessOffsets(&off))) return STATUS_NOT_SUPPORTED;
    if (!PsInitialSystemProcess) return STATUS_NOT_FOUND;
    PLIST_ENTRY head = (PLIST_ENTRY)
        ((PUCHAR)PsInitialSystemProcess + off.active_process_links);
    if (!Mdv2MemIsKernelVaReadable(head)) return STATUS_NOT_FOUND;

    NTSTATUS st = STATUS_NOT_FOUND;
    __try {
        ULONG guard = 0;
        for (PLIST_ENTRY entry = head->Flink;
             entry && entry != head && guard++ < 4096;
             entry = entry->Flink) {
            PEPROCESS proc = (PEPROCESS)((PUCHAR)entry - off.active_process_links);
            if (!Mdv2MemIsKernelVaReadable(proc)) {
                break;                      // 链表尾端踩空 → 终止 (不蓝屏)
            }
            ULONG64 upid = *(ULONG64*)((PUCHAR)proc + off.unique_process_id);
            if (upid == (ULONG64)Pid) {
                st = ObReferenceObjectByPointer(proc, 0, *PsProcessType, KernelMode);
                if (NT_SUCCESS(st)) {
                    *OutProcess = proc;
                }
                break;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        st = STATUS_ACCESS_VIOLATION;
        *OutProcess = NULL;
    }
    return st;
}

}  // namespace mem

// 解析未导出的内核链表头 (运行时，加载期零符号依赖，见 kernel_types.h 声明)
NTSTATUS
Mdv2ResolveKernelLists(
    _Out_opt_ PLIST_ENTRY* ProcessListHead,
    _Out_opt_ PLIST_ENTRY* ModuleListHead
    )
{
    static PLIST_ENTRY cached_process_head = NULL;
    static PLIST_ENTRY cached_module_head = NULL;

    // 已缓存直接返回
    if ((!ProcessListHead || cached_process_head) &&
        (!ModuleListHead || cached_module_head)) {
        if (ProcessListHead) *ProcessListHead = cached_process_head;
        if (ModuleListHead) *ModuleListHead = cached_module_head;
        return STATUS_SUCCESS;
    }

    // 进程链表头: System 进程 (ntddk.h 导出) + ActiveProcessLinks 偏移
    if (ProcessListHead && !cached_process_head) {
        MDV2_EPROCESS_OFFSETS off;
        if (!NT_SUCCESS(Mdv2GetEprocessOffsets(&off))) {
            return STATUS_UNSUCCESSFUL;
        }
        PLIST_ENTRY head = (PLIST_ENTRY)
            ((PUCHAR)PsInitialSystemProcess + off.active_process_links);
        if (!head || !mem::Mdv2MemIsKernelVaReadable(head)) {
            return STATUS_NOT_FOUND;
        }
        cached_process_head = head;
        *ProcessListHead = head;
    }

    // 模块链表头: 数据导出运行时解析 (避免加载期符号依赖)
    if (ModuleListHead && !cached_module_head) {
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, L"PsLoadedModuleList");
        PVOID addr = MmGetSystemRoutineAddress(&name);
        if (!addr || !mem::Mdv2MemIsKernelVaReadable(addr)) {
            return STATUS_NOT_FOUND;
        }
        cached_module_head = (PLIST_ENTRY)addr;
        *ModuleListHead = (PLIST_ENTRY)addr;
    }

    return STATUS_SUCCESS;
}


// ============================================================================
// VAD 树按地址查找 (原型 PTE 兜底翻译用)。
//
// 2026-11-07 最小暴露面审计: 旧 EnumVad/PushStack/PopStack/StrExist 全项目
// 零调用者 (grep 计数验证), 一并删除 —— 它们带着 7 处 MmIsAddressValid。
// 剩余这一处同样换手译址: Mdv2MemIsKernelVaReadable 用 __readcr3() +
// 四级页表遍历判读 (pid=0 纯 CR3 场景不走原型兜底, 与本函数无递归环)。
// ============================================================================

PMMVAD FindVadByAddress(PMMVAD Root, ULONG64 address) {
    PMMVAD node = Root;
    ULONG64 vpn = address >> 12;
    // 深度上限: AVL 树对几千个 VAD 深度 < 24; 64 足够且能挡住"错档根指针"
    // 造成的指针环 (读可读 ≠ 结构正确, 成环会无限循环 → PASSIVE 线程挂死)。
    ULONG depth = 0;

    __try {
        while (node) {
            if (++depth > 64)
                return NULL;
            if (!mem::Mdv2MemIsKernelVaReadable(node))
                return NULL;

            ULONG64 start = ((ULONG64)node->Core.StartingVpn | ((ULONG64)node->Core.StartingVpnHigh << 32));
            ULONG64 end = ((ULONG64)node->Core.EndingVpn | ((ULONG64)node->Core.EndingVpnHigh << 32));

            if (vpn >= start && vpn <= end)
                return node;

            if (vpn < start)
                node = (PMMVAD)node->Core.VadNode.Left;
            else
                node = (PMMVAD)node->Core.VadNode.Right;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return NULL;
    }
    return NULL;
}

// ============================================================================
// 进程管理 (SSDT 基础设施 + PE 文件映像工具)
// (从 injector.cpp 挪出 —— 注入文件只保留注入逻辑)
// ============================================================================

#include <ntifs.h>
#include <ntstrsafe.h>
#include <ntimage.h>

namespace proc {

// 线程恢复: 直呼 NtResumeThread 后进程才真正开始跑 (kernel32 亦如此)
typedef NTSTATUS(NTAPI* LPFN_NTRESUMETHREAD)(IN HANDLE ThreadHandle, OUT PULONG PreviousSuspendCount);

// 注: 进程/线程操作类调用一律走本文件下方的 Mdv2Proc* 动态解析包装 ——
//     不 import ZwOpenProcess/ZwTerminateProcess/ZwQueryInformationProcess/
//     ZwOpenThread/ZwSetInformationProcess (最小暴露面: import 表不留能力信号)。
#define MDV2_ProcessSessionInformation 24   // PROCESSINFOCLASS 枚举值 (PHNT 定案)


static PMDV2_SSDT g_ServiceTable = NULL;   // KeServiceDescriptorTable
static BOOLEAN g_ServiceTableResolved = FALSE;
static ULONG g_NtCreateThreadExIndex = 0;                   // NtCreateThreadEx 系统调用号
static ULONG     g_NtResumeThreadIdx = 0;                   // 其服务号 (登记 hook 监控用)
static BOOLEAN   g_NtResumeThreadNoted = FALSE;
static ULONGLONG g_NtResumeThreadAddr = 0;                  // NtResumeThread SSDT 地址

// 前置声明 (Mdv2ProcRestartExplorer 内复用)
NTSTATUS Mdv2ProcResumeThread(_In_ HANDLE ThreadHandle, _Out_opt_ PULONG PreviousSuspendCount);


// RVA → 文件偏移 (节遍历)
ULONG64
Mdv2ProcRvaToFoa(
    _In_ PIMAGE_DOS_HEADER Dos,
    _In_ PIMAGE_NT_HEADERS64 Nt,
    _In_ ULONG64 Rva
    )
{
    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(Nt);
    for (USHORT i = 0; i < Nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (sec->VirtualAddress <= Rva &&
            Rva < (ULONG64)sec->VirtualAddress + sec->SizeOfRawData) {
            return Rva - sec->VirtualAddress + sec->PointerToRawData;
        }
    }
    return 0;   // 头部区 (SizeOfHeaders 内) 或找不到 → 0 (文件映像头部本身在偏移 0 起)
}


// 在"文件映像"缓冲里解析导出函数 RVA (不触碰任何进程)
// 返回 0 = 未找到 / 转发导出 (不支持)
// ⚠️ BufferSize 必须传真实缓冲长度: 缓冲内容来自磁盘/外部, PE 头不可信 ——
//    所有指针偏移都在缓冲内收口 (AGENTS §13.46 H3), 杜绝 OOB 读。
ULONG64
Mdv2ProcGetExportRvaFromBuffer(
    _In_ PVOID ImageBuffer,
    _In_ SIZE_T BufferSize,
    _In_z_ const char* FuncName
    )
{
    if (!ImageBuffer || !FuncName || BufferSize < (sizeof(IMAGE_DOS_HEADER) + 4)) return 0;

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ImageBuffer;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    // e_lfanew 必须落在缓冲内且容纳完整 NT 头 (含节表)
    if (dos->e_lfanew < sizeof(IMAGE_DOS_HEADER) ||
        (SIZE_T)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > BufferSize) {
        return 0;
    }

    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)ImageBuffer + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    // 节表收口 (RvaToFoa 按它遍历)
    SIZE_T sec_end = (SIZE_T)dos->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                     nt->FileHeader.SizeOfOptionalHeader +
                     (SIZE_T)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (sec_end > BufferSize) return 0;

    ULONG64 exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    ULONG64 exp_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!exp_rva || !exp_size) return 0;

    ULONG64 exp_dir_foa = Mdv2ProcRvaToFoa(dos, nt, exp_rva);
    if (!exp_dir_foa || exp_dir_foa + sizeof(IMAGE_EXPORT_DIRECTORY) > BufferSize) return 0;
    PIMAGE_EXPORT_DIRECTORY exp_dir =
        (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)ImageBuffer + exp_dir_foa);
    if (!exp_dir->NumberOfNames) return 0;

    ULONG64 functions_foa = Mdv2ProcRvaToFoa(dos, nt, exp_dir->AddressOfFunctions);
    ULONG64 names_foa = Mdv2ProcRvaToFoa(dos, nt, exp_dir->AddressOfNames);
    ULONG64 ordinals_foa = Mdv2ProcRvaToFoa(dos, nt, exp_dir->AddressOfNameOrdinals);
    if (!functions_foa || !names_foa || !ordinals_foa) return 0;
    // 三个数组各自按用途收口到缓冲内
    if (functions_foa + (SIZE_T)exp_dir->NumberOfFunctions * sizeof(ULONG) > BufferSize) return 0;
    if (names_foa + (SIZE_T)exp_dir->NumberOfNames * sizeof(ULONG) > BufferSize) return 0;
    if (ordinals_foa + (SIZE_T)exp_dir->NumberOfNames * sizeof(USHORT) > BufferSize) return 0;

    PULONG functions = (PULONG)((PUCHAR)ImageBuffer + functions_foa);
    PULONG names = (PULONG)((PUCHAR)ImageBuffer + names_foa);
    PUSHORT ordinals = (PUSHORT)((PUCHAR)ImageBuffer + ordinals_foa);

    SIZE_T name_len = strlen(FuncName);

    for (ULONG i = 0; i < exp_dir->NumberOfNames; ++i) {
        ULONG64 name_foa = Mdv2ProcRvaToFoa(dos, nt, names[i]);
        if (!name_foa) continue;
        // 导出名串在缓冲内逐字节收口 (不依赖 NUL 终止: 防尾部串读出缓冲)
        SIZE_T remain = BufferSize - name_foa;
        const char* name = (const char*)((PUCHAR)ImageBuffer + name_foa);
        BOOLEAN eq = FALSE;
        if (remain > name_len) {
            eq = TRUE;
            for (SIZE_T j = 0; j <= name_len; ++j) {
                char c = name[j];
                char w = FuncName[j];
                if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
                if (w >= 'A' && w <= 'Z') w = (char)(w - 'A' + 'a');
                if (c != w) { eq = FALSE; break; }
                if (j == name_len) break;   // 两侧都已含 NUL 且相等
            }
        }
        if (eq) {
            USHORT ord = ordinals[i];
            if (ord >= exp_dir->NumberOfFunctions) return 0;
            ULONG func_rva = functions[ord];
            // 转发导出: RVA 落在导出目录内部 → 指向转发名字符串, 不支持
            if (func_rva >= exp_rva && func_rva < exp_rva + exp_size) return 0;
            return func_rva;
        }
    }
    return 0;
}


// ============================================================================
// 文件读取 (NT 路径 → 内核缓冲)
// ============================================================================

NTSTATUS
Mdv2ProcReadFileToBuffer(
    _In_z_ PCWSTR NtPath,
    _Out_ PVOID* Buffer,
    _Out_ PSIZE_T Size
    )
{
    if (!NtPath || !Buffer || !Size) return STATUS_INVALID_PARAMETER;
    *Buffer = NULL;
    *Size = 0;

    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb = {0};
    HANDLE fh = NULL;

    RtlInitUnicodeString(&path, NtPath);
    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    NTSTATUS status = ZwCreateFile(&fh, FILE_GENERIC_READ, &oa, &iosb, NULL,
                                   FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
                                   FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(status)) return status;

    FILE_STANDARD_INFORMATION fi = {0};
    status = ZwQueryInformationFile(fh, &iosb, &fi, sizeof(fi), FileStandardInformation);
    if (!NT_SUCCESS(status) || fi.EndOfFile.QuadPart <= 0 || fi.EndOfFile.HighPart != 0) {
        ZwClose(fh);
        return NT_SUCCESS(status) ? STATUS_FILE_INVALID : status;
    }

    SIZE_T file_size = (SIZE_T)fi.EndOfFile.QuadPart;
    PVOID buffer = ExAllocatePoolWithTag(PagedPool, file_size, 'pMkK');
    if (!buffer) {
        ZwClose(fh);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    LARGE_INTEGER offset = {0};
    status = ZwReadFile(fh, NULL, NULL, NULL, &iosb, buffer, (ULONG)file_size, &offset, NULL);
    ZwClose(fh);
    if (!NT_SUCCESS(status) || iosb.Information != file_size) {
        ExFreePoolWithTag(buffer, 'pMkK');
        return NT_SUCCESS(status) ? STATUS_FILE_INVALID : status;
    }

    *Buffer = buffer;
    *Size = file_size;
    return STATUS_SUCCESS;
}

VOID
Mdv2ProcFreeFileBuffer(
    _In_ PVOID Buffer
    )
{
    if (Buffer) {
        ExFreePoolWithTag(Buffer, 'pMkK');
    }
}


// ============================================================================
// SSDT 解析 (LSTAR 定位法, 失败回退特征扫描)
//
// 回退路径: nt!_stricmp 处正向扫描 KiSystemServiceUser 特征 (13 字节), 依赖
//   _stricmp 与 KiSystemServiceRepeat 的相对布局, 版本升级有失效风险。
// 加固法: __readmsr(LSTAR) 直接落在 KiSystemCall64 入口, 特征必在其后
//   ~0x400 内, 与镜像布局无关。优先 LSTAR, 失败回退特征扫描。
// ============================================================================

// nt!KiSystemServiceUser 索引解码序列 (特征序列, x64)
static const UCHAR Mdv2SsdtPattern[] = {
    0x8B, 0xF8,             // mov edi, eax
    0xC1, 0xEF, 0x07,       // shr edi, 7
    0x83, 0xE7, 0x20,       // and edi, 20h
    0x25, 0xFF, 0x0F, 0x00, 0x00  // and eax, 0FFFh
};

// 在 [Start, Start+Range) 内找特征, 返回命中地址, 未命中返回 0
static ULONGLONG
Mdv2ProcPatternScan(
    _In_ ULONGLONG Start,
    _In_ ULONGLONG Range
    )
{
    ULONGLONG end = Start + Range;
    for (ULONGLONG p = Start; p + sizeof(Mdv2SsdtPattern) <= end; p++) {
        BOOLEAN hit = TRUE;
        const UCHAR* cur = (const UCHAR*)p;
        for (ULONG i = 0; i < sizeof(Mdv2SsdtPattern); i++) {
            if (cur[i] != Mdv2SsdtPattern[i]) { hit = FALSE; break; }
        }
        if (hit) return p;
    }
    return 0;
}

// 特征命中点后 50 字节内找 lea r10,[KeServiceDescriptorTable] (4C 8D 15 rel32)
static PMDV2_SSDT
Mdv2ProcLeaTableAfter(
    _In_ ULONGLONG Hit
    )
{
    for (ULONGLONG p = Hit; p < Hit + 50; p++) {
        if (*(USHORT*)p == 0x8D4C && *((PUCHAR)p + 2) == 0x15) {
            // lea r10, [rip+rel32]: 指令长 7, 目标 = p + 7 + rel32
            return (PMDV2_SSDT)(p + 7 + *(LONG*)(p + 3));
        }
    }
    return NULL;
}

NTSTATUS
Mdv2ProcResolveServiceTable(
    VOID
    )
{
    if (g_ServiceTableResolved) {
        return g_ServiceTable ? STATUS_SUCCESS : STATUS_NOT_FOUND;
    }
    g_ServiceTableResolved = TRUE;

    PVOID ntos_base = NULL;
    ULONG ntos_size = 0;
    WCHAR k_ntos[] = L"ntoskrnl.exe";
    if (!NT_SUCCESS(mem::Mdv2MemGetModuleBase(0, k_ntos, &ntos_base, &ntos_size)) ||
        !ntos_base || ntos_size < 0x1000) {
        return STATUS_NOT_FOUND;
    }

    PMDV2_SSDT table = NULL;

    // ---- 主路: LSTAR → KiSystemCall64 入口, 特征必在附近 ----
    __try {
        ULONGLONG lstar = __readmsr(0xC0000082);    // MSR_LSTAR
        // 内核地址合法性
        if (lstar >= (ULONGLONG)ntos_base &&
            lstar < (ULONGLONG)ntos_base + ntos_size) {
            ULONGLONG hit = Mdv2ProcPatternScan(lstar, 0x400);
            if (hit) {
                table = Mdv2ProcLeaTableAfter(hit);
            }
            // 兜底: 入口后第一个 lea r10 (KiSystemServiceRepeat 固定形状)
            if (!table) {
                for (ULONGLONG p = lstar; p < lstar + 0x400; p++) {
                    if (*(USHORT*)p == 0x8D4C && *((PUCHAR)p + 2) == 0x15) {
                        PMDV2_SSDT cand =
                            (PMDV2_SSDT)(p + 7 + *(LONG*)(p + 3));
                        if ((ULONGLONG)cand >= (ULONGLONG)ntos_base &&
                            (ULONGLONG)cand < (ULONGLONG)ntos_base + ntos_size &&
                            cand->NumberOfServices >= 0x100 && cand->NumberOfServices <= 0x2000) {
                            table = cand;
                        }
                        break;   // 只认第一个, 命中但校验失败也不继续 (避免误配)
                    }
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        table = NULL;
    }

    // ---- 回退: 特征扫描 (_stricmp 处正向扫, 需读盘解析 ntoskrnl 导出) ----
    if (!table) {
        PVOID ntos_file = NULL;
        SIZE_T ntos_file_size = 0;
        WCHAR k_ntos_path[] = L"\\SystemRoot\\System32\\ntoskrnl.exe";
        if (NT_SUCCESS(Mdv2ProcReadFileToBuffer(k_ntos_path,
                                                 &ntos_file, &ntos_file_size)) && ntos_file) {
            ULONG64 stricmp_rva = Mdv2ProcGetExportRvaFromBuffer(ntos_file, ntos_file_size, "_stricmp");
            Mdv2ProcFreeFileBuffer(ntos_file);
            if (stricmp_rva) {
                ULONGLONG scan_start = (ULONGLONG)ntos_base + stricmp_rva;
                ULONGLONG range = ntos_size - stricmp_rva;
                if (range > 0x500000) range = 0x500000;   // 扫描半径
                __try {
                    ULONGLONG hit = Mdv2ProcPatternScan(scan_start, range);
                    if (hit) {
                        table = Mdv2ProcLeaTableAfter(hit);
                    }
                }
                __except (EXCEPTION_EXECUTE_HANDLER) {
                    table = NULL;
                }
            }
        }
    }

    // ---- 最终校验: 表必须在 ntoskrnl 镜像内, 服务数合理 ----
    if (!table ||
        (ULONGLONG)table < (ULONGLONG)ntos_base ||
        (ULONGLONG)table >= (ULONGLONG)ntos_base + ntos_size ||
        table->NumberOfServices < 0x100 || table->NumberOfServices > 0x2000) {
        g_ServiceTable = NULL;
        return STATUS_NOT_FOUND;
    }

    g_ServiceTable = table;
    return STATUS_SUCCESS;
}

// 系统调用号解析:
// 读盘解析 ntdll.dll 的 Zw 导出 → Zw stub 第 +4 字节即系统调用号
ULONG
Mdv2ProcGetSyscallIndex(
    _In_z_ UCHAR* FunctionName
    )
{
    if (!FunctionName) return 0;

    PVOID ntdll_file = NULL;
    SIZE_T ntdll_file_size = 0;
    WCHAR k_ntdll_path[] = L"\\SystemRoot\\System32\\ntdll.dll";
    if (!NT_SUCCESS(Mdv2ProcReadFileToBuffer(k_ntdll_path,
                                                &ntdll_file, &ntdll_file_size)) || !ntdll_file) {
        return 0;
    }

    ULONG result = 0;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ntdll_file;
    PIMAGE_NT_HEADERS64 nt = NULL;

    __try {
        do {
            if (dos->e_magic != IMAGE_DOS_SIGNATURE) break;
            nt = (PIMAGE_NT_HEADERS64)((PUCHAR)ntdll_file + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE) break;

            ULONG64 exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
            ULONG64 exp_size = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
            if (!exp_rva || !exp_size) break;

            PIMAGE_EXPORT_DIRECTORY exp_dir =
                (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)ntdll_file + Mdv2ProcRvaToFoa(dos, nt, exp_rva));
            if (!exp_dir || !exp_dir->NumberOfNames) break;

            ULONG64 functions_foa = Mdv2ProcRvaToFoa(dos, nt, exp_dir->AddressOfFunctions);
            ULONG64 names_foa = Mdv2ProcRvaToFoa(dos, nt, exp_dir->AddressOfNames);
            ULONG64 ordinals_foa = Mdv2ProcRvaToFoa(dos, nt, exp_dir->AddressOfNameOrdinals);
            if (!functions_foa || !names_foa || !ordinals_foa) break;

            PULONG functions = (PULONG)((PUCHAR)ntdll_file + functions_foa);
            PULONG names = (PULONG)((PUCHAR)ntdll_file + names_foa);
            PUSHORT ordinals = (PUSHORT)((PUCHAR)ntdll_file + ordinals_foa);

            for (ULONG i = 0; i < exp_dir->NumberOfNames; ++i) {
                ULONG64 name_foa = Mdv2ProcRvaToFoa(dos, nt, names[i]);
                if (!name_foa) continue;
                char* name = (char*)((PUCHAR)ntdll_file + name_foa);

                // 只认 Zw 开头的导出, 改名 Nt 后比较
                if (name[0] != 'Z' || name[1] != 'w') continue;
                name[0] = 'N'; name[1] = 't';

                if (Mdv2StrAcieq(name, (const char*)FunctionName)) {
                    // Zw stub: mov r10,rcx (3B) + mov eax,<index> (5B) → index 在函数体 +4
                    ULONG func_rva = functions[ordinals[i]];
                    ULONG64 func_foa = Mdv2ProcRvaToFoa(dos, nt, func_rva);
                    if (func_foa) {
                        result = *(PULONG)((PUCHAR)ntdll_file + func_foa + 4);
                    }
                    break;
                }
            }
        } while (FALSE);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        result = 0;
    }

    Mdv2ProcFreeFileBuffer(ntdll_file);
    return result;
}

// SSDT 项 = (表项 >> 4) + 表基址
ULONGLONG
Mdv2ProcGetSyscallAddr(
    _In_ ULONG Index
    )
{
    if (!NT_SUCCESS(Mdv2ProcResolveServiceTable()) || !g_ServiceTable) {
        return 0;
    }
    if (Index >= (ULONG)g_ServiceTable->NumberOfServices) {
        return 0;
    }

    LONG entry = ((PLONG)g_ServiceTable->ServiceTableBase)[Index];
    return (ULONGLONG)((ULONGLONG)((ULONG64)entry >> 4) +
                       (ULONGLONG)g_ServiceTable->ServiceTableBase);
}


// 恢复挂起态线程 (SSDT 直呼 NtResumeThread; 幂等解析缓存)
NTSTATUS
Mdv2ProcResumeThread(
    _In_ HANDLE ThreadHandle,
    _Out_opt_ PULONG PreviousSuspendCount
    )
{
    if (!g_NtResumeThreadAddr) {
        CHAR k_nrt[] = "NtResumeThread";
        LONG idx = Mdv2ProcGetSyscallIndex((UCHAR*)k_nrt);
        if (!idx) return STATUS_NOT_FOUND;
        g_NtResumeThreadIdx = (ULONG)idx;
        g_NtResumeThreadAddr = Mdv2ProcGetSyscallAddr(idx);
    }
    if (!g_NtResumeThreadAddr) return STATUS_NOT_FOUND;
    if (!g_NtResumeThreadNoted && g_NtResumeThreadIdx) {
        // 首次使用: 登记进 hook 监控 (SSDT 项/入口字节周期复核)
        CHAR kn_rt[] = "NtResumeThread";
        g_NtResumeThreadNoted = TRUE;
    }
    LPFN_NTRESUMETHREAD resume = (LPFN_NTRESUMETHREAD)g_NtResumeThreadAddr;
    ULONG prev = 0;
    NTSTATUS st = resume(ThreadHandle, &prev);
    if (PreviousSuspendCount) *PreviousSuspendCount = prev;
    return st;
}

// ============================================================================
// 系统调用动态解析包装 (最小暴露面: 进程/线程操作类调用不进口表)
// 名字 → 系统调用号 → SSDT 地址; 每个包装各自缓存一次解析结果。
// ============================================================================
typedef NTSTATUS(NTAPI* LPFN_NT_OPENPROCESS)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
typedef NTSTATUS(NTAPI* LPFN_NT_TERMINATEPROCESS)(HANDLE, NTSTATUS);
typedef NTSTATUS(NTAPI* LPFN_NT_QUERYINFORMATIONPROCESS)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* LPFN_NT_OPENTHREAD)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);

// ⚠️ 不变量: 首次解析会 ZwCreateFile 读 ntdll.dll 解析系统调用号 —— 必须在
//    PASSIVE_LEVEL 且 APC 未被禁用处调用 (带 APCs disabled 做文件 I/O 会挂)。
//    core init 已调 Mdv2ProcPreResolveSyscalls() 统一预热, 之后各包装只做一次
//    指针比较, 与 IRQL 无关。新增动态解析项请一并加进预热函数。
static ULONG   g_nt_open_process_idx = 0;
static BOOLEAN g_nt_open_process_noted = FALSE;
static ULONG64 g_nt_open_process = 0;
static ULONG   g_nt_terminate_process_idx = 0;
static BOOLEAN g_nt_terminate_process_noted = FALSE;
static ULONG64 g_nt_terminate_process = 0;
static ULONG   g_nt_query_information_process_idx = 0;
static BOOLEAN g_nt_query_information_process_noted = FALSE;
static ULONG64 g_nt_query_information_process = 0;
static ULONG   g_nt_open_thread_idx = 0;
static BOOLEAN g_nt_open_thread_noted = FALSE;
static ULONG64 g_nt_open_thread = 0;

static ULONG64
Mdv2ProcResolveNt(
    _In_z_ PCSTR NtName,          // "NtOpenProcess" (栈上解码, 不留常驻明文)
    _Inout_ PULONG64 Cache,
    _Inout_opt_ PULONG IndexCache   // 服务号缓存 (登记 hook 监控用)
    )
{
    if (*Cache && IndexCache && *IndexCache) {
        // 已解析过 (init 预热过): 仍补一次登记 —— 基线建立晚于预热, 那时登记会被
        // "未就绪" 丢掉; 首次真正使用这一趟才有效 (监控内部按 (表,服务号) 去重)。
        return *Cache;
    }
    LONG idx = Mdv2ProcGetSyscallIndex((UCHAR*)NtName);
    if (!idx) return 0;
    if (IndexCache) *IndexCache = (ULONG)idx;
    *Cache = Mdv2ProcGetSyscallAddr(idx);
    // 登记进全局 hook 监控 (SSDT 项/入口字节后续周期复核)
    return *Cache;
}

// SSDT 表基址 (供其它模块的解析点登记监控用)
PVOID
Mdv2ProcGetServiceTableBase(VOID)
{
    if (!NT_SUCCESS(Mdv2ProcResolveServiceTable()) || !g_ServiceTable) return NULL;
    return g_ServiceTable->ServiceTableBase;
}

// SSDT 服务数 (监控快照按真实规模收口, 不越界抄相邻内核数据)
ULONG
Mdv2ProcGetServiceCount(VOID)
{
    if (!NT_SUCCESS(Mdv2ProcResolveServiceTable()) || !g_ServiceTable) return 0;
    return g_ServiceTable->NumberOfServices;
}

NTSTATUS
Mdv2ProcOpenProcess(
    _Out_ PHANDLE ProcessHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_opt_ PCLIENT_ID ClientId
    )
{
    if (!g_nt_open_process) {
        CHAR k[] = "NtOpenProcess";
        if (!Mdv2ProcResolveNt((PCSTR)k, &g_nt_open_process, &g_nt_open_process_idx)) return STATUS_NOT_FOUND;
    } else if (!g_nt_open_process_noted) {
        // 首次真正使用: 补登记进 hook 监控 (预热阶段登记会被"未就绪"丢掉)
        CHAR k2[] = "NtOpenProcess";
        g_nt_open_process_noted = TRUE;
    }
    return ((LPFN_NT_OPENPROCESS)g_nt_open_process)(ProcessHandle, DesiredAccess, ObjectAttributes, ClientId);
}

NTSTATUS
Mdv2ProcTerminateProcess(
    _In_ HANDLE ProcessHandle,
    _In_ NTSTATUS ExitStatus
    )
{
    if (!g_nt_terminate_process) {
        CHAR k[] = "NtTerminateProcess";
        if (!Mdv2ProcResolveNt((PCSTR)k, &g_nt_terminate_process, &g_nt_terminate_process_idx)) return STATUS_NOT_FOUND;
    } else if (!g_nt_terminate_process_noted) {
        // 首次真正使用: 补登记进 hook 监控 (预热阶段登记会被"未就绪"丢掉)
        CHAR k2[] = "NtTerminateProcess";
        g_nt_terminate_process_noted = TRUE;
    }
    return ((LPFN_NT_TERMINATEPROCESS)g_nt_terminate_process)(ProcessHandle, ExitStatus);
}

NTSTATUS
Mdv2ProcQueryInformationProcess(
    _In_ HANDLE ProcessHandle,
    _In_ ULONG ProcessInformationClass,
    _Out_writes_bytes_(ProcessInformationLength) PVOID ProcessInformation,
    _In_ ULONG ProcessInformationLength,
    _Out_opt_ PULONG ReturnLength
    )
{
    if (!g_nt_query_information_process) {
        CHAR k[] = "NtQueryInformationProcess";
        if (!Mdv2ProcResolveNt((PCSTR)k, &g_nt_query_information_process,
                               &g_nt_query_information_process_idx)) return STATUS_NOT_FOUND;
    } else if (!g_nt_query_information_process_noted) {
        CHAR k2[] = "NtQueryInformationProcess";
        g_nt_query_information_process_noted = TRUE;
    }
    return ((LPFN_NT_QUERYINFORMATIONPROCESS)g_nt_query_information_process)(ProcessHandle, ProcessInformationClass,
                                                     ProcessInformation, ProcessInformationLength,
                                                     ReturnLength);
}

NTSTATUS
Mdv2ProcOpenThread(
    _Out_ PHANDLE ThreadHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_opt_ PCLIENT_ID ClientId
    )
{
    if (!g_nt_open_thread) {
        CHAR k[] = "NtOpenThread";
        if (!Mdv2ProcResolveNt((PCSTR)k, &g_nt_open_thread, &g_nt_open_thread_idx)) return STATUS_NOT_FOUND;
    } else if (!g_nt_open_thread_noted) {
        // 首次真正使用: 补登记进 hook 监控 (预热阶段登记会被"未就绪"丢掉)
        CHAR k2[] = "NtOpenThread";
        g_nt_open_thread_noted = TRUE;
    }
    return ((LPFN_NT_OPENTHREAD)g_nt_open_thread)(ThreadHandle, DesiredAccess, ObjectAttributes, ClientId);
}

// 内核导出动态解析 (MmGetSystemRoutineAddress; 名字由调用点 XTEA 栈解码后传入)
static PVOID
Mdv2ProcResolveKernel(
    _In_ PCWSTR Name
    )
{
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, Name);
    return MmGetSystemRoutineAddress(&us);
}

typedef NTSTATUS(NTAPI* LPFN_PSSETCREATEPROCESSNOTIFYROUTINE)(
    PCREATE_PROCESS_NOTIFY_ROUTINE, BOOLEAN);

NTSTATUS
Mdv2ProcSetCreateProcessNotifyRoutine(
    _In_ PCREATE_PROCESS_NOTIFY_ROUTINE NotifyRoutine,
    _In_ BOOLEAN Remove
    )
{
    static ULONG64 s_addr = 0;
    if (!s_addr) {
        WCHAR k[] = L"PsSetCreateProcessNotifyRoutine";
        s_addr = (ULONG64)(ULONG_PTR)Mdv2ProcResolveKernel(k);
        if (!s_addr) return STATUS_NOT_FOUND;
        CHAR kn[] = "PsSetCreateProcessNotifyRoutine";
    }
    return ((LPFN_PSSETCREATEPROCESSNOTIFYROUTINE)s_addr)(NotifyRoutine, Remove);
}

// ============================================================================
// 统一预热 (core init 调一次, PASSIVE_LEVEL): 把所有动态解析项的地址先解析好。
// 之后各调用点零文件 I/O、与 IRQL 无关; 也避免"某次偶发调用恰好落在禁用 APC 处"
// 的隐患。新增动态解析项时务必在此登记。
// ============================================================================
VOID
Mdv2ProcPreResolveSyscalls(VOID)
{
    // ⚠️ 名字必须逐条写成字面量: MDV2_PROT_STR8_ONCE 在编译期加密字面量, 不能接
    //    运行期表驱动的字符串 (lambda 不可捕获局部变量)。新增解析项在此逐条登记。
    {
        CHAR n1[] = "NtOpenProcess";
        Mdv2ProcResolveNt((PCSTR)n1, &g_nt_open_process, &g_nt_open_process_idx);
    }
    {
        CHAR n2[] = "NtTerminateProcess";
        Mdv2ProcResolveNt((PCSTR)n2, &g_nt_terminate_process, &g_nt_terminate_process_idx);
    }
    {
        CHAR n3[] = "NtQueryInformationProcess";
        Mdv2ProcResolveNt((PCSTR)n3, &g_nt_query_information_process, &g_nt_query_information_process_idx);
    }
    {
        CHAR n4[] = "NtOpenThread";
        Mdv2ProcResolveNt((PCSTR)n4, &g_nt_open_thread, &g_nt_open_thread_idx);
    }
    if (!g_NtResumeThreadAddr) {
        CHAR k3[] = "NtResumeThread";
        LONG idx = Mdv2ProcGetSyscallIndex((UCHAR*)k3);
        if (idx) {
            g_NtResumeThreadIdx = (ULONG)idx;          // 登记 hook 监控要用
            g_NtResumeThreadAddr = Mdv2ProcGetSyscallAddr(idx);
        }
    }
}

// ============================================================================
// 进程查询原语
// ============================================================================
BOOLEAN
Mdv2ProcIsAlive(    _In_ ULONG Pid,
    _Out_opt_ PULONG ExitStatus
    )
{
    if (ExitStatus) *ExitStatus = 0;
    HANDLE ph = NULL;
    OBJECT_ATTRIBUTES oa;
    CLIENT_ID cid;
    cid.UniqueProcess = ULongToHandle(Pid);
    cid.UniqueThread = NULL;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    if (!NT_SUCCESS(Mdv2ProcOpenProcess(&ph, 0x0400 /*QUERY_INFORMATION*/, &oa, &cid))) return FALSE;
    PROCESS_BASIC_INFORMATION pbi;
    ULONG ret = 0;
    NTSTATUS st = Mdv2ProcQueryInformationProcess(ph, ProcessBasicInformation, &pbi, sizeof(pbi), &ret);
    ZwClose(ph);
    if (!NT_SUCCESS(st)) return FALSE;
    if (ExitStatus) *ExitStatus = (ULONG)pbi.ExitStatus;
    return (BOOLEAN)(pbi.ExitStatus == 0x103 /*STILL_ACTIVE*/);
}

ULONG
Mdv2ProcGetSession(
    _In_ ULONG Pid
    )
{
    HANDLE ph = NULL;
    OBJECT_ATTRIBUTES oa;
    CLIENT_ID cid;
    ULONG ses = 0, ret = 0;
    cid.UniqueProcess = ULongToHandle(Pid);
    cid.UniqueThread = NULL;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(Mdv2ProcOpenProcess(&ph, 0x0400 /*QUERY_INFORMATION*/, &oa, &cid))) {
        Mdv2ProcQueryInformationProcess(ph, MDV2_ProcessSessionInformation, &ses, sizeof(ses), &ret);
        ZwClose(ph);
    }
    return ses;
}

// ============================================================================
// explorer 重启全流程 (GUI 面板按钮 / 卸载复选框 / 诊断触发同走这一条)
// ============================================================================
NTSTATUS
Mdv2ProcRestartExplorer(
    _In_ ULONG Pid,
    _In_z_ PCWSTR NtImagePath,
    _In_ ULONG SuspPid,
    _In_ ULONG SuspTid,
    _Out_ PMDV2_PROC_RESTART_RESULT Out
    )
{
    MDV2_PROC_RESTART_RESULT res;
    RtlZeroMemory(&res, sizeof(res));
    res.OldPid = Pid;
    res.NewPid = SuspPid;

    HANDLE ph = NULL;
    OBJECT_ATTRIBUTES oa;
    CLIENT_ID cid;
    cid.UniqueProcess = ULongToHandle(Pid);
    cid.UniqueThread = NULL;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    NTSTATUS st = Mdv2ProcOpenProcess(&ph, 0x0001 /*PROCESS_TERMINATE*/, &oa, &cid);
    if (!NT_SUCCESS(st)) {
        res.Status = st;
        if (Out) *Out = res;
        return st;
    }

    res.Session = Mdv2ProcGetSession(Pid);      // 会话必须在杀之前取

    // (2026-10-24 删除内核自建补开兜底) 旧兜底走 NtCreateUserProcess + 借参数块:
    //   ① §13.22 已定案"借块可行但子进程秒退/被 26100 拒" —— 死路;
    //   ② Win10 19045 实测: 兜底的 NtCreateUserProcess 会【永久阻塞】并持有
    //      进程创建锁 → 主循环随后的 NtOpenProcess 全部被堵 → 整驱动冻结
    //      (本次真机复现)。DLL 挂起态补开 (①-a) 是唯一受支持路径 —— DLL 不可
    //      用时直接报告失败, 由 30s 注入重试/呼出键补注入恢复链路兜底。

    Mdv2ProcTerminateProcess(ph, 1);
    ZwClose(ph);

    // ① 等旧进程【真正消失】(explorer 退出前持有 shell 互斥, 新实例会秒退)
    for (ULONG i = 0; i < 100; i++) {
        if (!Mdv2ProcIsAlive(Pid, NULL)) break;
        LARGE_INTEGER d;
        d.QuadPart = -100 * 10000LL;
        KeDelayExecutionThread(KernelMode, FALSE, &d);
        res.WaitedMs += 100;
    }
    // ② 宽限: shell 互斥释放 + 会话/窗口站状态沉降
    {
        LARGE_INTEGER w;
        w.QuadPart = -2000 * 10000LL;
        KeDelayExecutionThread(KernelMode, FALSE, &w);
    }

    // ③-a 首选项: 恢复 DLL 在会话内起好的【挂起态】explorer —— 它是被真实
    //      用户态进程 CreateProcessW 建出来的, 会话/令牌/环境/当前目录/桌面
    //      全部与用户手动重启 explorer 一致 (内核手搓参数块这条路已被验证走不通)。
    st = STATUS_UNSUCCESSFUL;
    if (SuspPid && SuspTid) {
        HANDLE th = NULL;
        OBJECT_ATTRIBUTES toa;
        CLIENT_ID tcid;
        tcid.UniqueProcess = NULL;
        tcid.UniqueThread = ULongToHandle(SuspTid);
        InitializeObjectAttributes(&toa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
        st = Mdv2ProcOpenThread(&th, 0x0002 /*THREAD_SUSPEND_RESUME*/, &toa, &tcid);
        if (NT_SUCCESS(st)) {
            ULONG prev = 0;
            st = Mdv2ProcResumeThread(th, &prev);
            res.Diag.ResumeStatus = st;
            res.Diag.ResumePrev = prev;
            ZwClose(th);
        }
        if (NT_SUCCESS(st)) {
            for (ULONG i = 0; i < 25; i++) {     // 观察 2.5s (真正跑起来没有)
                LARGE_INTEGER d;
                d.QuadPart = -100 * 10000LL;
                KeDelayExecutionThread(KernelMode, FALSE, &d);
                if (!Mdv2ProcIsAlive(SuspPid, &res.ExitStatus)) break;
            }
            if (Mdv2ProcIsAlive(SuspPid, NULL)) res.Alive = 1;
        } else {
            // 恢复失败: 挂起态 explorer 永远不启动 —— 不能留在进程表里占着,
            // 就地结束它 (复位残留; 这次重启等于失败, 由兜底补开接手)
            HANDLE kh = NULL;
            OBJECT_ATTRIBUTES koa;
            CLIENT_ID kcid;
            kcid.UniqueProcess = ULongToHandle(SuspPid);
            kcid.UniqueThread = NULL;
            InitializeObjectAttributes(&koa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
            if (NT_SUCCESS(Mdv2ProcOpenProcess(&kh, 0x0001 /*PROCESS_TERMINATE*/, &koa, &kcid))) {
                Mdv2ProcTerminateProcess(kh, 1);
                ZwClose(kh);
            }
        }
    }

    // ③-b (2026-10-24 删除) 内核自建补开兜底: 见上方删除说明 —— NtCreateUserProcess
    //      在 19045 上永久阻塞 + 持锁拖死主循环。DLL 不可用 = 重启失败, 如实上报。
    res.Status = st;
    if (Out) *Out = res;
    return st;
}


}  // namespace proc
