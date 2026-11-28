#pragma once

// ============================================================================
// memory.h - 内存层声明与关键结构
// ============================================================================

#include <ntifs.h>
#include <ntimage.h>
#include "kernel_types.h"
#include "windows_versions.h"

// --- 字符串比较 ---

// 统一字符串比较器
//
// 此前的 4 处副本 (Mdv2PfnWstrieq / Mdv2OverlayWStrEqual / Mdv2OverlayAsciiEqual /
// Mdv2InjectStricmp) 全部收敛到本头文件, 副本已删除。无 CRT, 内核态安全。


// 大小写不敏感宽字符串比较 (最多 MaxLen 字符; NUL 终止即停;
// MaxLen = 0xFFFFFFFF 为全串比较 —— 旧 Mdv2PfnWstrieq 等价于这个形态)
__inline static BOOLEAN
Mdv2StrWcieq(
    _In_ PCWSTR A,
    _In_ PCWSTR B,
    _In_ ULONG  MaxLen
    )
{
    for (ULONG i = 0; i < MaxLen; i++) {
        WCHAR ca = A[i], cb = B[i];
        if (ca >= L'A' && ca <= L'Z') ca = (WCHAR)(ca - L'A' + L'a');
        if (cb >= L'A' && cb <= L'Z') cb = (WCHAR)(cb - L'A' + L'a');
        if (ca != cb) return FALSE;
        if (ca == 0)  return TRUE;
    }
    return TRUE;
}

// 大小写不敏感窄字符串比较 (NUL 终止; 旧 Mdv2InjectStricmp 等价于 !本函数)
__inline static BOOLEAN
Mdv2StrAcieq(
    _In_z_ PCSTR A,
    _In_z_ PCSTR B
    )
{
    while (*A && *B) {
        CHAR ca = *A, cb = *B;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return FALSE;
        A++; B++;
    }
    return (*A == *B);
}

// 大小写敏感窄字符串精确比较 (NUL 终止; 导出表精确名匹配)
__inline static BOOLEAN
Mdv2StrAeq(
    _In_z_ PCSTR A,
    _In_z_ PCSTR B
    )
{
    while (*A && *B) {
        if (*A != *B) return FALSE;
        A++; B++;
    }
    return (*A == *B);
}

// --- VAD / 原型 PTE 结构 ---

// ============================================================================
// VAD / Prototype PTE 结构 (Win10/11 x64)
//
// 用途: 物理读写路径的原型 PTE 兜底翻译 (见 物理读写与PrototypePTE技术说明.md)
//   硬件走表失败 (PTE 未建 / prototype / transition) 时:
//   EPROCESS.VadRoot → VAD AVL 树按地址查找 → FirstPrototypePte + VPN 偏移
//   → 原型 PTE (内核 VA 直读, 无需 attach) → valid/transition → 物理地址
//
// 版本敏感点:
//   EPROCESS.VadRoot 偏移 = MDV2_EPROCESS_OFFSETS.vad_root (档位表唯一真值):
//     win10 各档 → 0x7d8; win11 24H2+ → 0x558; win11 21H2-23H2 (22000-22631)
//     → 未定值 (0), 该档显式跳过本兜底 (0x558 在 22000 是 Session 指针)。
//   MMVAD.FirstPrototypePte = 0x50 (MMVAD_SHORT 0x40 + u2 0x4 + Subsection 0x8)
//   软件位: bit 10 = prototype 标志, bit 11 = transition (x64 长期稳定)
// ============================================================================

#define PTE_PROTOTYPE_FLAG   0x400ULL   // bit 10: 真实映射在 prototype PTE
#define PTE_TRANSITION_FLAG  0x800ULL   // bit 11: 页在 standby/modified 链, 数据还在

typedef struct _MM_GRAPHICS_VAD_FLAGS        // 15 elements, 0x4 bytes (sizeof)
{
    ULONG32      Lock : 1;                   // 0 BitPosition
    ULONG32      LockContended : 1;          // 1 BitPosition
    ULONG32      DeleteInProgress : 1;       // 2 BitPosition
    ULONG32      NoChange : 1;               // 3 BitPosition
    ULONG32      VadType : 3;                // 4 BitPosition
    ULONG32      Protection : 5;             // 7 BitPosition
    ULONG32      PreferredNode : 6;          // 12 BitPosition
    ULONG32      PageSize : 2;               // 18 BitPosition
    ULONG32      PrivateMemoryAlwaysSet : 1; // 20 BitPosition
    ULONG32      WriteWatch : 1;             // 21 BitPosition
    ULONG32      FixedLargePageSize : 1;     // 22 BitPosition
    ULONG32      ZeroFillPagesOptional : 1;  // 23 BitPosition
    ULONG32      GraphicsAlwaysSet : 1;      // 24 BitPosition
    ULONG32      GraphicsUseCoherentBus : 1; // 25 BitPosition
    ULONG32      GraphicsPageProtection : 3; // 26 BitPosition
} MM_GRAPHICS_VAD_FLAGS, *PMM_GRAPHICS_VAD_FLAGS;

typedef struct _MM_PRIVATE_VAD_FLAGS         // 15 elements, 0x4 bytes (sizeof)
{
    ULONG32      Lock : 1;                   // 0 BitPosition
    ULONG32      LockContended : 1;          // 1 BitPosition
    ULONG32      DeleteInProgress : 1;       // 2 BitPosition
    ULONG32      NoChange : 1;               // 3 BitPosition
    ULONG32      VadType : 3;                // 4 BitPosition
    ULONG32      Protection : 5;             // 7 BitPosition
    ULONG32      PreferredNode : 6;          // 12 BitPosition
    ULONG32      PageSize : 2;               // 18 BitPosition
    ULONG32      PrivateMemoryAlwaysSet : 1; // 20 BitPosition
    ULONG32      WriteWatch : 1;             // 21 BitPosition
    ULONG32      FixedLargePageSize : 1;     // 22 BitPosition
    ULONG32      ZeroFillPagesOptional : 1;  // 23 BitPosition
    ULONG32      Graphics : 1;               // 24 BitPosition
    ULONG32      Enclave : 1;                // 25 BitPosition
    ULONG32      ShadowStack : 1;            // 26 BitPosition
} MM_PRIVATE_VAD_FLAGS, *PMM_PRIVATE_VAD_FLAGS;

typedef struct _MMVAD_FLAGS            // 9 elements, 0x4 bytes (sizeof)
{
    ULONG32      Lock : 1;             // 0 BitPosition
    ULONG32      LockContended : 1;    // 1 BitPosition
    ULONG32      DeleteInProgress : 1; // 2 BitPosition
    ULONG32      NoChange : 1;         // 3 BitPosition
    ULONG32      VadType : 3;          // 4 BitPosition
    ULONG32      Protection : 5;       // 7 BitPosition
    ULONG32      PreferredNode : 6;    // 12 BitPosition
    ULONG32      PageSize : 2;         // 18 BitPosition
    ULONG32      PrivateMemory : 1;    // 20 BitPosition
} MMVAD_FLAGS, *PMMVAD_FLAGS;

typedef struct _MM_SHARED_VAD_FLAGS            // 11 elements, 0x4 bytes (sizeof)
{
    ULONG32      Lock : 1;                     // 0 BitPosition
    ULONG32      LockContended : 1;            // 1 BitPosition
    ULONG32      DeleteInProgress : 1;         // 2 BitPosition
    ULONG32      NoChange : 1;                 // 3 BitPosition
    ULONG32      VadType : 3;                  // 4 BitPosition
    ULONG32      Protection : 5;               // 7 BitPosition
    ULONG32      PreferredNode : 6;            // 12 BitPosition
    ULONG32      PageSize : 2;                 // 18 BitPosition
    ULONG32      PrivateMemoryAlwaysClear : 1; // 20 BitPosition
    ULONG32      PrivateFixup : 1;             // 21 BitPosition
    ULONG32      HotPatchAllowed : 1;          // 22 BitPosition
} MM_SHARED_VAD_FLAGS, *PMM_SHARED_VAD_FLAGS;

typedef struct _MMVAD_FLAGS2             // 7 elements, 0x4 bytes (sizeof)
{
    ULONG32      FileOffset : 24;        // 0 BitPosition
    ULONG32      Large : 1;              // 24 BitPosition
    ULONG32      TrimBehind : 1;         // 25 BitPosition
    ULONG32      Inherit : 1;            // 26 BitPosition
    ULONG32      NoValidationNeeded : 1; // 27 BitPosition
    ULONG32      PrivateDemandZero : 1;  // 28 BitPosition
    ULONG32      Spare : 3;              // 29 BitPosition
} MMVAD_FLAGS2, *PMMVAD_FLAGS2;

typedef struct _MMVAD_SHORT
{
    RTL_BALANCED_NODE VadNode;
    UINT32 StartingVpn;               /*0x18*/
    UINT32 EndingVpn;                 /*0x01C*/
    UCHAR StartingVpnHigh;
    UCHAR EndingVpnHigh;
    UCHAR CommitChargeHigh;
    UCHAR SpareNT64VadUChar;
    INT32 ReferenceCount;
    EX_PUSH_LOCK PushLock;            /*0x028*/
    struct
    {
        union
        {
            ULONG_PTR flag;
            MM_PRIVATE_VAD_FLAGS PrivateVadFlags;   /*0x030*/
            MMVAD_FLAGS  VadFlags;
            MM_GRAPHICS_VAD_FLAGS GraphicsVadFlags;
            MM_SHARED_VAD_FLAGS   SharedVadFlags;
        } Flags;
    } u1;
    PVOID EventList;                        /*0x038*/
} MMVAD_SHORT, *PMMVAD_SHORT;

typedef struct _EX_FAST_REF
{
    union
    {
        PVOID Object;
        ULONG_PTR RefCnt : 3;
        ULONG_PTR Value;
    };
} EX_FAST_REF, *PEX_FAST_REF;

typedef struct _CONTROL_AREA                      // 17 elements, 0x80 bytes (sizeof)
{
    /*0x000*/     struct _SEGMENT* Segment;
    union                                         // 2 elements, 0x10 bytes (sizeof)
    {
        /*0x008*/         struct _LIST_ENTRY ListHead;              // 2 elements, 0x10 bytes (sizeof)
        /*0x008*/         VOID* AweContext;
    };
    /*0x018*/     UINT64       NumberOfSectionReferences;
    /*0x020*/     UINT64       NumberOfPfnReferences;
    /*0x028*/     UINT64       NumberOfMappedViews;
    /*0x030*/     UINT64       NumberOfUserReferences;
    /*0x038*/     ULONG32 u;                     // 2 elements, 0x4 bytes (sizeof)
    /*0x03C*/     ULONG32 u1;                     // 2 elements, 0x4 bytes (sizeof)
    /*0x040*/     struct _EX_FAST_REF FilePointer;              // 3 elements, 0x8 bytes (sizeof)
} CONTROL_AREA, *PCONTROL_AREA;

typedef struct _SUBSECTION_
{
    struct _CONTROL_AREA* ControlArea;
} SUBSECTION_, *PSUBSECTION_;

typedef struct _MMVAD
{
    MMVAD_SHORT Core;
    union                 /*0x040*/
    {
        UINT32 LongFlags2;
        MMVAD_FLAGS2 VadFlags2;
    } u2;
    PSUBSECTION_ Subsection;          /*0x048*/
    PVOID FirstPrototypePte;        /*0x050*/
    PVOID LastContiguousPte;        /*0x058*/
    LIST_ENTRY ViewLinks;           /*0x060*/
    PEPROCESS VadsProcess;          /*0x070*/
    PVOID u4;                       /*0x078*/
    PVOID FileObject;               /*0x080*/
} MMVAD, *PMMVAD;

typedef struct _RTL_AVL_TREE         // 1 elements, 0x8 bytes (sizeof)
{
    struct _RTL_BALANCED_NODE* Root;
} RTL_AVL_TREE, *PRTL_AVL_TREE;

// VAD 树操作 (实现见 vad.cpp)
PMMVAD FindVadByAddress(PMMVAD Root, ULONG64 address);

// --- 内存原语 ---

namespace mem {

#define MDV2_MEM_TAG          'pMkK'

NTSTATUS Mdv2MemoryInitialize(VOID);
VOID Mdv2MemoryUninitialize(VOID);

// CR3 获取
NTSTATUS Mdv2MemGetDirBase(_In_ ULONG Pid, _Out_ PULONG64 DirBase);

// 死 pid 查询 (外部层自建缓存命中校验用; 进程退出回调维护)
BOOLEAN Mdv2MemIsPidDead(_In_ ULONG Pid);

// 模块基址获取
//   Pid == 0 : 内核模块 (PsLoadedModuleList, 原路径)
//   Pid != 0 : 目标进程用户态模块 —— PFN 数据库直查 (不依赖 PEB/Ldr,
//              无法被 Unlink 隐藏; 基址 = 命中页 VA − 页文件偏移)
NTSTATUS Mdv2MemGetModuleBase(_In_ ULONG Pid, _In_z_ PCWSTR ModuleName,
                              _Out_ PVOID* Base, _Out_ PULONG Size);

// 用户态模块信息 (PFN 直查枚举输出)
typedef struct _MDV2_USER_MODULE_INFO {
    ULONG64 base;
    ULONG   size;            // SizeOfImage
    WCHAR   name[64];        // 文件名末段 (如 kernel32.dll)
} MDV2_USER_MODULE_INFO, *PMDV2_USER_MODULE_INFO;

// 枚举目标进程全部用户态模块 (PFN 直查; GUI 模块选择框 / 全模块 dump 的数据源)
// *Count 为输入容量/输出实际数; 控制区去重
NTSTATUS Mdv2MemEnumUserModules(_In_ ULONG Pid,
                                _Out_writes_to_(*Count, *Count) PMDV2_USER_MODULE_INFO Modules,
                                _Inout_ PULONG Count);

// ============================================================================
// 底层内存原语 (mem 对外只提供这些「最基础功能」)
//
// ⚠️ 本模块不再提供封装好的 Read/Write —— 各调用方按自己的需求组合:
//     1) Mdv2MemGetDirBase(Pid) 取一次 CR3 并长期复用
//     2) 按页 Mdv2MemTranslateGvaToGpa(Cr3, Gva, &Gpa, Pid) 动态算物理地址
//     3) Mdv2MemReadPhysicalRaw / Mdv2MemWritePhysicalRaw 读写物理内存
//   这样调用方可以针对性地处理跟踪区间 / 原型 PTE / 分页边界等细节。
// ============================================================================

// 目标进程目录表基址 (DirBase/CR3)。缓存的 EPROCESS 引用在进程退出时失效。
// (声明见上方 Mdv2MemGetDirBase)

// 基于 CR3 的虚拟地址 → 物理地址 (含原型 PTE / transition 兜底)。
// Pid 仅用于「已跟踪分配区间」的特判, 可传 0。
BOOLEAN Mdv2MemTranslateGvaToGpa(_In_ ULONG64 Cr3, _In_ ULONG64 Gva,
                                 _Out_ PULONG64 Gpa, _In_ ULONG Pid);

// 写路径专用变体: 拒绝 transition PTE (失败返回 FALSE, 调用方重试自愈)。
// ⚠️ transition 页 = 已被工作集修剪, PFN 归 standby/modified 链, 随时可被 MM
//    复用给任意分配 —— 对它做物理写 = 竞争写进别人的内核池页 (宿主机 0x13A
//    LFH 损坏蓝屏的机理定罪, AGENTS §13.45/13.46)。读路径可以接受 transition
//    (读竞争无害), 写路径一律走本变体。
BOOLEAN Mdv2MemTranslateGvaToGpaWrite(_In_ ULONG64 Cr3, _In_ ULONG64 Gva,
                                      _Out_ PULONG64 Gpa, _In_ ULONG Pid);

// 物理内存原始读 / 写 (调用方保证物理地址有效)
BOOLEAN Mdv2MemReadPhysicalRaw(_In_ ULONG64 PhysicalAddress, _Out_ PVOID Buffer, _In_ SIZE_T Size);
BOOLEAN Mdv2MemWritePhysicalRaw(_In_ ULONG64 PhysicalAddress, _In_ PVOID Buffer, _In_ SIZE_T Size);

// ---------------------------------------------------------------------------
// 手动 EPROCESS 内省引擎 (§13.50 审计项③: Ps* API 手动等价, 全走档位偏移 +
// "System PID==4/名串/双向链表" 运行时自检; 不引入任何 Ps* 外部调用)
// ---------------------------------------------------------------------------
// MmIsAddressValid 手动替代: 内核 VA 可读性 (当前 CR3 译址, 物理读引擎)。
// 仅服务内核半区指针; IRQL > APC_LEVEL 恒 FALSE (保守降级, 不蓝屏)。
BOOLEAN Mdv2MemIsKernelVaReadable(_In_ const VOID* Va);
// 读 UniqueProcessId (PsGetProcessId 等价)
NTSTATUS Mdv2MemEprocGetPid(_In_ PEPROCESS Process, _Out_ PULONG Pid);
// 读 ImageFileName 15 字符短名 → 调用方 16 字节缓冲 ([15] 恒 NUL)
NTSTATUS Mdv2MemEprocGetImageName(_In_ PEPROCESS Process, _Out_writes_bytes_(16) UCHAR OutName[16]);
// 读 Wow64Process 指针 (PsGetProcessWow64Process 等价)
NTSTATUS Mdv2MemEprocGetWow64(_In_ PEPROCESS Process, _Out_ PVOID* Wow64Process);
// 按 PID 查 EPROCESS (PsLookupProcessByProcessId 等价): 手动走 ActiveProcessLinks
// (不可被 hook) + ObReferenceObjectByPointer 引用, 返回【已引用】指针 ——
// 调用方既有 ObDereferenceObject 配对零改动。
NTSTATUS Mdv2MemEprocRefByPid(_In_ ULONG Pid, _Out_ PEPROCESS* OutProcess);

// 查询「本模块 AllocateMemory 分配的跟踪区间」的系统视图内核 VA。
// 命中返回 TRUE 并输出可直接读写的内核 VA (由 MM 管理分页, 无需 CR3 译址 ——
// 段视图是原型 PTE, CR3 直译走不通; 这是调用方访问自有共享节的正确底层原语)。
// ⚠️ Size 必须传本次要访问的完整长度: 区间校验要求 [Va, Va+Size] 整段落在
//    跟踪区间内 (传 1 = 只验起始 VA, 系统视图间无保护页, 越界即写坏内核)。
BOOLEAN Mdv2MemGetAllocSystemView(_In_ ULONG Pid, _In_ ULONG64 Va, _In_ SIZE_T Size,
                                  _Out_ PVOID* KernelView);

// ============================================================================
// 跨进程内存分配 (V1 最新代码, 共享节双映射 + 分配跟踪)
//
// AllocateMemory: 匿名节双视图 (目标进程 EXECUTE 视图 + 内核系统写视图),
//   系统视图预触落地物理页后保留并登记跟踪; 之后对该区间的访问
//   直接经系统视图内核 VA 拷贝 (由 MM 管理分页, 无过期物理地址风险)。
//   进程退出时经进程通知回调自动清理跟踪条目。
// VirtualProtectEx / VirtualFreeEx: 配套的跨进程保护修改/释放。
// ============================================================================
NTSTATUS AllocateMemory(_In_ HANDLE Pid, _Out_ PVOID* Address, _In_ SIZE_T Size,
                        _In_ ULONG AllocationType, _In_ ULONG Protect);
NTSTATUS VirtualProtectEx(_In_ HANDLE Pid, _In_ PVOID BaseAddress, _In_ SIZE_T RegionSize,
                          _In_ ULONG NewProtect, _Out_ PULONG OldProtect);
NTSTATUS VirtualFreeEx(_In_ HANDLE Pid, _In_ PVOID BaseAddress, _In_ SIZE_T RegionSize,
                       _In_ ULONG FreeType);
VOID    CleanupAllocTracking(void);
NTSTATUS RegisterAllocCleanup(void);
VOID    UnregisterAllocCleanup(void);

// 物理内存直接读写
NTSTATUS Mdv2MemReadPhysical(_In_ PHYSICAL_ADDRESS Address, _Out_ PVOID Buffer, _In_ SIZE_T Size);
// (旧 Mdv2MemWritePhysical 已删: 零调用者孤儿 + MmMapIoSpaceEx 对 RAM 页
//  = 0x1A 0x1233 隐患; 物理写唯一通道 = Mdv2MemWritePhysicalRaw)

// 基于 CR3 的内存转储
// ⚠️ 2026-10-04 审计移除: Mdv2MemDumpByCr3 / Mdv2PfnReadPhysical / Mdv2PfnReadVirtual
//    均已零调用者 —— §九 定案后各模块自取 CR3 + 底层原语组合 (GetDirBase →
//    TranslateGvaToGpa → Read/WritePhysicalRaw), 这批"完整封装"只留暴露面。
//    需要带 PFN 校验的读 (Diverged 检测) 时按调用方需求在本地实现。

// ============================================================================
// TODO [H1] 物理隐藏 (Physical Hide: UNMAP / ENCRYPT / REMAP) —— 尚未实现
//
// 原设计意图: 对驱动自身敏感数据段做 PTE 级操作 (撤销映射 / 加密页内容 /
//   重建映射)，使物理页内容在非访问期间不可被 DMA 或物理内存扫描器读取，
//   对抗 hypervisor 型反作弊的物理内存遍历。
//
// 现状: 相关接口 (Mdv2MemPhysicalHideApply / Restore、Mdv2StealthSetPhysicalHideMode)
//   已在早期重构中移除，当前代码库不存在任何实现（docs 中残留的「基建就绪」描述已过期）。
//
// 若重新实现需处理 (按风险排序):
//   [H1-1] 绝不能对「正在执行的代码段」做 UNMAP/ENCRYPT —— 会立即取指异常蓝屏。
//   [H1-2] IRQL 约束: PTE 改写必须提升 IRQL + 关中断，且不得跨页触发缺页。
//   [H1-3] 多 CPU TLB shootdown: 改 PTE 后需让所有 CPU 失效对应 TLB 项，否则读到旧映射。
//   [H1-4] 与「写内核只读代码段」同属高暴露面行为: IoModifyAccess 改页表是可被
//          EPT 监控捕捉的特征，需评估是否值得（很可能收益 < 暴露代价）。
// ============================================================================

// ===== PFN 直读 (绕过 EPT 页表 hook，只读不写) =====
// ⚠️ Mdv2PfnReadPhysical / Mdv2PfnReadVirtual / Mdv2MemDumpByCr3 / Mdv2MemPfnWalk
//    (+ MDV2_PFN_WALK_CB) 已于 2026-10-04 审计删除 —— 全部零调用者。
//    需要时调用方自取 CR3 → Mdv2MemTranslateGvaToGpa → Mdv2MemReadPhysicalRaw。

typedef struct _MDV2_VAD_INFO {
    PVOID   start_address;
    PVOID   end_address;
    ULONG   protection;
    ULONG   vad_type;
    WCHAR   file_name[260];
} MDV2_VAD_INFO, *PMDV2_VAD_INFO;
}  // namespace mem

// --- 进程与 SSDT ---

// ============================================================================
// 进程管理 (SSDT 基础设施 + PE 文件映像工具)
// ----------------------------------------------------------------------------
// 注入文件 (memory/injector.cpp) 只保留注入逻辑; SSDT 解析 / PE 文件映像工具 /
// 用户进程创建 一律收拢到本模块 (process.cpp)。
// ============================================================================


// KeServiceDescriptorTable (WDK 不导出完整定义, 自定义)
typedef struct _MDV2_SSDT {
    PLONG  ServiceTableBase;
    PVOID  ServiceCounterTableBase;
    ULONG  NumberOfServices;
    PVOID  ParamTableBase;
} MDV2_SSDT, *PMDV2_SSDT;

namespace proc {

// SSDT 解析 (LSTAR 主路 + _stricmp 回退, 幂等)
NTSTATUS Mdv2ProcResolveServiceTable(VOID);

// ntdll.dll 的 Zw 导出 → 系统调用号 (0 = 未找到)
ULONG    Mdv2ProcGetSyscallIndex(_In_z_ UCHAR* FunctionName);

// SSDT 项 = (表项 >> 4) + 表基址
ULONGLONG Mdv2ProcGetSyscallAddr(_In_ ULONG Index);

// "文件映像"缓冲里的 RVA → FOA (PE 节遍历, 头部区返回 0)
ULONG64  Mdv2ProcRvaToFoa(
    _In_ PIMAGE_DOS_HEADER Dos,
    _In_ PIMAGE_NT_HEADERS64 Nt,
    _In_ ULONG64 Rva);

// "文件映像"缓冲里解析导出函数 RVA (0 = 未找到 / 转发导出)
// ⚠️ BufferSize 必传真实长度: PE 头来自磁盘/外部不可信, 全部偏移在缓冲内收口 (§13.46 H3)
ULONG64  Mdv2ProcGetExportRvaFromBuffer(
    _In_ PVOID ImageBuffer,
    _In_ SIZE_T BufferSize,
    _In_z_ const char* FuncName);

// NT 路径文件 → 内核缓冲 (SSDT 回退的 ntdll/ntoskrnl 磁盘镜像读取)
NTSTATUS Mdv2ProcReadFileToBuffer(
    _In_ PCWSTR NtPath,
    _Out_ PVOID* Buffer,
    _Out_ PSIZE_T Size);
VOID     Mdv2ProcFreeFileBuffer(_In_ PVOID Buffer);

// 进程查询原语 (存活/会话) —— 重启流程与调用方复用
BOOLEAN Mdv2ProcIsAlive(_In_ ULONG Pid, _Out_opt_ PULONG ExitStatus);
ULONG   Mdv2ProcGetSession(_In_ ULONG Pid);

// 恢复挂起态线程 (SSDT 直呼 NtResumeThread; 会话内补开 explorer 用)
NTSTATUS Mdv2ProcResumeThread(_In_ HANDLE ThreadHandle, _Out_opt_ PULONG PreviousSuspendCount);

// ---------------------------------------------------------------------------
// 系统调用动态解析包装 (最小暴露面): 进程/线程操作类调用不进口表 —— 静态看
// import 表看不到 ZwOpenProcess/ZwTerminateProcess/ZwQueryInformationProcess/
// ZwOpenThread 这些"能力信号"。地址经 ntdll 导出解析系统调用号 + SSDT 直呼取得
// (与 NtResumeThread 同一机制), 首次调用解析一次后缓存。
// 行为与 Zw* 等价: 系统线程 PrevousMode = KernelMode。
// ---------------------------------------------------------------------------
NTSTATUS Mdv2ProcOpenProcess(
    _Out_ PHANDLE ProcessHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_opt_ PCLIENT_ID ClientId);
NTSTATUS Mdv2ProcTerminateProcess(_In_ HANDLE ProcessHandle, _In_ NTSTATUS ExitStatus);
NTSTATUS Mdv2ProcQueryInformationProcess(
    _In_ HANDLE ProcessHandle,
    _In_ ULONG ProcessInformationClass,
    _Out_writes_bytes_(ProcessInformationLength) PVOID ProcessInformation,
    _In_ ULONG ProcessInformationLength,
    _Out_opt_ PULONG ReturnLength);
NTSTATUS Mdv2ProcOpenThread(
    _Out_ PHANDLE ThreadHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_opt_ PCLIENT_ID ClientId);

// 统一预热: core init 调一次 (PASSIVE_LEVEL!), 把上述动态解析项的地址先解析好。
// ⚠️ 首次解析要 ZwCreateFile 读 ntdll —— 调用本模块的任何动态解析包装都必须
//    在 PASSIVE 且 APC 可用处; 预热之后调用点只做指针比较, 与 IRQL 无关。
VOID Mdv2ProcPreResolveSyscalls(VOID);

// SSDT 表基址 (其它模块登记 hook 监控项时用; 未解析到返回 NULL)
PVOID Mdv2ProcGetServiceTableBase(VOID);

// SSDT 服务数 (监控快照按真实规模收口; 未解析返回 0)
ULONG Mdv2ProcGetServiceCount(VOID);

// 进程创建/退出回调注册 —— 同样不进口表: "注册进程回调" 是驱动隐身技术的
// 标志性 import, 静态一扫就能猜出用途。经 MmGetSystemRoutineAddress 动态解析
// (名字 XTEA 栈解码)。
NTSTATUS Mdv2ProcSetCreateProcessNotifyRoutine(
    _In_ PCREATE_PROCESS_NOTIFY_ROUTINE NotifyRoutine,
    _In_ BOOLEAN Remove);

// explorer 重启全流程: 杀 → 等旧进程真正消失 → 宽限 → 同会话补开(+恢复线程)
// → 判存活 (秒退则沉降后重试一次)。结果结构供调用方落盘/显示。
typedef struct _MDV2_PROC_DIAG {          // 补开链路逐级诊断 (真机定位用, 全只读值)
    NTSTATUS CloneStatus;    // 借参数块结果
    ULONG64  ParamsVa;       // 借到的参数块 VA
    ULONG    ParamsLen;      // 参数块长度
    ULONG    RebaseIn;       // 块内成功重定基的指针数
    ULONG    RebaseOut;      // 块外被清空的指针数 (含 Environment)
    ULONG    EnvOutside;     // Environment 指到块外 (1 = 已清空 → 新进程无环境)
    NTSTATUS SessionStatus;  // ZwSetInformationProcess(ProcessSessionInformation)
    NTSTATUS ResumeStatus;   // NtResumeThread
    ULONG    ResumePrev;     // NtResumeThread 回传的原挂起计数
} MDV2_PROC_DIAG, *PMDV2_PROC_DIAG;

typedef struct _MDV2_PROC_RESTART_RESULT {
    ULONG    OldPid;
    ULONG    Session;
    ULONG    WaitedMs;      // 等旧进程退出耗时
    ULONG    NewPid;
    ULONG    Alive;         // 新进程是否活着
    ULONG    ExitStatus;    // 新进程退出码 (Alive=0 时有意义)
    NTSTATUS Status;        // 最后一次补开的返回码
    NTSTATUS CloneStatus;   // 参数块借取结果 (非 0 = 借不到, 走了自建块)
    MDV2_PROC_DIAG Diag;    // 逐级诊断
} MDV2_PROC_RESTART_RESULT, *PMDV2_PROC_RESTART_RESULT;

NTSTATUS Mdv2ProcRestartExplorer(
    _In_ ULONG Pid,
    _In_z_ PCWSTR NtImagePath,
    _In_ ULONG SuspPid,                 // 会话内已起的【挂起态】explorer pid (0 = 无)
    _In_ ULONG SuspTid,                 // 它的主线程 tid (杀完旧 shell 后由内核恢复)
    _Out_ PMDV2_PROC_RESTART_RESULT Out);

}
