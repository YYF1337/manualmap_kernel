#pragma once

// 内核公共类型与函数声明
// 只保留 WDK 未导出的类型、常量和符号声明
// 已移除所有与 ntddk.h/ntifs.h 冲突的重复定义

#include <ntifs.h>
#include <intrin.h>

#define MDV2_PROT_MAGIC_MZ     0x5A4D       // 'MZ'
#define MDV2_PROT_MAGIC_PE     0x00004550   // 'PE\0\0'
#define MDV2_PROT_MACHINE_X64  0x8664       // IMAGE_FILE_MACHINE_AMD64

#ifndef MDV2_DBG_PRINT_ENABLED
#define MDV2_DBG_PRINT_ENABLED 0
#endif

// ============================================================================
// LDR_DATA_TABLE_ENTRY - 驱动/模块加载信息
// WDK 未导出完整定义，需自定义。与 stealth_loader.h 中的定义保持一致。
// ============================================================================
#ifndef _MDV2_LDR_DATA_TABLE_ENTRY_DEFINED
#define _MDV2_LDR_DATA_TABLE_ENTRY_DEFINED
typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
    ULONG Flags;
    USHORT LoadCount;
    USHORT TlsIndex;
    LIST_ENTRY HashLinks;
    PVOID SectionPointer;
    ULONG CheckSum;
    ULONG TimeDateStamp;
} LDR_DATA_TABLE_ENTRY, *PLDR_DATA_TABLE_ENTRY;
#endif

// ============================================================================
// 未导出内核符号声明 (WDK 未在公开头中声明，但由 ntoskrnl 导出)
//
// ⚠️ 必须包 extern "C": C++ 编译会生成修饰名 (?xxx@@...)，与 ntoskrnl.lib
//    里的 C 修饰名不匹配 → LNK2019 (首次链接测试驱动时实测发现)。
//
// ⚠️ PsActiveProcessHead / PsLoadedModuleList 未导出 (28000 ntoskrnl.lib 无此
//    符号，实测)，不能静态链接 —— 统一走 Mdv2ResolveKernelLists 运行时解析。
// ============================================================================
#ifdef __cplusplus
extern "C" {
#endif

extern POBJECT_TYPE *IoDriverObjectType;
extern POBJECT_TYPE *PsThreadType;
extern POBJECT_TYPE *PsProcessType;

// 未在公开头声明的导出函数 (C++ 下隐式声明为错误，此处显式 extern 声明)
extern UCHAR *PsGetProcessImageFileName(PVOID Process);
extern PVOID PsGetProcessWow64Process(PVOID Process);

#ifdef __cplusplus
}
#endif

// ============================================================================
// 未导出内核链表头运行时解析 (加载期零符号依赖)
//   进程链表头 = PsInitialSystemProcess (ntddk.h 导出) 的 EPROCESS->ActiveProcessLinks
//               (System 进程是进程链表成员，以它为环起点遍历等价于 PsActiveProcessHead)
//   模块链表头 = MmGetSystemRoutineAddress("PsLoadedModuleList") 运行时取数据导出地址
// 任一输出参数可为 NULL (只解析需要的那一个)；结果内部缓存，重复调用零开销。
// ============================================================================
NTSTATUS
Mdv2ResolveKernelLists(
    _Out_opt_ PLIST_ENTRY* ProcessListHead,
    _Out_opt_ PLIST_ENTRY* ModuleListHead
    );

// ============================================================================
// DO_DEVICE_HIDDEN 标志
// ============================================================================
#ifndef DO_DEVICE_HIDDEN
#define DO_DEVICE_HIDDEN 0x00000010
#endif

// ============================================================================
// 排队自旋锁队列号 —— 已废弃, 勿再使用
// ----------------------------------------------------------------------------
// 旧实现用 KeAcquireQueuedSpinLock(LockQueueDispatcherLock) 在 DISPATCH_LEVEL
// 下遍历 PsLoadedModuleList / ActiveProcessLinks。但现代 WDK (wdm.h 的
// KSPIN_LOCK_QUEUE_NUMBER) 中已无 DispatcherLock 项, 而此前的兜底值 0 恰好是
// LockQueueUnusedSpare0 —— 该槽在 KPRCB 里的 Lock 指针为 NULL。
// KeAcquireQueuedSpinLock(0) 会在 nt!KeAcquireQueuedSpinLock+0x43 (xchg rdx,[rax])
// 写 NULL, 触发 BSOD 0xA (IRQL_NOT_LESS_OR_EQUAL)。
//   实测: MDV2CoreTest.sys 在 Windows 11 26100 上 sc start 即蓝屏。
// 现统一改为 KeRaiseIrqlToDpcLevel()/KeLowerIrql(): 保留"不可抢占的
// DISPATCH_LEVEL 遍历"语义, 且不触碰任何无效锁。
// ============================================================================

// ============================================================================
// PTE 标志
// ============================================================================
#ifndef MDV2_PTE_PRESENT
#define MDV2_PTE_PRESENT 0x1
#endif
#ifndef MDV2_PTE_WRITE
#define MDV2_PTE_WRITE 0x2
#endif
#ifndef MDV2_PTE_USER
#define MDV2_PTE_USER 0x4
#endif
#ifndef MDV2_PTE_PWT
#define MDV2_PTE_PWT 0x8
#endif
#ifndef MDV2_PTE_PCD
#define MDV2_PTE_PCD 0x10
#endif
#ifndef MDV2_PTE_ACCESSED
#define MDV2_PTE_ACCESSED 0x20
#endif
#ifndef MDV2_PTE_DIRTY
#define MDV2_PTE_DIRTY 0x40
#endif
#ifndef MDV2_PTE_LARGE
#define MDV2_PTE_LARGE 0x80
#endif
#ifndef MDV2_PTE_GLOBAL
#define MDV2_PTE_GLOBAL 0x100
#endif
#ifndef MDV2_PTE_NX
#define MDV2_PTE_NX 0x8000000000000000ULL
#endif

// PS 位 (大页): 1GB PDPTE / 2MB PDE 共用 0x80，语义等同 MDV2_PTE_LARGE，
// 但语义上独立命名，供页表遍历显式判断大页用
#ifndef MDV2_PTE_PS
#define MDV2_PTE_PS 0x80ULL
#ifndef MDV2_PTE_TRANSITION_FLAG
#define MDV2_PTE_TRANSITION_FLAG 0x800ULL   // bit 11: transition (页在 standby/modified 链, 数据还在)
#endif
#endif

// ============================================================================
// 物理地址掩码 (页表项 PFN 提取，兼容 LA57 5 级页表)
// ============================================================================
#ifndef MDV2_ADDR_MASK_4K
#define MDV2_ADDR_MASK_4K  0x000FFFFFFFFFF000ULL
#endif
#ifndef MDV2_ADDR_MASK_2M
#define MDV2_ADDR_MASK_2M  0x000FFFFFFFE00000ULL
#endif
#ifndef MDV2_ADDR_MASK_1G
#define MDV2_ADDR_MASK_1G  0x000FFFFFC0000000ULL
#endif

// ============================================================================
// 页表索引提取 (4 级: PML4/PDPT/PD/PT，标准 x64 布局)
// ============================================================================
#ifndef MDV2_PML4_INDEX
#define MDV2_PML4_INDEX(va)  (((va) >> 39) & 0x1FFULL)
#endif
#ifndef MDV2_PDPT_INDEX
#define MDV2_PDPT_INDEX(va)  (((va) >> 30) & 0x1FFULL)
#endif
#ifndef MDV2_PD_INDEX
#define MDV2_PD_INDEX(va)    (((va) >> 21) & 0x1FFULL)
#endif
#ifndef MDV2_PT_INDEX
#define MDV2_PT_INDEX(va)    (((va) >> 12) & 0x1FFULL)
#endif
#ifndef MDV2_PAGE_OFFSET
#define MDV2_PAGE_OFFSET(va) ((va) & 0xFFFULL)
#endif
#ifndef MDV2_PAGE_SIZE
#define MDV2_PAGE_SIZE       0x1000ULL
#endif

// ============================================================================
// Min/max 宏
// ============================================================================
#ifndef MDV2_MIN
#define MDV2_MIN(a,b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef MDV2_MAX
#define MDV2_MAX(a,b) (((a) > (b)) ? (a) : (b))
#endif

// ============================================================================
// 状态码补充
// ============================================================================
#ifndef STATUS_NOT_INITIALIZED
#define STATUS_NOT_INITIALIZED ((NTSTATUS)0xC000001EL)
#endif

// ============================================================================
// EPROCESS 偏移统一解析 (版本相关，运行时探测)
// 所有模块必须通过此结构获取偏移，禁止散落硬编码
// ============================================================================
typedef struct _MDV2_EPROCESS_OFFSETS {
    ULONG vad_root;              // VadRoot 偏移 (已弃用，保留占位)
    ULONG session_id;            // SessionId 偏移 (24H2+ 为 Session 指针偏移，见 session_is_pointer)
    ULONG inherited_pid;         // InheritedFromUniqueProcessId 偏移
    ULONG unique_process_id;     // UniqueProcessId 偏移 (= active_process_links - 8, pid==4 自检)
    ULONG image_file_name;       // ImageFileName 偏移 ("System" 串自检, 失败扫 0x100..0x800 兜底)
    ULONG wow64_process;         // Wow64Process 偏移
    ULONG peb;                   // Peb 偏移
    ULONG active_process_links;  // ActiveProcessLinks 偏移 (用于遍历 PsActiveProcessHead)
    BOOLEAN session_is_pointer;  // TRUE: session_id 存的是 Session 指针偏移 (Win11 24H2+)，
                                 // SessionId 需经该指针二次解引用 (+8)；FALSE: 直接读 ULONG
} MDV2_EPROCESS_OFFSETS, *PMDV2_EPROCESS_OFFSETS;

// 运行时探测 EPROCESS 偏移，填充到 OutOffsets
// 返回 STATUS_SUCCESS 表示成功解析
NTSTATUS
Mdv2GetEprocessOffsets(
    _Out_ PMDV2_EPROCESS_OFFSETS OutOffsets
    );

// 读取进程 SessionId (统一入口，屏蔽 24H2 结构变化)
// Win10 ~ Win11 23H2: 直接读 EPROCESS->SessionId (ULONG)
// Win11 24H2+: EPROCESS->Session (0x2e8) 为指针指向 _PSP_SESSION_SPACE，
//              真实 SessionId 位于该结构 +8 处 (偏移未公开，实测确认)
// 读不到 (指针为空/无效) 返回 0
ULONG
Mdv2ReadProcessSessionId(
    _In_ PEPROCESS Process,
    _In_ const MDV2_EPROCESS_OFFSETS* Offsets
    );

// ============================================================================
// 输入子系统数据类型 (WDK 未导出，供 input_hook.c 使用)
// ============================================================================

// 键盘输入数据 (kbdclass IRP_MJ_INTERNAL_DEVICE_CONTROL 的数据格式)
typedef struct _KEYBOARD_INPUT_DATA {
    USHORT UnitId;
    USHORT MakeCode;
    USHORT Flags;
    USHORT Reserved;
    ULONG ExtraInformation;
} KEYBOARD_INPUT_DATA, *PKEYBOARD_INPUT_DATA;

#define KEY_BREAK 0x01

// 鼠标输入数据 (mouclass IRP_MJ_INTERNAL_DEVICE_CONTROL 的数据格式)
typedef struct _MOUSE_INPUT_DATA {
    USHORT UnitId;
    USHORT Flags;
    USHORT ButtonFlags;
    USHORT ButtonData;
    ULONG RawButtons;
    LONG LastX;
    LONG LastY;
    ULONG ExtraInformation;
} MOUSE_INPUT_DATA, *PMOUSE_INPUT_DATA;

#define MOUSE_LEFT_BUTTON_DOWN 0x0001
#define MOUSE_LEFT_BUTTON_UP 0x0002

// 完成例程类型 (WDK 仅有 IO_COMPLETION_ROUTINE，此处提供传统别名)
typedef NTSTATUS (*PDRIVER_COMPLETION_ROUTINE)(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp,
    _In_ PVOID Context
    );

