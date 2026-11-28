#pragma once

// ============================================================================
// ManualMapDll 接口
//
// 公开接口只有一个函数 —— 与 GUI/Overlay 无关, 任何 PE 都可映射进任何进程:
//
//   ManualMapDll(Pid, DllBuffer, DllSize, EntryExport, EntryParam, MappedBase)
//
// 序列 (V1 Injector.hpp::ManualMapDll 的内核版, V1 为用户态 IOCTL):
//   1. 调用方提供的内存缓冲即 PE (文件不落地: 数据来自编译期嵌入数组)
//   2. 解析 PE 头 → AllocateMemory(SizeOfImage, RWX)
//   3. 写 PE 头 + 逐节写
//   4. 解析目标进程 kernel32 (LoadLibraryA/GetProcAddress/RtlAddFunctionTable)
//   5. 写 MANUAL_MAPPING_DATA + Shellcode 机器码 (SSDT 直呼 NtCreateThreadEx)
//   6. 远程线程执行 Shellcode: 重定位/导入/TLS/SEH + DllMain
//   7. 轮询 hMod; 擦映射区 PE 头 + 节权限回收 + 释放 shellcode/参数块
//   8. EntryExport 非空时: 解析该导出, 再次远程线程调用之 (EntryParam 作参数)
//
// 其余能力 (SSDT 解析/文件读取/导出解析/进程查找) 全部为本文件 internal。
// ============================================================================

#include <ntifs.h>

// ============================================================================
// inject 功能已并入 mem 命名空间 (2026-10-02): mem::ManualMapDll
// ============================================================================

namespace mem {

// 唯一公开函数。
//
// Pid         目标进程
// DllBuffer   PE 镜像内存缓冲 (完整 DLL 文件映像; 调用方持有并保证存活至本函数
//             返回 —— 文件不落地注入时为解密后的嵌入数据, 磁盘上无 DLL 文件)
// DllSize     缓冲字节数
// EntryExport 映射成功后要以远程线程启动的导出名 (如 "OverlayStart");
//             NULL = 不启动 (DllMain 已跑完即返回)
// EntryParam  传给导出函数的参数 (目标进程用户 VA, 由调用方保证有效); 可空
// MappedBase  返回 DLL 在目标进程内的基址; 可空
//
// PASSIVE_LEVEL。超时 (Shellcode 5s / 导出线程不等待) 返回 STATUS_TIMEOUT,
// 此时不释放任何目标进程内区域 (线程可能仍在执行)。
NTSTATUS
ManualMapDll(
    _In_ HANDLE Pid,
    _In_reads_bytes_(DllSize) PVOID DllBuffer,
    _In_ SIZE_T DllSize,
    _In_opt_z_ PCSTR EntryExport,
    _In_opt_ PVOID EntryParam,
    _Out_opt_ PVOID* MappedBase
    );

// ============================================================================
// inject_shellcode.c 的 extern 声明 (驱动内编译, 位置无关)
// Shellcode 函数在 inject_shellcode.c 中定义, injector.cpp 取其机器码写入目标进程
// (旧 inject_shellcode_decl.h 已并入本头 —— 代码最简原则)
// ============================================================================
#ifdef __cplusplus
extern "C" {
#endif
void Shellcode(void* pData);
void ShellcodeEnd(void);
#ifdef __cplusplus
}
#endif


}  // namespace mem
