#pragma once

// ============================================================================
// Manual Map 参数块 (内核侧构造 / shellcode 侧消费)
//
// 与 V1 Injector.hpp 的 MANUAL_MAPPING_DATA 布局一致 (x64):
//   +0x00 pLoadLibraryA        +0x08 pGetProcAddress
//   +0x10 pRtlAddFunctionTable +0x18 pbase
//   +0x20 hMod (结果)          +0x28 fdwReasonParam
//   +0x30 reservedParam        +0x38 SEHSupport
//   sizeof = 0x40
//
// 本头文件同时被两处以不同语言环境包含, 因此只用基本类型:
//   - inject_shellcode.c   (纯 C, 无内核头, 自带 typedef)
//   - inject/injector.cpp   (内核 C++, ntifs.h)
// 两侧的编译期断言锁定布局, 任何一侧漂移立即编译失败。
// ============================================================================

// 布局锁定: 不匹配时数组大小为负, 编译报错
typedef char MDV2_MMD_SIZE_CHECK[(sizeof(void*) == 8) ? 1 : -1];

typedef struct _MANUAL_MAPPING_DATA {
    void*           pLoadLibraryA;        // 目标进程内 kernel32!LoadLibraryA
    void*           pGetProcAddress;      // 目标进程内 kernel32!GetProcAddress
    void*           pRtlAddFunctionTable; // 目标进程内 kernel32!RtlAddFunctionTable
    unsigned char*  pbase;                // DLL 在目标进程内的映射基址
    void*           hMod;                 // shellcode 写入的结果:
                                          //   = pbase  成功
                                          //   = 0x404040 参数错误
                                          //   = 0x505050 SEH 注册失败
    unsigned long   fdwReasonParam;       // 传给 DllMain 的 reason (DLL_PROCESS_ATTACH=1)
    void*           reservedParam;        // 传给 DllMain 的 lpReserved
    int             SEHSupport;           // 1 = shellcode 注册 SEH 函数表
} MANUAL_MAPPING_DATA;

// sizeof 断言 (C 侧: 负数组; C++ 侧: static_assert)
#ifdef __cplusplus
static_assert(sizeof(MANUAL_MAPPING_DATA) == 0x40, "MANUAL_MAPPING_DATA layout drift");
#else
typedef char MDV2_MMD_TOTAL_CHECK[(sizeof(MANUAL_MAPPING_DATA) == 0x40) ? 1 : -1];
#endif
