#pragma once

// Windows 版本号常量 (Build Number)
//
// 用途: 版本相关逻辑 (DWM 偏移表 / EPROCESS 偏移探测 / win32k 解析) 统一引用，
//       禁止在 .cpp 中散落硬编码 build 号。
//
// 说明: 数值为 Windows 的 Build Number (Major.Minor.Build.Revision 中的 Build)。
//       比较时用「范围 [min, max]」而非精确等于，避免小版本 (补丁号) 漏配。
//
// 用法:
//   if (build >= WIN11_21H2 && build <= WIN11_23H2) { ... }
//   或在版本矩阵中作区间端点:
//     { WIN11_24H2, 0xFFFFFFFF, ... }
//
// Mdv2BuildAtLeast: 当前 build 是否 >= 指定值。结果缓存 (每 TU 只查一次
// RtlGetVersion)。用途: 把「未在对应版本验证过的子系统路径」按 build 门控,
// 未验证版本上不执行 (显式跳过) —— 换版本防线的一部分。

static __forceinline BOOLEAN Mdv2BuildAtLeast(ULONG Build)
{
    static BOOLEAN init = FALSE;
    static ULONG cur = 0;
    if (!init) {
        RTL_OSVERSIONINFOW v = {0};
        v.dwOSVersionInfoSize = sizeof(v);
        if (NT_SUCCESS(RtlGetVersion(&v))) {
            cur = v.dwBuildNumber;
        }
        init = TRUE;
    }
    return cur >= Build;
}

// ----- Windows 10 -----
#define WIN10_RS1       14393   // 1607  Anniversary Update
#define WIN10_RS2       15063   // 1703  Creators Update
#define WIN10_RS3       16299   // 1709  Fall Creators Update
#define WIN10_RS4       17134   // 1803  April 2018 Update
#define WIN10_RS5       17763   // 1809  October 2018 Update
#define WIN10_19H1      18362   // 1903  May 2019 Update
#define WIN10_20H1      19041   // 2004  May 2020 Update
#define WIN10_20H2      19042   // 20H2  October 2020 Update
#define WIN10_21H1      19043   // 21H1  May 2021 Update
#define WIN10_21H2      19044   // 21H2  November 2021 Update
#define WIN10_22H2      19045   // 22H2  October 2022 Update

// ----- Windows 11 -----
#define WIN11_21H2      22000   // 21H2  初始版本
#define WIN11_22H2      22621   // 22H2  2022 Update
#define WIN11_23H2      22631   // 23H2  2023 Update
#define WIN11_24H2      26100   // 24H2  2024 Update
#define WIN11_25H2      26200   // 25H2  2025 Update

// 版本区间上界哨兵 (用于「>= 某版本」的开区间表示)
#ifndef MDV2_BUILD_MAX
#define MDV2_BUILD_MAX  0xFFFFFFFF
#endif
