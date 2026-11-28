#pragma once

// ============================================================================
// KernelMapper - 驱动与客户端共用的接口定义
// ============================================================================

#define IOCTL_KM_MAP   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_KM_UNMAP CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS)

// 输入 = 本结构 + 紧随其后的 DLL 文件字节
typedef struct _KM_MAP_REQUEST
{
    unsigned long pid;
    unsigned long dllSize;
} KM_MAP_REQUEST, *PKM_MAP_REQUEST;

typedef struct _KM_MAP_RESPONSE
{
    long          status;
    unsigned long polls;
    unsigned long long base;
    unsigned long long imageSize;
} KM_MAP_RESPONSE, *PKM_MAP_RESPONSE;

typedef struct _KM_UNMAP_REQUEST
{
    unsigned long      pid;
    unsigned long      reserved;
    unsigned long long base;
} KM_UNMAP_REQUEST, *PKM_UNMAP_REQUEST;
