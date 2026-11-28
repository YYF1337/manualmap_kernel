// ============================================================================
// KernelMapper - 驱动外壳
// 设备: \Device\KmMapDrv  符号链接: \DosDevices\KmMapDrv
// 映射与内存原语：
//   memory.cpp    分配、DirBase 解析、页表遍历、物理读写、模块查找、SSDT
//   injector.cpp  ManualMapDll
// ============================================================================

#include <ntifs.h>
#include "KernelMapper.h"
#include "memory.h"
#include "injector.h"

#define KM_DEVICE_NAME  L"\\Device\\KmMapDrv"
#define KM_SYMLINK_NAME L"\\DosDevices\\KmMapDrv"

static NTSTATUS
KmHandleMap(
    _Inout_ PVOID Buffer,
    _In_ ULONG InputLength,
    _In_ ULONG OutputLength,
    _Out_ PULONG Information
    )
{
    PKM_MAP_RESPONSE response = (PKM_MAP_RESPONSE)Buffer;
    ULONG pid;
    ULONG dllSize;
    PVOID dllBuffer;
    PVOID mappedBase = NULL;
    NTSTATUS status;

    if (InputLength < sizeof(KM_MAP_REQUEST) || OutputLength < sizeof(KM_MAP_RESPONSE))
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    pid = ((PKM_MAP_REQUEST)Buffer)->pid;
    dllSize = ((PKM_MAP_REQUEST)Buffer)->dllSize;

    if (!dllSize || InputLength < sizeof(KM_MAP_REQUEST) + dllSize)
    {
        return STATUS_INVALID_PARAMETER;
    }

    dllBuffer = (PUCHAR)Buffer + sizeof(KM_MAP_REQUEST);

    status = mem::ManualMapDll(ULongToHandle(pid), dllBuffer, dllSize, NULL, NULL, &mappedBase);

    response->status = status;
    response->polls = 0;
    response->base = (ULONGLONG)(ULONG_PTR)mappedBase;
    response->imageSize = 0;
    *Information = sizeof(KM_MAP_RESPONSE);

    return STATUS_SUCCESS;
}

static NTSTATUS
KmHandleUnmap(
    _In_ PKM_UNMAP_REQUEST Request,
    _In_ ULONG InputLength
    )
{
    if (InputLength < sizeof(KM_UNMAP_REQUEST) || !Request->base)
    {
        return STATUS_INVALID_PARAMETER;
    }

    return mem::VirtualFreeEx(ULongToHandle(Request->pid),
                              (PVOID)(ULONG_PTR)Request->base, 0, MEM_RELEASE);
}

static NTSTATUS
KmDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
    )
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
    ULONG inputLength = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outputLength = stack->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG information = 0;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
    {
        status = STATUS_INVALID_DEVICE_STATE;
    }
    else
    {
        switch (code)
        {
        case IOCTL_KM_MAP:
            status = KmHandleMap(buffer, inputLength, outputLength, &information);
            break;

        case IOCTL_KM_UNMAP:
            status = KmHandleUnmap((PKM_UNMAP_REQUEST)buffer, inputLength);
            break;

        default:
            break;
        }
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS
KmCreateClose(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
    )
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static VOID
KmUnload(
    _In_ PDRIVER_OBJECT DriverObject
    )
{
    UNICODE_STRING symlink;

    RtlInitUnicodeString(&symlink, KM_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symlink);

    if (DriverObject->DeviceObject)
    {
        IoDeleteDevice(DriverObject->DeviceObject);
    }

    mem::Mdv2MemoryUninitialize();
}

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    UNICODE_STRING deviceName;
    UNICODE_STRING symlink;
    PDEVICE_OBJECT deviceObject = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = mem::Mdv2MemoryInitialize();
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    RtlInitUnicodeString(&deviceName, KM_DEVICE_NAME);
    RtlInitUnicodeString(&symlink, KM_SYMLINK_NAME);

    status = IoCreateDevice(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &deviceObject);
    if (!NT_SUCCESS(status))
    {
        mem::Mdv2MemoryUninitialize();
        return status;
    }

    status = IoCreateSymbolicLink(&symlink, &deviceName);
    if (!NT_SUCCESS(status))
    {
        IoDeleteDevice(deviceObject);
        mem::Mdv2MemoryUninitialize();
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = KmCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = KmCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = KmDeviceControl;
    DriverObject->DriverUnload = KmUnload;

    deviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    return STATUS_SUCCESS;
}
