# manualmap_kernel

手动映射（Manual Map）的两份实现：一份在用户态解析 PE，一份在内核态解析 PE。

## 目录

```
manualmap_kernel
├─ TestDLL/
│  └─ dllmain.cpp                验证用 DLL，DllMain 写 %TEMP%\mmap_test.txt
├─ Injector/                     用户态解析
│  ├─ Injector.hpp               ManualMapDll 与 Shellcode
│  └─ Injector.cpp               控制台入口
└─ KernelMapper/                 内核态解析
   ├─ KernelMapper.h             驱动与客户端接口
   ├─ KernelMapper.cpp           客户端
   ├─ driver.cpp                 驱动外壳（DriverEntry / IOCTL）
   ├─ memory.h / memory.cpp      内存原语、进程与 SSDT 解析
   ├─ kernel_types.h             内核类型、PTE 标志、EPROCESS 偏移
   ├─ windows_versions.h         Build 号常量
   ├─ injector.h / injector.cpp  ManualMapDll
   ├─ inject_shellcode.c         目标进程内执行的 Shellcode
   └─ inject_map_data.h          MANUAL_MAPPING_DATA 布局
```

## 技术细节

用户态：

- 校验 DOS 头、NT 头与 Machine 后，按 `SizeOfImage` 用 `VirtualAllocEx` 分配并置为 RWX。
- 写入 PE 头首 0x1000 字节，再按各节 `PointerToRawData` / `VirtualAddress` 写入节数据。
- 构造 `MANUAL_MAPPING_DATA`：目标进程的 `LoadLibraryA`、`GetProcAddress`、
  `RtlAddFunctionTable`，以及基址、reason、SEH 标志。
- Shellcode 机器码写入另一块 RWX 内存，`CreateRemoteThread` 以参数块为入参执行。
- Shellcode 在目标进程内完成重定位、导入解析、TLS 回调、异常表注册与 DllMain 调用，
  结果写回参数块 `hMod`。
- 轮询 `hMod` 后，用零缓冲覆盖映射区首 0x1000 字节，按节特性设置 READONLY / RW / ER，
  释放 Shellcode 与参数块。

内核态：

- 内存原语：由 EPROCESS 与 PFN 数据库解析 DirBase，GVA 经四级页表翻译为物理地址，
  再直接读写物理页。写入优先走本模块分配区间的系统视图，未命中时逐页物理写。
  分配使用匿名节双视图（目标进程执行视图 + 内核系统写视图）。
- 映射序列：解析 PE 头与节表 → 按 `ImageBase` 分配 RWX（失败退回任意地址）→
  写头 0x1000 → 逐节写入 → 分配参数块 → 在目标进程内解析 kernel32 的三个导出 →
  写 Shellcode → SSDT 直呼 `NtCreateThreadEx` → 轮询 `hMod` → 擦 PE 头、按节回收权限、
  释放 Shellcode 与参数块。
- 修复工作同样由目标进程内的 Shellcode 完成，内核侧只做内存写入与线程创建。
- 传入入口导出名时，映射完成后以该导出 RVA 再起一个远程线程。
- 直接以明文字面量调用系统例程，未做字符串与常量加密；池标签固定为 `'pMkK'`。

## 参考

- DirBase 获取与物理地址读写：https://github.com/YYF1337/enum_real_dirbase_latest
