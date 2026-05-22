# 反逆向技术检测与绕过

本文档涵盖反调试、反虚拟机、反转储、加壳检测、SEH/VEH 分析和 TLS 回调。每项技术包含：检测签名、绕过方法、MCP 工具调用序列。

## 目录

- [反调试技术](#反调试技术)
- [反虚拟机技术](#反虚拟机技术)
- [反转储技术](#反转储技术)
- [加壳检测与脱壳](#加壳检测与脱壳)
- [SEH/VEH 分析](#sehveh-分析)
- [TLS 回调](#tls-回调)

---

## 反调试技术

### API 检测类

| 技术 | 检测签名 | 绕过方法 |
|------|----------|----------|
| `IsDebuggerPresent` | 导入表含 `IsDebuggerPresent`，或内联读取 `FS:[30h]+2` (x86) / `GS:[60h]+2` (x64) | NOP 调用或强制返回0 |
| `CheckRemoteDebuggerPresent` | 导入含 `CheckRemoteDebuggerPresent`，参数为 `-1`（当前进程） | 修改返回值为 FALSE |
| `NtQueryInformationProcess` | 导入含 `NtQueryInformationProcess`，`ProcessDebugPort`(7) / `ProcessDebugObjectHandle`(30) / `ProcessDebugFlags`(31) | 修改返回信息：DebugPort=0, DebugFlags=1 |
| `OutputDebugString` | 调用 `OutputDebugString` 后检查 `GetLastError` -- 调试器存在时 SetLastError 不执行 | 忽略此检查 |
| `GetTickCount` / `QueryPerformanceCounter` | 两次调用间时间差异常大（单步执行耗时） | 修改时间差为合理值 |

### PEB 检测类

| 字段 | 偏移 (x86/x64) | 含义 | 正常值 | 调试值 |
|------|----------------|------|--------|--------|
| `BeingDebugged` | `FS:[30h]+2` / `GS:[60h]+2` | 调试器标志 | 0 | 1 |
| `NtGlobalFlag` | `FS:[30h]+68` / `GS:[60h]+BC` | 全局标志 | 0 | 0x70 |
| `ProcessHeap.Flags` | 堆基+40h (x86) / 堆基+44h (x64) | 堆标志 | 2 (HEAP_GROWABLE) | 0x22 |
| `ProcessHeap.ForceFlags` | 堆基+44h (x86) / 堆基+48h (x64) | 强制标志 | 0 | 0x22 |

**检测方法**:
1. `list_strings_filter(0, 100, "PEB")` 搜索 PEB 相关字符串
2. 搜索内联 PEB 访问的字节模式: `64 A1 30 00 00 00` (x86: `mov eax, fs:[30h]`)
3. `list_imports` 查找 `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`

**绕过方法**:
- 用 `patch_address_assembles` 将调用 NOP 掉
- 或在调试器中修改 PEB 字段

### 硬件断点检测

| 技术 | 检测签名 | 绕过方法 |
|------|----------|----------|
| 读取 DR0-DR3 | `GetThreadContext` 读取 DR0-DR3 寄存器 | 清除 DR 寄存器 |
| `INT 3` 扫描 | 遍历代码段检查 0xCC 字节 | 使用硬件断点代替 INT3 |

### 时序检测

| 技术 | 检测签名 | 绕过方法 |
|------|----------|----------|
| `rdtsc` | 两次 `rdtsc` 间时间差过大 | 修改 rdtsc 返回值使差值合理 |
| `GetTickCount` | 同上 | 修改返回值 |
| `QueryPerformanceCounter` | 同上 | 修改返回值 |
| `NtQueryPerformanceCounter` | 同上 | 修改返回值 |

### 其他反调试

| 技术 | 检测签名 | 绕过方法 |
|------|----------|----------|
| `INT 2D` | 触发异常，调试器中不传递给异常处理器 | 在异常处理器处设断点 |
| `RaiseException` | 故意触发异常检测调试器 | 让异常正常传递 |
| 父进程检查 | `CreateProcess` 检查父进程是否为 explorer.exe | 修改返回的父进程 ID |
| `FindWindow` | 搜索调试器窗口类名 ("OLLYDBG", "WinDbgFrameClass") | 修改窗口搜索结果 |
| `SetUnhandledExceptionFilter` | 替换异常过滤器，调试器会拦截 | 不使用调试器，或修改过滤器 |
| `NtSetInformationThread` | `ThreadHideFromDebugger`(17) 隐藏线程 | 移除此调用 |

---

## 反虚拟机技术

### CPUID 检测

| 技术 | 检测签名 | 绕过方法 |
|------|----------|----------|
| CPUID leaf 1, bit 31 | ECX 第31位 = 1 表示虚拟机 | 修改 CPUID 结果，清除 bit 31 |
| CPUID leaf 0x40000000 | 返回虚拟机供应商签名 ("VMwareVMware", "Microsoft Hv", "VBoxVBoxVBox") | 修改 CPUID 返回值 |

### 注册表检测

| 键路径 | 含义 | 绕过 |
|--------|------|------|
| `SOFTWARE\VMware, Inc.\VMware Tools` | VMware | 删除键或修改检查 |
| `SOFTWARE\Oracle\VirtualBox Guest Additions` | VirtualBox | 同上 |
| `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VMware Tools` | VMware | 同上 |

### 文件/进程检测

| 检测目标 | 类型 | 绕过 |
|----------|------|------|
| `vmtoolsd.exe`, `vmwaretray.exe` | VMware 进程 | 修改进程枚举结果 |
| `vboxservice.exe`, `vboxtray.exe` | VirtualBox 进程 | 同上 |
| `xenservice.exe` | Xen 进程 | 同上 |
| MAC 地址前缀 `00:05:69`, `00:0C:29`, `00:50:56` | VMware MAC | 修改 MAC 检查 |

### I/O 端口检测

| 端口 | 含义 | 绕过 |
|------|------|------|
| `0x5654` ("VX") | VMware I/O 端口 | 修改 IN 指令结果 |
| `0x5658` ("VX") | VMware 另一 I/O 端口 | 同上 |

### 时序检测

虚拟机中指令执行有额外开销（VM exit），可通过 rdtsc 或 GetTickCount 检测。

---

## 反转储技术

| 技术 | 检测签名 | 绕过方法 |
|------|----------|----------|
| **Stolen bytes** | 入口点前几字节被移到其他位置，原位置填充 JMP | 跟踪 JMP 找到真实代码，恢复原始字节 |
| **SizeOfImage 修改** | PE 头中 SizeOfImage 被修改为错误值 | 修正 SizeOfImage 为实际映像大小 |
| **IAT 破坏** | 导入地址表被加密或重定向 | 使用 Import Rec 重建 IAT，或从内存中的 API 调用重建 |
| **EP 欺骗** | 入口点指向非代码区域 | 找到真实的 OEP |
| **Section header 损坏** | 段头被故意损坏 | 从内存中的段信息重建段头 |
| **水印检测** | 代码中插入特定模式检测内存转储 | 定位并移除水印检查 |

---

## 加壳检测与脱壳

### 加壳识别

| 指标 | 检测方法 |
|------|----------|
| 高熵段 (>0.7) | 计算段字节熵值 |
| 非标准段名 | UPX0/UPX1, .vmp0/.vmp1, .themida, .aspack, .pec2 |
| 入口点在非 .text 段 | `get_entry_points` 检查 EP 所在段 |
| 导入极少 + 大体积 | `list_imports` 只有 LoadLibrary/GetProcAddress |
| 资源段异常大 | 资源段包含壳体或配置 |

### 常见壳签名

| 壳 | 段名特征 | EP 特征 | 脱壳方法 |
|----|----------|---------|----------|
| **UPX** | UPX0, UPX1 | LEA + JMP 循环 | `upx -d` 直接脱壳 |
| **ASPack** | .aspack | 55 8B EC 83 EC 序言 + 大跳转 | 运行至 OEP 后转储 |
| **PECompact** | .pec2 | 类似 ASPack | 运行至 OEP |
| **VMProtect** | .vmp0, .vmp1 | 虚拟化入口 | 运行至 OEP（虚拟化部分无法静态脱壳） |
| **Themida** | .themida | 复杂反调试 + 虚拟化 | 运行至 OEP，需绕过反调试 |
| **Obsidium** | 特征段 | 加密 + 反调试 | 运行至 OEP |

### 通用脱壳工作流

```
1. 识别壳类型（段名、EP 代码模式）
2. IF 已知壳且有工具:
     → 使用专用脱壳器（如 upx -d）
3. ELSE:
     a. 在常见 OEP 指示器设断点:
        - VirtualProtect 调用（壳解压后修改段属性）
        - LoadLibrary/GetProcAddress（壳重建 IAT）
        - 大跳转目标（跳转到 OEP）
     b. 运行到断点
     c. 验证 OEP: 代码应有正常函数序言，导入应已解析
     d. 转储: 修正 PE 头，重建 IAT
4. IAT 重建:
     a. 扫描所有 CALL [address] 指令
     b. 对每个间接调用，获取目标 API 名称
     c. 重建导入表
```

### MCP 工具脱壳辅助

1. `get_metadata` → 检查架构和段信息
2. `list_imports(0, 20)` → 导入极少则可能加壳
3. `get_entry_points` → EP 在非标准段则确认加壳
4. `disassemble_function(ep)` → 查看 EP 代码模式识别壳类型
5. `list_strings(0, 100)` → 字符串极少则可能加壳（字符串被加密）

---

## SEH/VEH 分析

### SEH (结构化异常处理)

**x86 SEH 链**: `FS:[0]` 指向 `_EXCEPTION_REGISTRATION_RECORD` 链

```
struct _EXCEPTION_REGISTRATION_RECORD {
    NEXT: DWORD;          // 指向下一个记录，0xFFFFFFFF 为末尾
    Handler: DWORD;       // 异常处理函数地址
};
```

**检测方法**:
- 搜索 `push handler_addr; push fs:[0]; mov fs:[0], esp` 模式
- 搜索 `__except_handler3` / `__except_handler4` 引用

**x64 SEH**: 使用 `.pdata` 段中的 `RUNTIME_FUNCTION` 表，无需栈链。

### VEH (向量化异常处理)

**注册**: `AddVectoredExceptionHandler(First, Handler)` / `AddVectoredContinueHandler`

**检测方法**:
- `list_imports` 查找 `AddVectoredExceptionHandler`, `AddVectoredContinueHandler`
- `get_xrefs_to` 查找调用位置

**反调试用途**: VEH 在 SEH 之前被调用，可用于检测 INT3 断点。

### SEH 作为反调试

常见模式：
1. 故意触发异常（除零、访问违规）
2. SEH 处理器检测是否在调试器中（调试器会先拦截异常）
3. 根据结果改变执行路径

**绕过**: 在异常处理器处设断点，让异常正常传递到处理器。

---

## TLS 回调

TLS (Thread Local Storage) 回调在 `main()`/`DllMain()` **之前**执行，是反调试的常见位置。

### TLS 目录结构

在 PE 头的 TLS 数据目录中：
```
struct IMAGE_TLS_DIRECTORY {
    StartAddressOfRawData;    // TLS 数据起始
    EndAddressOfRawData;      // TLS 数据结束
    AddressOfIndex;           // TLS 索引
    AddressOfCallBacks;       // 回调函数数组！
    SizeOfZeroFill;
    Characteristics;
};
```

`AddressOfCallBacks` 指向一个以 NULL 结尾的函数指针数组：
```
TLS_callback_0  ← 第一个回调（在入口点之前执行！）
TLS_callback_1  ← 第二个回调
...
NULL            ← 数组结束
```

### 检测方法

1. 读取 PE 头 TLS 数据目录（第10个数据目录，索引9）
2. 获取 `AddressOfCallBacks`
3. 读取回调数组中的每个函数指针
4. 反编译每个 TLS 回调函数

### MCP 工具序列

```
1. get_metadata → 获取基址
2. data_read_dword(base + PE_header_offset + 0x98 + 9*8) → TLS 目录 RVA (x86)
   data_read_dword(base + PE_header_offset + 0xF0 + 9*8) → TLS 目录 RVA (x64)
3. data_read_dword(tls_dir + 0x18) → AddressOfCallBacks (x86)
   data_read_qword(tls_dir + 0x18) → AddressOfCallBacks (x64)
4. 循环读取回调地址直到 NULL
5. decompile_function 每个回调
```

### 反调试用途

TLS 回调在调试器断在入口点之前就执行了，因此：
- 调试器断在 EP 时，TLS 回调中的反调试检查已经完成
- 攻击者可在 TLS 回调中修改代码、检测调试器、解密字符串

**绕过**: 在 TLS 回调函数入口设断点，而不是在 EP 设断点。

---

## 检测工作流总结

```
1. list_imports → 搜索反调试 API
2. list_strings_filter → 搜索 VM artifact 字符串
3. get_entry_points → 检查 EP 位置
4. disassemble_function(ep) → 识别壳类型
5. 检查 TLS 目录 → 发现 TLS 回调
6. 搜索 SEH/VEH 注册 → 发现异常处理器
7. 搜索 PEB 访问模式 → 发现内联反调试
8. 搜索 rdtsc/CPUID → 发现时序/VM 检测
```

---

## 相关资源

- [混淆模式识别](obfuscation-patterns.md)
- [调试器使用](debugger-guide.md)
- [工具参考](tool-reference.md)
