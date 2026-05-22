# 分析模式识别

识别二进制中的常见设计模式和架构模式：状态机、插件系统、IPC/RPC、Hook/Detour、漏洞模式。

## 目录

- [状态机识别](#状态机识别)
- [插件/模块系统检测](#插件模块系统检测)
- [IPC/RPC 机制识别](#ipcrpc-机制识别)
- [Hook/Detour 检测](#hookdetour-检测)
- [内存漏洞模式](#内存漏洞模式)
- [COM 接口分析](#com-接口分析)

---

## 状态机识别

状态机是协议解析器、UI 控制器、游戏逻辑和命令处理器的常见模式。

### Switch-Based 状态机

**特征**:
- 大型 `switch` 语句，case 值为状态 ID
- 状态变量在 case 分支中被重新赋值
- 循环包裹 switch（`while (running) { switch (state) { ... } }`）

**反编译特征**:
```c
while (1) {
    switch (state) {
        case 0:  // STATE_INIT
            state = 1;  // → STATE_CONNECT
            break;
        case 1:  // STATE_CONNECT
            if (connected)
                state = 2;  // → STATE_AUTH
            else
                state = 5;  // → STATE_ERROR
            break;
        case 2:  // STATE_AUTH
            ...
    }
}
```

**识别方法**:
1. 搜索大型 switch（case 数量 > 5）
2. 识别状态变量（被多个 case 赋值的变量）
3. 构建状态转换图：每个 case → 赋值的目标状态

### 表驱动状态机

**特征**:
- 函数指针数组或结构体数组
- 索引为状态 ID，值为处理函数

**反编译特征**:
```c
handler = dispatch_table[state];
handler(context);
```

**识别方法**:
1. 搜索函数指针数组（.rdata 中的连续函数地址）
2. 检查索引访问模式：`call [table + index * 4/8]`

### 状态机重建步骤

1. 识别状态变量和所有可能的状态值
2. 对每个状态值，找到对应的处理逻辑
3. 识别状态转换（赋值新状态值）
4. 构建状态转换图
5. 为每个状态命名（基于上下文：连接、认证、命令、错误等）
6. 用 `rename_local_variable` 命名状态变量
7. 用 `set_comment` 标注每个状态转换

---

## 插件/模块系统检测

### LoadLibrary + GetProcAddress 模式

**特征**:
- `LoadLibraryA/W` 加载 DLL
- `GetProcAddress` 获取函数地址
- 函数地址存入函数指针变量或结构体

**识别方法**:
```
1. list_imports → 搜索 LoadLibrary, GetProcAddress
2. get_xrefs_to(LoadLibrary) → 调用位置
3. decompile_function(caller) → 分析加载的 DLL 名称
4. 追踪 GetProcAddress 返回值 → 函数指针赋值
5. rename_global_variable → 命名函数指针
```

### 函数指针表 (Dispatch Table)

**特征**:
- .rdata 中的函数指针数组
- 通过索引调用: `call [table + index * 4/8]`
- 常见于命令处理器、消息处理器、系统调用表

**识别方法**:
1. 在 .rdata 中搜索连续的函数指针
2. `get_xrefs_to(table_addr)` → 查找使用位置
3. 分析索引来源 → 命令/消息 ID

### COM 插件

COM 是 Windows 插件系统的常见基础。参见 [COM 接口分析](#com-接口分析)。

### 嵌入式脚本引擎

| 引擎 | 检测特征 |
|------|----------|
| **Lua** | `luaL_newstate`, `lua_pushcclosure`, `lua_pcall` |
| **Python** | `Py_Initialize`, `PyImport_ImportModule`, `PyObject_CallFunction` |
| **V8/JavaScript** | `v8::Isolate::New`, `v8::Script::Run` |
| **Chakra** | `JsCreateRuntime`, `JsRunScript` |

---

## IPC/RPC 机制识别

### 命名管道

| API | 含义 |
|-----|------|
| `CreateNamedPipe` | 创建服务端管道 |
| `ConnectNamedPipe` | 等待客户端连接 |
| `CallNamedPipe` | 客户端一次性调用 |
| `TransactNamedPipe` | 请求-响应模式 |

**识别**: `list_imports` 搜索上述 API → `get_xrefs_to` 定位 → 分析管道名和数据格式

### 邮件槽 (Mailslot)

| API | 含义 |
|-----|------|
| `CreateMailslot` | 创建邮件槽 |
| `GetMailslotInfo` | 查询信息 |

### 共享内存

| API | 含义 |
|-----|------|
| `CreateFileMapping` | 创建共享内存区域 |
| `MapViewOfFile` | 映射到进程地址空间 |

### Windows 消息

| API | 含义 |
|-----|------|
| `SendMessage` / `PostMessage` | 发送/投递窗口消息 |
| `RegisterWindowMessage` | 注册自定义消息 |
| `FindWindow` | 按类名/标题查找窗口 |

### DDE (动态数据交换)

| API | 含义 |
|-----|------|
| `DdeInitialize` | 初始化 DDE |
| `DdeClientTransaction` | 客户端事务 |

### COM/RPC (MIDL 生成)

**特征**:
- `midl_user_allocate` / `midl_user_free` -- MIDL 内存管理
- `NdrClientCall2` / `NdrServerCall2` -- NDR 编组/解组
- `RpcBindingFromStringBinding` -- RPC 绑定

**识别**: 搜索上述导入 → 分析接口 UUID → 匹配已知 RPC 接口

### D-Bus (Linux)

| 函数 | 含义 |
|------|------|
| `dbus_bus_get` | 获取总线连接 |
| `dbus_message_new_method_call` | 创建方法调用 |
| `dbus_connection_send` | 发送消息 |

### gRPC

**特征**:
- 生成的 stub 类 (含 `::grpc::ClientContext`, `::grpc::Status`)
- protobuf 编组/解组函数

---

## Hook/Detour 检测

### 内联 Hook (Inline Hook)

**原理**: 替换目标函数前几字节为 JMP 指令，跳转到 hook 函数。

**检测方法**:
1. 比较函数前几字节与预期序言:
   - 正常: `55 8B EC` (push ebp; mov ebp, esp) 或 `48 89 5C 24` (x64)
   - Hooked: `E9 xx xx xx xx` (JMP) 或 `FF 25 xx xx xx xx` (JMP [addr])
2. 对关键 API 函数检查序言是否被修改

**MCP 工具序列**:
```
1. disassemble_function(target_func) → 检查第一条指令
2. IF 第一条指令是 JMP 且目标不在当前模块:
     → 可能被 inline hook
3. read_memory_bytes(func_addr, 16) → 比较原始字节
```

### IAT Hook

**原理**: 修改导入地址表中的函数指针。

**检测方法**:
1. 读取 IAT 中每个条目
2. 检查指向的地址是否在合法模块范围内
3. 如果指向的地址在当前模块的代码段内 → IAT 被修改

### VTable Hook

**原理**: 替换虚函数表中的函数指针。

**检测方法**:
1. 读取 vtable 中的每个条目
2. 检查指向的函数是否在预期的模块中
3. 如果某个虚函数指向非预期模块 → VTable 被修改

### 常见 Hook 框架

| 框架 | 特征 |
|------|------|
| **Microsoft Detours** | `DetourAttach`, `DetourUpdateThread`, `DetourTransactionBegin` |
| **MinHook** | `MH_CreateHook`, `MH_EnableHook` |
| **IAT hook** | 直接修改 IAT 条目，无框架 API |
| **AV/EDR hooks** | 系统调用表 (SSDT) hook，或用户态 API hook |

---

## 内存漏洞模式

### 栈缓冲区溢出

**模式**: 大栈分配 + 不安全复制

```
char buf[256];
strcpy(buf, user_input);  // 无长度检查
```

**检测**:
1. 搜索 `strcpy`, `sprintf`, `gets`, `strcat` 调用
2. 检查源数据是否来自用户输入（网络、文件、命令行）
3. 检查目标缓冲区大小是否足够

### 堆溢出

**模式**: `malloc` + 无边界写入

```
buf = malloc(size);
memcpy(buf, data, data_len);  // data_len > size
```

**检测**:
1. 搜索 `malloc`/`HeapAlloc` + `memcpy`/`memmove` 模式
2. 检查分配大小和写入大小是否匹配

### Use-After-Free

**模式**: `free` 后访问

```
free(ptr);
... = ptr->field;  // UAF!
```

**检测**:
1. 搜索 `free`/`HeapFree` 调用
2. 追踪释放后的指针使用（数据流分析）
3. 释放后指针未被设为 NULL → 可能 UAF

### 整数溢出

**模式**: 窄类型算术用于分配大小

```
size = count * element_size;  // count 来自用户，可能溢出
buf = malloc(size);           // 分配过小
```

**检测**:
1. 搜索 `malloc`/`HeapAlloc` 的参数
2. 追踪参数来源，检查是否有乘法/加法溢出可能
3. 检查是否使用无符号/有符号混合运算

### 格式化字符串

**模式**: 用户数据作为格式化字符串

```
printf(user_input);  // 格式化字符串漏洞!
```

**检测**:
1. 搜索 `printf`, `fprintf`, `sprintf`, `snprintf` 调用
2. 检查第一个参数（格式化字符串）是否来自用户输入
3. 如果格式化字符串不是常量 → 可能漏洞

### 类型混淆

**模式**: C++ 中通过错误的类型转换访问对象

```
Base* ptr = getObject();
Derived* d = (Derived*)ptr;  // 如果 ptr 不是 Derived → 类型混淆
d->derivedMethod();          // 访问错误的 vtable/成员
```

**检测**:
1. 搜索 C 风格强制转换和 `reinterpret_cast`
2. 检查 `dynamic_cast` 是否正确使用（RTTI 检查）
3. 检查虚函数调用是否通过正确的 vtable

---

## COM 接口分析

### IUnknown 模式

每个 COM 接口的 vtable 前三个条目是:
```
[+0]  QueryInterface  (HRESULT STDMETHODCALLTYPE)
[+4]  AddRef          (ULONG STDMETHODCALLTYPE)
[+8]  Release         (ULONG STDMETHODCALLTYPE)
```

**识别方法**:
1. 搜索 `CoCreateInstance`, `CoGetClassObject` 导入
2. 搜索 GUID 常量（16字节连续数据，在 .rdata 中）
3. 识别 IUnknown vtable: 前三个函数有标准的 QI/AddRef/Release 签名

### 常见 COM 接口

| 接口 | IID (前4字节) | 用途 |
|------|---------------|------|
| IUnknown | 00000000 | 基础接口 |
| IDispatch | 00020400 | 自动化 |
| IClassFactory | 00000001 | 类工厂 |
| IStream | 0000000C | 流 |
| IStorage | 0000000B | 存储 |
| IPersist | 0000010C | 持久化 |

### COM 对象重建步骤

1. 定位 `CoCreateInstance` 调用 → 获取 CLSID 和 IID
2. 查找 CLSID 对应的类工厂 → 获取 `CreateInstance` 实现
3. 从 `CreateInstance` 找到对象构造函数 → 确定对象布局
4. 从 vtable 重建接口方法
5. 用 `declare_c_type` 定义 COM 接口结构

---

## 相关资源

- [C++ 重建](cpp-reconstruction.md)
- [协议分析](protocol-analysis.md)
- [反逆向技术](anti-re.md)
- [工具参考](tool-reference.md)
