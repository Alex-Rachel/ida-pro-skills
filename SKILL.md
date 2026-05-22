---
name: ida-pro-skills
description: Master-level reverse engineering with IDA Pro via ida-pro-mcp. Use for ANY binary analysis task: reverse engineering, malware analysis, protocol reconstruction, crypto identification, code recovery, C++ class reconstruction, anti-RE bypass, vulnerability research. Triggers on: binary analysis, IDA Pro, decompilation, disassembly, reverse engineering, RE, unpacking, obfuscation, crypto detection, protocol analysis, code recovery, vtable, RTTI, anti-debug, malware, CTF, crackme, serial analysis, keygen, patching.
---

# IDA Pro 逆向工程大师技能

## 核心原则

1. **先分类再分析** -- 不要盲目反编译。先判断二进制类型（加壳？C++？恶意？协议？），再选择策略。
2. **数据驱动识别** -- 用常量值和结构模式识别算法，而非猜测。永远用 `convert_number` 转换数值。
3. **渐进式深入** -- 从组件级概览开始，逐步深入函数级细节。每一步都留下命名、类型、注释。

---

## 分析策略决策树

```
STEP 0: 分类目标
  get_metadata → 架构、文件类型、大小
  list_imports(0, 200) → API 类别（加密? 网络? GUI? 系统?）
  list_strings(0, 200) → 语言线索（Go: runtime.*, Rust: core::*, Swift: swift*）

  IF 入口点在非标准段 / 导入极少 / 高熵段:
    → 加壳/保护 → references/anti-re.md#packing-detection
    → 先脱壳，再分析

  IF 导入含 .NET 运行时 / Go runtime / Rust core:
    → references/code-recovery.md#语言特定章节

  IF 字符串含 "il2cpp" / 函数名匹配 *_m[0-9]{5,6}:
    → Unity IL2CPP → references/csharp-il2cpp-reconstruction.md
    → 先用 Il2CppDumper 提取元数据，再在 IDA 中分析方法实现

STEP 1: 选择入口策略
  IF 恶意软件/可疑:
    → 反逆向扫描优先 → references/anti-re.md
    → 检查 TLS 回调、SEH/VEH、反调试
  IF 协议目标:
    → 网络 API 追踪 → 包边界识别 → references/protocol-analysis.md
  IF 加密目标:
    → 常量扫描 → 结构模式匹配 → references/crypto-patterns.md
  IF 代码还原 / C++:
    → RTTI/VTable 重建 → references/cpp-reconstruction.md
  IF 混淆:
    → references/obfuscation-patterns.md → 识别混淆类型 → 反混淆

STEP 2: 深度选择
  IF 目标是类/模块/插件:
    → 组件级分析（该类所有方法一起分析）
  ELSE:
    → 函数级分析

STEP 3: 加载增量状态
  IF 存在 .ida_skill_state.json 且哈希匹配:
    → 从 pending_work 恢复，跳过已分析函数
```

---

## 工具速查

| 类别 | 工具 | 用途 |
|------|------|------|
| **信息** | `get_metadata` `get_entry_points` `list_functions` `list_strings` `list_imports` `list_globals` | 概览 |
| **搜索** | `list_strings_filter` `list_globals_filter` `search_structures` `get_xrefs_to` `get_xrefs_to_field` | 定位 |
| **函数** | `decompile_function` `disassemble_function` `get_callees` `get_callers` `get_function_by_name` `get_function_by_address` | 分析 |
| **重命名** | `rename_function` `rename_local_variable` `rename_global_variable` `rename_stack_frame_variable` | 标注 |
| **类型** | `set_function_prototype` `set_local_variable_type` `set_global_variable_type` `set_stack_frame_variable_type` `declare_c_type` | 类型推断 |
| **结构体** | `get_defined_structures` `analyze_struct_detailed` `get_struct_at_address` `get_struct_info_simple` `create_stack_frame_variable` | 结构 |
| **内存** | `get_global_variable_value_by_name` `get_global_variable_value_at_address` `data_read_byte/word/dword/qword/string` `read_memory_bytes` | 数据读取 |
| **注释** | `set_comment` | 文档 |
| **补丁** | `patch_address_assembles` `convert_number` | 修改/转换 |
| **类型库** | `list_local_types` | 已定义类型 |

---

## 跨会话状态协议

分析状态存储为 `<binary_name>.ida_skill_state.json`：

```json
{
  "version": 1,
  "binary_hash": "SHA256",
  "sessions": [{
    "timestamp": "ISO8601",
    "analyzed_functions": ["0x401000"],
    "hypotheses": [{"id":"H1","statement":"sub_401000 is AES-128-CBC","evidence":["S-box at 0x403000"],"status":"confirmed"}],
    "identified_components": [{"name":"CryptoEngine","type":"class","vtable":"0x405000"}],
    "anti_re_findings": ["IsDebuggerPresent at 0x402000"],
    "pending_work": ["analyze 0x401100", "trace key derivation"]
  }]
}
```

- **会话开始**: 检查状态文件，哈希匹配则从 `pending_work` 恢复
- **分析中**: 每分析完一个函数，更新 `analyzed_functions`；形成假设则更新 `hypotheses`
- **会话结束**: 写入状态，`pending_work` = 被引用但未分析的函数 + 未解决假设

---

## 反逆向检测与绕过

遇到反逆向时，先识别再绕过，不要跳过。详见 `references/anti-re.md`。

| 类型 | 检测方法 | 绕过策略 |
|------|----------|----------|
| **反调试** | 搜索 `IsDebuggerPresent`, `NtQueryInformationProcess`, PEB 标志, `rdtsc` | NOP 调用 / 修改返回值 / 设置 PEB 标志 |
| **反虚拟机** | 搜索 `CPUID` hypervisor 位, VM 工具注册表/文件/进程 | 修改 CPUID 结果 / 补充缺失 artifact |
| **反转储** | 检查 SizeOfImage 修改, IAT 破坏, stolen bytes | 修复 PE 头 / 重建 IAT |
| **加壳** | 高熵段, 非标准段名 (UPX0, .vmp, .themida), EP 在非 .text | 识别壳 → 找 OEP → 转储 → 重建 IAT |
| **TLS 回调** | 检查 PE TLS 目录 | 在 TLS 回调处设断点 |
| **SEH/VEH** | 搜索 `AddVectoredExceptionHandler`, SEH 链 | 识别异常处理逻辑 |

---

## 组件级分析

不要逐个函数分析，而是按功能组件分组：

1. **识别组件** -- 从导入和字符串推断功能模块（网络模块、加密模块、UI模块、配置模块）
2. **构建组件图** -- 用 `get_callees`/`get_callers` 构建组件间调用关系
3. **优先级排序** -- 与分析目标直接相关的组件优先
4. **批量标注** -- 同一组件内的函数使用统一命名前缀（如 `net_`, `crypto_`, `ui_`）

---

## C++/OOP 重建

详见 `references/cpp-reconstruction.md`。

**VTable 分析流程**:
1. 在 .rdata/.data 中搜索函数指针数组 → 候选 vtable
2. 用 `get_xrefs_to` 查找引用 vtable 的构造函数（`this->vptr = &vtable` 模式）
3. 从 vtable 布局推断类层次（子类 vtable 扩展父类 vtable）
4. 重命名虚函数：`ClassName_virtualFuncName`

**RTTI 重建**:
- MSVC: 搜索 `type_info` 符号，解析 `_RTTICompleteObjectLocator`
- GCC: vtable slot -1 指向 typeinfo，解析 `__class_type_info` 链

---

## 假设驱动分析

不要被动阅读代码，主动形成和验证假设：

1. **形成假设** -- "这个函数看起来是 AES，因为有10轮和256字节查找表"
2. **收集证据** -- 用 `get_global_variable_value_at_address` 读取 S-box，比对已知常量
3. **验证/推翻** -- S-box 匹配 AES S-box → 假设确认；不匹配 → 修改假设
4. **记录结果** -- 确认的假设用于重命名和注释

---

## 大师级启发式规则

| 场景 | 规则 |
|------|------|
| 大型 switch | 可能是状态机或消息分发器，识别状态变量和转换 |
| 函数指针表 | 可能是 vtable、回调数组、或命令分发表 |
| `this + offset` 模式 | 对象成员访问，收集所有偏移构建结构体 |
| 循环 + XOR | 可能是解密/校验和，检查循环次数和操作 |
| `call $+5; pop reg` | SEH 获取当前 IP，反混淆/反调试常用 |
| 递归 + 大数运算 | 可能是 RSA/bignum，检查模幂运算模式 |
| 连续 `recv` + 解析 | 协议处理器，追踪数据流识别包结构 |
| `LoadLibrary` + `GetProcAddress` | 动态加载，可能是插件系统或导入混淆 |

---

## 常见陷阱

1. **混淆代码不是bug** -- 控制流平坦化、不透明谓词是故意设计，不要试图"修复"
2. **编译器优化不是混淆** -- 内联、循环展开、常量传播是正常优化，识别即可
3. **反编译器可能出错** -- 类型推断错误、间接调用未解析、联合体显示错误 -- 交叉验证
4. **不要忽略小函数** -- 存根函数、thunk、包装器可能揭示关键接口
5. **常量搜索在数据段** -- S-box、初始化向量、轮常量在 .rdata/.data，不在代码段

---

## 命名规范

| 类型 | 格式 | 示例 |
|------|------|------|
| 函数 | `动词_名词` | `decrypt_string`, `parse_packet` |
| 类方法 | `类名_方法名` | `CryptoEngine_encrypt` |
| 虚函数 | `类名_v_方法名` | `Connection_v_onData` |
| 变量 | `描述性名称` | `encrypted_data`, `packet_header` |
| 结构体 | `PascalCase` | `PacketHeader`, `EncryptionContext` |
| 常量 | `UPPER_SNAKE` | `MAX_PACKET_SIZE`, `AES_KEY_SIZE` |

---

## 辅助脚本

| 脚本 | 用途 | 关键能力 |
|------|------|----------|
| `01_batch_rename.py` | 批量重命名 | 函数/变量/全局变量批量映射 |
| `02_string_decrypt.py` | 字符串解密 | XOR/减法/查表解密，静态+动态 |
| `03_pattern_finder.py` | 模式搜索 | bin_search 高效搜索，预定义模式库 |
| `04_xref_analyzer.py` | 交叉引用分析 | 调用者/被调用者/数据引用，调用树 |
| `05_function_tracer.py` | 函数追踪 | 向上/向下追踪，路径查找 |
| `06_crypto_finder.py` | 加密识别 | 数据段常量搜索，结构模式匹配 |
| `07_struct_builder.py` | 结构体构建 | this-指针偏移收集，类型推断 |
| `08_constant_analyzer.py` | 常量分析 | 加密常量扫描，置信度评分 |
| `09_deobfuscate_cff.py` | CFF反混淆 | 状态机识别，控制流重建 |
| `10_protocol_parser.py` | 协议解析 | 数据流追踪，字段识别，结构生成 |

---

## 详细参考文档

### 核心工作流
- **完整工作流程** → `references/workflows.md`

### 专项分析
- **加密算法** → `references/crypto-patterns.md`（含完整常量值：AES S-box, MD5 IV, SHA K, TEA delta, ChaCha20, SM4 等）
- **混淆模式** → `references/obfuscation-patterns.md`（CFF, OLLVM, VMProtect, VM-based）
- **协议分析** → `references/protocol-analysis.md`（TLV, 序列化格式, 具体示例）
- **代码还原** → `references/code-recovery.md`（C#, Go, Rust, Swift）
- **C++重建** → `references/cpp-reconstruction.md`（VTable, RTTI, EH, STL, 对象布局）
- **C#/IL2CPP重建** → `references/csharp-il2cpp-reconstruction.md`（.NET元数据, IL2CPP架构, Unity特有模式, 泛型还原, 完整C#代码生成）
- **反逆向** → `references/anti-re.md`（反调试, 反VM, 反转储, 加壳, TLS, SEH/VEH）
- **分析模式** → `references/analysis-patterns.md`（状态机, 插件, IPC, Hook, 漏洞模式）
- **调试器** → `references/debugger-guide.md`
- **工具参考** → `references/tool-reference.md`

### 提示词模板
- **通用分析** → `assets/prompts/01-general-analysis.txt`
- **加密分析** → `assets/prompts/02-crypto-analysis.txt`
- **协议逆向** → `assets/prompts/03-protocol-reverse.txt`
- **代码还原** → `assets/prompts/04-code-recovery.txt`
- **恶意软件** → `assets/prompts/05-malware-analysis.txt`
- **反逆向绕过** → `assets/prompts/06-anti-re-bypass.txt`
- **C++重建** → `assets/prompts/07-cpp-reconstruction.txt`
- **增量分析** → `assets/prompts/08-incremental-analysis.txt`
- **C#/IL2CPP重建** → `assets/prompts/09-csharp-il2cpp-reconstruction.txt`

### 报告模板
- **快速** → `assets/templates/report-quick.md`
- **详细** → `assets/templates/report-detailed.md`
- **加密** → `assets/templates/report-crypto.md`
