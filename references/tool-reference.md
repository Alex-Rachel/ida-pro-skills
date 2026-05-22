# ida-pro-mcp 工具完整参考

本文档提供 ida-pro-mcp 所有工具的详细说明，包括参数、返回值和使用示例。

## 目录

- [信息查询工具](#信息查询工具)
- [函数分析工具](#函数分析工具)
- [代码修改工具](#代码修改工具)
- [结构体与栈帧工具](#结构体与栈帧工具)
- [数据读取工具（底层）](#数据读取工具底层)
- [类型推断工具](#类型推断工具)
- [搜索工具](#搜索工具)
- [内存读取工具](#内存读取工具)
- [调试器工具](#调试器工具)
- [高级分析工具](#高级分析工具)

---

## 信息查询工具

### get_metadata

**功能**：获取 IDB 元数据

**参数**：无

**返回值**：
```json
{
  "path": "I:\\example.exe",
  "arch": "x86",
  "base": "0x400000",
  "size": 65536,
  "hash": "md5: sha256:"
}
```

**使用示例**：
```python
metadata = get_metadata()
print(f"文件路径: {metadata['path']}")
print(f"架构: {metadata['arch']}")
print(f"基址: {metadata['base']}")
```

---

### get_current_address

**功能**：获取当前光标地址

**参数**：无

**返回值**：
```json
{
  "address": "0x401000"
}
```

**使用示例**：
```python
current = get_current_address()
print(f"当前地址: {current['address']}")
```

---

### get_current_function

**功能**：获取当前光标所在的函数

**参数**：无

**返回值**：
```json
{
  "address": "0x401000",
  "name": "main",
  "start": "0x401000",
  "end": "0x401200"
}
```

**使用示例**：
```python
func = get_current_function()
print(f"函数名: {func['name']}")
print(f"起始地址: {func['start']}")
print(f"结束地址: {func['end']}")
```

---

### list_functions

**功能**：列出函数（分页）

**参数**：
- `offset` (int): 起始偏移（从 0 开始）
- `count` (int): 函数数量（默认 100，0 表示剩余所有）

**返回值**：
```json
{
  "functions": [
    {
      "address": "0x401000",
      "name": "main",
      "start": "0x401000",
      "end": "0x401200"
    }
  ],
  "total": 100
}
```

**使用示例**：
```python
# 列出前 100 个函数
funcs = list_functions(0, 100)
for func in funcs['functions']:
    print(f"{func['address']}: {func['name']}")

# 列出所有函数
all_funcs = list_functions(0, 0)
```

---

### list_globals

**功能**：列出全局变量（分页）

**参数**：
- `offset` (int): 起始偏移（从 0 开始）
- `count` (int): 变量数量（默认 100，0 表示剩余所有）

**返回值**：
```json
{
  "globals": [
    {
      "address": "0x403000",
      "name": "g_variable",
      "type": "int"
    }
  ],
  "total": 50
}
```

**使用示例**：
```python
# 列出全局变量
globals = list_globals(0, 100)
for var in globals['globals']:
    print(f"{var['address']}: {var['name']} ({var['type']})")
```

---

### list_globals_filter

**功能**：过滤列出全局变量（分页）

**参数**：
- `offset` (int): 起始偏移（从 0 开始）
- `count` (int): 变量数量（默认 100，0 表示剩余所有）
- `filter` (string): 过滤字符串（大小写不敏感，支持正则）

**返回值**：同 `list_globals`

**使用示例**：
```python
# 搜索包含 "key" 的全局变量
filtered_vars = list_globals_filter(0, 100, "key")
for var in filtered_vars['globals']:
    print(f"{var['name']}")
```

---

### list_strings

**功能**：列出字符串（分页）

**参数**：
- `offset` (int): 起始偏移（从 0 开始）
- `count` (int): 字符串数量（默认 100，0 表示剩余所有）

**返回值**：
```json
{
  "strings": [
    {
      "address": "0x404000",
      "value": "Hello World",
      "type": "str"
    }
  ],
  "total": 200
}
```

**使用示例**：
```python
# 列出字符串
strings = list_strings(0, 100)
for s in strings['strings']:
    print(f"{s['address']}: {s['value']}")
```

---

### list_strings_filter

**功能**：过滤列出字符串（分页）

**参数**：
- `offset` (int): 起始偏移（从 0 开始）
- `count` (int): 字符串数量（默认 100，0 表示剩余所有）
- `filter` (string): 过滤字符串（大小写不敏感，支持正则）

**返回值**：同 `list_strings`

**使用示例**：
```python
# 搜索包含 "http" 的字符串
filtered_strings = list_strings_filter(0, 100, "http")
for s in filtered_strings['strings']:
    print(f"{s['value']}")
```

---

### list_imports

**功能**：列出导入的符号（分页）

**参数**：
- `offset` (int): 起始偏移（从 0 开始）
- `count` (int): 导入数量（默认 100，0 表示剩余所有）

**返回值**：
```json
{
  "imports": [
    {
      "address": "0x405000",
      "name": "CreateFileA",
      "module": "kernel32.dll"
    }
  ],
  "total": 150
}
```

**使用示例**：
```python
# 列出导入
imports = list_imports(0, 100)
for imp in imports['imports']:
    print(f"{imp['module']}: {imp['name']}")
```

---

### get_entry_points

**功能**：获取所有入口点

**参数**：无

**返回值**：
```json
{
  "entry_points": [
    {
      "address": "0x401000",
      "name": "start",
      "type": "main"
    }
  ]
}
```

**使用示例**：
```python
# 获取入口点
entries = get_entry_points()
for entry in entries['entry_points']:
    print(f"{entry['name']}: {entry['address']}")
```

---

## 函数分析工具

### get_function_by_name

**功能**：按名称获取函数信息

**参数**：
- `name` (string): 函数名称

**返回值**：
```json
{
  "address": "0x401000",
  "name": "main",
  "start": "0x401000",
  "end": "0x401200"
}
```

**使用示例**：
```python
# 按名称查找函数
func = get_function_by_name("main")
if func:
    print(f"函数地址: {func['address']}")
    print(f"范围: {func['start']} - {func['end']}")
    # 继续反编译
    code = decompile_function(func['address'])
```

**注意事项**：
- 如果函数名不存在，返回 null
- 名称必须完全匹配（区分大小写）
- 常用于批量操作时先获取函数地址

---

### get_function_by_address

**功能**：按地址获取函数信息

**参数**：
- `address` (string): 函数地址

**返回值**：
```json
{
  "address": "0x401000",
  "name": "main",
  "start": "0x401000",
  "end": "0x401200"
}
```

**使用示例**：
```python
# 按地址查找函数
func = get_function_by_address("0x401123")
if func:
    print(f"函数名: {func['name']}")
    print(f"函数起始: {func['start']}")
```

**注意事项**：
- 地址可以是函数内部的任意地址，IDA 会自动定位到所属函数
- 如果地址不在任何函数内，返回 null
- 常用于从交叉引用地址获取函数信息

---

### decompile_function

**功能**：反编译函数

**参数**：
- `address` (string): 函数地址

**返回值**：
```json
{
  "address": "0x401000",
  "name": "main",
  "code": "int __cdecl main(int argc, const char **argv) {\n  // 反编译代码\n}"
}
```

**使用示例**：
```python
# 反编译函数
result = decompile_function("0x401000")
print(result['code'])
```

---

### disassemble_function

**功能**：反汇编函数

**参数**：
- `start_address` (string): 函数起始地址

**返回值**：
```json
{
  "address": "0x401000",
  "name": "main",
  "instructions": [
    {
      "address": "0x401000",
      "mnemonic": "push",
      "operands": "ebp"
    }
  ]
}
```

**使用示例**：
```python
# 反汇编函数
result = disassemble_function("0x401000")
for insn in result['instructions']:
    print(f"{insn['address']}: {insn['mnemonic']} {insn['operands']}")
```

---

### get_callees

**功能**：获取函数调用的子函数

**参数**：
- `function_address` (string): 函数地址

**返回值**：
```json
{
  "callees": [
    {
      "address": "0x401100",
      "name": "sub_func"
    }
  ]
}
```

**使用示例**：
```python
# 获取被调用函数
callees = get_callees("0x401000")
for callee in callees['callees']:
    print(f"调用: {callee['name']}")
```

---

### get_callers

**功能**：获取调用当前函数的父函数

**参数**：
- `function_address` (string): 函数地址

**返回值**：
```json
{
  "callers": [
    {
      "address": "0x401000",
      "name": "main"
    }
  ]
}
```

**使用示例**：
```python
# 获取调用者
callers = get_callers("0x401100")
for caller in callers['callers']:
    print(f"被调用: {caller['name']}")
```

---

### get_xrefs_to

**功能**：获取引用目标地址的所有位置

**参数**：
- `address` (string): 目标地址

**返回值**：
```json
{
  "xrefs": [
    {
      "address": "0x401000",
      "type": "call"
    }
  ]
}
```

**使用示例**：
```python
# 获取交叉引用
xrefs = get_xrefs_to("0x403000")
for xref in xrefs['xrefs']:
    print(f"引用位置: {xref['address']} ({xref['type']})")
```

---

## 代码修改工具

### rename_function

**功能**：重命名函数

**参数**：
- `function_address` (string): 函数地址
- `new_name` (string): 新名称（空字符串表示恢复默认名称）

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 重命名函数
rename_function("0x401000", "my_function")
```

---

### rename_local_variable

**功能**：重命名局部变量

**参数**：
- `function_address` (string): 函数地址
- `old_name` (string): 旧名称
- `new_name` (string): 新名称（空字符串表示恢复默认名称）

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 重命名局部变量
rename_local_variable("0x401000", "var_1", "my_variable")
```

---

### rename_global_variable

**功能**：重命名全局变量

**参数**：
- `old_name` (string): 旧名称
- `new_name` (string): 新名称（空字符串表示恢复默认名称）

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 重命名全局变量
rename_global_variable("g_var", "my_global_var")
```

---

### set_comment

**功能**：设置注释

**参数**：
- `address` (string): 地址
- `comment` (string): 注释文本

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 设置注释
set_comment("0x401000", "这是主函数")
```

---

### set_function_prototype

**功能**：设置函数原型

**参数**：
- `function_address` (string): 函数地址
- `prototype` (string): 函数原型

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 设置函数原型
set_function_prototype("0x401000", "int __cdecl my_function(int param)")
```

---

### set_local_variable_type

**功能**：设置局部变量类型

**参数**：
- `function_address` (string): 函数地址
- `variable_name` (string): 变量名称
- `new_type` (string): 新类型

**返回值**：
```json
{
  "success": true
}
```

**`使用示例**：
```python
# 设置局部变量类型
set_local_variable_type("0x401000", "var_1", "int *")
```

---

### set_global_variable_type

**功能**：设置全局变量类型

**参数**：
- `variable_name` (string): 变量名称
- `new_type` (string): 新类型

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 设置全局变量类型
set_global_variable_type("g_var", "int *")
```

---

### declare_c_type

**功能**：声明 C 类型

**参数**：
- `c_declaration` (string): C 类型声明

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 声明结构体
declare_c_type("struct MyStruct { int field1; char field2; };")
```

---

### get_xrefs_to_field

**功能**：获取结构体字段的交叉引用

**参数**：
- `struct_name` (string): 结构体名称
- `field_name` (string): 字段名称

**返回值**：
```json
{
  "xrefs": [
    {
      "address": "0x401000",
      "type": "read",
      "function": "main"
    }
  ]
}
```

**使用示例**：
```python
# 查找所有访问 MyStruct.field1 的位置
xrefs = get_xrefs_to_field("MyStruct", "field1")
for xref in xrefs['xrefs']:
    print(f"访问位置: {xref['address']} ({xref['type']}) 在 {xref['function']}")
```

**注意事项**：
- 需要先定义结构体类型
- 字段名必须与结构体定义中的名称完全匹配
- 常用于理解结构体字段的使用模式，辅助协议字段语义推断

---

### get_struct_at_address

**功能**：获取指定地址处的结构体字段值

**参数**：
- `address` (string): 要分析结构体的地址
- `struct_name` (string): 结构体名称

**返回值**：
```json
{
  "address": "0x403000",
  "struct_name": "MyStruct",
  "fields": [
    {
      "offset": 0,
      "name": "field1",
      "type": "int",
      "value": 42
    },
    {
      "offset": 4,
      "name": "field2",
      "type": "char[16]",
      "value": "Hello World"
    }
  ]
}
```

**使用示例**：
```python
# 读取地址处的结构体数据
struct_data = get_struct_at_address("0x403000", "PacketHeader")
for field in struct_data['fields']:
    print(f"  +{field['offset']}: {field['name']} = {field['value']} ({field['type']})")
```

**注意事项**：
- 需要先使用 `declare_c_type` 定义结构体
- 地址必须是数据段中的有效地址
- 常用于读取全局配置结构体或协议头部

---

### get_struct_info_simple

**功能**：获取结构体的基本信息（简化版）

**参数**：
- `name` (string): 结构体名称

**返回值**：
```json
{
  "name": "MyStruct",
  "size": 8,
  "field_count": 2
}
```

**使用示例**：
```python
# 快速查看结构体基本信息
info = get_struct_info_simple("PacketHeader")
print(f"结构体: {info['name']}, 大小: {info['size']} 字节, 字段数: {info['field_count']}")
```

**注意事项**：
- 比 `analyze_struct_detailed` 更轻量，只返回名称、大小和字段数
- 适合快速浏览大量结构体时使用

---

### search_structures

**功能**：按名称模式搜索结构体

**参数**：
- `filter` (string): 过滤模式（大小写不敏感）

**返回值**：
```json
{
  "structures": [
    {
      "name": "PacketHeader",
      "size": 16
    },
    {
      "name": "PacketFooter",
      "size": 4
    }
  ]
}
```

**使用示例**：
```python
# 搜索包含 "packet" 的结构体
results = search_structures("packet")
for struct in results['structures']:
    print(f"  {struct['name']} ({struct['size']} 字节)")

# 搜索包含 "sock" 的结构体
results = search_structures("sock")
for struct in results['structures']:
    print(f"  {struct['name']} ({struct['size']} 字节)")
```

**注意事项**：
- 支持部分匹配（包含关系）
- 大小写不敏感
- 常用于快速定位协议相关的结构体定义

---

### list_local_types

**功能**：列出数据库中所有 Local types（本地类型）

**参数**：无

**返回值**：
```json
{
  "types": [
    {
      "name": "MyStruct",
      "size": 8,
      "kind": "struct"
    },
    {
      "name": "MyEnum",
      "size": 4,
      "kind": "enum"
    },
    {
      "name": "callback_t",
      "size": 4,
      "kind": "typedef"
    }
  ]
}
```

**使用示例**：
```python
# 列出所有本地类型
types = list_local_types()
for t in types['types']:
    print(f"  {t['name']} ({t['kind']}, {t['size']} 字节)")

# 按类型过滤
structs = [t for t in types['types'] if t['kind'] == 'struct']
enums = [t for t in types['types'] if t['kind'] == 'enum']
```

**注意事项**：
- Local types 包括结构体、枚举、联合体、typedef 等
- 比 `get_defined_structures` 更全面，包含所有类型
- 常用于了解 IDB 中已定义的所有类型

---

### get_stack_frame_variables

**功能**：获取函数的栈帧变量

**参数**：
- `function_address` (string): 函数地址

**返回值**：
```json
{
  "variables": [
    {
      "name": "var_1",
      "offset": -4,
      "type": "int",
      "size": 4
    },
    {
      "name": "var_2",
      "offset": -8,
      "type": "char *",
      "size": 4
    }
  ]
}
```

**使用示例**：
```python
# 获取栈帧变量
vars = get_stack_frame_variables("0x401000")
for var in vars['variables']:
    print(f"  {var['name']} (offset={var['offset']}, type={var['type']}, size={var['size']})")
```

**注意事项**：
- 返回反汇编视图中的栈帧变量（与反编译局部变量不同）
- offset 为负值表示局部变量，正值表示参数
- 常用于理解函数的栈布局

---

### create_stack_frame_variable

**功能**：在函数栈帧中创建新的栈变量

**参数**：
- `function_address` (string): 函数地址
- `offset` (string): 栈偏移（如 "-4", "8"）
- `variable_name` (string): 变量名称
- `type_name` (string): 类型名称

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 在栈帧偏移 -4 处创建变量
create_stack_frame_variable("0x401000", "-4", "packet_len", "uint16_t")

# 在栈帧偏移 -8 处创建指针变量
create_stack_frame_variable("0x401000", "-8", "buffer_ptr", "char *")

# 在栈帧偏移 8 处创建参数变量（正值表示参数）
create_stack_frame_variable("0x401000", "8", "socket_fd", "int")
```

**注意事项**：
- offset 为负值表示局部变量（ebp 之下），正值表示参数（ebp 之上）
- 类型名称必须是 IDA 已知的类型
- 常用于手动标注未识别的栈变量

---

### delete_stack_frame_variable

**功能**：删除函数栈帧中的栈变量

**参数**：
- `function_address` (string): 函数地址
- `variable_name` (string): 变量名称

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 删除栈变量
delete_stack_frame_variable("0x401000", "var_1")
```

**注意事项**：
- 删除后该偏移处恢复为默认的 var_N 命名
- 不会删除实际数据，仅移除类型和命名信息

---

### rename_stack_frame_variable

**功能**：重命名函数栈帧中的栈变量

**参数**：
- `function_address` (string): 函数地址
- `old_name` (string): 旧名称
- `new_name` (string): 新名称（空字符串恢复默认名称）

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 重命名栈变量
rename_stack_frame_variable("0x401000", "var_4", "packet_header")

# 恢复默认名称
rename_stack_frame_variable("0x401000", "packet_header", "")
```

**注意事项**：
- 操作的是反汇编视图中的栈帧变量
- 与 `rename_local_variable` 不同，后者操作反编译视图中的局部变量
- 常用于标注反汇编中的关键栈偏移

---

### set_stack_frame_variable_type

**功能**：设置函数栈帧变量的类型

**参数**：
- `function_address` (string): 函数地址
- `variable_name` (string): 变量名称
- `type_name` (string): 类型名称

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 设置栈变量类型
set_stack_frame_variable_type("0x401000", "var_4", "PacketHeader *")

# 设置为结构体指针
set_stack_frame_variable_type("0x401000", "var_8", "SOCKET")
```

**注意事项**：
- 类型名称必须是 IDA 已知的类型
- 设置类型后 IDA 会自动调整反汇编显示
- 与 `set_local_variable_type` 不同，后者操作反编译视图

---

### patch_address_assembles

**功能**：在指定地址处修补汇编指令

**参数**：
- `address` (string): 起始地址
- `instructions` (string): 汇编指令，多条指令用分号 `;` 分隔

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# NOP 掉一条指令（用 nop 替换）
patch_address_assembles("0x401000", "nop")

# 修补跳转指令
patch_address_assembles("0x401050", "jmp 0x401100")

# 修补多条指令
patch_address_assembles("0x401000", "mov eax, 1; ret")

# 修补条件跳转（将 je 改为 jmp）
patch_address_assembles("0x401060", "jmp 0x401080")
```

**注意事项**：
- 修补会修改 IDB 中的数据，但不影响原始二进制文件
- 指令长度必须匹配或小于原始指令（多余空间自动填充 nop）
- 多条指令用分号分隔
- 常用于绕过检查逻辑或修复反汇编错误

---

## 数据读取工具（底层）

> 注意：优先使用 `get_global_variable_value_by_name` 和 `get_global_variable_value_at_address`。
> 以下工具仅在上述高级工具失败时使用。

### data_read_byte

**功能**：读取指定地址处的 1 字节值

**参数**：
- `address` (string): 读取地址

**返回值**：
```json
{
  "address": "0x403000",
  "value": 72,
  "hex": "0x48"
}
```

**使用示例**：
```python
# 读取 1 字节
byte_val = data_read_byte("0x403000")
print(f"值: {byte_val['value']} (0x{byte_val['value']:02X})")

# 常用于读取标志位或枚举值
flags = data_read_byte("0x403000")
if flags['value'] & 0x01:
    print("标志位 0 已设置")
```

---

### data_read_word

**功能**：读取指定地址处的 2 字节值（WORD）

**参数**：
- `address` (string): 读取地址

**返回值**：
```json
{
  "address": "0x403000",
  "value": 1234,
  "hex": "0x04D2"
}
```

**使用示例**：
```python
# 读取 2 字节（端口号、长度字段等）
port = data_read_word("0x403000")
print(f"端口: {port['value']}")

# 读取协议长度字段
payload_len = data_read_word("0x403007")
```

---

### data_read_dword

**功能**：读取指定地址处的 4 字节值（DWORD）

**参数**：
- `address` (string): 读取地址

**返回值**：
```json
{
  "address": "0x403000",
  "value": 305419896,
  "hex": "0x12345678"
}
```

**使用示例**：
```python
# 读取 4 字节（IP 地址、魔数、消息 ID 等）
magic = data_read_dword("0x403000")
print(f"魔数: 0x{magic['value']:08X}")

# 读取函数指针表
handler = data_read_dword("0x405000")
print(f"处理函数地址: 0x{handler['value']:08X}")
```

---

### data_read_qword

**功能**：读取指定地址处的 8 字节值（QWORD）

**参数**：
- `address` (string): 读取地址

**返回值**：
```json
{
  "address": "0x403000",
  "value": 1311768467463790320,
  "hex": "0x1234567890ABCDEF"
}
```

**使用示例**：
```python
# 读取 8 字节（64 位地址、时间戳、大整数等）
timestamp = data_read_qword("0x403000")
print(f"时间戳: {timestamp['value']}")

# 读取 64 位指针
ptr = data_read_qword("0x403000")
print(f"指针: 0x{ptr['value']:016X}")
```

---

### data_read_string

**功能**：读取指定地址处的字符串

**参数**：
- `address` (string): 读取地址

**返回值**：
```json
{
  "address": "0x403000",
  "value": "Hello World",
  "length": 11
}
```

**使用示例**：
```python
# 读取字符串
s = data_read_string("0x403000")
print(f"字符串: {s['value']} (长度: {s['length']})")

# 读取 URL 或错误消息
url = data_read_string("0x404000")
print(f"URL: {url['value']}")
```

**注意事项**：
- 自动检测字符串编码（ASCII/UTF-8/UTF-16）
- 读取到 null 终止符为止
- 常用于读取硬编码的字符串常量

---

## 类型推断工具

### infer_types

**功能**：推断地址处的类型

**参数**：
- `addrs` (list): 地址列表

**返回值**：
```json
{
  "results": [
    {
      "address": "0x401000",
      "type": "int",
      "confidence": 0.9
    }
  ]
}
```

**使用示例**：
```python
# 推断类型
results = infer_types(["0x401000", "0x401100"])
for result in results['results']:
    print(f"{result['address']}: {result['type']} (置信度: {result['confidence']})")
```

---

### get_defined_structures

**功能**：获取所有定义的结构体

**参数**：无

**返回值**：
```json
{
  "structures": [
    {
      "name": "MyStruct",
      "size": 8
    }
  ]
}
```

**使用示例**：
```python
# 获取结构体
structs = get_defined_structures()
for struct in structs['structures']:
    print(f"{struct['name']} (大小: {struct['size']})")
```

---

### analyze_struct_detailed

**功能**：详细分析结构体

**参数**：
- `name` (string): 结构体名称

**返回值**：
```json
{
  "name": "MyStruct",
  "size": 8,
  "fields": [
    {
      "offset": 0,
      "name": "field1",
      "type": "int",
      "size": 4
    },
    {
      "offset": 4,
      "name": "field2",
      "type": "char",
      "size": 1
    }
  ]
}
```

**使用示例**：
```python
# 分析结构体
struct = analyze_struct_detailed("MyStruct")
print(f"结构体: {struct['name']}")
for field in struct['fields']:
    print(f"  {field['offset']}: {field['name']} ({field['type']})")
```

---

## 搜索工具

### find_regex

**功能**：使用正则表达式搜索字符串

**参数**：
- `filter` (string): 正则表达式
- `offset` (int): 起始偏移（从 0 开始）
- `count` (int): 结果数量（默认 100）

**返回值**：
```json
{
  "strings": [
    {
      "address": "0x404000",
      "value": "Hello World"
    }
  ],
  "cursor": {
    "next": 100
  }
}
```

**使用示例**：
```python
# 搜索字符串
results = find_regex("http.*", 0, 100)
for s in results['strings']:
    print(f"{s['address']}: {s['value']}")
```

---

### find_bytes

**功能**：搜索字节模式

**参数**：
- `patterns` (list): 字节模式列表
- `limit` (int): 结果限制（默认 1000，最大 10000）
- `offset` (int): 起始偏移（从 0 开始）

**返回值**：
```json
{
  "results": [
    {
      "address": "0x401000",
      "pattern": "48 8B ?? ??"
    }
  ]
}
```

**使用示例**：
```python
# 搜索字节模式
results = find_bytes(["48 8B ?? ??", "90 90 90"], 1000, 0)
for result in results['results']:
    print(f"找到: {result['address']} ({result['pattern']})")
```

---

### find_insns

**功能**：搜索指令序列

**参数**：
- `sequences` (list): 指令序列列表
- `limit` (int): 结果限制（（默认 1000，最大 10000）
- `offset` (int): 起始偏移（从 0 开始）

**返回值**：
```json
{
  "results": [
    {
      "address": "0x401000",
      "sequence": ["push ebp", "mov ebp, esp"]
    }
  ]
}
```

**使用示例**：
```python
# 搜索指令序列
results = find_insns([["push ebp", "mov ebp, esp"]], 1000, 0)
for result in results['results']:
    print(f"找到: {result['address']}")
```

---

## 内存读取工具

### get_global_variable_value_by_name

**功能**：按名称读取全局变量值

**参数**：
- `variable_name` (string): 变量名称

**返回值**：
```json
{
  "name": "g_var",
  "value": 42,
  "type": "int"
}
```

**使用示例**：
```python
# 读取全局变量
value = get_global_variable_value_by_name("g_var")
print(f"{value['name']} = {value['value']}")
```

---

### get_global_variable_value_at_address

**功能**：按地址读取全局变量值

**参数**：
- `address` (string): 变量地址

**返回值**：
```json
{
  "address": "0x403000",
  "value": 42,
  "type": "int"
}
```

**使用示例**：
```python
# 读取全局变量
value = get_global_variable_value_at_address("0x403000")
print(f"0x403000 = {value['value']}")
```

---

### read_memory_bytes

**功能**：读取内存字节

**参数**：
- `memory_address` (string): 内存地址
- `size` (int): 读取大小

**返回值**：
```json
{
  "address": "0x403000",
  "data": "48 65 6C 6C 6F",
  "size": 5
}
```

**使用示例**：
```python
# 读取内存
data = read_memory_bytes("0x403000", 16)
print(f"数据: {data['data']}")
```

---

### convert_number

**功能**：转换数字格式

**参数**：
- `text` (string): 数字文本
- `size` (int): 变量大小（字节）

**返回值**：
```json
{
  "decimal": 42,
  "hex": "0x2A",
  "bytes": "2A",
  "ascii": "*",
  "binary": "101010"
}
```

**使用示例**：
```python
# 转换数字
result = convert_number("0x2A", 4)
print(f"十进制: {result['decimal']}")
print(f"十六进制: {result['hex']}")
print(f"字节: {result['bytes']}")
```

---

## 调试器工具

> 注意：调试器工具需要启用 `?ext=dbg` 扩展

### dbg_start

**功能**：启动调试器

**参数**：无

**返回值**：
```json
{
  "success": true,
  "pid": 1234
}
```

**使用示例**：
```python
# 启动调试器
result = dbg_start()
print(f"进程 ID: {result['pid']}")
```

---

### dbg_exit

**功能**：退出调试器

**参数**：无

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 退出调试器
dbg_exit()
```

---

### dbg_continue

**功能**：继续执行

**参数**：无

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 继续执行
dbg_continue()
```

---

### dbg_run_to

**功能**：运行到指定地址

**参数**：
- `addr` (string): 目标地址

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 运行到地址
dbg_run_to("0x401000")
```

---

### dbg_step_into

**功能**：单步进入

**参数**：无

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 单步进入
dbg_step_into()
```

---

### dbg_step_over

**功能**：单步跳过

**参数**：无

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 单步跳过
dbg_step_over()
```

---

### dbg_bps

**功能**：列出所有断点

**参数**：无

**返回值**：
```json
{
  "breakpoints": [
    {
      "address": "0x401000",
      "enabled": true
    }
  ]
}
```

**使用示例**：
```python
# 列出断点
bps = dbg_bps()
for bp in bps['breakpoints']:
    print(f"断点: {bp['address']} (启用: {bp['enabled']})")
```

---

### dbg_add_bp

**功能**：添加断点

**参数**：
- `addrs` (list): 地址列表

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 添加断点
dbg_add_bp(["0x401000", "0x401100"])
```

---

### dbg_delete_bp

**功能**：删除断点

**参数**：
- `addrs` (list): 地址列表

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 删除断点
dbg_delete_bp(["0x401000", "0x401100"])
```

---

### dbg_toggle_bp

**功能**：切换断点（启用/禁用）

**参数**：
- `items` (list): 断点项列表

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 切换断点
dbg_toggle_bp([{"address": "0x401000", "enabled": False}])
```

---

### dbg_regs

**功能**：获取当前线程的寄存器

**参数**：无

**返回值**：
```json
{
  "eax": "0x401000",
  "ebx": "0x0",
  "ecx": "0x1",
  "edx": "0x2"
}
```

**使用示例**：
```python
# 获取寄存器
regs = dbg_regs()
for reg, value in regs.items():
    print(f"{reg}: {value}")
```

---

### dbg_regs_all

**功能**：获取所有线程的寄存器

**参数**：无

**返回值**：
```json
{
  "1234": {
    "eax": "0x401000",
    "ebx": "0x0"
  }
}
```

**使用示例**：
```python
# 获取所有线程的寄存器
all_regs = dbg_regs_all()
for tid, regs in all_regs.items():
    print(f"线程 {tid}:")
    for reg, value in regs.items():
        print(f"  {reg}: {value}")
```

---

### dbg_regs_named

**功能**：获取指定寄存器的值

**参数**：
- `names` (list): 寄存器名称列表

**返回值**：
```json
{
  "eax": "0x401000",
  "ebx": "0x0"
}
```

**使用示例**：
```python
# 获取指定寄存器
regs = dbg_regs_named(["eax", "ebx"])
for reg, value in regs.items():
    print(f"{reg}: {value}")
```

---

### dbg_stacktrace

**功能**：获取调用栈

**参数**：无

**返回值**：
```json
{
  "frames": [
    {
      "frame": 0,
      "address": "0x401000",
      "function": "main",
      "module": "example.exe"
    }
  ]
}
```

**使用示例**：
```python
# 获取调用栈
stacktrace = dbg_stacktrace()
for frame in stacktrace['frames']:
    print(f"{frame['frame']}: {frame['function']} @ {frame['address']}")
```

---

### dbg_read

**功能**：读取内存

**参数**：
- `regions` (list): 内存区域列表

**返回值**：
```json
{
  "regions": [
    {
      "address": "0x403000",
      "data": "48 65 6C 6C 6F",
      "size": 5
    }
  ]
}
```

**使用示例**：
```python
# 读取内存
regions = dbg_read([{"address": "0x403000", "size": 16}])
for region in regions['regions']:
    print(f"{region['address']}: {region['data']}")
```

---

### dbg_write

**功能**：写入内存

**参数**：
- `regions` (list): 内存区域列表

**返回值**：
```json
{
  "success": true
}
```

**使用示例**：
```python
# 写入内存
dbg_write([{"address": "0x403000", "data": "48 65 6C 6C 6F"}])
```

---

## 高级分析工具

### analyze_funcs

**功能**：综合分析函数

**参数**：
- `addrs` (list): 函数地址列表

**返回值**：
```json
{
  "functions": [
    {
      "address": "0x401000",
      "name": "main",
      "decompilation": "int main() { ... }",
      "assembly": ["push ebp", "mov ebp, esp"],
      "xrefs": ["0x401050"],
      "callees": ["0x401100"],
      "callers": [],
      "strings": ["Hello World"],
      "constants": [42],
      "basic_blocks": ["0x401000", "0x401050"]
    }
  ]
}
```

**使用示例**：
```python
# 综合分析函数
results = analyze_funcs(["0x401000"])
for func in results['functions']:
    print(f"函数: {func['name']}")
    print(f"反编译: {func['decompilation']}")
```

---

### basic_blocks

**功能**：获取基本块

**参数**：
- `addrs` (list): 函数地址列表

**返回值**：
```json
{
  "basic_blocks": [
    {
      "address": "0x401000",
      "size": 16,
      "successors": ["0x401050"],
      "predecessors": []
    }
  ]
}
```

**使用示例**：
```python
# 获取基本块
blocks = basic_blocks(["0x401000"])
for block in blocks['basic_blocks']:
    print(f"基本块: {block['address']} (大小: {block['size']})")
```

---

### callgraph

**功能**：构建调用图

**参数**：
- `roots` (list): 根函数地址列表
- `max_depth` (int): 最大深度

**返回值**：
```json
{
  "callgraph": {
    "0x401000": {
      "name": "main",
      "callees": {
        "0x401100": {
          "name": "sub_func",
          "callees": {}
        }
      }
    }
  }
}
```

**使用示例**：
```python
# 构建调用图
graph = callgraph(["0x401000"], 2)
print(graph['callgraph'])
```

---

## 使用最佳实践

### 批量操作

**批量重命名**：
```python
# 批量重命名函数
renames = {
    "func_1": "decrypt_string",
    "func_2": "encrypt_data"
}
for old_name, new_name in renames.items():
    # 先获取函数地址
    func = get_function_by_name(old_name)
    if func:
        rename_function(func['address'], new_name)
```

**批量设置注释**：
```python
# 批量设置注释
comments = {
    "0x401000": "主函数",
    "0x401100": "解密函数"
}
for addr, comment in comments.items():
    set_comment(addr, comment)
```

### 错误处理

**检查函数是否存在**：
```python
func = get_function_by_name("my_function")
if not func:
    print("函数不存在")
else:
    # 继续处理
    decompile = decompile_function(func['address'])
```

**检查返回值**：
```python
result = rename_function("0x401000", "new_name")
if not result.get('success'):
    print("重命名失败")
```

### 性能优化

**分页处理大量数据**：
```python
# 分页处理函数
offset = 0
count = 100
while True:
    funcs = list_functions(offset, count)
    if not funcs['functions']:
        break
    
    for func in funcs['functions']:
        # 处理函数
        print(func['name'])
    
    offset += count
```

**使用过滤减少数据量**：
```python
# 使用过滤只获取需要的字符串
strings = list_strings_filter(0, 100, "error")
```

---

## 相关资源

- [加密算法模式识别](crypto-patterns.md)
- [混淆模式识别](obfuscation-patterns.md)
- [协议分析方法](protocol-analysis.md)
- [代码还原指南](code-recovery.md)
- [调试器使用指南](debugger-guide.md)
