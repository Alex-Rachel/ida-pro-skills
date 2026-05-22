# C++ 二进制重建指南

从编译后的 C++ 二进制中重建类层次、虚函数表、RTTI、异常处理和对象布局。

## 目录

- [VTable 分析](#vtable-分析)
- [RTTI 重建](#rtti-重建)
- [C++ 异常处理](#c-异常处理)
- [对象布局重建](#对象布局重建)
- [STL 容器识别](#stl-容器识别)
- [C++ Lambda 识别](#c-lambda-识别)

---

## VTable 分析

### VTable 布局

**MSVC (32位)**:
```
vtable:
  [+0]  BaseClass_1::virt_func_1
  [+4]  BaseClass_1::virt_func_2
  [+8]  BaseClass_2::virt_func_1    (多重继承的第二个基类)
  ...
  [-4]  RTTI Complete Object Locator  (如果 RTTI 启用)
```

**MSVC (64位)**:
```
vtable:
  [+0]  BaseClass_1::virt_func_1
  [+8]  BaseClass_1::virt_func_2
  [+16] BaseClass_2::virt_func_1
  ...
  [-8]  RTTI Complete Object Locator
```

**GCC/Clang (Itanium ABI)**:
```
vtable:
  [-16] offset_to_top         (this 指针调整量)
  [-8]  typeinfo pointer      (指向 __class_type_info)
  [+0]  virt_func_1
  [+8]  virt_func_2
  ...
```

### VTable 识别步骤

1. **定位候选 vtable**: 在 `.rdata`/`.data` 段中搜索连续的函数指针数组
   - `list_globals_filter(0, 100, "vftable")` -- IDA 可能已识别
   - 或搜索特征: 连续 N 个指向代码段的指针

2. **验证 vtable**: 检查引用模式
   - `get_xrefs_to(vtable_addr)` -- 构造函数中应有 `this->vptr = &vtable` 赋值
   - 构造函数模式: `mov [reg], vtable_addr` (reg = this 指针)

3. **识别类名**:
   - 如果 RTTI 存在: 从 vtable[-4]/vtable[-8] 获取 RTTI → 类名
   - 如果 RTTI 被剥离: 从构造函数/析构函数的调用模式推断

4. **重建类层次**:
   - 子类 vtable 前几项与父类 vtable 相同（覆盖的虚函数除外）
   - 子类 vtable 可能在父类 vtable 之后追加新虚函数
   - 多重继承: 对象有多个 vptr，指向不同的 vtable

### VTable 分析 MCP 工具序列

```
1. list_globals_filter(0, 200, "vftable") → 已识别的 vtable
2. 对每个 vtable:
   get_xrefs_to(vtable_addr) → 构造函数
3. 对每个构造函数:
   decompile_function(ctor_addr) → 确认 this->vptr = &vtable 模式
4. 遍历 vtable 条目:
   get_function_by_address(entry) → 虚函数
   rename_function(entry, "ClassName_v_funcName")
5. 对比两个 vtable 的公共前缀 → 推断继承关系
```

### 多重继承

多重继承时，对象布局包含多个 vptr:

```
class Derived : public Base1, public Base2 {
    // 内存布局:
    // [+0]  vptr_Base1  → Derived 的 Base1 vtable
    // [+N]  Base1 成员
    // [+M]  vptr_Base2  → Derived 的 Base2 vtable (thunk vtable)
    // [+P]  Base2 成员
    // [+Q]  Derived 自己的成员
};
```

Base2 的 vtable 中的函数是 **thunk** -- 它们调整 this 指针后跳转到真实实现。

**thunk 识别**: 函数体只有 `sub rcx, offset; jmp real_func` 或 `add rax, offset; jmp real_func`

---

## RTTI 重建

### MSVC RTTI

RTTI 结构链:
```
_RTTICompleteObjectLocator
  ├─ signature (0 = x86, 1 = x64)
  ├─ offset (vtable 偏移)
  ├─ cdOffset (构造函数偏移)
  ├─ pTypeDescriptor → type_info (含类名!)
  ├─ pClassDescriptor → _RTTIClassHierarchyDescriptor
  │    ├─ signature
  │    ├─ attributes
  │    ├─ numBaseClasses
  │    └─ pBaseClassArray → _RTTIBaseClassDescriptor[]
  │         ├─ pTypeDescriptor → 基类 type_info
  │         ├─ numContainedBases
  │         ├─ PMD (mdisp, pdisp, vdisp) -- this 指针调整
  │         └─ attributes
  └─ pSelf
```

**类名恢复**: `pTypeDescriptor` 指向 `type_info` 结构，偏移 +8 (x86) / +16 (x64) 处是类名字符串（MSVC mangled name，如 `.?AVMyClass@@`）。

**MCP 工具序列**:
```
1. list_strings_filter(0, 200, ".?AV") → MSVC RTTI 类名
2. list_strings_filter(0, 200, "type_info") → type_info 符号
3. 对每个 RTTI 字符串:
   get_xrefs_to(string_addr) → type_info 结构
   get_xrefs_to(type_info_addr) → CompleteObjectLocator
   get_xrefs_to(COL_addr) → vtable (vtable[-4] 或 vtable[-8])
4. 解析类名: .?AVClassName@@ → ClassName
5. 从 ClassHierarchyDescriptor 获取基类列表
```

### GCC/Clang (Itanium ABI) RTTI

vtable 的 typeinfo slot (vtable[-8]) 指向 `__class_type_info` 层次:

```
__class_type_info          (无基类)
__si_class_type_info       (单继承: base_type 指针)
__vmi_class_type_info      (多/虚继承: base_count + base_info[])
```

`__si_class_type_info` 包含:
- vptr (指向 __si_class_type_info 的 vtable)
- name (mangled 类名，如 `4Base` = "Base", `7Derived` = "Derived")
- base_type (指向基类的 type_info)

**MCP 工具序列**:
```
1. list_strings_filter(0, 200, "typeinfo") → type_info 符号
2. list_globals_filter(0, 200, "_ZTV") → vtable 符号 (C++ mangled)
3. list_globals_filter(0, 200, "_ZTI") → typeinfo 符号
4. 解析 mangled 名: _ZTI7Derived → typeinfo for "Derived"
5. 从 base_type 指针重建继承链
```

---

## C++ 异常处理

### MSVC x64 异常处理

使用 `.pdata` 段中的 `RUNTIME_FUNCTION` 表:

```
struct RUNTIME_FUNCTION {
    BeginAddress;      // 函数起始 RVA
    EndAddress;        // 函数结束 RVA
    UnwindData;        // 指向 UNWIND_INFO
};
```

`UNWIND_INFO` 包含展开信息和异常处理信息，可用于识别 try/catch 块。

### MSVC x86 异常处理

使用 `__except_handler3` / `__except_handler4`:
- `__except_handler3`: 标准 SEH 处理器，含 scope table
- `__except_handler4`: 带安全 Cookie 的版本

scope table 描述 try/catch 嵌套结构。

### GCC 异常处理

使用 `.gcc_except_table` 段中的 LSDA (Language Specific Data Area):

```
LSDA 格式:
  [header]
  [call site table]     -- 每个 call site 的 try 范围和 handler
  [action table]        -- catch 类型匹配
  [type table]          -- type_info 指针
```

**识别 try/catch**:
1. 搜索 `__CxxThrowException` (MSVC) 或 `__cxa_throw` (GCC) 的调用者
2. 搜索 `__CxxFrameHandler3` / `__CxxFrameHandler4` 的引用
3. 从 LSDA 或 scope table 提取 try/catch 范围

---

## 对象布局重建

### 简单类

```
class Simple {
    // [+0]  vptr (如果有虚函数)
    // [+4]  int_member1
    // [+8]  char_member2
    // ...按声明顺序，对齐到自然边界
};
```

### 单继承

```
class Derived : public Base {
    // [+0]      Base 的所有成员 (含 vptr)
    // [+sizeof(Base)]  Derived 自己的成员
};
```

### 多重继承

```
class Derived : public Base1, public Base2 {
    // [+0]      vptr1 → Derived-Base1 vtable
    // [+4]      Base1 成员
    // [+N]      vptr2 → Derived-Base2 vtable (thunk)
    // [+N+4]    Base2 成员
    // [+M]      Derived 自己的成员
};
```

### 虚继承

```
class Derived : virtual public Base {
    // [+0]      vptr → Derived vtable
    // [+4]      vbptr → virtual base table (指向共享的 Base)
    // [+8]      Derived 成员
    // [+N]      Base 成员 (在对象末尾，由 vbptr 间接访问)
};
```

### 重建步骤

1. **收集成员访问**: 在构造函数和成员函数中，收集所有 `this + offset` 访问
2. **确定字段大小**: 从访问指令宽度推断 (byte=1, word=2, dword=4, qword=8)
3. **确定字段类型**: 从使用模式推断:
   - 指针: 值被用作地址 (传给 `get_callees` 或间接访问)
   - 整数: 算术运算
   - 字符串: 传给字符串函数
   - 嵌套结构: 按偏移访问子字段
4. **生成结构体**: `declare_c_type("struct ClassName { ... };")`
5. **应用类型**: `set_local_variable_type(func, "this", "ClassName *")`

---

## STL 容器识别

### std::string (MSVC)

```
// MSVC std::string 布局 (x86, >16字节)
struct std_string {
    char* _MyPtr;        // [+0] 数据指针 (指向 Buf 或堆)
    size_t _MySize;      // [+4] 字符串长度
    union {
        char Buf[16];    // [+8] SSO 缓冲区 (短字符串优化)
        size_t _MyRes;   // [+8] 堆分配容量
    };
};
// 总大小: 24 字节 (x86) / 32 字节 (x64)
// SSO 阈值: 15 字节 (x86) / 15 字节 (x64)
```

### std::string (GCC/libstdc++)

```
// GCC std::string (copy-on-write, 旧版)
struct std_string {
    char* _M_p;          // [+0] 数据指针
    size_t _M_length;    // [+4] 长度
    size_t _M_capacity;  // [+8] 容量
    // _Rep 结构在数据前面: refcount at _M_p - 12
};
```

### std::vector

```
struct std_vector {
    T* _Myfirst;    // [+0] 起始指针
    T* _Mylast;     // [+4] 末尾指针 (size = last - first)
    T* _Myend;      // [+8] 容量末尾 (capacity = end - first)
};
// 总大小: 12 字节 (x86) / 24 字节 (x64)
```

### std::map / std::set

```
// 红黑树节点
struct _Tree_node {
    _Tree_node* _Left;     // [+0]
    _Tree_node* _Parent;   // [+4]
    _Tree_node* _Right;    // [+8]
    char _Color;           // [+C] 0=红, 1=黑
    char _Isnil;           // [+D] 是否哨兵节点
    // [+10] 键值对数据
};

struct std_map {
    _Tree_node* _Myhead;   // [+0] 哨兵节点
    size_t _Mysize;        // [+4] 元素数量
};
```

### std::list

```
struct _List_node {
    _List_node* _Next;     // [+0]
    _List_node* _Prev;     // [+4]
    // [+8] 数据
};

struct std_list {
    _List_node* _Myhead;   // [+0] 哨兵节点
    size_t _Mysize;        // [+4] 元素数量
};
```

### std::unordered_map / unordered_set

```
struct std_unordered_map {
    _List_type _List;      // [+0] 哈希链表 (存所有元素)
    _Vec_type _Vec;        // [+C] 桶数组 (指向链表节点的指针数组)
    size_t _Maxidx;        // [+18] 最大桶索引
};
```

---

## C++ Lambda 识别

编译器为每个 lambda 生成一个闭包类:

```
// Lambda: [capture1, capture2](args) { body }
// 生成:
struct __lambda_N {
    CaptureType1 capture1;   // [+0]
    CaptureType2 capture2;   // [+4/8]
    // ...
    auto operator()(Args...) const;  // 调用运算符
};
```

**识别特征**:
1. 小结构体（只有捕获的变量）
2. 单个 `operator()` 方法
3. 构造函数只是复制捕获变量
4. 传给 STL 算法 (std::sort, std::find_if 等) 作为谓词

**MCP 工具序列**:
```
1. 搜索传给 STL 函数的小对象
2. 检查对象只有一个虚函数 (operator())
3. 从 operator() 的参数和捕获变量推断 lambda 语义
4. 重命名为有意义的名称: [sort]_compare, [filter]_predicate
```

---

## 相关资源

- [代码还原](code-recovery.md)
- [分析模式](analysis-patterns.md)
- [工具参考](tool-reference.md)
