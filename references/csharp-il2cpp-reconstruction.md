# C# / Unity IL2CPP 重建指南

从编译后的 C# 二进制（.NET 或 Unity IL2CPP）重建完整的 C# 源代码。重点覆盖 Unity IL2CPP，因为它是游戏逆向中最常见的场景。

## 目录

- [.NET 原生逆向](#net-原生逆向)
- [IL2CPP 架构深度解析](#il2cpp-架构深度解析)
- [IL2CPP 检测与识别](#il2cpp-检测与识别)
- [global-metadata.dat 解析](#global-metadatadat-解析)
- [IL2CPP 类型系统重建](#il2cpp-类型系统重建)
- [IL2CPP 方法还原](#il2cpp-方法还原)
- [Unity 特有模式](#unity-特有模式)
- [泛型实例化还原](#泛型实例化还原)
- [IL2CPP 反混淆](#il2cpp-反混淆)
- [完整还原工作流](#完整还原工作流)

---

## .NET 原生逆向

### 检测 .NET 二进制

- **PE 头**: CLR header 存在（数据目录第15项，索引14）
- **导入**: `mscoree.dll!_CorExeMain` 或 `_CorDllMain`
- **段**: `.text` 包含 CLI header 指向 metadata

### .NET 元数据表

| 表 | 含义 | 关键字段 |
|----|------|----------|
| TypeDef | 类型定义 | Name, Namespace, BaseClass, Fields, Methods |
| MethodDef | 方法定义 | Name, Signature, RVA (IL offset) |
| FieldDef | 字段定义 | Name, Signature, Flags |
| MemberRef | 外部成员引用 | Class, Name, Signature |
| TypeRef | 外部类型引用 | Name, Namespace, ResolutionScope |
| TypeSpec | 泛型实例化 | Signature (含泛型参数) |
| MethodSpec | 泛型方法实例化 | Method, Signature |
| InterfaceImpl | 接口实现 | Class, Interface |
| CustomAttribute | 自定义属性 | Type, Parent, Value |
| GenericParam | 泛型参数 | Number, Owner, Name |
| Param | 方法参数 | Sequence, Name, Flags |

### .NET 类型映射

| IL 类型 | C# 类型 | 大小 |
|---------|---------|------|
| void | void | 0 |
| bool | bool | 1 |
| byte | byte | 1 |
| sbyte | sbyte | 1 |
| char | char | 2 (UTF-16) |
| int16 | short | 2 |
| uint16 | ushort | 2 |
| int32 | int | 4 |
| uint32 | uint | 4 |
| int64 | long | 8 |
| uint64 | ulong | 8 |
| float32 | float | 4 |
| float64 | double | 8 |
| string | string | 引用类型 |
| object | object | 引用类型 |

### .NET 工具链

对于纯 .NET 二进制，优先使用专用工具而非 IDA：
- **dnSpy**: 反编译+调试 .NET 程序集（最佳选择）
- **ILSpy**: 反编译为 C# 代码
- **dotPeek**: JetBrains 的 .NET 反编译器
- **de4dot**: .NET 脱壳/反混淆

**IDA 的角色**: .NET 二进制通常不需要 IDA，除非需要分析 native interop (P/Invoke, C++/CLI)。

---

## IL2CPP 架构深度解析

### 什么是 IL2CPP

Unity 的 IL2CPP 将 C# IL 代码转换为 C++ 代码，再编译为原生二进制。这意味着：
- **最终产物是原生代码** -- 没有 IL，无法用 dnSpy 直接反编译
- **元数据保留** -- `global-metadata.dat` 包含所有类型/方法/字符串信息
- **代码结构可预测** -- IL2CPP 生成的 C++ 有固定模式

### IL2CPP 编译流程

```
C# 源码 → IL (C# bytecode) → IL2CPP 转换 → C++ 代码 → C++ 编译器 → 原生二进制
                                    ↓
                          global-metadata.dat
```

### IL2CPP 生成的 C++ 代码模式

**类定义**:
```cpp
// IL2CPP 为每个 C# 类生成一个 C++ 结构体
struct MyClass_t {
    // 值类型: 字段直接内联
    // 引用类型: 继承自 il2cpp::Object
};

// 引用类型实际布局:
struct MyClass_t : il2cpp::Object {
    // il2cpp::Object 包含:
    //   +0: MethodInfo** klass (类型信息指针，类似 vtable)
    //   +8: void* monitor (同步块)
    // +16: 第一个实例字段
    // +N:  后续实例字段
};
```

**方法定义**:
```cpp
// IL2CPP 为每个方法生成一个 C++ 函数
// 命名模式: ClassName_MethodName_mXXXX (mXXXX 是方法 token)
void MyClass_MyMethod_m12345(MyClass_t* __this, int32_t param, const MethodInfo* method) {
    // 方法体由 IL 转换而来
}
```

**静态字段**:
```cpp
// 静态字段存储在独立的结构体中
struct MyClass_t_StaticFields {
    int32_t staticField1;
    System_String_t* staticField2;
};

// 通过 MyClass_t::s_StaticFields 访问
```

### IL2CPP 运行时结构

| 结构 | 用途 | 关键字段 |
|------|------|----------|
| `Il2CppClass` | 类型元信息 | name, namespaze, field_count, method_count, fields, methods, parent, static_fields |
| `MethodInfo` | 方法元信息 | methodPointer, name, klass, return_type, parameters, invoker_method |
| `FieldInfo` | 字段元信息 | name, type, offset, parent |
| `Il2CppType` | 类型描述 | type, data, attrs |
| `Il2CppString` | 托管字符串 | length, chars[] |
| `Il2CppArray` | 托管数组 | max_length, items[] |

---

## IL2CPP 检测与识别

### 检测特征

| 特征 | 检测方法 |
|------|----------|
| `global-metadata.dat` 文件 | 搜索文件系统或资源段 |
| `il2cpp_init` / `il2cpp_runtime_call` | `list_functions` 搜索 |
| `Il2CppClass` 字符串 | `list_strings_filter` 搜索 "Il2Cpp" |
| `GameAssembly.dll` / `GameAssembly.so` | 文件名特征 |
| `UnityPlayer.dll` | 伴随 Unity 运行时 |
| 方法名模式 `*_mXXXXX` | `list_functions` 查找 `m` 后跟5-6位数字 |

### MCP 工具检测序列

```
1. list_strings_filter(0, 100, "il2cpp") → 确认 IL2CPP
2. list_strings_filter(0, 100, "Il2Cpp") → 运行时字符串
3. list_functions → 搜索 *_m[0-9]{5,6} 模式
4. list_globals_filter(0, 100, "g_Metadata") → 元数据全局变量
5. list_globals_filter(0, 100, "s_Il2CppClass") → 类型信息表
```

### 版本识别

IL2CPP 版本影响元数据格式和代码生成模式：

| Unity 版本 | IL2CPP 版本 | 元数据版本 | 变化 |
|------------|-------------|-----------|------|
| 5.3 - 5.4 | 24 | 16 | 初始版本 |
| 5.5 - 5.6 | 24 | 19 | 增加泛型约束 |
| 2017.x | 24 | 21 | 增加嵌套类型 |
| 2018.1-3 | 24 | 23 | 增加属性/事件 |
| 2018.4 | 24 | 24 | 稳定版本 |
| 2019.x | 24.1-24.3 | 24-26 | 增加泛型参数 |
| 2020.x | 24.4-24.5 | 27-29 | 增加自定义属性 |
| 2021.x+ | 29+ | 29+ | 接口改进 |

---

## global-metadata.dat 解析

这是 IL2CPP 逆向的**核心资源**。它包含所有类型名、方法名、字段名、字符串字面量、泛型信息等。

### 元数据头结构

```c
struct Il2CppGlobalMetadataHeader {
    uint32_t sanity;              // 0xFAB11BAF (magic number)
    uint32_t version;             // 元数据版本号
    // 各节偏移和大小（成对出现）
    Il2CppMetadataOffset stringLiteralOffset;     // 字符串字面量
    Il2CppMetadataOffset stringLiteralDataOffset; // 字符串数据
    Il2CppMetadataOffset stringOffset;            // 运行时字符串
    Il2CppMetadataOffset eventsOffset;            // 事件
    Il2CppMetadataOffset propertiesOffset;        // 属性
    Il2CppMetadataOffset methodsOffset;           // 方法
    Il2CppMetadataOffset parameterDefaultValuesOffset;
    Il2CppMetadataOffset fieldDefaultValuesOffset;
    Il2CppMetadataOffset fieldAndParameterDefaultValueDataOffset;
    Il2CppMetadataOffset fieldMarshaledSizesOffset;
    Il2CppMetadataOffset parametersOffset;        // 参数
    Il2CppMetadataOffset fieldsOffset;            // 字段
    Il2CppMetadataOffset genericParametersOffset; // 泛型参数
    Il2CppMetadataOffset genericParameterConstraintsOffset;
    Il2CppMetadataOffset genericContainersOffset;
    Il2CppMetadataOffset nestedTypesOffset;
    Il2CppMetadataOffset interfacesOffset;
    Il2CppMetadataOffset vtableTypesOffset;
    Il2CppMetadataOffset interfaceOffsetsOffset;
    Il2CppMetadataOffset typeDefinitionsOffset;   // 类型定义（最重要！）
    Il2CppMetadataOffset typeDefinitionsSizes;
    Il2CppMetadataOffset referencesOffset;
    Il2CppMetadataOffset attributesInfoOffset;
    Il2CppMetadataOffset attributeTypesOffset;
    Il2CppMetadataOffset attributeDataOffset;
    Il2CppMetadataOffset assembliesOffset;
    Il2CppMetadataOffset assemblyNamesOffset;
    Il2CppMetadataOffset imagesOffset;
    // ... 更多节
};
```

### 关键节解析

#### TypeDefinition (类型定义)

```c
struct Il2CppTypeDefinition {
    int32_t nameIndex;            // 名称索引 → string 节
    int32_t namespaceIndex;       // 命名空间索引
    int32_t byvalTypeIndex;       // 类型索引
    int32_t declaringTypeIndex;   // 嵌套类型的声明类型
    int32_t nestingTypeIndex;     // 嵌套深度
    int32_t parentIndex;          // 父类索引
    int32_t elementTypeIndex;     // 元素类型（数组/枚举）
    int32_t genericContainerIndex;// 泛型容器索引
    uint32_t flags;               // 类型标志
    uint32_t fieldStart;          // 字段起始索引
    uint32_t methodStart;         // 方法起始索引
    uint32_t eventStart;          // 事件起始索引
    uint32_t propertyStart;       // 属性起始索引
    uint32_t nestedTypesStart;    // 嵌套类型起始
    uint32_t interfacesStart;     // 接口起始
    uint32_t vtableStart;         // 虚表起始
    uint32_t interfaceOffsetsStart;
    uint16_t method_count;        // 方法数量
    uint16_t property_count;
    uint16_t field_count;
    uint16_t event_count;
    uint16_t nested_type_count;
    uint16_t vtable_count;
    uint16_t interfaces_count;
    uint16_t interface_offsets_count;
    uint32_t bitfield;
    uint32_t token;
};
```

#### MethodDefinition (方法定义)

```c
struct Il2CppMethodDefinition {
    int32_t nameIndex;            // 方法名索引
    int32_t declaringType;        // 声明类型索引
    int32_t returnType;           // 返回类型索引
    int32_t parameterStart;       // 参数起始索引
    int32_t genericContainerIndex;
    int32_t token;                // 方法 token（关键！用于匹配代码）
    uint16_t flags;               // 方法标志
    uint16_t iflags;              // 实现标志
    uint16_t slot;                // 虚表槽号
    uint16_t parameterCount;      // 参数数量
};
```

#### FieldDefinition (字段定义)

```c
struct Il2CppFieldDefinition {
    int32_t nameIndex;            // 字段名索引
    int32_t typeIndex;            // 字段类型索引
    int32_t customAttributeIndex;
    uint32_t token;
};
```

### 元数据解析工具

| 工具 | 用途 |
|------|------|
| **Il2CppDumper** | 从 global-metadata.dat + GameAssembly 提取 dump.cs（C# 骨架） |
| **Il2CppInspector** | 类似 Il2CppDumper，输出更详细 |
| **Il2CppAssemblyUnhollower** | 还原为可加载的 .NET DLL（用于 modding） |
| **Cpp2IL** | 将 IL2CPP 二进制转回伪 IL（更接近原始 C#） |

**关键**: 先用 Il2CppDumper 生成 `dump.cs`，这给出了所有类/方法/字段的完整骨架。然后在 IDA 中分析具体方法实现。

---

## IL2CPP 类型系统重建

### 从元数据重建类型

1. **读取 TypeDefinition** → 获取类名、命名空间、父类、字段数、方法数
2. **读取 FieldDefinition** → 获取每个字段的名称和类型
3. **读取 MethodDefinition** → 获取每个方法的名称、返回类型、参数
4. **解析 Il2CppType** → 将类型索引转换为 C# 类型名

### Il2CppType 解析

```c
struct Il2CppType {
    union {
        void* data;           // 类型数据（类指针、泛型实例等）
        int32_t klassIndex;   // 类索引（新版）
    };
    unsigned int attrs : 16;  // 自定义属性
    unsigned int type : 8;    // 类型枚举（核心！）
    unsigned int num_mods : 6;
    unsigned int byref : 1;
    unsigned int pinned : 1;
};
```

**type 枚举值**:

| 值 | 含义 | C# 对应 |
|----|------|---------|
| IL2CPP_TYPE_VOID | 0x01 | void |
| IL2CPP_TYPE_BOOLEAN | 0x02 | bool |
| IL2CPP_TYPE_CHAR | 0x03 | char |
| IL2CPP_TYPE_I1 | 0x04 | sbyte |
| IL2CPP_TYPE_U1 | 0x05 | byte |
| IL2CPP_TYPE_I2 | 0x06 | short |
| IL2CPP_TYPE_U2 | 0x07 | ushort |
| IL2CPP_TYPE_I4 | 0x08 | int |
| IL2CPP_TYPE_U4 | 0x09 | uint |
| IL2CPP_TYPE_I8 | 0x0A | long |
| IL2CPP_TYPE_U8 | 0x0B | ulong |
| IL2CPP_TYPE_R4 | 0x0C | float |
| IL2CPP_TYPE_R8 | 0x0D | double |
| IL2CPP_TYPE_STRING | 0x0E | string |
| IL2CPP_TYPE_PTR | 0x0F | T* (指针) |
| IL2CPP_TYPE_BYREF | 0x10 | ref T |
| IL2CPP_TYPE_VALUETYPE | 0x11 | struct |
| IL2CPP_TYPE_CLASS | 0x12 | class |
| IL2CPP_TYPE_VAR | 0x13 | T (泛型参数) |
| IL2CPP_TYPE_ARRAY | 0x14 | T[] (一维数组) |
| IL2CPP_TYPE_GENERICINST | 0x15 | List<T> (泛型实例) |
| IL2CPP_TYPE_TYPEDBYREF | 0x16 | TypedReference |
| IL2CPP_TYPE_I | 0x18 | IntPtr |
| IL2CPP_TYPE_U | 0x19 | UIntPtr |
| IL2CPP_TYPE_FNPTR | 0x1B | delegate* |
| IL2CPP_TYPE_OBJECT | 0x1C | object |
| IL2CPP_TYPE_SZARRAY | 0x1D | T[] (零基一维) |
| IL2CPP_TYPE_MVAR | 0x1E | !T (方法泛型参数) |
| IL2CPP_TYPE_CMOD_REQD | 0x1F | 修饰符 (required) |
| IL2CPP_TYPE_CMOD_OPT | 0x20 | 修饰符 (optional) |
| IL2CPP_TYPE_INTERNAL | 0x21 | 内部类型 |
| IL2CPP_TYPE_SENTINEL | 0xFF | 可变参数标记 |

### 泛型实例类型解析

`IL2CPP_TYPE_GENERICINST` 的 data 指向:

```c
struct Il2CppGenericInst {
    int32_t type_id;              // 泛型类型定义索引
    int32_t context_id;           // 泛型上下文
    uint32_t arg_count;           // 类型参数数量
    Il2CppType* arg_types[];      // 类型参数数组
};
```

**示例**: `List<int>` → type=0x15, data 指向 {type_id=List, arg_count=1, arg_types=[int32]}

---

## IL2CPP 方法还原

### 方法 Token 匹配

IL2CPP 生成的方法名包含 token: `ClassName_MethodName_mXXXXX`

**token** 是方法在元数据中的唯一标识符。通过 token 可以将 IDA 中的函数与元数据中的方法定义对应：

```
1. Il2CppDumper 输出 dump.cs → 包含每个方法的 token
2. IDA 中搜索函数名模式 *_mXXXXX
3. 匹配 token → 确定每个 IDA 函数对应的 C# 方法
```

### 方法签名还原

从 MethodDefinition 重建 C# 方法签名：

```csharp
// 从元数据获取:
// - 方法名: nameIndex → string 节
// - 返回类型: returnType → Il2CppType → C# 类型
// - 参数: parameterStart + parameterCount → 参数列表
// - 标志: flags → 访问修饰符、static/virtual/override

[access] [static|virtual|override|abstract] ReturnType MethodName(ParamType1 param1, ...)
```

### 方法标志解析

| 标志位 | 含义 | C# 对应 |
|--------|------|---------|
| METHOD_ATTRIBUTE_PUBLIC | 0x0006 | public |
| METHOD_ATTRIBUTE_PRIVATE | 0x0001 | private |
| METHOD_ATTRIBUTE_FAMILY | 0x0004 | protected |
| METHOD_ATTRIBUTE_ASSEMBLY | 0x0003 | internal |
| METHOD_ATTRIBUTE_STATIC | 0x0010 | static |
| METHOD_ATTRIBUTE_VIRTUAL | 0x0040 | virtual |
| METHOD_ATTRIBUTE_ABSTRACT | 0x0400 | abstract |
| METHOD_ATTRIBUTE_FINAL | 0x0020 | sealed |

### 方法体还原流程

```
1. 从 dump.cs 获取方法签名
2. 在 IDA 中用 get_function_by_name 查找 *_mXXXXX 函数
3. decompile_function 反编译
4. 将反编译的 C++ 代码翻译回 C#:
   - this->field_N → this.fieldName (从元数据获取字段名)
   - il2cpp_runtime_class_init → 静态构造函数调用（忽略）
   - il2cpp_resolve_icall → P/Invoke 或内部调用
   - MethodInfo* 参数 → 删除（IL2CPP 内部参数）
   - NullCheck → 可能是 C# 的 ?. 操作符
5. 处理 C# 特有模式:
   - async/await → 状态机模式
   - yield return → 迭代器模式
   - LINQ → 链式调用
   - string interpolation → Format 调用
```

### C++ → C# 翻译模式

| IL2CPP C++ 模式 | C# 原始代码 |
|------------------|-------------|
| `this->fields.field_N` | `this.fieldName` |
| `ClassName_StaticFields_var` | `ClassName.varName` |
| `il2cpp_runtime_class_init(klass)` | (静态初始化，可忽略) |
| `il2cpp_resolve_icall("...")` | P/Invoke 或内部运行时调用 |
| `Il2CppString* str` | `string str` |
| `str->length; str->chars[i]` | `str.Length; str[i]` |
| `Il2CppArray* arr` | `T[] arr` |
| `arr->max_length; arr->items[i]` | `arr.Length; arr[i]` |
| `MethodInfo* method` | (隐式参数，删除) |
| `il2cpp_raise_exception(exc)` | `throw exc` |
| `il2cpp_unhandled_exception(exc)` | 未处理异常 |
| `SubClass_IsInstance(obj, klass)` | `obj is SubClass` |
| `SubClass_castclass(obj, klass)` | `(SubClass)obj` |
| `il2cpp_gc_alloc(klass, size)` | `new ClassName()` |
| `il2cpp_valuebox(klass, value)` | `(object)value` (装箱) |

---

## Unity 特有模式

### MonoBehaviour 生命周期

```csharp
// Unity MonoBehaviour 的关键虚方法（按调用顺序）
public class MonoBehaviour : Behaviour {
    void Awake();        // 初始化，最早调用
    void Start();        // 第一帧之前
    void OnEnable();     // 启用时
    void FixedUpdate();  // 固定间隔（物理）
    void Update();       // 每帧
    void LateUpdate();   // 每帧末尾
    void OnDisable();    // 禁用时
    void OnDestroy();    // 销毁时
}
```

**识别方法**: 搜索方法名 `Awake_mXXXXX`, `Update_mXXXXX`, `Start_mXXXXX` 等。

### Unity 核心类型

| 类型 | 用途 | 关键方法/字段 |
|------|------|--------------|
| `GameObject` | 场景对象容器 | AddComponent, GetComponent, transform, name |
| `Component` | 组件基类 | gameObject, transform |
| `Transform` | 位置/旋转/缩放 | position, rotation, localPosition |
| `UnityEngine.Object` | Unity 对象基类 | name, Instantiate, Destroy |
| `AssetBundle` | 资源包 | Load, LoadAsync, Unload |
| `PlayerPrefs` | 持久化存储 | GetInt, SetInt, GetString |
| `SceneManager` | 场景管理 | LoadScene, GetActiveScene |
| `Input` | 输入系统 | GetKey, GetKeyDown, GetAxis |
| `Debug` | 调试日志 | Log, LogWarning, LogError |
| `Application` | 应用信息 | version, platform, dataPath |

### Unity 网络模式

```csharp
// 常见网络模式
// 1. UnityWebRequest
UnityWebRequest.Get(url).SendWebRequest();

// 2. WebSocket (常见插件)
websocket.Send(message);
websocket.OnMessage += handler;

// 3. Photon / Mirror / Netcode
// 网络框架的 RPC 调用模式
[Command] void CmdFire() { ... }   // 客户端→服务器
[ClientRpc] void RpcHit() { ... }  // 服务器→客户端
```

### Unity IL2CPP 特有函数

| IL2CPP 函数 | 含义 |
|-------------|------|
| `il2cpp_runtime_class_init` | 确保静态构造函数已执行 |
| `il2cpp_runtime_gc_alloc` | GC 分配内存 |
| `il2cpp_resolve_icall` | 解析内部调用（P/Invoke） |
| `il2cpp_string_new` | 创建托管字符串 |
| `il2cpp_array_new` | 创建托管数组 |
| `il2cpp_array_new_specific` | 创建特定类型数组 |
| `il2cpp_object_new` | 创建新对象 |
| `il2cpp_value_box` | 值类型装箱 |
| `il2cpp_value_unbox` | 拆箱 |
| `il2cpp_raise_exception` | 抛出异常 |
| `il2cpp_gc_write_barrier` | GC 写屏障 |
| `il2cpp_codegen_initialize_method` | 方法初始化（懒加载） |

---

## 泛型实例化还原

### IL2CPP 泛型处理

IL2CPP 为每个泛型类型的**具体实例化**生成独立代码：

```cpp
// C# 中的 List<int> 和 List<string> 生成两个不同的 C++ 类
struct List_int_t : il2cpp::Object { ... };
struct List_String_t : il2cpp::Object { ... };

// 以及对应的方法
void List_int_Add_m12345(List_int_t* __this, int32_t item, ...);
void List_String_Add_m67890(List_String_t* __this, System_String_t* item, ...);
```

### 泛型方法实例化

泛型方法也会为每个类型参数组合生成独立函数：

```cpp
// C#: Enumerable.Where<int>(this, predicate)
// C++:
IEnumerable_int_t* Enumerable_Where_int_mXXXXX(
    IEnumerable_int_t* __this,
    Func_int_bool_t* predicate,
    const MethodInfo* method
);
```

### 还原泛型定义

从具体实例化还原泛型定义：

1. **识别泛型模式**: 多个方法名相似但类型参数不同
2. **提取共同逻辑**: 所有实例化的方法体结构相同
3. **泛化类型**: 将具体类型替换为泛型参数 T
4. **重建泛型约束**: 从 `GenericParameterConstraint` 获取

**示例**:
```cpp
// IDA 中的两个实例化:
void List_int_Add_m12345(List_int_t* __this, int32_t item);
void List_String_Add_m67890(List_String_t* __this, String_t* item);

// 还原为 C# 泛型:
public void Add(T item) { ... }
```

---

## IL2CPP 反混淆

### 常见 IL2CPP 混淆工具

| 混淆器 | 特征 | 反混淆方法 |
|--------|------|-----------|
| **Obfuscator.NET** | 重命名类/方法/字段 | global-metadata.dat 仍含原始 token，可用 token 匹配 |
| **CryptoObfuscator** | 字符串加密 + 控制流混淆 | 解密字符串 + CFF 反混淆 |
| **AgileDotNet** | 符号重命名 + 控制流 | 同上 |
| **Babel** | 符号重命名 + 加密 | 同上 |
| **自定义混淆** | 修改 global-metadata.dat | 需要修复元数据 |

### 元数据修复

混淆可能修改 `global-metadata.dat`:
1. **名称替换**: 类名/方法名被替换为无意义字符串
   - 修复: 对比方法 token 和调用模式推断原始名称
2. **字符串加密**: 字符串字面量被加密
   - 修复: 找到解密函数，解密所有字符串
3. **元数据篡改**: 修改元数据头或节偏移
   - 修复: 验证 magic number 和版本号，修复偏移

### Il2CppDumper 在混淆下的使用

即使名称被混淆，Il2CppDumper 仍能提取：
- 类型层次（继承关系）
- 字段类型和偏移
- 方法签名（参数和返回类型）
- 泛型信息
- 方法 token（用于与 IDA 代码匹配）

---

## 完整还原工作流

### Phase 1: 环境准备

```
1. 确认是 IL2CPP 二进制:
   - 检查 GameAssembly.dll/.so
   - 检查 global-metadata.dat
   - list_strings_filter 搜索 "il2cpp"

2. 提取元数据:
   - 运行 Il2CppDumper: Il2CppDumper.exe GameAssembly.dll global-metadata.dat output/
   - 获得 dump.cs (C# 骨架)
   - 获得 il2cpp_header.h (类型定义)

3. 加载到 IDA:
   - 打开 GameAssembly.dll/.so
   - 应用 Il2CppDumper 生成的符号/类型
```

### Phase 2: 类型系统重建

```
1. 从 dump.cs 读取所有类型定义
2. 对每个类型:
   - 识别父类 → 继承关系
   - 识别接口 → 接口实现
   - 识别字段 → 成员变量（名称+类型+偏移）
   - 识别方法 → 方法签名（名称+参数+返回类型）
3. 使用 declare_c_type 定义 IL2CPP 结构体
4. 使用 set_local_variable_type 应用类型
```

### Phase 3: 方法实现还原

```
1. 对每个目标方法:
   a. 从 dump.cs 获取方法签名和 token
   b. 在 IDA 中查找 *_mXXXXX 函数
   c. decompile_function 反编译
   d. 翻译 C++ → C#:
      - 替换 this->fields.field_N → this.fieldName
      - 替换 IL2CPP 运行时调用 → 对应 C# 操作
      - 删除 MethodInfo* 隐式参数
      - 识别 C# 特有模式 (async, LINQ, etc.)
   e. 生成 C# 方法代码
```

### Phase 4: Unity 特有还原

```
1. 识别 MonoBehaviour 子类:
   - 搜索 Awake/Start/Update 方法
   - 重建生命周期方法

2. 识别网络通信:
   - 搜索 UnityWebRequest / WebSocket
   - 搜索 Photon/Mirror RPC 标记
   - 重建协议逻辑

3. 识别资源加载:
   - 搜索 AssetBundle.Load
   - 搜索 Resources.Load
   - 重建资源路径

4. 识别 UI 逻辑:
   - 搜索 UnityEngine.UI 命名空间
   - 搜索 OnClick/OnValueChanged 回调
   - 重建 UI 交互逻辑
```

### Phase 5: 输出完整 C# 代码

```
1. 生成 .cs 文件:
   - 每个命名空间一个目录
   - 每个类一个文件
   - 包含完整的类定义和方法实现

2. 代码质量:
   - 使用原始名称（从元数据恢复）
   - 添加类型注释
   - 添加注释说明还原不确定的部分
   - 保持 C# 代码风格

3. 验证:
   - 编译检查（语法正确性）
   - 逻辑对比（与反编译代码对比）
   - 运行验证（如可能）
```

---

## IDA 中 IL2CPP 分析的 MCP 工具序列

### 快速识别

```
1. list_strings_filter(0, 100, "il2cpp") → 确认 IL2CPP
2. list_strings_filter(0, 100, "UnityEngine") → 确认 Unity
3. list_functions → 搜索 *_m[0-9]{5,6} 模式 → 估算方法数量
```

### 类型分析

```
1. list_globals_filter(0, 200, "Il2CppClass") → 类型信息表
2. list_strings_filter(0, 500, "UnityEngine") → Unity 类型
3. list_strings_filter(0, 500, "System.") → .NET 类型
4. 对每个类: get_xrefs_to(klass_ptr) → 查找使用位置
```

### 方法分析

```
1. get_function_by_name("ClassName_MethodName_mXXXXX") → 查找方法
2. decompile_function(addr) → 反编译
3. get_callees(addr) → 被调用函数（识别 IL2CPP 运行时调用）
4. rename_function → 使用 C# 风格名称
5. set_comment → 标注 C# 对应代码
```

### 字段分析

```
1. 在构造函数中识别 this->fields.field_N 模式
2. 从元数据获取字段名和类型
3. declare_c_type 定义结构体
4. set_local_variable_type 应用类型
```

---

## 相关资源

- [C++ 重建](cpp-reconstruction.md)
- [分析模式](analysis-patterns.md)
- [反逆向技术](anti-re.md)
- [工具参考](tool-reference.md)
