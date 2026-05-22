# 代码还原指南

本文档提供从二进制代码还原到高级语言代码的方法和技巧，重点关注 C# 代码还原。

## 目录

- [识别高级语言特征](#识别高级语言特征)
- [分析类结构](#分析类结构)
- [分析方法实现](#分析方法实现)
- [生成高级语言代码](#生成高级语言代码)
- [C# 代码还原](#c-代码还原)
- [验证和改进](#验证和改进)
- [设计模式识别](#设计模式识别)
- [Go Binary Recovery（Go 二进制还原）](#go-binary-recoverygo-二进制还原)
- [Rust Binary Recovery（Rust 二进制还原）](#rust-binary-recoveryrust-二进制还原)
- [Swift Binary Recovery（Swift 二进制还原）](#swift-binary-recoveryswift-二进制还原)

---

## 识别高级语言特征

### C# 特征

**运行时库引用**：

1. **mscorlib.dll**
   - System.Object
   - System.String
   - System.Array
   - System.Collections

2. **System.Core.dll**
   - System.Linq
   - System.Generic

3. **识别方法**：
   ```
   搜索 mscorlib, System.Core 字符串
   搜索 System.Object, System.String
   查找 .NET 元数据
   ```

**异常处理**：

1. **try-catch-finally 结构**
   - SEH（Structured Exception Handling）
   - 异常表
   - finally 处理器

2. **查找方法**：
   ```
   搜索异常处理相关函数
   分析 SEH 结构
   ```

**垃圾回收**：

1. **GC 相关函数**
   - GC::Collect
   - GC::KeepAlive
   - WeakReference

2. **查找方法**：
   ```
   搜索 GC 相关字符串
   搜索垃圾回收函数
   ```

### C++ 特征

**STL 使用**：

1. **std::string**
   - 基本字符串类
   - 内存管理

2. **std::vector**
   - 动态数组
   - 容器操作

3. **std::map**
   - 关联容器
   - 键值对

4. **查找方法**：
   ```
   搜索 STL 相关符号
   分析模板实例化
   ```

**异常处理**：

1. **C++ 异常**
   - try-catch 结构
   - 异常表
   - 异常对象

2. **查找方法**：
   ```
   搜索异常处理函数
   分析 C++ 异常表
   ```

**RTTI（运行时类型信息）**：

1. **type_info**
   - 类型信息
   - dynamic_cast

2. **查找方法**：
   ```
   搜索 type_info 符号
   搜索 dynamic_cast
   ```

### Java 特征

**JVM 引用**：

1. **jvm.dll**
   - Java 虚拟机
   - JNI 函数

2. **查找方法**：
   ```
   搜索 jvm.dll
   搜索 JNI 函数
   ```

**异常处理**：

1. **Java 异常**
   - try-catch-finally
   - 异常表

2. **查找方法**：
   ```
   搜索异常表
   分析异常处理
   ```

---

## 分析类结构

### 识别构造函数和析构函数

**C# 构造函数**：

1. **.ctor**
   - 实例构造函数
   - 初始化实例字段

2. **.cctor**
   - 静态构造函数
   - 初始化静态字段

3. **查找方法**：
   ```
   搜索 .ctor, .cctor 符号
   分析初始化逻辑
   ```

**C++ 构造函数/析构函数**：

1. **构造函数**
   - 初始化成员变量
   - 调用基类构造函数

2. **析构函数**
   - 释放资源
   - 调用基类析构函数

3. **查找方法**：
   ```
   搜索构造函数符号
   搜索析构函数符号
   分析初始化/清理逻辑
   ```

### 分析虚函数表（vtable）

**C# 虚函数表**：

1. **方法表**
   - 虚方法槽
   - 接口实现

2. **查找方法**：
   ```
   搜索虚函数表
   分析方法槽
   ```

**C++ 虚函数表**：

1. **vptr**
   - 虚表指针
   - 通常在对象偏移 0

2. **vtable**
   - 虚函数指针数组
   - 包含所有虚函数

3. **查找方法**：
   ```
   搜索 vtable 常量
   分析虚函数调用
   ```

### 识别成员变量

**C# 成员变量**：

1. **字段**
   - 实例字段
   - 静态字段

2. **属性**
   - getter/setter
   - 自动属性

3. **查找方法**：
   ```
   分析对象布局
   识别字段访问
   分析属性访问
   ```

**C++ 成员变量**：

1. **成员变量**
   - 实例成员
   - 静态成员

2. **查找方法**：
   ```
   分析对象布局
   识别成员访问
   分析 this 指针使用
   ```

### 重建继承关系

**C# 继承**：

1. **基类**
   - 单继承
   - 接口继承（多接口）

2. **查找方法**：
   ```
   分析类型元数据
   识别基类引用
   ```

**C++ 继承**：

1. **单继承**
   - 基类成员在派生类中

2. **多继承**
   - 多个基类
   - 复杂的内存布局

3. **虚继承**
   - 解决菱形继承
   - 虚基类指针

4. **查找方法**：
   ```
   分析对象布局
   识别基类调用
   分析虚继承
   ```

与其他类的关系

- 组合（has-a）
- 关联（uses）
- 依赖

**查找方法**：
```
分析成员变量类型
分析函数参数类型
分析返回值类型
```

---

## 分析方法实现

### 反编译方法

**步骤**：

1. 使用 `decompile_function` 反编译
2. 分析参数和返回值
3. 理解方法逻辑
4. 识别控制流

**分析要点**：

1. **参数分析**
   - 参数类型
   - 参数用途
   - 参数传递方式

2. **返回值分析**
   - 返回值类型
   - 返回值来源
   - 返回条件

3. **局部变量分析**
   - 变量类型
   - 变量用途
   - 变量生命周期

### 理解方法逻辑

**常见模式**：

1. **条件分支**
   ```c
   if (condition) {
       // 分支 1
   } else {
       // 分支 2
   }
   ```

2. **循环**
   ```c
   for (int i = 0; i < n; i++) {
       // 循环体
   }
   
   while (condition) {
       // 循环体
   }
   ```

3. **异常处理**
   ```c
   try {
       // 可能抛出异常的代码
   } catch (Exception e) {
       // 异常处理
   }
   ```

4. **查找方法**：
   - 分析控制流
   - 识别模式
   - 理解语义

### 识别设计模式

**常见设计模式**：

1. **单例模式**
   ```c
   class Singleton {
   private:
       static Singleton* instance;
       Singleton() {}
   public:
       static Singleton* getInstance() {
           if (instance == nullptr) {
               instance = new Singleton();
           }
           return instance;
       }
   };
   ```

2. **工厂模式**
   ```c
   class Factory {
   public:
       Product* createProduct(int type) {
           switch (type) {
               case TYPE_A:
                   return new ProductA();
               case TYPE_B:
                   return new ProductB();
               default:
                   return nullptr;
           }
       }
   };
   ```

3. **观察者模式**
   ```c
   class Observer {
   public:
       virtual void update() = 0;
   };
   
   class Subject {
   private:
       vector<Observer*> observers;
   public:
       void addObserver(Observer* obs) {
           observers.push_back(obs);
       }
       
       void notify() {
           for (auto obs : observers) {
               obs->update();
           }
       }
   };
   ```

4. **查找方法**：
   - 分析类关系
   - 识别模式
   - 参见 [设计模式识别](#设计模式识别)

---

## 生成高级语言代码

### 选择目标语言

**常见目标语言**：

1. **C#**
   - .NET 应用
   - Unity 游戏

2. **C++**
   - 原生应用
   - 游戏引擎

3. **Java**
   - Android 应用
   - 跨平台应用

### 生成类定义

**C# 类定义示例**：

```csharp
public class MyClass {
    // 字段
    private int field1;
    private string field2;
    
    // 属性
    public int Property1 {
        get { return field1; }
        set { field1 = value; }
    }
    
    // 构造函数
    public MyClass() {
        field1 = 0;
        field2 = "";
    }
    
    // 方法
    public void Method1(int param) {
        // 方法实现
    }
    
    public string Method2() {
        // 方法实现
        return "";
    }
}
```

**C++ 类定义示例**：

```cpp
class MyClass {
private:
    int field1;
    std::string field2;
    
public:
    // 构造函数
    MyClass() : field1(0), field2("") {}
    
    // 析构函数
    ~MyClass() {}
    
    // 方法
    void method1(int param) {
        // 方法实现
    }
    
    std::string method2() {
        // 方法实现
        return "";
    }
};
```

### 生成方法实现

**步骤**：

1. 理解方法逻辑
2. 转换为目标语言语法
3. 添加必要的注释
4. 处理异常和错误

**示例**：

**原始代码（反编译）**：
```c
void __thiscall MyClass::method1(MyClass *this, int param) {
    int local1;
    
    local1 = this->field1 + param;
    if (local1 > 100) {
        this->field1 = local1;
    } else {
        this->field1 = 0;
    }
}
```

**还原为 C#**：
```csharp
public void Method1(int param) {
    int local1 = field1 + param;
    if (local1 > 100) {
        field1 = local1;
    } else {
        field1 = 0;
    }
}
```

**还原为 C++**：
```cpp
void MyClass::method1(int param) {
    int local1 = field1 + param;
    if (local1 > 100) {
        field1 = local1;
    } else {
        field1 = 0;
    }
}
```

### 添加文档注释

**C# 文档注释**：

```csharp
/// <summary>
/// 执行方法 1
/// </summary>
/// <param name="param">参数说明</param>
public void Method1(int param) {
    // 方法实现
}
```

**C++ 文档注释**：

```cpp
/**
 * @brief 执行方法 1
 * @param param 参数说明
 */
void method1(int param) {
    // 方法实现
}
```

---

## C# 代码还原

### 识别 .NET 元数据

**元数据表**：

1. **TypeDef 表**
   - 类型定义
   - 基类
   - 接口

2. **MethodDef 表**
   - 方法定义
   - 方法签名
   - 方法实现

3. **FieldDef 表**
   - 字段定义
   - 字段类型
   - 字段属性

4. **查找方法**：
   ```
   分析 .NET 元数据
   识别类型、方法、字段
   ```

### 还原 C# 类型

**基本类型映射**：

| .NET 类型 | C# 类型 |
|-----------|---------|
| System.Void | void |
| System.Boolean | bool |
| System.Byte | byte |
| System.SByte | sbyte |
| System.Char | char |
| System.Int16 | short |
| System.UInt16 | ushort |
| System.Int32 | int |
| System.UInt32 | uint |
| System.Int64 | long |
| System.UInt64 | ulong |
| System.Single | float |
| System.Double | double |
| System.String | string |
| System.Object | object |

### 还原 C# 方法

**方法签名**：

1. **实例方法**
   ```csharp
   public void Method(int param);
   ```

2. **静态方法**
   ```csharp
   public static void StaticMethod(int param);
   ```

3. **虚方法**
   ```csharp
   public virtual void VirtualMethod(int param);
   ```

4. **重写方法**
   ```csharp
   public override void OverrideMethod(int param);
   ```

**访问修饰符**：

| 修饰符 | 说明 |
|---------|------|
| public | 公共访问 |
| private | 私有访问 |
| protected | 保护访问 |
| internal | 程序集内访问 |

### 还原 C# 属性

**属性模式**：

1. **自动属性**
   ```csharp
   public int Property { get; set; }
   ```

2. **只读属性**
   ```csharp
   public int Property { get; }
   ```

3. **带逻辑的属性**
   ```csharp
   private int field;
   public int Property {
       get { return field; }
       set { field = value; }
   }
   ```

### 还原 C# 事件

**事件模式**：

```csharp
public event EventHandler MyEvent;

// 触发事件
protected virtual void OnMyEvent(EventArgs e) {
    MyEvent?.Invoke(this, e);
}
```

---

## 验证和改进

### 对比原始逻辑

**步骤**：

1. 对比反编译代码和还原代码
2. 检查逻辑一致性
3. 验证控制流
4. 检查数据流

**检查要点**：

- 变量使用
- 控制流结构
- 函数调用
- 返回值

### 检查遗漏部分

**常见遗漏**：

1. **异常处理**
   - try-catch 块
   - finally 块

2. **资源管理**
   - using 语句
   - IDisposable 实现

3. **异步操作**
   - async/await
   - Task

4. **泛型**
   - 泛型类型
   - 泛型方法

### 改进代码可读性

**改进方法**：

1. **命名改进**
   - 使用有意义的名称
   - 遵循命名约定

2. **代码结构**
   - 拆分长方法
   - 提取重复代码



3. **注释添加**
   - 添加文档注释
   - 添加实现说明
   - 添加 TODO 标记

4. **代码格式**
   - 统一缩进
   - 统一空格
   - 统一换行

### 添加文档注释

**注释内容**：

1. **类注释**
   - 类的用途
   - 类的使用方法
   - 类的注意事项

2. **方法注释**
   - 方法的功能
   - 参数说明
   - 返回值说明
   - 异常说明

3. **字段注释**
   - 字段的用途
   - 字段的取值范围
   - 字段的注意事项

---

## 设计模式识别

### 单例模式

**特征**：

1. 私有构造函数
2. 静态实例
3. 公共访问方法

**还原示例**：

```csharp
public class Singleton {
    private static Singleton instance;
    private Singleton() {}
    
    public static Singleton Instance {
        get {
            if (instance == null) {
                instance = new Singleton();
            }
            return instance;
        }
    }
}
```

### 工厂模式

**特征**：

1. 工厂类
2. 创建方法
3. 产品类

**还原示例**：

```csharp
public interface IProduct {
    void Use();
}

public class ProductA : IProduct {
    public void Use() {
        // 产品 A 的使用
    }
}

public class ProductB : IProduct {
    public void Use() {
        // 产品 B 的使用
    }
}

public class Factory {
    public static IProduct CreateProduct(string type) {
        switch (type) {
            case "A":
                return new ProductA();
            case "B":
                return new ProductB();
            default:
                throw new ArgumentException("Invalid type");
        }
    }
}
```

### 观察者模式

**特征**：

1. 观察者接口
2. 主题类
3. 通知机制

**还原示例**：

```csharp
public interface IObserver {
    void Update();
}

public class Subject {
    private List<IObserver> observers = new List<IObserver>();
    
    public void Attach(IObserver observer) {
        observers.Add(observer);
    }
    
    public void Detach(IObserver observer) {
        observers.Remove(observer);
    }
    
    public void Notify() {
        foreach (var observer in observers) {
            observer.Update();
        }
    }
}
```

### 策略模式

**特征**：

1. 策略接口
2. 具体策略类
3. 上下文类

**还原示例**：

```csharp
public interface IStrategy {
    void Execute();
}

public class StrategyA : IStrategy {
    public void Execute() {
        // 策略 A 的执行
    }
}

public class StrategyB : IStrategy {
    public void Execute() {
        // 策略 B 的执行
    }
}

public class Context {
    private IStrategy strategy;
    
    public Context(IStrategy strategy) {
        this.strategy = strategy;
    }
    
    public void ExecuteStrategy() {
        strategy.Execute();
    }
}
```

---

## 工具使用

### 使用 ida-pro-mcp 工具

1. **反编译函数**
   ```
   decompile_function(address)
   ```

2. **分析类型**
   ```
   infer_types(address)
   ```

3. **查找引用**
   ```
   get_xrefs_to(address)
   ```

4. **重命名**
   ```
   rename_function(address, name)
   rename_local_variable(func_addr, old_name, new_name)
   ```

### 使用辅助脚本

1. **结构体构建**
   ```
   scripts/07_struct_builder.py
   ```

2. **模式识别**
   ```
   scripts/03_pattern_finder.py
   ```

---

## 最佳实践

### 还原策略

1. **自顶向下**
   - 先还原类结构
   - 再还原方法
   - 最后还原细节

2. **迭代改进**
   - 初步还原
   - 深入分析
   - 改进代码

3. **验证优先**
   - 验证逻辑
   - 验证行为
   - 验证完整性

### 代码质量

1. **可读性**
   - 清晰的命名
   - 适当的注释
   - 良好的格式

2. **可维护性**
   - 模块化设计
   - 清晰的结构
   - 完整的文档

3. **正确性**
   - 逻辑正确
   - 行为一致
   - 无遗漏

### 注意事项

1. **优化版本**
   - 内联函数
   - 循环展开
   - 常量传播

2. **混淆版本**
   - 控制流混淆
   - 字符串加密
   - 名称混淆

3. **复杂特性**
   - 异步操作
   - 泛型
   - 反射

---

## Go Binary Recovery（Go 二进制还原）

### 检测 Go 二进制

1. **特征字符串与符号**
   - `runtime.goexit`、`runtime.main`、`go.buildid` 字符串
   - 大量 `runtime.` 前缀符号
   - `main.main` 作为程序入口（被 `runtime.main` 调用）

2. **识别方法**
   ```
   使用 list_strings_filter 搜索 "go.buildid"
   使用 list_strings_filter 搜索 "runtime."
   使用 list_functions 查找 runtime.main
   ```

### 核心运行时结构

| 结构 | 说明 |
|------|------|
| goroutine | 轻程，由 runtime 管理 |
| channel | 通道，goroutine 间通信 |
| interface | itab 结构，方法集 + 类型信息 |
| defer | 延迟调用链表 |
| panic/recover | 异常处理机制 |

### goroutine 识别

- **创建**：`runtime.newproc` — 创建新 goroutine
- **退出**：`runtime.goexit` — goroutine 退出
- **调度**：`runtime.schedule`、`runtime.gosched`
- **分析要点**：
  - `runtime.newproc` 的参数包含函数指针，即 goroutine 入口
  - 使用 `get_xrefs_to` 查找所有 `runtime.newproc` 调用
  - 提取每个调用的函数指针参数，即为 goroutine 执行函数

### channel 操作

| 操作 | 运行时函数 | 说明 |
|------|-----------|------|
| 发送 | `runtime.chansend` | 向 channel 发送数据 |
| 接收 | `runtime.chanrecv` | 从 channel 接收数据 |
| 关闭 | `runtime.closechan` | 关闭 channel |
| 创建 | `runtime.makechan` | 创建 channel |

- channel 结构体：
  ```go
  type hchan struct {
      qcount   uint    // 队列中元素数量
      dataqsiz uint    // 环形队列大小
      buf      unsafe.Pointer // 环形队列指针
      elemsize uint16  // 元素大小
      closed   uint32  // 是否关闭
      sendx    uint    // 发送索引
      recvx    uint    // 接收索引
      sendq    waitq   // 等待发送的 goroutine 队列
      recvq    waitq   // 等待接收的 goroutine 队列
      lock     mutex   // 互斥锁
  }
  ```

### interface 与 itab

- **itab 结构**：接口类型 → 具体类型的方法映射
  ```go
  type itab struct {
      inter *interfacetype  // 接口类型
      _type *_type         // 具体类型
      fun   [1]uintptr     // 方法表（变长）
  }
  ```
- **interface 值**：`{itab_ptr, data_ptr}` — 胖指针（fat pointer）
- **类型断言**：通过 itab 查找方法表

### Go 字符串与切片

- **Go string**：`{ptr, len}` — 不是 null 终止！
  ```go
  type stringStruct struct {
      str unsafe.Pointer  // 字符串数据指针
      len int             // 长度
  }
  ```
- **Go slice**：`{ptr, len, cap}`
  ```go
  type slice struct {
      ptr unsafe.Pointer  // 底层数组指针
      len int             // 长度
      cap int             // 容量
  }
  ```
- **注意**：Go 字符串比较用 `runtime.cmpstring`，而非 C 的 strcmp

### defer/panic/recover

| 机制 | 运行时函数 | 说明 |
|------|-----------|------|
| defer | `runtime.deferproc` | 注册延迟调用 |
| panic | `runtime.gopanic` | 触发 panic |
| recover | `runtime.gorecover` | 恢复 panic |

- defer 链表挂在 goroutine 结构体上
- panic 沿着 defer 链表执行，遇到 recover 停止

### Go 1.17+ ABI 变化

- **ABI0**（栈调用约定）：Go 1.16 及之前，所有参数通过栈传递
- **ABI1**（寄存器调用约定）：Go 1.17+，整数/浮点参数优先通过寄存器传递
  - AMD64：rax, rbx, rcx, rdi, rsi, r8-r15 传递整数
  - AMD64：xmm0-xmm14 传递浮点
  - 超出部分仍通过栈传递
- **影响**：函数签名推断需要考虑 ABI 版本
- **识别**：Go 版本可通过 `runtime.buildVersion` 字符串获取

### pclntab（程序计数器行号表）

- **功能**：记录 PC → 函数/文件/行号的映射
- **用途**：
  - 确定函数边界（即使符号被 strip）
  - 恢复函数名
  - 恢复源文件和行号
- **结构**：
  - pclntab header：magic, minLC, ptrSize, nfunc, nfiles
  - functab：函数 PC 范围 + functab 偏移
  - functab entry：函数名、文件名、行号表
- **分析要点**：
  - 即使 strip 后，pclntab 通常仍保留（Go 默认嵌入）
  - 可通过 pclntab 恢复所有函数名和边界

### Go 类型信息

- **runtime.typelinks**：所有类型的指针数组
- **reflect 类型**：`reflect.Type` 接口，基于 `runtime._type` 结构
- **_type 结构**：
  ```go
  type _type struct {
      size       uintptr  // 类型大小
      ptrdata    uintptr  // 包含指针的前缀长度
      hash       uint32   // 类型哈希
      tflag      uint8    // 标志位
      align      uint8    // 对齐
      fieldAlign uint8    // 字段对齐
      kind       uint8    // 类型种类
      equal      func(unsafe.Pointer, unsafe.Pointer) bool
      gcdata     *byte    // GC 数据
      name       int      // 名称偏移
      ptrToThis  int      // 指向此类型的指针类型偏移
  }
  ```

### IDA 分析策略

```
1. 使用 list_strings_filter 搜索 "runtime." 确认 Go 二进制
2. 使用 list_strings_filter 搜索 "go.buildid" 获取版本
3. 使用 get_function_by_name 查找 runtime.main → 找到 main.main
4. 使用 get_xrefs_to 查找 runtime.newproc 调用 → 识别 goroutine
5. 使用 decompile_function 分析关键函数
6. 注意 Go string/slice 的内存布局，正确设置类型
7. 利用 pclntab 恢复 strip 后的函数名
```

---

## Rust Binary Recovery（Rust 二进制还原）

### 检测 Rust 二进制

1. **特征符号**（mangled 名称）
   - `core::ops`、`alloc::raw_vec`、`alloc::alloc` 前缀
   - `<T as core::fmt::Debug>::fmt` — trait 实现
   - `core::panicking::panic_fmt` — panic 处理
   - `std::rt::lang_start` — Rust 入口

2. **识别方法**
   ```
   使用 list_strings_filter 搜索 "core::ops"
   使用 list_strings_filter 搜索 "alloc::raw_vec"
   使用 list_functions 查找 core::panicking 符号
   ```

### 名称反混淆（Demangling）

- Rust 使用与 C++ 类似的 mangling 方案，但有差异
- **工具**：
  - `rustc-demangle`：Rust 专用 demangler
  - `llvm-demangle`（llvm-cxxfilt）：也支持 Rust
  - IDA 内置 demangler 对部分 Rust 符号有效
- **Mangled 示例**：
  ```
  _ZN4core3str21_$LT$impl$u20$SliceConvert$GT$9as_bytes17hf1a2b3c4d5e6f7a8E
  → core::str::<impl SliceConvert>::as_bytes
  ```

### Panic 处理

| 函数 | 说明 |
|------|------|
| `core::panicking::panic` | 基础 panic |
| `core::panicking::panic_fmt` | 格式化 panic |
| `core::panicking::panic_bounds_check` | 索引越界 panic |
| `std::panicking::begin_panic` | std 层 panic |
| `core::result::unwrap_failed` | unwrap 失败 panic |

- Rust 默认 abort on panic（release 模式），可能无 unwind 信息

### Result/Option 枚举

- **Option<T>**：
  ```rust
  enum Option<T> {
      None,    // discriminant = 0
      Some(T), // discriminant = 1
  }
  ```
  - 内存布局：discriminant（tag）在偏移 0，payload 紧随其后
  - `None`：仅 tag = 0，无 payload
  - `Some(T)`：tag = 1 + T 的数据

- **Result<T, E>**：
  ```rust
  enum Result<T, E> {
      Ok(T),   // discriminant = 0
      Err(E),  // discriminant = 1
  }
  ```
  - 内存布局与 Option 类似，tag 在偏移 0

- **识别特征**：
  - 函数返回值包含 tag + payload
  - match 语句编译为对 tag 的 switch

### Trait 对象（Fat Pointer）

- **Trait object** = 胖指针（fat pointer）：
  ```
  {data_ptr, vtable_ptr}
  ```
  - `data_ptr`：指向具体类型实例的数据
  - `vtable_ptr`：指向虚函数表（vtable）
- **vtable 布局**：
  ```
  vtable[0] = drop_in_place  // 析构函数
  vtable[1] = size           // 类型大小
  vtable[2] = align          // 对齐
  vtable[3+] = method_ptrs   // 方法指针
  ```
- **与 C++ 虚函数表的区别**：Rust vtable 包含 size/align，C++ vtable 不包含

### Rust 字符串

- **String**：等同于 `Vec<u8>` = `{ptr, len, cap}`
  ```rust
  struct String {
      ptr: *mut u8,   // 堆分配的 UTF-8 数据
      len: usize,     // 长度（字节数）
      cap: usize,     // 容量（字节数）
  }
  ```
- **&str**（字符串切片）：`{ptr, len}` — 无 cap，不可变
  ```rust
  struct &str {
      ptr: *const u8, // 指向 UTF-8 数据（可能在静态区）
      len: usize,     // 长度（字节数）
  }
  ```
- **注意**：Rust 字符串是 UTF-8 编码，不是 null 终止

### Monomorphization（单态化）

- **原理**：泛型函数在编译时为每种具体类型生成一份专用副本
- **影响**：
  - 二进制中存在大量同名但不同类型参数的函数
  - 代码膨胀（code bloat）
  - 符号名中包含具体类型信息（mangled name）
- **示例**：
  ```
  Vec<i32>::push  → _ZN4alloc5vec12Vec$LT$i32$GT$4push17h...E
  Vec<u8>::push   → _ZN4alloc5vec12Vec$LT$u8$GT$4push17h...E
  ```
- **分析要点**：
  - 同一泛型函数的不同单态化版本语义相同，仅类型不同
  - 分析一个实例即可理解泛型逻辑

### IDA 分析策略

```
1. 使用 list_strings_filter 搜索 "core::" 确认 Rust 二进制
2. 使用 list_functions 查找 mangled 符号，使用 demangler 还原名称
3. 识别 panic 函数，理解错误处理路径
4. 注意 Result/Option 的 tag+payload 布局
5. 识别 trait object 的 fat pointer（data + vtable）
6. 注意 String = {ptr, len, cap}，&str = {ptr, len}
7. 利用单态化：分析一个实例理解泛型
```

---

## Swift Binary Recovery（Swift 二进制还原）

### 检测 Swift 二进制

1. **特征符号**
   - `$s` 前缀的 mangled 符号（Swift name mangling）
   - `$sSo` 前缀：Objective-C 类桥接
   - `$sSa`：Array 类型
   - `$sSb`：Bool 类型
   - `$sSS`：String 类型

2. **识别方法**
   ```
   使用 list_strings_filter 搜索 "$s"
   使用 list_functions 查找 $s 前缀符号
   使用 list_strings_filter 搜索 "Swift" 段名
   ```

### Swift Name Mangling

- **Mangling 方案**：以 `$s` 开头，与 C++/Rust 不同
- **示例**：
  ```
  $s4Main4ViewC4bodyQrvg  → Main.View.body getter
  $s4Main4ViewC4bodyQrvgS  → Main.View.body setter
  $s4Main4ViewC4bodyQrvpS  → Main.View.body modifier
  ```
- **Demangling**：`swift demangle` 命令行工具
- **IDA 处理**：部分版本 IDA 支持 Swift demangling

### Swift Metadata

1. **Type Metadata Records**
   - 每个类型都有对应的 metadata 记录
   - 包含：类型大小、字段布局、父类信息、泛型参数
   - 位于 `__swift5_types` 段或 `__DATA.__swift5_types` 节

2. **Protocol Witness Tables**
   - 类似 C++ vtable，但用于 protocol（协议/接口）
   - 每个类型对每个 protocol 一致性有一个 witness table
   - 位于 `__swift5_protos` 段

3. **Field Descriptors**
   - 记录类型的字段名和偏移
   - 位于 `__swift5_fieldmd` 段
   - 可用于恢复结构体字段名

### Swift 调用约定

- **与 C 的主要区别**：
  - ARM64：前 8 个整数参数在 x0-x7（与 C 类似），但返回值处理不同
  - Swift context 参数：泛型/闭包的 context 通过特定寄存器传递
  - 间接返回：大返回值通过隐式指针参数返回（x8/arm64）

- **关键点**：
  - Swift 方法有隐式 `self` 参数
  - mutating 方法的 `self` 是 `inout`（按引用传递）
  - 泛型函数额外传递 metadata/witness table 参数

### Optional 与 Enum

- **Optional<T>**：
  ```swift
  enum Optional<T> {
      case none      // tag = 0
      case some(T)   // tag = 1
  }
  ```
  - 内存布局：payload + tag byte（tag 在 payload 之后）
  - `.none`：tag = 0，payload 未初始化
  - `.some(T)`：T 的数据 + tag = 1

- **通用 Enum**：
  ```swift
  enum Result<T, E> {
      case success(T)  // tag = 0
      case failure(E)  // tag = 1
  }
  ```
  - tag byte 在 payload 之后（与 Rust 不同！Rust tag 在前面）
  - 多 payload case 时 tag 可能是多个 byte

### Swift 类（Class）

- **类实例内存布局**：
  ```
  offset 0:  metadata_ptr   // 指向类型 metadata
  offset 8:  refcount       // 引用计数（strong + weak）
  offset 16: field_0        // 第一个字段
  offset 24: field_1        // 第二个字段
  ...
  ```
- **metadata 指针**：每个 Swift 类实例的偏移 0 处是指向类型 metadata 的指针
- **引用计数**：Swift 使用 ARC（Automatic Reference Counting）
  - `swift_retain`：增加强引用计数
  - `swift_release`：减少强引用计数
  - `swift_weakInit`/`swift_weakDestroy`：弱引用操作

- **与 Objective-C 的关系**：
  - 继承自 NSObject 的 Swift 类兼容 ObjC runtime
  - 纯 Swift 类不兼容 ObjC，无 isa 指针（用 metadata 替代）

### IDA 分析策略

```
1. 使用 list_strings_filter 搜索 "$s" 确认 Swift 二进制
2. 使用 list_functions 查找 Swift mangled 符号
3. 使用 swift demangle 或手动还原函数名
4. 分析 __swift5_types 段获取类型信息
5. 分析 __swift5_fieldmd 段获取字段名
6. 注意 Swift 类实例：offset 0 = metadata ptr，offset 8 = refcount
7. 注意 Optional/Enum 的 tag 在 payload 之后
8. 注意 Swift 调用约定与 C 的差异
```

---

## 相关资源

- [C# / IL2CPP 重建](csharp-il2cpp-reconstruction.md)
- [C++ 重建](cpp-reconstruction.md)
- [加密算法模式识别](crypto-patterns.md)
- [混淆模式识别](obfuscation-patterns.md)
- [协议分析方法](protocol-analysis.md)
- [调试器使用指南](debugger-guide.md)
- [工具完整参考](tool-reference.md)
