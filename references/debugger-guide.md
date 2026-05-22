# 调试器使用指南

本文档提供使用 IDA Pro 调试器进行动态分析的方法和技巧。

## 目录

- [启用调试器扩展](#启用调试器扩展)
- [调试器基础操作](#调试器基础操作)
- [断点管理](#断点管理)
- [单步执行](#单步执行)
- [寄存器和内存](#寄存器和内存)
- [调用栈分析](#调用栈分析)
- [条件断点](#条件断点)
- [内存监控](#内存监控)
- [动态分析技巧](#动态分析技巧)
- [实际案例分析](#实际案例分析)

---

## 启用调试器扩展

### 准备工作

**启用调试器扩展**：
- 在 MCP 连接中添加 `?ext=dbg` 参数
- 例如：`http://127.0.0.1:13337/mcp?ext=dbg`

**验证调试器可用**：
```
使用 dbg_start 启动调试器
使用 dbg_regs 查看寄存器
```

### 调试器配置

**目标程序配置**：

1. **设置可执行文件**
   - 在 IDA Pro 中设置调试器
   - 选择调试器类型（本地、远程）

2. **设置参数**
   - 命令行参数
   - 工作目录
   - 环境变量

3. **设置断点**
   - 在入口点设置断点
   - 在关键函数设置断点

---

## 调试器基础操作

### 启动调试器

**使用 dbg_start**：
```python
# 启动调试器
dbg_start()
```

**启动后状态**：
- 程序加载到内存
- 在入口点暂停
- 寄存器初始化

### 继续执行

**使用 dbg_continue**：
```python
# 继续执行
dbg_continue()
```

**执行行为**：
- 从当前位置继续执行
- 遇到断点暂停
- 程序结束时停止

### 运行到地址

**使用 dbg_run_to**：
```python
# 运行到指定地址
dbg_run_to("0x401000")
```

**使用场景**：
- 跳过不感兴趣的代码
- 快速到达目标位置
- 避免单步执行

### 退出调试器

**使用 dbg_exit**：
```python
# 退出调试器
dbg_exit()
```

**退出后状态**：
- 调试会话结束
- 程序终止
- 清理调试状态

---

## 断点管理

### 添加断点

**使用 dbg_add_bp**：
```python
# 添加断点
dbg_add_bp("0x401000")
```

**批量添加断点**：
```python
# 批量添加断点
addresses = ["0x401000", "0x401050", "0x401100"]
for addr in addresses:
    dbg_add_bp(addr)
```

### 列出断点

**使用 dbg_bps**：
```python
# 列出所有断点
breakpoints = dbg_bps()
for bp in breakpoints:
    print(f"断点: {bp['address']}, 启用: {bp['enabled']}")
```

### 删除断点

**使用 dbg_delete_bp**：
```python
# 删除断点
dbg_delete_bp("0x401000")
```

**批量删除断点**：
```python
# 批量删除断点
addresses = ["0x401000", "0x401050", "0x401100"]
for addr in addresses:
    dbg_delete_bp(addr)
```

### 切换断点

**使用 dbg_toggle_bp**：
```python
# 切换断点（启用/禁用）
dbg_toggle_bp({"address": "0x401000", "enabled": False})
```

**批量切换断点**：
```python
# 批量切换断点
breakpoints = [
    {"address": "0x401000", "enabled": False},
    {"address": "0x401050", "enabled": True}
]
for bp in breakpoints:
    dbg_toggle_bp(bp)
```

---

## 单步执行

### 单步进入

**使用 dbg_step_into**：
```python
# 单步进入
dbg_step_into()
```

**执行行为**：
- 执行当前指令
- 如果是函数调用，进入函数
- 暂停在下一个指令

**使用场景**：
- 分析函数调用
- 深入函数内部
- 理解调用链

### 单步跳过

**使用 dbg_step_over**：
```python
# 单步跳过
dbg_step_over()
```

**执行行为**：
- 执行当前指令
- 如果是函数调用，跳过函数
- 暂停在下一个指令

**使用场景**：
- 快速执行
- 跳过不感兴趣的函数
- 专注于高层逻辑

### 单步执行到返回

**使用 dbg_step_until_ret**：
```python
# 单步执行到返回
dbg_step_until_ret()
```

**执行行为**：
- 执行直到函数返回
- 暂停在返回指令

**使用场景**：
- 快速退出函数
- 跳过函数体
- 分析返回值

---

## 寄存器和内存

### 查看寄存器

**使用 dbg_regs**：
```python
# 查看当前线程的寄存器
registers = dbg_regs()
for reg, value in registers.items():
    print(f"{reg}: {value}")
```

**查看所有线程的寄存器**：
```python
# 查看所有线程的寄存器
all_regs = dbg_regs_all()
for tid, regs in all_regs.items():
    print(f"线程 {tid}:")
    for reg, value in regs.items():
        print(f"  {reg}: {value}")
```

**查看特定寄存器**：
```python
# 查看特定寄存器
regs = dbg_regs_named(["eax", "ebx", "ecx"])
for reg, value in regs.items():
    print(f"{reg}: {value}")
```

### 读取内存

**使用 dbg_read**：
```python
# 读取内存
memory = dbg_read([{
    "address": "0x403000",
    "size": 256
}])
for region in memory:
    print(f"地址: {region['address']}")
    print(f"数据: {region['data']}")
```

### 写入内存

**使用 dbg_write**：
```python
# 写入内存
dbg_write([{
    "address": "0x403000",
    "data": "48 65 6C 6C 6F"  # "Hello"
}])
```

**使用场景**：
- 修改数据
- 测试不同输入
- 绕过检查

---

## 调用栈分析

### 查看调用栈

**使用 dbg_stacktrace**：
```python
# 查看调用栈
stacktrace = dbg_stacktrace()
for frame in stacktrace:
    print(f"帧: {frame['frame']}")
    print(f"地址: {frame['address']}")
    print(f"函数: {frame['function']}")
    print(f"模块: {frame['module']}")
    print()
```

**分析调用栈**：
```python
# 分析调用栈
stacktrace = dbg_stacktrace()
print("调用链:")
for frame in reversed(stacktrace):
    print(f"  {frame['function']} @ {frame['address']}")
```

---

## 条件断点

### 设置条件断点

**方法**：

1. **在 IDA Pro 中设置**
   - 右键点击地址
   - 选择"设置断点"
   - 设置条件

2. **使用脚本设置**
   - 在 IDA Python 中设置条件断点
   - 使用 SetBptAttr

**常见条件**：

1. **寄存器条件**
   ```python
   # 当 EAX == 0 时触发
   if GetRegValue("EAX") == 0:
       return True
   ```

2. **内存条件**
   ```python
   # 当内存[0x403000] == 0x90 时触发
   if GetDbgByte(0x403000) == 0x90:
       return True
   ```

3. **计数条件**
   ```python
   # 第 10 次触发
   count = 0
   count += 1
   if count == 10:
       return True
   ```

### 条件断点示例

**示例 1：追踪特定函数调用**
```python
# 追踪特定参数的函数调用
def on_breakpoint():
    param = GetRegValue("ECX")
    if param == 0x12345678:
        print(f"找到目标调用: 参数 = 0x{param:X}")
        return True
    return False
```

**示例 2：追踪内存访问**
```python
# 追踪特定对内存的访问
def on_memory_access():
    addr = GetRegValue("EAX")
    if 0x403000 <= addr <= 0x403100:
        print(f"访问内存: 0x{addr:X}")
        return True
    return False
```

---

## 内存监控

### 内存访问断点

**硬件断点**：

1. **设置读断点**
   ```python
   # 在 IDA Pro 中设置
   # 右键点击地址 -> 硬件断点 -> 读
   ```

2. **设置写断点**
   ```python
   # 在 IDA Pro 中设置
   # 右键点击地址 -> 硬件断点 -> 写
   ```

3. **设置执行断点**
   ```python
   # 在 IDA Pro 中设置
   # 右键点击地址 -> 硬件断点 -> 执行
   ```

**限制**：
- 最多 4 个硬件断点
- 需要硬件支持

### 内存监控脚本

**示例 1：追踪全局变量访问**
```python
# 追踪对象变量的访问
def monitor_global_var():
    addr = 0x403000
    old_value = GetDbgDword(addr)
    
    def on_break():
        new_value = GetDbgDword(addr)
        print(f"全局变量变化: 0x{old_value:X} -> 0x{new_value:X}")
        return False
    
    return on_break
```

**示例 2：追踪缓冲区写入**
```python
# 追踪缓冲区写入
def monitor_buffer_write():
    buffer_addr = 0x403000
    buffer_size = 256
    
    def onWrite(addr, size):
        if buffer_addr <= addr < buffer_addr + buffer_size:
            data = GetDbgBytes(addr, size)
            print(f"写入缓冲区: 地址=0x{addr:X}, 大小={size}, 数据={data}")
    
    return onWrite
```

---

## 动态分析技巧

### 追踪函数调用

**方法**：

1. **在函数入口设置断点**
   ```python
   # 在函数入口设置断点
   dbg_add_bp("0x401000")
   ```

2. **记录调用信息**
   ```python
   def on_function_entry():
       print(f"函数入口: 0x{GetRegValue('EIP'):X}")
       print(f"参数: EAX=0x{GetRegValue('EAX'):X}, ECX=0x{GetRegValue('ECX'):X}")
   ```

3. **追踪调用链**
   ```python
   call_stack = []
   
   def on_function_entry():
       call_stack.append(GetRegValue('EIP'))
   
   def on_function_exit():
       call_stack.pop()
   
   print(f"调用深度: {len(call_stack)}")
   ```

### 追踪数据流

**方法**：

1. **追踪寄存器值**
   ```python
   def trace_register(reg):
       old_value = GetRegValue(reg)
       
       def on_step():
           new_value = GetRegValue(reg)
           if new_value != old_value:
               print(f"{reg} 变化: 0x{old_value:X} -> 0x{new_value:X}")
               old_value = new_value
       
       return on_step
   ```

2. **追踪内存值**
   ```python
   def trace_memory(addr, size):
       old_value = GetDbgBytes(addr, size)
       
       def on_step():
           new_value = GetDbgBytes(addr, size)
           if new_value != old_value:
               print(f"内存变化: 0x{addr:X}, 旧={old_value}, 新={new_value}")
               old_value = new_value
       
       return on_step
   ```

### 验证静态分析

**方法**：

1. **验证函数调用顺序**
   ```python
   # 静态分析预测的调用顺序
   expected_calls = ["func1", "func2", "func3"]
   actual_calls = []
   
   def on_function_call(func_name):
       actual_calls.append(func_name)
   
   # 验证
   if actual_calls == expected_calls:
       print("调用顺序验证成功")
   else:
       print("调用顺序验证失败")
   ```

2. **验证数据转换**
   ```python
   # 验证加密/解密
   plaintext = b"Hello"
   encrypted = encrypt(plaintext)
   decrypted = decrypt(encrypted)
   
   if decrypted == plaintext:
       print("加密/解密验证成功")
   else:
       print("加密/解密验证失败")
   ```

---

## 实际案例分析

### 案例 1：调试加密函数

**目标**：理解加密函数的工作原理

**步骤**：

1. **设置断点**
   ```python
   # 在加密函数入口设置断点
   dbg_add_bp("0x401000")
   ```

2. **启动调试器**
   ```python
   dbg_start()
   ```

3. **单步执行**
   ```python
   # 单步执行，观察寄存器变化
   for i in range(100):
       dbg_step_into()
       regs = dbg_regs()
       print(f"步骤 {i}: EAX=0x{regs['eax']:X}, ECX=0x{regs['ecx']:X}")
   ```

4. **记录中间值**
   ```python
   # 记录加密过程中的中间值
   def on_step():
       regs = dbg_regs()
       print(f"EAX=0x{regs['eax']:X}, EBX=0x{regs['ebx']:X}")
   ```

5. **分析结果**
   ```python
   # 比对输入和输出
   input_data = GetDbgBytes(0x403000, 16)
   output_data = GetDbgBytes(0x403100, 16)
   print(f"输入: {input_data}")
   print(f"输出: {output_data}")
   ```

### 案例 2：调试网络通信

**目标**：理解网络数据包的发送和接收

**步骤**：

1. **在 send 函数设置断点**
   ```python
   dbg_add_bp(send_address)
   ```

2. **记录发送数据**
   ```python
   def on_send():
       # 获取发送缓冲区
       buffer_addr = GetRegValue("ECX")
       buffer_size = GetRegValue("EDX")
       data = GetDbgBytes(buffer_addr, buffer_size)
       print(f"发送数据: {data}")
   ```

3. **在 recv 函数设置断点**
   ```python
   dbg_add_bp(recv_address)
   ```

4. **记录接收数据**
   ```python
   def on_recv():
       # 获取接收缓冲区
       buffer_addr = GetRegValue("ECX")
       buffer_size = GetRegValue("EDX")
       data = GetDbgBytes(buffer_addr, buffer_size)
       print(f"接收数据: {data}")
   ```

5. **分析协议**
   ```python
   # 分析数据包格式
   def analyze_packet(data):
       header = data[:4]
       payload = data[4:]
       print(f"头部: {header}")
       print(f"载荷: {payload}")
   ```

### 案例 3：调试字符串解密

**目标**：解密加密的字符串

**步骤**：

1. **定位解密函数**
   ```python
   # 通过静态分析定位解密函数
   decrypt_func = find_decrypt_function()
   ```

2. **在解密函数设置断点**
   ```python
   dbg_add_bp(decrypt_func)
   ```

3. **记录解密结果**
   ```python
   def on_decrypt():
       # 获取解密后的字符串
       result_addr = GetRegValue("EAX")
       result = GetDbgString(result_addr)
       print(f"解密结果: {result}")
   ```

4. **批量解密**
   ```python
   # 解密所有字符串
   for encrypted_string in encrypted_strings:
       dbg_start()
       dbg_run_to(decrypt_func)
       on_decrypt()
       dbg_exit()
   ```

---

## 工具使用

### 使用 ida-pro-mcp 调试器工具

1. **启动调试器**
   ```
   dbg_start()
   ```

2. **控制执行**
   ```
   dbg_continue()
   dbg_step_into()
   dbg_step_over()
   dbg_run_to(address)
   ```

3. **断点管理**
   ```
   dbg_add_bp(address)
   dbg_delete_bp(address)
   dbg_toggle_bp(address, enabled)
   dbg_bps()
   ```

4. **查看状态**
   ```
   dbg_regs()
   dbg_stacktrace()
   dbg_read(regions)
   dbg_write(regions)
   ```

### 使用 IDA Pro 调试器功能

1. **设置断点**
   - F2 - 切换断点
   - 右键菜单 - 设置断点

2. **单步执行**
   - F7 - 单步进入
   - F8 - 单步跳过
   - F9 - 继续执行

3. **查看寄存器**
   - 寄存器窗口
   - 内存窗口
   - 栈窗口

---

## 最佳实践

### 调试策略

1. **自顶向下**
   - 从入口点开始
   - 逐步深入
   - 理解整体流程

2. **关键点断点**
   - 在关键函数设置断点
   - 在关键数据访问设置断点
   - 在关键决策点设置断点

3. **记录执行**
   - 记录函数调用
   - 记录数据变化
   - 记录决策路径

### 效率技巧

1. **条件断点**
   - 减少断点命中次数
   - 只在特定条件下触发
   - 提高调试效率

2. **硬件断点**
   - 监控内存访问
   - 追踪数据流
   - 发现隐藏逻辑

3. **脚本自动化**
   - 自动化重复任务
   - 批量分析
   - 提高效率

### 注意事项

1. **反调试**
   - 识别反调试检查
   - 绕过或忽略
   - 专注于实际逻辑

2. **多线程**
   - 注意线程同步
   - 理解线程通信
   - 分析竞态条件

3. **异常处理**
   - 注意异常处理
   - 理解错误恢复
   - 分析错误路径

---

## 相关资源

- [加密算法模式识别](crypto-patterns.md)
- [混淆模式识别](obfuscation-patterns.md)
- [协议分析方法](protocol-analysis.md)
- [代码还原指南](code-recovery.md)
- [工具完整参考](tool-reference.md)
