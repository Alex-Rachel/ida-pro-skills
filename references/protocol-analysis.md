# 网络协议分析方法指南

本文档提供网络协议逆向分析的方法和技巧，帮助理解和重建网络通信协议。

## 目录

- [识别网络功能](#识别网络功能)
- [分析数据发送](#分析数据发送)
- [分析数据接收](#分析数据接收)
- [重建协议结构](#重建协议结构)
- [加密通信分析](#加密通信分析)
- [序列化格式识别](#序列化格式识别)
- [协议状态机分析](#协议状态机分析)
- [实际案例分析](#实际案例分析)
- [TLV (Type-Length-Value) 深度分析](#tlv-type-length-value-深度分析)
- [具体协议重建示例](#具体协议重建示例)
- [序列化格式签名](#序列化格式签名)
- [压缩层检测](#压缩层检测)

---

## 识别网络功能

### 搜索网络 API 调用

**Windows Socket API**：
- `socket`, `connect`, `send`, `recv`
- `WSASocket`, `WSAConnect`, `WSASend`, `WSARecv`
- `sendto`, `recvfrom`
- `closesocket`

**WinHTTP API**：
- `WinHttpOpen`, `WinHttpConnect`
- `WinHttpOpenRequest`, `WinHttpSendRequest`
- `WinHttpReceiveResponse`, `WinHttpReadData`

**WinINet API**：
- `InternetOpen`, `InternetConnect`
- `HttpOpenRequest`, `HttpSendRequest`
- `InternetReadFile`

**libcurl**：
- `curl_easy_init`, `curl_easy_setopt`
- `curl_easy_perform`

**查找方法**：
```
使用 list_imports 查看导入
使用 get_xrefs_to 查找调用位置
```

### 搜索网络相关字符串

**常见字符串**：
- URL 和域名
- IP 地址
- 端口号
- 协议名称（HTTP, HTTPS, TCP, UDP）
- User-Agent
- Content-Type

**查找方法**：
```
使用 list_strings_filter 搜索模式
搜索 "http", "https", "://"
搜索 "127.0.0.1", "localhost"
搜索 "80", "443", "8080"
```

### 定位网络函数

**步骤**：

1. 对网络 API 使用 `get_xrefs_to`
2. 分析调用这些 API 的函数
3. 理解网络操作的上下文
4. 识别网络函数的调用链

**示例**：
```python
# 查找所有 send 调用
send_xrefs = get_xrefs_to(send_address)

# 分析每个调用位置
for xref in send_xrefs:
    func = get_function_by_address(xref)
    decompile = decompile_function(func.address)
    # 分析发送前的数据处理
```

---

## 分析数据发送

### 定位 send/WSASend 调用

**步骤**：

1. 使用 `get_xrefs_to` 查找所有 send 调用
2. 反编译调用 send 的函数
3. 分析发送前的数据处理

**分析要点**：

1. **数据来源**
   - 字符串常量
   - 缓冲区
   - 结构体
   - 函数返回值

2. **数据处理**
   - 序列化
   - 加密
   - 压缩
   - 编码（Base64, Hex等）

3. **数据格式**
   - 固定长度
   - 变长字段
   - TLV（Type-Length-Value）
   - 自定义格式

### 分析序列化逻辑

**常见序列化方法**：

1. **手动序列化**
   ```c
   // 手动构建数据包
   char buffer[1024];
   int offset = 0;
   
   // 写入头部
   memcpy(buffer + offset, &header, sizeof(header));
   offset += sizeof(header);
   
   // 写入数据
   memcpy(buffer + offset, data, data_len);
   offset += data_len;
   
   // 发送
   send(sock, buffer, offset, 0);
   ```

2. **使用库序列化**
   - Protobuf
   - JSON
   - XML
   - MessagePack

**分析方法**：
- 追踪数据构建过程
- 识别序列化库调用
- 理解数据结构

### 分析加密逻辑

**常见加密方法**：

1. **对称加密**
   - AES
   - DES
   - RC4

2. **非对称加密**
   - RSA
   - ECC

3. **自定义加密**
   - XOR
   - 自定义算法

**分析方法**：
- 识别加密函数调用
- 分析密钥来源
- 理解加密模式
- 参见 [crypto-patterns.md](crypto-patterns.md)

### 分析压缩逻辑

**常见方法**：

1. **zlib**
   - `compress`, `uncompress`
   - `compress2`, `uncompress2`

2. **自定义压缩**
   - RLE（Run-Length Encoding）
   - LZ77/LZ78
   - Huffman 编码

**分析方法**：
- 识别压缩函数调用
- 分析压缩参数
- 理解压缩格式

---

## 分析数据接收

### 定位 recv/WSARecv 调用

**步骤**：

1. 使用 `get_xrefs_to` 查找所有 recv 调用
2. 反编译调用 recv 的函数
3. 分析接收后的数据处理

**分析要点**：

1. **接收缓冲区**
   - 大小
   - 类型
   - 分配方式

2. **数据处理**
   - 解密
   - 解压
   - 反序列化
   - 解码

3. **处理逻辑**
   - 消息分发
   - 命令处理
   - 回调函数

### 分析消息分发

**常见模式**：

1. **Switch-Case 分发**
   ```c
   void handle_message(char* data, int len) {
       int msg_type = *(int*)data;
       
       switch (msg_type) {
           case MSG_LOGIN:
               handle_login(data);
               break;
           case MSG_LOGOUT:
               handle_logout(data);
               break;
           // ... 更多消息类型
       }
   }
   ```

2. **函数指针表**
   ```c
   typedef void (*handler_t)(char*, int);
   handler_t handlers[] = {
       handle_login,
       handle_logout,
       // ... 更多处理函数
   };
   
   void handle_message(char* data, int len) {
       int msg_type = *(int*)data;
       handlers[msg_type](data, len);
   }
   ```

3. **查找方法**
   - 分析 recv 后的代码
   - 识别消息类型提取
   - 查找分发逻辑

### 分析命令处理

**步骤**：

1. 识别消息处理函数
2. 反编译处理函数
3. 分析参数解析
4. 理解命令逻辑

**分析要点**：

- 命令参数格式
- 命令执行逻辑
- 响应生成
- 错误处理

---

## 重建协议结构

### 分析数据包格式

**步骤**：

1. **识别头部**
   - 固定长度头部
   - 魔数/签名
   - 版本号
   - 消息类型
   - 数据长度
   - 校验和/签名

2. **识别载荷**
   - 变长数据
   - 嵌套结构
   - TLV 格式

3. **识别尾部**
   - 校验和
   - 签名
   - 填充

**示例**：
```
+------------------+
| 魔数 (4 bytes)   |
+------------------+
| 版本 (1 byte)    |
+------------------+
| 消息类型 (1 byte)|
+------------------+
| 数据长度 (4 bytes)|
+------------------+
| 载荷 (变长)      |
+------------------+
| 校验和 (4 bytes) |
+------------------+
```

### 识别消息类型

**步骤**：

1. 提取消息类型常量
2. 分析每种消息的处理函数
3. 理解消息格式
4. 记录消息定义

**查找方法**：
```
使用 list_globals 查找常量
使用 list_strings_filter 搜索消息名称
使用 get_xrefs_to 查找引用
```

### 识别字段类型

**常见字段类型**：

1. **基本类型**
   - 整数（8/16/32/64 位）
   - 浮点数
   - 布尔值

2. **字符串**
   - 定长字符串
   - 变长字符串（以 NULL 结尾）
   - 长度前缀字符串

3. **数组**
   - 定长数组
   - 变长数组（长度前缀）
   - 以 NULL 结尾的数组

4. **结构体**
   - 嵌套结构体
   - 联合体

**分析方法**：
- 分析数据访问模式
- 识别类型转换
- 使用 `set_local_variable_type` 设置类型

### 重建协议文档

**文档结构**：

1. **概述**
   - 协议名称
   - 协议版本
   - 传输层（TCP/UDP）
   - 端口号

2. **数据包格式**
   - 头部结构
   - 载荷结构
   - 尾部结构

3. **消息类型**
   - 消息 ID
   - 消息名称
   - 消息格式
   - 处理逻辑

4. **字段定义**
   - 字段名称
   - 字段类型
   - 字段大小
   - 字段说明

---

## 加密通信分析

### 识别加密层

**常见加密层**：

1. **传输层加密**
   - TLS/SSL
   - 使用 OpenSSL、Schannel

2. **应用层加密**
   - 自定义加密
   - 对称加密
   - 非对称加密

**查找方法**：
```
搜索 SSL/TLS API
搜索加密函数调用
分析密钥交换
```

### 分析密钥交换

**常见方法**：

1. **预共享密钥**
   - 硬编码密钥
   - 配置文件

2. **密钥交换协议**
   - Diffie-Hellman
   - RSA 密钥传输
   - ECDH

3. **查找方法**
   - 分析握手过程
   - 识别密钥交换 API
   - 追踪密钥来源

### 分析加密数据

**步骤**：

1. 识别加密函数
2. 分析加密参数
3. 理解加密模式
4. 尝试解密

**工具**：
- Wireshark（抓包）
- IDA Pro（静态分析）
- 调试器（动态分析）

---

## 序列化化格式识别

### Protobuf

**特征**：
- 使用 protobuf 库
- 消息定义文件（.proto）
- TLV 格式
- Varint 编码

**查找方法**：
```
搜索 protobuf 相关字符串
搜索 ParseFromArray, SerializeToArray
```

### JSON

**特征**：
- 使用 JSON 库
- 文本格式
- 键值对结构

**查找方法**：
```
搜索 JSON 相关字符串
搜索 json_parse, json_dumps
```

### MessagePack

**特征**：
- 二进制格式
- 紧凑编码
- 类型前缀

**查找方法**：
```
搜索 msgpack 相关字符串
搜索 msgpack_pack, msgpack_unpack
```

---

## 协议状态机分析

### 识别状态机

**常见模式**：

1. **枚举状态**
   ```c
   enum State {
       STATE_DISCONNECTED,
       STATE_CONNECTING,
       STATE_CONNECTED,
       STATE_AUTHENTICATED,
       // ... 更多状态
   };
   ```

2. **状态转换**
   ```c
   void handle_event(Event event) {
       switch (current_state) {
           case STATE_DISCONNECTED:
               if (event == EVENT_CONNECT) {
                   connect();
                   current_state = STATE_CONNECTING;
               }
               break;
           // ... 更多状态转换
       }
   }
   ```

3. **查找方法**
   - 搜索状态枚举
   - 分析状态转换逻辑
   - 识别事件处理

### 分析握手流程

**常见握手**：

1. **TCP 三次握手**
   - SYN
   - SYN-ACK
   - ACK

2. **应用层握手**
   - 客户端发送 Hello
   - 服务器响应 Hello
   - 客户端发送认证
   - 服务器响应认证结果

**分析方法**：
- 使用调试器跟踪握手
- 记录数据包
- 分析握手逻辑

---

## 实际案例分析

### 案例 1：分析自定义 TCP 协议

**步骤**：

1. **识别网络功能**
   ```
   搜索 socket, connect, send, recv
   定位网络函数
   ```

2. **分析数据发送**
   ```
   定位 send 调用
   分析发送前的数据处理
   识别序列化逻辑
   ```

3. **分析数据接收**
   ```
   定位 recv 调用
   分析接收后的数据处理
   识别消息分发
   ```

4. **重建协议结构**
   ```
   分析数据包格式
   识别消息类型
   定义字段结构
   ```

5. **生成协议文档**
   ```
   记录协议结构
   记录消息类型
   提供实现建议
   ```

### 案例 2：分析 HTTPS 通信

**步骤**：

1. **识别 TLS 使用**
   ```
   搜索 SSL/TLS API
   分析证书验证
   ```

2. **分析 HTTP 层**
   ```
   搜索 HTTP 相关字符串
   分析请求/响应格式
   ```

3. **分析应用数据**
   ```
   如果使用自定义加密
   分析加密层
   ```

4. **生成文档**
   ```
   记录通信流程
   记录数据格式
   提供测试建议
   ```

---

## 工具使用

### 使用 ida-pro-mcp 工具

1. **搜索网络 API**
   ```
   list_imports()
   get_xrefs_to(address)
   ```

2. **搜索字符串**
   ```
   list_strings_filter("http|https|socket")
   ```

3. **分析函数**
   ```
   decompile_function(address)
   disassemble_function(address)
   ```

4. **查找引用**
   ```
   get_xrefs_to(address)
   get_callees(address)
   ```

### 使用辅助脚本

1. **协议解析**
   ```
   scripts/10_protocol_parser.py
   ```

2. **模式识别**
   ```
   scripts/03_pattern_finder.py
   ```

### 使用外部工具

1. **Wireshark**
   - 抓包分析
   - 查看数据包
   - 协议解析

2. **网络调试器**
   - Proxyman
   - Charles
   - Fiddler

---

## 最佳实践

### 分析策略

1. **自顶向下**
   - 先理解高层协议
   - 再深入细节
   - 最后分析实现

2. **动静结合**
   - 静态分析理解结构
   - 动态抓包验证
   - 两者互补

3. **工具组合**
   - IDA Pro 静态分析
   - Wireshark 抓包
   - 调试器动态分析

### 注意事项

1. **加密通信**
   - 识别加密层
   - 分析密钥交换
   - 尝试解密

2. **压缩数据**
   - 识别压缩算法
   - 解压后分析
   - 理解压缩格式

3. **变长字段**
   - 识别长度字段
   - 分析变长逻辑
   - 正确解析

4. **字节序**
   - 识别字节序（大端/小端）
   - 正确转换
   - 注意跨平台

---

## TLV (Type-Length-Value) 深度分析

### 常见 TLV 变体

1. **BER-TLV (ASN.1)**
   - Tag 为变长字段（1-3 字节），高位 bit7=1 表示后续还有 tag 字节
   - Length 为变长字段：短格式（1 字节，值 < 0x80），长格式（首字节 0x80+N 表示后续 N 字节为长度值）
   - 广泛用于 EMV、ISO 7816、SNMP MIB 等标准协议
   - 示例：`Tag=0x9F26, Len=0x08, Value=3A4B2C1D5E6F7081`

2. **Simple TLV**
   - 1 字节 Type，2 字节 Length（big-endian 或 little-endian），N 字节 Value
   - 常见于自定义二进制协议
   - 示例：`01 00 05 48 65 6C 6C 6F` → Type=0x01, Len=5, Value="Hello"

3. **Nested TLV**
   - Value 中包含子 TLV（递归结构）
   - 外层 TLV 的 Type 通常标记复合类型，Length 为所有子 TLV 总长度
   - 示例：`Tag=0xE0, Len=12, Value=[SubTLV1][SubTLV2]`

4. **Nokia/Ericsson TLV**
   - 电信设备厂商私有变体
   - Nokia：Type 2 字节 + Length 2 字节 + Value
   - Ericsson：Type 1 字节 + Length 2 字节（big-endian）+ Value
   - 常见于 GTP、Diameter 等电信协议扩展

### 代码中的 TLV 检测模式

**识别特征**：

```
循环结构：
  read type (1-2 bytes)   → movzx eax, byte ptr [edi]
  read length (2-4 bytes) → movzx ecx, word ptr [edi+1]
  process value           → call process_value
  skip to next            → add edi, ecx; add edi, 2  ; offset += length + header_size
```

**关键代码模式**：
- 顺序读取：先读 type，再读 length，根据 length 跳过 value
- 偏移递增：`offset += header_size + length`
- 循环处理：`while (offset < total_length)`
- 长度校验：`if (offset + length > buffer_size) break`

**IDA 中识别步骤**：
1. 搜索循环结构中的 `add reg, reg` 指令（偏移递增）
2. 反编译查看是否有 "读取 type → 读取 length → 跳过" 的模式
3. 使用 `get_callees` 查看循环中调用的处理函数
4. 使用 `set_comment` 标注每个 TLV 字段的含义

### TLV 重建方法

1. 定义每种 Tag 对应的结构体：
   ```c
   // 使用 declare_c_type 定义结构体
   struct tlv_header {
       uint8_t tag;
       uint16_t length;  // big-endian
   };
   
   struct tlv_login {
       uint8_t tag;       // 0x01
       uint16_t length;
       char username[32];
       char password[32];
   };
   ```

2. 生成解析器代码：
   ```python
   # 解析 TLV 数据
   def parse_tlv(data, offset=0):
       results = []
       while offset < len(data):
           tag = data[offset]
           length = int.from_bytes(data[offset+1:offset+3], 'big')
           value = data[offset+3:offset+3+length]
           results.append({'tag': tag, 'length': length, 'value': value})
           offset += 3 + length
       return results
   ```

---

## 具体协议重建示例

### Example 1: Custom Game Protocol

**协议格式**：
```
[magic:4][seq:2][cmd:1][len:2][payload:len][crc16:2]
```

**字节级分析**：
```
偏移  大小  字段     说明
0     4     magic    魔数标识，如 0xDEADBEEF
4     2     seq      序列号，用于匹配请求/响应
6     1     cmd      命令类型（0x01=登录, 0x02=移动, 0x03=聊天）
7     2     len      payload 长度（little-endian）
9     len   payload  命令载荷
9+len 2     crc16    CRC-16 校验和（覆盖 magic 到 payload）
```

**从反编译代码识别各字段**：

1. **识别 magic**：搜索常量比较 `if (*(uint32_t*)buf == 0xDEADBEEF)`
   - 使用 `list_globals_filter` 搜索魔数常量
   - 反编译 send/recv 前的校验函数

2. **识别 seq**：查找递增计数器或随机数生成
   - 搜索 `InterlockedIncrement` 或 `++` 操作
   - 注意 seq 通常用于请求-响应匹配

3. **识别 cmd**：查找 switch-case 或函数指针表
   - 反编译 recv 后的消息分发函数
   - 使用 `get_callees` 查看所有分支处理函数

4. **识别 len**：查找传递给 `recv` 或 `memcpy` 的长度参数
   - 搜索 `recv(sock, buf + 9, len, 0)` 模式
   - len 字段决定 payload 的读取长度

5. **识别 crc16**：查找 CRC 查找表或 CRC 计算函数
   - 使用 `list_globals_filter` 搜索 "crc" 相关全局变量
   - CRC 表通常为 256 个 uint16 元素的数组

**IDA 中标注方法**：
```python
# 定义协议头部结构体
declare_c_type("""
struct game_packet_header {
    uint32_t magic;
    uint16_t seq;
    uint8_t cmd;
    uint16_t payload_len;
};
""")

# 重命名字段
rename_function("0x401100", "handle_login")
rename_function("0x401200", "handle_move")
rename_function("0x401300", "handle_chat")

# 设置注释
set_comment("0x401050", "检查魔数 0xDEADBEEF")
set_comment("0x401060", "提取命令类型")
set_comment("0x401070", "读取 payload 长度")
```

### Example 2: RPC Stub Protocol

**协议格式**：
```
[msg_id:4][flags:4][body_len:4][body:body_len]
```

**字节级分析**：
```
偏移  大小  字段      说明
0     4     msg_id   消息 ID，用于路由到对应处理函数
4     4     flags    标志位（bit0=请求/响应, bit1=异步, bit2=压缩, bit3=加密）
8     4     body_len 消息体长度
12    body_len body   消息体（可能经过压缩/加密）
```

**识别消息分发器**：

1. **查找 msg_id 提取**：
   ```c
   // 典型模式
   int msg_id = *(int*)buffer;
   handler_t handler = dispatch_table[msg_id];
   handler(buffer + 12, body_len);
   ```

2. **识别 dispatch_table**：
   - 搜索函数指针数组（连续的地址值）
   - 使用 `get_xrefs_to` 查找数组引用
   - 反编译引用函数查看索引访问模式

3. **映射 msg_id 到处理函数**：
   ```python
   # 分析 dispatch_table
   table_addr = "0x405000"  # 假设找到的 dispatch_table 地址
   for i in range(256):  # 假设最多 256 个消息
       handler_addr = data_read_dword(f"0x{int(table_addr, 16) + i * 4:X}")
       if handler_addr != 0:
           func = get_function_by_address(f"0x{handler_addr:X}")
           if func:
               print(f"msg_id={i}: {func['name']} @ {func['address']}")
   ```

4. **分析 flags 字段**：
   - 查找位测试指令：`test eax, 1` / `test eax, 2` / `bt eax, 0`
   - 每个标志位通常对应一个条件分支
   - 使用 `set_comment` 标注每个标志位的含义

**IDA 中标注方法**：
```python
# 定义 RPC 头部
declare_c_type("""
struct rpc_header {
    uint32_t msg_id;
    uint32_t flags;
    uint32_t body_len;
};
""")

# 重命名 dispatch table 中的处理函数
rename_function("0x402000", "rpc_handler_login")
rename_function("0x402100", "rpc_handler_query")
rename_function("0x402200", "rpc_handler_update")
```

### Example 3: MQTT-like Variable-Length Encoding

**协议格式**：
```
[cmd:1][remaining_len:variable][payload]
```

**变长整数编码规则**：
```
编码方式：每字节使用低 7 位编码数据，最高位 (bit7) 为延续标志
  - bit7=0: 当前字节为最后一个编码字节
  - bit7=1: 后续还有编码字节

示例：
  值 0     → 0x00
  值 127   → 0x7F
  值 128   → 0x80 0x01  (1 + 0*128 = 1, 不对; 正确: 0x80 0x01 → 0 + 1*128 = 128)
  值 16384 → 0x80 0x80 0x01

解码算法：
  multiplier = 1
  value = 0
  do:
      encoded_byte = next_byte()
      value += (encoded_byte & 0x7F) * multiplier
      multiplier *= 128
  while (encoded_byte & 0x80)
```

**代码中识别变长编码**：

1. **检测模式**：
   ```c
   // 典型变长整数解码
   int decode_varint(unsigned char *buf, int *value) {
       int multiplier = 1;
       *value = 0;
       unsigned char byte;
       int offset = 0;
       do {
           byte = buf[offset++];
           *value += (byte & 0x7F) * multiplier;
           multiplier *= 128;
       } while (byte & 0x80);
       return offset;
   }
   ```

2. **关键识别特征**：
   - `AND 0x7F` 或 `AND 127`：取低 7 位
   - `AND 0x80` 或 `TEST reg, 0x80`：检测延续标志
   - `IMUL multiplier, 128` 或 `SHL multiplier, 7`：乘数递增
   - `do-while` 循环：至少读取一个字节

3. **命令/处理函数映射**：
   ```python
   # MQTT 命令类型
   cmd_handlers = {
       0x01: "CONNECT",     # 客户端请求连接
       0x02: "CONNACK",     # 服务端连接确认
       0x03: "PUBLISH",     # 发布消息
       0x04: "PUBACK",      # 发布确认
       0x08: "SUBSCRIBE",   # 订阅请求
       0x09: "SUBACK",      # 订阅确认
       0x0C: "PINGREQ",     # 心跳请求
       0x0D: "PINGRESP",    # 心跳响应
       0x0E: "DISCONNECT",  # 断开连接
   }
   
   # 在 IDA 中标注
   for cmd_byte, cmd_name in cmd_handlers.items():
       # 搜索处理 cmd_byte 的函数
       handler = find_handler_for_cmd(cmd_byte)
       if handler:
           rename_function(handler, f"mqtt_{cmd_name.lower()}")
   ```

**IDA 中标注方法**：
```python
# 重命名变长整数解码函数
rename_function("0x401500", "decode_mqtt_varint")

# 重命名命令处理函数
rename_function("0x401600", "mqtt_handle_connect")
rename_function("0x401700", "mqtt_handle_publish")
rename_function("0x401800", "mqtt_handle_subscribe")

# 设置注释
set_comment("0x401510", "取低 7 位: byte & 0x7F")
set_comment("0x401520", "检测延续标志: byte & 0x80")
set_comment("0x401530", "乘数递增: multiplier *= 128")
```

---

## 序列化格式签名

### Protobuf

**编码特征**：
- Varint 编码：每字节使用低 7 位 + 1 位延续标志（bit7）
- Field tag 编码：`(field_number << 3) | wire_type`
- Wire 类型：
  - 0 = Varint（int32, int64, uint32, uint64, sint32, sint64, bool, enum）
  - 1 = 64-bit（fixed64, sfixed64, double）
  - 2 = Length-delimited（string, bytes, embedded messages, packed repeated fields）
  - 5 = 32-bit（fixed32, sfixed32, float）

**二进制签名**：
```
// 简单消息示例: message { int32 id = 1; string name = 2; }
// id=150, name="testing"
08 96 01    // field 1, varint, value=150 (varint编码: 0x96 0x01)
12 07       // field 2, length-delimited, length=7
74 65 73 74 69 6E 67  // "testing"
```

**代码中识别**：
- 搜索导入：`protobuf::Message::ParseFromArray`, `SerializeToArray`
- 搜索字符串：`.proto` 文件名，消息类型名
- 搜索函数：`google::protobuf::internal::WireFormat`

### MessagePack

**格式字节前缀**：
```
范围          类型              说明
0x00-0x7F    positive fixint   正整数（值即编码）
0x80-0x8F    fixmap            定长 map（元素数 = 低 4 位）
0x90-0x9F    fixarray          定长数组（元素数 = 低 4 位）
0xA0-0xBF    fixstr            定长字符串（长度 = 低 5 位）
0xC0         nil               空值
0xC2         false             布尔假
0xC3         true              布尔真
0xC4         bin 8             二进制数据（1 字节长度前缀）
0xC5         bin 16            二进制数据（2 字节长度前缀）
0xC6         bin 32            二进制数据（4 字节长度前缀）
0xC7         ext 8             扩展类型（1 字节长度前缀）
0xCA         float 32          单精度浮点
0xCB         float 64          双精度浮点
0xCC         uint 8            无符号 8 位整数
0xCD         uint 16           无符号 16 位整数
0xCE         uint 32           无符号 32 位整数
0xCF         uint 64           无符号 64 位整数
0xD0         int 8             有符号 8 位整数
0xD1         int 16            有符号 16 位整数
0xD2         int 32            有符号 32 位整数
0xD3         int 64            有符号 64 位整数
0xDC         array 16          变长数组（2 字节长度前缀）
0xDD         array 32          变长数组（4 字节长度前缀）
0xDE         map 16            变长 map（2 字节长度前缀）
0xDF         map 32            变长 map（4 字节长度前缀）
0xE0-0xFF    negative fixint   负整数
```

**代码中识别**：
- 搜索导入：`msgpack_pack`, `msgpack_unpack`, `msgpack_sbuffer`
- 搜索字符串：`"msgpack"`, `"MessagePack"`
- 特征：大量基于首字节的 switch-case 分支

### CBOR (Concise Binary Object Representation)

**格式字节前缀**（与 MessagePack 类似但不同）：
```
范围          类型              说明
0x00-0x1B    unsigned int      无符号整数（小值直接编码）
0x20-0x3B    negative int      负整数
0x40-0x57    byte string       字节串
0x60-0x77    text string       UTF-8 文本串
0x80-0x97    array             数组
0xA0-0xB7    map               映射
0xC0         false             布尔假
0xC1         true              布尔真
0xC2         null              空值
0xC3         undefined         未定义
0xD9-0xDB    tag               语义标签
0xF4         false (alt)       布尔假（简单值）
0xF5         true (alt)        布尔真（简单值）
0xF6         null (alt)        空值（简单值）
0xF7         undefined (alt)   未定义（简单值）
0xF9         float 16          半精度浮点
0xFA         float 32          单精度浮点
0xFB         float 64          双精度浮点
```

**与 MessagePack 的区别**：
- CBOR 使用 3 位 major type + 5 位附加信息编码
- MessagePack 使用完整字节前缀编码
- CBOR 有语义标签 (tag) 支持
- CBOR 支持半精度浮点 (float16)

**代码中识别**：
- 搜索导入：`cbor_encode`, `cbor_decode`, `cn-cbor` 库
- 搜索字符串：`"cbor"`, `"CBOR"`

### FlatBuffers

**编码特征**：
- vtable + offset 模式：每个 table 通过 vtable 描述字段布局
- Table 起始为 vtable 偏移（soffset，有符号 16 位）
- vtable 结构：`[vtable_size:2][table_size:2][field_offset_0:2][field_offset_1:2]...`
- 字段访问：`table_pos + vtable[field_index]`
- 根对象偏移位于 buffer 末尾前 4 字节

**二进制签名**：
```
// FlatBuffer 示例
// 文件标识符 (4 字节) 位于 buffer[size-4..size]
// 根对象偏移 (4 字节) 位于 buffer[0..4]
// 根对象 table: [soffset_to_vtable][field_data...]
```

**代码中识别**：
- 搜索导入：`flatbuffers::Table`, `GetRoot`, `VerifyBuffer`
- 搜索字符串：`.fbs` 文件名，schema 类型名
- 特征：大量 16 位偏移计算和 vtable 间接访问

### BSON (Binary JSON)

**编码特征**：
- 4 字节 little-endian 长度前缀（包含自身 4 字节）
- 文档以 0x00 终止
- 元素格式：`[type:1][name:cstring][value]`
- 类型码：
  - 0x01 = double, 0x02 = string, 0x03 = document, 0x04 = array
  - 0x05 = binary, 0x07 = ObjectId, 0x08 = boolean, 0x10 = int32
  - 0x12 = int64, 0x13 = decimal128

**二进制签名**：
```
// BSON 文档示例: {"hello": "world"}
29 00 00 00           // 总长度 41 字节 (little-endian)
02                    // 类型: string
68 65 6C 6C 6F 00    // 字段名: "hello\0"
06 00 00 00           // 字符串长度 6
77 6F 72 6C 64 00    // "world\0"
00                    // 文档终止符
```

**代码中识别**：
- 搜索导入：`bson_init`, `bson_append`, `bson_iter_init`
- 搜索字符串：`"bson"`, `"mongodb"`

### Apache Avro

**编码特征**：
- 变长 zigzag 编码：有符号整数先 zigzag 变换再 varint 编码
  - zigzag(n) = (n << 1) ^ (n >> 31)，用于 32 位
  - zigzag(n) = (n << 1) ^ (n >> 63)，用于 64 位
- Schema-based：序列化格式依赖 schema 定义
- 单个对象编码：`[0xC1][0x01][schema_id:varint][data]`
- 带指纹的编码：首字节 0xC1 标识 Avro 单对象

**代码中识别**：
- 搜索导入：`avro_value_write`, `avro_value_read`, `avro_schema`
- 搜索字符串：`"avro"`, `".avsc"` (schema 文件)
- 特征：zigzag 编码函数（左移 1 位 + 算术右移 + 异或）

---

## 压缩层检测

### zlib / deflate

**头部签名**：
```
0x78 0x01  → no compression
0x78 0x5E  → best speed
0x78 0x9C  → default compression
0x78 0xDA  → best compression
```

**API 函数**：
- `compress`, `compress2`, `uncompress`, `uncompress2`
- `deflate`, `deflateInit`, `deflateEnd`
- `inflate`, `inflateInit`, `inflateEnd`
- Windows API: `RtlCompressBuffer`, `RtlDecompressBuffer`

**IDA 中识别**：
```python
# 搜索 zlib 导入
imports = list_imports(0, 0)
zlib_funcs = [i for i in imports['imports'] if 'compress' in i['name'].lower() or 'deflate' in i['name'].lower() or 'inflate' in i['name'].lower()]
```

### LZ4

**头部签名**：
```
Magic number: 0x184D2204 (little-endian: 04 22 4D 18)
```

**API 函数**：
- `LZ4_compress_default`, `LZ4_compress_fast`
- `LZ4_decompress_safe`, `LZ4_decompress_fast`
- `LZ4_compressBound`
- 块模式：`LZ4_compress_HC`, `LZ4_decompress_safe_withPrefix64k`

**特征**：
- 极高压缩/解压速度
- 常用于游戏和网络协议的实时数据压缩
- 搜索字符串：`"LZ4"`, `"lz4"`

### LZMA / XZ

**头部签名**：
```
XZ 格式: FD 37 7A 58 5A 00 (6 字节 magic)
LZMA 单独格式: 属性字节 + 字典大小(4字节LE) + 压缩大小(8字节LE)
```

**API 函数**：
- `LzmaCompress`, `LzmaUncompress`
- `LzmaEnc_Encode`, `LzmaDec_DecodeToBuf`
- 7z SDK: `NCompress::NLzma::CEncoder`, `NCompress::NLzma::CDecoder`

**特征**：
- 高压缩比，较慢的解压速度
- 常用于固件更新包和安装包
- 搜索字符串：`"LZMA"`, `"lzma"`, `"7z"`

### Snappy (Google)

**头部签名**：
```
Snappy 块格式无固定 magic number
Snappy framing 格式: 0xFF 0x06 0x00 0x00 0x73 0x4E 0x61 0x50 0x70 0x59
```

**API 函数**：
- `snappy_compress`, `snappy_uncompress`
- `snappy::Compress`, `snappy::Uncompress`
- `snappy::RawCompress`, `snappy::RawUncompress`

**特征**：
- Google 开发，用于 Protocol Buffers 内部压缩
- 极快速度，中等压缩比
- 搜索字符串：`"snappy"`, `"Snappy"`

### Zstandard (zstd)

**头部签名**：
```
Magic number: 28 B5 2F FD (4 字节, little-endian)
跳过帧 (skippable frame): 0x5A 0x2A 0x[4D-56] 0x[xx]
```

**API 函数**：
- `ZSTD_compress`, `ZSTD_decompress`
- `ZSTD_compressCCtx`, `ZSTD_decompressDCtx`
- `ZSTD_compress_usingDict`, `ZSTD_decompress_usingDict`
- 流式：`ZSTD_compressStream`, `ZSTD_decompressStream`

**特征**：
- Facebook/Meta 开发，现代高性能压缩算法
- 优于 zlib 的压缩比和速度
- 支持字典压缩和多线程
- 搜索字符串：`"zstd"`, `"ZSTD"`, `"Zstandard"`

### 压缩层分析流程

1. **识别压缩函数**：
   ```python
   # 搜索压缩相关导入
   imports = list_imports(0, 0)
   compression_keywords = ['compress', 'decompress', 'deflate', 'inflate', 'lz4', 'lzma', 'zstd', 'snappy']
   for imp in imports['imports']:
       for keyword in compression_keywords:
           if keyword in imp['name'].lower():
               print(f"压缩函数: {imp['name']} @ {imp['address']}")
   ```

2. **分析压缩参数**：
   - 压缩级别
   - 字典/窗口大小
   - 输入/输出缓冲区

3. **追踪数据流**：
   ```python
   # 查找 decompress 调用位置
   xrefs = get_xrefs_to(decompress_addr)
   for xref in xrefs['xrefs']:
       func = get_function_by_address(xref['address'])
       decompiled = decompile_function(func['address'])
       # 分析解压后的数据处理
   ```

4. **识别压缩数据边界**：
   - 长度前缀：压缩数据前是否有长度字段
   - Magic number：数据是否以特定签名开始
   - 嵌套压缩：数据是否经过多层压缩

---

## 相关资源

- [加密算法模式识别](crypto-patterns.md)
- [混淆模式识别](obfuscation-patterns.md)
- [代码还原指南](code-recovery.md)
- [调试器使用指南](debugger-guide.md)
- [工具完整参考](tool-reference.md)
