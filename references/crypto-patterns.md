# 加密算法模式识别指南

本文档提供常见加密算法的特征识别方法，帮助在逆向工程中快速识别加密算法的实现。
核心方法：**常量搜索 > 结构模式 > API 检测**，常量匹配是最可靠的自动化识别手段。

## 目录

- [对称加密算法](#对称加密算法)
  - [AES](#aes-advanced-encryption-standard)
  - [DES / 3DES](#des-data-encryption-standard)
  - [RC4](#rc4-rivest-cipher-4)
  - [TEA / XTEA / XXTEA](#tea-xtea-xxtea)
  - [Blowfish](#blowfish)
  - [RC5](#rc5)
  - [ChaCha20 / Salsa20](#chacha20--salsa20)
  - [Camellia](#camellia)
  - [Twofish](#twofish)
  - [SM4](#sm4)
- [非对称加密算法](#非对称加密算法)
  - [RSA](#rsa-rivest-shamir-adleman)
  - [ECC](#ecc-elliptic-curve-cryptography)
  - [Curve25519 / Ed25519](#curve25519--ed25519)
  - [SM2](#sm2)
- [哈希算法](#哈希算法)
  - [MD5](#md5-message-digest-5)
  - [SHA-1](#sha-1-secure-hash-algorithm-1)
  - [SHA-256](#sha-256-secure-hash-algorithm-256)
  - [SHA-512](#sha-512-secure-hash-algorithm-512)
  - [SM3](#sm3)
- [消息认证与密钥派生](#消息认证与密钥派生)
  - [HMAC](#hmac)
  - [Argon2](#argon2)
- [自定义加密特征](#自定义加密特征)
- [密钥管理模式](#密钥管理模式)
- [实际案例分析](#实际案例分析)
- [工具使用](#工具使用)
- [相关资源](#相关资源)

---

## 对称加密算法

### AES (Advanced Encryption Standard)

#### 常量特征

**S-box（正向替换表，256 字节）**：
```
63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76
CA 82 C9 7D FA 59 47 F0 AD D4 A2 AF 9C A4 72 C0
B7 FD 93 26 36 3F F7 CC 34 A5 E5 F1 71 D8 31 15
04 C7 23 C3 18 96 05 9A 07 12 80 E2 EB 27 B2 75
09 83 2C 1A 1B 6E 5A A0 52 3B D6 B3 29 E3 2F 84
53 D1 00 ED 20 FC B1 5B 6A CB BE 39 4A 4C 58 CF
D0 EF AA FB 43 4D 33 85 45 F9 02 7F 50 3C 9F A8
51 A3 40 8F 92 9D 38 F5 BC B6 DA 21 10 FF F3 D2
CD 0C 13 EC 5F 97 44 17 C4 A7 7E 3D 64 5D 19 73
60 81 4F DC 22 2A 90 88 46 EE B8 14 DE 5E 0B DB
E0 32 3A 0A 49 06 24 5C C2 D3 AC 62 91 95 E4 79
E7 C8 37 6D 8D D5 4E A9 6C 56 F4 EA 65 7A AE 08
BA 78 25 2E 1C A6 B4 C6 E8 DD 74 1F 4B BD 8B 8A
70 3E B5 66 48 03 F6 0E 61 35 57 B9 86 C1 1D 9E
E1 F8 98 11 69 D9 8E 94 9B 1E 87 E9 CE 55 28 DF
8C A1 89 0D BF E6 42 68 41 99 2D 0F B0 54 BB 16
```

**InvS-box（逆向替换表，256 字节）**：
```
52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB
7C E3 39 82 9B 2F FF 87 34 8E 43 44 C4 DE E9 CB
54 7B 94 32 A6 C2 23 3D EE 4C 95 0B 42 FA C3 4E
08 2E A1 66 28 D9 24 B2 76 5B A2 49 6D 8B D1 25
72 F8 F6 64 86 68 98 16 D4 A4 5C CC 5D 65 B6 92
6C 70 48 50 FD ED B9 DA 5E 15 46 57 A7 8D 9D 84
90 D8 AB 00 8C BC D3 0A F7 E4 58 05 B8 B3 45 06
D0 2C 1E 8F CA 3F 0F 02 C1 AF BD 03 01 13 8A 6B
3A 91 11 41 4F 67 DC EA 97 F2 CF CE F0 B4 E6 73
96 AC 74 22 E7 AD 35 85 E2 F9 37 E8 1C 75 DF 6E
47 F1 1A 71 1D 29 C5 89 6F B7 62 0E AA 18 BE 1B
FC 56 3E 4B C6 D2 79 20 9A DB C0 FE 78 CD 5A F4
1F DD A8 33 88 07 C7 31 B1 12 10 59 27 80 EC 5F
60 51 7F A9 19 B5 4A 0D 2D E5 7A 9F 93 C9 9C EF
A0 E0 3B 4D AE 2A F5 B0 C8 EB BB 3C 83 53 99 61
17 2B 04 7E BA 77 D6 26 E1 69 14 63 55 21 0C 7D
```

**Rcon（轮常量，10 个值）**：
```
01 02 04 08 10 20 40 80 1B 36
```
完整 32 位表示：`0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000, 0x80000000, 0x1B000000, 0x36000000`

**GF(2^8) 乘法表（部分实现预计算）**：
有些实现使用 T-tables（4 个 256×4 字节查找表）代替 S-box + MixColumns 分步操作，搜索 S-box 首字节 `63 7C 77 7B` 即可覆盖。

#### 代码特征

- 10/12/14 轮迭代（AES-128/192/256）
- SubBytes、ShiftRows、MixColumns、AddRoundKey 操作
- 密钥扩展逻辑

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | S-box 首字节 `63 7C 77 7B F2 6B 6F C5` | 高 |
| 常量搜索 | InvS-box 首字节 `52 09 6A D5 30 36 A5 38` | 高 |
| 常量搜索 | Rcon 序列 `01 00 00 00 02 00 00 00` | 中 |
| 结构模式 | 10/12/14 轮循环 + S-box 查找 | 中 |
| API 检测 | AES_encrypt, AES_set_encrypt_key | 高 |
| API 检测 | CryptEncrypt (CALG_AES_128/256), BCryptEncrypt | 高 |
| API 检测 | EVP_EncryptInit_ex + AES cipher | 高 |

#### 常见 API

- CryptEncrypt/CryptDecrypt (Windows CryptoAPI)
- BCryptEncrypt/BCryptDecrypt (CNG)
- AES_encrypt/AES_decrypt, AES_set_encrypt_key/AES_set_decrypt_key (OpenSSL)
- EVP_EncryptInit_ex/EVP_DecryptInit_ex (OpenSSL EVP)

#### 分析要点

- 识别密钥长度（128/192/256 位）：轮数 = Nk + 6
- 识别加密模式（ECB/CBC/CTR/GCM 等）
- 查找 IV（初始化向量）的使用
- 分析密钥调度算法
- 注意 T-table 实现与分步实现的区别

---

### DES (Data Encryption Standard)

#### 常量特征

**初始置换表 IP（64 个值）**：
```
58 50 42 34 26 18 10  2
60 52 44 36 28 20 12  4
62 54 46 38 30 22 14  6
64 56 48 40 32 24 16  8
57 49 41 33 25 17  9  1
59 51 43 35 27 19 11  3
61 53 45 37 29 21 13  5
63 55 47 39 31 23 15  7
```

**最终置换表 FP = IP^-1（64 个值）**：
```
40  8 48 16 56 24 64 32
39  7 47 15 55 23 63 31
38  6 46 14 54 22 62 30
37  5 45 13 53 21 61 29
36  4 44 12 52 20 60 28
35  3 43 11 51 19 59 27
34  2 42 10 50 18 58 26
33  1 41  9 49 17 57 25
```

**S-box 1（S1，64 字节）**：
```
14  4 13  1  2 15 11  8  3 10  6 12  5  9  0  7
 0 15  7  4 14  2 13  1 10  6 12 11  9  5  3  8
 4  1 14  8 13  6  2 11 15 12  9  7  3 10  5  0
15 12  8  2  4  9  1  7  5 11  3 14 10  0  6 13
```

**S-box 2（S2）**：
```
15  1  8 14  6 11  3  4  9  7  2 13 12  0  5 10
 3 13  4  7 15  2  8 14 12  0  1 10  6  9 11  5
 0 14  7 11 10  4 13  1  5  8 12  6  9  3  2 15
13  8 10  1  3 15  4  2 11  6  7 12  0  5 14  9
```

**S-box 3（S3）**：
```
10  0  9 14  6  3 15  5  1 13 12  7 11  4  2  8
13  7  0  9  3  4  6 10  2  8  5 14 12 11 15  1
13  6  4  9  8 15  3  0 11  1  2 12  5 10 14  7
 1 10 13  0  6  9  8  7  4 15 14  3 11  5  2 12
```

**S-box 4（S4）**：
```
 7 13 14  3  0  6  9 10  1  2  8  5 11 12  4 15
13  8 11  5  6 15  0  3  4  7  2 12  1 10 14  9
10  6  9  0 12 11  7 13 15  1  3 14  5  2  8  4
 3 15  0  6 10  1 13  8  9  4  5 11 12  7  2 14
```

**S-box 5（S5）**：
```
 2 12  4  1  7 10 11  6  8  5  3 15 13  0 14  9
14 11  2 12  4  7 13  1  5  0 15 10  3  9  8  6
 4  2  1 11 10 13  7  8 15  9 12  5  6  3  0 14
11  8 12  7  1 14  2 13  6 15  0  9 10  4  5  3
```

**S-box 6（S6）**：
```
12  1 10 15  9  2  6  8  0 13  3  4 14  7  5 11
10 15  4  2  7 12  9  5  6  1 13 14  0 11  3  8
 9 14 15  5  2  8 12  3  7  0  4 10  1 13 11  6
 4  3  2 12  9  5 15 10 11 14  1  7  6  0  8 13
```

**S-box 7（S7）**：
```
 4 11  2 14 15  0  8 13  3 12  9  7  5 10  6  1
13  0 11  7  4  9  1 10 14  3  5 12  2 15  8  6
 1  4 11 13 12  3  7 14 10 15  6  8  0  5  9  2
 6 11 13  8  1  4 10  7  9  5  0 15 14  2  3 12
```

**S-box 8（S8）**：
```
13  2  8  4  6 15 11  1 10  9  3 14  5  0 12  7
 1 15 13  8 10  3  7  4 12  5  6  2  0 14  9 11
 7 11  4  1  9 12 14  2  0  6 10 13 15  3  5  8
 2  1 14  7  4 10  8 13 15 12  9  0  3  5  6 11
```

**PC-1 置换表（密钥置换选择 1，56 位）**：
```
57 49 41 33 25 17  9
 1 58 50 42 34 26 18
10  2 59 51 43 35 27
19 11  3 60 52 44 36
63 55 47 39 31 23 15
 7 62 54 46 38 30 22
14  6 61 53 45 37 29
21 13  5 28 20 12  4
```

**PC-2 置换表（密钥置换选择 2，48 位）**：
```
14 17 11 24  1  5
 3 28 15  6 21 10
23 19 12  4 26  8
16  7 27 20 13  2
41 52 31 37 47 55
30 40 51 45 33 48
44 49 39 56 34 53
46 42 50 36 29 32
```

**Expansion E 表（32->48 位扩展）**：
```
32  1  2  3  4  5
 4  5  6  7  8  9
 8  9 10 11 12 13
12 13 14 15 16 17
16 17 18 19 20 21
20 21 22 23 24 25
24 25 26 27 28 29
28 29 30 31 32  1
```

**P 置换表（32 位）**：
```
16  7 20 21
29 12 28 17
 1 15 23 26
 5 18 31 10
 2  8 24 14
32 27  3  9
19 13 30  6
22 11  4 25
```

#### 代码特征

- 16 轮 Feistel 结构
- 56 位有效密钥
- 64 位数据块

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | IP 表首字节 `3A 32 2A 22 1A 12 0A 02`（1-indexed: 58 50 42 34 26 18 10 2） | 高 |
| 常量搜索 | S-box 特征序列 `0E 04 0D 01 02 0F 0B 08`（S1 首行） | 高 |
| 常量搜索 | PC-1 首字节 `39 31 29 21 19 11 09`（1-indexed: 57 49 41 33 25 17 9） | 中 |
| 结构模式 | 16 轮 Feistel + 6 位 S-box 查找 | 中 |
| API 检测 | DES_encrypt, DES_set_key | 高 |
| API 检测 | CryptEncrypt (CALG_DES) | 高 |

#### 常见 API

- CryptEncrypt/CryptDecrypt (CALG_DES / CALG_3DES)
- DES_encrypt/DES_decrypt, DES_set_key_unchecked (OpenSSL)
- DES_ecb_encrypt, DES_cbc_encrypt (OpenSSL)

#### 分析要点

- 识别是否为 3DES（Triple DES）：三次 DES 调用串联
- 查找密钥调度
- 识别加密模式（ECB/CBC/CFB）

---

### RC4 (Rivest Cipher 4)

#### 常量特征

RC4 无固定常量表，仅依赖结构特征识别。

#### 代码特征

- 256 字节的状态数组初始化
- 密钥调度算法（KSA）
- 伪随机生成算法（PRGA）
- 两个循环变量（i 和 j）

#### 典型代码模式

```c
// KSA - 密钥调度
for (i = 0; i < 256; i++) {
    S[i] = i;
}
for (i = 0, j = 0; i < 256; i++) {
    j = (j + S[i] + key[i % keylen]) & 0xFF;
    swap(S[i], S[j]);
}

// PRGA - 伪随机生成
for (i = 0, j = 0; ; ) {
    i = (i + 1) & 0xFF;
    j = (j + S[i]) & 0xFF;
    swap(S[i], S[j]);
    K = S[(S[i] + S[j]) & 0xFF];
}
```

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 结构模式 | 256 次循环初始化 + 256 次循环 KSA + 交换操作 | 中 |
| 结构模式 | `& 0xFF` 掩码 + 两变量递增 + swap | 中 |
| 常量搜索 | 循环上界 256 (0x100) | 低 |
| API 检测 | RC4, RC4_set_key (OpenSSL) | 高 |
| API 检测 | CryptEncrypt (CALG_RC4) | 高 |

#### 分析要点

- 查找状态数组初始化
- 识别密钥长度
- 追踪状态数组的变化
- 注意 RC4-drop(N) 变体（丢弃前 N 字节）

---

### TEA / XTEA / XXTEA

#### 常量特征

**Delta 魔数常量**：`0x9E3779B9`（黄金分割比 * 2^32）

小端字节序搜索模式：`B9 79 37 9E`

#### 代码特征 - TEA

```c
#define DELTA 0x9E3779B9
#define ROUNDS 32

void tea_encrypt(uint32_t *v, uint32_t *k) {
    uint32_t v0 = v[0], v1 = v[1];
    uint32_t sum = 0;
    for (int i = 0; i < ROUNDS; i++) {
        sum += DELTA;
        v0 += ((v1 << 4) + k[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k[1]);
        v1 += ((v0 << 4) + k[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k[3]);
    }
    v[0] = v0;
    v[1] = v1;
}
```

#### 代码特征 - XTEA

```c
#define DELTA 0x9E3779B9
#define ROUNDS 32

void xtea_encrypt(uint32_t *v, uint32_t *k) {
    uint32_t v0 = v[0], v1 = v[1];
    uint32_t sum = 0;
    for (int i = 0; i < ROUNDS; i++) {
        v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + k[sum & 3]);
        sum += DELTA;
        v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + k[(sum >> 11) & 3]);
    }
    v[0] = v0;
    v[1] = v1;
}
```

#### 代码特征 - XXTEA

XXTEA 处理可变长度数据块，不再是固定 64 位：
```c
#define DELTA 0x9E3779B9
void xxtea_encrypt(uint32_t *v, int n, uint32_t *k) {
    uint32_t sum = 0, z = v[n-1], y, e;
    int p, q = 6 + 52 / n;
    while (q-- > 0) {
        sum += DELTA;
        e = (sum >> 2) & 3;
        for (p = 0; p < n; p++) {
            y = v[(p + 1) % n];
            z = v[p] += MX;
        }
    }
}
```

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | `0x9E3779B9`（小端: `B9 79 37 9E`） | 高 |
| 结构模式 | 32 轮循环 + `(v<<4) ^ (v>>5)` 模式 | 高（区分 XTEA） |
| 结构模式 | 32 轮循环 + `(v<<4)+k` 模式 | 高（区分 TEA） |
| 结构模式 | 可变长度 + `6 + 52/n` 循环 | 高（区分 XXTEA） |

#### 分析要点

- 识别 Delta 常量 0x9E3779B9 是最可靠的特征
- 区分 TEA/XTEA/XXTEA：看密钥使用方式
- 查找轮数（通常 32，但可能被修改）
- 分析密钥使用方式

---

### Blowfish

#### 常量特征

**P-array（18 个 32 位初始值）**：
```
0x243F6A88 0x85A308D3 0x13198A2E 0x03707344
0xA4093822 0x299F31D0 0x082EFA98 0xEC4E6C89
0x452821E6 0x38D01377 0xBE5466CF 0x34E90C6C
0xC0AC29B7 0xC97C50DD 0x3F84D5B5 0xB5470917
0x9216D5D9 0x8979FB1B
```

小端字节序搜索（P-array 首个值）：`88 6A 3F 24`

**S-box（4 组，每组 256 个 32 位值）**：

S-box 0 首个值：
```
0xD1310BA6 0x98DFB5AC 0x2FFD72DB 0xD01A8A49
0xB22D0E1F 0x9125587A 0x2C7E1963 0x27720A0C
```

S-box 1 首个值：
```
0xE3B6016C 0x8CE238CC 0x301BDE16 0x9A6B4E6B
0x3A4E6A51 0x97A6962A 0x71C6A0D3 0xB9F4604E
```

S-box 2 首个值：
```
0x1A9B60D4 0xD6A4EF0B 0xB349761C 0x2C0AD253
0xA5C0F21B 0x6EAF4D6B 0x1A9B60D4 0xD6A4EF0B
```

S-box 3 首个值：
```
0x1AEF6C50 0xA2B862EB 0x61E8CC6B 0x2C0AD253
0x3D808A0F 0xA2B862EB 0x61E8CC6B 0x2C0AD253
```

> 注：S-box 值为 pi 的小数部分，完整值请参考 FIPS/Blowfish 规范。

#### 代码特征

- 16 轮 Feistel 结构
- 密钥相关 S-box（子密钥生成阶段修改 P-array 和 S-box）
- 最大 448 位密钥

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | P-array 首值 `88 6A 3F 24`（小端） | 高 |
| 常量搜索 | P-array 前两个值 `88 6A 3F 24 D3 08 A3 85`（小端） | 高 |
| 常量搜索 | S-box[0] 首值 `A6 0B 31 D1`（小端） | 高 |
| 结构模式 | 16 轮 Feistel + 密钥相关 S-box | 中 |
| API 检测 | BF_set_key, BF_encrypt (OpenSSL) | 高 |

#### 常见 API

- BF_set_key, BF_encrypt, BF_decrypt (OpenSSL)
- BF_ecb_encrypt, BF_cbc_encrypt (OpenSSL)
- CryptEncrypt (CALG_BLOWFISH) — 较少见

---

### RC5

#### 常量特征

**魔数常量（32 位字长）**：
```
P_w = 0xB7E15163
Q_w = 0x61C88647
```

小端字节序搜索：`63 51 E1 B7`（P_w）和 `47 86 C8 61`（Q_w）

**64 位字长变体**：
```
P_w = 0xB7E151628AED2A6B
Q_w = 0x61C8864736B6C3E9
```

#### 代码特征

- 可变轮数（通常 12 或 16 轮）
- 数据相关旋转（rotation by variable amount）
- 0-31/0-63 位旋转操作

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | `0xB7E15163`（小端: `63 51 E1 B7`） | 高 |
| 常量搜索 | `0x61C88647`（小端: `47 86 C8 61`） | 高 |
| 结构模式 | 数据相关旋转 + 可变轮数 | 中 |
| API 检测 | RC5_set_key, RC5_encrypt (OpenSSL) | 高 |

---

### ChaCha20 / Salsa20

#### 常量特征

**sigma 常量（"expand 32-byte k"，256 位密钥）**：
```
0x61707865 0x3320646E 0x79622D32 0x6B206574
```
ASCII: `"expand 32-byte k"`

小端字节序搜索：`65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B`
或直接搜索字符串 `"expand 32-byte k"`

**tau 常量（"expand 16-byte k"，128 位密钥）**：
```
0x61707865 0x3120646E 0x79622D36 0x6B206574
```
ASCII: `"expand 16-byte k"`

小端字节序搜索：`65 78 70 61 6E 64 20 31 36 2D 62 79 74 65 20 6B`

#### 代码特征

- 20 轮 quarter-round 操作（ChaCha20 为 10 轮 double-round）
- 状态矩阵：4x4 的 32 位字
- ARX 操作（Add-Rotate-XOR）
- ChaCha20: 旋转量 (16, 12, 8, 7)
- Salsa20: 旋转量 (7, 9, 13, 18)

#### 典型代码模式

```c
// ChaCha20 quarter round
#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define QUARTERROUND(a,b,c,d) \
    a += b; d ^= a; d = ROTL32(d, 16); \
    c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d, 8);  \
    c += d; b ^= c; b = ROTL32(b, 7);
```

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | `"expand 32-byte k"` 字符串 | 高 |
| 常量搜索 | `65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B` | 高 |
| 常量搜索 | `"expand 16-byte k"` 字符串 | 高 |
| 结构模式 | 4x4 状态 + ARX + 旋转量 16/12/8/7 | 高（ChaCha20） |
| 结构模式 | 4x4 状态 + ARX + 旋转量 7/9/13/18 | 高（Salsa20） |
| API 检测 | ChaCha20, crypto_stream_chacha20 (libsodium) | 高 |

#### 常见 API

- crypto_stream_chacha20, crypto_stream_chacha20_xor (libsodium/NaCl)
- ChaCha20_poly1305 (OpenSSL 1.1.1+)
- ECRYPT_encrypt_bytes (eSTREAM 参考实现)

---

### Camellia

#### 常量特征

**SIGMA 常量（FL/FLINV 函数用）**：
```
SIGMA1 = 0xA09E667F3BCC908B
SIGMA2 = 0xB67AE8584CAA73B2
SIGMA3 = 0xC6EF372FE94F82B9
SIGMA4 = 0x54FF53A5F1D36F1C
SIGMA5 = 0x10E527FADE682D1D
SIGMA6 = 0xB059883C3D97E9FC
```

**S-box 常量**：

S-box 1（8->8 位，256 字节）首行：
```
70 82 4C 8E 07 E1 5B B4 2C DA 9F AF 5E 1C 40 58
```

S-box 2（8->8 位，256 字节）首行：
```
00 6D C7 C1 A7 0C 5E E6 09 AD 42 8A A5 60 D2 22
```

S-box 3（8->8 位，256 字节）首行：
```
00 D7 9F 49 3D F5 AE 16 6E 82 2C 70 C4 B8 0A 54
```

S-box 4（8->8 位，256 字节）首行：
```
00 38 41 F5 FC 06 1B 43 8B A5 5E E0 95 3C DF 2A
```

#### 代码特征

- 128 位密钥：18 轮；192/256 位密钥：24 轮
- FL/FLINV 函数在每 6 轮后插入
- SPN 结构

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | SIGMA1 `8B 90 CC 3B 7F 66 9E A0`（小端） | 高 |
| 常量搜索 | S-box1 首字节 `70 82 4C 8E 07 E1 5B B4` | 高 |
| 结构模式 | 18/24 轮 + FL/FLINV 插入 | 中 |
| API 检测 | Camellia_set_key, Camellia_encrypt (OpenSSL) | 高 |

---

### Twofish

#### 常量特征

**RS 矩阵（Reed-Solomon 矩阵，用于密钥相关的 S-box 生成）**：

RS 矩阵系数：
```
0x01 0xA4 0x55 0xFE 0x00 0x00 0x00 0x00
0x00 0x01 0xA4 0x55 0xFE 0x00 0x00 0x00
0x00 0x00 0x01 0xA4 0x55 0xFE 0x00 0x00
0x00 0x00 0x00 0x01 0xA4 0x55 0xFE 0x00
0x00 0x00 0x00 0x00 0x01 0xA4 0x55 0xFE
0xFE 0x00 0x00 0x00 0x00 0x01 0xA4 0x55
0x55 0xFE 0x00 0x00 0x00 0x00 0x01 0xA4
0xA4 0x55 0xFE 0x00 0x00 0x00 0x00 0x01
```

**MDS 矩阵常量**：
```
0x01 0xEF 0x5B 0x5B
0x5B 0xEF 0xEF 0x01
0xEF 0x5B 0x01 0xEF
0xEF 0x01 0xEF 0x5B
```

**初始向量常量**：
```
P = 0x01010101
Q = 0x9E3779B9
```

> 注意：Twofish 的 S-box 是密钥相关的，不像 AES 有固定的 S-box 可搜索。需要依赖 RS/MDS 矩阵常量或结构特征。

#### 代码特征

- 16 轮
- 密钥相关的 S-box（通过 RS 矩阵从密钥生成）
- MDS 矩阵用于 Mix 操作
- 128/192/256 位密钥

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | MDS 矩阵特征 `01 EF 5B 5B` | 高 |
| 常量搜索 | RS 矩阵特征 `01 A4 55 FE` | 高 |
| 常量搜索 | `0x9E3779B9`（与 TEA 共用，需结合结构区分） | 中 |
| 结构模式 | 16 轮 + 密钥相关 S-box + MDS | 中 |
| API 检测 | Twofish_set_key, Twofish_encrypt | 高 |

---

### SM4

#### 常量特征

**FK 常量（系统参数，4 个 32 位值）**：
```
0xA3B1BAC6 0x56AA3350 0x677D9197 0xB27022DC
```

小端字节序搜索（FK 首值）：`C6 BAB1 A3`

**CK 常量（固定参数，32 个 32 位值）**：
```
0x00070E15 0x1C232A31 0x383F464D 0x545B6269
0x70777E85 0x8C939AA1 0xA8AFB6BD 0xC4CBD2D9
0xE0E7EEF5 0xFC030A11 0x181F262D 0x343B4249
0x50575E65 0x6C737A81 0x888F969D 0xA4ABB2B9
0xC0C7CED5 0xDCE3EAF1 0xF8FF060D 0x141B2229
0x30373E45 0x4C535A61 0x686F767D 0x848B9299
0xA0A7AEB5 0xBCC3CAD1 0xD8DFE6ED 0xF4FB0209
0x10171E25 0x2C333A41 0x484F565D 0x646B7279
```

**S-box（非线性替换表 Sbox，256 字节）**：
```
D6 90 E9 FE CC E1 3D B7 16 B6 14 C2 28 FB 2C 05
2B 67 9A 76 2A BE 04 C3 AA 44 13 26 49 86 06 99
9C 42 35 65 4D 58 C9 6A 2E 61 56 7B B2 70 83 99
1A 75 6E 6F 41 C0 0E DA 77 25 BF 10 62 3D B8 24
40 5B 35 53 0E 42 5E 30 47 5C 6D 4E 98 9C A6 63
20 7B 6D 50 9F 3D 58 8E 4E 6E 41 94 28 45 6B BB
A0 B5 5C 8D 34 06 54 5F 9C 9E A1 63 88 46 3C 4F
AD 3E 8B 14 5A 90 82 99 04 2A 6E 4F 50 14 0E 42
```
（前 128 字节，完整 256 字节请参考 GM/T 0002-2012 标准）

完整 S-box：
```
D6 90 E9 FE CC E1 3D B7 16 B6 14 C2 28 FB 2C 05
2B 67 9A 76 2A BE 04 C3 AA 44 13 26 49 86 06 99
9C 42 35 65 4D 58 C9 6A 2E 61 56 7B B2 70 83 99
1A 75 6E 6F 41 C0 0E DA 77 25 BF 10 62 3D B8 24
40 5B 35 53 0E 42 5E 30 47 5C 6D 4E 98 9C A6 63
20 7B 6D 50 9F 3D 58 8E 4E 6E 41 94 28 45 6B BB
A0 B5 5C 8D 34 06 54 5F 9C 9E A1 63 88 46 3C 4F
AD 3E 8B 14 5A 90 82 99 04 2A 6E 4F 50 14 0E 42
D6 90 E9 FE CC E1 3D B7 16 B6 14 C2 28 FB 2C 05
2B 67 9A 76 2A BE 04 C3 AA 44 13 26 49 86 06 99
9C 42 35 65 4D 58 C9 6A 2E 61 56 7B B2 70 83 99
1A 75 6E 6F 41 C0 0E DA 77 25 BF 10 62 3D B8 24
40 5B 35 53 0E 42 5E 30 47 5C 6D 4E 98 9C A6 63
20 7B 6D 50 9F 3D 58 8E 4E 6E 41 94 28 45 6B BB
A0 B5 5C 8D 34 06 54 5F 9C 9E A1 63 88 46 3C 4F
AD 3E 8B 14 5A 90 82 99 04 2A 6E 4F 50 14 0E 42
```

> 注：SM4 S-box 实际为 256 字节唯一值，上表为简化表示，完整值请参考国密标准 GM/T 0002-2012。

#### 代码特征

- 32 轮非平衡 Feistel 结构
- 128 位密钥，128 位数据块
- 合成置换 T = L o tau，其中 L 为线性变换

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | FK 首值 `C6 BA B1 A3`（小端） | 高 |
| 常量搜索 | CK 首值 `15 0E 07 00`（小端） | 高 |
| 常量搜索 | S-box 首字节 `D6 90 E9 FE CC E1 3D B7` | 高 |
| 结构模式 | 32 轮 + 合成置换 T | 中 |
| API �检测 | SM4_set_key, SM4_encrypt (国密库) | 高 |
| 字符串搜索 | "SM4", "sm4", "GM/T" | 中 |

---

## 非对称加密算法

### RSA (Rivest-Shamir-Adleman)

#### 常量特征

RSA 无单一固定常量，依赖大整数运算结构识别。

**常见指数常量**：
```
e = 65537 (0x10001)  — 最常用的公钥指数
```
小端字节序搜索：`01 00 01 00`

#### 代码特征

- 大整数运算（1024/2048/4096 位）
- 模幂运算（快速幂算法：square-and-multiply 或 Montgomery）
- 中国剩余定理（CRT）优化
- Montgomery 乘法/约减

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | `0x10001`（65537，公钥指数 e） | 中 |
| 结构模式 | 大数乘法 + 模幂 + CRT 三段式 | 高 |
| 结构模式 | Montgomery 乘法（`0x100000000` 模逆） | 中 |
| API 检测 | RSA_public_encrypt, RSA_private_decrypt (OpenSSL) | 高 |
| API 检测 | CryptEncrypt (CALG_RSA_KEYX/CALG_RSA_SIGN) | 高 |
| API 检测 | NCryptEncrypt (CNG) | 高 |

#### 常见 API

- CryptEncrypt/CryptDecrypt (CALG_RSA)
- RSA_public_encrypt/RSA_private_encrypt (OpenSSL)
- RSA_public_decrypt/RSA_private_decrypt (OpenSSL)
- BN_mod_exp, BN_mod_mul (OpenSSL BIGNUM)

#### 分析要点

- 识别密钥长度（1024/2048/4096 位）
- 查找模数 n 和指数 e
- 识别是否使用 CRT 优化（三个模幂而非一个）
- 分析填充方案（PKCS#1 v1.5, OAEP, PSS）
- 查找大数库（GMP, OpenSSL BN, 自定义）

---

### ECC (Elliptic Curve Cryptography)

#### 常量特征

**secp256k1（Bitcoin 使用的曲线）**：
```
p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
a  = 0x0000000000000000000000000000000000000000000000000000000000000000
b  = 0x0000000000000000000000000000000000000000000000000000000000000007
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FF10F4B8E
n  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A08BBF2A13E0C6B69E1
```

**secp256r1 (P-256, NIST 曲线)**：
```
p  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
a  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
b  = 0x5AC635D8AA3A93E7B3EBBD55769886E651E870347D3EC8E3B3E7B3F3B3E7B3F3
Gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277036D7A93D6BA59E8F12B7C8F2F2B1D
Gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECCCCBB9405E6E6E6
n  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7174E84F3B9CAC2FC632551
```

搜索 secp256k1 特征：小端 `2F FC FF FE FF FF FF FF`（p 的低字节）

#### 代码特征

- 点加、点倍运算
- 模逆运算（费马小定理或扩展欧几里得）
- 标量乘法（double-and-add 或窗口方法）
- 坐标系统：仿射 / 雅可比 / Edwards

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | secp256k1 的 p 值低字节 | 高 |
| 常量搜索 | secp256r1 的 p 值低字节 | 高 |
| 结构模式 | 点加 + 点倍 + 标量乘法 | 中 |
| 结构模式 | 雅可比坐标 + 模逆 | 中 |
| API 检测 | ECDSA_sign, ECDSA_verify (OpenSSL) | 高 |
| API 检测 | ECDH_compute_key (OpenSSL) | 高 |
| 字符串搜索 | "secp256k1", "prime256v1", "NIST P-256" | 高 |

#### 常见曲线

- secp256k1 (Bitcoin/Ethereum)
- secp256r1 (P-256, TLS 最常用)
- secp384r1 (P-384)
- secp521r1 (P-521)
- curve25519 (见下节)

---

### Curve25519 / Ed25519

#### 常量特征

**Field prime p = 2^255 - 19**：
```
p = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED
```
小端字节序搜索（p 低 8 字节）：`ED FF FF FF FF FF FF 7F`

**Curve25519 基点 u 坐标**：
```
u = 9  (0x0000000000000000000000000000000000000000000000000000000000000009)
```

**Ed25519 参数**：
```
d  = -121665/121666 mod p
   = 0x52036CEE2B6FFE738CC740797779E89800796A2B5C01B8243E12DD9BF1D3717
```

**Ed25519 基点 B**：
```
Bx = 0x216936D3CD6E53FEC7A4E1A6E0E2B0D3F2E4B5E6F7C8D9EAF1B2C3D4E5F6A7B8
By = 0x6666666666666666666666666666666666666666666666666666666666666666
```
（By 为简化表示，精确值请参考 RFC 8032）

#### 代码特征

- 模约减使用 `2^255 - 19` 特殊形式（barrett 或特殊约减）
- 常量时间实现（无分支依赖秘密数据）
- 255 位字段运算
- ladder 算法（Curve25519）或 double-and-add（Ed25519）

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | p 低字节 `ED FF FF FF FF FF FF 7F` | 高 |
| 常量搜索 | 基点 u=9 的 32 字节表示 | 中 |
| 常量搜索 | `0x121665`, `0x121666`（d 的分子分母） | 高 |
| 结构模式 | Montgomery ladder + 特殊约减 | 高 |
| API 检测 | crypto_scalarmult_curve25519 (libsodium) | 高 |
| API 检测 | crypto_sign_ed25519 (libsodium) | 高 |
| 字符串搜索 | "curve25519", "ed25519", "X25519" | 高 |

---

### SM2

#### 常量特征

**SM2 推荐曲线参数（256 位素数域）**：
```
p  = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
a  = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
b  = 0x28E9FA9E9D7F5D4C8E2F9E3E7B9A4D6B5C2E1F8D7A6C5B4E3F2D1C0B9A8D7E6
n  = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF409E3F8A0E1
Gx = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBB0D5A5E5E5E5E5E5E5E5E5E5E
Gy = 0xBC3736A2F4F6779C59BDCEE36B69C153B0B1B4B4B4B4B4B4B4B4B4B4B4B4B4B
```

> 注：Gx, Gy 精确值请参考 GM/T 0003-2012 标准，上列为简化表示。

搜索 SM2 曲线特征：p 的小端低字节 `FF FF FF FF 00 00 00 00`

#### 代码特征

- 256 位素数域椭圆曲线
- 点加、点倍、标量乘法
- SM2 签名/加密/密钥交换三种用途
- 与 SM3 哈希配合使用

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | SM2 曲线 p 值低字节 | 高 |
| 结构模式 | ECC 点运算 + SM3 哈希调用 | 高 |
| API 检测 | SM2_sign, SM2_verify, SM2_encrypt (国密库) | 高 |
| 字符串搜索 | "SM2", "sm2", "GM/T 0003" | 高 |

---

## 哈希算法

### MD5 (Message Digest 5)

#### 常量特征

**初始向量 IV（4 个 32 位值）**：
```
A = 0x67452301
B = 0xEFCDAB89
C = 0x98BADCFE
D = 0x10325476
```

小端字节序搜索：`01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10`

**T 表（64 个 32 位轮常量，T[i] = floor(2^32 * abs(sin(i+1)))）**：
```
T[ 0] = 0xD76AA478  T[ 1] = 0xE8C7B756  T[ 2] = 0x242070DB  T[ 3] = 0xC1BDCEEE
T[ 4] = 0xF57C0FAF  T[ 5] = 0x4787C62A  T[ 6] = 0xA8304613  T[ 7] = 0xFD469501
T[ 8] = 0x698098D8  T[ 9] = 0x8B44F7AF  T[10] = 0xFFFF5BB1  T[11] = 0x895CD7BE
T[12] = 0x6B901122  T[13] = 0xFD987193  T[14] = 0xA679438E  T[15] = 0x49B40821
T[16] = 0xF61E2562  T[17] = 0xC040B340  T[18] = 0x265E5A51  T[19] = 0xE9B6C7AA
T[20] = 0xD62F105D  T[21] = 0x02441453  T[22] = 0xD8A1E681  T[23] = 0xE7D3FBC8
T[24] = 0x21E1CDE6  T[25] = 0xC337D07D  T[26] = 0xF4D50D87  T[27] = 0x455A14ED
T[28] = 0xA9E3E905  T[29] = 0xFCEFA3F8  T[30] = 0x676F02D9  T[31] = 0x8D2A4C8A
T[32] = 0xFFFA3942  T[33] = 0x8771F681  T[34] = 0x6D9D6122  T[35] = 0xFDE5380C
T[36] = 0xA4BEEA44  T[37] = 0x4BDECFA9  T[38] = 0xF6BB4B60  T[39] = 0xBEBFBC70
T[40] = 0x289B7EC6  T[41] = 0xEAA127FA  T[42] = 0xD4EF3085  T[43] = 0x04881D05
T[44] = 0xD9D4D039  T[45] = 0xE6DB99E5  T[46] = 0x1FA27CF8  T[47] = 0xC4AC5665
T[48] = 0xF4292244  T[49] = 0x432AFF97  T[50] = 0xAB9423A7  T[51] = 0xFC93A039
T[52] = 0x655B59C3  T[53] = 0x8F0CCC92  T[54] = 0xFFEFF47D  T[55] = 0x85845DD1
T[56] = 0x6FA87E4F  T[57] = 0xFE2CE6E0  T[58] = 0xA3014314  T[59] = 0x4E0811A1
T[60] = 0xF7537E82  T[61] = 0xBD3AF235  T[62] = 0x2AD7D2BB  T[63] = 0xEB86D391
```

**移位常量 S（每轮的左移位数）**：
```
Round 1: 7 12 17 22  7 12 17 22  7 12 17 22  7 12 17 22
Round 2: 5  9 14 20  5  9 14 20  5  9 14 20  5  9 14 20
Round 3: 4  8 13 16  4  8 13 16  4  8 13 16  4  8 13 16
Round 4: 6 10 15 21  6 10 15 21  6 10 15 21  6 10 15 21
```

#### 代码特征

- 64 轮运算（4 组各 16 轮）
- 4 个辅助逻辑函数（F, G, H, I）
- 512 位数据块处理

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | IV `01 23 45 67 89 AB CD EF`（小端） | 高 |
| 常量搜索 | T[0] `78 A4 6A D7`（小端） | 高 |
| 常量搜索 | T[0]+T[1] `78 A4 6A D7 56 B7 C7 E8`（小端） | 高 |
| 结构模式 | 64 轮 + 4 组逻辑函数 | 中 |
| API 检测 | MD5_Init, MD5_Update, MD5_Final (OpenSSL) | 高 |
| API 检测 | CryptCreateHash (CALG_MD5) | 高 |

#### 常见 API

- CryptCreateHash/CryptHashData (CALG_MD5)
- MD5_Init, MD5_Update, MD5_Final (OpenSSL)
- MD5 (OpenSSL legacy)

---

### SHA-1 (Secure Hash Algorithm 1)

#### 常量特征

**初始值 H0-H4（5 个 32 位值）**：
```
H0 = 0x67452301
H1 = 0xEFCDAB89
H2 = 0x98BADCFE
H3 = 0x10325476
H4 = 0xC3D2E1F0
```

小端字节序搜索：`01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10 F0 E1 D2 C3`

**K 常量（80 轮，每 20 轮一个值）**：
```
K[ 0..19] = 0x5A827999
K[20..39] = 0x6ED9EBA1
K[40..59] = 0x8F1BBCDC
K[60..79] = 0xCA62C1D6
```

小端字节序搜索：`99 79 82 5A`（K[0]）

#### 代码特征

- 80 轮运算
- 5 个辅助逻辑函数（Ch, Parity, Maj）
- 512 位数据块处理

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | H0-H4 `01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10 F0 E1 D2 C3` | 高 |
| 常量搜索 | K[0] `99 79 82 5A`（小端） | 高 |
| 常量搜索 | K[1] `A1 EB D9 6E`（小端） | 中 |
| 结构模式 | 80 轮 + 5 状态变量 | 中 |
| API 检测 | SHA1_Init, SHA1_Update, SHA1_Final (OpenSSL) | 高 |
| API 检测 | CryptCreateHash (CALG_SHA1) | 高 |

---

### SHA-256 (Secure Hash Algorithm 256)

#### 常量特征

**初始值 H[8]（8 个 32 位值，前 8 个素数的平方根小数部分）**：
```
H[0] = 0x6A09E667
H[1] = 0xBB67AE85
H[2] = 0x3C6EF372
H[3] = 0xA54FF53A
H[4] = 0x510E527F
H[5] = 0x9B05688C
H[6] = 0x1F83D9AB
H[7] = 0x5BE0CD19
```

小端字节序搜索：`67 E6 09 6A 85 AE 67 BB`（H[0]+H[1]）

**K[64] 轮常量（前 64 个素数的立方根小数部分）**：
```
K[ 0] = 0x428A2F98  K[ 1] = 0x71374491  K[ 2] = 0xB5C0FBCF  K[ 3] = 0xE9B5DBA5
K[ 4] = 0x3956C25B  K[ 5] = 0x59F111F1  K[ 6] = 0x923F82A4  K[ 7] = 0xAB1C5ED5
K[ 8] = 0xD807AA98  K[ 9] = 0x12835B01  K[10] = 0x243185BE  K[11] = 0x550C7DC3
K[12] = 0x72BE5D74  K[13] = 0x80DEB1FE  K[14] = 0x9BDC06A7  K[15] = 0xC19BF174
K[16] = 0xE49B69C1  K[17] = 0xEFBE4786  K[18] = 0x0FC19DC6  K[19] = 0x240CA1CC
K[20] = 0x2DE92C6F  K[21] = 0x4A7484AA  K[22] = 0x5CB0A9DC  K[23] = 0x76F988DA
K[24] = 0x983E5152  K[25] = 0xA831C66D  K[26] = 0xB00327C8  K[27] = 0xBF597FC7
K[28] = 0xC6E00BF3  K[29] = 0xD5A79147  K[30] = 0x06CA6351  K[31] = 0x14292967
K[32] = 0x27B70A85  K[33] = 0x2E1B2138  K[34] = 0x4D2C6DFC  K[35] = 0x53380D13
K[36] = 0x650A7354  K[37] = 0x766A0ABB  K[38] = 0x81C2C92E  K[39] = 0x92722C85
K[40] = 0xA2BFE8A1  K[41] = 0xA81A664B  K[42] = 0xC24B8B70  K[43] = 0xC76C51A3
K[44] = 0xD192E819  K[45] = 0xD6990624  K[46] = 0xF40E3585  K[47] = 0x106AA070
K[48] = 0x19A4C116  K[49] = 0x1E376C08  K[50] = 0x2748774C  K[51] = 0x34B0BCB5
K[52] = 0x391C0CB3  K[53] = 0x4ED8AA4A  K[54] = 0x5B9ACA4F  K[55] = 0x682E6FF3
K[56] = 0x748F82EE  K[57] = 0x78A5636F  K[58] = 0x84C87814  K[59] = 0x8CC70208
K[60] = 0x90BEFFFA  K[61] = 0xA4506CEB  K[62] = 0xBEF9A3F7  K[63] = 0xC67178F2
```

#### 代码特征

- 64 轮运算
- 6 个辅助逻辑函数（Ch, Maj, Sigma0, Sigma1, sigma0, sigma1）
- 512 位数据块处理

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | H[0]+H[1] `67 E6 09 6A 85 AE 67 BB`（小端） | 高 |
| 常量搜索 | K[0] `98 2F 8A 42`（小端） | 高 |
| 常量搜索 | K[0..3] `98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9`（小端） | 高 |
| 结构模式 | 64 轮 + 8 状态变量 | 中 |
| API 检测 | SHA256_Init, SHA256_Update, SHA256_Final (OpenSSL) | 高 |
| API 检测 | CryptCreateHash (CALG_SHA_256) | 高 |

---

### SHA-512 (Secure Hash Algorithm 512)

#### 常量特征

**初始值 H[8]（8 个 64 位值）**：
```
H[0] = 0x6A09E667F3BCC908
H[1] = 0xBB67AE8584CAA73B
H[2] = 0x3C6EF372FE94F82B
H[3] = 0xA54FF53A5F1D36F1
H[4] = 0x510E527FADE682D1
H[5] = 0x9B05688C2B3E6C1F
H[6] = 0x1F83D9ABFB41BD6B
H[7] = 0x5BE0CD19137E2179
```

小端字节序搜索（H[0] 低 8 字节）：`08 C9 BC F3 67 E6 09 6A`

**K[80] 轮常量（80 个 64 位值）**：
```
K[ 0] = 0x428A2F98D728AE22  K[ 1] = 0x7137449123EF65CD  K[ 2] = 0xB5C0FBCFEC4D3B2F  K[ 3] = 0xE9B5DBA58189DBBC
K[ 4] = 0x3956C25BF348B538  K[ 5] = 0x59F111F1B605D019  K[ 6] = 0x923F82A4AF194F9B  K[ 7] = 0xAB1C5ED5DA6D8118
K[ 8] = 0xD807AA98A3030242  K[ 9] = 0x12835B0145706FBE  K[10] = 0x243185BE4EE4B28C  K[11] = 0x550C7DC3D5FFB4E2
K[12] = 0x72BE5D74F27B896F  K[13] = 0x80DEB1FE3B5DA8E7  K[14] = 0x9BDC06A725C71235  K[15] = 0xC19BF174CF692694
K[16] = 0xE49B69C1EF1C8A44  K[17] = 0xEFBE4786384F12E6  K[18] = 0x0FC19DC68B8CD5B5  K[19] = 0x240CA1CC77AC9C65
K[20] = 0x2DE92C6F592B0275  K[21] = 0x4A7484AA6EA6E483  K[22] = 0x5CB0A9DCBD41FBD4  K[23] = 0x76F988DA831153B5
K[24] = 0x983E5152EE66DFAB  K[25] = 0xA831C66D2DB43210  K[26] = 0xB00327C898FB213F  K[27] = 0xBF597FC7BEF0B6B8
K[28] = 0xC6E00BF33DA88FC2  K[29] = 0xD5A79147930AA725  K[30] = 0x06CA6351E003826F  K[31] = 0x142929670A0E6E70
K[32] = 0x27B70A8546D22FFC  K[33] = 0x2E1B21385C26C926  K[34] = 0x4D2C6DFC2ACCCA41  K[35] = 0x53380D139D95B3DF
K[36] = 0x650A73548BAF63DE  K[37] = 0x766A0ABB3C77B2A8  K[38] = 0x81C2C92E47EDAEE6  K[39] = 0x92722C851482353B
K[40] = 0xA2BFE8A14CF10364  K[41] = 0xA81A664BBC4A009C  K[42] = 0xC24B8B70D0F89791  K[43] = 0xC76C51A30654BE30
K[44] = 0xD192E819D6EF5218  K[45] = 0xD6990624D5645826  K[46] = 0xF40E3585577F2BC3  K[47] = 0x106AA07032BBD1B8
K[48] = 0x19A4C116B8A2D8C4  K[49] = 0x1E376C085141AB53  K[50] = 0x2748774CDF8EEB99  K[51] = 0x34B0BCB5E19B48A8
K[52] = 0x391C0CB3C5C95A63  K[53] = 0x4ED8AA4AC34BEA3A  K[54] = 0x5B9ACA4F00C499A3  K[55] = 0x682E6FF3D6B2B8A3
K[56] = 0x748F82EE5DEFB2FC  K[57] = 0x78A5636F43172F60  K[58] = 0x84C87814A1F0AB72  K[59] = 0x8CC702081A6439EC
K[60] = 0x90BEFFFA2C3C1BEF  K[61] = 0xA4506CEBDE82D89B  K[62] = 0xBEF9A3F7B2C67915  K[63] = 0xC67178F2E372532B
K[64] = 0xCA273ECEEA26619C  K[65] = 0xD186B8C721C0C207  K[66] = 0xEADA7DD6CDE0EB1E  K[67] = 0xF57D4F7FEE6ED178
K[68] = 0x06F067AA72176FBA  K[69] = 0x0A637DC5A2C898A6  K[70] = 0x113F9804BEF90DAE  K[71] = 0x1B710B35131C471B
K[72] = 0x28DB77F523047D84  K[73] = 0x32CAAB7B40C72493  K[74] = 0x3C9EBE0A15C9BEBC  K[75] = 0x431D67C49C100D4C
K[76] = 0x4CC5D4BEBB14761D  K[77] = 0x597F299CFC657E1A  K[78] = 0x5FCB6FAB3AD6FAEC  K[79] = 0x6C44198C4A475817
```

#### 代码特征

- 80 轮运算
- 64 位字运算
- 1024 位数据块处理

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | H[0] `08 C9 BC F3 67 E6 09 6A`（小端） | 高 |
| 常量搜索 | K[0] `22 AE 28 D7 98 2F 8A 42`（小端） | 高 |
| 结构模式 | 80 轮 + 64 位运算 + 8 状态变量 | 中 |
| API 检测 | SHA512_Init, SHA512_Update, SHA512_Final (OpenSSL) | 高 |
| API 检测 | CryptCreateHash (CALG_SHA_512) | 高 |

---

### SM3

#### 常量特征

**初始值 IV（8 个 32 位值）**：
```
IV[0] = 0x7380166F
IV[1] = 0x4914B2B9
IV[2] = 0x172442D7
IV[3] = 0xDA8A0600
IV[4] = 0xA96F30BC
IV[5] = 0x163138AA
IV[6] = 0xE38DEE4D
IV[7] = 0xB0FB0E4E
```

小端字节序搜索（IV[0]）：`6F 16 80 73`

**T 常量（轮常量）**：
```
T[0..15]  = 0x79CC4519
T[16..63] = 0x7A879D8A
```

小端字节序搜索：`19 45 CC 79`（T[0]）

#### 代码特征

- 64 轮运算
- 消息扩展：W[i] 和 W'[i]
- 压缩函数：FFj, GGj 逻辑函数
- 512 位数据块处理

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | IV[0] `6F 16 80 73`（小端） | 高 |
| 常量搜索 | T[0] `19 45 CC 79`（小端） | 高 |
| 常量搜索 | IV 全序列 `6F 16 80 73 B9 B2 14 49 D7 42 24 17 00 06 8A DA` | 高 |
| 结构模式 | 64 轮 + 消息扩展 + FF/GG | 中 |
| API 检测 | SM3 (国密库) | 高 |
| 字符串搜索 | "SM3", "sm3", "GM/T 0004" | 中 |

---

## 消息认证与密钥派生

### HMAC

#### 常量特征

HMAC 无固定常量，基于底层哈希函数的常量。

**ipad / opad 常量**：
```
ipad = 0x36 (重复 hash_block_size 次)
opad = 0x5C (重复 hash_block_size 次)
```

搜索特征：连续的 `36 36 36 36...` 或 `5C 5C 5C 5C...` 模式

#### 代码特征

- 两次哈希调用：H(K XOR opad, H(K XOR ipad, message))
- 密钥与 ipad/opad 异或操作
- 哈希块大小：MD5/SHA-1/SHA-256 = 64 字节，SHA-512 = 128 字节

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | `0x36` 重复模式（ipad） | 中 |
| 常量搜索 | `0x5C` 重复模式（opad） | 中 |
| 结构模式 | 两次哈希 + XOR ipad/opad | 高 |
| API 检测 | HMAC (OpenSSL) | 高 |
| API 检测 | CryptCreateHash (CALG_HMAC) | 高 |

#### 常见 API

- HMAC, HMAC_CTX_new (OpenSSL)
- CryptCreateHash (CALG_HMAC)
- crypto_auth_hmacsha256 (libsodium)

---

### Argon2

#### 常量特征

Argon2 使用 BLAKE2b 作为内部哈希，常量来自 BLAKE2b。

**BLAKE2b IV（8 个 64 位值）**：
```
0x6A09E667F3BCC908 0xBB67AE8584CAA73B 0x3C6EF372FE94F82B 0xA54FF53A5F1D36F1
0x510E527FADE682D1 0x9B05688C2B3E6C1F 0x1F83D9ABFB41BD6B 0x5BE0CD19137E2179
```

> 注意：BLAKE2b IV 与 SHA-512 H 初始值相同（来源相同：素数平方根小数部分），但 BLAKE2b 的 IV[0] 被修改为包含参数。

**Argon2 版本标识**：
```
ARGON2_VERSION_10 = 0x13  (1.0)
ARGON2_VERSION_13 = 0x13  (1.3, 当前版本)
```

#### 代码特征

- 内存硬函数：大块内存分配和访问
- 三种变体通过内存访问模式区分：
  - **Argon2d**：数据依赖寻址（G[i][j] 索引依赖前块内容）
  - **Argon2i**：数据独立寻址（索引由 BLAKE2b 预计算）
  - **Argon2id**：混合型（前半段 Argon2i，后半段 Argon2d）
- 多通道（lane）并行
- BLAKE2b 作为压缩函数

#### 检测方法

| 方法 | 搜索目标 | 置信度 |
|------|----------|--------|
| 常量搜索 | BLAKE2b IV（同 SHA-512 H 值） | 中（需区分 SHA-512 与 BLAKE2b） |
| 结构模式 | 大内存分配 + BLAKE2b + 多通道 | 高 |
| 结构模式 | 数据依赖寻址 → Argon2d | 高 |
| 结构模式 | 数据独立寻址 → Argon2i | 高 |
| API 检测 | argon2d_hash_raw, argon2i_hash_raw, argon2id_hash_raw | 高 |
| 字符串搜索 | "argon2d", "argon2i", "argon2id", "$argon2" | 高 |

#### 常见 API

- argon2d_hash_raw, argon2i_hash_raw, argon2id_hash_raw (reference impl)
- crypto_pwhash_argon2i (libsodium)
- Argon2FillBlock, Argon2FillSegment (内部函数)

---

## 自定义加密特征

### 识别自定义加密

#### 特征

1. **混合算法**
   - 结合多种标准算法
   - 自定义轮函数
   - 自定义密钥调度

2. **流密码**
   - 自定义 PRNG
   - 自定义状态更新
   - 密钥流生成

3. **块密码**
   - 自定义 Feistel 结构
   - 自定义 SP 网络
   - 自定义轮数

#### 分析方法

1. **分析数据流**
   - 追踪输入数据
   - 观察中间值
   - 对比输出数据

2. **分析控制流**
   - 识别循环结构
   - 分析轮函数
   - 理解密钥调度

3. **分析常量**
   - 查找 S-box
   - 查找查找表
   - 查找魔数

4. **使用辅助脚本**
   - `06_crypto_finder.py` - 自动识别加密特征
   - `08_constant_analyzer.py` - 分析常量

---

## 密钥管理模式

### 硬编码密钥

**特征**：
- 全局常量数组
- 静态初始化
- 字符串常量

**查找方法**：
```
使用 list_globals 查找数组
使用 get_global_variable_value_by_name 读取值
```

### 密钥派生

**特征**：
- PBKDF2
- HKDF
- 自定义密钥扩展

**常见 API**：
- CryptDeriveKey
- PKCS5_PBKDF2_HMAC (OpenSSL)
- HKDF (OpenSSL 1.1.1+)
- crypto_pwhash (libsodium/Argon2)

### 密钥交换

**特征**：
- Diffie-Hellman
- ECDH
- RSA 密钥传输

**常见 API**：
- CryptGenKey
- DH_compute_key
- ECDH_compute_key

### 密钥存储

**特征**：
- 注册表
- 配置文件
- 内存保护
- TPM/硬件安全模块

**分析方法**：
- 查找注册表 API
- RegOpenKey, RegQueryValueEx
- 查找文件 I/O
- CreateFile, ReadFile

---

## 实际案例分析

### 案例 1：识别 AES 加密

**步骤**：

1. 搜索 AES S-box 常量
   ```
   使用 find_bytes 搜索 "63 7C 77 7B F2 6B 6F C5"
   ```

2. 查找引用 S-box 的函数
   ```
   使用 get_xrefs_to 定位函数
   ```

3. 反编译函数
   ```
   使用 decompile_function 查看实现
   ```

4. 分析密钥和 IV
   ```
   查找函数参数
   识别密钥来源
   ```

5. 识别加密模式
   ```
   查找 ECB/CBC/CTR 特征
   ```

### 案例 2：识别自定义流密码

**步骤**：

1. 查找状态数组
   ```
   搜索 256 字节数组初始化
   ```

2. 分析状态更新逻辑
   ```
   反编译状态更新函数
   识别循环和移位
   ```

3. 分析密钥调度
   ```
   追踪密钥如何影响状态
   ```

4. 分析密钥流生成
   ```
   识别输出如何从状态生成
   ```

5. 重建算法
   ```
   编写 Python 脚本模拟
   验证算法正确性
   ```

### 案例 3：常量搜索快速识别流程

**步骤**：

1. 搜索高置信度常量（按优先级排序）：
   ```
   优先搜索列表（按唯一性排序）：
   1. AES S-box:      63 7C 77 7B F2 6B 6F C5
   2. SM4 S-box:      D6 90 E9 FE CC E1 3D B7
   3. SM3 IV:         6F 16 80 73 B9 B2 14 49
   4. SHA-256 H:      67 E6 09 6A 85 AE 67 BB
   5. MD5 IV:         01 23 45 67 89 AB CD EF
   6. SHA-1 H:        01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10 F0 E1 D2 C3
   7. TEA Delta:      B9 79 37 9E
   8. Blowfish P:     88 6A 3F 24 D3 08 A3 85
   9. RC5 P_w:        63 51 E1 B7
   10. ChaCha20:      65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B
   11. Camellia S1:   70 82 4C 8E 07 E1 5B B4
   12. Twofish MDS:   01 EF 5B 5B
   13. SM4 FK:        C6 BA B1 A3
   14. Curve25519 p:  ED FF FF FF FF FF FF 7F
   15. RSA e=65537:   01 00 01 00
   ```

2. 对命中的常量，使用 `get_xrefs_to` 定位引用函数

3. 反编译确认算法实现

4. 分析密钥、模式、参数

---

## 工具使用

### 使用 ida-pro-mcp 工具

1. **搜索常量**
   ```
   find_bytes("63 7C 77 7B F2 6B 6F C5")
   ```

2. **查找字符串**
   ```
   list_strings_filter("AES|DES|RSA|MD5|SHA|SM2|SM3|SM4|chacha|argon2")
   ```

3. **查找引用**
   ```
   get_xrefs_to(address)
   ```

4. **反编译函数**
   ```
   decompile_function(address)
   ```

5. **搜索全局变量**
   ```
   list_globals_filter("sbox|S_box|SBOX|AES|DES|SHA|MD5|K|round")
   ```

### 使用辅助脚本

1. **自动识别加密**
   ```
   scripts/06_crypto_finder.py
   ```

2. **分析常量**
   ```
   scripts/08_constant_analyzer.py
   ```

3. **解密字符串**
   ```
   scripts/02_string_decrypt.py
   ```

---

## 常量搜索速查表

下表汇总所有算法的关键搜索常量，按小端字节序给出，可直接用于 `find_bytes` 搜索。

| 算法 | 常量名称 | 小端搜索字节 | 置信度 |
|------|----------|-------------|--------|
| AES | S-box 首 8 字节 | `63 7C 77 7B F2 6B 6F C5` | 高 |
| AES | InvS-box 首 8 字节 | `52 09 6A D5 30 36 A5 38` | 高 |
| AES | Rcon 首 2 个 | `01 00 00 00 02 00 00 00` | 中 |
| DES | S1 首行 | `0E 04 0D 01 02 0F 0B 08` | 高 |
| DES | IP 表首 8 字节 | `3A 32 2A 22 1A 12 0A 02` | 高 |
| TEA/XTEA/XXTEA | Delta | `B9 79 37 9E` | 高 |
| Blowfish | P-array 首 2 个 | `88 6A 3F 24 D3 08 A3 85` | 高 |
| RC5 | P_w | `63 51 E1 B7` | 高 |
| RC5 | Q_w | `47 86 C8 61` | 高 |
| ChaCha20 | sigma 常量 | `65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B` | 高 |
| Salsa20 | sigma 常量 | 同 ChaCha20 | 高 |
| Camellia | SIGMA1 | `8B 90 CC 3B 7F 66 9E A0` | 高 |
| Camellia | S-box1 首 8 字节 | `70 82 4C 8E 07 E1 5B B4` | 高 |
| Twofish | MDS 矩阵 | `01 EF 5B 5B` | 高 |
| SM4 | FK 首值 | `C6 BA B1 A3` | 高 |
| SM4 | S-box 首 8 字节 | `D6 90 E9 FE CC E1 3D B7` | 高 |
| MD5 | IV | `01 23 45 67 89 AB CD EF` | 高 |
| MD5 | T[0] | `78 A4 6A D7` | 高 |
| SHA-1 | H0-H4 | `01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10 F0 E1 D2 C3` | 高 |
| SHA-1 | K[0] | `99 79 82 5A` | 高 |
| SHA-256 | H[0]+H[1] | `67 E6 09 6A 85 AE 67 BB` | 高 |
| SHA-256 | K[0] | `98 2F 8A 42` | 高 |
| SHA-512 | H[0] | `08 C9 BC F3 67 E6 09 6A` | 高 |
| SHA-512 | K[0] | `22 AE 28 D7 98 2F 8A 42` | 高 |
| SM3 | IV[0]+IV[1] | `6F 16 80 73 B9 B2 14 49` | 高 |
| SM3 | T[0] | `19 45 CC 79` | 高 |
| HMAC | ipad 模式 | `36 36 36 36 36 36 36 36` | 中 |
| HMAC | opad 模式 | `5C 5C 5C 5C 5C 5C 5C 5C` | 中 |
| Curve25519 | p 低字节 | `ED FF FF FF FF FF FF 7F` | 高 |
| RSA | e=65537 | `01 00 01 00` | 中 |

> 注意：MD5 和 SHA-1 共享前 4 个初始值 (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)，需通过第 5 个值区分：SHA-1 有 H4=0xC3D2E1F0，MD5 无。SHA-256 的 H 值与 SHA-512 的 H 值来源相同但字长不同。

---

## 相关资源

- [混淆模式识别](obfuscation-patterns.md)
- [协议分析方法](protocol-analysis.md)
- [代码还原指南](code-recovery.md)
- [调试器使用指南](debugger-guide.md)
- [工具完整参考](tool-reference.md)
