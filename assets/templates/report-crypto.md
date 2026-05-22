# 加密算法分析报告

## 1. 基本信息

| 项目 | 内容 |
|------|------|
| 文件路径 | {{file_path}} |
| 架构 | {{architecture}} |
| 分析时间 | {{analysis_date}} |

---

## 2. 识别的加密算法

### 算法 1: {{algorithm_1_name}}

| 属性 | 值 |
|------|-----|
| 算法类型 | {{algorithm_1_type}} |
| 密钥长度 | {{algorithm_1_key_size}} |
| 块大小 | {{algorithm_1_block_size}} |
| 加密模式 | {{algorithm_1_mode}} |
| 函数地址 | {{algorithm_1_address}} |

**实现细节**:
{{algorithm_1_implementation}}

**使用位置**:
- {{algorithm_1_usage_1}}
- {{algorithm_1_usage_2}}

### 算法 2: {{algorithm_2_name}}

| 属性 | 值 |
|------|-----|
| 算法类型 | {{algorithm_2_type}} |
| 密钥长度 | {{algorithm_2_key_size}} |
| 块大小 | {{algorithm_2_block_size}} |
| 加密模式 | {{algorithm_2_mode}} |
| 函数地址 | {{algorithm_2_address}} |

**实现细节**:
{{algorithm_2_implementation}}

**使用位置**:
- {{algorithm_2_usage_1}}
- {{algorithm_2_usage_2}}

---

## 3. 密钥分析

### 硬编码密钥

| 密钥名称 | 地址 | 类型 | 值 | 用途 |
|----------|------|------|-----|------|
{{hardcoded_keys_table}}

### 密钥派生

#### 密钥派生函数 1
- **函数地址**: {{key_derivation_1_address}}
- **函数名称**: {{key_derivation_1_name}}
- **派生方法**: {{key_derivation_1_method}}

**派生过程**:
{{key_derivation_1_process}}

#### 密钥派生函数 2
- **函数地址**: {{key_derivation_2_address}}
- **函数名称**: {{key_derivation_2_name}}
- **派生方法**: {{key_derivation_2_method}}

**派生过程**:
{{key_derivation_2_process}}

### 密钥存储

| 存储位置 | 类型 | 说明 |
|----------|------|------|
{{key_storage_table}}

---

## 4. 加密函数分析

### 加密函数 1

- **函数地址**: {{encrypt_func_1_address}}
- **函数名称**: {{encrypt_func_1_name}}
- **算法**:函数 {{encrypt_func_1_algorithm}}

**函数原型**:
```c
{{encrypt encrypt_func_1_prototype}}
```

**参数说明**:
| 参数 | 类型 | 说明 |
|------|------|------|
{{encrypt_func_1_params_table}}

**反编译代码**:
```c
{{encrypt_func_1_decompilation}}
```

**使用示例**:
{{encrypt_func_1_usage_example}}

### 加密函数 2

- **函数地址**: {{encrypt_func_2_address}}
- **函数名称**: {{encrypt_func_2_name}}
- **算法**: {{encrypt_func_2_algorithm}}

**函数原型**:
```c
{{encrypt_func_2_prototype}}
```

**参数说明**:
| 参数 | 类型 | 说明 |
|------|------|------|
{{encrypt_func_2_params_table}}

**反编译代码**:
```c
{{encrypt_func_2_decompilation}}
```

**使用示例**:
{{encrypt_func_2_usage_example}}

---

## 5. 解密函数分析

### 解密函数 1

- **函数地址**: {{decrypt_func_1_address}}
- **函数名称**: {{decrypt_func_1_name}}
- **算法**: {{decrypt_func_1_algorithm}}

**函数原型**:
```c
{{decrypt_func_1_prototype}}
```

**参数说明**:
| 参数 | 类型 | 说明 |
|------|------|------|
{{decrypt_func_1_params_table}}

**反编译代码**:
```c
{{decrypt_func_1_decompilation}}
```

**使用示例**:
{{decrypt_func_1_usage_example}}

---

## 6. 加密模式分析

### ECB 模式

**使用位置**:
{{ecb_usage}}

**安全性**: {{ecb_security}}

### CBC 模式

**使用位置**:
{{cbc_usage}}

**IV 使用**:
{{cbc_iv_usage}}

**安全性**: {{cbc_security}}

### CTR 模式

**使用位置**:
{{ctr_usage}}

**Nonce 使用**:
{{ctr_nonce_usage}}

**安全性**: {{ctr_security}}

---

## 7. 初始化向量（IV）分析

| IV 名称 | 地址 | 大小 | 生成方式 | 使用位置 |
|---------|------|------|----------|----------|
{{iv_table}}

---

## 8. 加密常量分析

### S-box

| S-box 名称 | 地址 | 大小 | 算法 |
|------------|------|------|------|
{{sbox_table}}

### 其他常量

| 常量名称 | 地址 | 值 | 用途 |
|----------|------|-----|------|
{{other_constants_table}}

---

## 9. 加密数据流

### 数据流 1

- **源地址**: {{data_flow_1_source}}
- **目标地址**: {{data_flow_1_destination}}
- **加密函数**: {{data_flow_1_encrypt_func}}
- **密钥**: {{data_flow_1_key}}

**数据流图**:
{{data_flow_1_diagram}}

### 数据流 2

- **源地址**: {{data_flow_2_source}}
- **目标地址**: {{data_flow_2_destination}}
- **加密函数**: {{data_flow_2_encrypt_func}}
- **密钥**: {{data_flow_2_key}}

**数据流图**:
{{data_flow_2_diagram}}

---

## 10. 安全性评估

### 加密强度

| 算法 | 密钥长度 | 强度 | 建议 |
|------|----------|------|------|
{{crypto_strength_table}}

### 潜在问题

| 问题 | 严重程度 | 说明 | 建议 |
|------|----------|------|------|
{{crypto_issues_table}}

---

## 11. 解密方法

### 方法 1: 使用提取的密钥

**步骤**:
1. {{decrypt_method_1_step_1}}
2. {{decrypt_method_1_step_2}}
3. {{decrypt_method_1_step_3}}

**示例代码**:
```python
{{decrypt_method_1_example}}
```

### 方法 2: 动态分析

**步骤**:
1. {{decrypt_method_2_step_1}}
2. {{decrypt_method_2_step_2}}
3. {{decrypt_method_2_step_3}}

**示例代码**:
```python
{{decrypt_method_2_example}}
```

---

## 12. 测试向量

| 测试用例 | 输入 | 密钥 | IV | 预期输出 | 实际输出 | 结果 |
|----------|------|------|-----|----------|----------|------|
{{test_vectors_table}}

---

## 13. 结论

### 加密使用总结
{{encryption_summary}}

### 安全性评估
{{security_assessment}}

### 改进建议
{{improvement_recommendations}}

---

## 14. 附录

### 加密函数列表
{{encryption_functions_list}}

### 解密函数列表
{{decryption_functions_list}}

### 密钥列表
{{keys_list}}

### 参考资料
- {{crypto_reference_1}}
- {{crypto_reference_2}}

---

*报告生成时间: {{report_date}}*
*分析师: {{analyst}}*
