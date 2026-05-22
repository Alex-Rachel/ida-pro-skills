# 逆向分析详细报告

## 1. 基本信息

| 项目 | 内容 |
|------|------|
| 文件路径 | {{file_path}} |
| 架构 | {{architecture}} |
| 基址 | {{base_address}} |
| 大小 | {{file_size}} |
| MD5 | {{md5_hash}} |
| SHA256 | {{sha256_hash}} |
| 分析时间 | {{analysis_date}} |

---

## 2. 入口点

| 名称 | 地址 | 类型 |
|------|------|------|
{{entry_points_table}}

---

## 3. 导入 API

### 网络相关
{{network_imports}}

### 文件操作
{{file_imports}}

### 加密相关
{{crypto_imports}}

### 其他
{{other_imports}}

---

## 4. 关键字符串

### URL 和域名
{{urls_domains}}

### 错误消息
{{error_messages}}

### 其他字符串
{{other_strings}}

---

## 5. 函数分析

### 主要函数

#### {{function_1_name}}
- **地址**: {{function_1_address}}
- **功能**: {{function_1_description}}
- **调用者**: {{function_1_callers}}
- **被调用**: {{function_1_callees}}

**反编译代码**:
```c
{{function_1_decompilation}}
```

#### {{function_2_name}}
- **地址**: {{function_2_address}}
- **功能**: {{function_2_description}}
- **调用者**: {{function_2_callers}}
- **被调用**: {{function_2_callees}}

**反编译代码**:
```c
{{function_2_decompilation}}
```

---

## 6. 数据结构

### 定义的结构体

#### {{struct_1_name}}
```c
{{struct_1_definition}}
```

**字段说明**:
| 偏移 | 名称 | 类型 | 大小 | 说明 |
|------|------|------|------|------|
{{struct_1_fields_table}}

#### {{struct_2_name}}
```c
{{struct_2_definition}}
```

**字段说明**:
| 偏移 | 名称 | 类型 | 大小 | 说明 |
|------|------|------|------|------|
{{struct_2_fields_table}}

### 全局变量

| 名称 | 地址 | 类型 | 值 | 说明 |
|------|------|------|------|------|
{{global_variables_table}}

---

## 7. 关键发现

### {{finding_1_title}}
{{finding_1_description}}

**证据**:
- {{finding_1_evidence_1}}
- {{finding_1_evidence_2}}

**影响**: {{finding_1_impact}}

### {{finding_2_title}}
{{finding_2_description}}

**证据**:
- {{finding_2_evidence_1}}
- {{finding_2_evidence_2}}

**影响**: {{finding_2_impact}}

---

## 8. 加密分析

{{crypto_analysis_section}}

---

## 9. 网络通信分析

{{network_analysis_section}}

---

## 10. 混淆分析

{{obfuscation_analysis_section}}

---

## 11. 代码还原

{{code_recovery_section}}

---

## 12. 分析过程

### 阶段 1: 初始分析
{{phase_1_description}}

### 阶段 2: 深入分析
{{phase_2_description}}

### 阶段 3: 专项分析
{{phase_3_description}}

### 阶段 4: 代码改进
{{phase_4_description}}

---

## 13. 安全性评估

### 风险等级: {{risk_level}}

| 风险项 | 严重程度 | 说明 |
|--------|----------|------|
{{risk_items_table}}

### 漏洞分析
{{vulnerability_analysis}}

---

## 14. 结论

### 程序功能
{{program_functionality}}

### 主要特性
{{main_features}}

### 技术栈
{{technology_stack}}

---

## 15. 建议

### 进一步分析
{{further_analysis_recommendations}}

### 安全建议
{{security_recommendations}}

### 代码质量建议
{{code_quality_recommendations}}

---

## 16. 附录

### 使用的工具
- IDA Pro
- ida-pro-mcp
- {{other_tools}}

### 分析时间统计
- 初始分析: {{initial_analysis_time}}
- 深入分析: {{deep_analysis_time}}
- 专项分析: {{specialized_analysis_time}}
- 总计: {{total_analysis_time}}

### 参考资料
- {{reference_1}}
- {{reference_2}}

---

*报告生成时间: {{report_date}}*
*分析师: {{analyst}}*
