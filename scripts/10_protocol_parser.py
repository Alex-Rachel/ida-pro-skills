#!/usr/bin/env python3
"""
协议解析辅助脚本

分析网络数据处理函数，识别包结构字段，生成结构体定义和解析器骨架。
"""

import idaapi
import idautils
import idc
import ida_bytes
import ida_name


def analyze_packet_handler(func_ea, buffer_param_idx=0):
    """
    分析包处理函数，识别字段访问模式

    Args:
        func_ea: 处理函数地址
        buffer_param_idx: 缓冲区参数索引

    Returns:
        字段列表 [{offset, size, type_guess, access_count, name_hint}]
    """
    func = idaapi.get_func(func_ea)
    if not func:
        return []

    # 收集对缓冲区的偏移访问
    # 假设缓冲区通过第一个参数传入 (thiscall: ecx, stdcall/cdecl: [esp+4])
    fields = {}
    ea = func.start_ea

    while ea < func.end_ea and ea != idaapi.BADADDR:
        disasm = idc.generate_disasm_line(ea, 0)
        if not disasm:
            ea = idc.next_head(ea, func.end_ea)
            continue

        # 查找 [reg + offset] 模式，其中 reg 是缓冲区指针
        for op_idx in range(2):
            op_type = idc.get_operand_type(ea, op_idx)
            if op_type == idc.o_displ:
                op_str = idc.print_operand(ea, op_idx)
                offset = idc.get_operand_value(ea, op_idx)

                if 0 <= offset <= 0x1000:  # 合理偏移范围
                    # 确定访问大小
                    mnem = idc.print_insn_mnem(ea)
                    item_size = idc.get_item_size(ea) or 4

                    # 类型推断
                    type_guess = _guess_field_type(ea, op_idx, offset, item_size, func_ea)
                    name_hint = _guess_field_name(offset, type_guess)

                    if offset not in fields:
                        fields[offset] = {
                            'offset': offset,
                            'size': item_size,
                            'type_guess': type_guess,
                            'access_count': 0,
                            'name_hint': name_hint,
                            'first_access': ea,
                        }
                    fields[offset]['access_count'] += 1
                    fields[offset]['size'] = max(fields[offset]['size'], item_size)

        ea = idc.next_head(ea, func.end_ea)

    return sorted(fields.values(), key=lambda x: x['offset'])


def _guess_field_type(ea, op_idx, offset, size, func_ea):
    """从使用上下文推断字段类型"""
    mnem = idc.print_insn_mnem(ea)

    # 检查值是否被用作字符串函数参数
    for xref in idautils.XrefsFrom(ea, 0):
        if xref.type in (idaapi.fl_CN, idaapi.fl_CF):
            target_name = idaapi.get_func_name(xref.to) or ""
            if any(s in target_name.lower() for s in ['strlen', 'strcpy', 'strcmp', 'strstr', 'atoi', 'atol']):
                return 'char[]'

    # 检查值是否被用作指针
    if mnem == 'mov':
        # 检查值是否被加载到寄存器后用于间接访问
        pass  # 需要数据流分析

    # 按大小推断
    if size == 1:
        return 'uint8_t'
    elif size == 2:
        return 'uint16_t'
    elif size == 4:
        # 检查是否可能是浮点
        return 'uint32_t'
    elif size == 8:
        return 'uint64_t'
    return 'uint8_t[]'


def _guess_field_name(offset, type_guess):
    """从偏移和类型推断字段名"""
    # 常见协议字段偏移
    common_names = {
        0: 'magic',
        2: 'length',
        4: 'command',
        6: 'sequence',
        8: 'flags',
        12: 'body_length',
    }

    if offset in common_names:
        return common_names[offset]

    # 按类型命名
    if 'char' in type_guess:
        return f'string_{offset:02x}'
    elif type_guess == 'uint8_t':
        return f'byte_{offset:02x}'
    elif type_guess == 'uint16_t':
        return f'word_{offset:02x}'
    elif type_guess == 'uint32_t':
        return f'dword_{offset:02x}'
    else:
        return f'field_{offset:02x}'


def generate_struct_definition(struct_name, fields):
    """
    从字段列表生成 C 结构体定义

    Args:
        struct_name: 结构体名
        fields: 字段列表

    Returns:
        C 声明字符串
    """
    if not fields:
        return ""

    lines = [f"struct {struct_name} {{"]

    current_offset = 0
    for field in fields:
        offset = field['offset']

        # 填充间隙
        if offset > current_offset:
            gap = offset - current_offset
            if gap >= 4:
                lines.append(f"    uint8_t _reserved_{current_offset:02x}[{gap}];")
            elif gap == 2:
                lines.append(f"    uint16_t _reserved_{current_offset:02x};")
            elif gap == 1:
                lines.append(f"    uint8_t _reserved_{current_offset:02x};")

        # 添加字段
        type_str = field['type_guess']
        name = field['name_hint']
        lines.append(f"    {type_str} {name};  // offset 0x{offset:X}, accessed {field['access_count']}x")

        current_offset = offset + field['size']

    lines.append("};")
    return '\n'.join(lines)


def generate_parser_skeleton(struct_name, fields, func_ea):
    """
    生成解析器函数骨架

    Args:
        struct_name: 结构体名
        fields: 字段列表
        func_ea: 原始处理函数地址

    Returns:
        C 解析器代码
    """
    lines = [
        f"// Protocol parser for {struct_name}",
        f"// Based on analysis of function at 0x{func_ea:X}",
        "",
        f"int parse_{struct_name.lower()}(const uint8_t* data, size_t len, {struct_name}* out) {{",
        f"    if (len < sizeof({struct_name})) return -1;  // too short",
        "",
        f"    const uint8_t* p = data;",
        "",
    ]

    for field in fields:
        name = field['name_hint']
        type_str = field['type_guess']
        offset = field['offset']
        size = field['size']

        if 'char[]' in type_str:
            lines.append(f"    // String field at offset 0x{offset:X}")
            lines.append(f"    memcpy(out->{name}, p + 0x{offset:X}, {size});")
        elif size == 1:
            lines.append(f"    out->{name} = p[0x{offset:X}];")
        elif size == 2:
            lines.append(f"    out->{name} = *(uint16_t*)(p + 0x{offset:X});  // may need ntohs()")
        elif size == 4:
            lines.append(f"    out->{name} = *(uint32_t*)(p + 0x{offset:X});  // may need ntohl()")
        elif size == 8:
            lines.append(f"    out->{name} = *(uint64_t*)(p + 0x{offset:X});")

    lines.extend([
        "",
        "    return 0;  // success",
        "}",
    ])

    return '\n'.join(lines)


def analyze_protocol(func_ea, struct_name="PacketHeader"):
    """
    完整协议分析流程

    Args:
        func_ea: 包处理函数地址
        struct_name: 生成的结构体名

    Returns:
        (struct_def, parser_code)
    """
    func_name = idaapi.get_func_name(func_ea) or f"0x{func_ea:X}"
    print(f"分析协议处理函数: {func_name} (0x{func_ea:X})")

    # 识别字段
    fields = analyze_packet_handler(func_ea)
    if not fields:
        print("  未发现偏移访问模式")
        return None, None

    print(f"  发现 {len(fields)} 个字段:")
    for f in fields:
        print(f"    +0x{f['offset']:02X} {f['type_guess']:10s} {f['name_hint']} (accessed {f['access_count']}x)")

    # 生成结构体
    struct_def = generate_struct_definition(struct_name, fields)
    print(f"\n  结构体定义:")
    print(struct_def)

    # 生成解析器
    parser_code = generate_parser_skeleton(struct_name, fields, func_ea)
    print(f"\n  解析器骨架:")
    print(parser_code)

    return struct_def, parser_code


def main():
    print("协议解析辅助脚本")
    print("=" * 60)
    print("用法:")
    print("  analyze_packet_handler(func_ea)          - 识别字段")
    print("  generate_struct_definition(name, fields)  - 生成结构体")
    print("  generate_parser_skeleton(name, fields)    - 生成解析器")
    print("  analyze_protocol(func_ea)                - 完整分析")


if __name__ == "__main__":
    main()
