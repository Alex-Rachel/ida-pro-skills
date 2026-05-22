#!/usr/bin/env python3
"""
结构体构建脚本

从 this-指针偏移访问模式自动构建结构体定义。
"""

import idaapi
import idautils
import idc
import ida_bytes
import ida_typeinf
import ida_name


def collect_member_accesses(func_ea, this_reg=None):
    """
    收集函数中对 this 指针的成员访问

    Args:
        func_ea: 函数地址
        this_reg: this 指针寄存器名 (默认自动检测: ecx/rcx for MSVC thiscall)

    Returns:
        成员访问列表 [{offset, size, type_hint, instructions}]
    """
    func = idaapi.get_func(func_ea)
    if not func:
        return []

    # 自动检测 this 寄存器
    if this_reg is None:
        # MSVC thiscall: ecx (x86) / rcx (x64)
        info = idaapi.inf_get_procmod()
        if info == idaapi.PRM_64:
            this_reg = 'rcx'
        else:
            this_reg = 'ecx'

    accesses = {}
    ea = func.start_ea

    while ea < func.end_ea and ea != idaapi.BADADDR:
        # 检查指令是否访问 [this_reg + offset]
        disasm = idc.generate_disasm_line(ea, 0)
        if not disasm:
            ea = idc.next_head(ea, func.end_ea)
            continue

        # 查找 [reg+offset] 模式
        mnem = idc.print_insn_mnem(ea)

        # 检查操作数
        for op_idx in range(2):
            op_type = idc.get_operand_type(ea, op_idx)
            if op_type == idc.o_displ:  # [reg + offset]
                op_reg = idc.print_operand(ea, op_idx)
                # 检查是否是 this 寄存器
                if this_reg in op_reg.lower():
                    offset = idc.get_operand_value(ea, op_idx)
                    if offset < 0 or offset > 0x1000:  # 合理偏移范围
                        ea = idc.next_head(ea, func.end_ea)
                        continue

                    # 确定访问大小
                    op_size = idc.get_item_size(ea)
                    if op_size == 0:
                        op_size = 4  # 默认 dword

                    # 类型提示
                    type_hint = 'int'
                    if op_size == 1:
                        type_hint = 'char'
                    elif op_size == 2:
                        type_hint = 'short'
                    elif op_size == 4:
                        type_hint = 'int'
                    elif op_size == 8:
                        type_hint = '__int64'

                    # 检查是否是指针（值被用作地址）
                    if mnem == 'mov' and op_idx == 0:
                        # 目标是 [this+offset]，检查源操作数
                        pass  # 需要更深入的数据流分析

                    if offset not in accesses:
                        accesses[offset] = {
                            'offset': offset,
                            'max_size': op_size,
                            'type_hint': type_hint,
                            'access_count': 0,
                            'instructions': [],
                        }
                    accesses[offset]['access_count'] += 1
                    accesses[offset]['max_size'] = max(accesses[offset]['max_size'], op_size)
                    accesses[offset]['instructions'].append(f"0x{ea:X}: {disasm}")

        ea = idc.next_head(ea, func.end_ea)

    return sorted(accesses.values(), key=lambda x: x['offset'])


def build_struct_from_accesses(class_name, accesses, base_offset=0):
    """
    从成员访问构建 C 结构体定义

    Args:
        class_name: 类名
        accesses: 成员访问列表
        base_offset: 起始偏移（跳过 vptr 等）

    Returns:
        C 声明字符串
    """
    if not accesses:
        return ""

    # 计算结构体大小
    max_offset = max(a['offset'] + a['max_size'] for a in accesses)

    # 生成字段
    fields = []
    current_offset = base_offset

    for access in accesses:
        offset = access['offset']

        # 填充未访问的间隙
        if offset > current_offset:
            gap = offset - current_offset
            if gap >= 4:
                fields.append(f"    char _pad_{current_offset:X}[{gap}];")
            elif gap == 2:
                fields.append(f"    short _pad_{current_offset:X};")
            elif gap == 1:
                fields.append(f"    char _pad_{current_offset:X};")

        # 生成字段
        size = access['max_size']
        type_str = access['type_hint']
        field_name = f"field_{offset:X}"

        fields.append(f"    {type_str} {field_name};  // offset 0x{offset:X}")
        current_offset = offset + size

    # 组装结构体
    struct_def = f"struct {class_name} {{\n"
    struct_def += '\n'.join(fields)
    struct_def += f"\n}};  // size: 0x{max_offset:X}"

    return struct_def


def analyze_class(class_name, constructor_ea, method_addrs=None):
    """
    分析一个类的完整结构

    Args:
        class_name: 类名
        constructor_ea: 构造函数地址
        method_addrs: 其他方法地址列表

    Returns:
        结构体定义字符串
    """
    all_accesses = {}

    # 从构造函数收集
    ctor_accesses = collect_member_accesses(constructor_ea)
    for a in ctor_accesses:
        all_accesses[a['offset']] = a

    # 从其他方法收集
    if method_addrs:
        for method_ea in method_addrs:
            method_accesses = collect_member_accesses(method_ea)
            for a in method_accesses:
                if a['offset'] in all_accesses:
                    # 合并：取更大的大小和更多的访问
                    existing = all_accesses[a['offset']]
                    existing['max_size'] = max(existing['max_size'], a['max_size'])
                    existing['access_count'] += a['access_count']
                else:
                    all_accesses[a['offset']] = a

    sorted_accesses = sorted(all_accesses.values(), key=lambda x: x['offset'])

    # 检查 offset 0 是否是 vptr
    if sorted_accesses and sorted_accesses[0]['offset'] == 0 and sorted_accesses[0]['max_size'] == 4:
        sorted_accesses[0]['type_hint'] = 'void*'
    elif sorted_accesses and sorted_accesses[0]['offset'] == 0 and sorted_accesses[0]['max_size'] == 8:
        sorted_accesses[0]['type_hint'] = 'void*'

    struct_def = build_struct_from_accesses(class_name, sorted_accesses)
    return struct_def


def apply_struct_to_function(func_ea, struct_name):
    """
    将结构体类型应用到函数的 this 参数

    Args:
        func_ea: 函数地址
        struct_name: 结构体名
    """
    # 查找 this 参数（通常是第一个参数）
    func = idaapi.get_func(func_ea)
    if not func:
        return

    # 使用 set_local_variable_type 设置 this 指针类型
    # 注意: 需要知道 IDA 中 this 参数的名称
    # 常见名称: this, thisPtr, rcx, ecx
    for var_name in ['this', 'thisPtr', 'rcx', 'ecx']:
        result = idc.set_type(idc.get_first_arg_offset(func_ea), f"{struct_name} *")
        if result:
            print(f"  已将 {var_name} 类型设置为 {struct_name}*")
            break


def main():
    print("结构体构建脚本")
    print("=" * 60)
    print("用法:")
    print("  collect_member_accesses(func_ea)     - 收集成员访问")
    print("  build_struct_from_accesses(name, acc) - 构建结构体")
    print("  analyze_class(name, ctor, methods)    - 分析类结构")
    print("  apply_struct_to_function(func, name)  - 应用类型")


if __name__ == "__main__":
    main()
