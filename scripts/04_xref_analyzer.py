#!/usr/bin/env python3
"""
交叉引用分析脚本

正确区分调用者/被调用者，支持代码引用和数据引用。
"""

import idaapi
import idautils
import idc


def find_callers(func_addr):
    """
    查找调用指定函数的所有位置

    Args:
        func_addr: 被调用函数的地址

    Returns:
        调用者列表 [{address, name, type}]
    """
    callers = []
    seen = set()

    for xref in idautils.XrefsTo(func_addr):
        # 只关注代码引用（调用和跳转）
        if xref.type not in (idaapi.fl_CN, idaapi.fl_CF, idaapi.fl_JN, idaapi.fl_JF):
            continue

        caller_func = idaapi.get_func(xref.frm)
        if not caller_func:
            continue

        caller_start = caller_func.start_ea
        if caller_start in seen:
            continue
        seen.add(caller_start)

        caller_name = idaapi.get_func_name(caller_start)
        xref_type = "call" if xref.type in (idaapi.fl_CN, idaapi.fl_CF) else "jump"
        callers.append({
            'address': xref.frm,
            'function': caller_start,
            'name': caller_name,
            'type': xref_type,
        })

    return callers


def find_callees(func_addr):
    """
    查找指定函数调用的所有函数

    Args:
        func_addr: 调用者函数的地址

    Returns:
        被调用函数列表 [{address, name, type}]
    """
    callees = []
    seen = set()
    func = idaapi.get_func(func_addr)
    if not func:
        return callees

    for xref in idautils.XrefsFrom(func.start_ea, 0):
        # 只关注代码引用
        if xref.type not in (idaapi.fl_CN, idaapi.fl_CF, idaapi.fl_JN, idaapi.fl_JF):
            continue

        # 确保目标在当前函数范围外
        target_func = idaapi.get_func(xref.to)
        if not target_func:
            continue

        target_start = target_func.start_ea
        if target_start in seen or target_start == func.start_ea:
            continue
        seen.add(target_start)

        target_name = idaapi.get_func_name(target_start)
        xref_type = "call" if xref.type in (idaapi.fl_CN, idaapi.fl_CF) else "jump"
        callees.append({
            'address': xref.to,
            'function': target_start,
            'name': target_name,
            'type': xref_type,
        })

    return callees


def find_data_refs(func_addr):
    """
    查找函数引用的所有数据（全局变量、字符串等）

    Args:
        func_addr: 函数地址

    Returns:
        数据引用列表 [{from_addr, to_addr, name, type}]
    """
    refs = []
    func = idaapi.get_func(func_addr)
    if not func:
        return refs

    seen = set()
    ea = func.start_ea
    while ea < func.end_ea:
        for xref in idautils.XrefsFrom(ea, 0):
            if xref.type in (idaapi.fl_DR, idaapi.fl_DW):  # 数据读/写
                if xref.to in seen:
                    continue
                seen.add(xref.to)
                name = idc.get_name(xref.to) or f"0x{xref.to:X}"
                ref_type = "read" if xref.type == idaapi.fl_DR else "write"
                refs.append({
                    'from_addr': ea,
                    'to_addr': xref.to,
                    'name': name,
                    'type': ref_type,
                })
        ea = idc.next_head(ea, func.end_ea)
        if ea == idaapi.BADADDR:
            break

    return refs


def analyze_xref_chain(func_addr, direction="down", max_depth=5):
    """
    分析交叉引用链

    Args:
        func_addr: 起始函数地址
        direction: "down" = 被调用者, "up" = 调用者
        max_depth: 最大深度

    Returns:
        引用链 [{depth, address, name, type}]
    """
    chain = []
    visited = set()

    def dfs(addr, depth):
        if depth > max_depth or addr in visited:
            return
        visited.add(addr)

        if direction == "down":
            refs = find_callees(addr)
        else:
            refs = find_callers(addr)

        for ref in refs:
            target = ref['function']
            chain.append({
                'depth': depth,
                'address': ref['address'],
                'function': target,
                'name': ref['name'],
                'type': ref['type'],
            })
            dfs(target, depth + 1)

    dfs(func_addr, 0)
    return chain


def print_call_tree(func_addr, direction="down", max_depth=3):
    """打印调用树"""
    func_name = idaapi.get_func_name(func_addr) or f"0x{func_addr:X}"
    chain = analyze_xref_chain(func_addr, direction, max_depth)

    print(f"{'调用者树' if direction == 'up' else '被调用者树'}: {func_name}")
    print("-" * 40)

    for entry in chain:
        indent = "  " * entry['depth']
        marker = "<-" if direction == "up" else "->"
        print(f"{indent}{marker} {entry['name']} (0x{entry['function']:X}) [{entry['type']}]")

    print(f"\n总计: {len(chain)} 个引用")


def main():
    print("交叉引用分析脚本")
    print("=" * 60)
    print("用法:")
    print("  find_callers(addr)       - 查找调用者")
    print("  find_callees(addr)       - 查找被调用函数")
    print("  find_data_refs(addr)     - 查找数据引用")
    print("  analyze_xref_chain(addr) - 分析引用链")
    print("  print_call_tree(addr)    - 打印调用树")


if __name__ == "__main__":
    main()
