#!/usr/bin/env python3
"""
函数调用追踪脚本

正确追踪被调用函数（向下追踪）和调用者链（向上追踪）。
"""

import idaapi
import idautils
import idc


def trace_callees(start_func, max_depth=10):
    """
    向下追踪：从起始函数追踪所有被调用的函数

    Args:
        start_func: 起始函数地址
        max_depth: 最大深度

    Returns:
        调用链列表 [{caller, callee, caller_addr, callee_addr, depth}]
    """
    chain = []
    visited = set()

    def dfs(func_addr, depth):
        if depth > max_depth or func_addr in visited:
            return

        visited.add(func_addr)
        func = idaapi.get_func(func_addr)
        if not func:
            return

        func_name = idaapi.get_func_name(func_addr)

        # 遍历函数内的指令，查找 XrefsFrom（被调用的函数）
        ea = func.start_ea
        while ea < func.end_ea and ea != idaapi.BADADDR:
            for xref in idautils.XrefsFrom(ea, 0):
                # 只关注近调用和远调用
                if xref.type not in (idaapi.fl_CN, idaapi.fl_CF):
                    continue

                callee_func = idaapi.get_func(xref.to)
                if not callee_func:
                    continue

                callee_name = idaapi.get_func_name(callee_func.start_ea)
                chain.append({
                    'caller': func_name,
                    'callee': callee_name,
                    'caller_addr': func_addr,
                    'callee_addr': callee_func.start_ea,
                    'call_site': ea,
                    'depth': depth,
                })
                dfs(callee_func.start_ea, depth + 1)

            ea = idc.next_head(ea, func.end_ea)

    dfs(start_func, 0)
    return chain


def trace_callers(start_func, max_depth=10):
    """
    向上追踪：从起始函数追踪所有调用者

    Args:
        start_func: 起始函数地址
        max_depth: 最大深度

    Returns:
        调用者链列表 [{caller, callee, caller_addr, callee_addr, depth}]
    """
    chain = []
    visited = set()

    def dfs(func_addr, depth):
        if depth > max_depth or func_addr in visited:
            return

        visited.add(func_addr)
        func_name = idaapi.get_func_name(func_addr)

        # XrefsTo 返回引用此函数的位置（即调用者）
        for xref in idautils.XrefsTo(func_addr):
            if xref.type not in (idaapi.fl_CN, idaapi.fl_CF):
                continue

            caller_func = idaapi.get_func(xref.frm)
            if not caller_func:
                continue

            caller_name = idaapi.get_func_name(caller_func.start_ea)
            chain.append({
                'caller': caller_name,
                'callee': func_name,
                'caller_addr': caller_func.start_ea,
                'callee_addr': func_addr,
                'call_site': xref.frm,
                'depth': depth,
            })
            dfs(caller_func.start_ea, depth + 1)

    dfs(start_func, 0)
    return chain


def find_call_path(from_func, to_func, max_depth=15):
    """
    查找两个函数之间的调用路径（BFS）

    Args:
        from_func: 起始函数地址
        to_func: 目标函数地址
        max_depth: 最大搜索深度

    Returns:
        路径列表 [[func_addr, ...]] 或空列表
    """
    from collections import deque

    queue = deque([(from_func, [from_func])])
    visited = {from_func}
    paths = []

    while queue:
        current, path = queue.popleft()

        if len(path) > max_depth:
            continue

        if current == to_func:
            paths.append(path)
            continue

        func = idaapi.get_func(current)
        if not func:
            continue

        # 获取被调用函数
        ea = func.start_ea
        while ea < func.end_ea and ea != idaapi.BADADDR:
            for xref in idautils.XrefsFrom(ea, 0):
                if xref.type not in (idaapi.fl_CN, idaapi.fl_CF):
                    continue
                callee = idaapi.get_func(xref.to)
                if callee and callee.start_ea not in visited:
                    visited.add(callee.start_ea)
                    queue.append((callee.start_ea, path + [callee.start_ea]))
            ea = idc.next_head(ea, func.end_ea)

    return paths


def print_trace(start_func, direction="down", max_depth=5):
    """打印追踪结果"""
    func_name = idaapi.get_func_name(start_func) or f"0x{start_func:X}"

    if direction == "down":
        chain = trace_callees(start_func, max_depth)
        print(f"被调用函数追踪: {func_name}")
    else:
        chain = trace_callers(start_func, max_depth)
        print(f"调用者追踪: {func_name}")

    print("-" * 60)

    for entry in chain:
        indent = "  " * (entry['depth'] + 1)
        if direction == "down":
            print(f"{indent}-> {entry['callee']} (0x{entry['callee_addr']:X})")
        else:
            print(f"{indent}<- {entry['caller']} (0x{entry['caller_addr']:X})")

    print(f"\n总计: {len(chain)} 个引用")


def main():
    print("函数调用追踪脚本")
    print("=" * 60)
    print("用法:")
    print("  trace_callees(addr)      - 追踪被调用函数")
    print("  trace_callers(addr)      - 追踪调用者")
    print("  find_call_path(a, b)     - 查找调用路径")
    print("  print_trace(addr)        - 打印追踪结果")


if __name__ == "__main__":
    main()
