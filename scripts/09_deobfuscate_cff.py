#!/usr/bin/env python3
"""
控制流平坦化 (CFF) 反混淆脚本

识别 CFF 模式，构建状态转换图，重建原始控制流。
"""

import idaapi
import idautils
import idc
from collections import defaultdict


def identify_cff_pattern(func_ea):
    """
    识别控制流平坦化模式

    CFF 特征:
    - 大型 switch 语句（通常用 cmp + jcc 链实现）
    - 状态变量在基本块间传递
    - 大部分基本块只做: 计算下一个状态 + 跳回 dispatcher
    - 少数基本块做实际工作 + 计算下一个状态

    Args:
        func_ea: 函数地址

    Returns:
        CFF 分析结果或 None
    """
    func = idaapi.get_func(func_ea)
    if not func:
        return None

    # 收集基本块
    blocks = _collect_basic_blocks(func)
    if len(blocks) < 10:  # CFF 通常产生很多基本块
        return None

    # 寻找 dispatcher 块（被最多块引用的块）
    block_refs = defaultdict(int)
    for block in blocks:
        for succ in block['succs']:
            block_refs[succ] += 1

    if not block_refs:
        return None

    dispatcher_addr = max(block_refs, key=block_refs.get)
    dispatcher_refs = block_refs[dispatcher_addr]

    # Dispatcher 应该被很多块引用（所有状态转换都跳回这里）
    if dispatcher_refs < len(blocks) * 0.3:
        return None

    # 找到 dispatcher 块
    dispatcher = None
    for block in blocks:
        if block['start'] == dispatcher_addr:
            dispatcher = block
            break

    if not dispatcher:
        return None

    # 识别状态变量（dispatcher 中比较的变量）
    state_var = _identify_state_variable(dispatcher)

    # 分类基本块
    real_blocks = []
    dispatch_blocks = []

    for block in blocks:
        if block['start'] == dispatcher_addr:
            continue  # 跳过 dispatcher 本身

        # 如果块的主要目的是设置状态变量并跳回 dispatcher
        if _is_dispatch_only(block, dispatcher_addr, state_var):
            dispatch_blocks.append(block)
        else:
            real_blocks.append(block)

    return {
        'function': func_ea,
        'dispatcher': dispatcher_addr,
        'state_variable': state_var,
        'total_blocks': len(blocks),
        'real_blocks': len(real_blocks),
        'dispatch_blocks': len(dispatch_blocks),
        'blocks': blocks,
        'real_block_list': real_blocks,
    }


def _collect_basic_blocks(func):
    """收集函数的所有基本块"""
    blocks = []
    block_starts = set()
    func_start = func.start_ea
    func_end = func.end_ea

    # 识别基本块起始点: 函数入口 + 跳转目标 + 跳转后一条指令
    block_starts.add(func_start)

    ea = func_start
    while ea < func_end and ea != idaapi.BADADDR:
        mnem = idc.print_insn_mnem(ea)

        if mnem and mnem.startswith('j'):
            # 跳转目标是一个块起始
            target = idc.get_operand_value(ea, 0)
            if func_start <= target < func_end:
                block_starts.add(target)
            # 跳转后的指令也是一个块起始
            next_ea = idc.next_head(ea, func_end)
            if next_ea != idaapi.BADADDR and next_ea < func_end:
                block_starts.add(next_ea)

        ea = idc.next_head(ea, func_end)

    # 构建基本块
    sorted_starts = sorted(block_starts)

    for i, start in enumerate(sorted_starts):
        if i + 1 < len(sorted_starts):
            end = sorted_starts[i + 1]
        else:
            end = func_end

        # 收集后继
        succs = []
        last_ea = idc.prev_head(end, start)
        if last_ea != idaapi.BADADDR:
            mnem = idc.print_insn_mnem(last_ea)
            if mnem and mnem.startswith('j'):
                target = idc.get_operand_value(last_ea, 0)
                if func_start <= target < func_end:
                    succs.append(target)
                if mnem != 'jmp':
                    next_ea = idc.next_head(last_ea, func_end)
                    if next_ea != idaapi.BADADDR and next_ea < func_end:
                        succs.append(next_ea)
            elif mnem != 'ret' and mnem != 'retn':
                next_ea = idc.next_head(last_ea, func_end)
                if next_ea != idaapi.BADADDR and next_ea < func_end:
                    succs.append(next_ea)

        blocks.append({
            'start': start,
            'end': end,
            'succs': succs,
        })

    return blocks


def _identify_state_variable(dispatcher_block):
    """识别 dispatcher 中的状态变量"""
    ea = dispatcher_block['start']
    while ea < dispatcher_block['end'] and ea != idaapi.BADADDR:
        mnem = idc.print_insn_mnem(ea)
        if mnem == 'cmp':
            # CMP 的第一个操作数可能是状态变量
            op0 = idc.print_operand(ea, 0)
            return op0
        ea = idc.next_head(ea, dispatcher_block['end'])
    return None


def _is_dispatch_only(block, dispatcher_addr, state_var):
    """判断基本块是否只做状态分配（不做实际工作）"""
    ea = block['start']
    insn_count = 0
    state_assign_count = 0

    while ea < block['end'] and ea != idaapi.BADADDR:
        mnem = idc.print_insn_mnem(ea)
        if mnem and mnem not in ('nop', 'align'):
            insn_count += 1
            # 检查是否是给状态变量赋值
            if mnem == 'mov' and state_var:
                op1 = idc.print_operand(ea, 1)
                if state_var in op1 or idc.print_operand(ea, 0) in state_var:
                    state_assign_count += 1
        ea = idc.next_head(ea, block['end'])

    # 如果块只有1-2条指令且主要是状态赋值，认为是 dispatch-only
    return insn_count <= 3 and state_assign_count >= 1


def reconstruct_control_flow(cff_info):
    """
    从 CFF 分析结果重建原始控制流

    按照状态转换顺序排列真实基本块。
    """
    real_blocks = cff_info['real_block_list']
    dispatcher = cff_info['dispatcher']

    # 构建真实块之间的转换关系
    # 真实块的后继: 如果后继是 dispatcher，查看 dispatcher 之后的第一个真实块
    transitions = defaultdict(list)

    for block in real_blocks:
        for succ_addr in block['succs']:
            # 找到后继真实块
            for other in real_blocks:
                if other['start'] == succ_addr:
                    transitions[block['start']].append(other['start'])
                    break

    # 拓扑排序（简化版）
    visited = set()
    order = []

    def visit(addr):
        if addr in visited:
            return
        visited.add(addr)
        for next_addr in transitions.get(addr, []):
            visit(next_addr)
        order.append(addr)

    for block in real_blocks:
        visit(block['start'])

    order.reverse()
    return order


def print_cff_analysis(func_ea):
    """打印 CFF 分析结果"""
    result = identify_cff_pattern(func_ea)
    if not result:
        print(f"0x{func_ea:X}: 未检测到 CFF 模式")
        return

    func_name = idaapi.get_func_name(func_ea)
    print(f"函数 {func_name} (0x{func_ea:X}):")
    print(f"  Dispatcher: 0x{result['dispatcher']:X}")
    print(f"  状态变量: {result['state_variable']}")
    print(f"  总基本块: {result['total_blocks']}")
    print(f"  真实块: {result['real_blocks']}")
    print(f"  调度块: {result['dispatch_blocks']}")

    if result['real_blocks'] > 0:
        order = reconstruct_control_flow(result)
        print(f"\n  重建的控制流顺序:")
        for i, addr in enumerate(order):
            print(f"    {i+1}. 0x{addr:X}")


def main():
    print("CFF 反混淆脚本")
    print("=" * 60)
    print("用法:")
    print("  identify_cff_pattern(func_ea)    - 识别 CFF 模式")
    print("  reconstruct_control_flow(info)   - 重建控制流")
    print("  print_cff_analysis(func_ea)      - 打印分析结果")
    print("\n提示: 对大型 switch 函数使用此脚本")


if __name__ == "__main__":
    main()
