#!/usr/bin/env python3
"""
模式搜索脚本

使用 ida_bytes.bin_search 高效搜索字节模式和指令序列。
"""

import idaapi
import idautils
import idc
import ida_bytes
import ida_segment


def find_byte_pattern(pattern_hex, start=None, end=None, seg_type=None):
    """
    搜索十六进制字节模式

    Args:
        pattern_hex: 十六进制字符串，如 "55 8B EC" 或 "55 8B ??"（?? 为通配符）
        start: 起始地址（默认：首个段起始）
        end: 结束地址（默认：末段结束）
        seg_type: 限制段类型 (ida_segment.SEG_CODE, SEG_DATA 等)

    Returns:
        匹配地址列表
    """
    if start is None or end is None:
        if seg_type is not None:
            segments = [(s, s + ida_segment.getseg(s).size())
                        for s in idautils.Segments()
                        if ida_segment.getseg(s) and ida_segment.getseg(s).type == seg_type]
        else:
            segments = [(s, s + ida_segment.getseg(s).size())
                        for s in idautils.Segments()
                        if ida_segment.getseg(s)]

        results = []
        for seg_start, seg_end in segments:
            results.extend(find_byte_pattern(pattern_hex, seg_start, seg_end))
        return results

    # 解析模式
    tokens = pattern_hex.strip().split()
    pattern_bytes = bytearray()
    mask_bytes = bytearray()  # 0xFF = 必须匹配, 0x00 = 通配符

    for token in tokens:
        if token == "??" or token == "?":
            pattern_bytes.append(0x00)
            mask_bytes.append(0x00)
        else:
            pattern_bytes.append(int(token, 16))
            mask_bytes.append(0xFF)

    # 使用 bin_search
    results = []
    ea = start
    pattern_len = len(pattern_bytes)
    while ea < end - pattern_len:
        found = ida_bytes.bin_search(
            ea, end,
            bytes(pattern_bytes), bytes(mask_bytes),
            ida_bytes.BIN_SEARCH_FORWARD,
            ida_bytes.BIN_SEARCH_NOCASE
        )
        if found == idaapi.BADADDR or found >= end:
            break
        results.append(found)
        ea = found + 1

    return results


def find_instruction_sequence(insn_mnemonics, start=None, end=None):
    """
    搜索指令助记符序列

    Args:
        insn_mnemonics: 助记符列表，如 ["push", "mov", "sub"]
        start: 起始地址
        end: 结束地址

    Returns:
        匹配起始地址列表
    """
    if start is None:
        start = idaapi.inf_get_min_ea()
    if end is None:
        end = idaapi.inf_get_max_ea()

    results = []
    seq_len = len(insn_mnemonics)
    ea = start

    while ea < end:
        # 检查从 ea 开始的指令序列
        match = True
        check_ea = ea
        for i, mnemonic in enumerate(insn_mnemonics):
            insn = idaapi.insn_t()
            size = idaapi.decode_insn(insn, check_ea)
            if size == 0:
                match = False
                break
            if idc.print_insn_mnem(check_ea).lower() != mnemonic.lower():
                match = False
                break
            check_ea += size

        if match:
            results.append(ea)

        # 前进到下一条指令
        next_ea = idc.next_head(ea, end)
        if next_ea <= ea:
            break
        ea = next_ea

    return results


# ============================================================
# 预定义模式
# ============================================================

COMMON_PATTERNS = {
    # 函数序言
    "x86_prologue":       "55 8B EC",
    "x86_prologue_sub":   "55 8B EC 83 EC",
    "x64_prologue":       "48 89 5C 24",
    "x64_prologue_push":  "40 53 48 83 EC",

    # SEH 获取当前 IP
    "seh_get_ip_x86":     "E8 00 00 00 00 58",       # call $+5; pop eax
    "seh_get_ip_x64":     "E8 00 00 00 00 48 8D 05", # call $+5; lea rax, [rip+...]

    # 反调试模式
    "anti_debug_isdebug": "64 A1 30 00 00 00",       # mov eax, fs:[30h] (PEB)
    "anti_debug_ntglobal":"64 A1 68 00 00 00",       # mov eax, fs:[68h] (NtGlobalFlag)

    # 常见加密模式
    "xor_decrypt_loop":   "30 07 47",                 # xor [edi], al; inc edi (简化)
    "tea_round":          "69 ?? ?? ?? 9E 37 79 B9",  # imul with TEA delta

    # COM IUnknown
    "com_queryinterface": "8B 01 FF 50 0C",           # mov eax, [ecx]; call [eax+0Ch]

    # 空函数/占位符
    "nullsub":            "C3",
    "nullsub_retf":       "CB",
}


def search_predefined(pattern_name, start=None, end=None):
    """搜索预定义模式"""
    if pattern_name not in COMMON_PATTERNS:
        print(f"未知模式: {pattern_name}")
        print(f"可用模式: {', '.join(COMMON_PATTERNS.keys())}")
        return []

    pattern = COMMON_PATTERNS[pattern_name]
    results = find_byte_pattern(pattern, start, end)
    print(f"模式 '{pattern_name}' ({pattern}): 找到 {len(results)} 处")
    for addr in results[:20]:  # 最多显示20个
        func = idaapi.get_func(addr)
        ctx = idaapi.get_func_name(addr) if func else "no function"
        print(f"  0x{addr:X} ({ctx})")
    if len(results) > 20:
        print(f"  ... 还有 {len(results) - 20} 处")
    return results


def search_all_predefined():
    """搜索所有预定义模式"""
    print("=" * 60)
    print("预定义模式搜索")
    print("=" * 60)
    all_results = {}
    for name, pattern in COMMON_PATTERNS.items():
        results = find_byte_pattern(pattern)
        all_results[name] = results
        print(f"\n{name} ({pattern}): {len(results)} 处")
        for addr in results[:5]:
            func = idaapi.get_func(addr)
            ctx = idaapi.get_func_name(addr) if func else "no function"
            print(f"  0x{addr:X} ({ctx})")
        if len(results) > 5:
            print(f"  ... 还有 {len(results) - 5} 处")
    return all_results


def main():
    search_all_predefined()


if __name__ == "__main__":
    main()
