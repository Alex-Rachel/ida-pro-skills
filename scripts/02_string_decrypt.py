#!/usr/bin/env python3
"""
字符串解密脚本

识别解密函数模式，找到所有调用者，静态解密或生成动态解密脚本。
"""

import idaapi
import idautils
import idc
import ida_bytes
import ida_xref
import ida_name


def identify_decrypt_patterns():
    """
    识别常见的字符串解密函数模式

    Returns:
        候选解密函数列表 [{address, name, pattern_type}]
    """
    candidates = []

    for func_ea in idautils.Functions():
        func = idaapi.get_func(func_ea)
        if not func:
            continue

        # 统计函数特征
        xor_count = 0
        sub_count = 0
        loop_count = 0
        call_count = 0
        insn_count = 0

        ea = func.start_ea
        while ea < func.end_ea and ea != idaapi.BADADDR:
            insn = idaapi.insn_t()
            size = idaapi.decode_insn(insn, ea)
            if size == 0:
                ea = idc.next_head(ea, func.end_ea)
                continue

            insn_count += 1
            mnem = idc.print_insn_mnem(ea)

            if mnem == 'xor':
                xor_count += 1
            elif mnem == 'sub':
                sub_count += 1
            elif mnem in ('loop', 'jnz', 'jne', 'jb', 'jbe', 'jae', 'ja'):
                # 简化：向后跳转视为循环
                target = idc.get_operand_value(ea, 0)
                if target < ea:
                    loop_count += 1
            elif mnem == 'call':
                call_count += 1

            ea = idc.next_head(ea, func.end_ea)

        # 模式匹配
        func_name = idaapi.get_func_name(func_ea)

        # XOR 解密: 有 XOR + 循环，且函数较小
        if xor_count >= 1 and loop_count >= 1 and insn_count < 50 and call_count <= 2:
            candidates.append({
                'address': func_ea,
                'name': func_name,
                'pattern_type': 'xor_decrypt',
                'confidence': 'medium' if xor_count >= 2 else 'low',
            })

        # 减法解密: 有 SUB + 循环
        elif sub_count >= 1 and loop_count >= 1 and insn_count < 50 and call_count <= 2:
            candidates.append({
                'address': func_ea,
                'name': func_name,
                'pattern_type': 'sub_decrypt',
                'confidence': 'low',
            })

    return candidates


def find_decrypt_callers(decrypt_func_ea):
    """
    查找解密函数的所有调用者

    Args:
        decrypt_func_ea: 解密函数地址

    Returns:
        调用者列表 [{address, function, name}]
    """
    callers = []
    seen = set()

    for xref in idautils.XrefsTo(decrypt_func_ea):
        if xref.type not in (idaapi.fl_CN, idaapi.fl_CF):
            continue

        caller_func = idaapi.get_func(xref.frm)
        if not caller_func or caller_func.start_ea in seen:
            continue
        seen.add(caller_func.start_ea)

        callers.append({
            'address': xref.frm,
            'function': caller_func.start_ea,
            'name': idaapi.get_func_name(caller_func.start_ea),
        })

    return callers


def try_static_xor_decrypt(decrypt_func_ea, caller_func_ea):
    """
    尝试静态解密 XOR 加密的字符串

    通过分析调用者中传递给解密函数的参数，提取密文和密钥。

    Returns:
        解密结果列表 [{address, encrypted_addr, decrypted_string}]
    """
    results = []

    # 查找调用位置
    for xref in idautils.XrefsTo(decrypt_func_ea):
        if xref.frm < caller_func_ea or xref.frm >= idaapi.get_func(caller_func_ea).end_ea:
            continue

        # 尝试从调用前的指令提取参数
        # 常见模式: push encrypted_data; push key; call decrypt
        # 或: lea reg, [encrypted_data]; call decrypt
        call_ea = xref.frm

        # 简化: 检查前几条指令中的 push/lea
        args = []
        ea = idc.prev_head(call_ea, caller_func_ea)
        for _ in range(4):  # 最多检查4条前驱指令
            if ea == idaapi.BADADDR:
                break
            mnem = idc.print_insn_mnem(ea)
            if mnem == 'push':
                val = idc.get_operand_value(ea, 0)
                args.append(val)
            elif mnem in ('lea', 'mov'):
                val = idc.get_operand_value(ea, 1)
                if val != 0 and val != idaapi.BADADDR:
                    args.append(val)
            ea = idc.prev_head(ea, caller_func_ea)

        # 尝试读取参数位置的数据作为加密字符串
        for arg in args:
            if arg != 0 and arg != idaapi.BADADDR:
                data = ida_bytes.get_bytes(arg, 256)
                if data and len(data) > 0:
                    # 检查是否看起来像加密数据（非纯ASCII）
                    non_ascii = sum(1 for b in data[:32] if b < 0x20 or b > 0x7E)
                    if non_ascii > 8:  # 超过25%非ASCII，可能是加密数据
                        results.append({
                            'address': call_ea,
                            'encrypted_addr': arg,
                            'data_preview': data[:32].hex(),
                            'note': 'likely encrypted (high non-ASCII ratio)',
                        })

    return results


def generate_idc_decrypt_script(decrypt_func_ea, caller_list):
    """
    生成 IDC 脚本用于动态解密

    在调试器中运行此脚本，在解密函数返回后捕获解密结果。
    """
    script_lines = [
        '# IDA 动态解密脚本',
        '# 在解密函数入口设断点，运行后获取解密结果',
        '',
        'import idaapi',
        'import idautils',
        'import idc',
        'import ida_bytes',
        '',
        f'DECRYPT_FUNC = 0x{decrypt_func_ea:X}',
        '',
        'def capture_decrypted():',
        '    """在断点命中后调用，读取解密结果"""',
        '    # 获取返回地址和参数',
        '    # 需要根据具体函数调整参数位置',
        '    result_addr = idc.get_reg_value("eax")  # 假设返回值在 eax',
        '    result = ida_bytes.get_bytes(result_addr, 256)',
        '    # 找到 null 终止符',
        '    null_pos = result.find(b"\\x00")',
        '    if null_pos > 0:',
        '        result = result[:null_pos]',
        '    return result.decode("utf-8", errors="replace")',
        '',
    ]

    for caller in caller_list:
        script_lines.append(
            f'# Caller: {caller["name"]} at 0x{caller["address"]:X}'
        )

    return '\n'.join(script_lines)


def main():
    print("字符串解密辅助脚本")
    print("=" * 60)

    # 识别解密函数候选
    candidates = identify_decrypt_patterns()
    if not candidates:
        print("未发现明显的解密函数模式")
        print("提示: 可以手动指定解密函数地址")
        return

    print(f"\n发现 {len(candidates)} 个候选解密函数:")
    for c in candidates:
        print(f"  0x{c['address']:X} {c['name']} [{c['pattern_type']}] ({c['confidence']})")

    # 对每个候选，查找调用者
    for c in candidates[:5]:  # 最多处理5个
        callers = find_decrypt_callers(c['address'])
        if callers:
            print(f"\n  {c['name']} 的调用者 ({len(callers)}):")
            for caller in callers[:10]:
                print(f"    0x{caller['address']:X} in {caller['name']}")

            # 尝试静态解密
            for caller in callers[:3]:
                results = try_static_xor_decrypt(c['address'], caller['function'])
                for r in results:
                    print(f"    可能的加密数据 @ 0x{r['encrypted_addr']:X}: {r['data_preview']}...")

            # 生成动态解密脚本
            script = generate_idc_decrypt_script(c['address'], callers)
            print(f"\n  动态解密脚本已生成 ({len(script)} 字节)")


if __name__ == "__main__":
    main()
