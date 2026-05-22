#!/usr/bin/env python3
"""
常量分析脚本

扫描数据段中的已知加密常量，按置信度评分。
"""

import idaapi
import idautils
import idc
import ida_bytes
import ida_segment
import ida_name


# 已知常量签名（前缀即可检测）
CONSTANTS = {
    "AES": {
        "S-box": bytes([0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76]),
        "InvS-box": bytes([0x52,0x09,0x6A,0xD5,0x30,0x36,0xA5,0x38,0xBF,0x40,0xA3,0x9E,0x81,0xF3,0xD7,0xFB]),
        "Rcon": bytes([0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36]),
    },
    "MD5": {
        "IV_LE": bytes([0x01,0x23,0x45,0x67, 0x89,0xAB,0xCD,0xEF, 0xFE,0xDC,0xBA,0x98, 0x76,0x54,0x32,0x10]),
    },
    "SHA1": {
        "H_BE": bytes([0x67,0x45,0x23,0x01, 0xEF,0xCD,0xAB,0x89, 0x98,0xBA,0xDC,0xFE, 0x10,0x32,0x54,0x76, 0xC3,0xD2,0xE1,0xF0]),
    },
    "SHA256": {
        "K_prefix_BE": bytes([0x42,0x8A,0x2F,0x98, 0x71,0x37,0x44,0x91, 0xB5,0xC0,0xFB,0xCF, 0xE9,0xB5,0xDB,0xA5]),
        "H_prefix_BE": bytes([0x6A,0x09,0xE6,0x67, 0xBB,0x67,0xAE,0x85]),
    },
    "TEA": {
        "delta_LE": bytes([0xB9,0x79,0x37,0x9E]),
        "delta_BE": bytes([0x9E,0x37,0x79,0xB9]),
    },
    "RC5": {
        "P_LE": bytes([0x63,0x51,0xE1,0xB7]),
        "Q_LE": bytes([0x47,0x86,0xC8,0x61]),
    },
    "Blowfish": {
        "P_prefix_BE": bytes([0x24,0x3F,0x6A,0x88, 0x85,0xA3,0x08,0xD3, 0x13,0x19,0x8A,0x2E, 0x03,0x70,0x73,0x44]),
    },
    "ChaCha20": {
        "sigma_LE": bytes([0x65,0x78,0x70,0x61, 0x6E,0x64,0x20,0x33, 0x32,0x2D,0x62,0x79, 0x74,0x65,0x20,0x6B]),
    },
    "SM4": {
        "FK_BE": bytes([0xA3,0xB1,0xBA,0xC6, 0x56,0xAA,0x33,0x50, 0x67,0x7D,0x91,0x97, 0xB2,0x70,0x22,0xDC]),
        "CK_prefix_BE": bytes([0x00,0x07,0x0E,0x15, 0x1C,0x23,0x2A,0x31, 0x38,0x3F,0x46,0x4D, 0x54,0x5B,0x62,0x69]),
    },
}


def _iter_data_segments():
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if seg and seg.type in (ida_segment.SEG_DATA, ida_segment.SEG_RODATA, ida_segment.SEG_BSS):
            yield seg_ea, seg_ea + seg.size()


def scan_constants():
    """扫描所有数据段中的已知常量"""
    findings = []

    for algo, sigs in CONSTANTS.items():
        for const_name, pattern in sigs.items():
            for start, end in _iter_data_segments():
                ea = start
                while ea < end - len(pattern):
                    found = ida_bytes.bin_search(
                        ea, end, pattern, None,
                        ida_bytes.BIN_SEARCH_FORWARD,
                        ida_bytes.BIN_SEARCH_NOCASE
                    )
                    if found == idaapi.BADADDR or found >= end:
                        break

                    # 评分
                    confidence = "high"
                    score = 100

                    # 检查命名上下文
                    name = ida_name.get_name(found)
                    if name and not (name.startswith('unk_') or name.startswith('dword_') or name.startswith('byte_')):
                        score += 10  # 已有有意义的名称

                    # 检查引用上下文
                    xref_count = sum(1 for _ in idautils.XrefsTo(found))
                    if xref_count > 0:
                        score += min(xref_count * 5, 20)

                    findings.append({
                        'algorithm': algo,
                        'constant': const_name,
                        'address': found,
                        'confidence': confidence,
                        'score': score,
                        'xrefs': xref_count,
                    })

                    ea = found + 1

    # 按分数排序
    findings.sort(key=lambda x: x['score'], reverse=True)
    return findings


def print_findings(findings):
    """打印分析结果"""
    print("=" * 60)
    print("常量分析结果")
    print("=" * 60)

    if not findings:
        print("未发现已知加密常量")
        return

    current_algo = None
    for f in findings:
        if f['algorithm'] != current_algo:
            current_algo = f['algorithm']
            print(f"\n[{current_algo}]")

        print(f"  {f['constant']} @ 0x{f['address']:X} "
              f"(score: {f['score']}, xrefs: {f['xrefs']}, {f['confidence']})")

    print(f"\n总计: {len(findings)} 个常量匹配")


def main():
    findings = scan_constants()
    print_findings(findings)
    return findings


if __name__ == "__main__":
    main()
