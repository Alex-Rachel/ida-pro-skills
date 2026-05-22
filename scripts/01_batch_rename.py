#!/usr/bin/env python3
"""
批量重命名辅助脚本

用于批量重命名函数、变量、全局变量等
"""

import idaapi
import ida_funcs
import ida_name
import ida_bytes


def batch_rename_functions(mapping):
    """
    批量重命名函数
    
    Args:
        mapping: 字典，{旧名称: 新名称}
    
    Returns:
        成功重命名的数量
    """
    success_count = 0
    
    for old_name, new_name in mapping.items():
        # 查找函数地址
        func_addr = ida_name.get_name_ea_simple(old_name)
        if func_addr == idaapi.BADADDR:
            print(f"未找到函数: {old_name}")
            continue
        
        # 重命名函数
        if ida_name.set_name(func_addr, new_name):
            print(f"✓ 重命名函数: {old_name} -> {new_name}")
            success_count += 1
        else:
            print(f"✗ 重命名失败: {old_name}")
    
    return success_count


def batch_rename_local_variables(func_addr, mapping):
    """
    批量重命名局部变量
    
    Args:
        func_addr: 函数地址
        mapping: 字典，{旧名称: 新名称}
    
    Returns:
        成功重命名的数量
    """
    func = ida_funcs.get_func(func_addr)
    if not func:
        print(f"未找到函数: 0x{func_addr:X}")
        return 0
    
    success_count = 0
    
    for old_name, new_name in mapping.items():
        # 查找变量
        var = idaapi.get_var_by_name(old_name)
        if not var:
            print(f"未找到变量: {old_name}")
            continue
        
        # 重命名变量
        if ida_name.set_name(var.start_ea, new_name):
            print(f"✓ 重命名变量: {old_name} -> {new_name}")
            success_count += 1
        else:
            print(f"✗ 重命名失败: {old_name}")
    
    return success_count


def batch_rename_global_variables(mapping):
    """
    批量重命名全局变量
    
    Args:
        mapping: 字典，{旧名称: 新名称}
    
    Returns:
        成功重命名的数量
    """
    success_count = 0
    
    for old_name, new_name in mapping.items():
        # 查找全局变量地址
        addr = ida_name.get_name_ea_simple(old_name)
        if addr == idaapi.BADADDR:
            print(f"未找到全局变量: {old_name}")
            continue
        
        # 重命名全局变量
        if ida_name.set_name(addr, new_name):
            print(f"✓ 重命名全局变量: {old_name} -> {new_name}")
            success_count += 1
        else:
            print(f"✗ 重命名失败: {old_name}")
    
    return success_count


def main():
    """
    主函数 - 示例用法
    """
    print("批量重命名辅助脚本")
    print("=" * 50)
    
    # 示例 1: 批量重命名函数
    print("\n示例 1: 批量重命名函数")
    func_mapping = {
        "sub_401000": "decrypt_string",
        "sub_401050": "encrypt_data",
        "sub_401100": "parse_packet"
    }
    count = batch_rename_functions(func_mapping)
    print(f"成功重命名 {count} 个函数")
    
    # 示例 2: 批量重命名全局变量
    print("\n示例 2: 批量重命名全局变量")
    global_mapping = {
        "g_var_1": "encryption_key",
        "g_var_2": "packet_buffer",
        "g_var_3": "connection_handle"
    }
    count = batch_rename_global_variables(global_mapping)
    print(f"成功重命名 {count} 个全局变量")


if __name__ == "__main__":
    main()
