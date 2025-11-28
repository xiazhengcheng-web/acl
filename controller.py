#!/usr/bin/env python3
import argparse
import os
import sys
import time
from time import sleep
import grpc

# 导入 p4runtime_lib (确保路径正确)
sys.path.append(
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 '../../utils/'))
import p4runtime_lib.bmv2
import p4runtime_lib.helper
from p4runtime_lib.switch import ShutdownAllSwitchConnections

# --- 端口定义 (基于 topology.txt) ---
PORT_H1 = 1
PORT_H2 = 2
PORT_H3 = 3
PORT_H4 = 4

def writeAclRules(p4info_helper, sw, src_ip=None, dst_ip=None, dst_port=None, action_name="MyIngress.drop", priority=1):
    """
    下发 ACL 规则
    注意：Ternary 匹配需要 priority。
    """
    match_fields = {}

    # 1. 匹配源 IP (支持 ternary)
    if src_ip:
        # 掩码 0xFFFFFFFF 表示精确匹配 /32
        match_fields["hdr.ipv4.srcAddr"] = (src_ip, 0xFFFFFFFF)

    # 2. 匹配目的 IP (支持 ternary)
    if dst_ip:
        # 掩码 0xFFFFFFFF 表示精确匹配 /32
        match_fields["hdr.ipv4.dstAddr"] = (dst_ip, 0xFFFFFFFF)

    # 3. 匹配目标 UDP 端口 (支持 ternary)
    if dst_port:
        match_fields["hdr.udp.dstPort"] = (dst_port, 0xFFFF)

    # 构建表项
    table_entry = p4info_helper.buildTableEntry(
        table_name="MyIngress.acl",
        match_fields=match_fields,
        action_name=action_name,
        action_params={},
        priority=priority
    )
    sw.WriteTableEntry(table_entry)
    print(f"Installed ACL rule on {sw.name}: DstIP={dst_ip}, UDP_Port={dst_port} -> {action_name} (Priority={priority})")

def writeAclDefaultRule(p4info_helper, sw):
    """
    【关键修复】设置 ACL 表的默认动作。
    P4 中使用的是全局 NoAction，所以名字必须是 "NoAction"，
    而不是 "MyIngress.NoAction"。
    """
    table_entry = p4info_helper.buildTableEntry(
        table_name="MyIngress.acl",
        default_action=True,
        action_name="NoAction",  # FIX: 去掉 MyIngress. 前缀
        action_params={}
    )
    sw.WriteTableEntry(table_entry)
    print(f"Installed ACL Default Rule on {sw.name}: NoAction (Allow)")

def writeIPForwardRules(p4info_helper, sw, dst_ip_addr, dst_mac_addr, egress_port):
    """
    下发 IPv4 转发规则 (LPM)
    """
    table_entry = p4info_helper.buildTableEntry(
        table_name="MyIngress.ipv4_lpm",
        match_fields={"hdr.ipv4.dstAddr": (dst_ip_addr, 32)},
        action_name="MyIngress.ipv4_forward",
        action_params={"dstAddr": dst_mac_addr, "port": egress_port})
    sw.WriteTableEntry(table_entry)
    print(f"Installed IP forward rule on {sw.name}: {dst_ip_addr} -> Port {egress_port}")

def readTableRules(p4info_helper, sw):
    """打印当前流表规则"""
    print(f'\n----- Reading tables rules for {sw.name} -----')
    for response in sw.ReadTableEntries():
        for entity in response.entities:
            entry = entity.table_entry
            table_name = p4info_helper.get_tables_name(entry.table_id)
            print(f'{table_name}: ', end=' ')
            for m in entry.match:
                field_name = p4info_helper.get_match_field_name(table_name, m.field_id)
                field_val = p4info_helper.get_match_field_value(m)
                print(f'{field_name}={field_val}', end=' ')
            action = entry.action.action
            action_name = p4info_helper.get_actions_name(action.action_id)
            print(f'-> {action_name}', end=' ')
            print()

def main(p4info_file_path, bmv2_file_path):
    p4info_helper = p4runtime_lib.helper.P4InfoHelper(p4info_file_path)

    try:
        # 连接交换机 s1
        s1 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
            name='s1', address='127.0.0.1:50051', device_id=0)

        s1.MasterArbitrationUpdate()
        s1.SetForwardingPipelineConfig(
            p4info=p4info_helper.p4info, bmv2_json_file_path=bmv2_file_path)
        print(f"Installed P4 Program on s1")

        # 1. 下发基础转发规则
        print("\n--- Installing Base Forwarding Rules ---")
        writeIPForwardRules(p4info_helper, s1, "10.0.1.1", "00:00:00:00:01:01", PORT_H1)
        writeIPForwardRules(p4info_helper, s1, "10.0.1.2", "00:00:00:00:01:02", PORT_H2)
        writeIPForwardRules(p4info_helper, s1, "10.0.1.3", "00:00:00:00:01:03", PORT_H3)
        writeIPForwardRules(p4info_helper, s1, "10.0.1.4", "00:00:00:00:01:04", PORT_H4)

        # 2. 下发 ACL 规则
        print("\n--- Installing ACL Rules ---")

        # 【关键步骤】设置默认规则：允许未匹配的包通过 (NoAction)
        writeAclDefaultRule(p4info_helper, s1)

        # 规则 1: 丢弃 UDP Port 80 (MyIngress.drop 是本地动作，保留前缀)
        writeAclRules(p4info_helper, sw=s1, dst_port=80, action_name="MyIngress.drop", priority=100)

        # 规则 2: 丢弃 IP 10.0.1.4
        writeAclRules(p4info_helper, sw=s1, dst_ip="10.0.1.4", action_name="MyIngress.drop", priority=200)

        # 3. 验证
        readTableRules(p4info_helper, s1)

        print("\nController is running. Press Ctrl+C to stop.")
        while True:
            sleep(2)

    except KeyboardInterrupt:
        print("\nShutting down controller.")
    except grpc.RpcError as e:
        print(f"\n!!! gRPC Error Occurred !!!")
        print(f"Code: {e.code()}")
        print(f"Details: {e.details()}")
    finally:
        ShutdownAllSwitchConnections()

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='P4Runtime ACL Controller')
    parser.add_argument('--p4info', type=str, default='./build/acl.p4.p4info.txt',
                        help='P4info text file')
    parser.add_argument('--bmv2-json', type=str, default='./build/acl.json',
                        help='BMv2 JSON file')
    args = parser.parse_args()

    if not os.path.exists(args.p4info) or not os.path.exists(args.bmv2_json):
        print(f"Error: P4 compilation files not found.")
        parser.exit(1)

    main(args.p4info, args.bmv2_json)
