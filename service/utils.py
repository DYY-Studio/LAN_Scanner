from scapy.utils import ltoa
from scapy.interfaces import NetworkInterface
from scapy.all import conf
from scapy.layers.inet import IP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet, Raw

from typing import Literal

def get_netmask_cidr(iface: NetworkInterface, ip_version: Literal[4, 6] = 4) -> list[str]:
    """获取接口的CIDR网络列表"""
    cidrs = []
    if ip_version == 4:
        ips_v4 = iface.ips.get(4, [])
        if not ips_v4: return []
        for network, netmask, _, iface_name, _, _ in conf.route.routes:
            if iface_name == iface.network_name:
                if netmask <= 0 or netmask >= 0xFFFFFFFF: continue
                if (network & 0xFF000000) == 0x7F000000 or (network & 0xF0000000) == 0xE0000000: continue
                cidrs.append(f"{ltoa(network)}/{bin(netmask).count('1')}")
    elif ip_version == 6:
        ips_v6 = iface.ips.get(6, [])
        if not ips_v6: return []
        for network, prefix, _, iface_name, address, _ in conf.route6.routes:
            if iface_name == iface.network_name:
                if prefix <= 0 or prefix >= 128: continue
                if network.startswith('ff') or network == '::1' or network == '::': continue
                local_ip = address[0] if isinstance(address, list) else address
                if local_ip in ips_v6:
                    cidrs.append(f"{network}/{prefix}")
    return list(set(cidrs)) # 去重

def parse_ssdp(pkt: Packet) -> tuple[str, str] | None:
    """分析SSDP返回包"""
    def get_server(lines: list[str]):
        for line in lines:
            if line.upper().startswith('SERVER:'):
                return line[7:].strip()
        return 'Unknown'

    if Raw in pkt:
        payload = pkt[Raw].load.decode(errors='ignore')
        lines = payload.split('\r\n')
        address = pkt[IP].src if IP in pkt else pkt[IPv6].src
        if "200 OK" in payload or ("NOTIFY" in lines[0] and "ssdp:alive" in payload):
            return address, get_server(lines)
    return None