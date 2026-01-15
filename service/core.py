import asyncio, logging, ipaddress, concurrent.futures, importlib.util, pathlib
from typing import AsyncGenerator, Optional, Iterable, Literal

from scapy.all import conf, AsyncSniffer, sendp, RandShort
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, ICMP, TCP, UDP, UDPerror
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest, ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr
from scapy.layers.dns import DNS, DNSQR, dns_resolve
from scapy.layers.dhcp import DHCP
from scapy.layers.dhcp6 import DHCP6
from scapy.layers.netbios import NBNSQueryRequest, NBNSHeader, NBNSQueryResponse
from scapy.layers.llmnr import LLMNRResponse
from scapy.packet import Packet, Raw
from scapy.interfaces import NetworkInterface, resolve_iface

from service.models import PortResult, HostDiscoveryResult
from service.utils import parse_ssdp, get_netmask_cidr

# 配置日志
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

# --- Main Engine ---

class ScannerEngine:
    def __init__(self, 
                 iface_name: str, 
                 max_workers: int = 50, 
                 manuf_init: bool = False, 
                 manuf_file: Optional[str | pathlib.Path] = None,
                 manuf_update: bool = False):
        self.iface: NetworkInterface = resolve_iface(iface_name)
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
        self.loop = asyncio.get_running_loop()
        
        # 预加载 MAC 地址 (IPv6)
        self.mac_src = self.iface.mac
        if not self.mac_src:
            raise ValueError(f"Interface {iface_name} has no MAC address")
        
        self.manuf2 = None
        if manuf_init and importlib.util.find_spec('manuf2'):
            import manuf2
            if manuf_file and isinstance(manuf_file, str):
                manuf_file = pathlib.Path(manuf_file)
            if manuf_file and manuf_file.exists():
                self.manuf2 = manuf2.MacParser(manuf_name=manuf_file, update=manuf_update) 
            else:
                self.manuf2 = manuf2.MacParser(update=manuf_update)

    def _run_bg(self, func, *args, **kwargs):
        """将 Scapy 的同步发送函数放入线程池"""
        return self.loop.run_in_executor(self.executor, lambda: func(*args, **kwargs))

    def _packet_callback_to_queue(
            self, 
            pkt: Packet, 
            queue: asyncio.Queue, 
            network_filter: Optional[ipaddress.IPv4Network | ipaddress.IPv6Network | Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network]] = None
        ):
        """
        通用的 Sniffer 回调：解析包 -> 提取关键信息 -> 放入异步队列

        **注意：此函数运行在 Scapy 的 Sniffer 线程中，必须使用 loop.call_soon_threadsafe**
        """
        ip_src = None
        mac_src = None
        method = None
        hostname = None

        # 解析层级
        if ARP in pkt and pkt[ARP].op == 2: # is-at
            ip_src = pkt[ARP].psrc
            mac_src = pkt[ARP].hwsrc
            method = "ARP"
        elif IP in pkt:
            ip_src = pkt[IP].src
            mac_src = pkt[Ether].src if Ether in pkt else None
        elif IPv6 in pkt:
            ip_src = pkt[IPv6].src
            mac_src = pkt[Ether].src if Ether in pkt else None
            if not method: method = "IPv6"

        if not ip_src:
            return
        
        if network_filter:
            try:
                # 将字符串 IP 转为对象进行包含关系判断
                if isinstance(network_filter, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                    network_filter = (network_filter, )
                src_ip_obj = ipaddress.ip_address(ip_src)

                in_network = False
                for network in network_filter:
                    if src_ip_obj in network:
                        in_network = True
                        break
                if not in_network: return
            except ValueError:
                return

        # 协议指纹识别
        if ICMP in pkt:
            if pkt[ICMP].type == 0:
                method = "ICMP Ping"
            else:
                method = f"ICMP/{pkt[ICMP].type}/{pkt[ICMP].code}"
        elif TCP in pkt:
            method = f"TCP/{pkt[TCP].sport}/{pkt[TCP].flags}"
        elif UDP in pkt:
            sport = pkt[UDP].sport
            if sport in (137, 138): method = "UDP/NetBIOS"
            elif sport == 5353: method = "UDP/mDNS"
            elif sport == 1900:
                method = "UDP/SSDP"
                if Raw in pkt:
                    parsed = parse_ssdp(pkt)
                    if parsed: _, hostname = parsed
            else:
                method = f"UDP/{sport}"
        
        # 解析具体的 Hostname
        if NBNSQueryResponse in pkt:
            hostname = pkt[NBNSQueryResponse].RR_NAME.decode(errors='ignore').strip()
            # method = f"NetBIOS({hostname})"
        elif (LLMNRResponse in pkt and pkt.ancount > 0) or (DNS in pkt and pkt[UDP].sport == 5353 and pkt.ancount > 0):
            try:
                # 尝试获取 rrname
                record = pkt.an
                if hasattr(record, 'rrname'):
                    hostname = record.rrname.decode(errors='ignore').strip('.')
                    # method = f"mDNS({hostname})"
            except: pass
        elif DHCP in pkt or DHCP6 in pkt:
            dhcp_layer = DHCP if DHCP in pkt else DHCP6
            # 解析 DHCP Request/Inform 中的 Hostname
            if pkt[dhcp_layer].options:
                hostname = None
                
                for opt in pkt[dhcp_layer].options:
                    if opt == 'end': break
                    if isinstance(opt, tuple):
                        if opt[0] == 'hostname':
                            hostname = opt[1].decode(errors='ignore')
                            break
                method = f"DHCP({hostname})"

        if ip_src:
            res = HostDiscoveryResult(ip=ip_src, mac=mac_src, hostname=hostname)
            if self.manuf2 and res.mac:
                res.manuf = self.manuf2.get_manuf_long(res.mac)
            if method:
                res.methods.add(method)
            
            self.loop.call_soon_threadsafe(queue.put_nowait, res)

    async def _sniffer_generator(self, 
                                 sniffer_filter: str, 
                                 stop_event: asyncio.Event,
                                 timeout: Optional[float] = 5.0,
                                 network_filter: Optional[ipaddress.IPv4Network | ipaddress.IPv6Network | Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network]] = None) -> AsyncGenerator[HostDiscoveryResult, None]:
        """
        通用 Sniffer 包装器，将捕获转换为 AsyncGenerator
        
        :param sniffer_filter: 用于AsyncSniffer的BPF过滤器参数
        :param stop_event: 中止AsyncSniffer
        :param timeout: AsyncSniffer运行时间，设置为None即为手动停止
        :param network_filter: 从结果中过滤出指定网段内的结果，避免一接口多IP造成的干扰
        """
        queue = asyncio.Queue()
        
        sniffer = AsyncSniffer(
            iface=self.iface,
            filter=sniffer_filter,
            prn=lambda pkt: self._packet_callback_to_queue(pkt, queue, network_filter),
            store=0
        )
        sniffer.start()
        
        start_time = asyncio.get_running_loop().time()
        seen_cache = {} # 简单去重: {ip: hash(res)}

        try:
            while not stop_event.is_set():
                if timeout and timeout > 0:
                    if asyncio.get_running_loop().time() - start_time > timeout:
                        break
                try:
                    item: HostDiscoveryResult = await asyncio.wait_for(queue.get(), timeout=0.5)

                    current_hash = hash(f"{item.ip}{item.hostname}{tuple(item.methods)}")
                    if seen_cache.get(item.ip) != current_hash:
                        seen_cache[item.ip] = current_hash
                        yield item
                    
                    queue.task_done()
                except asyncio.TimeoutError:
                    continue
        finally:
            sniffer.stop()

    # ================= PUBLIC API =================

    async def discover_network(self, 
                               scan_v4: bool = True, 
                               scan_v6: bool = True, 
                               timeout: Optional[float] = 10.0,
                               network_filter: ipaddress.IPv4Network | ipaddress.IPv6Network | Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None) -> AsyncGenerator[HostDiscoveryResult, None]:
        """
        主动广播/多播发现

        广播 SSDP, mDNS, NetBIOS(IPv4), ICMP 并监听回复

        :param scan_v4: 对接口的IPv4地址主动广播
        :type scan_v4: bool
        :param scan_v6: 对接口的IPv6地址主动广播
        :type scan_v6: bool
        :param timeout: 监听时长（**注意：被动监听时应当将此处设为None或0**）
        :type timeout: Optional[float] = 10.0
        :param network_filter: 从结果中过滤出指定网段内的结果，避免一接口多IP造成的干扰
        :type network_filter: Optional[ipaddress.IPv4Network | ipaddress.IPv6Network | Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network]]
        :return:
        :rtype return: AsyncGenerator[HostDiscoveryResult, None]
        """
        stop_event = asyncio.Event()
        
        # 启动监听
        if scan_v4:
            filter_rule = "arp or icmp"
            if scan_v6:
                filter_rule += " or icmp6"
        else:
            filter_rule = "icmp6"

        filter_rule += " or (udp and (port 137 or port 138 or port 5353 or port 1900))"
        
        if timeout:
            if not network_filter:
                network_filter = []
                if scan_v4:
                    network_filter.extend(
                        ipaddress.ip_network(net, strict=False) for net in get_netmask_cidr(self.iface, 4)
                    )
                if scan_v6:
                    network_filter.extend(
                        ipaddress.ip_network(net, strict=False) for net in get_netmask_cidr(self.iface, 6)
                    )
            gen = self._sniffer_generator(filter_rule, stop_event, timeout=timeout, network_filter=network_filter)

        # 发送探测包
        async def send_probes():
            tasks = []
            
            if scan_v4:
            # SSDP
                ssdp_payload = (
                    'M-SEARCH * HTTP/1.1\r\n'
                    'HOST: 239.255.255.250:1900\r\n'
                    'MAN: "ssdp:discover"\r\n'
                    f'MX: {max(int(timeout), 3)}\r\n'
                    'ST: ssdp:all\r\n'
                    '\r\n'
                )
                tasks.append(self._run_bg(sendp, Ether(dst="01:00:5e:7f:ff:fa")/IP(dst="239.255.255.250")/UDP(sport=RandShort(), dport=1900)/Raw(load=ssdp_payload), verbose=0, iface=self.iface))
                
                # mDNS
                tasks.append(self._run_bg(sendp, Ether(dst="01:00:5e:00:00:fb")/IP(dst="224.0.0.251")/UDP(sport=5353, dport=5353)/DNS(id=0, rd=0, qd=[DNSQR(qname="_services._dns-sd._udp.local", qtype='PTR', unicastresponse=1)]), verbose=0, iface=self.iface))

                cidrs = get_netmask_cidr(self.iface, 4)
                for cidr in cidrs:
                    tasks.append(self._run_bg(sendp, Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=cidr), verbose=0, iface=self.iface))
                    net = ipaddress.ip_network(cidr, strict=False)
                    bcast = str(net.broadcast_address)
                    # ICMP Broadcast
                    tasks.append(self._run_bg(sendp, Ether(dst="ff:ff:ff:ff:ff:ff")/IP(dst=bcast)/ICMP(), verbose=0, iface=self.iface))
                    # NetBIOS
                    tasks.append(self._run_bg(sendp, Ether(dst="ff:ff:ff:ff:ff:ff")/IP(dst=bcast)/UDP(sport=137, dport=137)/NBNSHeader()/NBNSQueryRequest(QUESTION_NAME="*", QUESTION_TYPE=0x21), verbose=0, iface=self.iface))

            if scan_v6:
                ssdp_payload = (
                    'M-SEARCH * HTTP/1.1\r\n'
                    'HOST: [ff02::c]:1900\r\n'
                    'MAN: "ssdp:discover"\r\n'
                    f'MX: {max(int(timeout), 3)}\r\n'
                    'ST: ssdp:all\r\n'
                    '\r\n'
                )
                # IPv6 SSDP
                tasks.append(self._run_bg(sendp, Ether(dst="33:33:00:00:00:0c")/IPv6(dst="ff02::c")/UDP(sport=RandShort(), dport=1900)/Raw(load=ssdp_payload), verbose=0, iface=self.iface))
                # IPv6 NDS
                tasks.append(self._run_bg(sendp, Ether(dst="33:33:00:00:00:01")/IPv6(dst="ff02::1")/ICMPv6EchoRequest(), verbose=0, iface=self.iface))
                # mDNS v6
                tasks.append(self._run_bg(sendp, Ether(dst="33:33:00:00:00:fb")/IPv6(dst="ff02::fb")/UDP(sport=5353, dport=5353)/DNS(id=0, rd=0, qd=DNSQR(qname="_services._dns-sd._udp.local", qtype='PTR')), verbose=0, iface=self.iface))

            await asyncio.gather(*tasks)

        # 启动发送
        asyncio.create_task(send_probes())

        if timeout:
            # Yield 结果
            async for result in gen:
                yield result
            
            stop_event.set()

    async def scan_network_cidr(self, 
                                target_network: str, 
                                timeout: Optional[float] = 10.0,
                                batch_size: int = 100,
                                inter: float = 0.002,
                                methods: set[Literal['arp', 'icmp', 'tcp']] = {'arp'}) -> AsyncGenerator[HostDiscoveryResult, None]:
        """
        主动网段扫描
        * (IPv4) 对网段内每个IP发送3次ARP
        * (IPv6) 对网段广播IPv6 NS，是简化版的discover_network

        接入时应当注意：**在IPv6环境下，应当优先使用discover_network**

        :param target_ip: 目标IP地址段（0.0.0.0/24, ::1/64）
        :type target_ip: str
        :param timeout: 超时（**注意：被动监听时应当设置为None或0**）
        :type timeout: Optional[float] = 10.0
        :param batch_size: 每批查询的IP数量
        :type batch_size: int = 100
        :param inter: 发包间隔，防止过快发包导致堵塞
        :type inter: float = 0.002
        :param methods: (IPv4 Only) 目标地址探测模式，预留TCP探测槽位，但是并未实现
        :type methods: set[Literal['arp', 'icmp']]
        :return:
        :rtype return: HostDiscoveryResult
        """
        stop_event = asyncio.Event()
        net_obj = ipaddress.ip_network(target_network, strict=False)
        is_v6 = net_obj.version == 6
        
        if is_v6:
            filter_rule = "icmp6"
        else:
            filter_rule = ' or '.join([(method if method != 'tcp' else '(tcp and (port 80))') for method in methods])

        if timeout:
            gen = self._sniffer_generator(
                filter_rule, stop_event, timeout=timeout, network_filter=net_obj
            )

        async def burst_send():
            packets = []
            
            if is_v6:
                packets.append(
                    Ether(dst="33:33:00:00:00:01") / 
                    IPv6(dst="ff02::1") / 
                    ICMPv6EchoRequest()
                )

                for _ in range(3):
                    await self._run_bg(sendp, packets, verbose=0, iface=self.iface)
                    await asyncio.sleep(0.5)
                    
            else:
                try:
                    if net_obj.num_addresses > 65536:
                        raise f"Network {net_obj} is too large for brute-force ARP scan."

                    packets = []
                    if 'arp' in methods: 
                        packets.extend(
                            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(ip)) 
                            for ip in net_obj.hosts()
                        )
                    if 'icmp' in methods:
                        packets.extend(
                            Ether(dst="ff:ff:ff:ff:ff:ff") / IP(dst=str(ip)) / ICMP()
                            for ip in net_obj.hosts()
                        )
                    # if 'tcp' in methods:
                    #     packets.extend(
                    #         Ether() / IP(dst=str(ip)) / TCP(sport=RandShort(), dport=80)
                    #         for ip in net_obj.hosts()
                    #     )
                except Exception as e:
                    print(f"Error generating packets: {e}")
                    return

                if not packets:
                    return

                total = len(packets)

                for i in range(0, total, batch_size):
                    batch = packets[i:i+batch_size]
                    await self._run_bg(sendp, batch, verbose=0, iface=self.iface, inter=inter)
                    await asyncio.sleep(0)

        sender_task = asyncio.create_task(burst_send())

        if timeout:
            async for result in gen:
                yield result
            
            if not sender_task.done():
                await sender_task
            stop_event.set()

    async def scan_ports(self, 
                         target_ip: str, 
                         ports: Iterable[int], 
                         timeout: float = 3.0,
                         proto: Literal['tcp', 'udp'] = 'tcp',
                         method: Literal['syn', 'fin', 'xmas'] = 'syn',
                         dns_ip_version: Literal[4, 6] = 4) -> AsyncGenerator[PortResult, None]:
        """
        流式端口扫描

        相较于TCP FIN和TCP XMAS，TCP SYN精确度高，效果好，速度快，且没有操作系统差异。

        本函数虽然兼容TCP FIN和TCP XMAS，但不应当使用。

        本函数虽然支持简易域名解析，允许传入域名，但是用户无法从解析得到的多个IP中选取一个。用户应当自行解析后再传入IP地址。

        :param target_ip: 目标IP地址
        :type target_ip: str
        :param ports: 要检测的TCP端口
        :type ports: list[int]
        :param timeout: 超时时间/监听时长
        :type timeout: float = 3.0
        :param proto: 端口扫描协议
        :type proto: Literal['tcp', 'udp']
        :param method: (TCP Only) TCP扫描方式
        :type method: Literal['syn', 'fin', 'xmas']
        :param dns_ip_version: 如果传入域名，请求A应答还是AAAA应答
        :type dns_ip_version: Literal[4, 6]
        :return:
        :rtype return: AsyncGenerator[PortResult, None]
        """
        queue = asyncio.Queue()
        try:
            ipaddress.ip_address(target_ip)
        except:
            ans = dns_resolve(target_ip, "A" if dns_ip_version == 4 else "AAAA", verbose=0)
            if isinstance(ans, list) and ans: ans = ans[0]
            if not ans or not ans.rdata:
                raise ValueError(f"Cannot resolve the host {target_ip}")
            else:
                target_ip = ans.rdata
        is_v6 = ipaddress.ip_address(target_ip).version == 6

        ports = set(ports)
        
        def port_cb(pkt: Packet):
            if pkt[IP if not is_v6 else IPv6].src != target_ip:
                return
            if proto == 'tcp':
                if TCP in pkt and pkt[TCP].sport in ports:
                    if 'S' in pkt[TCP].flags and 'A' in pkt[TCP].flags: # SYN+ACK
                        res = PortResult(port=pkt[TCP].sport, protocol='tcp', state='open')
                        # 礼貌发送 RST
                        if is_v6:
                            rst = Ether()/IPv6(dst=target_ip)/TCP(dport=pkt[TCP].sport, sport=pkt[TCP].dport, flags="R")
                        else:
                            rst = Ether()/IP(dst=target_ip)/TCP(dport=pkt[TCP].sport, sport=pkt[TCP].dport, flags="R")
                        sendp(rst, verbose=0, iface=self.iface)
                    elif 'R' in pkt[TCP].flags & 0x14:
                        res = PortResult(port=pkt[TCP].sport, protocol='tcp', state='closed')
                    elif ICMP in pkt and pkt[ICMP].type == 3:
                        res = PortResult(port=pkt[TCP].sport, protocol='tcp', state='filtered')
                    else:
                        res = PortResult(port=pkt[TCP].sport, protocol='tcp', state='unknown')
                    self.loop.call_soon_threadsafe(queue.put_nowait, res)
            elif proto == 'udp':
                if UDP in pkt and pkt[UDP].sport in ports:
                    res = PortResult(port=pkt[UDP].sport, protocol='udp', state='open')
                    self.loop.call_soon_threadsafe(queue.put_nowait, res)
                elif ICMP in pkt and UDPerror in pkt and pkt[UDPerror].dport in ports:
                    if pkt[ICMP].type == 3:
                        if pkt[ICMP].code == 3:
                            res = PortResult(port=pkt[UDPerror].dport, protocol='udp', state='closed')       
                        elif pkt[ICMP].code in (1, 2, 9, 10, 13):
                            res = PortResult(port=pkt[UDPerror].dport, protocol='udp', state='filtered')
                        else:
                            res = PortResult(port=pkt[UDPerror].dport, protocol='udp', state='unknown')
                    else:
                        res = PortResult(port=pkt[UDPerror].dport, protocol='udp', state='unknown')
                    self.loop.call_soon_threadsafe(queue.put_nowait, res)
            
        # Filter
        proto_filter = "ip6" if is_v6 else "ip"
        filter_rule = f"{proto_filter} src {target_ip} and "
        filter_rule += "tcp" if proto == 'tcp' else '(udp or icmp)'

        sniffer = AsyncSniffer(iface=self.iface, filter=filter_rule, prn=port_cb, store=0)
        sniffer.start()

        def get_flag_by_method():
            match method:
                case 'fin':
                    return 'F'
                case 'xmas':
                    return 'FPU'
                case _:
                    return 'S'

        # Send packets
        async def send_packets():
            packets = []
            for port in ports:
                payload_layer = TCP(dport=port, flags=get_flag_by_method()) if proto == 'tcp' else UDP(dport=port)
                if is_v6:
                    pkt = Ether()/IPv6(dst=target_ip)/payload_layer
                else:
                    pkt = Ether()/IP(dst=target_ip)/payload_layer
                packets.append(pkt)
            
            # 批量发送
            await self._run_bg(sendp, packets, verbose=0, iface=self.iface)

        sender_task = asyncio.create_task(send_packets())
        
        start_time = asyncio.get_running_loop().time()
        # 收集结果
        found_ports = set()
        try:
            while True:
                if asyncio.get_running_loop().time() - start_time > timeout:
                    break
                try:
                    res = await asyncio.wait_for(queue.get(), timeout=0.5)
                    if res.port not in found_ports:
                        found_ports.add(res.port)
                        yield res
                        if found_ports == ports:
                            break
                except asyncio.TimeoutError:
                    if sender_task.done(): # 如果发送完毕且超时未收到新包
                        continue
        finally:
            sniffer.stop()

    async def start_passive_monitor(self, 
                                    network_filter: Optional[ipaddress.IPv4Network | ipaddress.IPv6Network | Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network]] = None,
                                    filter_rule: Optional[str] = None) -> AsyncGenerator[HostDiscoveryResult, None]:
        """
        启动长期被动监听任务
        
        :param network_filter: 从结果中过滤出指定网段内的结果，避免一接口多IP造成的干扰
        :type network_filter: Optional[ipaddress.IPv4Network | ipaddress.IPv6Network]
        :param filter_rule: 自定义 BPF 过滤规则，默认为关注广播和多播协议
        :type filter_rule: Optional[str]
        :return:
        :rtype return: AsyncGenerator[HostDiscoveryResult, None]
        """
        
        # 默认过滤规则
        # arp: 基础发现
        # udp port 67 or 68: DHCP
        # udp port 5353: mDNS (Apple/Google)
        # udp port 1900: SSDP (UPnP)
        # udp port 137 or 138: NetBIOS (Windows)
        if not filter_rule:
            filter_rule = (
                "arp or "
                "(udp and (port 67 or port 68 or port 5353 or port 1900 or port 137 or port 138))"
            )

        stop_event = asyncio.Event()

        try:
            if not network_filter:
                network_filter = []
                network_filter.extend(
                    ipaddress.ip_network(net, strict=False) for net in get_netmask_cidr(self.iface, 4)
                )
                network_filter.extend(
                    ipaddress.ip_network(net, strict=False) for net in get_netmask_cidr(self.iface, 6)
                )
            async for result in self._sniffer_generator(filter_rule, stop_event, timeout=None, network_filter=network_filter):
                yield result
        finally:
            stop_event.set()

    
    async def monitor_heartbeat(self, 
                                known_devices: Iterable[HostDiscoveryResult], 
                                interval: float = 30.0) -> AsyncGenerator[tuple[str, bool], None]:
        """
        #### 定期存活探测

        只针对已知列表中的设备发送 单播 ARP (IPv4) / 单播 ICMPv6 (IPv6)

        注意：本函数并不负责将不活跃设备从known_devices列表中删除，你必须自己做这件事！
        
        :param known_devices: 当前认为在线的设备列表对象 (必须包含 IP 和 MAC)
        :type known_devices: Iterable[HostDiscoveryResult]
        :param interval: 轮询间隔(秒)
        :type interval: int
        :return: (ip, is_online) 的状态元组
        :rtype return: tuple[str, bool]
        """
        sniffer = None
        try:
            results = {}
            while True:
                tasks = []
                
                for dev in known_devices:
                    if not dev.mac or not dev.ip:
                        continue

                    is_v6 = ipaddress.ip_address(dev.ip).version == 6
                    
                    for _ in range(3):
                        if is_v6:
                            pkt = Ether(dst=dev.mac) / IPv6(dst=dev.ip) / ICMPv6ND_NS(tgt=dev.ip) / ICMPv6NDOptSrcLLAddr(lladdr=self.iface.mac)
                        else:
                            pkt = Ether(dst=dev.mac) / ARP(pdst=dev.ip, hwdst=dev.mac)

                        tasks.append(pkt)
                    results[dev.ip] = False # 默认为离线，收到回复则改为 True

                if not tasks:
                    await asyncio.sleep(interval)
                    continue
                
                def heartbeat_cb(pkt):
                    src_ip = None
                    if ARP in pkt and pkt[ARP].op == 2:
                        src_ip = pkt[ARP].psrc
                    elif IP in pkt and pkt[IP].src in results:
                        src_ip = pkt[IP].src
                    elif IPv6 in pkt and pkt[IPv6].src in results:
                        src_ip = pkt[IPv6].src
                    
                    if src_ip and src_ip in results:
                        results[src_ip] = True

                sniffer = AsyncSniffer(
                    iface=self.iface,
                    filter="arp or icmp or icmp6",
                    prn=heartbeat_cb,
                    store=0
                )
                sniffer.start()

                try:
                    for i in range(0, len(tasks), 10):
                        batch = tasks[i:i+10]
                        await self._run_bg(sendp, batch, verbose=0, iface=self.iface)
                        await asyncio.sleep(0.05)

                    await asyncio.sleep(2) 
                    sniffer.stop()
                finally:
                    if sniffer and sniffer.running:
                        sniffer.stop()
                        sniffer = None

                for ip, is_alive in results.items():
                    yield (ip, is_alive)

                await asyncio.sleep(interval)
        
        except asyncio.CancelledError:
            # print("[System] Heartbeat task was cancelled.")
            if sniffer and sniffer.running:
                sniffer.stop()
            raise

class BackgroundTaskManager:
    '''用于管理后台存活监测任务的类，当然不用也是可以的。'''
    def __init__(self):
        # 存储任务的字典: key=任务类型, value=Task对象
        self.tasks: dict[str, asyncio.Task] = {}
        self.scanner_engine: ScannerEngine = None # 这里应该持有 ScannerEngine 的实例
        self.result_queue = asyncio.Queue(maxsize=1000)

    def set_engine(self, engine):
        self.scanner_engine: ScannerEngine = engine

    async def start_heartbeat(self, known_devices):
        task_id = "heartbeat"
        
        # 如果已存在，先停止旧的
        if task_id in self.tasks and not self.tasks[task_id].done():
            self.stop_task(task_id)

        async def _producer_wrapper():
            try:
                async for item in self.scanner_engine.monitor_heartbeat(known_devices):
                    try:
                        self.result_queue.put_nowait(item)
                    except asyncio.QueueFull:
                        self.result_queue.get_nowait()
                        self.result_queue.put_nowait(item)
            except asyncio.CancelledError:
                pass

        # 创建并保存任务
        self.tasks[task_id] = asyncio.create_task(_producer_wrapper())
        return True

    async def stop_task(self, task_id: str):
        if task_id in self.tasks:
            task = self.tasks[task_id]
            if not task.done():
                # 发送取消信号
                task.cancel()
                try:
                    # 等待任务实际结束（处理 finally 块）
                    await task
                except asyncio.CancelledError:
                    pass # 这是预期的
            
            del self.tasks[task_id]
            return True
        return False

# --- Example Usage (Main) ---

async def main():
    # 自动获取默认网关接口，也可使用 scapy.all.get_working_if()
    target_iface: NetworkInterface = conf.iface
    print(f"Starting Engine on {target_iface.name}...")
    
    # 初始化扫描引擎
    engine = ScannerEngine(iface_name=target_iface.name)
    known_ips = set()
    # 存储已知设备，应当使用更好的持久化存储，但是现在就算了
    known_devices_store: list[HostDiscoveryResult] = []

    def update_device_store(new_dev: HostDiscoveryResult, source: str):
        """示例：统一数据更新入口"""
        if new_dev.ip not in known_ips:
            print(f"[{source}] New Device: {new_dev.ip} ({new_dev.mac}) - {new_dev.hostname or 'No Hostname'}")
            known_ips.add(new_dev.ip)
            known_devices_store.append(new_dev)
        else:
            # 如果是已存在设备，检查是否有新信息（如之前没扫到 Hostname，现在被动听到了）
            for dev in known_devices_store:
                if dev.ip == new_dev.ip:
                    if new_dev.hostname and not dev.hostname:
                        dev.hostname = new_dev.hostname
                        print(f"[{source}] Hostname Updated: {dev.ip} -> {new_dev.hostname}")
                    break

    # 启用被动监听：监听所有传入包
    print("[*] Starting Passive Monitor (Background)...")
    
    async def passive_loop():
        async for dev in engine.start_passive_monitor():
            update_device_store(dev, "PASSIVE")

    passive_listen = asyncio.create_task(passive_loop())

    # 主动广播扫描
    print("\n--- 1. Discovery Scan (Broadcasting) ---")
    async for host in engine.discover_network(scan_v6=False, timeout=5):
        print(f"[FOUND] {host.ip} ({host.hostname or 'Unknown'}) via {list(host.methods)}")

    # 假设找到了一个 IP，进行端口扫描
    target = "192.168.0.1" # 替换为自己本地环境实际存在的IP
    print(f"\n--- 2. Port Scan on {target} ---")
    # 要扫描的端口
    common_ports = [21, 22, 80, 443, 3389, 8080]
    async for port_res in engine.scan_ports(target, common_ports):
        print(f"[PORT] {port_res.port} is {port_res.state}")

    # 主动网段扫描，小IPv4为全量，IPv6固定为广播（应当优先使用discover_network）
    print(f"\n--- 3. CIDR Scan ---")
    # 获取本地网段
    cidrs = get_netmask_cidr(engine.iface)
    if cidrs:
        cidr = cidrs[0]
        print(f"Scanning {cidr}...")
        
        async for dev in engine.scan_network_cidr(target_ip=cidr):
            update_device_store(dev, "ACTIVE_SCAN")

    # 启动心跳监测器：通过定期发送单播ARP包检测主机是否仍然活动
    print("\n[*] Starting Heartbeat Monitor (Check offline status)...")

    async def heartbeat_loop():
        """消费心跳生成器的协程"""
        async for ip, is_online in engine.monitor_heartbeat(known_devices_store, interval=10):
            status_str = "ONLINE" if is_online else "OFFLINE"
            
            # 在这里处理离线逻辑
            if not is_online:
                 print(f"[HEARTBEAT] Alert: {ip} is currently {status_str}")

    heartbeat_task = asyncio.create_task(heartbeat_loop())

    print("\n[*] System is running. Press Ctrl+C to stop.")
    try:
        await asyncio.Event().wait()
    except asyncio.CancelledError:
        pass
    finally:
        print("\n[!] Stopping tasks...")
        heartbeat_task.cancel()
        passive_listen.cancel()
        # 等待任务清理
        print("[!] Goodbye.")

if __name__ == "__main__":
    try:
        if hasattr(asyncio, 'WindowsSelectorEventLoopPolicy'):
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        asyncio.run(main())
    except KeyboardInterrupt:
        pass