#!/usr/bin/env python3
"""测量虚拟网络的吞吐量，以及满载时的延迟，并与不经虚拟网络的 TCP 对比。

    sudo python3 tests/netsim/bench.py <ofld 所在目录> [场景名...]

两台设备经一台路由器相连，用 netem 限制带宽、延迟、丢包和排队长度。
需要 root、Python 3.12 以上，以及内核的 netem 模块。
"""

import re
import subprocess
import sys
import time

from netsim import Host, Lab, in_ns, ns, sh

# 名称：带宽（Mbit/s，None 为不限）、往返延迟（ms）、单向丢包率（%）、排队长度（ms）
LINKS = {
    "home": (100, 30, 0, 50),
    "lossy": (100, 30, 1, 50),
    "deep_queue": (20, 30, 0, 500),
    "distant": (50, 200, 0.1, 100),
    "lan": (None, 0, 0, 0),
}

SINK = """
import socket, sys, time
s = socket.create_server((sys.argv[1], 9100))
print('ready', flush=True)
c, _ = s.accept()
total, start, half = 0, time.monotonic(), None
seconds = float(sys.argv[2])
while d := c.recv(1 << 20):
    now = time.monotonic() - start
    # 跳过开头的加速阶段
    if half is None and now > seconds / 4: half = (now, total)
    total += len(d)
    last = now
print((total - half[1]) * 8 / (last - half[0]) / 1e6)
"""

SOURCE = """
import socket, sys, time
c = socket.create_connection((sys.argv[1], 9100), timeout=5)
end, data = time.monotonic() + float(sys.argv[2]), bytes(1 << 16)
while time.monotonic() < end: c.sendall(data)
c.close()
"""


class Wire:
    """用 veth 连接各命名空间，helper 兼作路由器。"""

    def __init__(self, hosts, rate, rtt, loss, queue):
        for name, host in hosts.items():
            if name == "helper":
                sh(f"ip -n {ns(name)} link set lo up && ip netns exec {ns(name)} sysctl -qw net.ipv4.ip_forward=1")
                continue
            near, far = f"ofls-{name}0", f"ofls-{name}1"
            sh(f"ip link add {near} netns {ns(name)} type veth peer name {far} netns {ns('helper')}")
            sh(f"ip -n {ns(name)} link set lo up && ip -n {ns(name)} addr add {host.ip}/24 dev {near} && "
               f"ip -n {ns(name)} link set {near} up && "
               f"ip -n {ns('helper')} addr add {host.gateway}/24 dev {far} && ip -n {ns('helper')} link set {far} up && "
               f"ip -n {ns(name)} route add default via {host.gateway}")
            if rate:
                # 否则合并发送的大包只算一个包，排队会比设定的长得多
                for where, dev in ((name, near), ("helper", far)):
                    sh(f"ip -n {ns(where)} link set {dev} gso_max_segs 1")
                packets = max(20, int((queue + rtt / 2) * rate * 1000 / 8 / 1400))
                sh(f"tc -n {ns('helper')} qdisc add dev {far} root netem delay {rtt / 2}ms loss {loss}% "
                   f"rate {rate}mbit limit {packets}")
        self.running = True

    def start(self):
        pass

    join = start


class Bench(Lab):
    def __init__(self, bins, link):
        self.link = link
        super().__init__(bins, public={"helper": Host("10.1.1.1")}, a=Host("10.1.1.2"), b=Host("10.1.2.2"))

    def connect(self):
        return Wire(self.hosts, *self.link)

    def transfer(self, a, b, ip, seconds=10):
        """返回吞吐量，以及传输期间经虚拟网络 ping 的中位和最大延迟。"""
        sink = subprocess.Popen(in_ns(b, sys.executable, "-c", SINK, ip, str(seconds)), stdout=subprocess.PIPE,
                                text=True)
        sink.stdout.readline()
        source = subprocess.Popen(in_ns(a, sys.executable, "-c", SOURCE, ip, str(seconds)))
        time.sleep(seconds / 4)
        out = subprocess.run(in_ns(a, "ping", "-n", "-c", str(int(seconds * 2.5)), "-i", "0.2", ip),
                             capture_output=True, text=True).stdout
        rtts = sorted(float(x) for x in re.findall(r"time=([\d.]+)", out))
        source.wait()
        rate = float(sink.stdout.readline())
        sink.wait()
        return rate, rtts[len(rtts) // 2], rtts[-1]


def main():
    bins, chosen = sys.argv[1], sys.argv[2:] or list(LINKS)
    for name in chosen:
        rate, rtt, loss, queue = LINKS[name]
        print(f"{name}：带宽 {rate or '不限'} Mbit/s，往返 {rtt} ms，丢包 {loss}%，排队 {queue} ms", flush=True)
        with Bench(bins, LINKS[name]) as lab:
            lab.create("a")
            lab.join("a", "b")
            lab.wait("a", "b", "直连", 15)
            time.sleep(3)
            for what, ip in (("不经虚拟网络", lab.hosts["b"].ip), ("虚拟网络", lab.ip("b"))):
                speed, middle, worst = lab.transfer("a", "b", ip)
                print(f"  {what}：{speed:.0f} Mbit/s，满载时 ping 中位 {middle:.0f} ms，最大 {worst:.0f} ms", flush=True)


if __name__ == "__main__":
    main()
