#!/usr/bin/env python3
"""在隔离的网络命名空间中模拟公网和 NAT，验证 ofld 的端到端行为。

    sudo python3 tests/netsim/netsim.py <ofld 路径> [场景名...]

需要 root 和 Python 3.12 以上，不需要 nft 或 iptables，也不改动主机网络。
每台设备的默认路由指向一个 TUN，由本程序读取数据包、执行 NAT 并转交，
因此可以精确控制映射方式、延迟、丢包和中断。只转发 IPv4 UDP。

NAT 一律使用最严格的过滤：只接收曾经发送过的地址和端口。
"""

import fcntl
import heapq
import os
import random
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000
HELPER = "203.0.113.10"
HOSTS = {"a": ("192.168.1.2", "198.51.100.1"), "b": ("192.168.2.2", "198.51.100.2")}
VIRTUAL = {"a": "10.66.0.1", "b": "10.66.0.2"}


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True)


def ns(name):
    return f"oflsim-{name}"


def open_tun(name, ip):
    """在命名空间内创建 TUN，返回的描述符可在命名空间外使用。"""
    home = os.open("/proc/self/ns/net", os.O_RDONLY)
    target = os.open(f"/var/run/netns/{ns(name)}", os.O_RDONLY)
    os.setns(target, os.CLONE_NEWNET)
    try:
        fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", b"wan0", IFF_TUN | IFF_NO_PI))
        sh(f"ip link set lo up && ip addr add {ip}/32 dev wan0 && ip link set wan0 mtu 1500 up "
           "&& ip route add default dev wan0")
    finally:
        os.setns(home, os.CLONE_NEWNET)
        os.close(home)
        os.close(target)
    return fd


def checksum(header):
    total = sum(struct.unpack("!10H", header))
    total = (total & 0xFFFF) + (total >> 16)
    return ~(total + (total >> 16)) & 0xFFFF


class Nat:
    def __init__(self, public, varying):
        self.public, self.varying = public, varying
        self.out, self.back, self.allowed = {}, {}, set()

    def outbound(self, src, dst):
        key = (src, dst if self.varying else None)
        if key not in self.out:
            port = src[1]
            while self.varying or port in self.back:
                port = random.randint(1024, 65535)
                if port not in self.back:
                    break
            self.out[key], self.back[port] = port, src
        port = self.out[key]
        self.allowed.add((port, dst))
        return (self.public, port)

    def inbound(self, src, port):
        return self.back.get(port) if (port, src) in self.allowed else None


class Internet(threading.Thread):
    def __init__(self, nats, delay=0.015, loss=0.0):
        super().__init__(daemon=True)
        self.delay, self.loss, self.cut_direct, self.running = delay, loss, False, True
        self.fds = {"helper": open_tun("helper", HELPER)}
        self.nats = {}
        for name, varying in nats.items():
            private, public = HOSTS[name]
            self.fds[name] = open_tun(name, private)
            self.nats[name] = Nat(public, varying)
        self.owner = {HELPER: "helper"} | {HOSTS[n][1]: n for n in nats}
        self.direct = self.relayed = 0

    def run(self):
        names = {fd: name for name, fd in self.fds.items()}
        queue, n = [], 0
        while self.running:
            wait = max(0, queue[0][0] - time.monotonic()) if queue else 0.1
            for fd in select.select(list(names), [], [], min(wait, 0.1))[0]:
                for _ in range(64):
                    try:
                        packet = os.read(fd, 65536)
                    except OSError:
                        break
                    routed = self.route(names[fd], bytearray(packet))
                    if routed and random.random() >= self.loss:
                        n += 1
                        heapq.heappush(queue, (time.monotonic() + self.delay, n, *routed))
            while queue and queue[0][0] <= time.monotonic():
                _, _, fd, packet = heapq.heappop(queue)
                try:
                    os.write(fd, packet)
                except OSError:
                    pass
        for fd in self.fds.values():
            os.close(fd)

    def route(self, name, p):
        if len(p) < 28 or p[0] != 0x45 or p[9] != 17:
            return None
        src = (socket.inet_ntoa(p[12:16]), int.from_bytes(p[20:22]))
        dst = (socket.inet_ntoa(p[16:20]), int.from_bytes(p[22:24]))
        target = self.owner.get(dst[0])
        if target is None:
            return None
        between_devices = "helper" not in (name, target)
        if between_devices and self.cut_direct:
            return None
        if name in self.nats:
            src = self.nats[name].outbound(src, dst)
        if target in self.nats:
            dst = self.nats[target].inbound(src, dst[1])
            if dst is None:
                return None
        if between_devices:
            self.direct += 1
        p[12:16], p[16:20] = socket.inet_aton(src[0]), socket.inet_aton(dst[0])
        p[20:24] = struct.pack("!HH", src[1], dst[1])
        p[26:28] = b"\0\0"  # IPv4 的 UDP 校验和可省略
        p[10:12] = b"\0\0"
        p[10:12] = struct.pack("!H", checksum(p[:20]))
        return self.fds[target], bytes(p)


class Lab:
    def __init__(self, ofld, a, b, **net):
        self.ofld, self.nats, self.net_args = ofld, {"a": a, "b": b}, net
        self.procs, self.logs = {}, {}

    def __enter__(self):
        self.dir = tempfile.TemporaryDirectory()
        for name in ("helper", "a", "b"):
            sh(f"ip netns add {ns(name)}")
        self.net = Internet(self.nats, **self.net_args)
        self.net.start()
        ids = {n: subprocess.check_output([self.ofld, "keygen", self.path(n)], text=True).strip()
               for n in ("helper", "a", "b")}
        self.ids = ids
        self.run("helper", "--listen", "0.0.0.0:7000", "--relay")
        home = f"{ids['helper']}@{HELPER}:7000"
        for me, other in (("a", "b"), ("b", "a")):
            self.run(me, "--home", home, "--peer", f"{ids[other]}={VIRTUAL[other]}", "--address",
                     f"{VIRTUAL[me]}/24")
        return self

    def path(self, name):
        return os.path.join(self.dir.name, name)

    def run(self, name, *args):
        log = open(self.path(name + ".log"), "w")
        self.logs[name] = log.name
        cmd = ["ip", "netns", "exec", ns(name), self.ofld, "run", "--no-ipv6", "--key", self.path(name), *args]
        env = os.environ | {"NO_COLOR": "1"}
        self.procs[name] = subprocess.Popen(cmd, stdout=log, stderr=log, env=env)

    def __exit__(self, kind, *_):
        for p in self.procs.values():
            p.terminate()
        for p in self.procs.values():
            p.wait()
        self.net.running = False
        self.net.join()
        for name in ("helper", "a", "b"):
            subprocess.run(["ip", "netns", "del", ns(name)], check=False)
        if kind:
            for name in self.logs:
                print(f"--- {name} 日志\n{self.log(name)}")
        self.dir.cleanup()

    def log(self, name):
        with open(self.logs[name]) as f:
            return f.read()

    def wait(self, kind, limit):
        """等待双方都使用指定类型的路径，返回用时。"""
        start = time.monotonic()
        while time.monotonic() - start < limit:
            states = [re.findall(r"设备 \w+：(直连|转发|未连接)", self.log(n)) for n in "ab"]
            if all(s and s[-1] == kind for s in states):
                return time.monotonic() - start
            time.sleep(0.1)
        raise AssertionError(f"{limit} 秒内没有进入{kind}状态：{[s[-3:] for s in states]}")

    def ping(self, count=20, interval=0.05, size=56):
        out = subprocess.run(["ip", "netns", "exec", ns("a"), "ping", "-n", "-q", "-c", str(count), "-i",
                              str(interval), "-s", str(size), "-W", "2", VIRTUAL["b"]],
                             capture_output=True, text=True).stdout
        got = int(re.search(r"(\d+) received", out).group(1))
        rtt = re.search(r"= [\d.]+/([\d.]+)/", out)
        return got, float(rtt.group(1)) if rtt else None

    def expect_ping(self, label):
        for size in (56, 1252):  # 第二种正好填满 1280 字节的 MTU
            got, rtt = self.ping(size=size)
            assert got >= 19, f"{label}：{size} 字节 ping 只收到 {got}/20"
            print(f"  ping（{size} 字节）：{got}/20，平均 {rtt} ms")


ECHO = """
import socket, sys, threading
s = socket.create_server((sys.argv[1], 9000))
c, _ = s.accept()
c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
while d := c.recv(4096): c.sendall(d)
"""

CLIENT = """
import socket, sys, time
c = socket.create_connection((sys.argv[1], 9000), timeout=5)
c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
c.settimeout(20)
end, worst, n = time.monotonic() + float(sys.argv[2]), 0, 0
while time.monotonic() < end:
    t = time.monotonic(); c.sendall(b'x' * 32)
    left = 32
    while left: left -= len(c.recv(left)) or sys.exit('closed')
    worst = max(worst, time.monotonic() - t); n += 1
    time.sleep(0.02)
print(f'{n} {worst:.2f}')
"""


def stable_stable(ofld):
    """双方都是稳定映射，应直接打通。"""
    with Lab(ofld, a=False, b=False) as lab:
        print(f"  直连用时 {lab.wait('直连', 10):.1f} 秒")
        lab.expect_ping("直连")


def varying_stable(ofld):
    """一方为变化映射（对称 NAT），需要端口碰撞。"""
    with Lab(ofld, a=True, b=False) as lab:
        print(f"  直连用时 {lab.wait('直连', 60):.1f} 秒")
        assert "端口碰撞" in lab.log("a") + lab.log("b"), "应使用端口碰撞"
        lab.expect_ping("碰撞后直连")


def varying_varying(ofld):
    """双方都是变化映射，只能转发。"""
    with Lab(ofld, a=True, b=True) as lab:
        print(f"  转发用时 {lab.wait('转发', 20):.1f} 秒")
        lab.expect_ping("转发")
        assert lab.net.direct == 0, "不应有直连流量"


def lossy(ofld):
    """5% 丢包下仍能建立直连。"""
    with Lab(ofld, a=False, b=False, loss=0.05) as lab:
        print(f"  直连用时 {lab.wait('直连', 20):.1f} 秒")
        got, _ = lab.ping(count=100)
        assert got >= 75, f"只收到 {got}/100"
        print(f"  ping：{got}/100（往返理论值约 90）")


def failover(ofld):
    """直连中断后改用转发，恢复后切回，期间 TCP 连接不断开。"""
    with Lab(ofld, a=False, b=False) as lab:
        lab.wait("直连", 10)
        time.sleep(1)
        server = subprocess.Popen(["ip", "netns", "exec", ns("b"), "python3", "-c", ECHO, VIRTUAL["b"]])
        time.sleep(0.5)
        client = subprocess.Popen(["ip", "netns", "exec", ns("a"), "python3", "-c", CLIENT, VIRTUAL["b"], "25"],
                                  stdout=subprocess.PIPE, text=True)
        time.sleep(3)
        lab.net.cut_direct = True
        print(f"  切换到转发用时 {lab.wait('转发', 15):.1f} 秒")
        time.sleep(3)
        lab.net.cut_direct = False
        print(f"  恢复直连用时 {lab.wait('直连', 40):.1f} 秒")
        out = client.communicate(timeout=60)[0]
        server.wait(timeout=5)
        assert client.returncode == 0, "TCP 连接中断"
        n, worst = out.split()
        print(f"  同一 TCP 连接完成 {n} 次往返，最长停顿 {worst} 秒")


def steady(ofld):
    """网络正常时，空闲和低流量下都不应离开直连。"""
    with Lab(ofld, a=False, b=False) as lab:
        lab.wait("直连", 10)
        time.sleep(60)
        got, _ = lab.ping(count=60, interval=1)
        false_alarms = sum(lab.log(n).count("没有回应") for n in "ab")
        assert false_alarms == 0, f"网络正常，却误判中断 {false_alarms} 次"
        assert got == 60, f"ping 只收到 {got}/60"
        print("  空闲 60 秒、每秒 ping 一次持续 60 秒，均未误切换")


SCENARIOS = {f.__name__: f for f in (stable_stable, varying_stable, varying_varying, lossy, steady, failover)}


def main():
    if os.geteuid() != 0 or len(sys.argv) < 2:
        sys.exit(__doc__)
    ofld = os.path.abspath(sys.argv[1])
    failed = []
    for name in sys.argv[2:] or SCENARIOS:
        func = SCENARIOS[name]
        print(f"{name}：{func.__doc__}", flush=True)
        try:
            func(ofld)
            print("  通过", flush=True)
        except Exception as e:  # 一个场景失败不影响其他场景
            failed.append(name)
            print(f"  失败：{e}", flush=True)
    sys.exit(f"失败的场景：{failed}" if failed else 0)


if __name__ == "__main__":
    main()
