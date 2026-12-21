"""Интеграционный тест SOCKS5, OpenVPN и маршрутизации.

Требуются Python 3, Docker Compose >= 2.24.4, Linux с TUN и поддержкой
NET_ADMIN в контейнерах. Для Gluetun также нужен CONFIG_IP_MULTIPLE_TABLES.
Проверять на Linux-хосте демона Docker, а не в контейнере тестов:

    ls -l /dev/net/tun
    grep -w tun /proc/misc
    ip rule show

Если tun отсутствует в /proc/misc, сначала загрузите модуль ядра:

    sudo modprobe tun

Если /proc/misc содержит "200 tun", но нет файла /dev/net/tun:

    sudo mkdir -p /dev/net
    sudo mknod /dev/net/tun c 10 200

Если ядро не поддерживает TUN, создание файла не поможет. Нужен хост
с CONFIG_TUN=y или модулем tun. При ошибке ip rule "address family not
supported by protocol" используйте ./e2e/run.sh --openvpn для отдельного
теста без Gluetun. Он всё равно требует работоспособного TUN.
"""
import os
import stat
import sys
import ipaddress
import json
import socket
import time
import urllib.request


def preflight():
    if not sys.platform.startswith("linux") or os.getenv("DOCKER_HOST", "").startswith(("tcp:", "ssh:")):
        print("Проверьте TUN на хосте Docker.", __doc__)
        return
    try:
        device = os.stat("/dev/net/tun")
    except FileNotFoundError:
        sys.exit("Нет /dev/net/tun. " + __doc__)
    if not stat.S_ISCHR(device.st_mode) or device.st_rdev != os.makedev(10, 200):
        sys.exit("Неверное устройство /dev/net/tun. " + __doc__)


if "--preflight" in sys.argv:
    preflight()
    sys.exit(0)


def api(**change):
    req = urllib.request.Request("http://router:8080/api", headers={"X-Router": "edit"})
    if change:
        req.data = json.dumps(change).encode()
    with urllib.request.urlopen(req, timeout=4) as res:
        return None if change else json.load(res)


def address(name):
    try:
        ip = ipaddress.ip_address(name)
        return bytes([1 if ip.version == 4 else 4]) + ip.packed
    except ValueError:
        return bytes([3, len(name)]) + name.encode()


def probe(name, udp=False, user=False):
    with socket.create_connection(("router", 1080), timeout=5) as control:
        def read(n):
            data = control.recv(n, socket.MSG_WAITALL)
            if len(data) != n:
                raise ConnectionError("short reply")
            return data

        method = 2 if user else 0
        control.sendall(bytes([5, 1, method]))
        assert read(2) == bytes([5, method])
        if user:
            control.sendall(b"\x01\x05alice\x06secret")
            assert read(2) == b"\x01\x00"
        dest = address(name) + (9000).to_bytes(2, "big")
        control.sendall(b"\x05\x03\x00\x01" + bytes(6) if udp else b"\x05\x01\x00" + dest)
        reply = read(10)
        if reply[1]:
            raise ConnectionError(f"SOCKS error {reply[1]}")
        if not udp:
            return control.recv(128).decode()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(4)
            relay = socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:], "big")
            sock.sendto(bytes(3) + dest + b"ping", relay)
            data = sock.recv(256)
            assert data[:4] == bytes([0, 0, 0, 1]), data
            return data[10:].decode()


for _ in range(45):
    try:
        if probe("10.77.0.1").startswith("10.77.0."):
            break
    except OSError:
        pass
    time.sleep(1)
else:
    raise RuntimeError("VPN did not come up")

for udp in [False, True]:
    for host in ["10.77.0.1", "tunnel.test"]:
        result = probe(host, udp)
        print("tunnel", host, udp, result)
        assert result.startswith("10.77.0.")
api(User="_", Side="bypass", Action="add", Rules=["172.29.248.*", "direct.test"])
for udp in [False, True]:
    for host in ["172.29.248.10", "direct.test"]:
        result = probe(host, udp)
        print("direct", host, udp, result)
        assert result == "172.29.248.20"
# Gluetun itself can reach its local subnet. Its source must differ from the router.
assert probe("172.29.248.10", user=True) != "172.29.248.20"
api(User="_", Side="bypass", Action="move", Rules=["direct.test"])
assert "direct.test" in api()["vpn"]
assert probe("direct.test") != "172.29.248.20"
print("E2E passed")
