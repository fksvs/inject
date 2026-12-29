#!/usr/bin/env python3
"""End-to-end tests for inject.

The tests re-execute themselves in a private user + network namespace, so they
need no root and cannot reach the real network. Inside it, `va` (10.0.0.1) and
`vb` are two ends of a virtual cable: inject sends on va, the tests read on vb.
`da` (10.9.9.1) is a decoy interface that sorts before va.

    INJECT=path/to/binary python3 tests/test_inject.py [-v] [Class.test ...]
"""
import fcntl
import os
import pty
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INJECT = os.path.abspath(os.environ.get("INJECT", os.path.join(ROOT, "inject")))

VA_MAC, VB_MAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
SRC, DST = "10.0.0.1", "10.0.0.2"


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def csum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def run(*args, prefix=()):
    return subprocess.run([*prefix, INJECT, *args], capture_output=True,
                          text=True, timeout=10, stdin=subprocess.DEVNULL)


def setup_network():
    commands = """
        link set lo up
        link add da type veth peer name db
        link add va address {va} type veth peer name vb address {vb}
        addr add 10.9.9.1/24 dev da
        addr add 10.0.0.1/24 dev va
        link set da up
        link set db up
        link set va up
        link set vb up
        neigh add 10.0.0.2 lladdr {vb} dev va nud permanent
    """.format(va=VA_MAC, vb=VB_MAC)
    for line in commands.strip().splitlines():
        subprocess.run(["ip", *line.split()], check=True)


class IPv4:
    """An IPv4 packet taken from a captured Ethernet frame."""

    def __init__(self, frame):
        pkt = frame[14:]
        self.header = pkt[:20]
        self.length, self.id = struct.unpack("!HH", pkt[2:6])
        self.tos, self.ttl, self.proto = pkt[1], pkt[8], pkt[9]
        self.check = struct.unpack("!H", pkt[10:12])[0]
        self.src, self.dst = map(socket.inet_ntoa, (pkt[12:16], pkt[16:20]))
        self.body = pkt[20:self.length]

    def l4_ok(self):
        pseudo = self.header[12:20] + struct.pack("!BBH", 0, self.proto,
                                                  len(self.body))
        return csum(pseudo + self.body) == 0


class Case(unittest.TestCase):
    def setUp(self):
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                  socket.htons(3))
        self.sock.bind(("vb", 0))
        self.addCleanup(self.sock.close)

    def frames(self, wait=0.2):
        """Frames that arrived on vb, without IPv6 background noise."""
        out = []
        while select.select([self.sock], [], [], wait)[0]:
            data, addr = self.sock.recvfrom(70000)
            if addr[2] != socket.PACKET_OUTGOING and data[12:14] != b"\x86\xdd":
                out.append(data)
        return out

    def send(self, *args):
        """Run inject, require success and exactly one frame; return it."""
        res = run(*args)
        self.assertEqual(res.returncode, 0, res.stderr)
        got = self.frames()
        self.assertEqual(len(got), 1, res.stderr)
        self.stdout = res.stdout
        return got[0]

    def rejects(self, *args, prefix=()):
        """inject must fail cleanly, explain itself, and send nothing."""
        res = run(*args, prefix=prefix)
        self.assertGreater(res.returncode, 0, "exit %d" % res.returncode)
        self.assertTrue(res.stderr.strip(), "no error message")
        self.assertEqual(self.frames(0.05), [])
        return res

    def payload(self, data):
        f = tempfile.NamedTemporaryFile()
        self.addCleanup(f.close)
        f.write(data)
        f.flush()
        return f.name


class Eth(Case):
    def test_fields(self):
        f = self.send("eth", "-i", "va", "-M", "02:aa:bb:cc:dd:ee",
                      "-K", VB_MAC, "-p", "2048", "-a", self.payload(b"hello"))
        self.assertEqual(f, mac(VB_MAC) + mac("02:aa:bb:cc:dd:ee") +
                         b"\x08\x00hello")

    def test_defaults(self):
        f = self.send("eth", "-i", "va", "-p", "4660")
        self.assertEqual(f[:14], b"\xff" * 6 + mac(VA_MAC) + b"\x12\x34")

    def test_hex_protocol(self):
        f = self.send("eth", "-i", "va", "-p", "0x1234")
        self.assertEqual(f[12:14], b"\x12\x34")

    def test_binary_payload(self):
        f = self.send("eth", "-i", "va", "-p", "4660",
                      "-a", self.payload(b"a\0b\0"))
        self.assertEqual(f[14:], b"a\0b\0")

    def test_oversized_payload(self):
        self.rejects("eth", "-i", "va", "-a", self.payload(b"x" * 70000))

    def test_missing_payload_file(self):
        self.rejects("eth", "-i", "va", "-a", "/nonexistent")

    def test_bad_mac(self):
        for bad in ("zz", "00:11:22", "00:11:22:33:44:555",
                    "00:11:22:33:44:55:66", ""):
            with self.subTest(bad):
                self.rejects("eth", "-i", "va", "-K", bad)


class Arp(Case):
    def test_reply(self):
        f = self.send("arp", "-i", "va", "-M", "02:aa:bb:cc:dd:ee", "-K",
                      VB_MAC, "-S", "10.0.0.7", "-D", DST, "-r", "2")
        self.assertEqual(f, mac(VB_MAC) + mac("02:aa:bb:cc:dd:ee") +
                         bytes.fromhex("0806 0001 0800 06 04 0002") +
                         mac("02:aa:bb:cc:dd:ee") + bytes([10, 0, 0, 7]) +
                         mac(VB_MAC) + bytes([10, 0, 0, 2]))

    def test_defaults_to_request(self):
        f = self.send("arp", "-i", "va", "-D", DST)
        self.assertEqual(f[20:22], b"\0\1")

    def test_source_is_own_interface(self):
        f = self.send("arp", "-i", "va", "-D", DST, "-r", "1")
        self.assertEqual(socket.inet_ntoa(f[28:32]), SRC)

    def test_probe_keeps_zero_source(self):
        f = self.send("arp", "-i", "va", "-S", "0.0.0.0", "-D", DST, "-r", "1")
        self.assertEqual(f[28:32], b"\0" * 4)

    def test_explicit_zero_mac(self):
        f = self.send("arp", "-i", "va", "-D", DST, "-K", "00:00:00:00:00:00")
        self.assertEqual(f[32:38], b"\0" * 6)

    def test_interface_without_address(self):
        self.rejects("arp", "-i", "db", "-D", DST)


class Ip(Case):
    def test_fields(self):
        p = IPv4(self.send("ip", "-S", "10.0.0.7", "-D", DST, "-T", "48",
                           "-o", "16", "-i", "va"))
        self.assertEqual((p.src, p.dst, p.ttl, p.tos, p.length),
                         ("10.0.0.7", DST, 48, 16, 20))
        self.assertEqual(csum(p.header), 0)

    def test_default_ttl(self):
        self.assertEqual(IPv4(self.send("ip", "-D", DST)).ttl, 248)

    def test_ttl_zero(self):
        self.assertEqual(IPv4(self.send("ip", "-D", DST, "-T", "0")).ttl, 0)

    def test_source_follows_route(self):
        for extra in ((), ("-i", "va")):
            with self.subTest(extra):
                p = IPv4(self.send("ip", "-D", DST, *extra))
                self.assertEqual(p.src, SRC)

    def test_source_for_loopback(self):
        res = run("ip", "-D", "127.0.0.1", "-v")
        self.assertIn("127.0.0.1 --> 127.0.0.1", res.stdout)

    def test_no_route(self):
        self.rejects("ip", "-D", DST, prefix=("unshare", "-n"))

    def test_broadcast(self):
        p = IPv4(self.send("ip", "-S", SRC, "-D", "255.255.255.255",
                           "-i", "va"))
        self.assertEqual(p.dst, "255.255.255.255")

    def test_verbose_matches_wire(self):
        p = IPv4(self.send("ip", "-S", SRC, "-D", DST, "-v"))
        self.assertIn("id:%d " % p.id, self.stdout)
        self.assertIn("check:%x " % p.check, self.stdout)
        self.assertIn("len:20\n", self.stdout)

    def test_count(self):
        # packets are sent in batches of 64
        for count in (5, 64, 130):
            with self.subTest(count):
                res = run("ip", "-D", DST, "-c", str(count))
                self.assertEqual(res.returncode, 0)
                self.assertEqual(len(self.frames()), count)


class Icmp(Case):
    def test_fields(self):
        p = IPv4(self.send("icmp", "-D", DST, "-t", "8", "-C", "3", "-v"))
        self.assertEqual((p.proto, p.body[0], p.body[1]), (1, 8, 3))
        self.assertEqual(csum(p.body), 0)
        check, ident = struct.unpack("!HH", p.body[2:6])
        self.assertIn("id:%d seq:0 check:%x\n" % (ident, check), self.stdout)


class Tcp(Case):
    def tcp(self, *args):
        p = IPv4(self.send("tcp", "-S", SRC, "-D", DST, "-s", "4444",
                           "-d", "80", *args))
        self.assertEqual(p.proto, 6)
        self.assertTrue(p.l4_ok(), "bad checksum")
        return p, struct.unpack("!HHIIBBHHH", p.body[:20])

    def test_fields(self):
        p, h = self.tcp("-f", "syn")
        self.assertEqual(h[:7], (4444, 80, 1, 1, 0x50, 2, 0x0FFF))
        self.assertEqual(p.length, 40)

    def test_flags(self):
        for args, want in ((["-f", "syn", "-f", "ack"], 0x12),
                           (["-f", "syn,ack"], 0x12),
                           (["-f", "fin,psh,urg"], 0x29)):
            with self.subTest(args):
                self.assertEqual(self.tcp(*args)[1][5], want)

    def test_bad_flags(self):
        for bad in ("sin", "syn,", "syn,foo", ""):
            with self.subTest(bad):
                self.rejects("tcp", "-D", DST, "-f", bad)

    def test_payloads(self):
        for data in (b"", b"odd", b"even", b"a\0b\0c", bytes(range(256)) * 5):
            with self.subTest(len(data)):
                p, _ = self.tcp("-a", self.payload(data))
                self.assertEqual(p.body[20:], data)

    def test_oversized_payload(self):
        # 65540 made the 16-bit IP length wrap around to a small valid value
        for size in (3000, 65495, 65496, 65540, 200000):
            with self.subTest(size):
                self.rejects("tcp", "-D", DST, "-a",
                             self.payload(b"x" * size))

    def test_default_source_checksum(self):
        p = IPv4(self.send("tcp", "-D", DST))
        self.assertEqual(p.src, SRC)
        self.assertTrue(p.l4_ok())

    def test_verbose_matches_wire(self):
        p, h = self.tcp("-f", "syn", "-v")
        self.assertIn("4444 --> 80 seq:1 ack:1 flag:syn, check:%x\n" % h[7],
                      self.stdout)


class Udp(Case):
    def udp(self, *args):
        p = IPv4(self.send("udp", "-S", SRC, "-D", DST, "-s", "4444",
                           "-d", "53", *args))
        self.assertEqual(p.proto, 17)
        self.assertTrue(p.l4_ok(), "bad checksum")
        return p, struct.unpack("!HHHH", p.body[:8])

    def test_payloads(self):
        for data in (b"", b"odd", b"even", b"a\0b\0c", bytes(range(256)) * 5):
            with self.subTest(len(data)):
                p, h = self.udp("-a", self.payload(data))
                self.assertEqual(h[:3], (4444, 53, 8 + len(data)))
                self.assertEqual(p.body[8:], data)

    def test_no_payload(self):
        self.assertEqual(self.udp()[1][:3], (4444, 53, 8))

    def test_payload_from_pipe(self):
        r, w = os.pipe()
        os.write(w, b"piped")
        os.close(w)
        self.addCleanup(os.close, r)
        res = subprocess.run([INJECT, "udp", "-D", DST, "-a", "/dev/stdin"],
                             stdin=r, capture_output=True, timeout=10)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(IPv4(self.frames()[0]).body[8:], b"piped")

    def test_zero_checksum_is_sent_as_ffff(self):
        pseudo = socket.inet_aton(SRC) + socket.inet_aton(DST)
        rest = pseudo + struct.pack("!BBHHHHH", 0, 17, 10, 4444, 53, 10, 0)
        data = struct.pack("!H", csum(rest))  # makes the checksum come to 0
        _, h = self.udp("-a", self.payload(data))
        self.assertEqual(h[3], 0xFFFF)

    def test_oversized_payload(self):
        for size in (65507, 65508, 65540):
            with self.subTest(size):
                self.rejects("udp", "-D", DST, "-a",
                             self.payload(b"x" * size))


class Arguments(Case):
    def test_bad_values(self):
        for args in ("ip -D nonsense", "ip -D 10.0.0.300", "ip -D 10.0.0.2x",
                     "ip -D 10.0.0.2 -S nonsense", "ip -S 10.0.0.1",
                     "ip -D 10.0.0.2 -T 256", "ip -D 10.0.0.2 -T -1",
                     "ip -D 10.0.0.2 -T abc", "ip -D 10.0.0.2 -o 256",
                     "ip -D 10.0.0.2 -c abc", "ip -D 10.0.0.2 -c 0",
                     "ip -D 10.0.0.2 -c -5", "ip -D 10.0.0.2 -c 1x",
                     "tcp -D 10.0.0.2 -d 70000", "udp -D 10.0.0.2 -s 65536",
                     "icmp -D 10.0.0.2 -t 256", "icmp -D 10.0.0.2 -C x",
                     "eth -i va -p 65536", "eth -i va -p 0xzz",
                     "arp -i va -D nonsense", "arp -i va -D 10.0.0.2 -S x",
                     "arp -i va -D 10.0.0.2 -r 65536", "arp -i va"):
            with self.subTest(args):
                self.rejects(*args.split())

    def test_unknown_options(self):
        for args in ("ip -D 10.0.0.2 -Z", "icmp -D 10.0.0.2 -Z",
                     "tcp -D 10.0.0.2 -Z", "udp -D 10.0.0.2 -Z",
                     "eth -i va -Z", "arp -i va -D 10.0.0.2 -Z",
                     "sniff -Z", "-Z", "ip -D"):
            with self.subTest(args):
                try:
                    self.rejects(*args.split())
                except subprocess.TimeoutExpired:
                    self.fail("kept running")

    def test_leftover_arguments(self):
        self.rejects("tcp", "-D", DST, "-f", "syn", "ack")

    def test_bad_interface(self):
        for name in ("nope0", "a" * 20, "a" * 60, "a" * 5000):
            for args in (("eth",), ("arp", "-S", SRC, "-D", DST),
                         ("ip", "-S", SRC, "-D", DST), ("ip", "-D", DST)):
                with self.subTest(name=name[:20], args=args):
                    self.rejects(*args, "-i", name)

    def test_interface_down(self):
        subprocess.run(["ip", "link", "set", "db", "down"], check=True)
        self.addCleanup(subprocess.run, ["ip", "link", "set", "db", "up"])
        self.rejects("eth", "-i", "db")

    def test_unknown_protocol(self):
        self.rejects("foo")
        self.rejects()

    def test_help(self):
        # unshare -U without a mapping makes us an unprivileged user
        for prefix in ((), ("unshare", "-U")):
            for args in ("-h", "eth -h", "arp -h", "ip -h", "icmp -h",
                         "tcp -h", "udp -h", "sniff -h"):
                with self.subTest(prefix=prefix, args=args):
                    res = run(*args.split(), prefix=prefix)
                    self.assertEqual(res.returncode, 0)
                    self.assertIn("options", res.stderr)

    def test_list_interfaces(self):
        res = run("-g")
        self.assertEqual(res.returncode, 0)
        self.assertIn("[va] -> [10.0.0.1]", res.stdout)

    def test_without_privileges(self):
        for args in ("ip -D 10.0.0.2", "eth -i va", "sniff"):
            with self.subTest(args):
                self.rejects(*args.split(), prefix=(
                    "setpriv", "--bounding-set", "-net_raw",
                    "--inh-caps", "-net_raw"))


ETH = mac(VA_MAC) + mac(VB_MAC)


def ipv4(proto, body, options=b"", frag=0, length=None):
    ihl = 5 + len(options) // 4
    if length is None:
        length = ihl * 4 + len(body)
    head = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, length, 0x1234, frag,
                       64, proto, 0, socket.inet_aton(DST),
                       socket.inet_aton("10.0.0.99")) + options
    return ETH + b"\x08\x00" + head + body


UDP = struct.pack("!HHHH", 1111, 2222, 8, 0xABCD)
TCP = struct.pack("!HHIIBBHHH", 3333, 4444, 0x01020304, 5, 0x50, 0x12, 100,
                  0xBEEF, 0)


class Sniff(Case):
    def sniff(self, frames, *flags, tty=True, poke=None):
        """Output of `inject sniff` while the given frames are sent."""
        def sockets():
            with open("/proc/net/packet") as f:
                return len(f.readlines())

        before = sockets()
        out, child = pty.openpty() if tty else os.pipe()
        self.addCleanup(os.close, out)
        proc = subprocess.Popen([INJECT, "sniff", *flags], stdout=child,
                                stderr=subprocess.DEVNULL)
        os.close(child)
        try:
            deadline = time.time() + 5
            while sockets() == before and time.time() < deadline:
                time.sleep(0.01)
            if poke:
                poke(proc)
            for f in frames:
                self.sock.send(f)
            time.sleep(0.2)
            self.assertIsNone(proc.poll(), "sniffer stopped by itself")
        finally:
            proc.send_signal(signal.SIGINT)
            self.assertEqual(proc.wait(5), -signal.SIGINT)
        data = b""
        while select.select([out], [], [], 0)[0]:
            try:
                chunk = os.read(out, 65536)
            except OSError:  # pty closed
                break
            if not chunk:
                break
            data += chunk
        return data.decode().replace("\r\n", "\n")

    def test_byte_order(self):
        text = self.sniff([ipv4(6, TCP)])
        self.assertIn("%s --> %s 2048\n" % (VB_MAC, VA_MAC), text)
        self.assertRegex(text, r"proto:6 tos:0 ttl:64 id:4660 .*len:40\n")
        self.assertIn("3333 --> 4444 seq:16909060 ack:5 flag:syn,ack, "
                      "check:beef\n", text)

    def test_large_sequence_number(self):
        tcp = TCP[:4] + b"\xff\xff\xff\xff" + TCP[8:]
        self.assertIn("seq:4294967295 ", self.sniff([ipv4(6, tcp)], "-t"))

    def test_icmp(self):
        icmp = struct.pack("!BBHHH", 8, 0, 0xBEEF, 7, 9)
        self.assertIn("type:8 (echo request) code:0 id:7 seq:9 check:beef\n",
                      self.sniff([ipv4(1, icmp)], "-c"))

    def test_arp(self):
        arp = (bytes.fromhex("0001 0800 06 04") + b"\0\3" + mac(VB_MAC) +
               socket.inet_aton(DST) + mac(VA_MAC) + socket.inet_aton(SRC))
        self.assertIn("10.0.0.2 --> 10.0.0.1 3\n",
                      self.sniff([ETH + b"\x08\x06" + arp], "-a"))

    def test_filter(self):
        text = self.sniff([ipv4(6, TCP), ipv4(17, UDP)], "-u")
        self.assertIn("1111 --> 2222 check:abcd\n", text)
        self.assertNotRegex(text, r"(?m)^(tcp|ip|ethernet)")

    def test_filter_combinations(self):
        names = {"-e": "ethernet", "-a": "arp", "-i": "ip", "-c": "icmp",
                 "-t": "tcp", "-u": "udp"}
        frames = [ETH + b"\x08\x06" + bytes(28), ipv4(1, bytes(8)),
                  ipv4(6, TCP), ipv4(17, UDP), ipv4(47, bytes(8))]
        for flags in ("-e", "-a", "-i", "-c", "-t", "-u", "-a -u", "-c -t",
                      "-a -i", "-a -c -t -u", "-i -u", "-e -t"):
            with self.subTest(flags):
                text = self.sniff(frames, *flags.split())
                self.assertEqual({line.split()[0] for line in
                                  text.splitlines()},
                                 {names[f] for f in flags.split()})

    def test_ip_options(self):
        text = self.sniff([ipv4(17, UDP, options=b"\1" * 8)], "-u")
        self.assertIn("1111 --> 2222", text)

    def test_later_fragment_has_no_ports(self):
        text = self.sniff([ipv4(17, UDP, frag=100)], "-u", "-i")
        self.assertRegex(text, r"(?m)^ip ")
        self.assertNotRegex(text, r"(?m)^udp")

    def test_first_fragment_has_ports(self):
        self.assertIn("1111 --> 2222",
                      self.sniff([ipv4(17, UDP, frag=0x2000)], "-u"))

    def test_truncated(self):
        cut = {"arp": ETH + b"\x08\x06" + b"\0\1\x08\0",
               "ip": ipv4(6, b"")[:24],
               "tcp": ipv4(6, TCP[:10]),
               "udp": ipv4(17, UDP[:4]),
               "icmp": ipv4(1, b"\x08\0")}
        for name, frame in cut.items():
            with self.subTest(name):
                text = self.sniff([frame])
                self.assertRegex(text, r"(?m)^%s +\| truncated$" % name)
                self.assertNotRegex(text, r"(?m)^%s +\| (?!trunc)" % name)

    def test_padding_is_not_a_header(self):
        # the IP length says there is no TCP data; the rest is padding
        text = self.sniff([ipv4(6, b"\x11" * 26, length=20)], "-t")
        self.assertNotIn("4369", text)

    def test_bad_header_length(self):
        frame = bytearray(ipv4(17, UDP))
        frame[14] = 0x42
        self.assertNotIn("-->", self.sniff([bytes(frame)], "-u"))

    def test_interface_without_ethernet(self):
        # VPN interfaces deliver IP packets with no Ethernet header
        tun = os.open("/dev/net/tun", os.O_RDWR)
        self.addCleanup(os.close, tun)
        fcntl.ioctl(tun, 0x400454CA,  # TUNSETIFF, IFF_TUN | IFF_NO_PI
                    struct.pack("16sH14x", b"tun0", 0x1001))
        subprocess.run(["ip", "link", "set", "tun0", "up"], check=True)
        text = self.sniff([], poke=lambda proc: os.write(
            tun, ipv4(17, UDP)[14:]))
        self.assertIn("10.0.0.2 --> 10.0.0.99", text)
        self.assertIn("1111 --> 2222", text)
        self.assertNotIn("45:00", text)  # IP header shown as a mac address

    def test_piped_output_survives_interrupt(self):
        self.assertIn("1111 --> 2222",
                      self.sniff([ipv4(17, UDP)], "-u", tty=False))

    def test_stop_and_continue(self):
        def poke(proc):
            proc.send_signal(signal.SIGSTOP)
            time.sleep(0.1)
            proc.send_signal(signal.SIGCONT)
            time.sleep(0.1)
        self.assertIn("1111 --> 2222",
                      self.sniff([ipv4(17, UDP)], "-u", poke=poke))


def run_all():
    """Run every test class at the same time, each in its own namespace."""
    names = [c.__name__ for c in Case.__subclasses__()]
    procs = [subprocess.Popen([sys.executable, os.path.abspath(__file__), n],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True) for n in names]
    failed = 0
    for name, proc in zip(names, procs):
        text = proc.communicate()[0]
        failed |= proc.returncode
        print("%-10s %s" % (name, text.splitlines()[-1]))
        if proc.returncode:
            print(text)
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.exit(run_all())
    if os.environ.get("INJECT_TEST_NS") != "1":
        os.environ["INJECT_TEST_NS"] = "1"
        os.execvp("unshare", ["unshare", "-Urn", sys.executable,
                              os.path.abspath(__file__), *sys.argv[1:]])
    # a background job ignores SIGINT, and inject would inherit that
    signal.signal(signal.SIGINT, signal.default_int_handler)
    setup_network()
    unittest.main()
