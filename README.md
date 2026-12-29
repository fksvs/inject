I N J E C T
=

Send a packet, see the answer.

Inject is a command line network tool for Linux that crafts, injects and sniffs network packets. It is made for network and security engineers who need to know how a network really behaves: whether a firewall drops or rejects a packet, whether a host answers, and what exactly is on the wire.

```console
$ inject tcp -D 192.168.1.1 -d 80 -f syn -R 1
reply    | #1 after 0.082 ms
ip       | 192.168.1.1 --> 192.168.1.50 proto:6 tos:0 ttl:64 id:0 check:b748 len:44
tcp      | 80 --> 44967 seq:4277906378 ack:2 flag:syn,ack, check:83a2
```

One command, and the port is known to be open.

## Table of Contents

1. [Why Inject](#why-inject)
2. [Key Features](#key-features)
3. [Use Cases](#use-cases)
4. [Quality](#quality)
5. [Requirements and Limits](#requirements-and-limits)
6. [Installation](#installation)
7. [License](#license)

Why Inject
---
* **One tool for the whole question** : Sending the packet, matching the reply and saving the traffic are done by the same program. There is no need to run a sniffer in a second terminal.
* **Nothing else to install** : Inject is a single program of about 50 KB that only needs the standard C library. It fits on servers and small systems where a scripting environment is not available.
* **Errors are not hidden** : Invalid input is refused instead of being sent as a different packet, and lost packets are reported when a capture is saved.
* **Ready for scripts** : The exit status shows whether a reply arrived, and captures can be piped to other programs.

Key Features
---
* **Multiple Protocol Support** : Ethernet, ARP, IP, ICMP, TCP and UDP.
* **Packet Injecting** : Set addresses, ports, TTL, type of service, TCP flags and ICMP types, and load payloads from files.
* **Reply Capturing** : Display only the replies that belong to the injected packet, with the response time. ICMP errors from routers are included.
* **Network Sniffing** : Filter by protocol, address, network, port, port range, TCP flags, MAC address and interface. The filters run inside the Linux kernel, so unwanted packets cost almost no CPU time.
* **Pcap Support** : Save captures for Wireshark and tcpdump, or watch them live in Wireshark.

Use Cases
---

Checking whether a firewall allows, rejects or drops connections to a port:
```console
inject tcp -D 192.168.1.1 -d 443 -f syn -R 1
```
---
Finding out which device has an IP address in the local network:
```console
inject arp -i wlp5s0 -D 192.168.1.1 -R 1
```
---
Finding the first router on the way to a host, by sending a packet with a TTL of `1`:
```console
inject icmp -D 8.8.8.8 -t 8 -T 1 -R 1
```
---
Watching new connections to the ports between `1` and `1024`:
```console
inject sniff -t -d 1-1024 -f syn,-ack
```
---
Saving the web traffic of a network for later analysis:
```console
inject sniff -H 192.168.1.0/24 -P 80,443 -w web.pcap
```
---

Use `-h` to list all options of a protocol or mode, for example `inject tcp -h`.

Quality
---
* The automated tests send real packets through a virtual network and check them byte by byte. They run without root and without touching your network.
* The capture filters are compared with a second, independent implementation on random combinations of options.
* Inject sent 514,000 UDP packets and 813,000 Ethernet frames per second in our measurements on a virtual network link. Results on physical hardware will differ.

Requirements and Limits
---
* Linux, and root privileges to send and sniff packets.
* IPv4 only. IPv6 is not supported.
* The sniffer displays packet headers. To see the contents of packets, save them to a pcap file and open it with Wireshark.

Use Inject only on networks that you own or have permission to test.

Installation
---
Building requires `gcc` and `make`:

```console
git clone https://github.com/fksvs/inject
cd inject
make
sudo make install
```

Running the tests (optional) requires `python3`:

```console
make test
```

License
----------
This project is free software; you can redistribute it and/or modify it under the terms of the GPLv3 license. See [LICENSE][] for details.

[LICENSE]: https://www.gnu.org/licenses/gpl-3.0.en.html
