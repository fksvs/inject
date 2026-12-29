I N J E C T
=

Inject is a command line network tool for crafting, injecting, and sniffing a wide range of network protocols. It is designed for users who need a robust tool for detailed network protocol analysis and manipulation, whether for network troubleshooting, testing, or educational purposes.

## Table of Contents

1. [Supported Protocols and Key Features](#supported-protocols-and-key-features)
2. [Installation](#installation)
3. [Usage Examples](#usage-examples)
4. [License](#license)

Supported Protocols and Key Features
---
* **Multiple Protocol Support** : Inject handles Ethernet, ARP, IP, ICMP, TCP and UDP.
* **Network Packet Injecting** : Create and send custom network packets on specified network interfaces.
* **Payload Integration**: Load payload files into network packets.
* **Reply Capturing** : Wait for the replies to the injected packets and display them, including ICMP errors.
* **Network Sniffing** : Capture network packets with customizable filtering options to focus on specific network protocols, addresses, ports and TCP flags.
* **Pcap Support** : Save captured packets to pcap files, which can be opened with Wireshark and tcpdump.

Installation
---
- Clone the repository from [GitHub][] or [GitLab][]: 

```console
git clone https://github.com/fksvs/inject
git clone https://gitlab.com/fksvs/inject
```

- Change directory to inject:

```console
cd inject
```

- Build the project:

```console
make
```

- Install it to `/usr/local/bin` (optional):

```console
sudo make install
```

- Run the tests (optional). `python3` is required, root is not. The tests run in a separate network namespace, so nothing is sent to your network:

```console
make test
```

Usage Examples
--------------

Inject needs root privileges to send and sniff packets. Use `-h` to list the options of a protocol or mode, for example `inject tcp -h`.

Ethernet packet with the payload `payload.txt` to the MAC address `00:11:22:33:44:55` using `wlp5s0` network interface:

```console
inject eth -i wlp5s0 -K 00:11:22:33:44:55 -a payload.txt
```
---
ARP request from the MAC address `00:11:22:33:44:55` asking who has the IP address `192.168.0.1`:
```console
inject arp -i wlp5s0 -M 00:11:22:33:44:55 -S 192.168.1.50 -D 192.168.0.1 -r 1
```
---
IP packet from the IP address `192.168.1.40` to the IP address `192.168.1.1` with TTL of `48`:
```console
inject ip -S 192.168.1.40 -D 192.168.1.1 -T 48
```
---
TCP packet with the payload file `payload.txt` from the IP address `192.168.1.50` to the IP address `192.168.1.1` with the source port `4444`, the destination port `80`, and the `SYN` flag:
```console
inject tcp -S 192.168.1.50 -s 4444 -D 192.168.1.1 -d 80 -f syn -a payload.txt
```
---
UDP packet with the payload file `payload.txt` from the IP address `192.168.0.2` to the IP address `8.8.8.8` with the source port `4444` and the destination port `53`:
```console
inject udp -S 192.168.0.2 -s 4444 -D 8.8.8.8 -d 53 -a payload.txt
```
---
ICMP packet from the IP address `192.168.0.2` to the IP address `8.8.8.8` with the ICMP type `8` (echo request) and code `0`:
```console
inject icmp -S 192.168.0.2 -D 8.8.8.8 -t 8 -C 0
```
---
TCP packet with the `SYN` and `ACK` flags, sent `5` times:
```console
inject tcp -D 192.168.1.1 -d 80 -f syn,ack -c 5
```
---
TCP packet with the `SYN` flag to the port `80`, waiting `1` second for the replies:
```console
inject tcp -D 192.168.1.1 -d 80 -f syn -R 1
```
The `-R` option can be used with ARP, IP, ICMP, TCP and UDP. If there is no reply, the exit status is `1`.

---
Sniffing all supported network protocol packets:
```console
inject sniff
```
---
Sniffing only TCP and UDP packets:
```console
inject sniff -t -u
```
---
Sniffing the packets of the network `192.168.1.0/24` with the port `80` or `443` on the `wlp5s0` network interface:
```console
inject sniff -I wlp5s0 -H 192.168.1.0/24 -P 80,443
```
---
Sniffing TCP packets to the ports between `1` and `1024` with the `SYN` flag set and the `ACK` flag not set:
```console
inject sniff -t -d 1-1024 -f syn,-ack
```
---
Sniffing `10` UDP packets to the IP address `8.8.8.8` with the destination port `53`, and saving them to the file `dns.pcap`:
```console
inject sniff -u -D 8.8.8.8 -d 53 -n 10 -w dns.pcap
```
---
Sniffing all packets and displaying them live in Wireshark:
```console
inject sniff -w - | wireshark -k -i -
```
---

License
----------
This project is free software; you can redistribute it and/or modify it under the terms of the GPLv3 license. See [LICENSE][] for details.

[GitHub]: https://github.com/fksvs/inject
[GitLab]: https://gitlab.com/fksvs/inject
[LICENSE]: https://www.gnu.org/licenses/gpl-3.0.en.html
