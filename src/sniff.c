#define _GNU_SOURCE

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/filter.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <sys/socket.h>
#include "error.h"
#include "headers.h"
#include "options.h"
#include "print.h"
#include "sniff.h"
#include "socket.h"
#include "usage.h"

/* Protocols to print */
#define ETH_FLAG  1
#define ARP_FLAG  2
#define ICMP_FLAG 4
#define IP_FLAG   8
#define TCP_FLAG  16
#define UDP_FLAG  32
#define ALL       63

/* Bytes of packets the kernel keeps while we are busy printing */
#define QUEUE_SIZE (8 * 1024 * 1024)

#define OUTPUT_SIZE (64 * 1024)

/* the first fragment, or the only one, holds the transport header */
static void output_transport(uint8_t protocol, char *data, size_t len,
			     int flags)
{
	switch (protocol) {
	case IPPROTO_ICMP:
		if ((flags & ICMP_FLAG) == 0) {
			break;
		}
		if (len < sizeof(icmp_hdr)) {
			print_truncated("icmp");
		} else {
			print_icmp((icmp_hdr *)data);
		}
		break;
	case IPPROTO_TCP:
		if ((flags & TCP_FLAG) == 0) {
			break;
		}
		if (len < sizeof(tcp_hdr)) {
			print_truncated("tcp");
		} else {
			print_tcp((tcp_hdr *)data);
		}
		break;
	case IPPROTO_UDP:
		if ((flags & UDP_FLAG) == 0) {
			break;
		}
		if (len < sizeof(udp_hdr)) {
			print_truncated("udp");
		} else {
			print_udp((udp_hdr *)data);
		}
		break;
	}
}

static void output_ip(char *data, size_t len, int flags)
{
	ip_hdr *iph = (ip_hdr *)data;
	size_t header_len, total_len;

	if (len < sizeof(ip_hdr)) {
		if (flags & IP_FLAG) {
			print_truncated("ip");
		}
		return;
	}

	if (flags & IP_FLAG) {
		print_ip(iph);
	}

	header_len = (iph->ver_ihl & 0x0f) * 4;
	total_len = ntohs(iph->length);

	/* short frames are padded, do not read the padding as a header */
	if (total_len >= header_len && total_len < len) {
		len = total_len;
	}

	if (header_len < sizeof(ip_hdr) || header_len > len ||
	    (ntohs(iph->frag) & 0x1fff) != 0) {
		return;
	}

	output_transport(iph->protocol, data + header_len, len - header_len, flags);
}

static void output_packet(char *buffer, size_t len, int flags)
{
	eth_hdr *eth = (eth_hdr *)buffer;
	char *data = buffer + sizeof(eth_hdr);

	if (len < sizeof(eth_hdr)) {
		if (flags & ETH_FLAG) {
			print_truncated("ethernet");
		}
		return;
	}
	len -= sizeof(eth_hdr);

	if (flags & ETH_FLAG) {
		print_eth(eth);
	}

	if (eth->protocol == htons(ETH_P_ARP) && (flags & ARP_FLAG)) {
		if (len < sizeof(arp_hdr)) {
			print_truncated("arp");
		} else {
			print_arp((arp_hdr *)data);
		}
	} else if (eth->protocol == htons(ETH_P_IP)) {
		output_ip(data, len, flags);
	}
}

/* Let the kernel drop packets that would not be printed. Waking up for each of
 * them is slow and makes the queue overflow, which loses wanted packets. */
static void attach_filter(int sockfd, int flags)
{
	struct sock_filter code[16];
	struct sock_fprog program = { 0, code };
	const struct sock_filter accept = BPF_STMT(BPF_RET | BPF_K, MAX_PACKET);
	const struct sock_filter drop = BPF_STMT(BPF_RET | BPF_K, 0);
	const struct {
		int flag;
		uint8_t protocol;
	} transports[] = {
		{ ICMP_FLAG, IPPROTO_ICMP },
		{ TCP_FLAG, IPPROTO_TCP },
		{ UDP_FLAG, IPPROTO_UDP },
	};
	unsigned short len = 0;
	size_t ind;

	if (flags & ETH_FLAG) {
		return;
	}

	/* the SKF offsets work with and without an ethernet header */
	code[len++] = (struct sock_filter)BPF_STMT(
		BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL);
	if (flags & ARP_FLAG) {
		code[len++] = (struct sock_filter)BPF_JUMP(
			BPF_JMP | BPF_JEQ | BPF_K, ETH_P_ARP, 0, 1);
		code[len++] = accept;
	}
	code[len++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
						   ETH_P_IP, 1, 0);
	code[len++] = drop;
	if (flags & IP_FLAG) {
		code[len++] = accept;
	} else {
		code[len++] = (struct sock_filter)BPF_STMT(
			BPF_LD | BPF_B | BPF_ABS,
			SKF_NET_OFF + (int)offsetof(ip_hdr, protocol));
		for (ind = 0; ind < 3; ind += 1) {
			if (flags & transports[ind].flag) {
				code[len++] = (struct sock_filter)BPF_JUMP(
					BPF_JMP | BPF_JEQ | BPF_K,
					transports[ind].protocol, 0, 1);
				code[len++] = accept;
			}
		}
		code[len++] = drop;
	}

	program.len = len;
	if (setsockopt(sockfd, SOL_SOCKET, SO_ATTACH_FILTER, &program,
		       sizeof(program)) == -1) {
		err_exit("cannot attach filter: %s", strerror(errno));
	}
}

static void enlarge_queue(int sockfd)
{
	int size = QUEUE_SIZE;

	/* exceeding the system limit needs CAP_NET_ADMIN, do what we can */
	if (setsockopt(sockfd, SOL_SOCKET, SO_RCVBUFFORCE, &size,
		       sizeof(size)) == -1) {
		setsockopt(sockfd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	}
}

static volatile sig_atomic_t stop_signal = 0;

static void handle_signal(int number)
{
	stop_signal = number;
}

/* Wait for a packet. Signals are only let in while polling, so one that comes
 * just before cannot be missed. */
static void wait_packet(int sockfd)
{
	struct pollfd pfd = { sockfd, POLLIN, 0 };
	sigset_t blocked, old;

	sigemptyset(&blocked);
	sigaddset(&blocked, SIGINT);
	sigaddset(&blocked, SIGTERM);
	sigprocmask(SIG_BLOCK, &blocked, &old);
	if (!stop_signal) {
		ppoll(&pfd, 1, NULL, &old);
	}
	sigprocmask(SIG_SETMASK, &old, NULL);
}

static int parse_flags(int argc, char *argv[])
{
	int opt, flags = 0;

	while ((opt = getopt(argc, argv, "eaictuh")) != -1) {
		switch (opt) {
		case 'e':
			flags |= ETH_FLAG;
			break;
		case 'a':
			flags |= ARP_FLAG;
			break;
		case 'i':
			flags |= IP_FLAG;
			break;
		case 'c':
			flags |= ICMP_FLAG;
			break;
		case 't':
			flags |= TCP_FLAG;
			break;
		case 'u':
			flags |= UDP_FLAG;
			break;
		case 'h':
			sniff_usage();
			exit(EXIT_SUCCESS);
		default:
			exit(EXIT_FAILURE);
		}
	}

	check_extra_args(argc, argv);

	return flags ? flags : ALL;
}

void sniff_network(int argc, char *argv[])
{
	struct sockaddr_ll addr;
	socklen_t addrlen;
	struct sigaction action;
	int flags = parse_flags(argc, argv);
	int sockfd = open_packet_socket(ETH_P_ALL);
	ssize_t total;
	static char buffer[MAX_PACKET];

	attach_filter(sockfd, flags);
	enlarge_queue(sockfd);

	memset(&action, 0, sizeof(action));
	action.sa_handler = handle_signal;
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);

	/* write in large blocks when busy, but at once when idle */
	setvbuf(stdout, NULL, _IOFBF, OUTPUT_SIZE);

	while (!stop_signal) {
		addrlen = sizeof(addr);
		total = recvfrom(sockfd, buffer, sizeof(buffer), MSG_DONTWAIT,
				 (struct sockaddr *)&addr, &addrlen);
		if (total == -1 && errno == EAGAIN) {
			fflush(stdout);
			wait_packet(sockfd);
			continue;
		} else if (total == -1 && errno == EINTR) {
			continue;
		} else if (total == -1) {
			err_exit("cannot receive: %s", strerror(errno));
		}

		switch (addr.sll_hatype) {
		case ARPHRD_ETHER:
		case ARPHRD_LOOPBACK:
			output_packet(buffer, total, flags);
			break;
		case ARPHRD_NONE:
			/* VPN interfaces have no link layer header */
			if (addr.sll_protocol == htons(ETH_P_IP)) {
				output_ip(buffer, total, flags);
			}
			break;
		}
	}

	/* end the way the signal would have ended us */
	fflush(stdout);
	signal(stop_signal, SIG_DFL);
	raise(stop_signal);
}
