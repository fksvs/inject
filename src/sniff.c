#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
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
	int flags = parse_flags(argc, argv);
	int sockfd = open_packet_socket(ETH_P_ALL);
	ssize_t total;
	static char buffer[MAX_PACKET];

	/* do not lose lines in a pipe when interrupted */
	setvbuf(stdout, NULL, _IOLBF, 0);

	while (1) {
		addrlen = sizeof(addr);
		total = recvfrom(sockfd, buffer, sizeof(buffer), 0,
				 (struct sockaddr *)&addr, &addrlen);
		if (total == -1) {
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
}
