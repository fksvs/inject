#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <net/ethernet.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include "network.h"
#include "type.h"
#include "sniff.h"
#include "output.h"
#include "usage.h"
#include "helpers.h"

static int flag = 0;

/* the first fragment, or the only one, holds the transport header */
static void output_transport(unsigned char protocol, char *data, size_t len,
			     int fl)
{
	switch (protocol) {
	case IPPROTO_ICMP:
		if ((fl & ICMP_FLAG) == 0) {
			break;
		}
		if (len < sizeof(icmp_hdr)) {
			print_truncated("icmp");
		} else {
			print_icmp((icmp_hdr *)data);
		}
		break;
	case IPPROTO_TCP:
		if ((fl & TCP_FLAG) == 0) {
			break;
		}
		if (len < sizeof(tcp_hdr)) {
			print_truncated("tcp");
		} else {
			print_tcp((tcp_hdr *)data);
		}
		break;
	case IPPROTO_UDP:
		if ((fl & UDP_FLAG) == 0) {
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

static void output_ip(char *data, size_t len, int fl)
{
	ip_hdr *iph = (ip_hdr *)data;
	size_t header_len, total_len;

	if (len < sizeof(ip_hdr)) {
		if (fl & IP_FLAG) {
			print_truncated("ip");
		}
		return;
	}

	if (fl & IP_FLAG) {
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

	output_transport(iph->protocol, data + header_len, len - header_len, fl);
}

static void output_packet(char *buffer, size_t len, int fl)
{
	eth_hdr *eth = (eth_hdr *)buffer;
	char *data = buffer + sizeof(eth_hdr);

	if (len < sizeof(eth_hdr)) {
		if (fl & ETH_FLAG) {
			print_truncated("ethernet");
		}
		return;
	}
	len -= sizeof(eth_hdr);

	if (fl & ETH_FLAG) {
		print_eth(eth);
	}

	if (eth->protocol == htons(ETH_P_ARP) && (fl & ARP_FLAG)) {
		if (len < sizeof(arp_hdr)) {
			print_truncated("arp");
		} else {
			print_arp((arp_hdr *)data);
		}
	} else if (eth->protocol == htons(ETH_P_IP)) {
		output_ip(data, len, fl);
	}
}

static void usage(int status)
{
	fprintf(stderr, "\n general options :\n\n\t-h : this help message\n");
	sniff_usage();
	fprintf(stderr, "\n");

	exit(status);
}

static void parser(int argc, char *argv[])
{
	int opt;

	while ((opt = getopt(argc, argv, "eaictuh")) != -1) {
		switch (opt) {
		case 'e':
			flag |= ETH_FLAG;
			break;
		case 'a':
			flag |= ARP_FLAG;
			break;
		case 'i':
			flag |= IP_FLAG;
			break;
		case 'c':
			flag |= ICMP_FLAG;
			break;
		case 't':
			flag |= TCP_FLAG;
			break;
		case 'u':
			flag |= UDP_FLAG;
			break;
		case 'h':
			usage(EXIT_SUCCESS);
			break;
		case '?':
			exit(EXIT_FAILURE);
		}
	}

	check_extra_args(argc, argv, optind);

	if (flag == 0) {
		flag |= ALL;
	}
}

void sniff_network(int argc, char *argv[])
{
	struct sockaddr_ll addr;
	socklen_t addrlen;
	int sockfd, total;
	char buffer[BUFF_SIZE];

	parser(argc, argv);
	sockfd = init_packet_socket();

	/* do not lose lines in a pipe when interrupted */
	setvbuf(stdout, NULL, _IOLBF, 0);

	while (1) {
		addrlen = sizeof(addr);
		total = recvfrom(sockfd, buffer, BUFF_SIZE, 0,
				 (struct sockaddr *)&addr, &addrlen);
		if (total < 0) {
			err_exit("cannot receive: %s", strerror(errno));
		}

		switch (addr.sll_hatype) {
		case ARPHRD_ETHER:
		case ARPHRD_LOOPBACK:
			output_packet(buffer, total, flag);
			break;
		case ARPHRD_NONE:
			/* VPN interfaces have no link layer header */
			if (addr.sll_protocol == htons(ETH_P_IP)) {
				output_ip(buffer, total, flag);
			}
			break;
		}
	}
}
