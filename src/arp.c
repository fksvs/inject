#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include "eth.h"
#include "arp.h"
#include "network.h"
#include "type.h"
#include "helpers.h"
#include "output.h"
#include "usage.h"

static char buffer[BUFF_SIZE];
static eth_hdr eth;
static arp_hdr arp;
static struct sockaddr_ll device;
static int sockfd;

static char *iface;
static int count = 1;
static int verbose = 0;
static int src_set = 0, dst_set = 0;

static void validate_arp_packet()
{
	char zero[BUFF_SIZE];
	memset(zero, 0, BUFF_SIZE);

	if (!iface) {
		err_exit("network interface not specified.");
	}

	if (!src_set) {
		struct in_addr addr = { get_address() };
		inet_pton(AF_INET, (const char *)inet_ntoa(addr), arp.src_ip);
	}

	if (!dst_set) {
		err_exit("destination ip address not specified.");
	}

	if (!memcmp(&arp.src_mac, zero, ETHER_ADDR_LEN)) {
		struct ifreq ifr;
		memset(&ifr, 0, sizeof(struct ifreq));

		memcpy(ifr.ifr_name, iface, strlen(iface));
		if (ioctl(sockfd, SIOCGIFHWADDR, &ifr) == -1) {
			err_msg("arp.c", "validate_arp_packet", __LINE__, errno);
		}

		memcpy(&arp.src_mac, ifr.ifr_hwaddr.sa_data, ETHER_ADDR_LEN);
	}

	if (!memcmp(&arp.dst_mac, zero, ETHER_ADDR_LEN)) {
		memset(&arp.dst_mac, 0xff, ETHER_ADDR_LEN);
	}
}

static void usage(int status)
{
	general_usage();
	arp_usage();
	fprintf(stderr, "\n");

	exit(status);
}

static void parse_arp(int argc, char *argv[])
{
	int opt;
	struct in_addr addr;

	if (argc < 3) {
		usage(EXIT_FAILURE);
	}

	arp.htype = htons(1);
	arp.ptype = htons(ETH_P_IP);
	arp.hlen = ETHER_ADDR_LEN;
	arp.plen = 4;

	while ((opt = getopt(argc, argv, "i:c:vhM:K:S:D:r:")) != -1) {
		switch (opt) {
		case 'i':
			iface = optarg;
			break;
		case 'c':
			count = parse_number(optarg, "count", 1, INT_MAX);
			break;
		case 'v':
			verbose = 1;
			break;
		case 'h':
			usage(EXIT_SUCCESS);
			break;
		case 'M':
			parse_mac_address(optarg, arp.src_mac);
			break;
		case 'K':
			parse_mac_address(optarg, arp.dst_mac);
			break;
		case 'S':
			addr = parse_ip_address(optarg);
			memcpy(arp.src_ip, &addr, 4);
			src_set = 1;
			break;
		case 'D':
			addr = parse_ip_address(optarg);
			memcpy(arp.dst_ip, &addr, 4);
			dst_set = 1;
			break;
		case 'r':
			arp.oper = htons(parse_number(optarg, "operation", 0,
						      65535));
			break;
		case '?':
			exit(EXIT_FAILURE);
		}
	}

	check_extra_args(argc, argv, optind);
}

void inject_arp(int argc, char *argv[])
{
	memset(buffer, 0, BUFF_SIZE);
	memset(&eth, 0, sizeof(eth_hdr));
	memset(&arp, 0, sizeof(arp_hdr));
	memset(&device, 0, sizeof(struct sockaddr_ll));

	parse_arp(argc, argv);
	sockfd = init_packet_socket();
	validate_arp_packet();
	build_eth(&eth, arp.dst_mac, arp.src_mac, ETH_P_ARP);
	fill_device(&device, iface, arp.src_mac);

	memcpy(buffer, &eth, sizeof(eth_hdr));
	memcpy(buffer + sizeof(eth_hdr), &arp, sizeof(arp_hdr));

	int len = sizeof(eth_hdr) + sizeof(arp_hdr);
	send_packet(sockfd, buffer, len, &device, count);

	if (verbose) {
		print_eth(&eth);
		print_arp(&arp);
	}

	close_sock(sockfd);
	exit(EXIT_SUCCESS);
}
