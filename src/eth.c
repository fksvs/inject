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
#include "network.h"
#include "type.h"
#include "fileio.h"
#include "output.h"
#include "usage.h"
#include "helpers.h"

static char buffer[BUFF_SIZE];
static eth_hdr eth;
static struct sockaddr_ll device;
static int sockfd;
static size_t payload_size = 0;

static char *iface;
static int count = 1;
static int verbose = 0;
static int src_set = 0, dst_set = 0;

void build_eth(eth_hdr *eth, unsigned char *dst_mac, unsigned char *src_mac,
	       unsigned short protocol)
{
	memcpy(eth->dst, dst_mac, ETHER_ADDR_LEN);
	memcpy(eth->src, src_mac, ETHER_ADDR_LEN);
	eth->protocol = htons(protocol);
}

static int fill_payload(char *file_name)
{
	char *payload;

	payload = read_file(file_name, BUFF_SIZE - sizeof(eth_hdr), &payload_size);
	if (payload == NULL) {
		return -1;
	}
	memcpy(buffer + sizeof(eth_hdr), payload, payload_size);

	free(payload);
	return 0;
}

static void validate_eth_packet()
{
	if (!iface) {
		err_exit("network interface not specified.");
	}

	if (!src_set) {
		get_iface_mac(sockfd, iface, eth.src);
	}

	if (!dst_set) {
		memset(eth.dst, 0xff, ETHER_ADDR_LEN);
	}
}

static void usage(int status)
{
	general_usage();
	eth_usage();
	fprintf(stderr, "\n");

	exit(status);
}

static void parse_eth(int argc, char *argv[])
{
	int opt;

	if (argc < 3) {
		usage(EXIT_FAILURE);
	}

	while ((opt = getopt(argc, argv, "i:c:vhM:K:p:a:")) != -1) {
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
			parse_mac_address(optarg, eth.src);
			src_set = 1;
			break;
		case 'K':
			parse_mac_address(optarg, eth.dst);
			dst_set = 1;
			break;
		case 'p':
			eth.protocol = htons(parse_number(optarg, "protocol",
							  0, 65535));
			break;
		case 'a':
			if (fill_payload(optarg) == -1) {
				exit(EXIT_FAILURE);
			}
			break;
		case '?':
			exit(EXIT_FAILURE);
		}
	}

	check_extra_args(argc, argv, optind);
}

void inject_eth(int argc, char *argv[])
{
	memset(buffer, 0, BUFF_SIZE);
	memset(&eth, 0, sizeof(eth_hdr));
	memset(&device, 0, sizeof(struct sockaddr_ll));

	parse_eth(argc, argv);
	sockfd = init_packet_socket();
	validate_eth_packet();
	fill_device(&device, iface, eth.src);
	memcpy(buffer, &eth, sizeof(eth_hdr));

	size_t len = sizeof(eth_hdr) + payload_size;
	send_packet(sockfd, buffer, len, &device, count);

	if (verbose) {
		print_eth(&eth);
	}

	close_sock(sockfd);
	exit(EXIT_SUCCESS);
}
