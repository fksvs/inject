#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "network.h"
#include "output.h"
#include "type.h"
#include "ip.h"
#include "icmp.h"
#include "usage.h"
#include "helpers.h"

static struct in_addr src_addr, dst_addr;
static int dst_set = 0;
static unsigned char ttl = DEFAULT_TTL, service = 0, icmp_type, icmp_code;
static int count = 1, verbose = 0;
static char *iface = NULL;

void build_icmp(char *buffer, unsigned char type, unsigned char code,
		unsigned short seq)
{
	icmp_hdr *icmph = (icmp_hdr *)(buffer + sizeof(ip_hdr));

	icmph->type = type;
	icmph->code = code;
	icmph->seq = htons(seq);
	icmph->id = htons(getpid());
	icmph->check = 0;
	icmph->check = checksum((unsigned short *)icmph, sizeof(icmp_hdr));
}

static void validate_icmp()
{
	if (!dst_set) {
		err_exit("destination address not specified.");
	}
}

static void usage(int status)
{
	general_usage();
	ip_usage();
	icmp_usage();
	fprintf(stderr, "\n");

	exit(status);
}

static void parser(int argc, char *argv[])
{
	int opt;

	if (argc < 3) {
		usage(EXIT_FAILURE);
	}

	while ((opt = getopt(argc, argv, "i:c:vhS:D:T:o:t:C:")) != -1) {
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
		case 'S':
			src_addr = parse_ip_address(optarg);
			break;
		case 'D':
			dst_addr = parse_ip_address(optarg);
			dst_set = 1;
			break;
		case 'T':
			ttl = parse_number(optarg, "ttl", 0, 255);
			break;
		case 'o':
			service = parse_number(optarg, "type of service", 0, 255);
			break;
		case 't':
			icmp_type = parse_number(optarg, "icmp type", 0, 255);
			break;
		case 'C':
			icmp_code = parse_number(optarg, "icmp code", 0, 255);
			break;
		case '?':
			exit(EXIT_FAILURE);
		}
	}

	check_extra_args(argc, argv, optind);
}

void inject_icmp(int argc, char *argv[])
{
	char buffer[BUFF_SIZE];
	struct sockaddr_in sock_dst;
	int sockfd;

	parser(argc, argv);

	memset(buffer, 0, BUFF_SIZE);
	memset(&sock_dst, 0, sizeof(struct sockaddr_in));

	validate_icmp();
	sockfd = init_socket();

	if (iface) {
		bind_iface(sockfd, iface);
	}

	sock_dst.sin_family = AF_INET;
	sock_dst.sin_addr = dst_addr;

	if (src_addr.s_addr == 0) {
		src_addr = get_source_address(iface, dst_addr);
	}

	build_ip(buffer, 0, src_addr, dst_addr, ttl, service, IPPROTO_ICMP);
	build_icmp(buffer, icmp_type, icmp_code, 0);

	ip_hdr *iph = (ip_hdr *)buffer;
	send_raw(sockfd, buffer, ntohs(iph->length), &sock_dst, count);

	if (verbose) {
		ip_hdr *iph = (ip_hdr *)buffer;
		icmp_hdr *icmph = (icmp_hdr *)(buffer + sizeof(ip_hdr));
		print_ip(iph);
		print_icmp(icmph);
	}

	close_sock(sockfd);
	exit(EXIT_SUCCESS);
}
