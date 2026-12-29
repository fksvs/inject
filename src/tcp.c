#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "network.h"
#include "fileio.h"
#include "output.h"
#include "type.h"
#include "ip.h"
#include "tcp.h"
#include "usage.h"
#include "helpers.h"

static struct in_addr src_addr, dst_addr;
static int dst_set = 0;
static unsigned char ttl, service = 0, tcp_flag;
static unsigned short src_port, dst_port;
static int count = 1, verbose = 0;
static char *file_name = NULL, *iface = NULL;

static unsigned short tcp_check(ip_hdr *iph, tcp_hdr *tcph, char *payload,
				size_t payload_size)
{
	psd_hdr psh;
	char *psd;
	size_t psd_size;
	unsigned short check;

	memcpy(psh.src, iph->src, 4);
	memcpy(psh.dst, iph->dst, 4);

	psh.placeholder = 0;
	psh.protocol = IPPROTO_TCP;
	psh.length = htons(sizeof(tcp_hdr) + payload_size);

	psd_size = sizeof(psd_hdr) + sizeof(tcp_hdr) + payload_size;

	psd = malloc(psd_size);
	memset(psd, 0, psd_size);

	memcpy(psd, (char *)&psh, sizeof(psd_hdr));
	memcpy(psd + sizeof(psd_hdr), tcph, sizeof(tcp_hdr));
	memcpy(psd + sizeof(psd_hdr) + sizeof(tcp_hdr), payload, payload_size);

	check = checksum((unsigned short *)psd, psd_size);
	free(psd);

	return check;
}

void build_tcp(char *buffer, char *payload, size_t payload_size,
	       unsigned short src, unsigned short dst, unsigned char flag,
	       unsigned int seq, unsigned int ack)
{
	ip_hdr *iph = (ip_hdr *)buffer;
	tcp_hdr *tcph = (tcp_hdr *)(buffer + sizeof(ip_hdr));
	char *ptr = (buffer + sizeof(ip_hdr) + sizeof(tcp_hdr));
	size_t max_payload = BUFF_SIZE - sizeof(ip_hdr) - sizeof(tcp_hdr);

	if (payload != NULL && payload_size > 0) {
		if (payload_size > max_payload) {
			payload_size = max_payload;
		}
		memcpy(ptr, payload, payload_size);
	}
	tcph->src = (src) ? htons(src) : htons(rand_port());
	tcph->dst = (dst) ? htons(dst) : htons(rand_port());
	tcph->seq = seq;
	tcph->ack = ack;
	tcph->len_res = 0x50;
	tcph->flag = flag;
	tcph->win = 0x0fff;
	tcph->check = 0;
	tcph->urgp = 0x0;
	tcph->check = tcp_check(iph, tcph, payload, payload_size);
}

static void validate_tcp()
{
	if (!dst_set) {
		err_exit("destination address not specified.");
	}
}

static void usage(int status)
{
	general_usage();
	ip_usage();
	tcp_usage();
	fprintf(stderr, "\n");

	exit(status);
}

/* comma separated flag names, such as "syn,ack" */
static unsigned char parse_flags(const char *text)
{
	static const char *names[] = { "fin", "syn", "rst", "psh", "ack", "urg" };
	const char *ptr = text;
	unsigned char flags = 0;
	size_t len, ind;

	while (1) {
		len = strcspn(ptr, ",");
		for (ind = 0; ind < 6; ind += 1) {
			if (len == 3 && !strncmp(ptr, names[ind], len)) {
				flags |= 1 << ind;
				break;
			}
		}
		if (ind == 6) {
			err_exit("invalid tcp flag: '%s'", text);
		}
		if (ptr[len] == '\0') {
			return flags;
		}
		ptr += len + 1;
	}
}

static void parser(int argc, char *argv[])
{
	int opt;

	if (argc < 3) {
		usage(EXIT_FAILURE);
	}

	while ((opt = getopt(argc, argv, "i:c:vhS:D:T:o:s:d:f:a:")) != -1) {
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
		case 's':
			src_port = parse_number(optarg, "source port", 0, 65535);
			break;
		case 'd':
			dst_port = parse_number(optarg, "destination port", 0,
						65535);
			break;
		case 'f':
			tcp_flag |= parse_flags(optarg);
			break;
		case 'a':
			file_name = optarg;
			break;
		case '?':
			exit(EXIT_FAILURE);
		}
	}

	check_extra_args(argc, argv, optind);
}

void inject_tcp(int argc, char *argv[])
{
	char buffer[BUFF_SIZE], *payload = NULL;
	struct sockaddr_in sock_dst;
	int sockfd;
	size_t payload_size = 0;

	parser(argc, argv);

	srand(time(NULL));
	memset(buffer, 0, BUFF_SIZE);
	memset(&sock_dst, 0, sizeof(struct sockaddr_in));

	validate_tcp();
	sockfd = init_socket();

	if (iface) {
		bind_iface(sockfd, iface);
	}

	sock_dst.sin_family = AF_INET;
	sock_dst.sin_addr = dst_addr;

	if (file_name) {
		if ((payload = read_file(file_name)) == NULL) {
			exit(EXIT_FAILURE);
		}
		payload_size = strlen(payload);
	}

	build_ip(buffer, payload_size, src_addr, dst_addr, ttl, service,
		 IPPROTO_TCP);
	build_tcp(buffer, payload, payload_size, src_port, dst_port, tcp_flag,
		  1, 1);

	ip_hdr *iph = (ip_hdr *)buffer;
	send_raw(sockfd, buffer, iph->length, &sock_dst, count);

	if (verbose) {
		ip_hdr *iph = (ip_hdr *)buffer;
		tcp_hdr *tcph = (tcp_hdr *)(buffer + sizeof(ip_hdr));
		print_ip(iph);
		print_tcp(tcph);
	}

	if (file_name) {
		free(payload);
	}

	close_sock(sockfd);
	exit(EXIT_SUCCESS);
}
