#define _GNU_SOURCE

#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <sys/socket.h>
#include "capture.h"
#include "decode.h"
#include "filter.h"
#include "headers.h"
#include "options.h"
#include "parse.h"
#include "pcap.h"
#include "sniff.h"
#include "usage.h"

#define OUTPUT_SIZE (64 * 1024)

/* Room in front of a packet to insert an ethernet header or a VLAN tag. After
 * an ethernet header the IP header is aligned. */
#define HEADROOM 18
#define VLAN_TAG_LEN 4

struct sniff_options {
	struct filter filter;
	const char *iface;
	const char *file_name;
	unsigned long count; /* stop after this many packets, 0 is never */
};

/* The kernel drops what we do not want. Waking up for each of those packets
 * is slow and makes the queue overflow, which loses wanted ones. */
static int open_sniffer(const struct sniff_options *opts)
{
	static struct sock_filter code[MAX_FILTER_CODE];
	struct sock_fprog program = compile_filter(&opts->filter, code);

	return open_capture(opts->iface, SOCK_RAW, ETH_P_ALL, &program);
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

static void parse_sniff_options(int argc, char *argv[],
				struct sniff_options *opts)
{
	struct filter *filter = &opts->filter;
	int opt;

	memset(opts, 0, sizeof(*opts));

	while ((opt = getopt(argc, argv,
			     "eaictuhw:I:n:H:S:D:P:s:d:f:M:K:")) != -1) {
		switch (opt) {
		case 'e':
			filter->protocols |= ETH_FLAG;
			break;
		case 'a':
			filter->protocols |= ARP_FLAG;
			break;
		case 'i':
			filter->protocols |= IP_FLAG;
			break;
		case 'c':
			filter->protocols |= ICMP_FLAG;
			break;
		case 't':
			filter->protocols |= TCP_FLAG;
			break;
		case 'u':
			filter->protocols |= UDP_FLAG;
			break;
		case 'w':
			opts->file_name = optarg;
			break;
		case 'I':
			opts->iface = optarg;
			break;
		case 'n':
			opts->count = parse_number(optarg, "packet count", 1,
						   ULONG_MAX - 1);
			break;
		case 'H':
			add_addresses(&filter->any_ip, optarg);
			break;
		case 'S':
			add_addresses(&filter->src_ip, optarg);
			break;
		case 'D':
			add_addresses(&filter->dst_ip, optarg);
			break;
		case 'P':
			add_ports(&filter->any_port, optarg);
			break;
		case 's':
			add_ports(&filter->src_port, optarg);
			break;
		case 'd':
			add_ports(&filter->dst_port, optarg);
			break;
		case 'f':
			parse_tcp_flags(optarg, &filter->flags_set,
					&filter->flags_clear);
			break;
		case 'M':
			parse_mac_address(optarg, filter->src_mac);
			filter->src_mac_set = 1;
			break;
		case 'K':
			parse_mac_address(optarg, filter->dst_mac);
			filter->dst_mac_set = 1;
			break;
		case 'h':
			sniff_usage();
			exit(EXIT_SUCCESS);
		default:
			exit(EXIT_FAILURE);
		}
	}

	check_extra_args(argc, argv);

	if (filter->protocols == 0) {
		filter->protocols = ALL;
	}
}

/* A pcap file holds one kind of frame, so make the packet an ethernet frame
 * again. There are HEADROOM free bytes in front of it. */
static void save_packet(FILE *file, char *packet,
			const struct capture_info *info)
{
	size_t added = 0;

	if (info->addr.sll_hatype == ARPHRD_NONE) {
		eth_hdr eth;

		memset(&eth, 0, sizeof(eth));
		eth.protocol = info->addr.sll_protocol;
		added = sizeof(eth);
		memcpy(packet - added, &eth, sizeof(eth));
	} else if (info->has_vlan && info->len >= sizeof(eth_hdr)) {
		uint16_t tag[2] = { htons(info->vlan_protocol),
				    htons(info->vlan_tag) };

		/* the tag comes after both mac addresses */
		added = VLAN_TAG_LEN;
		memmove(packet - added, packet, 12);
		memcpy(packet - added + 12, tag, sizeof(tag));
	}

	pcap_write(file, &info->time, packet - added, info->len + added,
		   info->full_len + added);
}

static void print_summary(int sockfd, unsigned long saved)
{
	struct tpacket_stats stats;
	socklen_t len = sizeof(stats);

	fprintf(stderr, "%lu packets saved", saved);
	if (getsockopt(sockfd, SOL_PACKET, PACKET_STATISTICS, &stats, &len) ==
		    0 && stats.tp_drops > 0) {
		fprintf(stderr, ", %u lost because they came too fast",
			stats.tp_drops);
	}
	fprintf(stderr, "\n");
}

void sniff_network(int argc, char *argv[])
{
	static char buffer[HEADROOM + sizeof(eth_hdr) + MAX_PACKET]
		__attribute__((aligned(4)));
	char *packet = buffer + HEADROOM;
	struct sniff_options opts;
	unsigned long count = 0;
	int sockfd, print, flags;
	struct capture_info info;
	struct sigaction action;
	FILE *file = NULL;

	parse_sniff_options(argc, argv, &opts);
	flags = opts.filter.protocols;
	print = !opts.file_name || strcmp(opts.file_name, "-");
	sockfd = open_sniffer(&opts);

	/* write in large blocks when busy, but at once when idle */
	setvbuf(stdout, NULL, _IOFBF, OUTPUT_SIZE);

	/* only now, so that a failure above does not empty an existing file */
	if (opts.file_name) {
		file = pcap_open(opts.file_name, sizeof(buffer));
	}

	memset(&action, 0, sizeof(action));
	action.sa_handler = handle_signal;
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);

	while (!stop_signal && (opts.count == 0 || count < opts.count)) {
		if (!receive_packet(sockfd, packet, sizeof(buffer) - HEADROOM,
				    &info)) {
			fflush(stdout);
			if (file) {
				pcap_flush(file);
			}
			wait_packet(sockfd);
			continue;
		}

		switch (info.addr.sll_hatype) {
		case ARPHRD_LOOPBACK:
			/* what is sent here is also received here */
			if (info.addr.sll_pkttype == PACKET_OUTGOING) {
				continue;
			}
			break;
		case ARPHRD_ETHER:
		case ARPHRD_NONE:
			break;
		default:
			/* unknown link layer header */
			continue;
		}

		if (print && info.addr.sll_hatype != ARPHRD_NONE) {
			decode_frame(packet, info.len, flags);
		} else if (print && info.addr.sll_protocol == htons(ETH_P_IP)) {
			/* VPN interfaces have no link layer header */
			decode_ip(packet, info.len, flags);
		}

		if (file) {
			save_packet(file, packet, &info);
		}
		count += 1;
	}

	fflush(stdout);
	if (file) {
		pcap_flush(file);
		print_summary(sockfd, count);
	}

	close(sockfd);

	if (stop_signal) {
		/* end the way the signal would have ended us */
		signal(stop_signal, SIG_DFL);
		raise(stop_signal);
	}
}
