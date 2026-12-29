#define _GNU_SOURCE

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
#include "capture.h"
#include "decode.h"
#include "headers.h"
#include "options.h"
#include "pcap.h"
#include "sniff.h"
#include "usage.h"

#define OUTPUT_SIZE (64 * 1024)

/* Room in front of a packet to insert an ethernet header or a VLAN tag. After
 * an ethernet header the IP header is aligned. */
#define HEADROOM 18
#define VLAN_TAG_LEN 4

/* Let the kernel drop packets that would not be printed. Waking up for each of
 * them is slow and makes the queue overflow, which loses wanted packets. */
static int open_sniffer(int flags)
{
	struct sock_filter code[16];
	struct sock_fprog program = { 0, code };
	const struct sock_filter accept = BPF_STMT(BPF_RET | BPF_K, UINT32_MAX);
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
		return open_capture(SOCK_RAW, ETH_P_ALL, NULL);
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
	return open_capture(SOCK_RAW, ETH_P_ALL, &program);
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

static int parse_flags(int argc, char *argv[], const char **file_name)
{
	int opt, flags = 0;

	while ((opt = getopt(argc, argv, "eaictuhw:")) != -1) {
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
		case 'w':
			*file_name = optarg;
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
	const char *file_name = NULL;
	int flags = parse_flags(argc, argv, &file_name);
	int sockfd = open_sniffer(flags);
	int print = !file_name || strcmp(file_name, "-");
	unsigned long saved = 0;
	struct capture_info info;
	struct sigaction action;
	FILE *file = NULL;

	/* write in large blocks when busy, but at once when idle */
	setvbuf(stdout, NULL, _IOFBF, OUTPUT_SIZE);

	/* only now, so that a failure above does not empty an existing file */
	if (file_name) {
		file = pcap_open(file_name, sizeof(buffer));
	}

	memset(&action, 0, sizeof(action));
	action.sa_handler = handle_signal;
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);

	while (!stop_signal) {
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
			saved += 1;
		}
	}

	fflush(stdout);
	if (file) {
		pcap_flush(file);
		print_summary(sockfd, saved);
	}

	/* end the way the signal would have ended us */
	signal(stop_signal, SIG_DFL);
	raise(stop_signal);
}
