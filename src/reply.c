#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <sys/socket.h>
#include "capture.h"
#include "decode.h"
#include "headers.h"
#include "interface.h"
#include "reply.h"

int open_replies(int protocol, const void *sent)
{
	const ip_hdr *iph = sent;
	uint32_t address;

	if (protocol != ETH_P_IP) {
		return open_capture(NULL, SOCK_DGRAM, protocol, NULL);
	}

	/* only what is addressed to the source of our packet */
	memcpy(&address, iph->src, sizeof(address));
	struct sock_filter code[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 SKF_NET_OFF + (int)offsetof(ip_hdr, dst)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ntohl(address), 0, 1),
		BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	struct sock_fprog filter = { sizeof(code) / sizeof(*code), code };

	return open_capture(NULL, SOCK_DGRAM, protocol, &filter);
}

static int is_arp_reply(const arp_hdr *sent, const arp_hdr *arph, size_t len)
{
	return len >= sizeof(*arph) && arph->oper == htons(2) &&
	       !memcmp(arph->src_ip, sent->dst_ip, sizeof(arph->src_ip)) &&
	       !memcmp(arph->dst_ip, sent->src_ip, sizeof(arph->dst_ip));
}

/* An ICMP error contains the IP header and 8 more bytes of our packet */
static int is_error_about(const ip_hdr *sent, const icmp_hdr *icmph, size_t len)
{
	const ip_hdr *inner = (const ip_hdr *)(icmph + 1);
	const char *inner_data, *sent_data = (const char *)(sent + 1);

	if (icmph->type != 3 && icmph->type != 4 && icmph->type != 5 &&
	    icmph->type != 11 && icmph->type != 12) {
		return 0;
	}

	len -= sizeof(*icmph);
	inner_data = find_transport(inner, &len);
	if (!inner_data || inner->protocol != sent->protocol ||
	    memcmp(inner->src, sent->src, sizeof(inner->src)) ||
	    memcmp(inner->dst, sent->dst, sizeof(inner->dst))) {
		return 0;
	}

	switch (sent->protocol) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		/* both ports */
		return len >= 4 && !memcmp(inner_data, sent_data, 4);
	case IPPROTO_ICMP:
		/* id and sequence number */
		return len >= 8 && !memcmp(inner_data + 4, sent_data + 4, 4);
	default:
		return inner->ident == sent->ident;
	}
}

static int is_icmp_answer(const icmp_hdr *sent, const icmp_hdr *icmph)
{
	/* echo, timestamp, information and address mask */
	static const uint8_t answers[] = {
		[8] = 0, [13] = 14, [15] = 16, [17] = 18,
	};

	if (sent->type != 8 && sent->type != 13 && sent->type != 15 &&
	    sent->type != 17) {
		return 0;
	}

	return icmph->type == answers[sent->type] && icmph->id == sent->id &&
	       icmph->seq == sent->seq;
}

/* any_source: the packet was sent to a group, whose members answer with their
 * own address */
static int is_ip_reply(const ip_hdr *sent, const ip_hdr *iph, size_t len,
		       int any_source)
{
	const void *data = find_transport(iph, &len);
	const void *sent_data = sent + 1;
	const udp_hdr *ports = data, *sent_ports = sent_data;

	if (!data || memcmp(iph->dst, sent->src, sizeof(iph->dst))) {
		return 0;
	}

	/* our own packet, when we are the destination too */
	if (!memcmp(iph, sent, sizeof(*iph))) {
		return 0;
	}

	if (iph->protocol == IPPROTO_ICMP && len >= sizeof(icmp_hdr) &&
	    is_error_about(sent, data, len)) {
		return 1;
	}

	if (iph->protocol != sent->protocol ||
	    (!any_source && memcmp(iph->src, sent->dst, sizeof(iph->src)))) {
		return 0;
	}

	switch (iph->protocol) {
	case IPPROTO_ICMP:
		return len >= sizeof(icmp_hdr) &&
		       is_icmp_answer(sent_data, data);
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		/* both headers start with the ports */
		return len >= 4 && ports->src == sent_ports->dst &&
		       ports->dst == sent_ports->src;
	default:
		return 1;
	}
}

static long long now_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return now.tv_sec * 1000LL + now.tv_nsec / 1000000;
}

static void print_reply(int number, const struct options *opts,
			const struct timeval *sent_time,
			const struct timeval *time)
{
	struct timeval delay;

	printf("reply    | #%d", number);
	/* copies are identical, so which one was answered is unknown */
	if (opts->count == 1) {
		timersub(time, sent_time, &delay);
		printf(" after %.3f ms",
		       delay.tv_sec * 1000.0 + delay.tv_usec / 1000.0);
	}
	printf("\n");
}

void show_replies(int sockfd, const struct options *opts, int protocol,
		  const void *sent, const struct timeval *sent_time)
{
	static char buffer[MAX_PACKET] __attribute__((aligned(4)));
	int any_source = is_group_address(opts->iface, opts->dst_ip);
	long long remaining, deadline = now_ms() + opts->reply_ms;
	struct pollfd pfd = { sockfd, POLLIN, 0 };
	struct capture_info info;
	int count = 0;

	fflush(stdout);

	while ((remaining = deadline - now_ms()) > 0) {
		if (!receive_packet(sockfd, buffer, sizeof(buffer), &info)) {
			poll(&pfd, 1, remaining);
			continue;
		}

		/* packets of this computer to itself are captured twice */
		if (info.addr.sll_pkttype == PACKET_OUTGOING) {
			continue;
		}

		if (protocol == ETH_P_ARP) {
			if (is_arp_reply(sent, (arp_hdr *)buffer, info.len)) {
				print_reply(++count, opts, sent_time,
					    &info.time);
				decode_arp(buffer, info.len, ALL);
			}
		} else if (is_ip_reply(sent, (ip_hdr *)buffer, info.len,
				       any_source)) {
			print_reply(++count, opts, sent_time, &info.time);
			decode_ip(buffer, info.len, ALL);
		}
		fflush(stdout);
	}

	if (count == 0) {
		fprintf(stderr, "no reply within %g s\n",
			opts->reply_ms / 1000.0);
		exit(EXIT_FAILURE);
	}
}
