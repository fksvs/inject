#include <stdio.h>
#include <arpa/inet.h>
#include "print.h"

const char *const tcp_flag_names[TCP_FLAG_COUNT] = { "fin", "syn", "rst",
						     "psh", "ack", "urg" };

static const char *const icmp_type_names[] = {
	[0] = "echo reply",
	[3] = "destination unreachable",
	[4] = "source quench",
	[5] = "redirect",
	[8] = "echo request",
	[9] = "router advertisement",
	[10] = "router selection",
	[11] = "time exceeded",
	[12] = "parameter problem",
	[13] = "timestamp",
	[14] = "timestamp reply",
	[15] = "information request",
	[16] = "information reply",
	[17] = "address mask request",
	[18] = "address mask reply",
	[30] = "traceroute",
};

static void print_mac_address(const uint8_t *mac)
{
	int ind;

	for (ind = 0; ind < 5; ind += 1)
		printf("%.2x:", mac[ind]);
	printf("%.2x", mac[5]);
}

static void print_ip_address(const uint8_t *addr)
{
	printf("%u.%u.%u.%u", addr[0], addr[1], addr[2], addr[3]);
}

void print_eth(const eth_hdr *eth)
{
	printf("ethernet | ");
	print_mac_address(eth->src);
	printf(" --> ");
	print_mac_address(eth->dst);
	printf(" %d\n", ntohs(eth->protocol));
}

void print_arp(const arp_hdr *arph)
{
	printf("arp      | ");
	print_mac_address(arph->src_mac);
	printf(" --> ");
	print_mac_address(arph->dst_mac);
	printf(" ");
	print_ip_address(arph->src_ip);
	printf(" --> ");
	print_ip_address(arph->dst_ip);

	if (arph->oper == htons(1))
		printf(" request\n");
	else if (arph->oper == htons(2))
		printf(" reply\n");
	else
		printf(" %d\n", ntohs(arph->oper));
}

void print_ip(const ip_hdr *iph)
{
	printf("ip       | ");
	print_ip_address(iph->src);
	printf(" --> ");
	print_ip_address(iph->dst);
	printf(" proto:%d ", iph->protocol);
	printf("tos:%d ", iph->service);
	printf("ttl:%d ", iph->ttl);
	printf("id:%d ", ntohs(iph->ident));
	printf("check:%x ", ntohs(iph->check));
	printf("len:%d\n", ntohs(iph->length));
}

void print_icmp(const icmp_hdr *icmph)
{
	const char *name = NULL;

	if (icmph->type < sizeof(icmp_type_names) / sizeof(*icmp_type_names)) {
		name = icmp_type_names[icmph->type];
	}

	printf("icmp     | ");
	printf("type:%d (%s) ", icmph->type, name ? name : "");
	printf("code:%d ", icmph->code);
	printf("id:%d ", ntohs(icmph->id));
	printf("seq:%d ", ntohs(icmph->seq));
	printf("check:%x\n", ntohs(icmph->check));
}

void print_tcp(const tcp_hdr *tcph)
{
	int ind;

	printf("tcp      | ");
	printf("%d --> %d ", ntohs(tcph->src), ntohs(tcph->dst));
	printf("seq:%u ", ntohl(tcph->seq));
	printf("ack:%u ", ntohl(tcph->ack));
	printf("flag:");
	for (ind = 0; ind < TCP_FLAG_COUNT; ind += 1) {
		if (tcph->flag & (1 << ind)) {
			printf("%s,", tcp_flag_names[ind]);
		}
	}
	printf(" check:%x\n", ntohs(tcph->check));
}

void print_udp(const udp_hdr *udph)
{
	printf("udp      | ");
	printf("%d --> %d ", ntohs(udph->src), ntohs(udph->dst));
	printf("check:%x\n", ntohs(udph->check));
}

void print_truncated(const char *protocol)
{
	printf("%-8s | truncated\n", protocol);
}
