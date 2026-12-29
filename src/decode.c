#include <arpa/inet.h>
#include <linux/if_ether.h>
#include "decode.h"
#include "headers.h"
#include "print.h"

const void *find_transport(const void *packet, size_t *len)
{
	const ip_hdr *iph = packet;
	size_t header_len, total_len;

	if (*len < sizeof(ip_hdr)) {
		return NULL;
	}

	header_len = (iph->ver_ihl & 0x0f) * 4;
	total_len = ntohs(iph->length);

	/* short frames are padded, do not read the padding as a header */
	if (total_len >= header_len && total_len < *len) {
		*len = total_len;
	}

	if (header_len < sizeof(ip_hdr) || header_len > *len ||
	    (ntohs(iph->frag) & 0x1fff) != 0) {
		return NULL;
	}

	*len -= header_len;
	return (const char *)packet + header_len;
}

void decode_arp(const void *packet, size_t len, int flags)
{
	if ((flags & ARP_FLAG) == 0) {
		return;
	}

	if (len < sizeof(arp_hdr)) {
		print_truncated("arp");
	} else {
		print_arp(packet);
	}
}

void decode_ip(const void *packet, size_t len, int flags)
{
	const ip_hdr *iph = packet;
	const void *transport;

	if (len < sizeof(ip_hdr)) {
		if (flags & IP_FLAG) {
			print_truncated("ip");
		}
		return;
	}

	if (flags & IP_FLAG) {
		print_ip(iph);
	}

	if ((transport = find_transport(packet, &len)) == NULL) {
		return;
	}

	if (iph->protocol == IPPROTO_ICMP && (flags & ICMP_FLAG)) {
		if (len < sizeof(icmp_hdr)) {
			print_truncated("icmp");
		} else {
			print_icmp(transport);
		}
	} else if (iph->protocol == IPPROTO_TCP && (flags & TCP_FLAG)) {
		if (len < sizeof(tcp_hdr)) {
			print_truncated("tcp");
		} else {
			print_tcp(transport);
		}
	} else if (iph->protocol == IPPROTO_UDP && (flags & UDP_FLAG)) {
		if (len < sizeof(udp_hdr)) {
			print_truncated("udp");
		} else {
			print_udp(transport);
		}
	}
}

void decode_frame(const void *frame, size_t len, int flags)
{
	const eth_hdr *eth = frame;
	const void *packet = eth + 1;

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

	if (eth->protocol == htons(ETH_P_ARP)) {
		decode_arp(packet, len, flags);
	} else if (eth->protocol == htons(ETH_P_IP)) {
		decode_ip(packet, len, flags);
	}
}
