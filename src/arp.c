#include <string.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <net/if_arp.h>
#include "error.h"
#include "inject.h"
#include "interface.h"
#include "print.h"
#include "socket.h"

void inject_arp(const struct options *opts)
{
	struct {
		eth_hdr eth;
		arp_hdr arp;
	} frame;
	struct in_addr src_ip;

	if (!opts->dst_ip_set) {
		err_exit("destination ip address not specified.");
	}

	build_eth(&frame.eth, opts, ETHERTYPE_ARP);
	src_ip = opts->src_ip_set ? opts->src_ip :
				    get_iface_address(opts->iface);

	frame.arp.htype = htons(ARPHRD_ETHER);
	frame.arp.ptype = htons(ETHERTYPE_IP);
	frame.arp.hlen = ETHER_ADDR_LEN;
	frame.arp.plen = sizeof(frame.arp.src_ip);
	frame.arp.oper = htons(opts->arp_oper);
	memcpy(frame.arp.src_mac, frame.eth.src, ETHER_ADDR_LEN);
	memcpy(frame.arp.dst_mac, frame.eth.dst, ETHER_ADDR_LEN);
	memcpy(frame.arp.src_ip, &src_ip, sizeof(frame.arp.src_ip));
	memcpy(frame.arp.dst_ip, &opts->dst_ip, sizeof(frame.arp.dst_ip));

	if (opts->verbose) {
		print_eth(&frame.eth);
		print_arp(&frame.arp);
	}

	send_frame(opts, &frame, sizeof(frame));
}
