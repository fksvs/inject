#include <string.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include "error.h"
#include "inject.h"
#include "interface.h"
#include "payload.h"
#include "print.h"
#include "socket.h"

void build_eth(eth_hdr *eth, const struct options *opts, uint16_t protocol)
{
	if (!opts->iface) {
		err_exit("network interface not specified.");
	}

	if (opts->src_mac_set) {
		memcpy(eth->src, opts->src_mac, ETHER_ADDR_LEN);
	} else {
		get_iface_mac(opts->iface, eth->src);
	}

	if (opts->dst_mac_set) {
		memcpy(eth->dst, opts->dst_mac, ETHER_ADDR_LEN);
	} else {
		memset(eth->dst, 0xff, ETHER_ADDR_LEN);
	}

	eth->protocol = htons(protocol);
}

void inject_eth(const struct options *opts)
{
	static struct {
		eth_hdr eth;
		char payload[MAX_PACKET - sizeof(eth_hdr)];
	} frame;
	size_t payload_len;

	build_eth(&frame.eth, opts, opts->eth_protocol);
	payload_len = load_payload(opts->payload_file, frame.payload,
				   sizeof(frame.payload));

	send_frame(opts, &frame, sizeof(eth_hdr) + payload_len);

	if (opts->verbose) {
		print_eth(&frame.eth);
	}
}
