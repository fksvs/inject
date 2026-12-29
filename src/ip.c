#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include "checksum.h"
#include "error.h"
#include "inject.h"
#include "interface.h"
#include "print.h"
#include "socket.h"

void build_ip(ip_hdr *iph, const struct options *opts, uint8_t protocol,
	      size_t data_len)
{
	struct in_addr src = opts->src_ip;

	if (!opts->dst_ip_set) {
		err_exit("destination address not specified.");
	}

	/* The kernel replaces a source of 0.0.0.0, but only after the TCP and
	 * UDP checksums have been computed */
	if (src.s_addr == 0) {
		src = get_route_source(opts->iface, opts->dst_ip);
	}

	iph->ver_ihl = 0x45;
	iph->service = opts->service;
	iph->length = htons(sizeof(*iph) + data_len);
	iph->ident = htons(getpid());
	iph->frag = 0;
	iph->ttl = opts->ttl;
	iph->protocol = protocol;
	memcpy(iph->src, &src, sizeof(iph->src));
	memcpy(iph->dst, &opts->dst_ip, sizeof(iph->dst));
	iph->check = 0;
	iph->check = checksum(iph, sizeof(*iph));
}

void inject_ip(const struct options *opts)
{
	ip_hdr packet;

	build_ip(&packet, opts, 0, 0);
	send_ip(opts, &packet);

	if (opts->verbose) {
		print_ip(&packet);
	}
}
