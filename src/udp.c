#include <arpa/inet.h>
#include "checksum.h"
#include "inject.h"
#include "payload.h"
#include "print.h"
#include "socket.h"

void inject_udp(const struct options *opts)
{
	static struct {
		ip_hdr ip;
		udp_hdr udp;
		char payload[MAX_PACKET - sizeof(ip_hdr) - sizeof(udp_hdr)];
	} packet;
	size_t len = sizeof(udp_hdr);

	len += load_payload(opts->payload_file, packet.payload,
			    sizeof(packet.payload));
	build_ip(&packet.ip, opts, IPPROTO_UDP, len);

	packet.udp.src = htons(opts->src_port);
	packet.udp.dst = htons(opts->dst_port);
	packet.udp.length = htons(len);
	packet.udp.check = 0;
	packet.udp.check = transport_checksum(&packet.ip, &packet.udp, len);
	if (packet.udp.check == 0) {
		/* 0 means that there is no checksum */
		packet.udp.check = 0xffff;
	}

	send_ip(opts, &packet.ip);

	if (opts->verbose) {
		print_ip(&packet.ip);
		print_udp(&packet.udp);
	}
}
