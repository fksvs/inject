#include <arpa/inet.h>
#include "checksum.h"
#include "inject.h"
#include "payload.h"
#include "print.h"
#include "socket.h"

void inject_tcp(const struct options *opts)
{
	static struct {
		ip_hdr ip;
		tcp_hdr tcp;
		char payload[MAX_PACKET - sizeof(ip_hdr) - sizeof(tcp_hdr)];
	} packet;
	size_t len = sizeof(tcp_hdr);

	len += load_payload(opts->payload_file, packet.payload,
			    sizeof(packet.payload));
	build_ip(&packet.ip, opts, IPPROTO_TCP, len);

	packet.tcp.src = htons(opts->src_port);
	packet.tcp.dst = htons(opts->dst_port);
	packet.tcp.seq = htonl(1);
	packet.tcp.ack = htonl(1);
	packet.tcp.len_res = 0x50;
	packet.tcp.flag = opts->tcp_flags;
	packet.tcp.win = htons(0x0fff);
	packet.tcp.check = 0;
	packet.tcp.urgp = 0;
	packet.tcp.check = transport_checksum(&packet.ip, &packet.tcp, len);

	if (opts->verbose) {
		print_ip(&packet.ip);
		print_tcp(&packet.tcp);
	}

	send_ip(opts, &packet.ip);
}
