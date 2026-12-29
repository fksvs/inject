#include <unistd.h>
#include <arpa/inet.h>
#include "checksum.h"
#include "inject.h"
#include "print.h"
#include "socket.h"

void inject_icmp(const struct options *opts)
{
	struct {
		ip_hdr ip;
		icmp_hdr icmp;
	} packet;

	build_ip(&packet.ip, opts, IPPROTO_ICMP, sizeof(icmp_hdr));

	packet.icmp.type = opts->icmp_type;
	packet.icmp.code = opts->icmp_code;
	packet.icmp.id = htons(getpid());
	packet.icmp.seq = 0;
	packet.icmp.check = 0;
	packet.icmp.check = checksum(&packet.icmp, sizeof(icmp_hdr));

	send_ip(opts, &packet.ip);

	if (opts->verbose) {
		print_ip(&packet.ip);
		print_icmp(&packet.icmp);
	}
}
