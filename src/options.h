#ifndef OPTIONS_H
#define OPTIONS_H

#include <stdint.h>
#include <netinet/in.h>

/* Command line options of all protocols, in host byte order */
struct options {
	/* general */
	const char *iface;
	int count;
	int verbose;
	const char *payload_file;
	int reply_ms; /* how long to wait for replies, 0 is not at all */

	/* ethernet and arp */
	uint8_t src_mac[6], dst_mac[6];
	int src_mac_set, dst_mac_set;
	uint16_t eth_protocol;
	uint16_t arp_oper;

	/* arp, ip and everything above */
	struct in_addr src_ip, dst_ip;
	int src_ip_set, dst_ip_set;
	uint8_t ttl;
	uint8_t service;

	/* icmp */
	uint8_t icmp_type, icmp_code;

	/* tcp and udp */
	uint16_t src_port, dst_port;
	uint8_t tcp_flags;
};

/* Parse the options whose letters are in the getopt string. usage() is
 * printed for -h or when there are no options at all. */
void parse_options(int argc, char *argv[], const char *letters,
		   void (*usage)(void), struct options *opts);

/* argv[1] is the protocol or mode, anything else left over is an error */
void check_extra_args(int argc, char *argv[]);

#endif
