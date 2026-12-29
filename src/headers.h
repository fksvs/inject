#ifndef HEADERS_H
#define HEADERS_H

#include <stdint.h>

/* Largest IP packet, also the limit for ethernet frames */
#define MAX_PACKET 65535

/* All fields are in network byte order */

typedef struct {
	uint8_t dst[6];
	uint8_t src[6];
	uint16_t protocol;
} eth_hdr;

typedef struct {
	uint16_t htype;
	uint16_t ptype;
	uint8_t hlen;
	uint8_t plen;
	uint16_t oper;
	uint8_t src_mac[6];
	uint8_t src_ip[4];
	uint8_t dst_mac[6];
	uint8_t dst_ip[4];
} arp_hdr;

typedef struct {
	uint8_t ver_ihl;
	uint8_t service;
	uint16_t length;
	uint16_t ident;
	uint16_t frag;
	uint8_t ttl;
	uint8_t protocol;
	uint16_t check;
	uint8_t src[4];
	uint8_t dst[4];
} ip_hdr;

typedef struct {
	uint8_t type;
	uint8_t code;
	uint16_t check;
	uint16_t id;
	uint16_t seq;
} icmp_hdr;

typedef struct {
	uint16_t src;
	uint16_t dst;
	uint32_t seq;
	uint32_t ack;
	uint8_t len_res;
	uint8_t flag;
	uint16_t win;
	uint16_t check;
	uint16_t urgp;
} tcp_hdr;

typedef struct {
	uint16_t src;
	uint16_t dst;
	uint16_t length;
	uint16_t check;
} udp_hdr;

/* Precedes the TCP or UDP header in the checksum calculation */
typedef struct {
	uint8_t src[4];
	uint8_t dst[4];
	uint8_t placeholder;
	uint8_t protocol;
	uint16_t length;
} psd_hdr;

#endif
