#ifndef INJECT_H
#define INJECT_H

#include <stddef.h>
#include "headers.h"
#include "options.h"

/* Build a packet from the options and send it */
void inject_eth(const struct options *opts);
void inject_arp(const struct options *opts);
void inject_ip(const struct options *opts);
void inject_icmp(const struct options *opts);
void inject_tcp(const struct options *opts);
void inject_udp(const struct options *opts);

/* Fill in the headers that other protocols are carried in */
void build_eth(eth_hdr *eth, const struct options *opts, uint16_t protocol);
void build_ip(ip_hdr *iph, const struct options *opts, uint8_t protocol,
	      size_t data_len);

#endif
