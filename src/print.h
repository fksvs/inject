#ifndef PRINT_H
#define PRINT_H

#include "headers.h"

/* Names of the TCP flags, from the lowest bit */
#define TCP_FLAG_COUNT 6
extern const char *const tcp_flag_names[TCP_FLAG_COUNT];

void print_eth(const eth_hdr *eth);
void print_arp(const arp_hdr *arph);
void print_ip(const ip_hdr *iph);
void print_icmp(const icmp_hdr *icmph);
void print_tcp(const tcp_hdr *tcph);
void print_udp(const udp_hdr *udph);
void print_truncated(const char *protocol);

#endif
