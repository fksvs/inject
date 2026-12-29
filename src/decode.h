#ifndef DECODE_H
#define DECODE_H

#include <stddef.h>

/* Protocols to print */
#define ETH_FLAG  1
#define ARP_FLAG  2
#define ICMP_FLAG 4
#define IP_FLAG   8
#define TCP_FLAG  16
#define UDP_FLAG  32
#define ALL       63

/* Find what follows the IP header, without ethernet padding, and update len.
 * NULL if the packet is invalid or a later fragment, which has no header. */
const void *find_transport(const void *packet, size_t *len);

/* Print the headers selected by flags, never reading more than len bytes */
void decode_frame(const void *frame, size_t len, int flags);
void decode_arp(const void *packet, size_t len, int flags);
void decode_ip(const void *packet, size_t len, int flags);

#endif
