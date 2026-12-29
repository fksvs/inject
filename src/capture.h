#ifndef CAPTURE_H
#define CAPTURE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/time.h>
#include <linux/filter.h>
#include <linux/if_packet.h>

struct capture_info {
	struct sockaddr_ll addr;
	struct timeval time;
	size_t len;      /* bytes stored in the buffer */
	size_t full_len; /* bytes of the packet, more if it did not fit */

	/* the kernel removes the VLAN tag from the packet */
	int has_vlan;
	uint16_t vlan_protocol, vlan_tag;
};

/* Capture on one interface, or on all if iface is NULL. type is SOCK_RAW for whole frames or SOCK_DGRAM
 * to leave out the link layer header, protocol is ETH_P_*, filter may be
 * NULL. */
int open_capture(const char *iface, int type, int protocol,
		 const struct sock_fprog *filter);

/* Return 0 at once if no packet is waiting */
int receive_packet(int sockfd, void *buffer, size_t size,
		   struct capture_info *info);

#endif
