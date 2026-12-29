#ifndef INTERFACE_H
#define INTERFACE_H

#include <stdint.h>
#include <netinet/in.h>

/* These functions exit with an error message when they fail */

void list_interfaces(void);
unsigned int get_iface_index(const char *iface);
void get_iface_mac(const char *iface, uint8_t *mac);
struct in_addr get_iface_address(const char *iface);

/* Make a socket use only this interface */
void bind_iface(int sockfd, const char *iface);

/* The source address the kernel would use to reach dst, iface may be NULL */
struct in_addr get_route_source(const char *iface, struct in_addr dst);

/* Whether dst is a broadcast or multicast address */
int is_group_address(const char *iface, struct in_addr dst);

#endif
