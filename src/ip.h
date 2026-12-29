#ifndef IP_H
#define IP_H

#include <sys/types.h>
#include <netinet/in.h>

/* src must be set: the kernel replaces 0.0.0.0 after the TCP and UDP checksums
 * have been computed */
void build_ip(char *buffer, size_t payload_size, struct in_addr src,
	      struct in_addr dst, unsigned char ttl, unsigned char service,
	      unsigned char protocol);
void inject_ip(int argc, char *argv[]);

#endif
