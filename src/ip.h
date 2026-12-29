#ifndef IP_H
#define IP_H

#include <sys/types.h>
#include <netinet/in.h>

void build_ip(char *buffer, size_t payload_size, struct in_addr src,
	      struct in_addr dst, unsigned char ttl, unsigned char service,
	      unsigned char protocol);
void inject_ip(int argc, char *argv[]);

#endif
