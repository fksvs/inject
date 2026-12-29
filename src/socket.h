#ifndef SOCKET_H
#define SOCKET_H

#include <stddef.h>
#include "headers.h"
#include "options.h"

/* Raw socket for whole frames. It receives frames of the given protocol
 * (ETH_P_*), 0 is for sending only. */
int open_packet_socket(int protocol);

/* Send opts->count copies, or exit with an error message */
void send_frame(const struct options *opts, const void *frame, size_t len);
void send_ip(const struct options *opts, const ip_hdr *packet);

#endif
