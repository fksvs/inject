#ifndef SOCKET_H
#define SOCKET_H

#include <stddef.h>
#include "headers.h"
#include "options.h"

/* type is SOCK_RAW or SOCK_DGRAM. It receives nothing until bind(). */
int open_packet_socket(int type);

/* Send opts->count copies and show the replies if opts->reply_ms is set.
 * Exits with a message on errors. */
void send_frame(const struct options *opts, void *frame, size_t len);
void send_ip(const struct options *opts, ip_hdr *packet);

#endif
