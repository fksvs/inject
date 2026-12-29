#ifndef CHECKSUM_H
#define CHECKSUM_H

#include <stddef.h>
#include <stdint.h>
#include "headers.h"

/* Both return the checksum in network byte order. The checksum field of the
 * header must be 0 while it is computed. */

uint16_t checksum(const void *data, size_t len);

/* TCP or UDP checksum of a segment, which includes the pseudo header */
uint16_t transport_checksum(const ip_hdr *iph, const void *segment, size_t len);

#endif
