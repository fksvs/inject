#ifndef PCAP_H
#define PCAP_H

#include <stddef.h>
#include <stdio.h>
#include <sys/time.h>

/* Write ethernet frames to a pcap file, "-" is the standard output.
 * Errors, such as a full disk, end the program. */

FILE *pcap_open(const char *file_name, size_t max_len);
void pcap_write(FILE *file, const struct timeval *time, const void *frame,
		size_t len, size_t full_len);
void pcap_flush(FILE *file);

#endif
