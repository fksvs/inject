#ifndef PAYLOAD_H
#define PAYLOAD_H

#include <stddef.h>

/* Read a whole file into buffer and return its size. Without a file name the
 * payload is empty. A file larger than max is an error. */
size_t load_payload(const char *file_name, void *buffer, size_t max);

#endif
