#ifndef FILEIO_H
#define FILEIO_H

#include <stddef.h>

/* Read a whole file of at most max bytes. The content is binary: its length
 * is stored in size. The caller frees the result, NULL means failure. */
char *read_file(const char *file_name, size_t max, size_t *size);

#endif
