#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include "fileio.h"

char *read_file(const char *file_name, size_t max, size_t *size)
{
	const char *error = NULL;
	char *payload;
	size_t total = 0;
	ssize_t ret;
	int fd;

	if ((fd = open(file_name, O_RDONLY)) == -1) {
		fprintf(stderr, "[ERROR] %s: %s\n", file_name, strerror(errno));
		return NULL;
	}

	/* the extra byte shows whether the file is longer than max */
	if ((payload = malloc(max + 1)) == NULL) {
		error = strerror(errno);
	}

	/* read until the end, the size of a pipe is not known in advance */
	while (!error && total <= max) {
		ret = read(fd, payload + total, max + 1 - total);
		if (ret == 0) {
			break;
		} else if (ret > 0) {
			total += ret;
		} else if (errno != EINTR) {
			error = strerror(errno);
		}
	}
	close(fd);

	if (!error && total > max) {
		error = "too large for a packet";
	}
	if (error) {
		fprintf(stderr, "[ERROR] %s: %s\n", file_name, error);
		free(payload);
		return NULL;
	}

	*size = total;
	return payload;
}
