#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include "error.h"
#include "payload.h"

size_t load_payload(const char *file_name, void *buffer, size_t max)
{
	size_t total = 0;
	ssize_t ret;
	char extra;
	int fd;

	if (!file_name) {
		return 0;
	}
	if ((fd = open(file_name, O_RDONLY)) == -1) {
		err_exit("%s: %s", file_name, strerror(errno));
	}

	/* read until the end, the size of a pipe is not known in advance */
	while (1) {
		if (total < max) {
			ret = read(fd, (char *)buffer + total, max - total);
		} else {
			ret = read(fd, &extra, 1);
		}

		if (ret == 0) {
			break;
		} else if (ret == -1 && errno != EINTR) {
			err_exit("%s: %s", file_name, strerror(errno));
		} else if (ret > 0 && total == max) {
			err_exit("%s: too large for a packet", file_name);
		} else if (ret > 0) {
			total += ret;
		}
	}

	close(fd);
	return total;
}
