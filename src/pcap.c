#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include "error.h"
#include "pcap.h"

/* Both headers are in host byte order, readers check it with the magic */
struct file_header {
	uint32_t magic;
	uint16_t version_major, version_minor;
	uint32_t timezone, accuracy;
	uint32_t max_len;
	uint32_t link_type;
};

struct record_header {
	uint32_t seconds, microseconds;
	uint32_t len, full_len;
};

#define PCAP_MAGIC 0xa1b2c3d4
#define LINK_TYPE_ETHERNET 1

static void write_all(FILE *file, const void *data, size_t len)
{
	if (fwrite(data, 1, len, file) != len) {
		err_exit("cannot write capture file: %s", strerror(errno));
	}
}

FILE *pcap_open(const char *file_name, size_t max_len)
{
	struct file_header header = { PCAP_MAGIC, 2, 4, 0, 0, max_len,
				      LINK_TYPE_ETHERNET };
	FILE *file;

	if (!strcmp(file_name, "-")) {
		if (isatty(STDOUT_FILENO)) {
			err_exit("refusing to write a capture to the terminal");
		}
		file = stdout;
	} else if ((file = fopen(file_name, "wb")) == NULL) {
		err_exit("%s: %s", file_name, strerror(errno));
	}

	setvbuf(file, NULL, _IOFBF, 256 * 1024);
	write_all(file, &header, sizeof(header));
	pcap_flush(file);

	return file;
}

void pcap_write(FILE *file, const struct timeval *time, const void *frame,
		size_t len, size_t full_len)
{
	struct record_header header = { time->tv_sec, time->tv_usec, len,
					full_len };

	write_all(file, &header, sizeof(header));
	write_all(file, frame, len);
}

void pcap_flush(FILE *file)
{
	if (fflush(file) == EOF) {
		err_exit("cannot write capture file: %s", strerror(errno));
	}
}
