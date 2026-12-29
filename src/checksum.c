#include <string.h>
#include <arpa/inet.h>
#include "checksum.h"

static uint32_t add_words(uint32_t sum, const void *data, size_t len)
{
	const uint8_t *bytes = data;
	size_t ind;

	for (ind = 0; ind + 1 < len; ind += 2) {
		sum += (uint32_t)bytes[ind] << 8 | bytes[ind + 1];
	}
	if (len % 2) {
		sum += (uint32_t)bytes[len - 1] << 8;
	}

	return sum;
}

static uint16_t finish(uint32_t sum)
{
	while (sum >> 16) {
		sum = (sum >> 16) + (sum & 0xffff);
	}

	return htons((uint16_t)~sum);
}

uint16_t checksum(const void *data, size_t len)
{
	return finish(add_words(0, data, len));
}

uint16_t transport_checksum(const ip_hdr *iph, const void *segment, size_t len)
{
	psd_hdr psh;

	memcpy(psh.src, iph->src, sizeof(psh.src));
	memcpy(psh.dst, iph->dst, sizeof(psh.dst));
	psh.placeholder = 0;
	psh.protocol = iph->protocol;
	psh.length = htons(len);

	return finish(add_words(add_words(0, &psh, sizeof(psh)), segment, len));
}
