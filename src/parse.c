#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include "error.h"
#include "parse.h"
#include "print.h"

unsigned long parse_number(const char *text, const char *name,
			   unsigned long min, unsigned long max)
{
	int base = (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) ?
			   16 : 10;
	unsigned long value;
	char *end;

	value = strtoul(text, &end, base);
	if (!isdigit((unsigned char)text[0]) || *end != '\0' || value < min ||
	    value > max) {
		err_exit("invalid %s: '%s' (must be %lu-%lu)", name, text, min,
			 max);
	}

	return value;
}

int parse_milliseconds(const char *text, const char *name)
{
	double value = 0;

	if (strspn(text, "0123456789.") == strlen(text)) {
		char *end;

		value = strtod(text, &end);
		if (*end != '\0') {
			value = 0;
		}
	}
	if (value < 0.001 || value > 86400) {
		err_exit("invalid %s: '%s' (must be 0.001-86400 seconds)", name,
			 text);
	}

	return value * 1000 + 0.5;
}

struct in_addr parse_ip_address(const char *text)
{
	struct in_addr addr;

	if (inet_pton(AF_INET, text, &addr) != 1) {
		err_exit("invalid ip address: '%s'", text);
	}

	return addr;
}

void parse_mac_address(const char *text, uint8_t *mac)
{
	const char *ptr = text;
	int ind;

	for (ind = 0; ind < ETHER_ADDR_LEN; ind += 1) {
		char end = (ind == ETHER_ADDR_LEN - 1) ? '\0' : ':';

		if (!isxdigit((unsigned char)ptr[0]) ||
		    !isxdigit((unsigned char)ptr[1]) || ptr[2] != end) {
			err_exit("invalid mac address: '%s'", text);
		}
		mac[ind] = strtoul(ptr, NULL, 16);
		ptr += 3;
	}
}

void parse_tcp_flags(const char *text, uint8_t *set, uint8_t *clear)
{
	const char *ptr = text;
	uint8_t *target;
	size_t len, ind;

	while (1) {
		target = set;
		if (clear && *ptr == '-') {
			target = clear;
			ptr += 1;
		}

		len = strcspn(ptr, ",");
		for (ind = 0; ind < TCP_FLAG_COUNT; ind += 1) {
			if (len == strlen(tcp_flag_names[ind]) &&
			    !strncmp(ptr, tcp_flag_names[ind], len)) {
				*target |= 1 << ind;
				break;
			}
		}
		if (ind == TCP_FLAG_COUNT) {
			err_exit("invalid tcp flag: '%s'", text);
		}
		if (ptr[len] == '\0') {
			break;
		}
		ptr += len + 1;
	}

	if (clear && (*set & *clear)) {
		err_exit("a tcp flag cannot be both set and clear: '%s'", text);
	}
}
