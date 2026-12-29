#ifndef FILTER_H
#define FILTER_H

#include <stdint.h>
#include <linux/filter.h>

#define MAX_FILTER_ITEMS 32
#define MAX_FILTER_CODE 2048

/* An address matches if (address & mask) == value, in host byte order */
struct address_list {
	int count;
	struct {
		uint32_t value, mask;
	} items[MAX_FILTER_ITEMS];
};

struct port_list {
	int count;
	struct {
		uint16_t first, last;
	} items[MAX_FILTER_ITEMS];
};

/* A packet must match every list that is not empty, by any of its items */
struct filter {
	int protocols; /* *_FLAG of decode.h */
	struct address_list src_ip, dst_ip, any_ip;
	struct port_list src_port, dst_port, any_port;
	uint8_t flags_set, flags_clear; /* tcp */
	uint8_t src_mac[6], dst_mac[6];
	int src_mac_set, dst_mac_set;
};

/* Add a comma separated list such as "10.0.0.1,192.168.0.0/16" */
void add_addresses(struct address_list *list, const char *text);

/* Add a comma separated list such as "80,8000-8100" */
void add_ports(struct port_list *list, const char *text);

/* Translate to a program that the kernel runs for every packet. code has
 * room for MAX_FILTER_CODE instructions. Exits if nothing could match. */
struct sock_fprog compile_filter(const struct filter *filter,
				 struct sock_filter *code);

#endif
