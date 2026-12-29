#ifndef PARSE_H
#define PARSE_H

#include <stdint.h>
#include <netinet/in.h>

/* Convert command line values. Anything invalid ends the program with a
 * message, name says what the value is. */

/* Decimal, or hexadecimal with a 0x prefix */
unsigned long parse_number(const char *text, const char *name,
			   unsigned long min, unsigned long max);

/* Seconds with an optional fraction */
int parse_milliseconds(const char *text, const char *name);

struct in_addr parse_ip_address(const char *text);
void parse_mac_address(const char *text, uint8_t *mac);

/* Comma separated names, such as "syn,ack". A name after '-' is added to clear
 * instead of set, clear is NULL if that is not allowed. */
void parse_tcp_flags(const char *text, uint8_t *set, uint8_t *clear);

#endif
