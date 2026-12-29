#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include "error.h"
#include "options.h"
#include "print.h"

#define DEFAULT_TTL 248

/* decimal, or hexadecimal with a 0x prefix */
static unsigned long parse_number(const char *text, const char *name,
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

/* seconds with an optional fraction */
static int parse_milliseconds(const char *text, const char *name)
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

static struct in_addr parse_ip_address(const char *text)
{
	struct in_addr addr;

	if (inet_pton(AF_INET, text, &addr) != 1) {
		err_exit("invalid ip address: '%s'", text);
	}

	return addr;
}

static void parse_mac_address(const char *text, uint8_t *mac)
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

/* comma separated flag names, such as "syn,ack" */
static uint8_t parse_tcp_flags(const char *text)
{
	const char *ptr = text;
	uint8_t flags = 0;
	size_t len, ind;

	while (1) {
		len = strcspn(ptr, ",");
		for (ind = 0; ind < TCP_FLAG_COUNT; ind += 1) {
			if (len == strlen(tcp_flag_names[ind]) &&
			    !strncmp(ptr, tcp_flag_names[ind], len)) {
				flags |= 1 << ind;
				break;
			}
		}
		if (ind == TCP_FLAG_COUNT) {
			err_exit("invalid tcp flag: '%s'", text);
		}
		if (ptr[len] == '\0') {
			return flags;
		}
		ptr += len + 1;
	}
}

static uint16_t random_port(void)
{
	return 1 + rand() % 65535;
}

void check_extra_args(int argc, char *argv[])
{
	/* getopt moves argv[1] behind the options */
	if (argc - optind > 1) {
		err_exit("unexpected argument: %s", argv[argc - 1]);
	}
}

void parse_options(int argc, char *argv[], const char *letters,
		   void (*usage)(void), struct options *opts)
{
	int opt;

	memset(opts, 0, sizeof(*opts));
	opts->count = 1;
	opts->arp_oper = 1;
	opts->ttl = DEFAULT_TTL;

	if (argc < 3) {
		usage();
		exit(EXIT_FAILURE);
	}

	while ((opt = getopt(argc, argv, letters)) != -1) {
		switch (opt) {
		case 'i':
			opts->iface = optarg;
			break;
		case 'c':
			opts->count = parse_number(optarg, "count", 1, INT_MAX);
			break;
		case 'v':
			opts->verbose = 1;
			break;
		case 'h':
			usage();
			exit(EXIT_SUCCESS);
		case 'R':
			opts->reply_ms =
				parse_milliseconds(optarg, "reply time");
			break;
		case 'a':
			opts->payload_file = optarg;
			break;
		case 'M':
			parse_mac_address(optarg, opts->src_mac);
			opts->src_mac_set = 1;
			break;
		case 'K':
			parse_mac_address(optarg, opts->dst_mac);
			opts->dst_mac_set = 1;
			break;
		case 'p':
			opts->eth_protocol =
				parse_number(optarg, "protocol", 0, 65535);
			break;
		case 'r':
			opts->arp_oper =
				parse_number(optarg, "operation", 0, 65535);
			break;
		case 'S':
			opts->src_ip = parse_ip_address(optarg);
			opts->src_ip_set = 1;
			break;
		case 'D':
			opts->dst_ip = parse_ip_address(optarg);
			opts->dst_ip_set = 1;
			break;
		case 'T':
			opts->ttl = parse_number(optarg, "ttl", 0, 255);
			break;
		case 'o':
			opts->service =
				parse_number(optarg, "type of service", 0, 255);
			break;
		case 't':
			opts->icmp_type =
				parse_number(optarg, "icmp type", 0, 255);
			break;
		case 'C':
			opts->icmp_code =
				parse_number(optarg, "icmp code", 0, 255);
			break;
		case 's':
			opts->src_port =
				parse_number(optarg, "source port", 0, 65535);
			break;
		case 'd':
			opts->dst_port = parse_number(
				optarg, "destination port", 0, 65535);
			break;
		case 'f':
			opts->tcp_flags |= parse_tcp_flags(optarg);
			break;
		default:
			/* getopt has already printed the error */
			exit(EXIT_FAILURE);
		}
	}

	check_extra_args(argc, argv);

	srand(time(NULL) ^ getpid());
	if (opts->src_port == 0) {
		opts->src_port = random_port();
	}
	if (opts->dst_port == 0) {
		opts->dst_port = random_port();
	}
}
