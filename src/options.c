#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "error.h"
#include "options.h"
#include "parse.h"

#define DEFAULT_TTL 248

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
			parse_tcp_flags(optarg, &opts->tcp_flags, NULL);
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
