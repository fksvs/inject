#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "error.h"
#include "inject.h"
#include "interface.h"
#include "options.h"
#include "sniff.h"
#include "usage.h"

static const struct {
	const char *name;
	const char *letters;
	void (*usage)(void);
	void (*inject)(const struct options *opts);
} protocols[] = {
	{ "eth", "i:c:vhM:K:p:a:", eth_usage, inject_eth },
	{ "arp", "i:c:vhR:M:K:S:D:r:", arp_usage, inject_arp },
	{ "ip", "i:c:vhR:S:D:T:o:", ip_usage, inject_ip },
	{ "icmp", "i:c:vhR:S:D:T:o:t:C:", icmp_usage, inject_icmp },
	{ "tcp", "i:c:vhR:S:D:T:o:s:d:f:a:", tcp_usage, inject_tcp },
	{ "udp", "i:c:vhR:S:D:T:o:s:d:a:", udp_usage, inject_udp },
};

static void inject_protocol(int argc, char *argv[])
{
	struct options opts;
	size_t ind;

	for (ind = 0; ind < sizeof(protocols) / sizeof(*protocols); ind += 1) {
		if (!strcmp(argv[1], protocols[ind].name)) {
			parse_options(argc, argv, protocols[ind].letters,
				      protocols[ind].usage, &opts);
			protocols[ind].inject(&opts);
			return;
		}
	}

	err_exit("unknown protocol or mode: %s", argv[1]);
}

static void main_options(int argc, char *argv[])
{
	int opt;

	while ((opt = getopt(argc, argv, "gh")) != -1) {
		switch (opt) {
		case 'g':
			list_interfaces();
			break;
		case 'h':
			main_usage();
			exit(EXIT_SUCCESS);
		default:
			exit(EXIT_FAILURE);
		}
	}
}

int main(int argc, char *argv[])
{
	if (argc < 2) {
		main_usage();
		return EXIT_FAILURE;
	}

	if (argv[1][0] == '-') {
		main_options(argc, argv);
	} else if (!strcmp(argv[1], "sniff")) {
		sniff_network(argc, argv);
	} else {
		inject_protocol(argc, argv);
	}

	return EXIT_SUCCESS;
}
