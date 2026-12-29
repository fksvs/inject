#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#include <net/ethernet.h>
#include <net/if.h>
#include "network.h"
#include "helpers.h"

static int open_socket(int domain, int protocol)
{
	int sockfd = socket(domain, SOCK_RAW, protocol);

	if (sockfd < 0) {
		err_exit("cannot open raw socket: %s%s", strerror(errno),
			 (errno == EPERM) ? " (root required)" : "");
	}

	return sockfd;
}

int init_socket()
{
	int enable = 1, sockfd = open_socket(AF_INET, IPPROTO_RAW);

	if (setsockopt(sockfd, IPPROTO_IP, IP_HDRINCL, &enable, sizeof(int)) < 0) {
		err_exit("IP_HDRINCL: %s", strerror(errno));
	}

	return sockfd;
}

int init_packet_socket()
{
	return open_socket(AF_PACKET, htons(ETH_P_ALL));
}

void bind_iface(int sockfd, char *iface)
{
	/* the kernel shortens long names, if_nametoindex() rejects them */
	if (if_nametoindex(iface) == 0 ||
	    setsockopt(sockfd, SOL_SOCKET, SO_BINDTODEVICE, iface,
		       strlen(iface)) == -1) {
		err_exit("network interface '%s': %s", iface, strerror(errno));
	}
}

void close_sock(int sockfd)
{
	if (close(sockfd) == -1) {
		err_msg("network.c", "close_sock", __LINE__, errno);
	}
}

static void send_all(int sockfd, char *buffer, size_t len,
		     struct sockaddr *dest_addr, socklen_t addrlen, int count)
{
	int ind;

	for (ind = 0; ind < count; ind += 1) {
		if (sendto(sockfd, buffer, len, 0, dest_addr, addrlen) < 0) {
			err_exit("sent %d of %d packets: %s", ind, count,
				 strerror(errno));
		}
	}
}

void send_raw(int sockfd, char *buffer, size_t len,
	      struct sockaddr_in *dest_addr, int count)
{
	send_all(sockfd, buffer, len, (struct sockaddr *)dest_addr,
		 sizeof(*dest_addr), count);
}

void send_packet(int sockfd, char *buffer, size_t len,
		 struct sockaddr_ll *dest_addr, int count)
{
	send_all(sockfd, buffer, len, (struct sockaddr *)dest_addr,
		 sizeof(*dest_addr), count);
}
