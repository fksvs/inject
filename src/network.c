#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/ioctl.h>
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
	if (setsockopt(sockfd, SOL_SOCKET, SO_BROADCAST, &enable, sizeof(int)) < 0) {
		err_exit("SO_BROADCAST: %s", strerror(errno));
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

static void query_iface(int sockfd, char *iface, unsigned long request,
			struct ifreq *ifr)
{
	if (if_nametoindex(iface) == 0) {
		err_exit("network interface '%s': %s", iface, strerror(errno));
	}

	/* the interface exists, so its name fits */
	memset(ifr, 0, sizeof(*ifr));
	strncpy(ifr->ifr_name, iface, IFNAMSIZ - 1);
	if (ioctl(sockfd, request, ifr) == -1) {
		if (request == SIOCGIFADDR && errno == EADDRNOTAVAIL) {
			err_exit("network interface '%s' has no ip address, "
				 "specify the source with -S", iface);
		}
		err_exit("network interface '%s': %s", iface, strerror(errno));
	}
}

void get_iface_mac(int sockfd, char *iface, unsigned char *mac)
{
	struct ifreq ifr;

	query_iface(sockfd, iface, SIOCGIFHWADDR, &ifr);
	memcpy(mac, ifr.ifr_hwaddr.sa_data, ETHER_ADDR_LEN);
}

void get_iface_address(int sockfd, char *iface, unsigned char *addr)
{
	struct ifreq ifr;
	struct sockaddr_in sock_addr;

	/* packet sockets pass this request on to the IPv4 code */
	query_iface(sockfd, iface, SIOCGIFADDR, &ifr);
	memcpy(&sock_addr, &ifr.ifr_addr, sizeof(sock_addr));
	memcpy(addr, &sock_addr.sin_addr, 4);
}

/* The address the kernel would use to reach dst. Connecting a UDP socket only
 * looks up the route, it does not send anything. */
struct in_addr get_source_address(char *iface, struct in_addr dst)
{
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	int sockfd, enable = 1;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr = dst;
	addr.sin_port = htons(9);

	if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
		err_exit("cannot open socket: %s", strerror(errno));
	}
	if (iface) {
		bind_iface(sockfd, iface);
	}
	if (setsockopt(sockfd, SOL_SOCKET, SO_BROADCAST, &enable,
		       sizeof(enable)) == -1 ||
	    connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == -1 ||
	    getsockname(sockfd, (struct sockaddr *)&addr, &len) == -1) {
		err_exit("cannot find a source address, specify it with -S: %s",
			 strerror(errno));
	}
	close_sock(sockfd);

	return addr.sin_addr;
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
