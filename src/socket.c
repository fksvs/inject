#define _GNU_SOURCE

#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <linux/if_packet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "error.h"
#include "interface.h"
#include "socket.h"

/* Packets sent with one system call */
#define BATCH_SIZE 64

static int open_raw_socket(int domain, int protocol)
{
	int sockfd = socket(domain, SOCK_RAW, protocol);

	if (sockfd == -1) {
		err_exit("cannot open raw socket: %s%s", strerror(errno),
			 (errno == EPERM) ? " (root required)" : "");
	}

	return sockfd;
}

int open_packet_socket(int protocol)
{
	return open_raw_socket(AF_PACKET, htons(protocol));
}

static void send_copies(int sockfd, void *data, size_t len, void *addr,
			socklen_t addrlen, int count)
{
	struct mmsghdr messages[BATCH_SIZE];
	struct iovec iov = { data, len };
	int ind, ret, sent = 0;

	/* every message of the batch is the same packet */
	memset(messages, 0, sizeof(messages));
	for (ind = 0; ind < BATCH_SIZE; ind += 1) {
		messages[ind].msg_hdr.msg_name = addr;
		messages[ind].msg_hdr.msg_namelen = addrlen;
		messages[ind].msg_hdr.msg_iov = &iov;
		messages[ind].msg_hdr.msg_iovlen = 1;
	}

	while (sent < count) {
		ret = sendmmsg(sockfd, messages,
			       (count - sent < BATCH_SIZE) ? count - sent :
							     BATCH_SIZE, 0);
		if (ret == -1) {
			err_exit("sent %d of %d packets: %s", sent, count,
				 strerror(errno));
		}
		sent += ret;
	}
}

void send_frame(const struct options *opts, void *frame, size_t len)
{
	struct sockaddr_ll addr;
	int sockfd = open_packet_socket(0);

	memset(&addr, 0, sizeof(addr));
	addr.sll_family = AF_PACKET;
	addr.sll_ifindex = get_iface_index(opts->iface);

	send_copies(sockfd, frame, len, &addr, sizeof(addr), opts->count);
	close(sockfd);
}

void send_ip(const struct options *opts, ip_hdr *packet)
{
	struct sockaddr_in addr;
	int enable = 1;
	/* IPPROTO_RAW: the packet includes its IP header */
	int sockfd = open_raw_socket(AF_INET, IPPROTO_RAW);

	if (setsockopt(sockfd, SOL_SOCKET, SO_BROADCAST, &enable,
		       sizeof(enable)) == -1) {
		err_exit("cannot allow broadcast: %s", strerror(errno));
	}
	if (opts->iface) {
		bind_iface(sockfd, opts->iface);
	}

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr = opts->dst_ip;

	send_copies(sockfd, packet, ntohs(packet->length), &addr, sizeof(addr),
		    opts->count);
	close(sockfd);
}
