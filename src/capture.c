#include <errno.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "capture.h"
#include "error.h"
#include "interface.h"
#include "socket.h"

/* Bytes of packets the kernel keeps while we are busy */
#define QUEUE_SIZE (8 * 1024 * 1024)

int open_capture(const char *iface, int type, int protocol,
		 const struct sock_fprog *filter)
{
	/* nothing is received before bind(), so the filter misses nothing */
	int sockfd = open_packet_socket(type);
	int size = QUEUE_SIZE, enable = 1;
	struct sockaddr_ll addr;

	if (filter && setsockopt(sockfd, SOL_SOCKET, SO_ATTACH_FILTER, filter,
				 sizeof(*filter)) == -1) {
		err_exit("cannot attach filter: %s", strerror(errno));
	}

	/* exceeding the system limit needs CAP_NET_ADMIN, do what we can */
	if (setsockopt(sockfd, SOL_SOCKET, SO_RCVBUFFORCE, &size,
		       sizeof(size)) == -1) {
		setsockopt(sockfd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	}

	memset(&addr, 0, sizeof(addr));
	addr.sll_family = AF_PACKET;
	addr.sll_protocol = htons(protocol);
	if (iface) {
		addr.sll_ifindex = get_iface_index(iface);
	}

	if (setsockopt(sockfd, SOL_SOCKET, SO_TIMESTAMP, &enable,
		       sizeof(enable)) == -1 ||
	    setsockopt(sockfd, SOL_PACKET, PACKET_AUXDATA, &enable,
		       sizeof(enable)) == -1 ||
	    bind(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == -1) {
		err_exit("cannot capture: %s", strerror(errno));
	}

	return sockfd;
}

int receive_packet(int sockfd, void *buffer, size_t size,
		   struct capture_info *info)
{
	union {
		struct cmsghdr align;
		char data[256];
	} control;
	struct iovec iov = { buffer, size };
	struct msghdr msg;
	struct cmsghdr *cmsg;
	struct tpacket_auxdata aux;
	ssize_t len;

	memset(info, 0, sizeof(*info));
	memset(&msg, 0, sizeof(msg));
	msg.msg_name = &info->addr;
	msg.msg_namelen = sizeof(info->addr);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = &control;
	msg.msg_controllen = sizeof(control);

	/* MSG_TRUNC returns the full length even if it did not fit */
	len = recvmsg(sockfd, &msg, MSG_DONTWAIT | MSG_TRUNC);
	if (len == -1) {
		if (errno == EAGAIN || errno == EINTR) {
			return 0;
		}
		err_exit("cannot receive: %s", strerror(errno));
	}
	info->full_len = len;
	info->len = (info->full_len < size) ? info->full_len : size;

	for (cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
		if (cmsg->cmsg_level == SOL_SOCKET &&
		    cmsg->cmsg_type == SCM_TIMESTAMP) {
			memcpy(&info->time, CMSG_DATA(cmsg),
			       sizeof(info->time));
		} else if (cmsg->cmsg_level == SOL_PACKET &&
			   cmsg->cmsg_type == PACKET_AUXDATA) {
			memcpy(&aux, CMSG_DATA(cmsg), sizeof(aux));
			if (aux.tp_status & TP_STATUS_VLAN_VALID) {
				info->has_vlan = 1;
				info->vlan_tag = aux.tp_vlan_tci;
				info->vlan_protocol =
					(aux.tp_status &
					 TP_STATUS_VLAN_TPID_VALID) ?
						aux.tp_vlan_tpid : 0x8100;
			}
		}
	}

	return 1;
}
