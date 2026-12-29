#include <stdio.h>
#include "usage.h"

void main_usage(void)
{
	fprintf(stderr, "\n usage : ./inject [protocol/mode] [options]\n\n protocols :\n\
\teth : eth packets\n\
\tarp : arp packets\n\
\tip : ip packets\n\
\ticmp : icmp packets\n\
\ttcp : tcp packets\n\
\tudp : udp packets\n\n\
 modes : \n\
\tsniff : sniff network\n\n\
 options :\n\
\t-g : list available interfaces\n\
\t-h : this help message\n\n");
}

static void general_options(void)
{
	fprintf(stderr, "\n general options :\n\n\
\t-i [interface] : network interface\n\
\t-c [count] : number of packets to send\n\
\t-v : verbose\n\
\t-h : this help message\n");
}

static void reply_options(void)
{
	fprintf(stderr, "\t-R [seconds] : wait this long and show the replies\n");
}

static void sniff_options(void)
{
	fprintf(stderr, "\n sniff options :\n\n\
\t-e : ethernet\n\
\t-a : arp\n\
\t-i : ip\n\
\t-c : icmp\n\
\t-t : tcp\n\
\t-u : udp\n\
\t-I [interface] : capture on this interface only\n\
\t-n [count] : stop after this many packets\n\
\t-w [file] : also save the packets to a pcap file (- for standard output)\n");
	fprintf(stderr, "\n filter options, a packet must match all of them :\n\n\
\t-H [addresses] : source or destination address\n\
\t-S [addresses] : source address\n\
\t-D [addresses] : destination address\n\
\t-P [ports] : source or destination port\n\
\t-s [ports] : source port\n\
\t-d [ports] : destination port\n\
\t-f [flags] : tcp flags that are set, or not set with a - (syn,-ack)\n\
\t-M [mac address] : source mac address\n\
\t-K [mac address] : destination mac address\n\n\
\taddresses and ports can be lists with networks and ranges:\n\
\t10.0.0.1,192.168.0.0/16 and 80,8000-8100\n");
}

static void eth_options(void)
{
	fprintf(stderr, "\n ETH options :\n\n\
\t-M [mac address] : source mac address\n\
\t-K [mac address] : destination mac address\n\
\t-p [protocol] : protocol\n\
\t-a [file name] : payload file\n");
}

static void arp_options(void)
{
	fprintf(stderr, "\n ARP options :\n\n\
\t-M [mac address] : source mac address\n\
\t-K [mac address] : destination mac address\n\
\t-S [ip address] : source ip address\n\
\t-D [ip address] : destination ip address\n\
\t-r [operation] : ARP operation (1: request, 2: reply, default 1)\n");
}

static void ip_options(void)
{
	fprintf(stderr, "\n IP options :\n\n\
\t-S [address] : source address\n\
\t-D [address] : destination address\n\
\t-T [ttl] : ttl\n\
\t-o [service] : type of service\n");
}

static void icmp_options(void)
{
	fprintf(stderr, "\n ICMP options :\n\n\
\t-t [type] : icmp type\n\
\t-C [code] : icmp code\n");
}

static void tcp_options(void)
{
	fprintf(stderr, "\n TCP options :\n\n\
\t-s [port] : source port\n\
\t-d [port] : destination port\n\
\t-f [flag] : tcp flags, comma separated (syn, ack, psh, fin, rst, urg)\n\
\t-a [file] : payload file\n");
}

static void udp_options(void)
{
	fprintf(stderr, "\n UDP options :\n\n\
\t-s [port] : source port\n\
\t-d [port] : destination port\n\
\t-a [file] : payload file\n");
}

void sniff_usage(void)
{
	fprintf(stderr, "\n general options :\n\n\t-h : this help message\n");
	sniff_options();
	fprintf(stderr, "\n");
}

void eth_usage(void)
{
	general_options();
	eth_options();
	fprintf(stderr, "\n");
}

void arp_usage(void)
{
	general_options();
	reply_options();
	arp_options();
	fprintf(stderr, "\n");
}

void ip_usage(void)
{
	general_options();
	reply_options();
	ip_options();
	fprintf(stderr, "\n");
}

void icmp_usage(void)
{
	general_options();
	reply_options();
	ip_options();
	icmp_options();
	fprintf(stderr, "\n");
}

void tcp_usage(void)
{
	general_options();
	reply_options();
	ip_options();
	tcp_options();
	fprintf(stderr, "\n");
}

void udp_usage(void)
{
	general_options();
	reply_options();
	ip_options();
	udp_options();
	fprintf(stderr, "\n");
}
