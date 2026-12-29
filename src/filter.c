#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include "decode.h"
#include "error.h"
#include "filter.h"
#include "headers.h"
#include "parse.h"

/* Copy the next list item to buffer, return the rest or NULL at the end */
static const char *next_item(const char *text, char *buffer, size_t size,
			     const char *name)
{
	size_t len = strcspn(text, ",");

	if (len == 0 || len >= size) {
		err_exit("invalid %s list near '%s'", name, text);
	}
	memcpy(buffer, text, len);
	buffer[len] = '\0';

	return (text[len] == ',') ? text + len + 1 : NULL;
}

void add_addresses(struct address_list *list, const char *text)
{
	char item[32], *slash;
	uint32_t mask, address;
	unsigned long bits;

	while (text) {
		text = next_item(text, item, sizeof(item), "address");
		if (list->count == MAX_FILTER_ITEMS) {
			err_exit("too many addresses (at most %d)",
				 MAX_FILTER_ITEMS);
		}

		bits = 32;
		if ((slash = strchr(item, '/')) != NULL) {
			*slash = '\0';
			bits = parse_number(slash + 1, "network size", 0, 32);
		}
		mask = bits ? UINT32_MAX << (32 - bits) : 0;
		address = ntohl(parse_ip_address(item).s_addr);

		list->items[list->count].value = address & mask;
		list->items[list->count].mask = mask;
		list->count += 1;
	}
}

void add_ports(struct port_list *list, const char *text)
{
	char item[32], *dash;
	unsigned long first, last;

	while (text) {
		text = next_item(text, item, sizeof(item), "port");
		if (list->count == MAX_FILTER_ITEMS) {
			err_exit("too many ports (at most %d)",
				 MAX_FILTER_ITEMS);
		}

		if ((dash = strchr(item, '-')) != NULL) {
			*dash = '\0';
		}
		first = parse_number(item, "port", 0, 65535);
		last = dash ? parse_number(dash + 1, "last port", first, 65535) :
			      first;

		list->items[list->count].first = first;
		list->items[list->count].last = last;
		list->count += 1;
	}
}

struct program {
	struct sock_filter *code;
	size_t len;
};

/* first <= (loaded value & mask) <= last */
struct test {
	uint16_t load; /* BPF_W, BPF_H or BPF_B, with BPF_ABS or BPF_IND */
	int offset;
	uint32_t mask;
	uint32_t first, last;
};

struct test_list {
	size_t count;
	struct test tests[2 * MAX_FILTER_ITEMS];
};

static void emit(struct program *prog, uint16_t code, uint32_t k,
		 uint8_t if_true, uint8_t if_false)
{
	if (prog->len == MAX_FILTER_CODE) {
		err_exit("the filter is too long");
	}
	prog->code[prog->len++] =
		(struct sock_filter){ code, if_true, if_false, k };
}

static void emit_result(struct program *prog, int accept)
{
	emit(prog, BPF_RET | BPF_K, accept ? UINT32_MAX : 0, 0, 0);
}

/* Reserve a jump, land_jump() makes it go to the next instruction */
static size_t emit_jump(struct program *prog)
{
	emit(prog, BPF_JMP | BPF_JA, 0, 0, 0);
	return prog->len - 1;
}

static void land_jump(struct program *prog, size_t jump)
{
	prog->code[jump].k = prog->len - jump - 1;
}

/* Continue if any test succeeds, otherwise drop the packet. The kernel also
 * drops it when a load is outside of the packet. */
static void emit_any(struct program *prog, const struct test_list *list)
{
	size_t jumps[2 * MAX_FILTER_ITEMS], ind;

	if (list->count == 0) {
		return;
	}

	for (ind = 0; ind < list->count; ind += 1) {
		const struct test *test = &list->tests[ind];

		emit(prog, BPF_LD | test->load, test->offset, 0, 0);
		emit(prog, BPF_ALU | BPF_AND | BPF_K, test->mask, 0, 0);
		/* a failure skips the jump and gets to the next test */
		emit(prog, BPF_JMP | BPF_JGE | BPF_K, test->first, 0, 2);
		emit(prog, BPF_JMP | BPF_JGT | BPF_K, test->last, 1, 0);
		jumps[ind] = emit_jump(prog);
	}
	emit_result(prog, 0);

	for (ind = 0; ind < list->count; ind += 1) {
		land_jump(prog, jumps[ind]);
	}
}

static void add_test(struct test_list *list, uint16_t load, int offset,
		     uint32_t mask, uint32_t first, uint32_t last)
{
	list->tests[list->count++] =
		(struct test){ load, offset, mask, first, last };
}

static void emit_one(struct program *prog, uint16_t load, int offset,
		     uint32_t mask, uint32_t value)
{
	struct test_list list = { 0 };

	add_test(&list, load, offset, mask, value, value);
	emit_any(prog, &list);
}

static void emit_mac(struct program *prog, const uint8_t *mac, int offset)
{
	struct test_list types = { 0 };
	uint32_t high;
	uint16_t low;

	/* other interfaces have no mac addresses */
	add_test(&types, BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_HATYPE,
		 UINT32_MAX, ARPHRD_ETHER, ARPHRD_ETHER);
	add_test(&types, BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_HATYPE,
		 UINT32_MAX, ARPHRD_LOOPBACK, ARPHRD_LOOPBACK);
	emit_any(prog, &types);

	memcpy(&high, mac, sizeof(high));
	memcpy(&low, mac + sizeof(high), sizeof(low));
	emit_one(prog, BPF_W | BPF_ABS, SKF_LL_OFF + offset, UINT32_MAX,
		 ntohl(high));
	emit_one(prog, BPF_H | BPF_ABS, SKF_LL_OFF + offset + 4, UINT32_MAX,
		 ntohs(low));
}

static void add_address_tests(struct test_list *tests,
			      const struct address_list *list, int offset)
{
	int ind;

	for (ind = 0; ind < list->count; ind += 1) {
		add_test(tests, BPF_W | BPF_ABS, SKF_NET_OFF + offset,
			 list->items[ind].mask, list->items[ind].value,
			 list->items[ind].value);
	}
}

static void emit_addresses(struct program *prog, const struct filter *filter,
			   int src_offset, int dst_offset)
{
	struct test_list src = { 0 }, dst = { 0 }, any = { 0 };

	add_address_tests(&src, &filter->src_ip, src_offset);
	add_address_tests(&dst, &filter->dst_ip, dst_offset);
	add_address_tests(&any, &filter->any_ip, src_offset);
	add_address_tests(&any, &filter->any_ip, dst_offset);

	emit_any(prog, &src);
	emit_any(prog, &dst);
	emit_any(prog, &any);
}

/* The index register must hold the length of the IP header */
static void add_port_tests(struct test_list *tests,
			   const struct port_list *list, int offset)
{
	int ind;

	for (ind = 0; ind < list->count; ind += 1) {
		add_test(tests, BPF_H | BPF_IND, SKF_NET_OFF + offset,
			 UINT32_MAX, list->items[ind].first,
			 list->items[ind].last);
	}
}

static void emit_transport(struct program *prog, const struct filter *filter)
{
	struct test_list src = { 0 }, dst = { 0 }, any = { 0 };
	uint8_t flags = filter->flags_set | filter->flags_clear;

	/* later fragments have no ports and flags */
	emit_one(prog, BPF_H | BPF_ABS,
		 SKF_NET_OFF + (int)offsetof(ip_hdr, frag), 0x1fff, 0);

	/* index register = length of the IP header */
	emit(prog, BPF_LD | BPF_B | BPF_ABS, SKF_NET_OFF, 0, 0);
	emit(prog, BPF_ALU | BPF_AND | BPF_K, 0x0f, 0, 0);
	emit(prog, BPF_ALU | BPF_LSH | BPF_K, 2, 0, 0);
	emit(prog, BPF_MISC | BPF_TAX, 0, 0, 0);

	/* the ports are at the same place in TCP and UDP */
	add_port_tests(&src, &filter->src_port, offsetof(tcp_hdr, src));
	add_port_tests(&dst, &filter->dst_port, offsetof(tcp_hdr, dst));
	add_port_tests(&any, &filter->any_port, offsetof(tcp_hdr, src));
	add_port_tests(&any, &filter->any_port, offsetof(tcp_hdr, dst));
	emit_any(prog, &src);
	emit_any(prog, &dst);
	emit_any(prog, &any);

	if (flags) {
		emit_one(prog, BPF_B | BPF_IND,
			 SKF_NET_OFF + (int)offsetof(tcp_hdr, flag), flags,
			 filter->flags_set);
	}
}

/* Skip to the returned jump unless the packet is of this protocol */
static size_t emit_unless(struct program *prog, int protocol)
{
	emit(prog, BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL, 0,
	     0);
	emit(prog, BPF_JMP | BPF_JEQ | BPF_K, protocol, 1, 0);
	return emit_jump(prog);
}

struct sock_fprog compile_filter(const struct filter *filter,
				 struct sock_filter *code)
{
	struct program prog = { code, 0 };
	struct test_list transports = { 0 };
	int protocols = filter->protocols;
	int need_flags = filter->flags_set || filter->flags_clear;
	int need_ports = filter->src_port.count || filter->dst_port.count ||
			 filter->any_port.count;
	int need_address = filter->src_ip.count || filter->dst_ip.count ||
			   filter->any_ip.count;
	int want_arp = (protocols & (ARP_FLAG | ETH_FLAG)) && !need_ports &&
		       !need_flags;
	int want_any_ip = (protocols & (IP_FLAG | ETH_FLAG)) != 0;
	const int offset = SKF_NET_OFF + (int)offsetof(ip_hdr, protocol);
	size_t jump;

	if ((want_any_ip || (protocols & ICMP_FLAG)) && !need_ports &&
	    !need_flags) {
		add_test(&transports, BPF_B | BPF_ABS, offset, UINT32_MAX,
			 IPPROTO_ICMP, IPPROTO_ICMP);
	}
	if (want_any_ip || (protocols & TCP_FLAG)) {
		add_test(&transports, BPF_B | BPF_ABS, offset, UINT32_MAX,
			 IPPROTO_TCP, IPPROTO_TCP);
	}
	if ((want_any_ip || (protocols & UDP_FLAG)) && !need_flags) {
		add_test(&transports, BPF_B | BPF_ABS, offset, UINT32_MAX,
			 IPPROTO_UDP, IPPROTO_UDP);
	}

	if (!want_arp && transports.count == 0) {
		err_exit("%s cannot match the selected protocols",
			 need_flags ? "tcp flags" : "ports");
	}

	if (filter->src_mac_set) {
		emit_mac(&prog, filter->src_mac, offsetof(eth_hdr, src));
	}
	if (filter->dst_mac_set) {
		emit_mac(&prog, filter->dst_mac, offsetof(eth_hdr, dst));
	}

	if (want_arp) {
		jump = emit_unless(&prog, ETH_P_ARP);
		emit_addresses(&prog, filter, offsetof(arp_hdr, src_ip),
			       offsetof(arp_hdr, dst_ip));
		emit_result(&prog, 1);
		land_jump(&prog, jump);
	}

	if (transports.count > 0) {
		jump = emit_unless(&prog, ETH_P_IP);
		emit_addresses(&prog, filter, offsetof(ip_hdr, src),
			       offsetof(ip_hdr, dst));
		if (!want_any_ip || need_ports || need_flags) {
			emit_any(&prog, &transports);
		}
		if (need_ports || need_flags) {
			emit_transport(&prog, filter);
		}
		emit_result(&prog, 1);
		land_jump(&prog, jump);
	}

	/* other protocols, which have nothing else to filter by */
	emit_result(&prog, (protocols & ETH_FLAG) && !need_address &&
				   !need_ports && !need_flags);

	return (struct sock_fprog){ prog.len, code };
}
