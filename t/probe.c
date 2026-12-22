/*
 * probe - the oracle's two purpose-built tools.
 *
 *   probe emit CASE FILE   write a netlink reply to FILE: one well-formed
 *                          case per shape sockv must render, and one per way
 *                          the record stream can lie about its own lengths.
 *
 *   probe hold PORT DIR SECS   create sockets whose properties this program
 *                          chose, print the exact row each one must produce,
 *                          and stay alive for SECS so the row can be looked
 *                          for. The inode comes from fstat(2) on the socket's
 *                          own descriptor, which is the same number the
 *                          kernel reports as idiag_inode -- so this is an
 *                          oracle that knows the answer before sockv runs,
 *                          independent of ss and of /proc.
 *
 * Nothing here links against sockv or shares a line of code with it. The
 * well-formed cases are hand-built records with values chosen by this file,
 * so the harness can assert on an exact row rather than on whatever the
 * machine happens to be running -- the differential against ss covers the
 * live system, and these cover the shapes the live system does not have.
 *
 * The malformed cases exist because a netlink reply is a stream of
 * self-describing records and every length in it comes off the wire. A walker
 * that trusts nlmsg_len reads past the end of its buffer, and that is the
 * defect class this program's whole job is to provoke.
 *
 * Copyright (C) 2026  PLACEHOLDER.  Licensed under the GPLv3 (see LICENSE).
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <linux/unix_diag.h>
#include <linux/netlink_diag.h>

static unsigned char B[8192];
static size_t L;
/* Where the last attribute ended before its padding. The kernel always pads,
 * so nlmsg_len is always aligned in a real reply; the unaligned-len fixture
 * needs the unpadded figure to build the case a real kernel cannot. */
static size_t unpadded;

/* Every write to the fixture buffer goes through here, so one bound covers
 * them all. A test tool that overflows its own buffer produces a fixture that
 * is wrong in a way nobody asked for. */
static void raw(const void *p, size_t n)
{
	if (L + n > sizeof B) {
		fprintf(stderr, "probe: fixture exceeds %zu bytes\n", sizeof B);
		exit(2);
	}
	memcpy(B + L, p, n);
	L += n;
}

static void fill(int byte, size_t n)
{
	if (L + n > sizeof B) {
		fprintf(stderr, "probe: fixture exceeds %zu bytes\n", sizeof B);
		exit(2);
	}
	memset(B + L, byte, n);
	L += n;
}

/* Records always start 4-aligned, so absolute alignment is the same as
 * alignment relative to the record. */
static void pad4(void)
{
	while (L & 3u) {
		if (L >= sizeof B) {
			fprintf(stderr, "probe: fixture exceeds %zu bytes\n",
			    sizeof B);
			exit(2);
		}
		B[L++] = 0;
	}
}

static size_t rec_start(uint16_t type, uint16_t flags)
{
	struct nlmsghdr h;
	size_t off = L;

	memset(&h, 0, sizeof h);
	h.nlmsg_type = type;
	h.nlmsg_flags = flags;
	h.nlmsg_seq = 1;
	raw(&h, sizeof h);
	return off;
}

/* Set nlmsg_len to the record's real length. It is the first field of the
 * header, hence the offset-0 poke. */
static void rec_len(size_t off, uint32_t n)
{
	memcpy(B + off, &n, sizeof n);
}

static void rec_end(size_t off)
{
	rec_len(off, (uint32_t)(L - off));
	pad4();
}

static void attr(uint16_t type, const void *v, size_t n)
{
	struct nlattr a;

	a.nla_len = (uint16_t)(sizeof a + n);
	a.nla_type = type;
	raw(&a, sizeof a);
	if (n) raw(v, n);
	unpadded = L;
	pad4();
}

/* An attribute whose declared length is a lie. */
static void attr_badlen(uint16_t type, uint16_t claim, const void *v, size_t n)
{
	struct nlattr a;

	a.nla_len = claim;
	a.nla_type = type;
	raw(&a, sizeof a);
	if (n) raw(v, n);
	pad4();
}

/*
 * One inet_diag_msg with values this file chose. 127.0.0.1:8080 connected to
 * 10.0.0.1:443, inode 4242, uid 1001 -- nothing the live machine would
 * produce, so a harness assertion on the exact row cannot pass by accident.
 */
/*
 * The queue and timer fields of inet_diag_msg, which the -o fixtures set and
 * nothing else cares about. File scope rather than five more parameters to
 * inet_rec, because the sixteen cases that predate them all want zero, which
 * is what the kernel sends for a socket with nothing queued and no timer
 * running. Each case that wants otherwise sets them immediately before the
 * call and build() runs exactly once per process.
 */
static uint32_t rec_rq, rec_wq, rec_exp;
static uint8_t rec_timer, rec_retrans;

static size_t inet_rec(int family, int state, uint16_t sport, uint16_t dport,
                       const char *src, const char *dst, uint32_t ifindex,
                       uint32_t inode, uint32_t uid, int v6only)
{
	struct inet_diag_msg m;
	size_t off = rec_start(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI);

	memset(&m, 0, sizeof m);
	m.idiag_family = (uint8_t)family;
	m.idiag_state = (uint8_t)state;
	m.idiag_timer = rec_timer;
	m.idiag_retrans = rec_retrans;
	m.idiag_expires = rec_exp;
	m.idiag_rqueue = rec_rq;
	m.idiag_wqueue = rec_wq;
	m.id.idiag_sport = htons(sport);
	m.id.idiag_dport = htons(dport);
	if (src) inet_pton(family, src, m.id.idiag_src);
	if (dst) inet_pton(family, dst, m.id.idiag_dst);
	m.id.idiag_if = ifindex;
	m.idiag_inode = inode;
	m.idiag_uid = uid;
	raw(&m, sizeof m);

	/* The kernel sends SKV6ONLY for every AF_INET6 socket and never for an
	 * AF_INET one, so the fixtures do the same. */
	if (family == AF_INET6) {
		uint8_t b = (uint8_t)v6only;
		attr(INET_DIAG_SKV6ONLY, &b, 1);
	}
	return off;
}

static size_t unix_rec(uint8_t type, uint8_t state, uint32_t inode,
                       uint32_t peer, uint32_t uid,
                       const void *name, size_t namelen)
{
	struct unix_diag_msg m;
	size_t off = rec_start(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI);

	memset(&m, 0, sizeof m);
	m.udiag_family = AF_UNIX;
	m.udiag_type = type;
	m.udiag_state = state;
	m.udiag_ino = inode;
	raw(&m, sizeof m);
	if (name) attr(UNIX_DIAG_NAME, name, namelen);
	attr(UNIX_DIAG_PEER, &peer, sizeof peer);
	attr(UNIX_DIAG_UID, &uid, sizeof uid);
	return off;
}

static size_t nl_rec(uint8_t proto, uint8_t state, uint32_t portid,
                     uint32_t dst_portid, uint32_t dst_group, uint32_t inode)
{
	struct netlink_diag_msg m;
	size_t off = rec_start(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI);

	memset(&m, 0, sizeof m);
	m.ndiag_family = AF_NETLINK;
	m.ndiag_type = SOCK_RAW;
	m.ndiag_protocol = proto;
	m.ndiag_state = state;
	m.ndiag_portid = portid;
	m.ndiag_dst_portid = dst_portid;
	m.ndiag_dst_group = dst_group;
	m.ndiag_ino = inode;
	raw(&m, sizeof m);
	return off;
}

static void done(void)
{
	size_t off = rec_start(NLMSG_DONE, NLM_F_MULTI);
	uint32_t zero = 0;

	raw(&zero, sizeof zero);
	rec_end(off);
}

/* ------------------------------------------------------------------- cases */

static int build(const char *c)
{
	size_t off;

	/* --- the optional extensions ----------------------------------- */
	/*
	 * No socket on this machine is in the zero-window probe state, has
	 * retransmitted anything, or runs a congestion control other than
	 * cubic, so these are the only way to reach those renderings. The
	 * values are deliberately ones the live system cannot produce, so an
	 * assertion on the exact row cannot pass by accident.
	 */
	if (!strcmp(c, "ext-full")) {
		uint32_t mem[SK_MEMINFO_VARS] = { 1, 2, 3, 4, 5, 6, 7, 8, 9 };

		rec_rq = 111; rec_wq = 222; rec_exp = 3456;
		rec_timer = 4; rec_retrans = 7;
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 8080, 443,
		    "127.0.0.1", "10.0.0.1", 0, 4260, 1001, 0);
		attr(INET_DIAG_SKMEMINFO, mem, sizeof mem);
		attr(INET_DIAG_CONG, "bbr", 4);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "ext-timer-unknown")) {
		/* A timer number past the end of ss's table. A newer kernel
		 * growing the enum must not lose the socket. */
		rec_timer = 9; rec_exp = 1;
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 8080, 443,
		    "127.0.0.1", "10.0.0.1", 0, 4261, 1001, 0);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "ext-skmem-wide")) {
		/* A kernel with one more counter than this build knows. Read
		 * to the width we have rather than refused, which is the same
		 * rule as an unknown attribute type: the enum grows. */
		uint32_t mem[SK_MEMINFO_VARS + 1] = {
			1, 2, 3, 4, 5, 6, 7, 8, 9, 10
		};

		off = inet_rec(AF_INET, TCP_ESTABLISHED, 8080, 443,
		    "127.0.0.1", "10.0.0.1", 0, 4262, 1001, 0);
		attr(INET_DIAG_SKMEMINFO, mem, sizeof mem);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "ext-skmem-short")) {
		uint32_t mem[SK_MEMINFO_VARS - 1] = { 0 };

		off = inet_rec(AF_INET, TCP_ESTABLISHED, 8080, 443,
		    "127.0.0.1", "10.0.0.1", 0, 4263, 1001, 0);
		attr(INET_DIAG_SKMEMINFO, mem, sizeof mem);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "ext-skmem-short-last")) {
		/*
		 * The same short array, with nothing after it: no padding,
		 * because thirty-two bytes is already aligned, and no
		 * NLMSG_DONE. That is what decides whether AddressSanitizer
		 * can see the overread, and it is a property of the FIXTURE
		 * rather than of the program. With a DONE record following,
		 * reading four bytes past this attribute lands inside the
		 * same allocation and the sanitizer says nothing; measured,
		 * and written down in the README.
		 */
		uint32_t mem[SK_MEMINFO_VARS - 1] = { 0 };

		off = inet_rec(AF_INET, TCP_ESTABLISHED, 8080, 443,
		    "127.0.0.1", "10.0.0.1", 0, 4268, 1001, 0);
		attr(INET_DIAG_SKMEMINFO, mem, sizeof mem);
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "ext-cong-empty")) {
		/* nla_put_string puts the terminator inside nla_len, so an
		 * empty attribute is not an empty name. */
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 8080, 443,
		    "127.0.0.1", "10.0.0.1", 0, 4264, 1001, 0);
		attr(INET_DIAG_CONG, NULL, 0);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "ext-cong-long")) {
		char long_name[40];

		memset(long_name, 'c', sizeof long_name);
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 8080, 443,
		    "127.0.0.1", "10.0.0.1", 0, 4265, 1001, 0);
		attr(INET_DIAG_CONG, long_name, sizeof long_name);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "ext-unix-rqlen")) {
		struct unix_diag_rqlen q = { 77, 88 };

		off = unix_rec(SOCK_STREAM, TCP_LISTEN, 4266, 0, 1001,
		    "/run/probe.sock", 16);
		attr(UNIX_DIAG_RQLEN, &q, sizeof q);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "ext-unix-rqlen-short")) {
		uint32_t half = 77;

		off = unix_rec(SOCK_STREAM, TCP_LISTEN, 4267, 0, 1001,
		    "/run/probe.sock", 16);
		attr(UNIX_DIAG_RQLEN, &half, sizeof half);
		rec_end(off);
		done();
		return 0;
	}

	/* --- well formed: one row per rendering rule ------------------- */
	if (!strcmp(c, "v4")) {
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 8080, 443,
		    "127.0.0.1", "10.0.0.1", 0, 4242, 1001, 0);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "v4-listen-scoped")) {
		/* ifindex 1 is lo on every Linux, which is what makes the
		 * %ifname suffix assertable without a bound socket. */
		off = inet_rec(AF_INET, TCP_LISTEN, 53, 0,
		    "127.0.0.53", "0.0.0.0", 1, 4243, 65534, 0);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "v6")) {
		off = inet_rec(AF_INET6, TCP_ESTABLISHED, 8080, 443,
		    "2001:db8::1", "2001:db8::2", 0, 4244, 1001, 1);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "v6-wild-v6only")) {
		/* All-zero address on a v6-only socket renders as [::]. */
		off = inet_rec(AF_INET6, TCP_LISTEN, 8080, 0, "::", "::",
		    0, 4245, 0, 1);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "v6-wild-dual")) {
		/* The same all-zero address on a dual-stack socket renders as
		 * "*", and that single bit of difference is the only thing
		 * separating this fixture from the one above. */
		off = inet_rec(AF_INET6, TCP_LISTEN, 8080, 0, "::", "::",
		    0, 4246, 0, 0);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "v6-mapped")) {
		off = inet_rec(AF_INET6, TCP_LISTEN, 8080, 0,
		    "::ffff:127.0.0.1", "::", 0, 4247, 0, 0);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "v6-scoped")) {
		/*
		 * A link-local address with an interface scope. ss renders
		 * this as [addr]%ifname:port -- brackets around the address,
		 * then the scope, then the port -- and nothing on a loopback
		 * -only test machine produces one, so the fixture is the only
		 * thing that pins the order of those three parts.
		 */
		off = inet_rec(AF_INET6, TCP_LISTEN, 546,
		    0, "fe80::1", "::", 1, 4253, 0, 1);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "state-unknown")) {
		/* A state number no kernel sends today. The row must survive
		 * with a placeholder rather than being dropped: losing a
		 * socket is worse than naming its state badly, and the
		 * differential will report the disagreement either way. */
		off = inet_rec(AF_INET, 200, 8080, 443, "127.0.0.1",
		    "10.0.0.1", 0, 4254, 1001, 0);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "unix-type-unknown")) {
		/* AF_UNIX accepts no fourth socket type, so this is the only
		 * way the u_? placeholder can ever be reached. */
		off = unix_rec(42, TCP_LISTEN, 4255, 0, 1001,
		    "/run/odd.sock", sizeof "/run/odd.sock");
		rec_end(off);
		done();
		return 0;
	}
	/* Values the live machine does not produce: a connected socket with a
	 * nonzero group (connecting to a group needs privilege), a negative
	 * autobind portid, and -1, which ss prints as "*". */
	if (!strcmp(c, "netlink")) {
		off = nl_rec(0, 0, 8649, 0, 0, 4300);
		rec_end(off);
		off = nl_rec(16, 1, (uint32_t)-4242, 77, 3, 4301);
		rec_end(off);
		off = nl_rec(15, 0, (uint32_t)-1, 0, 0, 4302);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "netlink-short")) {
		/* A socket record with twelve bytes where netlink_diag_msg
		 * needs twenty-eight. */
		off = rec_start(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI);
		fill(0, 12);
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "netlink-family")) {
		off = nl_rec(0, 0, 1, 0, 0, 4303);
		B[off + NLMSG_HDRLEN] = AF_INET;
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "unix-path")) {
		off = unix_rec(SOCK_STREAM, TCP_LISTEN, 4248, 0, 1001,
		    "/run/probe.sock", sizeof "/run/probe.sock");
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "unix-abstract")) {
		off = unix_rec(SOCK_DGRAM, TCP_CLOSE, 4249, 0, 1001,
		    "\0probe-abstract", sizeof "\0probe-abstract" - 1);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "unix-unnamed")) {
		off = unix_rec(SOCK_SEQPACKET, TCP_ESTABLISHED, 4250, 4251,
		    1001, NULL, 0);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "unix-name-no-nul")) {
		/* An abstract name is not NUL-terminated, so the attribute
		 * length is the only bound there is. Ten bytes, no terminator,
		 * and the row must show exactly ten characters. */
		off = unix_rec(SOCK_STREAM, TCP_LISTEN, 4252, 0, 1001,
		    "abcdefghij", 10);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "two-records")) {
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 1, 2, "127.0.0.1",
		    "127.0.0.2", 0, 5001, 1001, 0);
		rec_end(off);
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 3, 4, "127.0.0.3",
		    "127.0.0.4", 0, 5002, 1001, 0);
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "unaligned-len")) {
		/*
		 * nlmsg_len that is not a multiple of four, with a second
		 * record at the next aligned offset -- which is where the
		 * kernel would have put it. A 13-byte name gives the last
		 * attribute an nla_len of 17, so the record's real length is
		 * 49 and its padding to 52 belongs to the stream rather than
		 * to the record.
		 *
		 * A walker that advances by nlmsg_len instead of
		 * NLMSG_ALIGN(nlmsg_len) loses the second record here, and no
		 * live reply can expose that: nla_put reserves padded space
		 * for every attribute, so every length a kernel emits is
		 * already aligned and the two are indistinguishable.
		 */
		struct unix_diag_msg m;

		off = rec_start(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI);
		memset(&m, 0, sizeof m);
		m.udiag_family = AF_UNIX;
		m.udiag_type = SOCK_STREAM;
		m.udiag_state = TCP_LISTEN;
		m.udiag_ino = 5003;
		raw(&m, sizeof m);
		attr(UNIX_DIAG_NAME, "/run/ab.sock", sizeof "/run/ab.sock");
		rec_len(off, (uint32_t)(unpadded - off));
		off = unix_rec(SOCK_STREAM, TCP_LISTEN, 5004, 0, 1001,
		    "/run/c.sock", sizeof "/run/c.sock");
		rec_end(off);
		done();
		return 0;
	}
	if (!strcmp(c, "attr-type-unknown")) {
		/* A type above anything this build knows must be ignored, not
		 * refused: the kernel adds attributes every few releases. */
		uint32_t junk = 0xdeadbeef;

		off = rec_start(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI);
		{
			struct inet_diag_msg m;

			memset(&m, 0, sizeof m);
			m.idiag_family = AF_INET;
			m.idiag_state = TCP_ESTABLISHED;
			m.id.idiag_sport = htons(8080);
			m.id.idiag_dport = htons(443);
			inet_pton(AF_INET, "127.0.0.1", m.id.idiag_src);
			inet_pton(AF_INET, "10.0.0.1", m.id.idiag_dst);
			m.idiag_inode = 4242;
			m.idiag_uid = 1001;
			raw(&m, sizeof m);
		}
		attr(222, &junk, sizeof junk);
		rec_end(off);
		done();
		return 0;
	}

	/* --- malformed: every length in the stream, lying -------------- */
	if (!strcmp(c, "short-buffer")) {
		/* Nine bytes: fewer than an nlmsghdr. */
		fill(0x41, 9);
		return 0;
	}
	if (!strcmp(c, "len-under")) {
		off = rec_start(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI);
		L = off + 72;
		rec_len(off, 8);
		return 0;
	}
	if (!strcmp(c, "len-zero")) {
		/* The one that makes a careless walker spin forever rather
		 * than overread. */
		off = rec_start(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI);
		L = off + 72;
		rec_len(off, 0);
		return 0;
	}
	if (!strcmp(c, "len-over")) {
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 1, 2, "127.0.0.1",
		    "127.0.0.2", 0, 1, 1, 0);
		rec_end(off);
		rec_len(off, (uint32_t)(L - off) + 64);
		return 0;
	}
	if (!strcmp(c, "len-huge")) {
		/* 0xffffffff, to catch a bounds check written as a subtraction
		 * that wraps instead of a comparison that does not. */
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 1, 2, "127.0.0.1",
		    "127.0.0.2", 0, 1, 1, 0);
		rec_end(off);
		rec_len(off, 0xffffffffu);
		return 0;
	}
	if (!strcmp(c, "trailing-bytes")) {
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 1, 2, "127.0.0.1",
		    "127.0.0.2", 0, 1, 1, 0);
		rec_end(off);
		fill(0x5a, 7);                   /* a truncated final header */
		return 0;
	}
	if (!strcmp(c, "payload-short")) {
		/* Declares itself a socket record and carries eight bytes,
		 * where inet_diag_msg needs seventy-two. */
		off = rec_start(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI);
		fill(0, 8);
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "attr-len-under")) {
		uint8_t b = 1;

		off = inet_rec(AF_INET6, TCP_ESTABLISHED, 1, 2, "::1", "::2",
		    0, 1, 1, 1);
		attr_badlen(INET_DIAG_SHUTDOWN, 2, &b, 1);
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "attr-len-over")) {
		uint8_t b = 1;

		off = inet_rec(AF_INET, TCP_ESTABLISHED, 1, 2, "127.0.0.1",
		    "127.0.0.2", 0, 1, 1, 0);
		attr_badlen(INET_DIAG_SHUTDOWN, 512, &b, 1);
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "attr-truncated")) {
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 1, 2, "127.0.0.1",
		    "127.0.0.2", 0, 1, 1, 0);
		fill(0x7f, 3);                   /* 3 bytes: no attr header */
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "attr-empty-u8")) {
		/* SKV6ONLY with a zero-byte payload: the attribute is in
		 * bounds, the value it promises is not there. */
		off = inet_rec(AF_INET6, TCP_ESTABLISHED, 1, 2, "::1", "::2",
		    0, 1, 1, 1);
		attr(INET_DIAG_SKV6ONLY, NULL, 0);
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "unix-name-too-long")) {
		char big[200];

		memset(big, 'x', sizeof big);
		off = unix_rec(SOCK_STREAM, TCP_LISTEN, 1, 0, 1,
		    big, sizeof big);
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "bad-family")) {
		off = rec_start(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI);
		{
			struct inet_diag_msg m;

			memset(&m, 0, sizeof m);
			m.idiag_family = 99;
			m.idiag_state = TCP_ESTABLISHED;
			raw(&m, sizeof m);
		}
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "unknown-msg-type")) {
		off = rec_start(1234, NLM_F_MULTI);
		fill(0, 16);
		rec_end(off);
		return 0;
	}

	/* --- error and interruption: not malformed, but not a listing --- */
	if (!strcmp(c, "nlmsg-error")) {
		int32_t err = -EPERM;

		off = rec_start(NLMSG_ERROR, 0);
		raw(&err, sizeof err);
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "nlmsg-error-empty")) {
		off = rec_start(NLMSG_ERROR, 0);
		rec_end(off);
		return 0;
	}
	if (!strcmp(c, "dump-intr")) {
		off = inet_rec(AF_INET, TCP_ESTABLISHED, 1, 2, "127.0.0.1",
		    "127.0.0.2", 0, 1, 1, 0);
		rec_end(off);
		{
			uint16_t fl = NLM_F_MULTI | NLM_F_DUMP_INTR;

			memcpy(B + off + 6, &fl, sizeof fl);  /* nlmsg_flags */
		}
		done();
		return 0;
	}

	fprintf(stderr, "probe: unknown case '%s'\n", c);
	return 2;
}

/* ------------------------------------------------------------------- hold */

/*
 * The second oracle: sockets this program made, so it knows every field of
 * the row they must produce before sockv is asked. Addresses are printed from
 * the numbers passed to bind(2) rather than by rendering a sockaddr back out,
 * so nothing here can share a formatting misunderstanding with sockv.
 *
 * Everything binds to 127.0.0.1, ::1 or the filesystem. Nothing is sent, and
 * nothing is connected anywhere off this machine.
 */
static unsigned long myuid;

static void expect(const char *tag, const char *fam, const char *netid,
                   const char *state, const char *local, const char *peer,
                   unsigned long ino)
{
	printf("EXPECT %s %s %s %s %s %s %lu %lu\n", tag, fam, netid, state,
	    local, peer, ino, myuid);
}

static void skip(const char *tag, const char *why)
{
	printf("SKIP %s %s: %s\n", tag, why, strerror(errno));
}

static unsigned long ino_of(int fd)
{
	struct stat st;

	if (fstat(fd, &st) < 0) return 0;
	return (unsigned long)st.st_ino;
}

/*
 * The known-value oracle for the columns -m and -o add, and it is a different
 * interface rather than a second opinion: SK_MEMINFO_RCVBUF and
 * SK_MEMINFO_SNDBUF are sk_rcvbuf and sk_sndbuf, which is the same pair of
 * fields getsockopt(SO_RCVBUF) and getsockopt(SO_SNDBUF) read. So sockv's
 * rb and tb, which arrived over netlink as an optional attribute, must equal
 * two numbers obtained here through a syscall that touches no netlink at all.
 *
 * BACKLOG is stronger still, because the number is one this program chose:
 * idiag_wqueue and udiag_wqueue hold sk_max_ack_backlog for a listening
 * socket, which is the argument passed to listen(2).
 */
static void ext_expect(const char *tag, int fd)
{
	int rb = 0, tb = 0;
	socklen_t n = sizeof rb;

	if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rb, &n) < 0) return;
	n = sizeof tb;
	if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &tb, &n) < 0) return;
	printf("EXT %s %lu %d %d\n", tag, ino_of(fd), rb, tb);
}

static void backlog_expect(const char *tag, int fd, int backlog)
{
	printf("BACKLOG %s %lu %d\n", tag, ino_of(fd), backlog);
}

static int v4addr(struct sockaddr_in *a, int port)
{
	memset(a, 0, sizeof *a);
	a->sin_family = AF_INET;
	a->sin_port = htons((uint16_t)port);
	a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return (int)sizeof *a;
}

static int v6addr(struct sockaddr_in6 *a, int port)
{
	memset(a, 0, sizeof *a);
	a->sin6_family = AF_INET6;
	a->sin6_port = htons((uint16_t)port);
	a->sin6_addr = in6addr_loopback;
	return (int)sizeof *a;
}

/* Returns the bound socket, or -1 having already printed a SKIP. */
static int bind_v4(const char *tag, int type, int port, int backlog)
{
	struct sockaddr_in a;
	int fd, one = 1, n = v4addr(&a, port);

	fd = socket(AF_INET, type, 0);
	if (fd < 0) { skip(tag, "socket"); return -1; }
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (bind(fd, (struct sockaddr *)&a, (socklen_t)n) < 0) {
		skip(tag, "bind");
		close(fd);
		return -1;
	}
	if (backlog && listen(fd, backlog) < 0) {
		skip(tag, "listen");
		close(fd);
		return -1;
	}
	return fd;
}

static int bind_v6(const char *tag, int type, int port, int backlog)
{
	struct sockaddr_in6 a;
	int fd, one = 1, n = v6addr(&a, port);

	fd = socket(AF_INET6, type, 0);
	if (fd < 0) { skip(tag, "socket"); return -1; }
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	if (bind(fd, (struct sockaddr *)&a, (socklen_t)n) < 0) {
		skip(tag, "bind");
		close(fd);
		return -1;
	}
	if (backlog && listen(fd, backlog) < 0) {
		skip(tag, "listen");
		close(fd);
		return -1;
	}
	return fd;
}

static int local_port(int fd)
{
	struct sockaddr_storage ss;
	socklen_t n = sizeof ss;

	if (getsockname(fd, (struct sockaddr *)&ss, &n) < 0) return -1;
	if (ss.ss_family == AF_INET)
		return ntohs(((struct sockaddr_in *)&ss)->sin_port);
	return ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
}

/* Bind a UNIX socket to a filesystem path or, when path starts with '@', to
 * that abstract name. Returns -1 having printed a SKIP. */
static int bind_unix(const char *tag, int type, const char *path, int backlog)
{
	struct sockaddr_un un;
	size_t n = strlen(path);
	socklen_t len;
	int fd;

	if (n + 1 > sizeof un.sun_path) { errno = ENAMETOOLONG;
		skip(tag, "name"); return -1; }
	memset(&un, 0, sizeof un);
	un.sun_family = AF_UNIX;
	if (path[0] == '@') {
		/* Abstract: a leading NUL, then the name, and the address
		 * length is the only thing that says where it ends. */
		memcpy(un.sun_path + 1, path + 1, n - 1);
		len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n);
	} else {
		memcpy(un.sun_path, path, n);
		len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + 1);
		unlink(path);
	}
	fd = socket(AF_UNIX, type, 0);
	if (fd < 0) { skip(tag, "socket"); return -1; }
	if (bind(fd, (struct sockaddr *)&un, len) < 0) {
		skip(tag, "bind");
		close(fd);
		return -1;
	}
	if (backlog && listen(fd, backlog) < 0) {
		skip(tag, "listen");
		close(fd);
		return -1;
	}
	return fd;
}

static int connect_unix(const char *tag, int type, const char *path)
{
	struct sockaddr_un un;
	size_t n = strlen(path);
	socklen_t len;
	int fd;

	memset(&un, 0, sizeof un);
	un.sun_family = AF_UNIX;
	if (path[0] == '@') {
		memcpy(un.sun_path + 1, path + 1, n - 1);
		len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n);
	} else {
		memcpy(un.sun_path, path, n);
		len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + 1);
	}
	fd = socket(AF_UNIX, type, 0);
	if (fd < 0) { skip(tag, "socket"); return -1; }
	if (connect(fd, (struct sockaddr *)&un, len) < 0) {
		skip(tag, "connect");
		close(fd);
		return -1;
	}
	return fd;
}

static int hold(int base, const char *dir, int secs)
{
	char loc[320], peer[320], path[192], path2[192];
	char abs1[64], abs2[64], spaced[64];
	struct sockaddr_in a4;
	struct sockaddr_in6 a6;
	int l4, l6, b4, u4, u6, p1, p2, c4, s4, c6, s6;
	int ul, ua, uc, us, ud, uq, sp[2];

	myuid = (unsigned long)getuid();

	/* --- TCP, IPv4: a listener, a connected pair, and a socket that is
	 *     bound and nothing else. That last one is the shape /proc/net/tcp
	 *     cannot see at all. */
	l4 = bind_v4("tcp4-listen", SOCK_STREAM, base, 8);
	if (l4 >= 0) {
		snprintf(loc, sizeof loc, "127.0.0.1:%d", base);
		expect("tcp4-listen", "inet", "tcp", "LISTEN", loc,
		    "0.0.0.0:*", ino_of(l4));
		ext_expect("tcp4-listen", l4);
		backlog_expect("tcp4-listen", l4, 8);

		v4addr(&a4, base);
		c4 = socket(AF_INET, SOCK_STREAM, 0);
		if (c4 >= 0 &&
		    connect(c4, (struct sockaddr *)&a4, sizeof a4) == 0 &&
		    (s4 = accept(l4, NULL, NULL)) >= 0) {
			int cp = local_port(c4);

			snprintf(loc, sizeof loc, "127.0.0.1:%d", cp);
			snprintf(peer, sizeof peer, "127.0.0.1:%d", base);
			expect("tcp4-client", "inet", "tcp", "ESTAB", loc,
			    peer, ino_of(c4));
			expect("tcp4-server", "inet", "tcp", "ESTAB", peer,
			    loc, ino_of(s4));
			ext_expect("tcp4-client", c4);
			/*
			 * The only timer this program can arm without a
			 * privilege or a peer that stops answering, and the
			 * reason the suite can require the timer column to be
			 * something other than a field of zeroes. TCP_KEEPIDLE
			 * before SO_KEEPALIVE, because enabling keepalive is
			 * what arms sk_timer and it reads the idle value as it
			 * stands then. Ten minutes, so the timer cannot fire
			 * and re-arm at tcp_keepalive_intvl while the suite is
			 * reading: idiag_expires must then be within the hold
			 * window below KEEPIDLE_MS and above zero.
			 */
			{
				int on = 1, idle = 600, brief = 9;

				if (setsockopt(c4, IPPROTO_TCP, TCP_KEEPIDLE,
				        &idle, sizeof idle) == 0 &&
				    setsockopt(c4, SOL_SOCKET, SO_KEEPALIVE,
				        &on, sizeof on) == 0)
					printf("KEEP tcp4-client %lu %d\n",
					    ino_of(c4), idle * 1000);
				else
					skip("tcp4-client keepalive timer",
					    "setsockopt");
				/*
				 * And the accepted end with nine seconds
				 * instead of ten minutes, for a different
				 * assertion: ss renders an expiry under ten
				 * seconds to the millisecond and anything
				 * longer to the second or the minute, so this
				 * is the socket whose remaining time can be
				 * bracketed between two ss readings. It does
				 * fire and re-arm every nine seconds, which
				 * costs a keepalive probe to 127.0.0.1 and
				 * is why it is not the socket used for the
				 * known-value bound above.
				 */
				if (setsockopt(s4, IPPROTO_TCP, TCP_KEEPIDLE,
				        &brief, sizeof brief) == 0 &&
				    setsockopt(s4, SOL_SOCKET, SO_KEEPALIVE,
				        &on, sizeof on) == 0)
					printf("KEEP tcp4-server %lu %d\n",
					    ino_of(s4), brief * 1000);
				else
					skip("tcp4-server keepalive timer",
					    "setsockopt");
			}
		} else {
			skip("tcp4-client", "connect/accept");
			skip("tcp4-server", "connect/accept");
		}
	} else {
		skip("tcp4-client", "no listener");
		skip("tcp4-server", "no listener");
	}

	b4 = bind_v4("tcp4-bound-only", SOCK_STREAM, base + 1, 0);
	if (b4 >= 0) {
		snprintf(loc, sizeof loc, "127.0.0.1:%d", base + 1);
		expect("tcp4-bound-only", "inet", "tcp", "UNCONN", loc,
		    "0.0.0.0:*", ino_of(b4));
	}

	/* --- TCP, IPv6. A bind to ::1 makes the kernel set sk_ipv6only, which
	 *     is why the listener's empty peer end reads [::] and not *. */
	l6 = bind_v6("tcp6-listen", SOCK_STREAM, base, 8);
	if (l6 >= 0) {
		snprintf(loc, sizeof loc, "[::1]:%d", base);
		expect("tcp6-listen", "inet6", "tcp", "LISTEN", loc,
		    "[::]:*", ino_of(l6));

		v6addr(&a6, base);
		c6 = socket(AF_INET6, SOCK_STREAM, 0);
		if (c6 >= 0 &&
		    connect(c6, (struct sockaddr *)&a6, sizeof a6) == 0 &&
		    (s6 = accept(l6, NULL, NULL)) >= 0) {
			int cp = local_port(c6);

			snprintf(loc, sizeof loc, "[::1]:%d", cp);
			snprintf(peer, sizeof peer, "[::1]:%d", base);
			expect("tcp6-client", "inet6", "tcp", "ESTAB", loc,
			    peer, ino_of(c6));
			expect("tcp6-server", "inet6", "tcp", "ESTAB", peer,
			    loc, ino_of(s6));
		} else {
			skip("tcp6-client", "connect/accept");
			skip("tcp6-server", "connect/accept");
		}
	} else {
		skip("tcp6-client", "no listener");
		skip("tcp6-server", "no listener");
	}

	/* --- UDP: bound is UNCONN, connected is ESTAB, same as the kernel's
	 *     TCP state numbers because UDP has no state machine of its own. */
	u4 = bind_v4("udp4-bound", SOCK_DGRAM, base + 2, 0);
	if (u4 >= 0) {
		snprintf(loc, sizeof loc, "127.0.0.1:%d", base + 2);
		ext_expect("udp4-bound", u4);
		expect("udp4-bound", "inet", "udp", "UNCONN", loc,
		    "0.0.0.0:*", ino_of(u4));
	}
	u6 = bind_v6("udp6-bound", SOCK_DGRAM, base + 2, 0);
	if (u6 >= 0) {
		snprintf(loc, sizeof loc, "[::1]:%d", base + 2);
		expect("udp6-bound", "inet6", "udp", "UNCONN", loc,
		    "[::]:*", ino_of(u6));
	}

	p1 = bind_v4("udp4-connected", SOCK_DGRAM, base + 3, 0);
	p2 = bind_v4("udp4-connected", SOCK_DGRAM, base + 4, 0);
	if (p1 >= 0 && p2 >= 0) {
		v4addr(&a4, base + 4);
		if (connect(p1, (struct sockaddr *)&a4, sizeof a4) == 0) {
			v4addr(&a4, base + 3);
			if (connect(p2, (struct sockaddr *)&a4,
			    sizeof a4) == 0) {
				snprintf(loc, sizeof loc, "127.0.0.1:%d",
				    base + 3);
				snprintf(peer, sizeof peer, "127.0.0.1:%d",
				    base + 4);
				expect("udp4-connected", "inet", "udp", "ESTAB",
				    loc, peer, ino_of(p1));
				expect("udp4-connected-peer", "inet", "udp",
				    "ESTAB", peer, loc, ino_of(p2));
			} else {
				skip("udp4-connected", "connect");
			}
		} else {
			skip("udp4-connected", "connect");
		}
	}

	/*
	 * --- A socket with a nonzero idiag_if, which is what --dev filters
	 *     on and the only thing that renders the %ifname suffix.
	 *
	 *     SO_BINDTODEVICE needs CAP_NET_RAW and everything here runs
	 *     unprivileged, so the device binding is obtained the other way:
	 *     a bind to a link-local-scope IPv6 address with sin6_scope_id
	 *     set makes the kernel put that ifindex in sk_bound_dev_if, and
	 *     no capability is involved. ff02::1 is the all-nodes multicast
	 *     address and lo is the one interface every machine has, so this
	 *     works without knowing anything about the machine's addressing.
	 *     Nothing joins a group and nothing is sent.
	 *
	 *     Without this the only dev-bound sockets on a machine are
	 *     whatever happens to be running on it, and the --dev assertions
	 *     would quietly test nothing on a quiet one.
	 */
	{
		unsigned loidx = if_nametoindex("lo");
		int fd = -1;

		if (loidx == 0) {
			skip("udp6-dev-lo", "if_nametoindex(lo)");
		} else if ((fd = socket(AF_INET6, SOCK_DGRAM, 0)) < 0) {
			skip("udp6-dev-lo", "socket");
		} else {
			memset(&a6, 0, sizeof a6);
			a6.sin6_family = AF_INET6;
			a6.sin6_port = htons((uint16_t)(base + 5));
			a6.sin6_scope_id = loidx;
			inet_pton(AF_INET6, "ff02::1", &a6.sin6_addr);
			if (bind(fd, (struct sockaddr *)&a6, sizeof a6) < 0) {
				skip("udp6-dev-lo", "bind");
				close(fd);
			} else {
				snprintf(loc, sizeof loc, "[ff02::1]%%lo:%d",
				    base + 5);
				expect("udp6-dev-lo", "inet6", "udp", "UNCONN",
				    loc, "[::]:*", ino_of(fd));
			}
		}
	}

	/* --- UNIX. sockv's local column is name:inode, because ss reports a
	 *     UNIX socket's inode in the column it labels Port. */
	snprintf(path, sizeof path, "%s/stream.sock", dir);
	snprintf(path2, sizeof path2, "%s/dgram.sock", dir);
	snprintf(abs1, sizeof abs1, "@sockv-probe-%d", base);
	snprintf(abs2, sizeof abs2, "@sockv-probe-seq-%d", base);
	snprintf(spaced, sizeof spaced, "@sockv probe %d spaced", base);

	ul = bind_unix("unix-path-listen", SOCK_STREAM, path, 8);
	if (ul >= 0) {
		unsigned long li = ino_of(ul);

		snprintf(loc, sizeof loc, "%s:%lu", path, li);
		expect("unix-path-listen", "unix", "u_str", "LISTEN", loc,
		    "*:0", li);

		uc = connect_unix("unix-pair", SOCK_STREAM, path);
		if (uc >= 0 && (us = accept(ul, NULL, NULL)) >= 0) {
			unsigned long ci = ino_of(uc), si = ino_of(us);

			/* An accepted socket inherits the listener's name; the
			 * connecting side never had one. */
			snprintf(loc, sizeof loc, "%s:%lu", path, si);
			snprintf(peer, sizeof peer, "*:%lu", ci);
			expect("unix-pair-server", "unix", "u_str", "ESTAB",
			    loc, peer, si);
			snprintf(loc, sizeof loc, "*:%lu", ci);
			snprintf(peer, sizeof peer, "*:%lu", si);
			expect("unix-pair-client", "unix", "u_str", "ESTAB",
			    loc, peer, ci);
		} else {
			skip("unix-pair-server", "connect/accept");
			skip("unix-pair-client", "connect/accept");
		}
	}

	ua = bind_unix("unix-abstract-listen", SOCK_STREAM, abs1, 8);
	if (ua >= 0) {
		unsigned long i = ino_of(ua);

		snprintf(loc, sizeof loc, "%s:%lu", abs1, i);
		expect("unix-abstract-listen", "unix", "u_str", "LISTEN", loc,
		    "*:0", i);
		ext_expect("unix-abstract-listen", ua);
		backlog_expect("unix-abstract-listen", ua, 8);
	}

	ud = bind_unix("unix-dgram", SOCK_DGRAM, path2, 0);
	if (ud >= 0) {
		unsigned long i = ino_of(ud);

		snprintf(loc, sizeof loc, "%s:%lu", path2, i);
		expect("unix-dgram", "unix", "u_dgr", "UNCONN", loc, "*:0", i);
	}

	uq = bind_unix("unix-seqpacket", SOCK_SEQPACKET, abs2, 8);
	if (uq >= 0) {
		unsigned long i = ino_of(uq);

		snprintf(loc, sizeof loc, "%s:%lu", abs2, i);
		expect("unix-seqpacket", "unix", "u_seq", "LISTEN", loc,
		    "*:0", i);
	}

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0) {
		unsigned long i0 = ino_of(sp[0]), i1 = ino_of(sp[1]);

		snprintf(loc, sizeof loc, "*:%lu", i0);
		snprintf(peer, sizeof peer, "*:%lu", i1);
		expect("unix-socketpair-a", "unix", "u_str", "ESTAB", loc,
		    peer, i0);
		ext_expect("unix-socketpair-a", sp[0]);
		expect("unix-socketpair-b", "unix", "u_str", "ESTAB", peer,
		    loc, i1);
	} else {
		skip("unix-socketpair-a", "socketpair");
		skip("unix-socketpair-b", "socketpair");
	}

	/*
	 * An abstract name with spaces in it. A row carrying one cannot be
	 * matched field by field -- in sockv's output or in ss's -- so the
	 * harness looks for the name as a substring instead, and the README
	 * says what that means for anyone parsing either program's output.
	 */
	{
		int fd = bind_unix("unix-spaced", SOCK_STREAM, spaced, 8);

		if (fd >= 0)
			printf("SPACED %s:%lu\n", spaced, ino_of(fd));
	}

	printf("READY\n");
	fflush(stdout);
	sleep((unsigned)secs);
	if (ul >= 0) unlink(path);
	if (ud >= 0) unlink(path2);
	return 0;
}

int main(int argc, char **argv)
{
	FILE *f;
	int r;

	if (argc == 5 && !strcmp(argv[1], "hold"))
		return hold(atoi(argv[2]), argv[3], atoi(argv[4]));
	if (argc != 4 || strcmp(argv[1], "emit")) {
		fprintf(stderr, "usage: %s emit CASE FILE\n"
		    "       %s hold PORT DIR SECONDS\n", argv[0], argv[0]);
		return 2;
	}
	r = build(argv[2]);
	if (r) return r;

	f = fopen(argv[3], "wb");
	if (!f) {
		fprintf(stderr, "probe: %s: %s\n", argv[3], strerror(errno));
		return 1;
	}
	if (fwrite(B, 1, L, f) != L || fclose(f)) {
		fprintf(stderr, "probe: %s: write failed\n", argv[3]);
		return 1;
	}
	return 0;
}
