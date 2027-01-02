/* Freestanding AArch64 Darwin diagnostic for the Sagit RAM-root launchd.
 *
 * Read-only: opens storage O_RDONLY, never writes, mounts or changes policy.
 * Reads only LBA1 (GPT header) and the primary GPT entry array; never reads
 * partition content. Exit code is 0 on success, nonzero on any failure.
 */
typedef unsigned long u64;

#define SYS_EXIT 1
#define SYS_WRITE 4
#define SYS_OPEN 5
#define SYS_CLOSE 6
#define SYS_IOCTL 54
#define SYS_PREAD 153
#define SYS_POLL 230

#define O_RDONLY 0
#define O_CONSOLE 6 /* O_RDWR|O_NONBLOCK, as used by launchd */

#define DKIOCGETBLOCKSIZE 0x40046418UL
#define DKIOCGETBLOCKCOUNT 0x40086419UL
#define DKIOCISWRITABLE 0x4004641dUL
#define DKIOCGETBASE 0x40086449UL

#define WANT_BLOCKSIZE 4096U
#define WANT_BLOCKCOUNT_64G 13895680ULL /* 415f884 */
#define WANT_BLOCKCOUNT_128G 29515776ULL /* 1f5d8ec */
#define DISK_MAX 15
#define PROBE_TRIES 5
#define PROBE_DELAY_MS 100

#define GPT_SIG 0x5452415020494645ULL /* "EFI PART" */

struct gpt_hdr {
	unsigned long long sig;
	unsigned int rev;
	unsigned int hdr_size;
	unsigned int hdr_crc;
	unsigned int reserved;
	unsigned long long cur_lba;
	unsigned long long bak_lba;
	unsigned long long first_usable;
	unsigned long long last_usable;
	unsigned char guid[16];
	unsigned long long ent_lba;
	unsigned int ent_n;
	unsigned int ent_sz;
	unsigned int ent_crc;
} __attribute__((packed));

struct gpt_ent {
	unsigned char type_guid[16];
	unsigned char part_guid[16];
	unsigned long long first_lba;
	unsigned long long last_lba;
	unsigned long long attrs;
	unsigned char name[72];
} __attribute__((packed));

static long g_con = 1;
static unsigned char g_sec[4096] __attribute__((aligned(4096)));

/* Single syscall stub: x16 number, x0..x3 args, carry set => negate errno. */
static long syscall4(long num, long a, long b, long c, long d)
{
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x16 __asm__("x16") = num;
	__asm__ volatile("svc #0x80\n b.cc 1f\n neg x0, x0\n1:"
	    : "+r"(x0), "+r"(x1) : "r"(x2), "r"(x3), "r"(x16) : "cc", "memory");
	return x0;
}

static void write_buf(const char *s, u64 n)
{
	if (n != 0) {
		syscall4(SYS_WRITE, g_con, (long)s, (long)n, 0);
	}
}

static void say(const char *s)
{
	u64 n = 0;
	while (s[n]) {
		n++;
	}
	write_buf(s, n);
}

static void say_num(long long v)
{
	char b[24];
	int i = 0;
	if (v < 0) {
		write_buf("-", 1);
		v = -v;
	}
	if (v == 0) {
		b[i++] = '0';
	}
	while (v > 0 && i < (int)sizeof(b)) {
		b[i++] = (char)('0' + (int)(v % 10));
		v /= 10;
	}
	while (i > 0) {
		write_buf(&b[--i], 1);
	}
}

static void say_hex(unsigned long long v, int digits)
{
	static const char hx[] = "0123456789abcdef";
	char b[16];
	int i;
	if (digits > 16) {
		digits = 16;
	}
	for (i = 0; i < digits; i++) {
		b[digits - 1 - i] = hx[(int)((v >> (i * 4)) & 15ULL)];
	}
	write_buf(b, (u64)digits);
}

static unsigned int crc32(const unsigned char *p, u64 n)
{
	unsigned int crc = 0xffffffffu;
	u64 i;
	int k;
	for (i = 0; i < n; i++) {
		crc ^= p[i];
		for (k = 0; k < 8; k++) {
			crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
		}
	}
	return crc ^ 0xffffffffu;
}

static void make_path(char *p, int disk, int slice)
{
	const char *pre = "/dev/rdisk";
	int n = 0;
	while (pre[n]) {
		p[n] = pre[n];
		n++;
	}
	if (disk >= 10) {
		p[n++] = (char)('0' + disk / 10);
	}
	p[n++] = (char)('0' + disk % 10);
	if (slice > 0) {
		p[n++] = 's';
		if (slice >= 10) {
			p[n++] = (char)('0' + slice / 10);
		}
		p[n++] = (char)('0' + slice % 10);
	}
	p[n] = 0;
}

static void sleep_ms(long ms)
{
	syscall4(SYS_POLL, 0, 0, ms, 0);
}

static void finish(long dfd, int code)
{
	if (dfd >= 0) {
		syscall4(SYS_CLOSE, dfd, 0, 0, 0);
	}
	say("ufsbsd: result=");
	say(code == 0 ? "PASS\n" : "FAIL\n");
	syscall4(SYS_EXIT, code, 0, 0, 0);
	for (;;) {
	}
}

void main_user(void)
{
	long con;
	int disk = -1;
	long dfd = -1;
	unsigned int bs = 0;
	unsigned long long bc = 0;
	int wr = -1;
	int attempt, i;

	con = syscall4(SYS_OPEN, (long)"/dev/console", O_CONSOLE, 0, 0);
	if (con >= 0) {
		g_con = con;
	}
	say("ufsbsd: start\n");

	/* Bounded whole-device probe: /dev/rdisk0..15, geometry match only. */
	for (attempt = 1; attempt <= PROBE_TRIES && disk < 0; attempt++) {
		int opened = 0;
		for (i = 0; i <= DISK_MAX; i++) {
			char path[24];
			unsigned int b = 0;
			unsigned long long c = 0;
			int w = -1;
			long f, r1, r2, r3;

			make_path(path, i, 0);
			f = syscall4(SYS_OPEN, (long)path, O_RDONLY, 0, 0);
			if (f < 0) {
				continue;
			}
			opened++;
			r1 = syscall4(SYS_IOCTL, f, (long)DKIOCGETBLOCKSIZE, (long)&b, 0);
			r2 = syscall4(SYS_IOCTL, f, (long)DKIOCGETBLOCKCOUNT, (long)&c, 0);
			r3 = syscall4(SYS_IOCTL, f, (long)DKIOCISWRITABLE, (long)&w, 0);
			if (r1 != 0 || r2 != 0 || r3 != 0) {
				say("ufsbsd: rdisk");
				say_num(i);
				say(" ioctl fail ");
				say_num(r1);
				say(" ");
				say_num(r2);
				say(" ");
				say_num(r3);
				say("\n");
				syscall4(SYS_CLOSE, f, 0, 0, 0);
				continue;
			}
			say("ufsbsd: rdisk");
			say_num(i);
			say(" bs=");
			say_num((long long)b);
			say(" bc=");
			say_num((long long)c);
			say(" wr=");
			say_num(w);
			say("\n");
			if (b == WANT_BLOCKSIZE &&
			    (c == WANT_BLOCKCOUNT_64G || c == WANT_BLOCKCOUNT_128G)) {
				disk = i;
				dfd = f;
				bs = b;
				bc = c;
				wr = w;
				break;
			}
			syscall4(SYS_CLOSE, f, 0, 0, 0);
		}
		if (disk < 0) {
			say("ufsbsd: probe ");
			say_num(attempt);
			say(" opened=");
			say_num(opened);
			say(" no match\n");
			if (attempt < PROBE_TRIES) {
				sleep_ms(PROBE_DELAY_MS);
			}
		}
	}

	if (disk < 0) {
		say("ufsbsd: FAIL no matching device after ");
		say_num(PROBE_TRIES);
		say(" probes\n");
		finish(dfd, 1);
	}

	say("ufsbsd: matched rdisk");
	say_num(disk);
	say(" bs=");
	say_num((long long)bs);
	say(" bc=");
	say_num((long long)bc);
	say(" wr=");
	say_num(wr);
	say("\n");

	if (wr != 0) {
		say("ufsbsd: FAIL whole device writable wr=");
		say_num(wr);
		say("\n");
		finish(dfd, 1);
	}
	if (bc < 3ULL) {
		say("ufsbsd: FAIL device too small bc=");
		say_num((long long)bc);
		say("\n");
		finish(dfd, 1);
	}
	if (((u64)g_sec & 4095UL) != 0) {
		say("ufsbsd: FAIL buffer not 4096-aligned\n");
		finish(dfd, 1);
	}

	/* GPT header at LBA1 (offset 4096): exact 4096-byte pread. */
	{
		long n;
		struct gpt_hdr *h;
		unsigned int stored_crc, calc_crc;
		unsigned long long ent_lba, first_usable, last_usable;
		unsigned int ent_n, ent_sz, stored_arr_crc;
		unsigned long long arr_bytes, arr_blocks;
		const struct gpt_ent *e;
		unsigned long long first, last, exp_blocks, exp_base;
		int idx = -1;

		n = syscall4(SYS_PREAD, dfd, (long)g_sec, 4096, 4096);
		if (n != 4096) {
			say("ufsbsd: FAIL pread lba1 n=");
			say_num(n);
			say("\n");
			finish(dfd, 1);
		}
		h = (struct gpt_hdr *)g_sec;
		if (h->sig != GPT_SIG) {
			say("ufsbsd: FAIL gpt sig=0x");
			say_hex(h->sig, 16);
			say("\n");
			finish(dfd, 1);
		}
		if (h->hdr_size < 92 || h->hdr_size > 4096) {
			say("ufsbsd: FAIL hdr_size=");
			say_num(h->hdr_size);
			say("\n");
			finish(dfd, 1);
		}
		stored_crc = h->hdr_crc;
		h->hdr_crc = 0;
		calc_crc = crc32(g_sec, h->hdr_size);
		h->hdr_crc = stored_crc;
		if (calc_crc != stored_crc) {
			say("ufsbsd: FAIL hdr crc calc=0x");
			say_hex(calc_crc, 8);
			say(" stored=0x");
			say_hex(stored_crc, 8);
			say("\n");
			finish(dfd, 1);
		}
		say("ufsbsd: gpt hdr ok size=");
		say_num(h->hdr_size);
		say(" crc=0x");
		say_hex(calc_crc, 8);
		say("\n");

		ent_lba = h->ent_lba;
		ent_n = h->ent_n;
		ent_sz = h->ent_sz;
		stored_arr_crc = h->ent_crc;
		first_usable = h->first_usable;
		last_usable = h->last_usable;

		if (h->cur_lba != 1 || h->bak_lba < 1 || h->bak_lba >= bc ||
		    h->first_usable > h->last_usable || h->last_usable >= bc) {
			say("ufsbsd: FAIL hdr geometry cur=");
			say_num((long long)h->cur_lba);
			say(" bak=");
			say_num((long long)h->bak_lba);
			say(" usable=");
			say_num((long long)h->first_usable);
			say("..");
			say_num((long long)h->last_usable);
			say(" bc=");
			say_num((long long)bc);
			say("\n");
			finish(dfd, 1);
		}

		/* Entry array must fit one 4096-byte block and lie in range. */
		arr_bytes = (unsigned long long)ent_n * (unsigned long long)ent_sz;
		if (ent_n < 1 || ent_sz < 128 || arr_bytes < 128ULL || arr_bytes > 4096ULL) {
			say("ufsbsd: FAIL entry array n=");
			say_num(ent_n);
			say(" sz=");
			say_num(ent_sz);
			say(" bytes=");
			say_num((long long)arr_bytes);
			say("\n");
			finish(dfd, 1);
		}
		arr_blocks = (arr_bytes + 4095ULL) / 4096ULL;
		if (ent_lba < 2ULL || ent_lba >= bc || ent_lba + arr_blocks > bc) {
			say("ufsbsd: FAIL entry array lba=");
			say_num((long long)ent_lba);
			say(" blocks=");
			say_num((long long)arr_blocks);
			say(" bc=");
			say_num((long long)bc);
			say("\n");
			finish(dfd, 1);
		}

		/* Read the primary entry array block; exact 4096-byte pread. */
		n = syscall4(SYS_PREAD, dfd, (long)g_sec, 4096, (long)(ent_lba * 4096ULL));
		if (n != 4096) {
			say("ufsbsd: FAIL pread entries n=");
			say_num(n);
			say("\n");
			finish(dfd, 1);
		}
		calc_crc = crc32(g_sec, arr_bytes);
		if (calc_crc != stored_arr_crc) {
			say("ufsbsd: FAIL arr crc calc=0x");
			say_hex(calc_crc, 8);
			say(" stored=0x");
			say_hex(stored_arr_crc, 8);
			say("\n");
			finish(dfd, 1);
		}
		say("ufsbsd: gpt array ok lba=");
		say_num((long long)ent_lba);
		say(" n=");
		say_num(ent_n);
		say(" sz=");
		say_num(ent_sz);
		say(" crc=0x");
		say_hex(calc_crc, 8);
		say("\n");

		for (i = 0; i < (int)ent_n; i++) {
			const struct gpt_ent *ent =
			    (const struct gpt_ent *)(g_sec + (u64)i * ent_sz);
			int k, nz = 0;
			for (k = 0; k < 16; k++) {
				if (ent->type_guid[k] != 0) {
					nz = 1;
					break;
				}
			}
			if (nz) {
				idx = i;
				break;
			}
		}
		if (idx < 0) {
			say("ufsbsd: FAIL no nonempty gpt entry\n");
			finish(dfd, 1);
		}
		e = (const struct gpt_ent *)(g_sec + (u64)idx * ent_sz);
		first = e->first_lba;
		last = e->last_lba;
		if (first < first_usable || last > last_usable || first > last || last >= bc) {
			say("ufsbsd: FAIL entry geometry first=");
			say_num((long long)first);
			say(" last=");
			say_num((long long)last);
			say(" usable=");
			say_num((long long)first_usable);
			say("..");
			say_num((long long)last_usable);
			say("\n");
			finish(dfd, 1);
		}
		exp_blocks = last - first + 1ULL;
		exp_base = first * 4096ULL;
		say("ufsbsd: gpt entry ");
		say_num(idx + 1);
		say(" lba=");
		say_num((long long)first);
		say("..");
		say_num((long long)last);
		say(" blocks=");
		say_num((long long)exp_blocks);
		say(" base=");
		say_num((long long)exp_base);
		say("\n");

		/* Verify the matching /dev/rdiskNsN slice, read-only, no data reads. */
		{
			char spath[24];
			long sfd, r1, r2, r3;
			unsigned long long sbc = 0, sbase = 0;
			int swr = -1;

			make_path(spath, disk, idx + 1);
			sfd = syscall4(SYS_OPEN, (long)spath, O_RDONLY, 0, 0);
			if (sfd < 0) {
				say("ufsbsd: FAIL open ");
				say(spath);
				say(" rc=");
				say_num(sfd);
				say("\n");
				finish(dfd, 1);
			}
			r1 = syscall4(SYS_IOCTL, sfd, (long)DKIOCGETBLOCKCOUNT, (long)&sbc, 0);
			r2 = syscall4(SYS_IOCTL, sfd, (long)DKIOCGETBASE, (long)&sbase, 0);
			r3 = syscall4(SYS_IOCTL, sfd, (long)DKIOCISWRITABLE, (long)&swr, 0);
			syscall4(SYS_CLOSE, sfd, 0, 0, 0);
			if (r1 != 0 || r2 != 0 || r3 != 0) {
				say("ufsbsd: FAIL slice ioctl ");
				say_num(r1);
				say(" ");
				say_num(r2);
				say(" ");
				say_num(r3);
				say("\n");
				finish(dfd, 1);
			}
			say("ufsbsd: ");
			say(spath);
			say(" bc=");
			say_num((long long)sbc);
			say(" base=");
			say_num((long long)sbase);
			say(" wr=");
			say_num(swr);
			say("\n");
			if (sbc != exp_blocks) {
				say("ufsbsd: FAIL slice bc want=");
				say_num((long long)exp_blocks);
				say("\n");
				finish(dfd, 1);
			}
			if (sbase != exp_base) {
				say("ufsbsd: FAIL slice base want=");
				say_num((long long)exp_base);
				say("\n");
				finish(dfd, 1);
			}
			if (swr != 0) {
				say("ufsbsd: FAIL slice writable wr=");
				say_num(swr);
				say("\n");
				finish(dfd, 1);
			}
		}
	}

	finish(dfd, 0);
}
