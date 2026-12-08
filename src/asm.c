#include "asm.h"

t_bit_log_entry	*g_bit_log_entries = NULL;
int				g_bit_log_len = 0;
int				g_bit_log_cap = 0;

static const char *R64[] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                             "r8","r9","r10","r11","r12","r13","r14","r15"};
static const char *R32[] = {"eax","ecx","edx","ebx","esp","ebp","esi","edi",
                             "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"};
static const char *R8L[] = {"al","cl","dl","bl"};                                   /* index 0-3 */
static const char *R8H[] = {"r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"}; /* index 8-15 */

int asm_ensure_label_cap(t_asm *a, int needed)
{
	int		new_cap;
	t_lbl	*new_arr;

	if (needed <= a->cap_labels)
		return (0);
	new_cap = a->cap_labels > 0 ? a->cap_labels * 2 : 1024;
	while (new_cap < needed)
		new_cap *= 2;
	new_arr = realloc(a->labels, sizeof(t_lbl) * (size_t)new_cap);
	if (!new_arr)
		return (-1);
	a->labels = new_arr;
	a->cap_labels = new_cap;
	return (0);
}

int asm_ensure_fixup_cap(t_asm *a, int needed)
{
	int		new_cap;
	t_fix	*new_arr;

	if (needed <= a->cap_fixups)
		return (0);
	new_cap = a->cap_fixups > 0 ? a->cap_fixups * 2 : 2048;
	while (new_cap < needed)
		new_cap *= 2;
	new_arr = realloc(a->fixups, sizeof(t_fix) * (size_t)new_cap);
	if (!new_arr)
		return (-1);
	a->fixups = new_arr;
	a->cap_fixups = new_cap;
	return (0);
}

int bit_log_push(size_t off, int bit, const char *name)
{
	int				new_cap;
	t_bit_log_entry	*new_arr;
	t_bit_log_entry	*entry;

	if (g_bit_log_len >= g_bit_log_cap)
	{
		new_cap = g_bit_log_cap > 0 ? g_bit_log_cap * 2 : 8192;
		new_arr = realloc(g_bit_log_entries, sizeof(t_bit_log_entry) * (size_t)new_cap);
		if (!new_arr)
			return (-1);
		g_bit_log_entries = new_arr;
		g_bit_log_cap = new_cap;
	}
	entry = &g_bit_log_entries[g_bit_log_len++];
	entry->off = off;
	entry->bit = bit;
	if (name)
	{
		strncpy(entry->name, name, sizeof(entry->name) - 1);
		entry->name[sizeof(entry->name) - 1] = '\0';
	}
	else
		entry->name[0] = '\0';
	return (0);
}

void bit_log_reset(void)
{
	g_bit_log_len = 0;
}

static void asm_free_heap(t_asm *a)
{
	free(a->labels);
	a->labels = NULL;
	a->nlabels = 0;
	a->cap_labels = 0;

	free(a->fixups);
	a->fixups = NULL;
	a->nfixups = 0;
	a->cap_fixups = 0;
}

/* ── tokeniseur ─────────────────────────────────────────────────── */
static int	tokenize(const char *line, char toks[][64], int max)
{
	const char	*p = line;
	int			n = 0;
	int			i;

	while (*p && *p != ';' && *p != '\n')
	{
		while (*p == ' ' || *p == '\t') p++;
		if (!*p || *p == ';' || *p == '\n') break;
		if (*p == ',') { p++; continue; }
		if (*p == '"')
		{
			char tmp[64]; i = 0; tmp[i++] = '"'; p++;
			while (*p && *p != '"' && i < 62) tmp[i++] = *p++;
			if (*p == '"') { tmp[i++] = '"'; p++; }
			tmp[i] = '\0';
			if (n < max) { strncpy(toks[n++], tmp, 63); toks[n - 1][63] = '\0'; }
			continue;
		}
		if (*p == '[')
		{
			char tmp[64]; i = 0; tmp[i++] = '['; p++;
			while (*p && *p != ']' && i < 62) tmp[i++] = tolower((unsigned char)*p++);
			if (*p == ']') { tmp[i++] = ']'; p++; }
			tmp[i] = '\0';
			if (n < max) { strncpy(toks[n++], tmp, 63); toks[n - 1][63] = '\0'; }
			continue;
		}
		if (*p)
		{
			char tmp[64]; i = 0;
			while (*p && *p != ' ' && *p != '\t' && *p != ',' && *p != '[' && *p != ']' && *p != ';' && *p != '\n' && i < 63)
				tmp[i++] = *p++;
			tmp[i] = '\0';
			if (i > 0 && n < max)
			{
				int j = 0;
				while (tmp[j]) { toks[n][j] = tolower((unsigned char)tmp[j]); j++; }
				toks[n][j] = '\0';
				n++;
			}
		}
	}
	return n;
}

static int preg(const char *s, t_reg *r, int *sz)
{
    int i;
    for (i = 0; i < 16; i++) {
        if (!strcmp(s,R64[i])) { *r=(t_reg)i; *sz=64; return 1; }
        if (!strcmp(s,R32[i])) { *r=(t_reg)i; *sz=32; return 1; }
    }
    for (i = 0; i < 4; i++)
        if (!strcmp(s,R8L[i])) { *r=(t_reg)i; *sz=8; return 1; }
    for (i = 0; i < 8; i++)
        if (!strcmp(s,R8H[i])) { *r=(t_reg)(i+8); *sz=8; return 1; }
    return 0;
}

const char *reg_name(t_reg r, int size)
{
    if (size == 32) return (R32[r]);
    if (size == 64) return (R64[r]);
    return ("?");
}

/* ── symboles ───────────────────────────────────────────────────── */
static int64_t	sym(t_asm *a, const char *n)
{
	int i;

	if (!strcmp(n,"prot_addr"))
		return (int64_t)(a->crypto->text_vaddr & ~(uint64_t)0xFFF);
	if (!strcmp(n,"prot_size"))
		return (int64_t)(((a->crypto->text_vaddr & 0xFFF)
				+ a->crypto->text_len + 0xFFF) & ~(size_t)0xFFF);
	if (!strcmp(n,"text_vaddr"))  return (int64_t)a->crypto->text_vaddr;
	if (!strcmp(n,"text_len"))    return (int64_t)a->crypto->text_len;
	if (!strcmp(n,"key_mask"))    return (int64_t)(a->crypto->key_len - 1);
	if (!strcmp(n, "stub_load_vaddr")) return (int64_t)a->crypto->stub_load_vaddr;
	for (i = a->nlabels - 1; i >= 0; i--)
		if (!strcmp(a->labels[i].name, n)) return (int64_t)a->labels[i].off;
	return -1;
}

void deflabel(t_asm *a, const char *name)
{
    if (asm_ensure_label_cap(a, a->nlabels + 1) < 0)
    {
        fprintf(stderr, "asm: ERREUR allocation label '%s'\n", name);
        exit(1);
    }
    strncpy(a->labels[a->nlabels].name, name, 63);
    a->labels[a->nlabels].name[63] = '\0';
    a->labels[a->nlabels].off = a->out->e.len + a->label_base_offset;
    a->nlabels++;
}

void addfixup(t_asm *a, const char *name, size_t off, size_t end, int is_rel8)
{
    if (asm_ensure_fixup_cap(a, a->nfixups + 1) < 0)
    {
        fprintf(stderr, "asm: ERREUR allocation fixup '%s'\n", name);
        exit(1);
    }
    a->fixups[a->nfixups].off = off + a->label_base_offset;
    a->fixups[a->nfixups].end = end + a->label_base_offset;
    a->fixups[a->nfixups].is_rel8 = is_rel8;
    strncpy(a->fixups[a->nfixups].name, name, 63);
    a->fixups[a->nfixups].name[63] = '\0';
    a->nfixups++;
}

int assemble_source(t_asm *a, const char *src)
{
    char    toks[8][64];
    char    line[256];
    int     n, llen, tok0len;
    const char *p;

    p = src;
    while (*p)
    {
        const char *start = p;
        while (*p && *p != '\n') p++;
        llen = (int)(p - start);
        if (*p == '\n') p++;
        if (llen <= 0 || llen > 255) continue;

        strncpy(line, start, (size_t)llen);
        line[llen] = '\0';

		static int g_dbg_line_count = 0;
		g_dbg_line_count++;
		if (strstr(line, "864") || g_dbg_line_count <= 5)
			fprintf(stderr, "[DBG3] ligne #%d = '%s'\n", g_dbg_line_count, line);

        memset(toks, 0, sizeof(toks));
        n = tokenize(line, toks, 8);

		if (n > 0 && strstr(line, "864"))
		{
			fprintf(stderr, "[DBG4] tokenize de '%s' -> n=%d : ", line, n);
			for (int k = 0; k < n; k++)
				fprintf(stderr, "toks[%d]='%s' ", k, toks[k]);
			fprintf(stderr, "\n");
		}

        if (n == 0) continue;
        tok0len = (int)strlen(toks[0]);
        if (tok0len > 1 && toks[0][tok0len - 1] == ':')
        {
            toks[0][tok0len - 1] = '\0';
            deflabel(a, toks[0]);
            if (ainstr(a, toks + 1, n - 1) < 0)
                return (-1);
            continue;
        }
        if (ainstr(a, toks, n) < 0)
        {
            fprintf(stderr, "asm: ");
            for (int i = 0; i < n; i++)
                fprintf(stderr, "%s ", toks[i]);
            fprintf(stderr, "\n");
            return (-1);
        }
    }
    return (0);
}

static int equalize_sizes(t_asm *a, t_polyctx *ctx, t_polyblock *blk)
{
    size_t max_len;
    t_block_variant *shorter;
    int is_cipher_shorter;
    char junk_directive[64];
    char *new_src;
    size_t pad;

    if (blk->ciphertext.bytecode_len == blk->plaintext.bytecode_len)
    {
        blk->final_size = blk->ciphertext.bytecode_len;
        return (0);
    }

    if (blk->ciphertext.bytecode_len < blk->plaintext.bytecode_len)
    {
        shorter = &blk->ciphertext;
        is_cipher_shorter = 1;
        max_len = blk->plaintext.bytecode_len;
    }
    else
    {
        shorter = &blk->plaintext;
        is_cipher_shorter = 0;
        max_len = blk->ciphertext.bytecode_len;
    }
    pad = max_len - shorter->bytecode_len;

    snprintf(junk_directive, sizeof(junk_directive), "_junk %zu\n", pad);
    new_src = malloc(strlen(shorter->src) + strlen(junk_directive) + 1);
    if (!new_src)
        return (-1);
    strcpy(new_src, shorter->src);
    strcat(new_src, junk_directive);
    free(shorter->src);
    shorter->src = new_src;

    a->nlabels = shorter->label_range_start;
	a->nfixups = shorter->fixup_range_start;
	g_bit_log_len = shorter->bitlog_range_start;
	a->key_index = shorter->key_index_before;
	free(shorter->bytecode);
	shorter->bytecode = NULL;

	if (resolve_variant(a, ctx, blk, shorter, is_cipher_shorter) < 0)
		return (-1);

    if (shorter->bytecode_len != max_len)
    {
        fprintf(stderr, "polyblock: _JUNK n'a pas produit la taille exacte attendue "
                "(%zu vs %zu) pour '%s'\n", shorter->bytecode_len, max_len, blk->identifier);
        return (-1);
    }

    blk->final_size = max_len;
    return (0);
}

static void apply_offset_shift(t_asm *a, t_block_variant *variant, size_t final_offset)
{
    int i;

    for (i = variant->label_range_start; i < variant->label_range_end; i++)
        a->labels[i].off += final_offset;
    for (i = variant->fixup_range_start; i < variant->fixup_range_end; i++)
    {
        a->fixups[i].off += final_offset;
        a->fixups[i].end += final_offset;
    }
    for (i = variant->bitlog_range_start; i < variant->bitlog_range_end; i++)
        g_bit_log_entries[i].off += final_offset;
}

int polyblock_resolve_sizes(t_asm *a, t_polyctx *ctx, size_t initial_position,
        t_format_backend *backend)
{
    t_polyblock **order;
    int         n_order;
    size_t      position;
    int         i;

    order = calloc((size_t)MAX_POLYBLOCKS, sizeof(t_polyblock *));
    if (!order)
        return (-1);
    if (polyblock_topo_sort(ctx, order, &n_order) < 0)
    {
        free(order);
        return (-1);
    }

    position = initial_position;
    for (i = 0; i < n_order; i++)
    {
        t_polyblock *blk = order[i];

        if (substitute_decrypt_slots(ctx, &blk->ciphertext, backend) < 0)
        {
            free(order);
            return (-1);
        }
        if (substitute_decrypt_slots(ctx, &blk->plaintext, backend) < 0)
        {
            free(order);
            return (-1);
        }

        if (resolve_variant(a, ctx, blk, &blk->ciphertext, 1) < 0)
        {
            free(order);
            return (-1);
        }
        if (resolve_variant(a, ctx, blk, &blk->plaintext, 0) < 0)
        {
            free(order);
            return (-1);
        }

        if (equalize_sizes(a, ctx, blk) < 0)
        {
            free(order);
            return (-1);
        }

        fprintf(stderr, "[DUMP] block '%s': ciphertext len=%zu, plaintext len=%zu\n",
                blk->identifier, blk->ciphertext.bytecode_len, blk->plaintext.bytecode_len);
        fprintf(stderr, "  ciphertext: ");
        for (size_t k = 0; k < blk->ciphertext.bytecode_len; k++)
            fprintf(stderr, "%02x ", blk->ciphertext.bytecode[k]);
        fprintf(stderr, "\n  plaintext:  ");
        for (size_t k = 0; k < blk->plaintext.bytecode_len; k++)
            fprintf(stderr, "%02x ", blk->plaintext.bytecode[k]);
        fprintf(stderr, "\n");

        apply_offset_shift(a, &blk->ciphertext, position);
        apply_offset_shift(a, &blk->plaintext, position);

        blk->final_offset = position;
        position += blk->final_size;
    }
    free(order);
    return (0);
}

/* ── parse memoire [base+idx] ou [label] ──────────────────────── */
static int32_t g_pmem_disp32 = 0;

static int pmem(const char *tok, t_reg *base, t_reg *idx, char *lbl, int8_t *disp)
{
    char inner[64];
    char *plus, *minus;
    t_reg r;
    int sz;
    long long val;

    if (tok[0] != '[') return 0;
    strncpy(inner, tok + 1, 63);
    inner[63] = '\0';
    int n = (int)strlen(inner);
    if (n > 0 && inner[n - 1] == ']') inner[n - 1] = '\0';

    char *dst = inner;
    for (char *src = inner; *src; src++) {
        if (*src != ' ') *dst++ = *src;
    }
    *dst = '\0';

    plus = strchr(inner, '+');
    if (plus)
    {
        *plus = '\0';
        if (!preg(inner, base, &sz)) return 0;
        if (preg(plus + 1, idx, &sz))
            return 1;
        val = strtoll(plus + 1, NULL, 0);
        if (val >= -128 && val <= 127)
        {
            *disp = (int8_t)val;
            return 4;
        }
        g_pmem_disp32 = (int32_t)val;
        return 5;
    }

    minus = strchr(inner, '-');
    if (minus && minus != inner)
    {
        *minus = '\0';
        if (preg(inner, base, &sz))
        {
            val = -strtoll(minus + 1, NULL, 0);
            if (val >= -128 && val <= 127)
            {
                *disp = (int8_t)val;
                return 4;
            }
            g_pmem_disp32 = (int32_t)val;
            return 5;
        }
        *minus = '-';
    }

    if (preg(inner, &r, &sz)) { *base = r; return 3; }
    strncpy(lbl, inner, 63);
    lbl[63] = '\0';
    return 2;
}

static void lea_label(t_asm *a, t_reg dst, const char *label)
{
    size_t patch;

    emit_lea_rip(&a->out->e, dst, &patch);
    addfixup(a, label, patch, patch + 4, 0);
}

static uint8_t jcc_opcode(const char *m)
{
    if (!strcmp(m,"jne")||!strcmp(m,"jnz")) return 0x75;
    if (!strcmp(m,"je") ||!strcmp(m,"jz"))  return 0x74;
    if (!strcmp(m,"jl") ||!strcmp(m,"jnge"))return 0x7C;
    if (!strcmp(m,"jg") ||!strcmp(m,"jnle"))return 0x7F;
    if (!strcmp(m,"jle")||!strcmp(m,"jng")) return 0x7E;
    if (!strcmp(m,"jge")||!strcmp(m,"jnl")) return 0x7D;
    if (!strcmp(m,"jae")||!strcmp(m,"jnb")) return 0x73;
    if (!strcmp(m,"jbe")||!strcmp(m,"jna")) return 0x76;
	if (!strcmp(m,"jb") ||!strcmp(m,"jnae")||!strcmp(m,"jc")) return 0x72;
    return 0;
}

static void log_bit(t_asm *a, const char *name, size_t off, int bit)
{
    if (!a->key_sync_enabled)
        return;
    if (bit_log_push(off, bit, name) < 0)
    {
        fprintf(stderr, "asm: ERREUR allocation g_bit_log\n");
        return;
    }
    a->key_index++;
}

int	ainstr(t_asm *a, char toks[][64], int n)
{
	unsigned int		lsb_value;
	t_reg	r1, r2, base, idx;
	int		s1, s2;
	int64_t	val;
	char	lbl[64];
	int		mt;
	int8_t d8 = 0;
	uint8_t op;

	if (n >= 1 && strstr(toks[n-1], "864"))
    fprintf(stderr, "[DBG5] ainstr appelee avec toks[0]='%s' toks[n-1]='%s' n=%d\n",
            toks[0], toks[n-1], n);

	if (n == 0) return 0;
	base = idx = REG_RAX; s1 = s2 = 0; lbl[0] = '\0';
	lsb_value = a->crypto->key[(a->key_index / 8) % a->crypto->key_len] & (0x01 << (a->key_index % 8));
	if (!strcmp(toks[0], "syscall"))
		{ emit_syscall(&a->out->e); return 0; }
	if (!strcmp(toks[0], "rtdsc"))
		{ emit_rdtsc(&a->out->e); return 0; }
	if (n == 2 && (op = jcc_opcode(toks[0])))
	{
		uint8_t bytes[2] = { (uint8_t)(op ^ 1), 5 };
		size_t dummy;
		emit_raw(&a->out->e, bytes, 2);
		emit_jmp_rel32(&a->out->e, &dummy);
		addfixup(a, toks[1], dummy, dummy + 4, 0);
		return 0;
	}
	if (!strcmp(toks[0], "ret") && n == 1)
	{
		emit_ret(&a->out->e);
		return 0;
	}
	if (!strcmp(toks[0], "break") && n == 1)
	{
		emit_int3(&a->out->e);
		return 0;
	}
	if (!strcmp(toks[0], "call") && n == 2)
	{
		if (toks[1][0] == 'r' && preg(toks[1], &r1, &s1))
		{
			if (s1 == 64)
			{
				emit_call_indirect_reg(&a->out->e, r1);
				return 0;
			}
		}
		else if (toks[1][0] == '[')
		{
			mt = pmem(toks[1], &base, &idx, lbl, &d8);
			if (mt == 1)
			{
				emit_call_indirect_sib(&a->out->e, base, idx, 1, 0);
				return 0;
			}
			else if (mt == 2)
			{
				emit_call_indirect_mem(&a->out->e, 0);
				return 0;
			}
			else if (mt == 3)
			{
				emit_call_indirect_sib(&a->out->e, base, 4, 1, 0);
				return 0;
			}
			else if (mt == 4)
			{
				emit_call_indirect_sib(&a->out->e, base, 4, 1, d8);
				return 0;
			}
		}
		else
		{
			size_t	rip_patch;
			size_t	after_lea;
			size_t	jmp_disp;
			size_t	after_call_sim;

			emit_lea_rip(&a->out->e, REG_RAX, &rip_patch);
			after_lea = rip_patch + 4;
			emit_push_r64(&a->out->e, REG_RAX);
			{
				uint8_t eb00[2] = {0xEB, 0};
				emit_raw(&a->out->e, eb00, 2);
			}
			emit_jmp_rel32(&a->out->e, &jmp_disp);
			addfixup(a, toks[1], jmp_disp, jmp_disp + 4, 0);
			after_call_sim = jmp_disp + 4;
			patch_disp32(&a->out->e, rip_patch, (int32_t)(after_call_sim - after_lea));
			return 0;
		}
		fprintf(stderr, "asm: call %s non gere\n", toks[1]);
		return -1;
	}

	if (!strcmp(toks[0], "push") && n == 2 && preg(toks[1], &r1, &s1))
		{ emit_push_r64(&a->out->e, r1); return 0; }

	if (!strcmp(toks[0], "pop") && n == 2 && preg(toks[1], &r1, &s1))
		{ emit_pop_r64(&a->out->e, r1); return 0; }

	if (!strcmp(toks[0], "inc") && n == 2 && preg(toks[1], &r1, &s1))
	{
		if (s1 == 8) emit_inc_r8(&a->out->e, r1);
		else emit_inc_r64(&a->out->e, r1);
		return 0;
	}
	if (!strcmp(toks[0], "dec") && n == 2 && preg(toks[1], &r1, &s1))
	{
		if (s1 == 8)       emit_dec_r8(&a->out->e, r1);
		else if (s1 == 32) emit_dec_r32(&a->out->e, r1);
		else               emit_dec_r64(&a->out->e, r1);
		return 0;
	}
	if (!strcmp(toks[0], "xor") && n == 3)
	{
		if (toks[1][0] == '[' && (mt = pmem(toks[1], &base, &idx, lbl, &d8)) == 1 &&
			toks[2][0] != '[' && preg(toks[2], &r2, &s2) && s2 == 8)
		{
			emit_xor_mem_sib_r8(&a->out->e, base, idx, r2);
			return 0;
		}
		if (toks[1][0] != '[' && toks[2][0] != '[' &&
			preg(toks[1], &r1, &s1) && preg(toks[2], &r2, &s2))
		{
			if (s1 == 8 && s2 == 8) { emit_xor_r8_r8(&a->out->e, r1, r2); return 0; }
			if (s1 == 32 && s2 == 32) { emit_xor_r32_r32(&a->out->e, r1, r2); return 0; }
			if (s1 == 64 && s2 == 64) { emit_xor_r64_r64(&a->out->e, r1, r2); return 0; }
		}
		if (toks[1][0] == '[' && (mt = pmem(toks[1], &base, &idx, lbl, &d8)) == 1 &&
			preg(toks[2], &r2, &s2))
		{
			if (s2 == 8) { emit_xor_mem_sib_r8(&a->out->e, base, idx, r2); return 0; }
			if (s2 == 32) { emit_xor_mem_sib_r32(&a->out->e, base, idx, r2); return 0; }
			if (s2 == 64) { emit_xor_mem_sib_r64(&a->out->e, base, idx, r2); return 0; }
		}
		if (toks[1][0] != '[' && toks[2][0] == '[' &&
			preg(toks[1], &r1, &s1) && s1 == 8)
		{
			mt = pmem(toks[2], &base, &idx, lbl, &d8);
			if (mt == 1) { emit_xor_r8_mem_sib(&a->out->e, r1, base, idx); return 0; }
		}
		if (toks[1][0] != '[' && toks[2][0] != '[' && preg(toks[1], &r1, &s1))
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			if (s1 == 8) { emit_xor_r8_imm8(&a->out->e, r1, (uint8_t)val); return 0; }
			if (s1 == 32) { emit_xor_r32_imm32(&a->out->e, r1, (uint32_t)val); return 0; }
			if (s1 == 64) { emit_xor_r64_imm32(&a->out->e, r1, (int32_t)val); return 0; }
		}
	}
	if (!strcmp(toks[0], "xor") && n == 3 && toks[1][0] == '[' && isdigit((unsigned char)toks[2][0]))
	{
		mt = pmem(toks[1], &base, &idx, lbl, &d8);
		val = sym(a, toks[2]);
		if (val < 0) val = strtoll(toks[2], NULL, 0);
		if (mt == 3) { emit_xor_mem_disp8_imm8(&a->out->e, base, 0, (uint8_t)val); return 0; }
		if (mt == 4) { emit_xor_mem_disp8_imm8(&a->out->e, base, d8, (uint8_t)val); return 0; }
		fprintf(stderr, "asm: xor [mem],imm (mt=%d) non gere\n", mt);
		return -1;
	}
	if (!strcmp(toks[0], "add") && n == 3)
	{
		if (toks[1][0] == '[' && toks[2][0] != '[')
		{
			mt = pmem(toks[1], &base, &idx, lbl, &d8);
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			if (mt == 3) return (emit_add_mem_disp8_imm8(&a->out->e, base, 0, (uint8_t)val));
			if (mt == 4) return (emit_add_mem_disp8_imm8(&a->out->e, base, d8, (uint8_t)val));
			fprintf(stderr, "asm: add [mem],imm (mt=%d) non gere\n", mt);
			return (-1);
		}
		if (toks[1][0] == '[' && preg(toks[2], &r2, &s2) && s2 == 8)
		{
			mt = pmem(toks[1], &base, &idx, lbl, &d8);
			if (mt == 1) return (emit_add_r8_mem_r8(&a->out->e, base, idx, r2));
			fprintf(stderr, "asm: add [mem],r8 (mt=%d) non gere\n", mt);
			return (-1);
		}
		if (preg(toks[1], &r1, &s1) && s1 == 8 && toks[2][0] == '[')
		{
			mt = pmem(toks[2], &base, &idx, lbl, &d8);
			if (mt == 1) return (emit_add_r8_mem_sib8(&a->out->e, r1, base, idx));
			fprintf(stderr, "asm: add r8,[mem] (mt=%d) non gere\n", mt);
			return (-1);
		}
		if (preg(toks[1], &r1, &s1) && preg(toks[2], &r2, &s2))
		{
			if (s1 == 64 && s2 == 64) return (emit_add_r64_r64(&a->out->e, r1, r2));
			if (s1 == 8 && s2 == 8) return (emit_add_r8_r8(&a->out->e, r1, r2));
			fprintf(stderr, "asm: add r%d,r%d non gere\n", s1, s2);
			return (-1);
		}
		if (preg(toks[1], &r1, &s1) && toks[2][0] != '[')
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			if (r1 == REG_RSP && s1 == 64) return (emit_add_rsp_imm32(&a->out->e, (uint32_t)val));
			if (s1 == 64)
			{
				if (val >= -128 && val <= 127) return (emit_add_r64_imm8(&a->out->e, r1, (int8_t)val));
				return (emit_add_r64_imm32(&a->out->e, r1, (int32_t)val));
			}
			if (s1 == 32)
			{
				if (val >= -128 && val <= 127) return (emit_add_r32_imm8(&a->out->e, r1, (int8_t)val));
				return (emit_add_r32_imm32(&a->out->e, r1, (uint32_t)val));
			}
			if (s1 == 8)
			{
				if (val >= -128 && val <= 127) return (emit_add_r8_imm8(&a->out->e, r1, (uint8_t)val));
				fprintf(stderr, "asm: add r8 imm hors plage\n");
				return (-1);
			}
		}
		fprintf(stderr, "asm: forme add invalide (%s, %s)\n", toks[1], toks[2]);
		return (-1);
	}
	if (!strcmp(toks[0], "sub") && n == 3 && toks[1][0] == '[' && isdigit((unsigned char)toks[2][0]))
	{
		mt = pmem(toks[1], &base, &idx, lbl, &d8);
		val = sym(a, toks[2]);
		if (val < 0) val = strtoll(toks[2], NULL, 0);
		if (mt == 3) { emit_sub_mem_disp8_imm8(&a->out->e, base, 0, (uint8_t)val); return 0; }
		if (mt == 4) { emit_sub_mem_disp8_imm8(&a->out->e, base, d8, (uint8_t)val); return 0; }
		fprintf(stderr, "asm: sub [mem],imm (mt=%d) non gere\n", mt);
		return -1;
	}
	if (!strcmp(toks[0], "mov") && n == 3 && toks[1][0] == '[' && isdigit((unsigned char)toks[2][0]))
	{
		mt = pmem(toks[1], &base, &idx, lbl, &d8);
		val = sym(a, toks[2]);
		if (val < 0) val = strtoll(toks[2], NULL, 0);
		if (mt == 3) { emit_mov_mem_disp8_imm8(&a->out->e, base, 0, (uint8_t)val); return 0; }
		if (mt == 4) { emit_mov_mem_disp8_imm8(&a->out->e, base, d8, (uint8_t)val); return 0; }
		fprintf(stderr, "asm: mov [mem],imm (mt=%d) non gere\n", mt);
		return -1;
	}
	if (!strcmp(toks[0], "sub") && n == 3)
	{
		if (preg(toks[1], &r1, &s1) && r1 == REG_RSP && !preg(toks[2], &r2, &s2))
		{
			emit_sub_rsp_imm32(&a->out->e, (uint32_t)strtoll(toks[2], NULL, 0));
			return 0;
		}
		if (preg(toks[1], &r1, &s1) && s1 == 64 && preg(toks[2], &r2, &s2) && s2 == 64)
		{
			emit_sub_r64_r64(&a->out->e, r1, r2);
			return 0;
		}
		if (preg(toks[1], &r1, &s1) && s1 == 32 && preg(toks[2], &r2, &s2) && s2 == 32)
		{
			emit_sub_r32_r32(&a->out->e, r1, r2);
			return 0;
		}
		if (preg(toks[1], &r1, &s1) && s1 == 8 && preg(toks[2], &r2, &s2) && s2 == 8)
		{
			emit_sub_r8_r8(&a->out->e, r1, r2);
			return 0;
		}
		if (preg(toks[1], &r1, &s1) && s1 == 64 && !preg(toks[2], &r2, &s2))
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			if (val >= -128 && val <= 127) emit_sub_r64_imm8(&a->out->e, r1, (uint8_t)val);
			else emit_sub_r64_imm32(&a->out->e, r1, (int32_t)val);
			return 0;
		}
		if (preg(toks[1], &r1, &s1) && s1 == 32 && !preg(toks[2], &r2, &s2))
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			if (val >= -128 && val <= 127) emit_sub_r32_imm8(&a->out->e, r1, (uint8_t)val);
			else emit_sub_r32_imm32(&a->out->e, r1, (uint32_t)val);
			return 0;
		}
		if (preg(toks[1], &r1, &s1) && s1 == 8 && !preg(toks[2], &r2, &s2))
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			emit_sub_r8_imm8(&a->out->e, r1, (uint8_t)val);
			return 0;
		}
		fprintf(stderr, "asm: sub %s,%s non gere\n", toks[1], toks[2]);
		return -1;
	}
	if (!strcmp(toks[0], "or") && n == 3)
	{
		if (preg(toks[1], &r1, &s1) && s1 == 64 && preg(toks[2], &r2, &s2) && s2 == 64)
			{ emit_or_r64_r64(&a->out->e, r1, r2); return 0; }
		if (preg(toks[1], &r1, &s1) && s1 == 32 && preg(toks[2], &r2, &s2) && s2 == 32)
			{ emit_or_r32_r32(&a->out->e, r1, r2); return 0; }
		if (preg(toks[1], &r1, &s1) && s1 == 8 && preg(toks[2], &r2, &s2) && s2 == 8)
			{ emit_or_r8_r8(&a->out->e, r1, r2); return 0; }
		if (preg(toks[1], &r1, &s1) && s1 == 64)
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			emit_or_r64_imm32(&a->out->e, r1, (uint32_t)val);
			return 0;
		}
		if (preg(toks[1], &r1, &s1) && s1 == 32)
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			emit_or_r32_imm32(&a->out->e, r1, (uint32_t)val);
			return 0;
		}
		if (preg(toks[1], &r1, &s1) && s1 == 32 && toks[2][0] == '[')
		{
			mt = pmem(toks[2], &base, &idx, lbl, &d8);
			if (mt == 1)
			{
				if (base == REG_RBP || d8 != 0) emit_or_r32_mem_sib_disp8(&a->out->e, r1, base, idx, d8);
				else emit_or_r32_mem_sib(&a->out->e, r1, base, idx);
				return 0;
			}
		}
		if (preg(toks[1], &r1, &s1) && s1 == 8 && toks[2][0] == '[')
		{
			mt = pmem(toks[2], &base, &idx, lbl, &d8);
			if (mt == 1)
			{
				if (base == REG_RBP || d8 != 0) emit_or_r8_mem_sib_disp8(&a->out->e, r1, base, idx, d8);
				else emit_or_r8_mem_sib(&a->out->e, r1, base, idx);
				return 0;
			}
		}
		if (toks[1][0] == '[' && preg(toks[2], &r2, &s2) && s2 == 64)
		{
			mt = pmem(toks[1], &base, &idx, lbl, &d8);
			if (mt == 1)
			{
				if (base == REG_RBP || d8 != 0) emit_or_mem_sib_disp8_r64(&a->out->e, base, idx, r2, d8);
				else emit_or_mem_sib_r64(&a->out->e, base, idx, r2);
				return 0;
			}
		}
		if (toks[1][0] == '[' && preg(toks[2], &r2, &s2) && s2 == 32)
		{
			mt = pmem(toks[1], &base, &idx, lbl, &d8);
			if (mt == 1)
			{
				if (base == REG_RBP || d8 != 0) emit_or_mem_sib_disp8_r32(&a->out->e, base, idx, r2, d8);
				else emit_or_mem_sib_r32(&a->out->e, base, idx, r2);
				return 0;
			}
		}
		if (toks[1][0] == '[' && preg(toks[2], &r2, &s2) && s2 == 8)
		{
			mt = pmem(toks[1], &base, &idx, lbl, &d8);
			if (mt == 1)
			{
				if (base == REG_RBP || d8 != 0) emit_or_mem_sib_disp8_r8(&a->out->e, base, idx, r2, d8);
				else emit_or_mem_sib_r8(&a->out->e, base, idx, r2);
				return 0;
			}
		}
		if (toks[1][0] == '[')
		{
			mt = pmem(toks[1], &base, &idx, lbl, &d8);
			if (mt == 1)
			{
				val = sym(a, toks[2]);
				if (val < 0) val = strtoll(toks[2], NULL, 0);
				if (base == REG_RBP || d8 != 0) emit_or_mem_sib_disp8_imm32(&a->out->e, base, idx, d8, (uint32_t)val);
				else emit_or_mem_sib_imm32(&a->out->e, base, idx, (uint32_t)val);
				return 0;
			}
		}
	}
	if (!strcmp(toks[0], "shl") && n == 3 && preg(toks[1], &r1, &s1) && s1 == 8 && !strcmp(toks[2], "cl"))
		{ emit_shl_r8_cl(&a->out->e, r1); return 0; }
	if (!strcmp(toks[0], "shl") && n == 3 && preg(toks[1], &r1, &s1))
	{
		val = sym(a, toks[2]);
		if (val < 0) val = strtoll(toks[2], NULL, 0);
		if (s1 == 32) { emit_shl_r32_imm8(&a->out->e, r1, (uint8_t)val); return 0; }
		if (s1 == 64) { emit_shl_r64_imm8(&a->out->e, r1, (uint8_t)val); return 0; }
		if (s1 == 8)  { emit_shl_r8_imm8(&a->out->e, r1, (uint8_t)val); return 0; }
		fprintf(stderr, "asm: shl %s,%s non gere\n", toks[1], toks[2]);
		return -1;
	}
	if (!strcmp(toks[0], "shr") && n == 3 && preg(toks[1], &r1, &s1))
	{
		val = sym(a, toks[2]);
		if (val < 0) val = strtoll(toks[2], NULL, 0);
		if (s1 == 8)  { emit_shr_r8_imm8(&a->out->e, r1, (uint8_t)val); return 0; }
		if (s1 == 32) { emit_shr_r32_imm8(&a->out->e, r1, (uint8_t)val); return 0; }
		if (s1 == 64) { emit_shr_r64_imm8(&a->out->e, r1, (uint8_t)val); return 0; }
		return 1;
	}
	if (!strcmp(toks[0], "sar") && n == 3)
	{
		if (toks[1][0] != '[' && toks[2][0] != '[')
		{
			t_reg r1_loc;
			int size;
			if (preg(toks[1], &r1_loc, &size) && size == 32) {
				char *end;
				long imm = strtoll(toks[2], &end, 0);
				if (*end == '\0' && imm >= 0 && imm <= 255) {
					emit_sar_r32_imm8(&a->out->e, r1_loc, (uint8_t)imm);
					return 0;
				}
			}
		}
		else if (toks[1][0] == '[' && toks[2][0] != '[')
		{
			t_reg base_loc = 0, idx_loc = 0;
			int8_t disp_loc = 0;
			char lbl_loc[64] = {0};
			int mt_loc = 0;

			if (toks[1] == NULL || strlen(toks[1]) < 3)
				return -1;
			mt_loc = pmem(toks[1], &base_loc, &idx_loc, lbl_loc, &disp_loc);
			if (mt_loc != 1)
				return -1;
			t_reg r2_loc;
			int size = 0;
			if (!preg(toks[2], &r2_loc, &size) || size != 8)
				return -1;
			char *end = NULL;
			long imm = strtoll(toks[2], &end, 0);
			if (end == toks[2] || *end != '\0' || imm < 0 || imm > 255)
				return -1;
			emit_sar_mem_sib_imm8(&a->out->e, base_loc, idx_loc, (uint8_t)imm);
			return 0;
		}
		return -1;
	}
	if (!strcmp(toks[0], "and") && n == 3 && preg(toks[1], &r1, &s1))
	{
		val = sym(a, toks[2]);
		if (val < 0) val = strtoll(toks[2], NULL, 0);
		if (s1 == 8) emit_and_r8_imm8(&a->out->e, r1, (uint8_t)val);
		else if (s1 == 32) emit_and_r32_imm32(&a->out->e, r1, (uint32_t)val);
		else if (s1 == 64) emit_and_r64_imm32(&a->out->e, r1, (int32_t)val);
		return 0;
	}
	if (!strcmp(toks[0], "neg") && n == 2 && preg(toks[1], &r1, &s1))
	{
		if (s1 == 8)  { emit_neg_r8(&a->out->e, r1); return 0; }
		if (s1 == 32) { emit_neg_r32(&a->out->e, r1); return 0; }
		if (s1 == 64) { emit_neg_r64(&a->out->e, r1); return 0; }
	}
	if (!strcmp(toks[0], "mov") && n == 3)
	{
		if (toks[1][0] == '[' && toks[2][0] != '[')
		{
			mt = pmem(toks[1], &base, &idx, lbl, &d8);
			if (mt == 1 && preg(toks[2], &r2, &s2))
			{
				if (s2 == 8) { emit_mov_mem_sib_r8(&a->out->e, base, idx, r2); return 0; }
				if (s2 == 32) { emit_mov_mem_sib_r32(&a->out->e, base, idx, r2); return 0; }
				if (s2 == 64) { emit_mov_mem_sib_r64(&a->out->e, base, idx, r2); return 0; }
			}
			else if (mt == 4 && preg(toks[2], &r2, &s2))
			{
				if (s2 == 8) { emit_mov_mem_disp8_r8(&a->out->e, base, d8, r2); return 0; }
				if (s2 == 32) { emit_mov_mem_disp8_r32(&a->out->e, base, d8, r2); return 0; }
				if (s2 == 64) { emit_mov_mem_disp8_r64(&a->out->e, base, d8, r2); return 0; }
			}
			else if (mt == 3 && preg(toks[2], &r2, &s2))
			{
				if (s2 == 8) { emit_mov_mem_sib_r8(&a->out->e, base, 4, r2); return 0; }
			}
			fprintf(stderr, "asm: mov [mem],reg (mt=%d) non gere\n", mt);
			return -1;
		}
		if (toks[1][0] != '[' && toks[2][0] == '[')
		{
			if (preg(toks[1], &r1, &s1))
			{
				mt = pmem(toks[2], &base, &idx, lbl, &d8);
				if (mt == 3)
				{
					if (s1 == 8)  { emit_mov_r8_mem_reg(&a->out->e, r1, base); return 0; }
					if (s1 == 32) { emit_mov_r32_mem_reg(&a->out->e, r1, base); return 0; }
					if (s1 == 64) { emit_mov_r64_mem_reg(&a->out->e, r1, base); return 0; }
				}
				else if (mt == 4)
				{
					if (s1 == 8)  { emit_mov_r8_mem_disp8(&a->out->e, r1, base, d8); return 0; }
					if (s1 == 32) { emit_mov_r32_mem_disp8(&a->out->e, r1, base, d8); return 0; }
					if (s1 == 64) { fprintf(stderr, "asm: mov r64,[base+disp8] non implemente\n"); return -1; }
				}
				else if (mt == 1)
				{
					if (s1 == 8)  { emit_mov_r8_mem_sib_disp(&a->out->e, r1, base, idx, d8); return 0; }
					if (s1 == 32) { emit_mov_r32_mem_sib_disp(&a->out->e, r1, base, idx, d8); return 0; }
					if (s1 == 64) { emit_mov_r64_mem_sib_disp(&a->out->e, r1, base, idx, d8); return 0; }
				}
				else if (mt == 2)
				{
					fprintf(stderr, "asm: mov reg,[label] RIP-relatif non implemente\n");
					return -1;
				}
			}
			return -1;
		}
		if (toks[1][0] != '[' && toks[2][0] != '[' && preg(toks[1], &r1, &s1))
		{
			if (s1 == 8 && preg(toks[2], &r2, &s2) && s2 == 8)
				{ emit_mov_r8_r8(&a->out->e, r1, r2); return 0; }
			if (s1 == 8) {
				val = sym(a, toks[2]);
				if (val < 0) val = strtoll(toks[2], NULL, 0);
				emit_mov_r8_imm8(&a->out->e, r1, (uint8_t)val);
				return 0;
			}
			if (s1 == 64 && preg(toks[2], &r2, &s2) && s2 == 64)
				{ emit_mov_r64_r64(&a->out->e, r1, r2); return 0; }
			if (s1 == 32 && preg(toks[2], &r2, &s2) && s2 == 32)
				{ emit_mov_r32_r32(&a->out->e, r1, r2); return 0; }
			if (s1 == 32) {
				val = sym(a, toks[2]);
				if (val < 0) val = strtoll(toks[2], NULL, 0);
				emit_mov_r32_imm32_c7(&a->out->e, r1, (uint32_t)val); return 0;
			}
			if (s1 == 64) {
				val = sym(a, toks[2]);
				if (val < 0) val = strtoll(toks[2], NULL, 0);
				if (val >= INT32_MIN && val <= INT32_MAX)
					emit_mov_r64_imm32_sx_c7(&a->out->e, r1, (int32_t)val);
				else
					emit_mov_r64_imm64(&a->out->e, r1, (uint64_t)val);
				return 0;
			}
		}
	}
	if (!strcmp(toks[0], "xchg") && n == 3)
	{
		t_reg reg;
		int   regsz;
		char  *memtok = NULL, *regtok = NULL;

		if (toks[1][0] == '[') { memtok = toks[1]; regtok = toks[2]; }
		else if (toks[2][0] == '[') { memtok = toks[2]; regtok = toks[1]; }
		if (!memtok || !preg(regtok, &reg, &regsz))
		{
			fprintf(stderr, "asm: xchg attend (reg,[mem]) ou ([mem],reg)\n");
			return -1;
		}
		mt = pmem(memtok, &base, &idx, lbl, &d8);
		if (mt != 1 && mt != 3 && mt != 4)
		{
			fprintf(stderr, "asm: xchg [mem] (mt=%d) non gere\n", mt);
			return -1;
		}
		if (mt != 1) idx = REG_RSP;
		if (regsz == 8)  { emit_xchg_mem_sib_r8 (&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		if (regsz == 16) { emit_xchg_mem_sib_r16(&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		if (regsz == 32) { emit_xchg_mem_sib_r32(&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		if (regsz == 64) { emit_xchg_mem_sib_r64(&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		return -1;
	}
	if (!strcmp(toks[0], "xadd") && n == 3 && toks[1][0] == '[')
	{
		t_reg reg;
		int   regsz;
		if (!preg(toks[2], &reg, &regsz)) return -1;
		mt = pmem(toks[1], &base, &idx, lbl, &d8);
		if (mt != 1 && mt != 3 && mt != 4) return -1;
		if (mt != 1) idx = REG_RSP;
		if (regsz == 8)  { emit_xadd_mem_sib_r8 (&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		if (regsz == 16) { emit_xadd_mem_sib_r16(&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		if (regsz == 32) { emit_xadd_mem_sib_r32(&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		if (regsz == 64) { emit_xadd_mem_sib_r64(&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		return -1;
	}
	if (!strcmp(toks[0], "cmpxchg") && n == 3 && toks[1][0] == '[')
	{
		t_reg reg;
		int   regsz;
		if (!preg(toks[2], &reg, &regsz)) return -1;
		mt = pmem(toks[1], &base, &idx, lbl, &d8);
		if (mt != 1 && mt != 3 && mt != 4) return -1;
		if (mt != 1) idx = REG_RSP;
		if (regsz == 8)  { emit_cmpxchg_mem_sib_r8 (&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		if (regsz == 16) { emit_cmpxchg_mem_sib_r16(&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		if (regsz == 32) { emit_cmpxchg_mem_sib_r32(&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		if (regsz == 64) { emit_cmpxchg_mem_sib_r64(&a->out->e, base, idx, reg, d8, mt == 4); return 0; }
		return -1;
	}
	if (!strcmp(toks[0], "lea") && n == 3 && preg(toks[1], &r1, &s1) && s1 == 64)
	{
		mt = pmem(toks[2], &base, &idx, lbl, &d8);
		if (mt == 2) { lea_label(a, r1, lbl); return 0; }
		if (mt == 3) { emit_lea_r64_reg0(&a->out->e, r1, base); return 0; }
		if (mt == 4) { emit_lea_r64_mem_disp8(&a->out->e, r1, base, d8); return 0; }
		if (mt == 5) { emit_lea_r64_mem_disp32(&a->out->e, r1, base, g_pmem_disp32); return 0; }
		fprintf(stderr, "asm: lea %s,%s (mt=%d) non gere\n", toks[1], toks[2], mt);
		return -1;
	}
	if (!strcmp(toks[0], "movzx") && n == 3 && preg(toks[1], &r1, &s1) && s1 == 32)
	{
		int8_t d8_loc = 0;
		if (toks[2][0] != '[' && preg(toks[2], &r2, &s2) && s2 == 8)
			{ emit_movzx_r32_r8(&a->out->e, r1, r2); return 0; }
		if (toks[2][0] == '[')
		{
			mt = pmem(toks[2], &base, &idx, lbl, &d8_loc);
			if (mt == 1) { emit_movzx_r32_mem_sib8(&a->out->e, r1, base, idx); return 0; }
			if (mt == 3) { emit_movzx_r32_mem_reg(&a->out->e, r1, base);        return 0; }
			if (mt == 4) { emit_movzx_r32_mem_disp8(&a->out->e, r1, base, d8_loc); return 0; }
		}
	}
	#define STORE_T1 REG_R13
	#define STORE_T2 REG_R14
	#define STORE_T3 REG_R15
	if (!strcmp(toks[0], "_store") && n == 3 && toks[1][0] == '[')
	{
		t_reg reg;
		int   regsz;
		uint8_t push_rax = 0x50, pop_rax = 0x58;

		if (!preg(toks[2], &reg, &regsz)) return -1;
		if (regsz != 8 && regsz != 16 && regsz != 32 && regsz != 64) return -1;
		mt = pmem(toks[1], &base, &idx, lbl, &d8);
		if (mt != 1 && mt != 3 && mt != 4) return -1;
		if (mt != 1) idx = REG_RSP;
		emit_raw(&a->out->e, &push_rax, 1);
		if (regsz == 8)
		{
			emit_xor_r8_r8(&a->out->e, STORE_T1, STORE_T1);
			emit_xchg_mem_sib_r8(&a->out->e, base, idx, STORE_T1, d8, mt == 4);
			emit_mov_r8_r8(&a->out->e, STORE_T2, reg);
			emit_xadd_mem_sib_r8(&a->out->e, base, idx, STORE_T2, d8, mt == 4);
			emit_mov_r8_r8(&a->out->e, REG_RAX, reg);
			emit_mov_r8_r8(&a->out->e, STORE_T3, reg);
			emit_cmpxchg_mem_sib_r8(&a->out->e, base, idx, STORE_T3, d8, mt == 4);
		}
		else if (regsz == 32)
		{
			emit_xor_r32_r32(&a->out->e, STORE_T1, STORE_T1);
			emit_xchg_mem_sib_r32(&a->out->e, base, idx, STORE_T1, d8, mt == 4);
			emit_mov_r32_r32(&a->out->e, STORE_T2, reg);
			emit_xadd_mem_sib_r32(&a->out->e, base, idx, STORE_T2, d8, mt == 4);
			emit_mov_r32_r32(&a->out->e, REG_RAX, reg);
			emit_mov_r32_r32(&a->out->e, STORE_T3, reg);
			emit_cmpxchg_mem_sib_r32(&a->out->e, base, idx, STORE_T3, d8, mt == 4);
		}
		else
		{
			emit_xor_r64_r64(&a->out->e, STORE_T1, STORE_T1);
			emit_xchg_mem_sib_r64(&a->out->e, base, idx, STORE_T1, d8, mt == 4);
			emit_mov_r64_r64(&a->out->e, STORE_T2, reg);
			emit_xadd_mem_sib_r64(&a->out->e, base, idx, STORE_T2, d8, mt == 4);
			emit_mov_r64_r64(&a->out->e, REG_RAX, reg);
			emit_mov_r64_r64(&a->out->e, STORE_T3, reg);
			emit_cmpxchg_mem_sib_r64(&a->out->e, base, idx, STORE_T3, d8, mt == 4);
		}
		emit_raw(&a->out->e, &pop_rax, 1);
		return 0;
	}
	if (!strcmp(toks[0], "test") && n == 3 && preg(toks[1], &r1, &s1) && preg(toks[2], &r2, &s2))
	{
		if (s1 == 8)  { emit_test_r8_r8(&a->out->e, r1, r2); return 0; }
		if (s1 == 32) { emit_test_r32_r32(&a->out->e, r1, r2); return 0; }
		if (s1 == 64) { emit_test_r64_r64(&a->out->e, r1, r2); return 0; }
		return 1;
	}
	if (!strcmp(toks[0], "cmp") && n == 3 && toks[1][0] == '[')
	{
		mt = pmem(toks[1], &base, &idx, lbl, &d8);
		val = sym(a, toks[2]);
		if (val < 0) val = strtoll(toks[2], NULL, 0);
		if (mt == 3) { emit_cmp_mem_disp8_imm8(&a->out->e, base, 0, (uint8_t)val); return 0; }
		if (mt == 4) { emit_cmp_mem_disp8_imm8(&a->out->e, base, d8, (uint8_t)val); return 0; }
		if (mt == 1) { emit_cmp_mem_sib_imm8(&a->out->e, base, idx, (uint8_t)val); return 0; }
		return -1;
	}
	if (!strcmp(toks[0], "cmp") && n == 3 && preg(toks[1], &r1, &s1))
	{
		if (s1 == 64 && preg(toks[2], &r2, &s2) && s2 == 64) { emit_cmp_r64_r64(&a->out->e, r1, r2); return 0; }
		if (s1 == 32 && preg(toks[2], &r2, &s2) && s2 == 32) { emit_cmp_r32_r32(&a->out->e, r1, r2); return 0; }
		if (s1 == 8 && preg(toks[2], &r2, &s2) && s2 == 8)   { emit_cmp_r8_r8(&a->out->e, r1, r2); return 0; }
		if (s1 == 8)
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			emit_cmp_r8_imm8(&a->out->e, r1, (uint8_t)val);
			return 0;
		}
		if (s1 == 32)
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			if (val >= -128 && val <= 127) emit_cmp_r32_imm8(&a->out->e, r1, (int8_t)val);
			else emit_cmp_r32_imm32(&a->out->e, r1, (int32_t)val);
			return 0;
		}
		if (s1 == 64)
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			if (val >= -2147483648LL && val <= 2147483647LL) emit_cmp_r64_imm32(&a->out->e, r1, (int32_t)val);
			else emit_cmp_r64_imm64(&a->out->e, r1, val);
			return 0;
		}
	}
	if (!strcmp(toks[0], "jmp") && n == 2)
	{
		if (!strcmp(toks[1], "@oep"))
		{
			emit_jmp_rel32(&a->out->e, &a->out->patch_jmp_oep);
			return (0);
		}
		{
			size_t dummy;
			uint8_t bytes[2] = {0xEB, 0};
			emit_raw(&a->out->e, bytes, 2);
			emit_jmp_rel32(&a->out->e, &dummy);
			addfixup(a, toks[1], dummy, dummy + 4, 0);
		}
		return (0);
	}
	if (!strcmp(toks[0], "lodsb") && n == 1)
	{
		char sub_toks[3][64];
		strcpy(sub_toks[0], "_set"); strcpy(sub_toks[1], "al"); strcpy(sub_toks[2], "[rsi]");
		if (ainstr(a, sub_toks, 3) != 0) return -1;
		strcpy(sub_toks[0], "_inc"); strcpy(sub_toks[1], "rsi");
		if (ainstr(a, sub_toks, 2) != 0) return -1;
		return 0;
	}
	if (!strcmp(toks[0], "stosb") && n == 1)
	{
		char sub_toks[3][64];
		strcpy(sub_toks[0], "_set"); strcpy(sub_toks[1], "[rdi]"); strcpy(sub_toks[2], "al");
		if (ainstr(a, sub_toks, 3) != 0) return -1;
		strcpy(sub_toks[0], "_inc"); strcpy(sub_toks[1], "rdi");
		if (ainstr(a, sub_toks, 2) != 0) return -1;
		return 0;
	}
	if (!strcmp(toks[0], ".evasion_msg"))
		{ emit_raw(&a->out->e, (const uint8_t *)EVASION_MSG, EVASION_MSG_LEN); return 0; }
	if (!strcmp(toks[0], ".msg"))
		{ emit_raw(&a->out->e, (const uint8_t *)WOODY_MSG, WOODY_MSG_LEN); return 0; }
	if (!strcmp(toks[0], ".key"))
		{ emit_raw(&a->out->e, a->crypto->key, a->crypto->key_len); return 0; }
	if (!strcmp(toks[0], ".ascii") && (n == 2 || n == 3))
	{
		if (n == 2)
		{
			const char *s = toks[1];
			int len = (int)strlen(s);
			if (len >= 2 && s[0] == '"' && s[len - 1] == '"')
			{
				emit_raw(&a->out->e, (const uint8_t *)(s + 1), (size_t)(len - 2));
				return 0;
			}
			return -1;
		}
		if (n == 3)
		{
			long xor_key = strtol(toks[1], NULL, 0);
			const char *s = toks[2];
			int len = (int)strlen(s);
			if (xor_key < 0 || xor_key > 255 || len < 2 || s[0] != '"' || s[len - 1] != '"')
				return -1;
			for (int i = 0; i < len - 2; i++)
			{
				uint8_t c = *((const uint8_t *)(s + 1 + i)) ^ (char)xor_key;
				emit_raw(&a->out->e, &c, 1);
			}
			return 0;
		}
	}
	if (!strcmp(toks[0], ".string") && (n == 2 || n == 3))
	{
		if (n == 2)
		{
			const char *s = toks[1];
			int len = (int)strlen(s);
			if (len >= 2 && s[0] == '"' && s[len - 1] == '"')
			{
				uint8_t zero = 0;
				emit_raw(&a->out->e, (const uint8_t *)(s + 1), (size_t)(len - 2));
				emit_raw(&a->out->e, &zero, 1);
				return 0;
			}
			return -1;
		}
		if (n == 3)
		{
			long xor_key = strtol(toks[1], NULL, 0);
			const char *s = toks[2];
			int len = (int)strlen(s);
			if (xor_key < 0 || xor_key > 255 || len < 2 || s[0] != '"' || s[len - 1] != '"')
				return -1;
			for (int i = 0; i < len - 2; i++)
			{
				uint8_t c = *((const uint8_t *)(s + 1 + i)) ^ (char)xor_key;
				emit_raw(&a->out->e, &c, 1);
			}
			uint8_t zero = 0;
			emit_raw(&a->out->e, &zero, 1);
			return 0;
		}
	}
	if (!strcmp(toks[0], ".resb") && n == 2)
	{
		long v = strtol(toks[1], NULL, 0);
		for (long i = 0; i < v; i++)
		{
			uint8_t byte = 0;
			emit_raw(&a->out->e, &byte, 1);
		}
		return 0;
	}
	if (!strcmp(toks[0], ".db") && n >= 2)
	{
		for (int i = 1; i < n; i++)
		{
			const char *arg = toks[i];
			if (arg[0] == '"' && arg[strlen(arg)-1] == '"')
				emit_raw(&a->out->e, (const uint8_t *)(arg + 1), strlen(arg) - 2);
			else if (arg[0] == '0' && arg[1] == 'x')
			{
				unsigned int v;
				if (sscanf(arg, "0x%x", &v) != 1) return -1;
				uint8_t byte = (uint8_t)v;
				emit_raw(&a->out->e, &byte, 1);
			}
			else if (isdigit(arg[0]) || (arg[0] == '-' && isdigit(arg[1])))
			{
				long v = strtol(arg, NULL, 0);
				if (v < 0 || v > 255) return -1;
				uint8_t byte = (uint8_t)v;
				emit_raw(&a->out->e, &byte, 1);
			}
			else
			{
				int64_t v = sym(a, arg);
				if (v < 0 || v > 255) return -1;
				uint8_t byte = (uint8_t)v;
				emit_raw(&a->out->e, &byte, 1);
			}
		}
		return 0;
	}

	if (!strcmp(toks[0], "_zero") && n == 2)
	{
		if (!preg(toks[1], &r1, &s1)) return -1;
		size_t off_before = a->out->e.len;
		if (s1 == 8 || s1 == 32) {
			if (lsb_value) emit_and_r32_imm8(&a->out->e, r1, 0);
			else           emit_xor_r32_r32(&a->out->e, r1, r1);
		}
		else if (s1 == 64) {
			if (lsb_value) emit_and_r64_imm8(&a->out->e, r1, 0);
			else           emit_xor_r64_r64(&a->out->e, r1, r1);
		}
		char logname[32];
		snprintf(logname, 32, "_ZERO %s", toks[1]);
		log_bit(a, logname, off_before, lsb_value ? 1 : 0);
		return 0;
	}
	if (!strcmp(toks[0], "_set") && n == 3)
	{
		size_t off_before = a->out->e.len;
		char logname[32];

		if (toks[1][0] == '[')
		{
			mt = pmem(toks[1], &base, &idx, lbl, &d8);
			if (!preg(toks[2], &r2, &s2) || s2 != 8) return -1;
			if (mt == 3)
			{
				if (lsb_value) emit_mov_mem_sib_r8(&a->out->e, base, 4, r2);
				else emit_mov_mem_sib_disp8_r8(&a->out->e, base, 4, 0, r2);
			}
			else if (mt == 1)
			{
				if (lsb_value) emit_mov_mem_sib_r8(&a->out->e, base, idx, r2);
				else emit_mov_mem_sib_disp8_r8(&a->out->e, base, idx, 0, r2);
			}
			else return -1;
			snprintf(logname, 32, "_SET [mem],%s", toks[2]);
			log_bit(a, logname, off_before, lsb_value ? 1 : 0);
			return 0;
		}
		if (!preg(toks[1], &r1, &s1)) return -1;
		if (toks[2][0] == '[')
		{
			mt = pmem(toks[2], &base, &idx, lbl, &d8);
			if (s1 == 8)
			{
				if (lsb_value) {
					if (mt == 3) emit_mov_r8_mem_reg(&a->out->e, r1, base);
					if (mt == 4) emit_mov_r8_mem_disp8(&a->out->e, r1, base, d8);
					if (mt == 1) emit_mov_r8_mem_sib_disp(&a->out->e, r1, base, idx, 0);
					emit_and_r32_imm32(&a->out->e, r1, 0xff);
				} else {
					if (mt == 3) emit_movzx_r32_mem_reg(&a->out->e, r1, base);
					if (mt == 4) emit_movzx_r32_mem_disp8(&a->out->e, r1, base, d8);
					if (mt == 1) emit_movzx_r32_mem_sib8(&a->out->e, r1, base, idx);
				}
				snprintf(logname, 32, "_SET %s", toks[1]);
				log_bit(a, logname, off_before, lsb_value ? 1 : 0);
				return 0;
			}
			if (lsb_value) {
				if (mt == 3) emit_mov_r32_mem_reg(&a->out->e, r1, base);
				if (mt == 4) emit_mov_r32_mem_disp8(&a->out->e, r1, base, d8);
				if (mt == 1) emit_mov_r32_mem_sib(&a->out->e, r1, base, idx);
			} else {
				if (mt == 3) emit_movzx_r32_mem_reg(&a->out->e, r1, base);
				if (mt == 4) emit_movzx_r32_mem_disp8(&a->out->e, r1, base, d8);
				if (mt == 1) emit_movzx_r32_mem_sib8(&a->out->e, r1, base, idx);
			}
			snprintf(logname, 32, "_SET %s", toks[1]);
			log_bit(a, logname, off_before, lsb_value ? 1 : 0);
			return 0;
		}
		else if (preg(toks[2], &r2, &s2))
		{
			if (s1 == 64 && s2 == 64)
			{
				if (lsb_value) emit_mov_r64_r64(&a->out->e, r1, r2);
				else emit_lea_r64_reg0(&a->out->e, r1, r2);
				snprintf(logname, 32, "_SET %s", toks[1]);
				log_bit(a, logname, off_before, lsb_value ? 1 : 0);
				return 0;
			}
			if (s1 == 32 && s2 == 32)
			{
				if (lsb_value) emit_mov_r32_r32(&a->out->e, r1, r2);
				else emit_lea_r32_reg0(&a->out->e, r1, r2);
				snprintf(logname, 32, "_SET %s", toks[1]);
				log_bit(a, logname, off_before, lsb_value ? 1 : 0);
				return 0;
			}
			if (s1 == 32 && s2 == 8)
			{
				if (lsb_value) emit_movzx_r32_r8(&a->out->e, r1, r2);
				else emit_and_r32_imm32(&a->out->e, r1, 0xff);
				snprintf(logname, 32, "_SET %s", toks[1]);
				log_bit(a, logname, off_before, lsb_value ? 1 : 0);
				return 0;
			}
			return -1;
		}
		else
		{
			val = sym(a, toks[2]);
			if (val < 0) val = strtoll(toks[2], NULL, 0);
			if (s1 == 64)
			{
				if (lsb_value) emit_mov_r64_imm64(&a->out->e, r1, (uint64_t)val);
				else emit_lea_abs(&a->out->e, r1, (int32_t)val);
			}
			else
			{
				if (lsb_value) emit_mov_r32_imm32(&a->out->e, r1, (uint32_t)val);
				else emit_lea_abs(&a->out->e, r1, (int32_t)val);
			}
		}
		snprintf(logname, 32, "_SET %s", toks[1]);
		log_bit(a, logname, off_before, lsb_value ? 1 : 0);
		return 0;
	}
	if (!strcmp(toks[0], "_inc") && n == 2)
	{
		if (!preg(toks[1], &r1, &s1)) return (-1);
		size_t off_before = a->out->e.len;
		if (lsb_value)
		{
			if (s1 == 8)       emit_inc_r8(&a->out->e, r1);
			else if (s1 == 32) emit_inc_r32(&a->out->e, r1);
			else               emit_inc_r64(&a->out->e, r1);
		} else {
			if (s1 == 8)       emit_add_r8_imm8(&a->out->e, r1, 1);
			else if (s1 == 32) emit_add_r32_imm32_long(&a->out->e, r1, 1);
			else               emit_add_r64_imm32(&a->out->e, r1, 1);
		}
		char logname[32];
		snprintf(logname, 32, "_INC %s", toks[1]);
		log_bit(a, logname, off_before, lsb_value ? 1 : 0);
		return (0);
	}
	if (!strcmp(toks[0], "_dec") && n == 2)
	{
		if (!preg(toks[1], &r1, &s1)) return (-1);
		size_t off_before = a->out->e.len;
		if (lsb_value) {
			if (s1 == 8)       emit_dec_r8(&a->out->e, r1);
			else if (s1 == 32) emit_dec_r32(&a->out->e, r1);
			else               emit_dec_r64(&a->out->e, r1);
		} else {
			if (s1 == 8)       emit_sub_r8_imm8(&a->out->e, r1, 1);
			else if (s1 == 32) emit_sub_r32_imm8(&a->out->e, r1, 1);
			else               emit_sub_r64_imm8(&a->out->e, r1, 1);
		}
		char logname[32];
		snprintf(logname, 32, "_DEC %s", toks[1]);
		log_bit(a, logname, off_before, lsb_value ? 1 : 0);
		return (0);
	}
	if (!strcmp(toks[0], "_junk") && n == 2)
	{
		long target_bytes = strtol(toks[1], NULL, 0);
		size_t start_len, remaining;
		t_reg scratch_regs[2] = {REG_R14, REG_R15};
		int guard = 0;

		if (target_bytes < 0) return (-1);
		start_len = a->out->e.len;
		while ((long)(a->out->e.len - start_len) < target_bytes)
		{
			remaining = (size_t)target_bytes - (a->out->e.len - start_len);
			if (guard++ > (target_bytes * 4 + 64)) return (-1);
			if (remaining <= 3)
			{
				while (remaining-- > 0) emit_nop(&a->out->e);
				break;
			}
			{
				t_reg reg = scratch_regs[rand() % 2];
				int choice = rand() % 3;
				char sub_toks[3][64];
				size_t before = a->out->e.len;

				if (choice == 0 && remaining >= 7)
				{
					snprintf(sub_toks[0], 64, "_inc");
					snprintf(sub_toks[1], 64, "%s", reg_name(reg, 32));
					ainstr(a, sub_toks, 2);
				}
				else if (choice == 1 && remaining >= 4)
				{
					snprintf(sub_toks[0], 64, "_dec");
					snprintf(sub_toks[1], 64, "%s", reg_name(reg, 32));
					ainstr(a, sub_toks, 2);
				}
				else if (choice == 2 && remaining >= 4)
				{
					snprintf(sub_toks[0], 64, "_zero");
					snprintf(sub_toks[1], 64, "%s", reg_name(reg, 32));
					ainstr(a, sub_toks, 2);
				}
				else
				{
					emit_nop(&a->out->e);
					continue;
				}
				if (a->out->e.len - before > remaining) return (-1);
			}
		}
		return (0);
	}
	if (!strcmp(toks[0], "%polyblock_ref") && n == 2)
	{
		t_polyblock     *child;
		t_block_variant *child_variant;

		if (!a->polyctx) return (-1);
		child = find_block(a->polyctx, toks[1]);
		if (!child)
		{
			fprintf(stderr, "asm: %%polyblock_ref '%s' introuvable\n", toks[1]);
			return (-1);
		}
		child_variant = &child->plaintext;
		if (!child_variant->bytecode) return (-1);
		deflabel(a, toks[1]);
		emit_raw(&a->out->e, child_variant->bytecode, child_variant->bytecode_len);
		return (0);
	}
	if (!strcmp(toks[0], "%decrypt_slot") && n == 2)
	{
		fprintf(stderr, "asm: %%decrypt_slot %d rencontre mais pas encore resolu\n", atoi(toks[1]));
		return (-1);
	}
	if (!strcmp(toks[0], "%decrypt_slot_root") && n == 2)
	{
		fprintf(stderr, "asm: %%decrypt_slot_root %s rencontre mais jamais substitue\n", toks[1]);
		return (-1);
	}
	if (!strcmp(toks[0], "%sync_push") && n == 2)
	{
		a->saved_sync_stack[a->sync_stack_depth++] = a->key_sync_enabled;
		a->key_sync_enabled = atoi(toks[1]);
		return (0);
	}
	if (!strcmp(toks[0], "%sync_pop") && n == 1)
	{
		a->key_sync_enabled = a->saved_sync_stack[--a->sync_stack_depth];
		return (0);
	}
	fprintf(stderr, "asm: inconnu: '%s' (%d tokens)\n", toks[0], n);
	return -1;
}

#ifdef LDE_VERIFICATION
static const char *nearest_label(t_asm *a, size_t off)
{
    const char *best = "?";
    size_t best_off = 0;
    for (int i = 0; i < a->nlabels; i++)
    {
        if (a->labels[i].off <= off && a->labels[i].off >= best_off)
        {
            best_off = a->labels[i].off;
            best = a->labels[i].name;
        }
    }
    return best;
}
#endif

void dump_all_blocks(t_asm *a)
{
    const char *blocks[] = {
		"@o_80", "@o_81", "@o_83", "@o_8d",
		"@o80_and", "@o80_add", "@o80_sub", "@o81_add", "@o81_and",
		"@o83_and_checkimm", "@o83_sub", "@o_31", "@o_89", "@o_8a", "@o_8b",
		"@o8d_absSIB", "@o8d_ripRel", "@o8d_m01", "@o_0f", "@o_b8",
		"@o_inc", "@o_dec", NULL
	};
    for (int i = 0; blocks[i]; i++)
    {
        int64_t off = sym(a, blocks[i]);
        if (off < 0) { fprintf(stderr, "%s: NON TROUVE\n", blocks[i]); continue; }
        fprintf(stderr, "%-16s @%-5ld : ", blocks[i], (long)off);
        for (int k = 0; k < 16; k++)
            fprintf(stderr, "%02x ", a->out->e.buf[off + k]);
        fprintf(stderr, "\n");
    }
}

int asm_build(const char *src, t_crypto_ctx *crypto, t_asm_result *out,
        t_opts *opts, t_format_backend *backend)
{
    t_asm       a;
    t_polyctx   *pctx = NULL;

    bit_log_reset();
    memset(&a, 0, sizeof(a));
    a.out    = out;
    a.crypto = crypto;
    a.label_base_offset = 0;
    a.key_sync_enabled = 1;

    if (strstr(src, "%POLYBLOCK_START"))
	{
		opts->use_polyblock = 1;
		pctx = polyblock_parse_all(src);
		if (!pctx)
		{
			asm_free_heap(&a);
			return (-1);
		}
		if (polyblock_assemble(&a, pctx, backend) < 0)
		{
			free(pctx->root_src);
			free(pctx);
			asm_free_heap(&a);
			return (-1);
		}
	}
    else
    {
		opts->use_polyblock = 0;
        if (assemble_source(&a, src) < 0)
        {
            asm_free_heap(&a);
            return (-1);
        }
    }

    for (int i = 0; i < a.nfixups; i++) {
        int64_t target = sym(&a, a.fixups[i].name);
        if (target < 0) {
            fprintf(stderr, "asm: non resolu '%s'\n", a.fixups[i].name);
            free(pctx ? pctx->root_src : NULL);
            free(pctx);
            asm_free_heap(&a);
            return -1;
        }
        if (a.fixups[i].is_rel8) {
            int8_t d = (int8_t)(target - (int64_t)a.fixups[i].end);
            a.out->e.buf[a.fixups[i].off] = (uint8_t)d;
        } else {
            int32_t d = (int32_t)(target - (int64_t)a.fixups[i].end);
            patch_disp32_buf(a.out->e.buf, a.fixups[i].off, d);
        }
    }

	#ifdef LDE_VERIFICATION
	if (opts->use_lde && opts->use_polyblock == 0)
    {
        int64_t ss = sym(&a, "scan_start");
        int64_t se = sym(&a, "scan_end");
        uint8_t simulated[16];
		int     lde_bit_log[512];
		int     lde_bit_log_len = 0;
		int     bits;

        if (ss < 0 || se < 0)
        {
            fprintf(stderr, "asm: scan_start/scan_end introuvables\n");
            asm_free_heap(&a);
            return (-1);
        }

        bits = lde_run_c(a.out->e.buf, (size_t)ss, (size_t)se, simulated, opts->verbose,
                  lde_bit_log, &lde_bit_log_len);

		{
			int expected_count = 0;
			int phantom_count = 0;
			for (int64_t p = ss; p < se; p++)
			{
				int bit = lde_bit_at_pos((size_t)p);
				if (bit == -1) continue;

				int is_expected = 0;
				for (int i = 0; i < g_bit_log_len; i++)
				{
					if (g_bit_log_entries[i].off == (size_t)p) { is_expected = 1; break; }
				}
				if (is_expected)
					expected_count++;
				else
				{
					phantom_count++;
					if (opts->verbose)
						fprintf(stderr, "asm: BIT FANTOME a pos=%ld (bit=%d, bloc=%s) — "
								"aucun appel macro enregistre a cette position !\n",
								(long)p, bit, nearest_label(&a, (size_t)p));
				}
			}
			if (opts->verbose && phantom_count > 0)
				fprintf(stderr, "asm: %d bits attendus retrouves, %d bits fantomes detectes\n",
						expected_count, phantom_count);
		}

        if (bits < 128)
        {
            fprintf(stderr, "asm: LDE simule n'a extrait que %d/128 bits\n", bits);
            asm_free_heap(&a);
            return (-1);
        }
        if (memcmp(simulated, crypto->key, 16) != 0)
        {
            fprintf(stderr, "asm: MISMATCH cle simulee vs cle reelle\n");
            asm_free_heap(&a);
            return (-1);
        }
    }
	#endif

    if (pctx)
    {
        free(pctx->root_src);
        free(pctx);
    }
    asm_free_heap(&a);
    return 0;
}