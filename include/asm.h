#ifndef ASM_H
# define ASM_H

# include <ctype.h>
# include "emit.h"
# include "opts.h"
# include "polyblock.h"
# include "woody.h"

typedef struct s_polyctx t_polyctx;

typedef struct
{
	char name[64];
	size_t off;
}	t_lbl;

typedef struct
{
	size_t off;
	size_t end;
	char name[64];
	int is_rel8;
}	t_fix;

typedef struct s_asm_result
{
	t_emitter	e;
	size_t		patch_jmp_oep;
}	t_asm_result;

typedef struct s_asm
{
	t_asm_result    *out;
	t_crypto_ctx    *crypto;
	t_lbl           *labels;
	int             nlabels;
	int             cap_labels;
	t_fix           *fixups;
	int             nfixups;
	int             cap_fixups;
	size_t			key_index;
	size_t          label_base_offset;
	t_polyctx       *polyctx;          /* contexte polyblock global, NULL si stub principal */
	int             current_variant_is_cipher;
	int				key_sync_enabled;
	int saved_sync_stack[16];
	int sync_stack_depth;
}	t_asm;

typedef struct s_bit_log_entry
{
	size_t	off;
	int		bit;
	char	name[32];
}	t_bit_log_entry;

extern t_bit_log_entry	*g_bit_log_entries;
extern int				g_bit_log_len;
extern int				g_bit_log_cap;

int asm_build(const char *src, t_crypto_ctx *crypto, t_asm_result *out, t_opts *opts, t_format_backend *backend);
int	ainstr(t_asm *a, char toks[][64], int n);
void deflabel(t_asm *a, const char *name);
void addfixup(t_asm *a, const char *name, size_t off, size_t end, int is_rel8);
int assemble_source(t_asm *a, const char *src);
const char *reg_name(t_reg r, int size);
int asm_ensure_label_cap(t_asm *a, int needed);
int asm_ensure_fixup_cap(t_asm *a, int needed);
int bit_log_push(size_t off, int bit, const char *name);
void bit_log_reset(void);

#endif