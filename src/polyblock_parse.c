/* polyblock_parse.c */
#include "polyblock.h"

typedef struct s_line_iter
{
    const char  *src;
    size_t      pos;
    size_t      len;
}   t_line_iter;

typedef struct s_dyn_accum
{
    char    *buf;
    size_t  len;
    size_t  cap;
}   t_dyn_accum;

static t_sync_mode parse_sync_flag(const char *line)
{
    if (strstr(line, "SYNC") && !strstr(line, "NOSYNC"))
        return (SYNC_ON);
    return (SYNC_NONE);
}

/* Alloue et retourne la ligne suivante sur la heap (sans limite fixe de taille).
** Retourne 1 si une ligne est lue, 0 en fin de source, -1 en cas d'erreur malloc. */
static int iter_next_line_heap(t_line_iter *it, char **out_line)
{
    size_t start;
    size_t line_len;
    char   *buf;

    *out_line = NULL;
    if (it->pos >= it->len)
        return (0);
    start = it->pos;
    while (it->pos < it->len && it->src[it->pos] != '\n')
        it->pos++;
    line_len = it->pos - start;
    if (it->pos < it->len && it->src[it->pos] == '\n')
        it->pos++;

    buf = malloc(line_len + 1);
    if (!buf)
        return (-1);
    if (line_len > 0)
        memcpy(buf, it->src + start, line_len);
    buf[line_len] = '\0';
    *out_line = buf;
    return (1);
}

static int line_is_directive(const char *line, const char *keyword)
{
    const char *p = line;

    while (*p == ' ' || *p == '\t')
        p++;
    if (*p != '%')
        return (0);
    p++;
    return (!strncmp(p, keyword, strlen(keyword)));
}

static void extract_id(const char *line, const char *keyword, char *out)
{
    const char *p = strstr(line, keyword);
    int i = 0;

    out[0] = '\0';
    if (!p)
    {
        fprintf(stderr, "polyblock: mot-cle '%s' introuvable dans la ligne\n", keyword);
        return;
    }
    p += strlen(keyword);
    while (*p == ' ' || *p == '\t')
        p++;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n'
            && *p != '%' && i < MAX_POLYBLOCK_NAME - 1)
        out[i++] = *p++;
    out[i] = '\0';
}

static int dyn_accum_init(t_dyn_accum *acc, size_t initial_cap)
{
    acc->cap = initial_cap > 0 ? initial_cap : 1024;
    acc->len = 0;
    acc->buf = malloc(acc->cap);
    if (!acc->buf)
    {
        acc->cap = 0;
        return (-1);
    }
    acc->buf[0] = '\0';
    return (0);
}

static void dyn_accum_free(t_dyn_accum *acc)
{
    free(acc->buf);
    acc->buf = NULL;
    acc->len = 0;
    acc->cap = 0;
}

static int dyn_accum_line(t_dyn_accum *acc, const char *line)
{
    size_t linelen = strlen(line);
    size_t needed = acc->len + linelen + 2;

    if (needed > acc->cap)
    {
        size_t new_cap = acc->cap * 2;
        char   *new_buf;

        if (new_cap < needed)
            new_cap = needed + 1024;
        new_buf = realloc(acc->buf, new_cap);
        if (!new_buf)
            return (-1);
        acc->buf = new_buf;
        acc->cap = new_cap;
    }
    memcpy(acc->buf + acc->len, line, linelen);
    acc->len += linelen;
    acc->buf[acc->len++] = '\n';
    acc->buf[acc->len] = '\0';
    return (0);
}

static t_decrypt_method method_from_str(const char *s)
{
    if (!strcmp(s, "ADD")) return (METHOD_ADD);
    if (!strcmp(s, "SUB")) return (METHOD_SUB);
    if (!strcmp(s, "XOR")) return (METHOD_XOR);
    if (!strcmp(s, "MOV")) return (METHOD_MOV);
    if (!strcmp(s, "LEA")) return (METHOD_LEA);
    return (-1);
}

/* Parse les methodes et breakpoints d'une directive DECRYPT entierement sur la heap */
static int fill_decrypt_spec(t_decrypt_spec *spec, const char *line,
        const char *target_id, int allow_default_methods)
{
    const char  *p;
    char        *rest;
    char        *qmark;
    char        *methods_part;
    char        *breakpoints_part;
    char        *tok;

    memset(spec, 0, sizeof(*spec));
    strncpy(spec->target_identifier, target_id, MAX_POLYBLOCK_NAME - 1);
    spec->target_identifier[MAX_POLYBLOCK_NAME - 1] = '\0';

    p = strstr(line, target_id);
    if (!p)
    {
        fprintf(stderr, "polyblock: incoherence interne, target_id introuvable dans la ligne\n");
        return (-1);
    }
    p += strlen(target_id);
    while (*p == ' ' || *p == '\t')
        p++;

    rest = strdup(p);
    if (!rest)
        return (-1);

    qmark = strchr(rest, '?');
    if (qmark)
    {
        *qmark = '\0';
        methods_part = strdup(rest);
        breakpoints_part = strdup(qmark + 1);
    }
    else
    {
        methods_part = strdup(rest);
        breakpoints_part = strdup("");
    }
    free(rest);

    if (!methods_part || !breakpoints_part)
    {
        free(methods_part);
        free(breakpoints_part);
        return (-1);
    }

    tok = strtok(methods_part, ", \t");
    while (tok && spec->n_methods < MAX_DECRYPT_METHODS)
    {
        if (!strcmp(tok, "SYNC"))
        {
            spec->sync = SYNC_ON;
            tok = strtok(NULL, ", \t");
            continue;
        }
        if (!strcmp(tok, "NOSYNC"))
        {
            spec->sync = SYNC_NONE;
            tok = strtok(NULL, ", \t");
            continue;
        }
        int m = method_from_str(tok);
        if (m < 0)
        {
            fprintf(stderr, "polyblock: methode DECRYPT inconnue '%s'\n", tok);
            free(methods_part);
            free(breakpoints_part);
            return (-1);
        }
        spec->methods[spec->n_methods++] = (t_decrypt_method)m;
        tok = strtok(NULL, ", \t");
    }

    if (spec->n_methods == 0)
    {
        if (MAX_DECRYPT_METHODS >= 4)
        {
            spec->methods[0] = METHOD_XOR;
            spec->methods[1] = METHOD_ADD;
            spec->methods[2] = METHOD_SUB;
            spec->methods[3] = METHOD_MOV;
            spec->n_methods = 4;
        }
        else
        {
            fprintf(stderr, "polyblock: aucune methode DECRYPT specifiee pour '%s'\n", target_id);
            free(methods_part);
            free(breakpoints_part);
            return (-1);
        }
    }
    if (breakpoints_part[0])
    {
        tok = strtok(breakpoints_part, ", \t");
        while (tok && spec->n_breakpoints < MAX_BREAKPOINTS)
        {
            char *colon = strchr(tok, ':');
            if (!colon)
            {
                fprintf(stderr, "polyblock: breakpoint DECRYPT mal forme '%s'\n", tok);
                free(methods_part);
                free(breakpoints_part);
                return (-1);
            }
            *colon = '\0';
            spec->breakpoints[spec->n_breakpoints].byte_index = (size_t)strtoull(tok, NULL, 0);
            strncpy(spec->breakpoints[spec->n_breakpoints].label, colon + 1,
                    MAX_POLYBLOCK_NAME - 1);
            spec->breakpoints[spec->n_breakpoints].label[MAX_POLYBLOCK_NAME - 1] = '\0';
            spec->n_breakpoints++;
            tok = strtok(NULL, ", \t");
        }
    }

    free(methods_part);
    free(breakpoints_part);
    return (0);
}

static int parse_decrypt_directive(t_polyctx *ctx, t_polyblock *blk,
        const char *line, t_block_variant *variant)
{
    char            target_id[MAX_POLYBLOCK_NAME];
    t_decrypt_spec  *spec;

    (void)ctx;
    (void)blk;
    fprintf(stderr, "[DEBUG] parse_decrypt_directive line='%s'\n", line);

    extract_id(line, "DECRYPT", target_id);
    if (target_id[0] == '\0')
    {
        fprintf(stderr, "polyblock: %%DECRYPT sans identifiant cible\n");
        return (-1);
    }
    if (variant->n_decrypts >= MAX_DECRYPT_SPECS)
    {
        fprintf(stderr, "polyblock: MAX_DECRYPT_SPECS depasse\n");
        return (-1);
    }
    spec = &variant->decrypts[variant->n_decrypts++];
    if (fill_decrypt_spec(spec, line, target_id, 0) < 0)
    {
        variant->n_decrypts--;
        return (-1);
    }
    return (0);
}

static int parse_decrypt_directive_root(t_polyctx *ctx, const char *line)
{
    char            target_id[MAX_POLYBLOCK_NAME];
    t_decrypt_spec  *spec;

    extract_id(line, "DECRYPT", target_id);
    if (target_id[0] == '\0')
    {
        fprintf(stderr, "polyblock: %%DECRYPT sans identifiant cible\n");
        return (-1);
    }
    if (ctx->n_root_decrypts >= MAX_DECRYPT_SPECS)
    {
        fprintf(stderr, "polyblock: MAX_DECRYPT_SPECS depasse (racine)\n");
        return (-1);
    }
    spec = &ctx->root_decrypts[ctx->n_root_decrypts++];
    if (fill_decrypt_spec(spec, line, target_id, 1) < 0)
    {
        ctx->n_root_decrypts--;
        return (-1);
    }
    return (0);
}

static t_polyblock *parse_polyblock(t_polyctx *ctx, t_line_iter *it,
        const char *identifier, t_polyblock *parent)
{
    t_polyblock *blk;
    int         blk_idx;
    char        *line = NULL;
    t_dyn_accum *current_accum = NULL;
    int         in_ciphertext = 0;
    t_dyn_accum cipher_acc;
    t_dyn_accum plain_acc;
    t_sync_mode cipher_sync = SYNC_NONE;
    t_sync_mode plain_sync = SYNC_NONE;
    int         rc;

    fprintf(stderr, "[DEBUG] parse_polyblock('%s')\n", identifier);

    if (ctx->n_blocks >= MAX_POLYBLOCKS)
    {
        fprintf(stderr, "polyblock: MAX_POLYBLOCKS depasse\n");
        return (NULL);
    }
    if (dyn_accum_init(&cipher_acc, 4096) < 0)
        return (NULL);
    if (dyn_accum_init(&plain_acc, 4096) < 0)
    {
        dyn_accum_free(&cipher_acc);
        return (NULL);
    }

    blk_idx = ctx->n_blocks++;
    blk = &ctx->blocks[blk_idx];
    memset(blk, 0, sizeof(*blk));
    strncpy(blk->identifier, identifier, MAX_POLYBLOCK_NAME - 1);
    blk->identifier[MAX_POLYBLOCK_NAME - 1] = '\0';
    blk->parent = parent;

    while ((rc = iter_next_line_heap(it, &line)) > 0)
    {
        if (line_is_directive(line, "POLYBLOCK_END"))
        {
            free(line);
            line = NULL;
            break;
        }
        if (line_is_directive(line, "CIPHERTEXT"))
        {
            in_ciphertext = 1;
            cipher_sync = parse_sync_flag(line);
            current_accum = &cipher_acc;
            free(line);
            line = NULL;
            continue;
        }
        if (line_is_directive(line, "PLAINTEXT"))
        {
            in_ciphertext = 0;
            plain_sync = parse_sync_flag(line);
            current_accum = &plain_acc;
            free(line);
            line = NULL;
            continue;
        }
        if (line_is_directive(line, "POLYBLOCK_START"))
        {
            char        child_id[MAX_POLYBLOCK_NAME];
            t_polyblock *child;

            extract_id(line, "POLYBLOCK_START", child_id);
            free(line);
            line = NULL;

            child = parse_polyblock(ctx, it, child_id, blk);
            if (!child)
                goto fail;
            if (blk->n_children >= MAX_CHILDREN)
            {
                fprintf(stderr, "polyblock: MAX_CHILDREN depasse dans '%s'\n", blk->identifier);
                goto fail;
            }
            blk->children[blk->n_children++] = child;
            if (current_accum)
            {
                char ref[MAX_POLYBLOCK_NAME + 32];
                snprintf(ref, sizeof(ref), "%%polyblock_ref %s", child_id);
                if (dyn_accum_line(current_accum, ref) < 0)
                    goto fail;
            }
            continue;
        }
        if (line_is_directive(line, "DECRYPT"))
        {
            int decrypt_index;

            if (parse_decrypt_directive(ctx, blk, line,
                    in_ciphertext ? &blk->ciphertext : &blk->plaintext) < 0)
                goto fail;
            decrypt_index = (in_ciphertext ? blk->ciphertext.n_decrypts : blk->plaintext.n_decrypts) - 1;
            if (current_accum)
            {
                char ref[64];
                snprintf(ref, sizeof(ref), "%%decrypt_slot %d", decrypt_index);
                if (dyn_accum_line(current_accum, ref) < 0)
                    goto fail;
            }
            free(line);
            line = NULL;
            continue;
        }
        if (current_accum)
        {
            if (dyn_accum_line(current_accum, line) < 0)
                goto fail;
        }
        free(line);
        line = NULL;
    }

    if (rc < 0)
        goto fail;

    blk->ciphertext.src = cipher_acc.buf;
    blk->ciphertext.src_len = cipher_acc.len;
    blk->ciphertext.sync = cipher_sync;
    blk->plaintext.src = plain_acc.buf;
    blk->plaintext.src_len = plain_acc.len;
    blk->plaintext.sync = plain_sync;

    strncpy(ctx->block_names[blk_idx], identifier, MAX_POLYBLOCK_NAME - 1);
    ctx->block_names[blk_idx][MAX_POLYBLOCK_NAME - 1] = '\0';
    return (blk);

fail:
    free(line);
    dyn_accum_free(&cipher_acc);
    dyn_accum_free(&plain_acc);
    return (NULL);
}

static int is_direct_child(t_polyblock *blk, const char *target_id)
{
    int i;

    for (i = 0; i < blk->n_children; i++)
        if (!strcmp(blk->children[i]->identifier, target_id))
            return (1);
    return (0);
}

static void collect_depends_from_variant(t_polyblock *blk, t_block_variant *variant)
{
    int i;
    int j;
    int already;

    for (i = 0; i < variant->n_decrypts; i++)
    {
        const char *target = variant->decrypts[i].target_identifier;

        if (is_direct_child(blk, target))
            continue;
        if (!strcmp(target, blk->identifier))
            continue;
        already = 0;
        for (j = 0; j < blk->n_depends; j++)
            if (!strcmp(blk->depends_on[j], target))
                already = 1;
        if (!already)
        {
            if (blk->n_depends >= MAX_CHILDREN)
            {
                fprintf(stderr, "polyblock: trop de dependances pour '%s'\n", blk->identifier);
                continue;
            }
            blk->depends_on[blk->n_depends] = strdup(target);
            if (blk->depends_on[blk->n_depends])
                blk->n_depends++;
        }
    }
}

static void build_dependencies(t_polyblock *blk)
{
    int i;

    collect_depends_from_variant(blk, &blk->ciphertext);
    collect_depends_from_variant(blk, &blk->plaintext);
    for (i = 0; i < blk->n_children; i++)
        build_dependencies(blk->children[i]);
}

t_polyctx *polyblock_parse_all(const char *source)
{
    t_polyctx   *ctx;
    t_line_iter it;
    char        *line = NULL;
    t_dyn_accum root_accum;
    int         rc;

    if (!source)
        return (NULL);
    ctx = calloc(1, sizeof(t_polyctx));
    if (!ctx)
        return (NULL);
    if (dyn_accum_init(&root_accum, 8192) < 0)
    {
        free(ctx);
        return (NULL);
    }

    it.src = source;
    it.pos = 0;
    it.len = strlen(source);

    while ((rc = iter_next_line_heap(&it, &line)) > 0)
    {
        if (line_is_directive(line, "POLYBLOCK_START"))
        {
            char        id[MAX_POLYBLOCK_NAME];
            t_polyblock *child;
            char        ref[MAX_POLYBLOCK_NAME + 32];

            extract_id(line, "POLYBLOCK_START", id);
            free(line);
            line = NULL;

            child = parse_polyblock(ctx, &it, id, NULL);
            if (!child)
                goto fail;
            snprintf(ref, sizeof(ref), "%%polyblock_ref %s", id);
            if (dyn_accum_line(&root_accum, ref) < 0)
                goto fail;
        }
        else if (line_is_directive(line, "DECRYPT"))
        {
            int     decrypt_index;
            char    ref[64];

            if (parse_decrypt_directive_root(ctx, line) < 0)
                goto fail;
            decrypt_index = ctx->n_root_decrypts - 1;
            snprintf(ref, sizeof(ref), "%%decrypt_slot_root %d", decrypt_index);
            if (dyn_accum_line(&root_accum, ref) < 0)
                goto fail;
            free(line);
            line = NULL;
        }
        else
        {
            if (dyn_accum_line(&root_accum, line) < 0)
                goto fail;
            free(line);
            line = NULL;
        }
    }

    if (rc < 0)
        goto fail;

    ctx->root_src = root_accum.buf;

    {
        int i;
        for (i = 0; i < ctx->n_blocks; i++)
            if (!ctx->blocks[i].parent)
                build_dependencies(&ctx->blocks[i]);
    }
    return (ctx);

fail:
    free(line);
    dyn_accum_free(&root_accum);
    free(ctx);
    return (NULL);
}