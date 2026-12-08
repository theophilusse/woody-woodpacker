#include "woody.h"

static char	*src_load(const char *path)
{
	FILE *f;
	long current_position;
    size_t size;
    char *raw;

	if (!path)
		return (NULL);
	f = fopen(path, "r");
	if (f == NULL)
	{
		printf("Error reading %s\n", path);
		return (NULL);
	}
	current_position = ftell(f);
	if (fseek(f, 0, SEEK_END) == -1)
	{
		printf("Error reading %s\n", path);
		fclose(f);
		return (NULL);
	}
	size = (size_t)ftell(f);
	fseek(f, current_position, SEEK_SET);
	if (!(raw = malloc(size + 1)))
	{
		printf("Error allocating memory\n");
		fclose(f);
		return (NULL);
	}
	if (fread(raw, 1, size, f) != size)
	{
		printf("Error reading %s\n", path);
		fclose(f);
		free(raw);
		return (NULL);
	}
	raw[size] = '\0';
	fclose(f);
    return (raw);
}

/*
static char *strdup(const char *src)
{
    size_t len = strlen(src);
    char *dest;
    dest = malloc(len + 1);
    if (!dest)
        return (NULL);
    memcpy(dest, src, len + 1);
    return (dest);
}
*/

static char *emit_polyblock_start(char *label)
{
    char *result;

    size_t len = strlen(label) + strlen("%POLYBLOCK_START \n");
    result = malloc(len);
    if (!result)
        return (NULL);
    snprintf(result, len,
        "%%POLYBLOCK_START %s\n",
        label);
    return (result);
}

static char *emit_polyblock_end()
{
    return (strdup("%POLYBLOCK_END\n"));
}

static char *emit_polyblock_ciphertext(int sync)
{

    char *result;

    size_t len = strlen("%CIPHERTEXT \n") + (sync ? 4 : 6) + 1;
    result = malloc(len);
    if (!result)
        return (NULL);
    snprintf(result, len,
        "%%CIPHERTEXT %s\n",
        sync ? "SYNC" : "NOSYNC");
    return (result);
}

static char *emit_polyblock_plaintext(int sync)
{

    char *result;

    size_t len = strlen("%PLAINTEXT \n") + (sync ? 4 : 6) + 1;
    result = malloc(len);
    if (!result)
        return (NULL);
    snprintf(result, len,
        "%%PLAINTEXT %s\n",
        sync ? "SYNC" : "NOSYNC");
    return (result);
}

static char *emit_polyblock_decrypt(char *label, int sync)
{

    char *result;

    size_t len = strlen(label) + strlen("%DECRYPT  \n") + (sync ? 4 : 6) + 1;
    result = malloc(len);
    if (!result)
        return (NULL);
    snprintf(result, len,
        "%%DECRYPT %s %s\n",
        label, sync ? "SYNC" : "NOSYNC");
    return (result);
}

char *build_stub_source(t_opts *opts)
{
    size_t      total_len;
    char        *result;
    const char  *blocks[64];
    int         n;
    int         i;

    n = 0;
    if (0)
    {
        blocks[n++] = strdup((char *)STUB_SCAN_START);
        blocks[n++] = strdup((char *)STUB_POLY_DEMO_BLOCKS);
        blocks[n++] = strdup((char *)STUB_SCAN_END);
        blocks[n++] = strdup((char *)STUB_POLY_DEMO_DATA);
    }
    if (0)
    {
        blocks[n++] = strdup((char *)STUB_AV_DETECT);
        blocks[n++] = strdup((char *)STUB_FOOTER);
        blocks[n++] = strdup((char *)STUB_AV_DATA);
    }
    if (1)
    {
        if (opts->source != NULL)
        {
            printf("Loading custom source\n");
            return (src_load(opts->source));
        }
        else
        {
            blocks[n++] = strdup((char *)STUB_SCAN_START);
            blocks[n++] = strdup((char *)STUB_HEADER);

            if (opts->use_polyblock)
            {
                blocks[n++] = emit_polyblock_start("main_polyblock");
                blocks[n++] = emit_polyblock_plaintext(0); // main_polyblock
                blocks[n++] = strdup("_JUNK 512\n");
                blocks[n++] = emit_polyblock_ciphertext(0); // main_polyblock
            }

            /* ── Anti-debug (ptrace) ── */
            if (opts->use_antidebug)
            {
                blocks[n++] = strdup((char *)STUB_ANTIDEBUG_1);
                blocks[n++] = strdup((char *)STUB_ANTIDEBUG_PROLOGUE);
                blocks[n++] = strdup((char *)STUB_DEBUGGER_DETECTED);
                blocks[n++] = strdup((char *)STUB_EVASION_FAIL);
            }
            blocks[n++] = strdup((char *)STUB_NO_ANTIDEBUG);
            if (opts->use_antiav)
            {
                blocks[n++] = strdup((char *)STUB_AV_DETECT);
            }
            blocks[n++] = strdup((char *)STUB_EVASION_COMPLETE);

            if (opts->use_polyblock)
            {
                blocks[n++] = emit_polyblock_start("second_polyblock");
                blocks[n++] = emit_polyblock_ciphertext(1); // second_polyblock
            }

            /* ── Source de la clé : LDE ou copie directe en clair ── */
            if (opts->use_lde)
                blocks[n++] = strdup((char *)STUB_ZERO_KEY);
            else
                blocks[n++] = strdup((char *)STUB_ZERO_KEY_NOLDE);

            /* ── Corps du LDE : actif (scan complet) ou bypass (rbp deja rempli) ── */
            if (opts->use_lde)
            {
                blocks[n++] = strdup((char *)STUB_RUN_LDE_ACTIVE);
                /* Piege anti-debug par corruption silencieuse (0xCC).
                ** Si desactive : on omet simplement ce bloc, l'execution tombe
                ** en fallthrough directement dans STUB_LDE_CORE_EPILOGUE (@o_24). */
                if (opts->use_int3_trap)
                    blocks[n++] = strdup((char *)STUB_LDE_INT3_TRAP);
                blocks[n++] = strdup((char *)STUB_LDE_CORE_EPILOGUE);
            }
            else
            {
                blocks[n++] = strdup((char *)STUB_RUN_LDE_BYPASS);
                /* Le dispatch complet doit rester present car @lde_done/@after_lde
                ** sont references par jmp @oep et d'autres blocs, meme si ce code
                ** n'est jamais execute en pratique (bypass saute direct a @lde_done). */
            }
            blocks[n++] = strdup((char *)STUB_LDE_DONE);

            blocks[n++] = strdup((char *)STUB_WRITE_WOODY);
            blocks[n++] = strdup((char *)STUB_AFTER_LDE);
            blocks[n++] = strdup((char *)STUB_SCAN_END);

            if (opts->debug_display)
            {
                blocks[n++] = strdup((char *)STUB_DEBUG_HEXBUF_SETUP);
                blocks[n++] = strdup((char *)STUB_DEBUG_HEXBUF_WRITE);
                blocks[n++] = strdup((char *)STUB_DEBUG_HEXBUF_TEARDOWN);
            }
            blocks[n++] = strdup((char *)STUB_PIE_BASE_CALC);
            blocks[n++] = strdup((char *)STUB_MPROTECT);
            blocks[n++] = strdup((char *)STUB_KSA);
            blocks[n++] = strdup((char *)STUB_PRGA);
            //blocks[n++] = STUB_SCAN_END;
            blocks[n++] = strdup((char *)STUB_FREE);
            blocks[n++] = strdup((char *)STUB_FOOTER);

            if (opts->use_polyblock)
            {
                blocks[n++] = emit_polyblock_plaintext(0); // second_polyblock
                blocks[n++] = strdup("_JUNK 512\n");
                blocks[n++] = emit_polyblock_end(); // End second_polyblock
                blocks[n++] = emit_polyblock_decrypt("second_polyblock", 0);
                blocks[n++] = emit_polyblock_end(); // End main_polyblock
                blocks[n++] = emit_polyblock_decrypt("main_polyblock", 0);
            }

            /* ── Données embarquées ── */
            if (opts->use_antidebug)
                blocks[n++] = strdup((char *)STUB_DATA_EVAMSG);
            blocks[n++] = strdup((char *)STUB_DATA_WOODYMSG);
            if (opts->use_antiav)
                blocks[n++] = strdup((char *)STUB_AV_DATA);
            if (!opts->use_lde)
                blocks[n++] = strdup((char *)STUB_DATA_CLEARKEY);
        }
    }

    /* ── Calcul de la taille totale et concatenation ── */
    total_len = 0;
    for (i = 0; i < n; i++)
        total_len += strlen(blocks[i]);

    result = malloc(total_len + 1);
    if (!result)
        return (NULL);
    result[0] = '\0';
    for (i = 0; i < n; i++)
    {
        strcat(result, blocks[i]);
        free((void *)blocks[i]);
    }
    printf("%s", result);
    return (result);
}