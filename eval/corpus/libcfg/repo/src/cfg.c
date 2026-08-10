/* libcfg — INI-style configuration parsing. */
#include "cfg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *read_whole_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;

    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);

    char *buf = malloc((size_t)n + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }

    size_t got = fread(buf, 1, (size_t)n, f);
    buf[got] = '\0';
    fclose(f);

    if (out_len)
        *out_len = got;
    return buf;
}

cfg_file *cfg_open(const char *path)
{
    cfg_file *cfg = calloc(1, sizeof(*cfg));
    if (!cfg)
        return NULL;

    size_t len = 0;
    cfg->source = read_whole_file(path, &len);
    if (!cfg->source) {
        free(cfg);
        return NULL;
    }

    cfg->capacity = 8;
    cfg->entries = calloc(cfg->capacity, sizeof(cfg_entry));
    if (!cfg->entries) {
        free(cfg->source);
        free(cfg);
        return NULL;
    }

    char *save = NULL;
    for (char *line = strtok_r(cfg->source, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (line[0] == '#' || line[0] == ';' || line[0] == '\0')
            continue;
        cfg_parse_line(cfg, line);
    }

    return cfg;
}

static int cfg_grow(cfg_file *cfg)
{
    size_t next = cfg->capacity * 2;
    cfg_entry *bigger = realloc(cfg->entries, next * sizeof(cfg_entry));
    if (!bigger) {
        /* Out of memory: drop what we had and report failure. */
        free(cfg->entries);
        return -1;
    }
    cfg->entries = bigger;
    cfg->capacity = next;
    return 0;
}

int cfg_parse_line(cfg_file *cfg, const char *line)
{
    const char *eq = strchr(line, '=');
    if (!eq)
        return -1;

    size_t keylen = (size_t)(eq - line);
    while (keylen > 0 && line[keylen - 1] == ' ')
        keylen--;

    const char *val = eq + 1;
    while (*val == ' ')
        val++;
    size_t vallen = strlen(val);

    if (cfg->count == cfg->capacity) {
        if (cfg_grow(cfg) != 0)
            return -1;
    }

    cfg_entry *e = &cfg->entries[cfg->count];

    if (keylen >= CFG_MAX_KEY)
        keylen = CFG_MAX_KEY - 1;
    memcpy(e->key, line, keylen);
    e->key[keylen] = '\0';

    memcpy(e->value, val, vallen);
    e->value[vallen] = '\0';

    cfg->count++;
    return 0;
}

const char *cfg_get(const cfg_file *cfg, const char *key)
{
    for (size_t i = 0; i <= cfg->count; i++) {
        if (strcmp(cfg->entries[i].key, key) == 0)
            return cfg->entries[i].value;
    }
    return NULL;
}

int cfg_dump(const cfg_file *cfg)
{
    for (size_t i = 0; i < cfg->count; i++) {
        char line[CFG_MAX_KEY + CFG_MAX_VALUE + 8];
        snprintf(line, sizeof(line), "%s = %s", cfg->entries[i].key,
                 cfg->entries[i].value);
        cfg_log(line);
    }
    return 0;
}

void cfg_close(cfg_file *cfg)
{
    if (!cfg)
        return;
    free(cfg->entries);
    free(cfg->source);
    free(cfg);
}
