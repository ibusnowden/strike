/* libcfg — a small INI-style configuration parser. */
#ifndef LIBCFG_H
#define LIBCFG_H

#include <stddef.h>

#define CFG_MAX_KEY   64
#define CFG_MAX_VALUE 256

typedef struct {
    char key[CFG_MAX_KEY];
    char value[CFG_MAX_VALUE];
} cfg_entry;

typedef struct {
    cfg_entry *entries;
    size_t count;
    size_t capacity;
    char   *source;
} cfg_file;

cfg_file *cfg_open(const char *path);
void      cfg_close(cfg_file *cfg);
int       cfg_parse_line(cfg_file *cfg, const char *line);
const char *cfg_get(const cfg_file *cfg, const char *key);
int       cfg_dump(const cfg_file *cfg);

/* util.c */
void *cfg_alloc_array(size_t count, size_t size);
void  cfg_log(const char *msg);
int   cfg_copy_token(char *dst, size_t dstsz, const char *src, size_t srclen);

/* hooks.c */
int cfg_run_hook(const cfg_file *cfg, const char *hook_name);

#endif
