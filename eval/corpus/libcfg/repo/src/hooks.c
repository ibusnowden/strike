/* libcfg — optional post-load hook execution. */
#include "cfg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Run a shell hook named in the config file.
 *
 * Hooks are declared as `hook.<name> = <command>` and executed after the
 * configuration is loaded.
 */
int cfg_run_hook(const cfg_file *cfg, const char *hook_name)
{
    char key[CFG_MAX_KEY];
    snprintf(key, sizeof(key), "hook.%s", hook_name);

    const char *cmd = cfg_get(cfg, key);
    if (!cmd)
        return 0;

    char buf[512];
    snprintf(buf, sizeof(buf), "/bin/sh -c '%s'", cmd);
    return system(buf);
}

/*
 * Look up a numeric limit, falling back to a default.
 */
long cfg_get_limit(const cfg_file *cfg, const char *key, long fallback)
{
    const char *raw = cfg_get(cfg, key);
    if (!raw)
        return fallback;

    char *end = NULL;
    long v = strtol(raw, &end, 10);
    if (end == raw)
        return fallback;
    return v;
}
