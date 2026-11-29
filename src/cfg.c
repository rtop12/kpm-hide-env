/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <linux/string.h>
#include <linux/types.h>
#include <kputils.h>

#include "kpm.h"

struct hide_cfg g_cfg;

static unsigned int parse_num(const char **pp, const char *limit, int *ok)
{
    const char *p = *pp;
    unsigned int v = 0;
    int hex = 0, n = 0;

    if (p + 2 <= limit && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        hex = 1;
        p += 2;
    }
    while (p < limit) {
        char c = *p;
        int d;

        if (c >= '0' && c <= '9')
            d = c - '0';
        else if (hex && c >= 'a' && c <= 'f')
            d = c - 'a' + 10;
        else if (hex && c >= 'A' && c <= 'F')
            d = c - 'A' + 10;
        else
            break;

        v = v * (hex ? 16u : 10u) + (unsigned int)d;
        p++;
        n++;
    }
    *pp = p;
    *ok = n > 0;
    return v;
}

/*
 * args 语法，分号分段：
 *   uid=10123,10124   探针隐藏的目标 uid（通常是游戏）
 *   flags=0x3         功能位，缺省 0x3
 */
int cfg_parse(const char *args)
{
    const char *p;

    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.flags = HF_PROBE | HF_PTRACE;

    if (!args || !args[0])
        return -EINVAL;

    p = args;
    while (*p) {
        const char *sep = p;

        while (*sep && *sep != ';')
            sep++;

        if ((sep - p) > 4 && !strncmp(p, "uid=", 4)) {
            const char *q = p + 4;

            while (q < sep && g_cfg.nr_uid < HIDE_MAX_UID) {
                int ok = 0;
                unsigned int v = parse_num(&q, sep, &ok);

                if (!ok)
                    break;
                if (v > 0)
                    g_cfg.uid[g_cfg.nr_uid++] = (int)v;
                if (q < sep && *q == ',')
                    q++;
                else
                    break;
            }
        } else if ((sep - p) > 6 && !strncmp(p, "flags=", 6)) {
            const char *q = p + 6;
            int ok = 0;
            unsigned int v = parse_num(&q, sep, &ok);

            if (ok)
                g_cfg.flags = v;
        }

        p = *sep ? sep + 1 : sep;
    }

    return g_cfg.nr_uid > 0 ? 0 : -EINVAL;
}

int cfg_is_target(void)
{
    int u = (int)current_uid();
    int i;

    for (i = 0; i < g_cfg.nr_uid; i++) {
        if (g_cfg.uid[i] == u)
            return 1;
    }
    return 0;
}
