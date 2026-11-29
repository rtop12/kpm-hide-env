/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <linux/string.h>
#include <compiler.h>
#include <ktypes.h>

#include "kpm.h"

/*
 * 探针隐藏规则：
 *   pfx = NULL  任意路径
 *   key = ""    命中 pfx 后整目录隐藏
 */
struct hide_rule {
    const char *pfx;
    const char *key;
};

static const struct hide_rule k_rules[] = {
    { "/sys/class/kgsl/kgsl-3d0/", "gpubusy" },
    { "/sys/class/kgsl/kgsl-3d0/", "gpu_busy_percentage" },
    { "/sys/class/kgsl/kgsl-3d0/", "gpuclk" },
    { "/sys/class/kgsl/kgsl-3d0/", "gpu_load" },
    { "/sys/class/kgsl/kgsl-3d0/", "gpu_model" },
    { "/sys/class/kgsl/kgsl-3d0/", "memstore" },
    { "/sys/class/kgsl/kgsl-3d0/", "gpu_mem" },

    { "/sys/class/devfreq/gpufreq/", "cur_freq" },
    { "/sys/class/devfreq/gpufreq/", "max_freq" },
    { "/sys/class/devfreq/gpufreq/", "min_freq" },
    { "/sys/devices/platform/", "devfreq/gpufreq" },

    { "/sys/kernel/gpu/", "gpu_busy" },
    { "/sys/kernel/gpu/", "gpu_freq" },
    { "/sys/kernel/gpu/", "gpu_utilization" },
    { "/proc/gpuinfo", "" },
    { "/proc/mali/", "" },

    { "/sys/kernel/debug/kgsl/", "" },
};

int rules_hit(const char *path)
{
    int i;

    if (!path || !path[0])
        return 0;

    for (i = 0; i < N_ELEM(k_rules); i++) {
        const struct hide_rule *r = &k_rules[i];

        if (r->pfx && !strstr(path, r->pfx))
            continue;
        if (!r->key[0])
            return 1;
        if (strstr(path, r->key))
            return 1;
    }
    return 0;
}
