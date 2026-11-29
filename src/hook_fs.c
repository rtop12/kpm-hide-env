/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <compiler.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <syscall.h>
#include <kputils.h>
#include <hook.h>

#include "kpm.h"

/*
 * 两类隐藏共用同一批系统调用：
 *   1. 探针节点   —— 只对游戏 uid 生效
 *   2. /proc/<pid> —— 对所有调用者生效，挡掉对客户端的直查
 * 四个调用的 pathname 都在 index 1。
 */
static int path_hit(const char *path)
{
    char pat[32];
    int n;

    if (cfg_is_target() && (g_cfg.flags & HF_PROBE)) {
        if (rules_hit(path))
            return 1;
    }

    if (g_client) {
        n = snprintf(pat, sizeof(pat), "/proc/%d", g_client->tgid);
        if (n > 0 && strstr(path, pat))
            return 1;
    }
    return 0;
}

static void before_fs(hook_fargs4_t *args, void *udata)
{
    char path[HIDE_PATH_LEN];
    const char __user *up;
    long n;

    (void)udata;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up)
        return;

    n = compat_strncpy_from_user(path, up, sizeof(path));
    if (n <= 0)
        return;

    if (path_hit(path)) {
        args->ret = (unsigned long)-ENOENT;
        args->skip_origin = 1;
    }
}

static const int k_fs_nr[] = {
    __NR_openat,
    __NR_faccessat,
    __NR_statx,
    __NR_newfstatat,
#ifdef __NR_openat2
    __NR_openat2,
#endif
#ifdef __NR_faccessat2
    __NR_faccessat2,
#endif
};

static int g_hooked;

int fs_hook_install(void)
{
    int i;

    for (i = 0; i < N_ELEM(k_fs_nr); i++) {
        hook_err_t e = hook_syscalln(k_fs_nr[i], 4, before_fs, 0, 0);

        if (e) {
            while (--i >= 0)
                unhook_syscalln(k_fs_nr[i], before_fs, 0);
            return (int)e;
        }
        g_hooked++;
    }
    return 0;
}

void fs_hook_uninstall(void)
{
    int i;

    for (i = 0; i < g_hooked; i++)
        unhook_syscalln(k_fs_nr[i], before_fs, 0);
    g_hooked = 0;
}
