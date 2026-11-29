/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <linux/string.h>
#include <syscall.h>
#include <kputils.h>
#include <hook.h>

#include "kpm.h"

/* arm64 的 asm-generic 里叫 __NR3264_fstatat，这里补一个别名 */
#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif

static int client_path(const char *path)
{
    char pat[24];
    int n = 0;

    pat[n++] = '/'; pat[n++] = 'p'; pat[n++] = 'r';
    pat[n++] = 'o'; pat[n++] = 'c'; pat[n++] = '/';
    n += kp_itoa(kp_tgid_of(g_client), pat + n);
    pat[n] = 0;

    return strstr(path, pat) != NULL;
}

static int path_hit(const char *path)
{
    if (cfg_is_target() && (g_cfg.flags & HF_PROBE)) {
        if (rules_hit(path))
            return 1;
    }
    if (g_client && client_path(path))
        return 1;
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
