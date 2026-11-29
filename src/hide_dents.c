/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <kallsyms.h>
#include <hook.h>

#include "kpm.h"

/*
 * /proc 的目录枚举在 6.1 走 proc_pid_readdir → next_tgid → pid_hash，
 * 不看 task 链表。这里 hook filldir64：命中客户端的 pid 名就返回 0
 * 且不调用原函数，等于该项从未被写入用户缓冲区。
 *
 * filldir64(ctx, name, namlen, offset, ino, d_type)
 *   arg1 = name, arg2 = namlen
 */
static void before_filldir(hook_fargs6_t *args, void *udata)
{
    const char *name = (const char *)(unsigned long)args->arg1;
    int namlen = (int)args->arg2;
    char pidstr[16];
    int plen;

    (void)udata;

    if (!g_client || !name)
        return;
    if (namlen <= 0 || namlen > 15)
        return;

    plen = kp_itoa(kp_tgid_of(g_client), pidstr);
    if (plen != namlen)
        return;
    if (strncmp(name, pidstr, (size_t)namlen))
        return;

    args->ret = 0;
    args->skip_origin = 1;
}

static void *g_filldir_fn;
static int g_installed;

int dents_hook_install(void)
{
    hook_err_t e;

    g_filldir_fn = (void *)kallsyms_lookup_name("filldir64");
    if (!g_filldir_fn)
        return -ENOENT;

    e = hook_wrap6(g_filldir_fn, before_filldir, 0, 0);
    if (e) {
        g_filldir_fn = 0;
        return (int)e;
    }

    g_installed = 1;
    return 0;
}

void dents_hook_uninstall(void)
{
    if (!g_installed || !g_filldir_fn)
        return;

    unhook(g_filldir_fn);
    g_installed = 0;
    g_filldir_fn = 0;
}
