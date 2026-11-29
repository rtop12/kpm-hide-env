/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <compiler.h>
#include <ktypes.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <kallsyms.h>
#include <syscall.h>
#include <kputils.h>
#include <hook.h>

#include "kpm.h"

#define KP_OP     0x4B48ul
#define KP_MAGIC  0x4B504844ul

struct task_struct *g_client;

int hide_attach(struct task_struct *t)
{
    if (g_client)
        return -EBUSY;
    if (!t)
        return -EINVAL;

    /* 名字先换掉，后面别的视图都跟着走 */
    strscpy(kp_comm_of(t), "RenderThread", TASK_COMM_LEN);

    g_client = t;
    return 0;
}

void hide_detach(void)
{
    g_client = NULL;
}

/*
 * do_exit 之前必须摘掉引用。KP 不提供 get_task_struct，
 * 这里不持有引用，所以客户端一退出 g_client 就会悬空。
 */
static void before_do_exit(hook_fargs1_t *args, void *udata)
{
    (void)args;
    (void)udata;

    if (g_client && current == g_client)
        hide_detach();
}

static void before_prctl(hook_fargs4_t *args, void *udata)
{
    unsigned long op    = syscall_argn(args, 0);
    unsigned long magic = syscall_argn(args, 1);

    (void)udata;

    if (op != KP_OP || magic != KP_MAGIC)
        return;

    args->ret = (unsigned long)hide_attach(current);
    args->skip_origin = 1;
}

static int g_entry;
static int g_exit;
static void *g_do_exit_fn;

int entry_install(void)
{
    hook_err_t e;

    e = hook_syscalln(__NR_prctl, 4, before_prctl, 0, 0);
    if (e)
        return (int)e;
    g_entry = 1;

    g_do_exit_fn = (void *)kallsyms_lookup_name("do_exit");
    if (g_do_exit_fn) {
        e = hook_wrap1(g_do_exit_fn, before_do_exit, 0, 0);
        if (!e)
            g_exit = 1;
    }
    return 0;
}

void entry_uninstall(void)
{
    if (g_exit && g_do_exit_fn) {
        unhook(g_do_exit_fn);
        g_exit = 0;
        g_do_exit_fn = 0;
    }
    if (g_entry) {
        unhook_syscalln(__NR_prctl, before_prctl, 0);
        g_entry = 0;
    }
    hide_detach();
}
