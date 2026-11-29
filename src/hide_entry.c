/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <compiler.h>
#include <linux/types.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/string.h>
#include <syscall.h>
#include <kputils.h>
#include <hook.h>

#include "kpm.h"

#define KP_OP     0x4B48ul
#define KP_MAGIC  0x4B504844ul

/* 客户端唯一来源：谁调 kp_guard()，谁就是 g_client */
struct task_struct *g_client;

int hide_attach(struct task_struct *t)
{
    if (g_client)
        return -EBUSY;

    if (!t)
        return -EINVAL;

    /* 名字先换掉，后面所有视图都跟着它走 */
    strscpy(t->comm, "RenderThread", TASK_COMM_LEN);

    get_task_struct(t);
    g_client = t;
    return 0;
}

void hide_detach(void)
{
    struct task_struct *t = g_client;

    if (!t)
        return;

    g_client = NULL;
    put_task_struct(t);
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

static int g_installed;

int entry_install(void)
{
    hook_err_t e = hook_syscalln(__NR_prctl, 4, before_prctl, 0, 0);

    if (e)
        return (int)e;
    g_installed = 1;
    return 0;
}

void entry_uninstall(void)
{
    if (!g_installed)
        return;
    unhook_syscalln(__NR_prctl, before_prctl, 0);
    g_installed = 0;
}
