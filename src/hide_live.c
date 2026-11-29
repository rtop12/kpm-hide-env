/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <compiler.h>
#include <linux/types.h>
#include <linux/sched.h>
#include <syscall.h>
#include <kputils.h>
#include <hook.h>

#include "kpm.h"

#define PTRACE_ATTACH  16
#define PTRACE_SEIZE   0x4206
#define PTRACE_INTERRUPT 0x4207

static int is_client(int pid)
{
    return g_client && pid == (int)g_client->tgid;
}

/* kill / tgkill / process_vm_readv / sched_getaffinity：pid 都在 index 0 */
static void before_pid0(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    if (is_client((int)syscall_argn(args, 0))) {
        args->ret = (unsigned long)-ESRCH;
        args->skip_origin = 1;
    }
}

/* getpriority / setpriority：who 在 index 1，0 表示当前进程 */
static void before_prio(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    if (is_client((int)syscall_argn(args, 1))) {
        args->ret = (unsigned long)-ESRCH;
        args->skip_origin = 1;
    }
}

/* ptrace：request 在 0，pid 在 1 */
static void before_ptrace(hook_fargs4_t *args, void *udata)
{
    unsigned long req = syscall_argn(args, 0);

    (void)udata;
    if (req != PTRACE_ATTACH && req != PTRACE_SEIZE && req != PTRACE_INTERRUPT)
        return;

    if (is_client((int)syscall_argn(args, 1))) {
        args->ret = (unsigned long)-ESRCH;
        args->skip_origin = 1;
    }
}

static const int k_pid0_nr[] = {
    __NR_kill,
    __NR_tgkill,
#ifdef __NR_process_vm_readv
    __NR_process_vm_readv,
#endif
#ifdef __NR_process_vm_writev
    __NR_process_vm_writev,
#endif
    __NR_sched_getaffinity,
    __NR_sched_setaffinity,
};

static const int k_prio_nr[] = {
    __NR_getpriority,
    __NR_setpriority,
};

static int g_pid0;
static int g_prio;
static int g_ptrace;

int live_hook_install(void)
{
    int i;

    for (i = 0; i < N_ELEM(k_pid0_nr); i++) {
        hook_err_t e = hook_syscalln(k_pid0_nr[i], 4, before_pid0, 0, 0);

        if (e)
            goto rollback;
        g_pid0++;
    }

    for (i = 0; i < N_ELEM(k_prio_nr); i++) {
        hook_err_t e = hook_syscalln(k_prio_nr[i], 4, before_prio, 0, 0);

        if (e)
            goto rollback;
        g_prio++;
    }

    if (g_cfg.flags & HF_PTRACE) {
        hook_err_t e = hook_syscalln(__NR_ptrace, 4, before_ptrace, 0, 0);

        if (e)
            goto rollback;
        g_ptrace = 1;
    }
    return 0;

rollback:
    live_hook_uninstall();
    return -1;
}

void live_hook_uninstall(void)
{
    int i;

    for (i = 0; i < g_pid0; i++)
        unhook_syscalln(k_pid0_nr[i], before_pid0, 0);
    g_pid0 = 0;

    for (i = 0; i < g_prio; i++)
        unhook_syscalln(k_prio_nr[i], before_prio, 0);
    g_prio = 0;

    if (g_ptrace) {
        unhook_syscalln(__NR_ptrace, before_ptrace, 0);
        g_ptrace = 0;
    }
}
