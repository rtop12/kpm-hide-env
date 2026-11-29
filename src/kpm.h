/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _KPM_HIDE_H
#define _KPM_HIDE_H

#include <compiler.h>
#include <ktypes.h>
#include <linux/sched.h>
#include <linux/thread_info.h>

#ifndef ENOENT
#define ENOENT 2
#endif
#ifndef EPERM
#define EPERM 1
#endif
#ifndef EINVAL
#define EINVAL 22
#endif
#ifndef ESRCH
#define ESRCH 3
#endif
#ifndef EBUSY
#define EBUSY 16
#endif

#define HIDE_MAX_UID   8
#define HIDE_PATH_LEN  256

#define N_ELEM(a) ((int)(sizeof(a) / sizeof((a)[0])))

/* KP 只暴露 offset 表，取字段一律走这里 */
static inline int kp_pid_of(struct task_struct *t)
{
    return *(int *)((unsigned long)t + task_struct_offset.pid_offset);
}

static inline int kp_tgid_of(struct task_struct *t)
{
    return *(int *)((unsigned long)t + task_struct_offset.tgid_offset);
}

/* get_task_comm 返回 const，本模块需要改名，这里显式转 */
static inline char *kp_comm_of(struct task_struct *t)
{
    return (char *)get_task_comm(t);
}


/* 不依赖 kfunc 的整数转字符串，避免 snprintf 未绑定时崩溃 */
static inline int kp_itoa(int v, char *buf)
{
    char tmp[12];
    int n = 0, i;
    unsigned int u;

    if (v < 0) {
        buf[0] = '-';
        return 1 + kp_itoa(-v, buf + 1);
    }
    u = (unsigned int)v;
    do {
        tmp[n++] = (char)('0' + u % 10);
        u /= 10;
    } while (u);
    for (i = 0; i < n; i++)
        buf[i] = tmp[n - 1 - i];
    buf[n] = 0;
    return n;
}

enum {
    HF_PROBE  = 1 << 0,
    HF_PTRACE = 1 << 1,
};

struct hide_cfg {
    int          uid[HIDE_MAX_UID];
    int          nr_uid;
    unsigned int flags;
};

extern struct hide_cfg     g_cfg;
extern struct task_struct *g_client;

/* cfg.c */
int  cfg_parse(const char *args);
int  cfg_is_target(void);

/* rules.c */
int  rules_hit(const char *path);

/* hook_fs.c */
int  fs_hook_install(void);
void fs_hook_uninstall(void);

/* hide_entry.c */
int  entry_install(void);
void entry_uninstall(void);
int  hide_attach(struct task_struct *t);
void hide_detach(void);

/* hide_dents.c */
int  dents_hook_install(void);
void dents_hook_uninstall(void);

/* hide_live.c */
int  live_hook_install(void);
void live_hook_uninstall(void);

#endif
