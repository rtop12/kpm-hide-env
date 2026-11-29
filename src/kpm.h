/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _KPM_HIDE_H
#define _KPM_HIDE_H

#include <linux/types.h>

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

/* 功能位：针对已加载模块的全局开关 */
enum {
    HF_PROBE  = 1 << 0,   /* GPU 探针隐藏（作用在游戏 uid 上） */
    HF_PTRACE = 1 << 1,   /* 拒绝外部 ptrace 目标 */
};

struct hide_cfg {
    int          uid[HIDE_MAX_UID];
    int          nr_uid;
    unsigned int flags;
};

struct task_struct;

extern struct hide_cfg    g_cfg;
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
