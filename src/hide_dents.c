/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <compiler.h>
#include <linux/types.h>
#include <linux/sched.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/magic.h>
#include <linux/fs.h>
#include <linux/fdtable.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/rcupdate.h>
#include <syscall.h>
#include <hook.h>

#include "kpm.h"

/* 内核自带的 linux_dirent64 不一定可见，自己定义一份 */
struct kp_dirent64 {
    __u64 d_ino;
    __s64 d_off;
    __u16 d_reclen;
    __u8  d_type;
    char  d_name[];
};

#define KP_DIRENT_HDR  19

/*
 * 判断 fd 是不是 /proc 根目录。
 * getdents64 的 fd 可以是任意目录，只有 procfs 根才需要过滤。
 */
static int is_proc_root(int fd)
{
    struct fdtable *fdt;
    struct file *f;
    int hit = 0;

    if (!current->files)
        return 0;

    fdt = files_fdtable(current->files);
    if (fd < 0 || fd >= (int)fdt->max_fds)
        return 0;

    rcu_read_lock();
    f = rcu_dereference_raw(fdt->fd[fd]);
    if (f && f->f_path.dentry) {
        struct dentry *d = f->f_path.dentry;
        struct super_block *sb = d->d_sb;

        if (sb && sb->s_magic == PROC_SUPER_MAGIC && d == sb->s_root)
            hit = 1;
    }
    rcu_read_unlock();
    return hit;
}

static void before_getdents(hook_fargs4_t *args, void *udata)
{
    (void)args;
    (void)udata;
}

/*
 * 返回后把客户端那条目录项摘掉。
 * 只动用户 buffer，不动内核 f_pos，所以下次读取不会漏。
 */
static void after_getdents(hook_fargs4_t *args, void *udata)
{
    long ret = (long)args->ret;
    int fd = (int)syscall_argn(args, 0);
    void __user *ubuf = (void __user *)syscall_argn(args, 1);
    char pidstr[16];
    char *kbuf;
    long off, out;
    int plen;

    (void)udata;

    if (ret <= 0 || ret > 65536)
        return;
    if (!g_client || !ubuf)
        return;
    if (!is_proc_root(fd))
        return;

    plen = snprintf(pidstr, sizeof(pidstr), "%d", g_client->tgid);
    if (plen <= 0)
        return;

    kbuf = kvmalloc(ret, GFP_KERNEL);
    if (!kbuf)
        return;
    if (copy_from_user(kbuf, ubuf, ret))
        goto out;

    for (off = 0, out = 0; off < ret; ) {
        struct kp_dirent64 *d = (struct kp_dirent64 *)(kbuf + off);
        int skip;

        if (d->d_reclen < KP_DIRENT_HDR || off + d->d_reclen > ret)
            break;
        if (off + KP_DIRENT_HDR + plen >= ret)
            break;

        skip = d->d_name[0] >= '0' && d->d_name[0] <= '9' &&
               !strncmp(d->d_name, pidstr, (unsigned long)plen) &&
               d->d_name[plen] == '\0';

        if (!skip) {
            if (out != off)
                memmove(kbuf + out, kbuf + off, d->d_reclen);
            out += d->d_reclen;
        }
        off += d->d_reclen;
    }

    if (out == 0) {
        args->ret = 0;
    } else if (out != ret) {
        if (!copy_to_user(ubuf, kbuf, out))
            args->ret = (unsigned long)out;
    }

out:
    kvfree(kbuf);
}

static int g_installed;

int dents_hook_install(void)
{
    hook_err_t e = hook_syscalln(__NR_getdents64, 4,
                                 before_getdents, after_getdents, 0);

    if (e)
        return (int)e;
    g_installed = 1;
    return 0;
}

void dents_hook_uninstall(void)
{
    if (!g_installed)
        return;
    unhook_syscalln(__NR_getdents64, before_getdents, after_getdents);
    g_installed = 0;
}
