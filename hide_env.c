/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * hide_env.c - APatch KPM for intercepting GPU probe reads
 */

#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <syscall.h>
#include <kputils.h>
#include <hook.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/fs.h>

KPM_NAME("kpm-gpu-interceptor");
KPM_VERSION("1.1.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("hide_env");
KPM_DESCRIPTION("Intercept GPU probe reads by Package Name");

static int target_uid = -1;
static int intercept_enabled = 1;

#define MAX_TARGET_FDS 32
struct fd_record {
    int fd;
    int type;
};
static struct fd_record target_fds[MAX_TARGET_FDS];
static int opening_type = 0;

/* 声明内核文件读取函数 */
extern struct file *filp_open(const char *filename, int flags, umode_t mode);
extern ssize_t kernel_read(struct file *file, void *buf, size_t count, loff_t *pos);
extern int filp_close(struct file *filp, void *id);

/* 识别目标文件类型 */
static int get_gpu_node_type(const char *filename) {
    if (!filename) return 0;
    if (strstr(filename, "gpubusy") || strstr(filename, "gpu_busy_percentage")) return 1;
    if (strstr(filename, "gpuclk") || strstr(filename, "cur_freq")) return 2;
    if (strstr(filename, "gpu_load") || strstr(filename, "memstore")) return 3;
    return 0;
}

/* 通过包名在内核态查找 UID */
static int find_uid_by_pkg(const char *pkg_name) {
    struct file *f = filp_open("/data/system/packages.list", 0, 0);
    if (!f || (long)f < 0) {
        pr_err("gpu_interceptor: Cannot open packages.list\n");
        return -1;
    }

    /* 分配一个临时 buffer 读取文件，4KB 应该够一行了 */
    char *buf = (char *)kvzalloc(8192, 0); 
    if (!buf) {
        filp_close(f, 0);
        return -1;
    }

    loff_t pos = 0;
    ssize_t bytes_read = kernel_read(f, buf, 8191, &pos);
    filp_close(f, 0);

    int found_uid = -1;
    if (bytes_read > 0) {
        buf[bytes_read] = '\0';
        char *line = buf;
        int pkg_len = strlen(pkg_name);

        while (line && *line) {
            /* 检查这一行是不是以包名开头 */
            if (strncmp(line, pkg_name, pkg_len) == 0 && line[pkg_len] == ' ') {
                char *uid_str = line + pkg_len + 1;
                int uid = 0;
                /* 解析 UID */
                while (*uid_str >= '0' && *uid_str <= '9') {
                    uid = uid * 10 + (*uid_str - '0');
                    uid_str++;
                }
                found_uid = uid;
                break;
            }
            /* 找下一行 */
            line = strchr(line, '\n');
            if (line) line++;
        }
    }

    /* 释放内存 */
    extern void kvfree(const void *addr);
    kvfree(buf);

    return found_uid;
}

static void before_openat(hook_fargs4_t *args, void *udata) {
    opening_type = 0;
    if (!intercept_enabled || target_uid <= 0 || (int)current_uid() != target_uid) return;

    const char __user *filename = (const char __user *)syscall_argn(args, 1);
    char buf[256];
    long len = compat_strncpy_from_user(buf, filename, sizeof(buf));
    if (len <= 0) return;

    int type = get_gpu_node_type(buf);
    if (type > 0) opening_type = type;
}

static void after_openat(hook_fargs4_t *args, void *udata) {
    if (opening_type == 0) return;
    long fd = args->ret;
    if (fd >= 0) {
        for (int i = 0; i < MAX_TARGET_FDS; i++) {
            if (target_fds[i].fd == 0) {
                target_fds[i].fd = (int)fd;
                target_fds[i].type = opening_type;
                break;
            }
        }
    }
    opening_type = 0;
}

static void before_sys_read(hook_fargs4_t *args, void *udata) {
    if (!intercept_enabled || target_uid <= 0 || (int)current_uid() != target_uid) return;

    unsigned int fd = (unsigned int)syscall_argn(args, 0);
    int type = 0;
    for (int i = 0; i < MAX_TARGET_FDS; i++) {
        if (target_fds[i].fd == (int)fd) {
            type = target_fds[i].type;
            break;
        }
    }

    if (type == 0) return; 

    char __user *user_buf = (char __user *)syscall_argn(args, 1);
    size_t count = (size_t)syscall_argn(args, 2);

    const char *fake_data = NULL;
    if (type == 1) fake_data = "0 0\n";
    else if (type == 2) fake_data = "180000000\n";
    else if (type == 3) fake_data = "0\n";

    if (fake_data) {
        size_t fake_len = strlen(fake_data);
        if (fake_len > count) fake_len = count;

        if (compat_copy_to_user(user_buf, fake_data, fake_len) == 0) {
            args->ret = fake_len;
            args->skip_origin = 1; 
        }
    }
}

static void before_close(hook_fargs4_t *args, void *udata) {
    if (target_uid <= 0 || (int)current_uid() != target_uid) return;
    unsigned int fd = (unsigned int)syscall_argn(args, 0);
    for (int i = 0; i < MAX_TARGET_FDS; i++) {
        if (target_fds[i].fd == (int)fd) {
            target_fds[i].fd = 0;
            target_fds[i].type = 0;
            break;
        }
    }
}

static long hide_init(const char *args, const char *event, void *__user reserved)
{
    memset(target_fds, 0, sizeof(target_fds));

    if (args) {
        const char *pkg_str = strstr(args, "pkg=");
        if (pkg_str) {
            pkg_str += 4;
            char pkg_name[128];
            int i = 0;
            /* 提取包名直到空格或结尾 */
            while (*pkg_str && *pkg_str != ' ' && i < sizeof(pkg_name) - 1) {
                pkg_name[i++] = *pkg_str++;
            }
            pkg_name[i] = '\0';

            pr_info("gpu_interceptor: Looking up UID for pkg: %s\n", pkg_name);
            target_uid = find_uid_by_pkg(pkg_name);
            if (target_uid > 0) {
                pr_info("gpu_interceptor: Found UID %d for %s\n", target_uid, pkg_name);
            } else {
                pr_err("gpu_interceptor: Cannot find UID for %s\n", pkg_name);
                return -1; // 如果找不到包名，直接拒绝加载
            }
        }
    }

    if (target_uid <= 0) {
        pr_err("gpu_interceptor: No valid pkg= parameter provided.\n");
        return -1;
    }

    hook_syscalln(__NR_openat, 4, before_openat, after_openat, 0);
    hook_syscalln(__NR_read, 3, before_sys_read, 0, 0);
    hook_syscalln(__NR_close, 1, before_close, 0, 0);

    return 0;
}

static long hide_exit(void *__user reserved)
{
    unhook_syscalln(__NR_close, before_close, 0);
    unhook_syscalln(__NR_read, before_sys_read, 0);
    unhook_syscalln(__NR_openat, before_openat, after_openat);
    return 0;
}

static long hide_ctl0(const char *args, char __user *out_msg, int outlen)
{
    if (args && !strcmp(args, "disable")) intercept_enabled = 0;
    else if (args && !strcmp(args, "enable")) intercept_enabled = 1;
    return 0;
}

KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
