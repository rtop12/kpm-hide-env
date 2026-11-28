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

KPM_NAME("kpm-gpu-interceptor");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("hide_env");
KPM_DESCRIPTION("Intercept GPU probe reads and return fake data in memory");

static int target_uid = -1;
static int intercept_enabled = 1;

/* 存储探针打开的文件描述符和类型 */
#define MAX_TARGET_FDS 32
struct fd_record {
    int fd;
    int type; // 1: busy, 2: clk, 3: load
};
static struct fd_record target_fds[MAX_TARGET_FDS];

/* openat 阶段标记 */
static int opening_type = 0;

/* 识别目标文件类型 */
static int get_gpu_node_type(const char *filename) {
    if (!filename) return 0;
    if (strstr(filename, "gpubusy") || strstr(filename, "gpu_busy_percentage")) return 1;
    if (strstr(filename, "gpuclk") || strstr(filename, "cur_freq")) return 2;
    if (strstr(filename, "gpu_load") || strstr(filename, "memstore")) return 3;
    return 0;
}

/* 钩子：openat 之前 */
static void before_openat(hook_fargs4_t *args, void *udata) {
    opening_type = 0;
    if (!intercept_enabled || target_uid <= 0 || current_uid().val != target_uid) return;

    const char __user *filename = (const char __user *)syscall_argn(args, 1);
    char buf[256];
    long len = compat_strncpy_from_user(buf, filename, sizeof(buf));
    if (len <= 0) return;

    int type = get_gpu_node_type(buf);
    if (type > 0) {
        opening_type = type;
    }
}

/* 钩子：openat 之后 */
static void after_openat(hook_fargs4_t *args, void *udata) {
    if (opening_type == 0) return;
    
    long fd = args->ret;
    if (fd >= 0) {
        /* 记录这个成功的 fd 和它对应的类型 */
        for (int i = 0; i < MAX_TARGET_FDS; i++) {
            if (target_fds[i].fd == 0) { // 0 表示空位
                target_fds[i].fd = (int)fd;
                target_fds[i].type = opening_type;
                break;
            }
        }
    }
    opening_type = 0;
}

/* 钩子：sys_read 之前 */
static void before_sys_read(hook_fargs4_t *args, void *udata) {
    if (!intercept_enabled || target_uid <= 0 || current_uid().val != target_uid) return;

    unsigned int fd = (unsigned int)syscall_argn(args, 0);
    
    int type = 0;
    for (int i = 0; i < MAX_TARGET_FDS; i++) {
        if (target_fds[i].fd == (int)fd) {
            type = target_fds[i].type;
            break;
        }
    }

    if (type == 0) return; // 不是我们要拦截的 fd，放行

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
            args->skip_origin = 1; // 彻底拦截，不再执行底层真实读取
        }
    }
}

/* 钩子：sys_close 之前（清理记录，防止 fd 重用） */
static void before_close(hook_fargs4_t *args, void *udata) {
    if (target_uid <= 0 || current_uid().val != target_uid) return;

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
    pr_info("gpu_interceptor: init\n");
    memset(target_fds, 0, sizeof(target_fds));

    if (args) {
        const char *uid_str = strstr(args, "uid=");
        if (uid_str) {
            uid_str += 4;
            int parsed_uid = 0;
            while (*uid_str >= '0' && *uid_str <= '9') {
                parsed_uid = parsed_uid * 10 + (*uid_str - '0');
                uid_str++;
            }
            if (parsed_uid > 0) target_uid = parsed_uid;
        }
    }

    if (target_uid == -1) target_uid = 10319; // 默认 UID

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
