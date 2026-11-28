/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * hide_env.c - APatch KPM for intercepting GPU probe reads
 * Hooks sys_read to inject fake data in memory for specific UID.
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
#include <linux/dcache.h>
#include <linux/path.h>
#include <linux/fs.h>

KPM_NAME("kpm-gpu-interceptor");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("hide_env");
KPM_DESCRIPTION("Intercept GPU probe reads and return fake data in memory");

/* 目标探针 UID，默认 -1 表示不启用 */
static int target_uid = -1;

/* 手动声明 KPM 可能未导出的内核函数 */
extern char *d_path(const struct path *path, char *buf, int buflen);
extern struct file *fget_raw(unsigned int fd);
extern void fput(struct file *file);

/* sys_read hook */
static void before_sys_read(hook_fargs4_t *args, void *udata)
{
    if (target_uid <= 0) return;
    if (current_uid().val != target_uid) return;

    unsigned int fd = (unsigned int)syscall_argn(args, 0);
    char __user *user_buf = (char __user *)syscall_argn(args, 1);
    size_t count = (size_t)syscall_argn(args, 2);

    /* 使用 KPM 直接调用的方式获取 file 结构，避免引入 fdtable.h */
    struct file *file = fget_raw(fd);
    if (!file) return;

    /* 获取文件路径 */
    char path_buf[256];
    char *file_path = d_path(&file->f_path, path_buf, sizeof(path_buf));
    
    if (IS_ERR(file_path)) {
        fput(file);
        return;
    }

    const char *fake_data = NULL;

    /* 根据路径匹配，准备假数据 */
    if (strstr(file_path, "gpubusy") || strstr(file_path, "gpu_busy_percentage")) {
        fake_data = "0 0\n";
    } else if (strstr(file_path, "gpuclk") || strstr(file_path, "cur_freq")) {
        fake_data = "180000000\n";
    } else if (strstr(file_path, "gpu_load") || strstr(file_path, "memstore")) {
        fake_data = "0\n";
    }

    /* 如果命中，直接注入内存并跳过原始系统调用 */
    if (fake_data) {
        size_t fake_len = strlen(fake_data);
        if (fake_len > count) {
            fake_len = count;
        }

        if (copy_to_user(user_buf, fake_data, fake_len) == 0) {
            args->ret = fake_len;
            args->skip_origin = 1; /* 拦截成功，不再执行真实的 read */
        }
    }

    fput(file);
}

static long hide_init(const char *args, const char *event, void *__user reserved)
{
    pr_info("gpu_interceptor: init, kpver=0x%x, args=%s\n", kpver, args ? args : "null");

    /* 解析传入的参数，例如: uid=10319 */
    if (args) {
        const char *uid_str = strstr(args, "uid=");
        if (uid_str) {
            uid_str += 4;
            int parsed_uid = 0;
            while (*uid_str >= '0' && *uid_str <= '9') {
                parsed_uid = parsed_uid * 10 + (*uid_str - '0');
                uid_str++;
            }
            if (parsed_uid > 0) {
                target_uid = parsed_uid;
                pr_info("gpu_interceptor: target_uid set to %d\n", target_uid);
            }
        }
    }

    if (target_uid == -1) {
        target_uid = 10319; /* 如果没传参，给个默认探针 UID */
        pr_info("gpu_interceptor: using default target_uid: %d\n", target_uid);
    }

    hook_err_t err;

    /* hook sys_read，参数个数为 3 */
    err = hook_syscalln(__NR_read, 3, before_sys_read, 0, 0);
    if (err) {
        pr_err("gpu_interceptor: hook read failed: %d\n", err);
        return err;
    }
    pr_info("gpu_interceptor: hooked sys_read\n");

    pr_info("gpu_interceptor: loaded successfully\n");
    return 0;
}

static long hide_exit(void *__user reserved)
{
    pr_info("gpu_interceptor: unloading\n");
    unhook_syscalln(__NR_read, before_sys_read, 0);
    return 0;
}

static long hide_ctl0(const char *args, char *__user out_msg, int outlen)
{
    if (args && !strcmp(args, "disable")) {
        target_uid = -1;
        pr_info("gpu_interceptor: disabled\n");
    } else if (args && !strcmp(args, "enable")) {
        if (target_uid == -1) target_uid = 10319;
        pr_info("gpu_interceptor: enabled\n");
    }
    return 0;
}

KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
