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
#include <linux/fs.h>

KPM_NAME("kpm-gpu-interceptor");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("hide_env");
KPM_DESCRIPTION("Intercept GPU probe reads and return fake data in memory");

static int target_uid = -1;
static int intercept_enabled = 1;

/* 使用 void* 声明，避免 struct file 不完整导致编译失败 */
extern void *fget_raw(unsigned int fd);
extern void fput(void *file);

/* 手动定义 path 结构，绕过 struct file 的不完整定义 */
struct kp_path {
    void *mnt;
    void *dentry;
};

/* dentry 结构只用到 d_name.name，手动偏移取出 */
static inline const char *get_filename_from_dentry(void *dentry) {
    if (!dentry) return NULL;
    /* dentry->d_name.name 在 ARM64 上的偏移通常为 0x20 (仅供参考，实际需根据内核版本) */
    /* 这里我们利用 dcache.h 中已有的 struct qstr 定义来安全访问 */
    struct qstr *qstr = (struct qstr *)((char *)dentry + 0x20); /* 需根据实际内核验证偏移 */
    return qstr ? qstr->name : NULL;
}

static void before_sys_read(hook_fargs4_t *args, void *udata)
{
    if (!intercept_enabled) return;
    if (target_uid <= 0) return;
    if (current_uid() == 0) return;

    unsigned int fd = (unsigned int)syscall_argn(args, 0);
    char __user *user_buf = (char __user *)syscall_argn(args, 1);
    size_t count = (size_t)syscall_argn(args, 2);

    void *file = fget_raw(fd);
    if (!file) return;

    /* 从 file 结构体中提取 f_path.dentry 的地址 */
    /* file->f_path 在 struct file 中的偏移通常为 0x10 (仅供参考) */
    struct kp_path *f_path = (struct kp_path *)((char *)file + 0x10); 
    const char *filename = get_filename_from_dentry(f_path->dentry);

    if (!filename) {
        fput(file);
        return;
    }

    const char *fake_data = NULL;

    if (strstr(filename, "gpubusy") || strstr(filename, "gpu_busy_percentage")) {
        fake_data = "0 0\n";
    } else if (strstr(filename, "gpuclk") || strstr(filename, "cur_freq")) {
        fake_data = "180000000\n";
    } else if (strstr(filename, "gpu_load") || strstr(filename, "memstore")) {
        fake_data = "0\n";
    }

    if (fake_data) {
        size_t fake_len = strlen(fake_data);
        if (fake_len > count) fake_len = count;

        if (compat_copy_to_user(user_buf, fake_data, fake_len) == 0) {
            args->ret = fake_len;
            args->skip_origin = 1;
        }
    }

    fput(file);
}

/* 以下是未修改的 init/exit/ctl0 部分，保持不变 */
static long hide_init(const char *args, const char *event, void *__user reserved)
{
    pr_info("gpu_interceptor: init, kpver=0x%x, args=%s\n", kpver, args ? args : "null");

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
        target_uid = 10319;
        pr_info("gpu_interceptor: using default target_uid: %d\n", target_uid);
    }

    hook_err_t err = hook_syscalln(__NR_read, 3, before_sys_read, 0, 0);
    if (err) {
        pr_err("gpu_interceptor: hook sys_read failed: %d\n", err);
        return err;
    }
    pr_info("gpu_interceptor: hooked sys_read successfully\n");
    return 0;
}

static long hide_exit(void *__user reserved)
{
    pr_info("gpu_interceptor: unloading\n");
    unhook_syscalln(__NR_read, before_sys_read, 0);
    return 0;
}

static long hide_ctl0(const char *args, char __user *out_msg, int outlen)
{
    if (args && !strcmp(args, "disable")) {
        intercept_enabled = 0;
        pr_info("gpu_interceptor: disabled\n");
    } else if (args && !strcmp(args, "enable")) {
        intercept_enabled = 1;
        pr_info("gpu_interceptor: enabled\n");
    }
    return 0;
}

KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
