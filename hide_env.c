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

/* 目标探针 UID，默认 -1 表示不启用 */
static int target_uid = -1;

/* 模块启用状态 */
static int intercept_enabled = 1;

/* 声明 KPM 环境中可能未导出的内核函数 */
extern struct file *fget_raw(unsigned int fd);
extern void fput(struct file *file);

/* sys_read hook 回调 */
static void before_sys_read(hook_fargs4_t *args, void *udata)
{
    if (!intercept_enabled) return;
    if (target_uid <= 0) return;
    
    /* 判断当前进程是不是我们的目标探针 */
    if (current_uid().val != target_uid) return;

    /* 获取 sys_read 的参数：fd, buf, count */
    unsigned int fd = (unsigned int)syscall_argn(args, 0);
    char __user *user_buf = (char __user *)syscall_argn(args, 1);
    size_t count = (size_t)syscall_argn(args, 2);

    /* 根据 fd 获取内核中的文件结构体 */
    struct file *file = fget_raw(fd);
    if (!file) return;

    /* 获取文件名（如 gpubusy），不依赖完整的绝对路径 */
    const char *filename = file->f_path.dentry->d_name.name;
    
    if (filename) {
        const char *fake_data = NULL;

        /* 匹配敏感节点，准备假数据 */
        if (strstr(filename, "gpubusy") || strstr(filename, "gpu_busy_percentage")) {
            fake_data = "0 0\n";
        } else if (strstr(filename, "gpuclk") || strstr(filename, "cur_freq")) {
            fake_data = "180000000\n";
        } else if (strstr(filename, "gpu_load") || strstr(filename, "memstore")) {
            fake_data = "0\n";
        }

        /* 如果命中，直接替换内存数据并跳过原始 read 调用 */
        if (fake_data) {
            size_t fake_len = strlen(fake_data);
            if (fake_len > count) {
                fake_len = count;
            }

            /* 将假数据拷贝到探针的用户态内存中 */
            if (copy_to_user(user_buf, fake_data, fake_len) == 0) {
                args->ret = fake_len;       /* 返回假数据的长度 */
                args->skip_origin = 1;      /* 跳过原始系统调用 */
            }
        }
    }

    /* 释放文件引用 */
    fput(file);
}

/* 模块初始化 */
static long hide_init(const char *args, const char *event, void *__user reserved)
{
    pr_info("gpu_interceptor: init, kpver=0x%x, args=%s\n", kpver, args ? args : "null");

    /* 解析传入参数，例如 "uid=10319" */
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

    /* 如果未传参，给个默认的探针 UID */
    if (target_uid == -1) {
        target_uid = 10319;
        pr_info("gpu_interceptor: using default target_uid: %d\n", target_uid);
    }

    hook_err_t err;

    /* 挂钩 sys_read 系统调用 */
    err = hook_syscalln(__NR_read, 3, before_sys_read, 0, 0);
    if (err) {
        pr_err("gpu_interceptor: hook sys_read failed: %d\n", err);
        return err;
    }
    pr_info("gpu_interceptor: hooked sys_read successfully\n");

    return 0;
}

/* 模块卸载 */
static long hide_exit(void *__user reserved)
{
    pr_info("gpu_interceptor: unloading\n");
    unhook_syscalln(__NR_read, before_sys_read, 0);
    return 0;
}

/* 模块控制接口 (供 KernelPatch 管理器调用) */
static long hide_ctl0(const char *args, char *__user out_msg, int outlen)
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
