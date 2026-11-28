/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <syscall.h>
#include <kputils.h>
#include <hook.h>

KPM_NAME("kpm-gpu-interceptor");
KPM_VERSION("1.3.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("hide_env");
KPM_DESCRIPTION("Intercept GPU probe reads via openat hook");

static int target_uid = -1;

/* 钩子：openat 之前 */
static void before_openat(hook_fargs4_t *args, void *udata) {
    if (target_uid <= 0) return;
    if ((int)current_uid() != target_uid) return;

    const char __user *filename = (const char __user *)syscall_argn(args, 1);
    char buf[256];
    long len = compat_strncpy_from_user(buf, filename, sizeof(buf));
    if (len <= 0) return;

    /* 探针尝试读取这些节点，直接返回文件不存在 */
    if (strstr(buf, "gpubusy") || 
        strstr(buf, "gpu_busy_percentage") || 
        strstr(buf, "gpuclk") || 
        strstr(buf, "cur_freq") || 
        strstr(buf, "gpu_load") || 
        strstr(buf, "memstore")) {
        
        args->ret = -2; // -ENOENT (No such file or directory)
        args->skip_origin = 1; 
    }
}

static long hide_init(const char *args, const char *event, void *__user reserved)
{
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

    if (target_uid <= 0) {
        pr_err("gpu_interceptor: No valid uid= provided.\n");
        return -1;
    }

    hook_err_t err = hook_syscalln(__NR_openat, 4, before_openat, 0, 0);
    if (err) return err;

    pr_info("gpu_interceptor: hooked openat for UID %d\n", target_uid);
    return 0;
}

static long hide_exit(void *__user reserved)
{
    unhook_syscalln(__NR_openat, before_openat, 0);
    return 0;
}

static long hide_ctl0(const char *args, char __user *out_msg, int outlen) { return 0; }

KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
