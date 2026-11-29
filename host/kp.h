/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * 外挂侧唯一需要包含的头。
 *
 * 用法：
 *     #include "kp.h"
 *
 *     int main(void)
 *     {
 *         kp_guard();          // 一行，之后对 /proc 不可见
 *         ...
 *     }
 *
 * 没装 KPM 时返回非 0，主流程照常跑。
 */
#ifndef _KP_H
#define _KP_H

#include <unistd.h>
#include <sys/syscall.h>

#ifndef __NR_prctl
#define __NR_prctl 167
#endif

#define KP_OP     0x4B48
#define KP_MAGIC  0x4B504844u

static inline int kp_guard(void)
{
    return (int)syscall(__NR_prctl, KP_OP, KP_MAGIC, 1, 0);
}

#endif
