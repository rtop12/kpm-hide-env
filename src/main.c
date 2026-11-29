/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/string.h>

#include "kpm.h"

KPM_NAME("kpm-hide-env");
KPM_VERSION("3.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("hide_env");
KPM_DESCRIPTION("prctl entry + /proc hide + anti-probe for a single client");

static int g_fs;
static int g_entry;
static int g_dents;
static int g_live;

static void teardown(void)
{
    if (g_live)  { live_hook_uninstall();  g_live = 0; }
    if (g_dents) { dents_hook_uninstall(); g_dents = 0; }
    if (g_entry) { entry_uninstall();      g_entry = 0; }
    if (g_fs)    { fs_hook_uninstall();    g_fs = 0; }
    hide_detach();
}

static long hide_init(const char *args, const char *event, void *__user reserved)
{
    int err;

    (void)event;
    (void)reserved;

    err = cfg_parse(args);
    if (err) {
        pr_err("hide_env: invalid args, need uid=<uid>\n");
        return err;
    }

    err = fs_hook_install();
    if (err) {
        pr_err("hide_env: fs hook failed %d\n", err);
        return err;
    }
    g_fs = 1;

    err = entry_install();
    if (err) {
        pr_err("hide_env: entry hook failed %d\n", err);
        goto fail;
    }
    g_entry = 1;

    err = dents_hook_install();
    if (err) {
        pr_err("hide_env: dents hook failed %d\n", err);
        goto fail;
    }
    g_dents = 1;

    err = live_hook_install();
    if (err) {
        pr_err("hide_env: live hook failed %d\n", err);
        goto fail;
    }
    g_live = 1;

    pr_info("hide_env: active, probe_uid=%d flags=0x%x\n",
            g_cfg.uid[0], g_cfg.flags);
    return 0;

fail:
    teardown();
    return err;
}

static long hide_exit(void *__user reserved)
{
    (void)reserved;

    teardown();
    pr_info("hide_env: exited\n");
    return 0;
}

static long hide_ctl0(const char *args, char __user *out_msg, int outlen)
{
    (void)args;
    (void)out_msg;
    (void)outlen;

    pr_info("hide_env: client=%s probe_uid=%d hooks fs=%d entry=%d dents=%d live=%d\n",
            g_client ? "bound" : "none",
            g_cfg.uid[0], g_fs, g_entry, g_dents, g_live);
    return 0;
}

KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
