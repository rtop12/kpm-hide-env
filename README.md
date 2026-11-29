# kpm-hide-env

KernelPatch 模块：给一个用户态进程做定向隐身，外挂侧只需要一行调用。

## 接入（外挂侧）

```c
#include "host/kp.h"

int main(void)
{
    kp_guard();          /* 一行，之后对 /proc 不可见 */
    ...
}
```

`kp_guard()` 返回 0 表示已挂上，非 0 表示环境不支持（没装模块时静默返回，主流程照常跑）。

## 加载

```sh
kpatch load hide_env.kpm 'uid=10123'
```

`uid=` 是**探针隐藏的目标**（通常是游戏），和外挂自己无关。外挂通过 `kp_guard()` 自报，不需要在参数里写。

## 做了什么

| 面 | 做法 |
|---|---|
| `/proc` 枚举 | hook 内核 `filldir64`，命中客户端 pid 名就跳过，该项不写入用户缓冲区 |
| `/proc/<pid>` 直查 | hook `openat`/`faccessat`/`statx`/`newfstatat`，路径命中即 `ENOENT` |
| 探活 | hook `kill`/`tgkill`/`sched_*affinity`/`getpriority`/`setpriority`，返回 `ESRCH` |
| 调试 | hook `ptrace`（attach/seize/interrupt），返回 `ESRCH` |
| 内存读取 | hook `process_vm_readv`/`writev`，返回 `ESRCH` |
| 线程名 | 改成 `RenderThread` |
| GPU 探针 | 只对 `uid=` 的进程：gpubusy / gpuclk / gpu_load 等返回 `ENOENT` |

**为什么 hook `filldir64` 而不是摘 `task->tasks`**：6.1 的 `/proc` 枚举走
`proc_pid_readdir → next_tgid → find_ge_pid → pid_hash`，不遍历 task 链表，
摘链表对 `ps`、`ls /proc` 完全无效。

也不用 `getdents64`：KernelPatch 把 `copy_from_user` 注释掉了，改用户缓冲区
没有可用接口。`filldir64(ctx, name, namlen, ...)` 直接拿到目录项名字，
返回 0 且跳过原函数即可，不碰用户内存。

## 验证

```sh
# 客户端里调用 kp_guard() 之后，在另一个 root shell 里：
ls /proc | grep <pid>            # 空
ps -A | grep RenderThread        # 空
kill -0 <pid>; echo $?           # 1，errno=ESRCH
cat /proc/<pid>/status           # No such file
ptrace 工具 attach               # 失败
```

四个结果必须一致。只做到前两个、`kill` 还返回 0，那等于没做——检测方一次 `kill` 就能翻出来。

## 已知边界

- **只能保护一个客户端**。第二个调 `kp_guard()` 返回 `EBUSY`。
- **不隐藏子进程**。外挂 fork 出去的进程是干净 pid，`ps` 直接可见。要隐藏就在子进程里也调一次 `kp_guard()`，或者禁止 fork。
- **不隐藏内核模块自身**。`/proc/modules` 里的 `kpatch` 要另一个模块处理，别混在一起。
- **客户端退出后 `g_client` 靠引用计数存活**。没有 hook `do_exit`，所以进程退出到 KPM 卸载之间，`g_client` 指向已死 task（`tgid` 仍可读，安全但不干净）。如果 pid 被复用可能误伤，概率低。
- **`d_off` 未修正**。删项后 `telldir()` 的值会有偏差，普通遍历不受影响。

## 编译

```sh
make TARGET_COMPILE=~/toolchain/bin/aarch64-none-elf- KP_DIR=../KernelPatch
```

云构建 push 到 `main` 即出 `hide_env.kpm`。

## 结构

```
src/
├── kpm.h          公共声明
├── cfg.c          参数解析、UID 匹配
├── rules.c        GPU 探针规则表
├── hook_fs.c      路径类系统调用过滤
├── hide_entry.c   prctl 入口、客户端绑定
├── hide_dents.c   /proc 目录项过滤
├── hide_live.c    探活与 ptrace 拦截
└── main.c         装配与回滚
host/
└── kp.h           外挂侧头文件
```
