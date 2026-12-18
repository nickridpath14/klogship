# klogship

A lightweight Linux kernel module (LKM) that monitors file open events via a `kprobe` on `do_sys_openat2` and ships JSON-formatted logs over HTTP POST using a kernel `workqueue`.

Tested on **Debian (Linux 6.12, x86_64)**.

> **Warning:** Kernel modules run in Ring 0. Always build and test in a virtual machine or disposable environment.

## Requirements

- Linux kernel headers matching your running kernel (e.g., `linux-headers-$(uname -r)`)
- `build-essential` (`gcc`, `make`)
- `x86_64` architecture (uses `regs->si` to read the filename argument)

## Build

```bash
make