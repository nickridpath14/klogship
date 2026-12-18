#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/workqueue.h>
#include <linux/slab.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/inet.h>
#include <linux/socket.h>
#include <linux/string.h>
#include <net/sock.h>

/* ---- Configuration (Can override with insmod params) ---- */
static char *collector_ip = "127.0.0.1";
module_param(collector_ip, charp, 0644);
MODULE_PARM_DESC(collector_ip, "IPv4 address of the HTTP log collector");

static int collector_port = 8080;
module_param(collector_port, int, 0644);
MODULE_PARM_DESC(collector_port, "Port of the HTTP log collector");

static char *watch_prefix = "/tmp/watched";
module_param(watch_prefix, charp, 0644);
MODULE_PARM_DESC(watch_prefix, "Only ship file events matching this path prefix");

/* ---- Async Work Item ---- */
struct log_work {
    struct work_struct work;
    char msg[256];
};

static struct workqueue_struct *log_wq;

/* ---- Minimal HTTP POST Sender ---- */
static void send_http_log(const char *json_body)
{
    struct socket *sock = NULL;
    struct sockaddr_in addr;
    struct kvec vec;
    struct msghdr msg;
    char req[512];
    int req_len, ret;

    ret = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP, &sock);
    if (ret < 0)
        return;

    /* 2-second timeout so a dead collector doesn't hang the worker */
    sock->sk->sk_rcvtimeo = 2 * HZ;
    sock->sk->sk_sndtimeo = 2 * HZ;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(collector_port);
    if (!in4_pton(collector_ip, -1, (u8 *)&addr.sin_addr.s_addr, -1, NULL)) {
        sock_release(sock);
        return;
    }

    ret = kernel_connect(sock, (struct sockaddr *)&addr, sizeof(addr), 0);
    if (ret < 0) {
        sock_release(sock);
        return;
    }

    req_len = snprintf(req, sizeof(req),
        "POST /logs HTTP/1.0\r\n"
        "Host: %s:%d\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n"
        "%s",
        collector_ip, collector_port, strlen(json_body), json_body);

    memset(&msg, 0, sizeof(msg));
    vec.iov_base = req;
    vec.iov_len = req_len;

    kernel_sendmsg(sock, &msg, &vec, 1, req_len);
    sock_release(sock);
}

static void log_work_handler(struct work_struct *w)
{
    struct log_work *lw = container_of(w, struct log_work, work);
    send_http_log(lw->msg);
    kfree(lw);
}

/* ---- Kprobe on do_sys_openat2(int dfd, const char __user *filename, ...) ---- */
static int handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    const char __user *user_fname;
    char fname[128];
    struct log_work *lw;

    /* On x86_64: arg1 (dfd) is regs->di, arg2 (filename) is regs->si */
    user_fname = (const char __user *)regs->si;
    if (!user_fname)
        return 0;

    if (strncpy_from_user(fname, user_fname, sizeof(fname) - 1) <= 0)
        return 0;
    fname[sizeof(fname) - 1] = '\0';

    /* Filter to only watch the configured prefix to avoid flooding */
    if (strncmp(fname, watch_prefix, strlen(watch_prefix)) != 0)
        return 0;

    /* Allocate with GFP_ATOMIC because kprobe handlers cannot sleep */
    lw = kmalloc(sizeof(*lw), GFP_ATOMIC);
    if (!lw)
        return 0;

    INIT_WORK(&lw->work, log_work_handler);
    snprintf(lw->msg, sizeof(lw->msg),
             "{\"comm\":\"%s\",\"pid\":%d,\"file\":\"%s\"}",
             current->comm, current->pid, fname);

    queue_work(log_wq, &lw->work);
    return 0;
}

static struct kprobe kp = {
    .symbol_name = "do_sys_openat2",
    .pre_handler = handler_pre,
};

static int __init klogship_init(void)
{
    int ret;

    log_wq = alloc_workqueue("klogship_wq", WQ_UNBOUND, 2);
    if (!log_wq)
        return -ENOMEM;

    ret = register_kprobe(&kp);
    if (ret < 0) {
        pr_err("klogship: register_kprobe failed (%d)\n", ret);
        destroy_workqueue(log_wq);
        return ret;
    }

    pr_info("klogship: Loaded. Watching '%s', shipping to http://%s:%d/logs\n",
            watch_prefix, collector_ip, collector_port);
    return 0;
}

static void __exit klogship_exit(void)
{
    unregister_kprobe(&kp);
    flush_workqueue(log_wq);
    destroy_workqueue(log_wq);
    pr_info("klogship: Unloaded.\n");
}

module_init(klogship_init);
module_exit(klogship_exit);

MODULE_LICENSE("GPL-2.0");
MODULE_AUTHOR("Nick Ridpath");
MODULE_DESCRIPTION("Small file event log collector shipping JSON over HTTP");
MODULE_VERSION("0.1");
