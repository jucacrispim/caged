/*
  Copyright 2026 Juca Crispim <juca@poraodojuca.dev>

  This file is part of caged.

  caged is free software: you can redistribute it and/or modify
  it under the terms of the GNU General Public License as published by
  the Free Software Foundation, either version 3 of the License, or
  (at your option) any later version.

  caged is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with caged. If not, see <http://www.gnu.org/licenses/>.
*/

#ifndef FAKE_SYSCALL_H
#define FAKE_SYSCALL_H
#include <stddef.h>
#include <stdint.h>
#include <seccomp.h>

struct open_call {
  const char *path;
  int flags;
  int ret_fd;
};

/* struct used in tests. It carries return values and spies
 for the mocked tests
*/
struct fake_context {
  long abi;
  long create_ruleset_ret;
  int create_ruleset_err;
  long add_rule_ret;
  long restrict_self_ret;
  int open_ret;
  int open_err;
  int stat_ret;
  int stat_err;
  int isdir_ret;
  int add_rule_err;
  int prctl_ret;
  int prctl_err;
  int fail_realloc;
  int realloc_err;
  int fail_strndup;
  int strndup_err;

  int setrlimit_ret;
  int setrlimit_err;
  /* Fail only the Nth setrlimit() call. 0 fails on the first one
     when setrlimit_ret is negative. Used to reach the RLIMIT_NPROC call. */
  int setrlimit_fail_at;
  int close_range_ret;
  int close_range_err;

  int seccomp_init_null;
  int seccomp_rule_ret;
  /* Fail only the Nth rule call). 0 makes every call fail when
     seccomp_rule_ret is negative.  Used to reach each deny_* step. */
  int seccomp_rule_fail_at;
  int seccomp_load_ret;
  /* Fail the Nth seccomp_syscall_resolve_name(). 0 resolves all. */
  int seccomp_resolve_fail_at;
  /* seccomp_attr_set() return value (negative errno) */
  int seccomp_attr_ret;

  /* spies */
  struct open_call last_open;
  int open_calls_count;
  int close_calls_count;
  long last_allowed_access;
  int last_parent_fd;
  unsigned long last_scoped;
  unsigned long last_handled_net;
  long last_net_allowed_access;
  long last_net_port;
  unsigned long last_restrict_flags;
  int create_calls_count;
  int add_calls_count;
  int restrict_calls_count;
  int ruleset_close_calls_count;

  /* seccomp spies */
  int seccomp_rule_calls_count;
  int seccomp_load_calls_count;
  int seccomp_release_calls_count;
  int last_seccomp_syscall;
  uint32_t last_seccomp_action;
  unsigned int last_seccomp_arg_cnt;
  int seccomp_resolve_calls_count;
  int seccomp_attr_calls_count;
  enum scmp_filter_attr last_seccomp_attr;
  uint32_t last_seccomp_attr_value;

  /* resource and fd spies */
  int setrlimit_calls_count;
  int last_rlimit_resource;
  unsigned long last_rlimit_cur;
  unsigned long last_rlimit_max;
  int close_range_calls_count;
  unsigned int last_close_range_first;
  unsigned int last_close_range_last;
  int last_close_range_flags;
  /* seccomp_load() count at the moment close_range() ran */
  int close_range_seen_loads;

  /* user/network namespace setup (--loopback-only) */
  int unshare_ret;
  int unshare_err;
  /* Fail only the Nth unshare() call (1 = user namespace, then the mount
     namespace of --private-tmp, then the network namespace). 0 fails every
     call when unshare_ret is negative. */
  int unshare_fail_at;
  /* mount() of --private-tmp: >= 0 succeeds, negative fails with mount_err.
     Fail only the Nth call when mount_fail_at is set. */
  int mount_ret;
  int mount_err;
  int mount_fail_at;
  int mount_setattr_calls;
  int mount_setattr_err;
  int socket_fd;
  int socket_err;
  int ioctl_ret;
  int ioctl_err;
  /* Fail only the Nth ioctl() call (1 = SIOCGIFFLAGS, 2 = SIOCSIFFLAGS). */
  int ioctl_fail_at;
  /* flags SIOCGIFFLAGS reports back */
  short ioctl_flags;
  int capset_ret;
  int capset_err;
  int capbset_drop_ret;
  int capbset_drop_err;
  int ambient_ret;
  int ambient_err;
  int proc_open_fd;
  int proc_open_fail;
  /* Fail only the Nth /proc/self open (1 = setgroups, 2 = uid_map,
     3 = gid_map). 0 fails every call when proc_open_fail is set. */
  int proc_open_fail_at;
  int proc_open_err;
  /* Negative fails the write; 0 writes everything; positive writes that many
     bytes, which is how a short write is simulated. */
  int write_ret;
  int write_err;

  /* namespace spies */
  int unshare_calls_count;
  unsigned long last_unshare_flags;
  /* every unshare() flag word, in order */
  unsigned long unshare_flags[8];
  /* every mount() of --private-tmp, in order */
  int mount_calls_count;
  const char *mount_sources[8];
  const char *mount_targets[8];
  const char *mount_fstypes[8];
  const char *mount_data[8];
  unsigned long mount_flags[8];
  int socket_calls_count;
  int last_socket_family;
  int last_socket_type;
  int socket_close_calls_count;
  int ioctl_calls_count;
  unsigned long last_ioctl_request;
  short last_ioctl_flags;
  int capset_calls_count;
  unsigned long last_capset_version;
  unsigned long last_capset_permitted;
  unsigned long last_capset_effective;
  int capbset_drop_calls_count;
  int last_capbset_cap;
  int ambient_calls_count;
  int last_ambient_option;
  int proc_open_calls_count;
  const char *last_proc_path;
  int proc_close_calls_count;
  int write_calls_count;
  char last_write[64];
  /* every /proc entry opened and every line written, in order */
  const char *proc_paths[8];
  char proc_writes[8][64];

  /*
    The --forward-port relay. These calls delegate to the kernel by default and
    only fail when the test asks for it, so the relay runs over real sockets,
    pipes and poll while its error paths stay reachable.

    0 in every `*_ret` means "delegate". A negative value is the failure, and
    `*_fail_at` picks which call of a sequence fails.
  */
  int stream_socket_ret;
  int stream_socket_err;
  int listen_ret;
  int listen_err;
  int accept_ret;
  int accept_err;
  /* fail only the Nth accept4() call. 0 fails every call when accept_ret is
     negative, which is how the relay gets a first pass that works. */
  int accept_fail_at;
  int connect_ret;
  int connect_err;
  int pipe2_ret;
  int pipe2_err;
  int pipe2_fail_at;
  int fcntl_ret;
  int fcntl_err;
  int fcntl_fail_at;
  int poll_ret;
  int poll_err;
  /* negative fails with splice_err, positive is forced as the byte count */
  int splice_ret;
  int splice_err;
  int splice_fail_at;
  /* makes splice() report zero bytes, the count real fds do not reach */
  int splice_zero;
  int sendmsg_ret;
  int sendmsg_err;
  int recvmsg_ret;
  int recvmsg_err;

  /* forward spies */
  int listen_calls_count;
  int accept_calls_count;
  int connect_calls_count;
  int pipe2_calls_count;
  int fcntl_calls_count;
  int poll_calls_count;
  int splice_calls_count;
  int sendmsg_calls_count;
  int recvmsg_calls_count;
  int last_pipe2_flags;
  unsigned long last_splice_flags;
  unsigned long last_poll_nfds;
  int last_poll_timeout;
  int last_connect_port;

  /*
    The PID 1 of a private /proc. fork() never delegates: the default is a
    positive pid, so a test that forgets to configure it stays in the parent,
    and 0 is only reachable on purpose (the child path is not measured).
  */
  int fork_ret;
  int fork_err;
  int fork_calls_count;
  /* <= 0 makes getpid() delegate to the kernel */
  int getpid_ret;
  /*
    waitpid() answers from the fake. waitpid_eintr_calls calls fail with EINTR,
    waitpid_pending_calls calls report the child still running, and the next
    one returns waitpid_ret with waitpid_status in *status. A zero waitpid_ret
    delegates.
  */
  int waitpid_ret;
  int waitpid_err;
  int waitpid_status;
  int waitpid_pending_calls;
  int waitpid_eintr_calls;
  int waitpid_calls_count;
  int kill_ret;
  int kill_err;
  int kill_calls_count;
  int last_kill_pid;
  int last_kill_sig;
  int nanosleep_calls_count;
  int sigaction_ret;
  int sigaction_err;
  /* fail only the Nth sigaction() call when set */
  int sigaction_fail_at;
  int sigaction_calls_count;
};

extern struct fake_context fake;

void reset_fake(void);

#endif
