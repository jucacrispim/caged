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

/*
  Public interface of caged.

  caged_setup is the entry point for embedding caged in another program: it
  locks the calling process and its future children in place. The command-line
  front end also uses the parsing and environment helpers declared below.
*/

#ifndef CAGED_H
#define CAGED_H

#include <linux/landlock.h>
#include <stdio.h>

/*
  LANDLOCK_* definitions missing from the system headers. Both the library,
  which computes the handled masks, and the front end, which fills struct
  caged_opts, need them.
*/
#ifndef LANDLOCK_ACCESS_FS_RESOLVE_UNIX
#define LANDLOCK_ACCESS_FS_RESOLVE_UNIX (1ULL << 16)
#endif
#ifndef LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF
#define LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF (1ULL << 0)
#endif
#ifndef LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON
#define LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON (1ULL << 1)
#endif
#ifndef LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF
#define LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF (1ULL << 2)
#endif
#ifndef LANDLOCK_RESTRICT_SELF_TSYNC
#define LANDLOCK_RESTRICT_SELF_TSYNC (1ULL << 3)
#endif

enum caged_return {
  CAGED_OK = 0,
  CAGED_ERR_NO_LANDLOCK,
  CAGED_ERR_ABI_TOO_OLD,
  CAGED_ERR_CREATE_RULESET,
  CAGED_ERR_READ_ACCESS,
  CAGED_ERR_RW_ACCESS,
  CAGED_ERR_CONNECT_ACCESS,
  CAGED_ERR_BIND_ACCESS,
  CAGED_ERR_RESTRICT_SELF,
  CAGED_ERR_RLIMIT,
  CAGED_ERR_CLOSE_FDS,
  CAGED_ERR_SECCOMP_INIT,
  CAGED_ERR_SECCOMP_FAMILIES,
  CAGED_ERR_SECCOMP_INET_RAW,
  CAGED_ERR_SECCOMP_NETLINK,
  CAGED_ERR_SECCOMP_UNIX,
  CAGED_ERR_SECCOMP_NETWORK,
  CAGED_ERR_SECCOMP_CLONE_NS,
  CAGED_ERR_SECCOMP_SYSVIPC,
  CAGED_ERR_SECCOMP_SYSCALLS,
  CAGED_ERR_SECCOMP_LOAD,
  CAGED_ERR_SECCOMP_TSYNC,
  CAGED_ERR_ENV,
  CAGED_ERR_REPORT_FD,
  CAGED_ERR_USERNS_UNAVAILABLE,
  CAGED_ERR_USERNS_MAP,
  CAGED_ERR_NETNS,
  CAGED_ERR_CAPABILITIES,
  CAGED_ERR_MOUNT,
  CAGED_ERR_FORWARD,
  CAGED_ERR_FORWARD_CHANNEL,
  CAGED_ERR_PRIVATE_PROC,
  CAGED_ERR_PIDNS,
  CAGED_ERR_PROC,
  CAGED_ERR_NOT_PID1,
  CAGED_ERR_SIGNAL,
  CAGED_ERR_FORK,
  CAGED_ERR_WAIT,
};

/*
  One --forward-port entry: a TCP port of the host, reachable inside the
  sandbox as 127.0.0.1:sandbox_port.
*/
struct caged_forward_port {
  unsigned short host_port;
  unsigned short sandbox_port;
};

/* How many --forward-port entries the proxy can hold. */
#define CAGED_FORWARD_MAX_PORTS 16

/*
  The descriptor the proxy keeps the channel on. Moving it to a fixed number is
  what lets one close_range drop the rest of the inherited descriptors, the
  caller's end of the channel included.
*/
#define CAGED_FORWARD_CTL_FD 3

struct caged_opts {
  const char **r_dir;
  int n_r;
  int cap_r;
  const char **rw_dir;
  int n_rw;
  int cap_rw;
  unsigned long long released_scopes;
  unsigned long long released_net;
  unsigned long long restrict_flags;
  unsigned short *connect_ports;
  int n_connect;
  int cap_connect;
  unsigned short *bind_ports;
  int n_bind;
  int cap_bind;
  int allow_unix_sockets;
  int allow_network_sockets;
  int allow_sysv_ipc;
  /*
    Give the command a network namespace of its own, holding nothing but a
    working loopback: no route, no external address, no way to reach the
    host's localhost. It is orthogonal to allow_network_sockets.
  */
  int loopback_only;
  /*
    Give the command a /tmp of its own: a fresh tmpfs, or the directory in
    private_tmp_src bind-mounted over it. Either way the host's /tmp is not
    reachable from inside and the sandbox's is not reachable from outside.
  */
  int private_tmp;
  /* The directory to bind over /tmp. NULL means a fresh tmpfs. It points into
     the caller's argv, so caged_opts_free does not free it. */
  const char *private_tmp_src;
  /*
    Give the command a /dev/shm of its own: a fresh tmpfs in the same mount
    namespace private_tmp uses. There is no bind form, since a /dev/shm shared
    with the host is what --private-tmp PATH exists for.
  */
  int private_shm;
  /*
    Give the command a /proc of its own: a fresh procfs mounted over /proc by
    the PID 1 of the pid namespace it also gets, and read access to it.

    It grants, because the mount replaces the directory the grant resolves
    against: --ro /proc without this option names the host's /proc, and the
    parser refuses it. Only the two-stage entry point can honour it, so
    caged_setup returns CAGED_ERR_PRIVATE_PROC.
  */
  int private_proc;
  const char **mount_ro;
  int n_mount_ro;
  int cap_mount_ro;
  /*
    Host TCP ports the command reaches on its own loopback. Each entry is a
    listener inside the network namespace of loopback_only, relayed by the
    proxy. The entry needs loopback_only, allow_network_sockets and the
    sandbox port in the connect list.
  */
  struct caged_forward_port *forward_ports;
  int n_forward;
  int cap_forward;
  /*
    Descriptor the listeners travel over to the proxy, which the front end
    forks before the namespaces exist. 0 means "no proxy". Otherwise it has to
    be >= 3, like report_fd.
  */
  int forward_ctl_fd;
  long max_procs;
  long require_abi;
  int keep_env;
  char **env;
  int n_env;
  int cap_env;
  /*
    Descriptor the front end writes its diagnostics to (--report-fd). 0 means
    "off". It must be >= 3: 0..2 already survive the setup, and the value is
    what caged_close_inherited_fds keeps open and marks FD_CLOEXEC, so the
    command never inherits it.
  */
  int report_fd;
  int help;
};

/*
  Diagnostics of the last caged_setup call.

  `seccomp_detail` holds the error libseccomp returned, `seccomp_failed_family`
  the socket family that a rule could not be added for and
  `seccomp_failed_syscall` the syscall name that a rule could not be added for.
  `abi_found` holds the Landlock ABI version the kernel reported. They exist so
  the caller knows which error happened and what it was about.
*/
extern int seccomp_detail;
extern int seccomp_failed_family;
extern const char *seccomp_failed_syscall;
extern long abi_found;

/*
  Whether the caller asked for the ABI warnings to be silenced
  (CAGED_DISABLE_WARNINGS=1). caged_setup reads the switch before it replaces
  the environment, so the front end can still honour it afterwards.
*/
extern int caged_warnings_disabled;

/* Human-readable message for a return code. */
const char *caged_strreturn(enum caged_return r);

/*
  Creates the sandbox. A return other than CAGED_OK means the process must be
  terminated: caged_strreturn has the message.

  On success the sandbox is enforced (Landlock, seccomp, resource limits, the
  inherited descriptors closed) and the process environment is replaced with
  the allowed one: the inherited variables kept by the opts (the base set, or
  everything with keep_env) plus the env entries.

  When `env` is not NULL, *env receives the new environment as a
  NULL-terminated array. Pass it to execvpe, since execvp and friends use the
  already-filtered environ. The caller frees it with free(). *env is set to
  NULL on every failure path.
*/
enum caged_return caged_setup(const struct caged_opts *opts, char ***env);

/*
  The two-stage entry point, the only one that can honour --private-proc.

  A procfs can be mounted only by the PID 1 of a pid namespace, and a pid
  namespace moves only the children created after it. The caller therefore
  forks between the two calls, and the child is the PID 1.

  caged_setup_pid1 builds everything caged_setup builds, including the
  namespaces, and then unshares the pid namespace. It runs in the process that
  is about to fork, which keeps the capabilities the private mount needs.

  caged_run_as_pid1 runs in that child. It mounts the private /proc, drops the
  capabilities, installs Landlock and seccomp, forks the command and forwards
  the signals to it. On CAGED_OK, *status holds the code the caller terminates
  with: a command killed by signal N becomes 128 + N, because a PID 1 cannot
  re-raise a signal against itself.
*/
enum caged_return caged_setup_pid1(const struct caged_opts *opts);
enum caged_return caged_run_as_pid1(const struct caged_opts *opts,
                                    char *const cmd[], int *status);

/* Releases the memory held by the lists of a caged_opts. */
void caged_opts_free(struct caged_opts *opts);

/*
  The two halves of --forward-port, one per process.

  caged_forward_expose runs from caged_setup, after the namespaces exist: it
  creates one listener per entry inside that network namespace and sends each
  one over ctl_fd to the proxy.

  caged_forward_child runs in the proxy, forked by the caller before the
  namespaces are built: it receives the listeners and relays them to the host.
  A caller that keeps everything in one process leaves forward_ctl_fd at 0.
*/
enum caged_return caged_forward_expose(int ctl_fd,
                                       const struct caged_forward_port *ports,
                                       int n);
int caged_forward_child(int ctl_fd, const struct caged_forward_port *ports,
                        int n);

/*
  Command-line front-end helpers, used by main.c. They are declared here
  because they share struct caged_opts with the library part.
*/

/*
  Parses argv into opts.

  `cmd`, when not NULL, receives the command: a pointer to the NULL-terminated
  argv tail after "--". It stays NULL when the parse stops before a command
  (--help, or a usage error). Nothing is allocated, so nothing has to be freed.

  Returns 0 on success, -1 on a usage error.
*/
int parse_cmd_line(int argc, char *argv[], struct caged_opts *opts,
                   char ***cmd);

/* Prints the command usage to the given stream. */
void print_help(FILE *out);

#endif
