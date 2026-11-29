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

#define _GNU_SOURCE

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>

#include "fake_syscalls.h"
#include "../../caged_internal.h"
#include "../../cli_internal.h"

void test_setup_ok(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.stat_ret = 0;
  fake.isdir_ret = 1;
  fake.add_rule_ret = 0;
  fake.prctl_ret = 0;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};
  caged_push_path(&opts.r_dir, &opts.n_r, &opts.cap_r, "/usr");
  caged_push_path(&opts.r_dir, &opts.n_r, &opts.cap_r, "/etc");
  caged_push_path(&opts.rw_dir, &opts.n_rw, &opts.cap_rw, "/tmp/x");

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.create_calls_count == 1);
  assert(fake.add_calls_count == 3);
  assert(fake.restrict_calls_count == 1);
  /* scopes are restricted by default */
  assert(fake.last_scoped == CAGED_SCOPED);
  /* net is handled (and thus denied) by default */
  assert(fake.last_handled_net == CAGED_NET_HANDLED);
  /* no restrict-self flags are passed by default */
  assert(fake.last_restrict_flags == 0);

  caged_opts_free(&opts);
}

/* releasing the whole connect access clears its bit from the handled mask */
void test_setup_released_net_general(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};
  opts.released_net = LANDLOCK_ACCESS_NET_CONNECT_TCP;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.last_handled_net ==
         ((unsigned long)CAGED_NET_HANDLED & ~LANDLOCK_ACCESS_NET_CONNECT_TCP));
}

/* --allow-*-port adds a rule per port */
void test_setup_net_port_rules(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.add_rule_ret = 0;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};
  caged_push_port(&opts.connect_ports, &opts.n_connect, &opts.cap_connect, 443);
  caged_push_port(&opts.bind_ports, &opts.n_bind, &opts.cap_bind, 80);

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.add_calls_count == 2);
  /* net stays governed when only individual ports are granted */
  assert(fake.last_handled_net == CAGED_NET_HANDLED);
  /* last rule is the bind one */
  assert(fake.last_net_allowed_access == LANDLOCK_ACCESS_NET_BIND_TCP);
  assert(fake.last_net_port == 80);

  caged_opts_free(&opts);
}

void test_setup_connect_rule_error(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.add_rule_ret = -1;
  fake.add_rule_err = EINVAL;

  struct caged_opts opts = {0};
  caged_push_port(&opts.connect_ports, &opts.n_connect, &opts.cap_connect, 443);

  assert(caged_setup(&opts, NULL) == CAGED_ERR_CONNECT_ACCESS);
  assert(fake.restrict_calls_count == 0);

  caged_opts_free(&opts);
}

void test_setup_bind_rule_error(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.add_rule_ret = -1;
  fake.add_rule_err = EINVAL;

  struct caged_opts opts = {0};
  caged_push_port(&opts.bind_ports, &opts.n_bind, &opts.cap_bind, 80);

  assert(caged_setup(&opts, NULL) == CAGED_ERR_BIND_ACCESS);
  assert(fake.restrict_calls_count == 0);

  caged_opts_free(&opts);
}

/* below ABI 4 net is unsupported, so nothing is handled */
void test_setup_net_unsupported_abi(void) {
  reset_fake();
  fake.abi = 3;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.last_handled_net == 0);
}

/* releasing a scope clears its bit from the default mask */
void test_setup_released_scope(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};
  opts.released_scopes = LANDLOCK_SCOPE_SIGNAL;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.last_scoped == (CAGED_SCOPED & ~LANDLOCK_SCOPE_SIGNAL));
}

/* below ABI 6 scopes are unsupported, so nothing is restricted */
void test_setup_scopes_unsupported_abi(void) {
  reset_fake();
  fake.abi = 5;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.last_scoped == 0);
}

/* restrict-self flags requested by the user are passed through when
   supported by the ABI */
void test_setup_restrict_flags(void) {
  reset_fake();
  fake.abi = 8;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};
  opts.restrict_flags =
      LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON | LANDLOCK_RESTRICT_SELF_TSYNC;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.last_restrict_flags == (LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON |
                                      LANDLOCK_RESTRICT_SELF_TSYNC));
}

/* below ABI 7 the log flags are masked out (consistent with scopes) */
void test_setup_restrict_flags_unsupported_abi(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};
  opts.restrict_flags = CAGED_RESTRICT_FLAGS;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.last_restrict_flags == 0);
}

/* ABI 7 supports the log flags but TSYNC is masked out */
void test_setup_restrict_flags_abi_7(void) {
  reset_fake();
  fake.abi = 7;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};
  opts.restrict_flags = CAGED_RESTRICT_FLAGS;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.last_restrict_flags ==
         (CAGED_RESTRICT_FLAGS & ~LANDLOCK_RESTRICT_SELF_TSYNC));
}

void test_setup_no_landlock(void) {
  reset_fake();
  fake.abi = -1;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_NO_LANDLOCK);
  assert(fake.create_calls_count == 0);
}

/* --require-abi is satisfied when the kernel's ABI is at least the floor */
void test_setup_require_abi_met(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};
  opts.require_abi = 6;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.create_calls_count == 1);
  assert(abi_found == 6);
}

/* a kernel newer than the floor is fine too */
void test_setup_require_abi_newer_kernel(void) {
  reset_fake();
  fake.abi = 9;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};
  opts.require_abi = 9;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(abi_found == 9);
}

/* an older kernel fails before any ruleset is built, and the error carries
   errno so die() prints a real message */
void test_setup_require_abi_too_old(void) {
  reset_fake();
  fake.abi = 6;

  struct caged_opts opts = {0};
  opts.require_abi = 9;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_ABI_TOO_OLD);
  assert(errno == ENOTSUP);
  assert(abi_found == 6);
  assert(fake.create_calls_count == 0);
  assert(fake.seccomp_rule_calls_count == 0);
}

/* no --require-abi means no requirement: even ABI 1 is accepted */
void test_setup_require_abi_unset(void) {
  reset_fake();
  fake.abi = 1;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(abi_found == 1);
}

/* the probe reports no Landlock at all: that error wins over the floor */
void test_setup_require_abi_no_landlock(void) {
  reset_fake();
  fake.abi = -1;

  struct caged_opts opts = {0};
  opts.require_abi = 9;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_NO_LANDLOCK);
  assert(abi_found == -1);
}

void test_setup_create_ruleset_error(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = -1;
  fake.create_ruleset_err = EPERM;

  struct caged_opts opts = {0};

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_CREATE_RULESET);
  assert(errno == EPERM);
  assert(fake.add_calls_count == 0);
}

void test_setup_allow_ro_error(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.open_ret = -1;
  fake.open_err = ENOENT;

  struct caged_opts opts = {0};
  caged_push_path(&opts.r_dir, &opts.n_r, &opts.cap_r, "/nope");

  assert(caged_setup(&opts, NULL) == CAGED_ERR_READ_ACCESS);
  assert(fake.restrict_calls_count == 0);

  caged_opts_free(&opts);
}

void test_setup_allow_rw_error(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.open_ret = -1;
  fake.open_err = ENOENT;

  struct caged_opts opts = {0};
  caged_push_path(&opts.rw_dir, &opts.n_rw, &opts.cap_rw, "/nope");

  assert(caged_setup(&opts, NULL) == CAGED_ERR_RW_ACCESS);
  assert(fake.restrict_calls_count == 0);

  caged_opts_free(&opts);
}

void test_setup_restrict_prctl_error(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.prctl_ret = -1;
  fake.prctl_err = EPERM;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_RESTRICT_SELF);
}

void test_setup_restrict_syscall_error(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.prctl_ret = 0;
  fake.restrict_self_ret = -1;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_RESTRICT_SELF);
  assert(fake.restrict_calls_count == 1);
}

/*
  Number of seccomp rules added by caged_deny_socket_families(): every family
  except the four allowed ones, plus the "above AF_MAX" catch-all.
*/
static int family_rules(void) {
  int n = 0;

  for (int f = 0; f < AF_MAX; f++) {
    if (f == AF_INET || f == AF_INET6 || f == AF_NETLINK || f == AF_UNIX) {
      continue;
    }
    n++;
  }
  return n + 1;
}

/* Number of rules added by caged_deny_sysv_ipc(): one per SysV IPC syscall. */
static int sysv_rules(void) { return (int)caged_sysv_ipc_syscalls_n; }

/* Number of rules added by caged_deny_dangerous_syscalls(). */
static int deny_rules(void) { return (int)caged_deny_syscalls_n; }

/* Number of rules added by caged_deny_clone_namespaces(): one per namespace flag. */
static int clone_ns_rules(void) { return (int)caged_clone_ns_flags_n; }

/* Common setup for a landlock run that reaches the seccomp step. */
static void setup_reaches_seccomp(void) {
  reset_fake();
  fake.abi = 6;
  fake.create_ruleset_ret = 3;
  fake.restrict_self_ret = 0;
}

/* Make the Nth seccomp rule fail with -EINVAL. */
static void fail_seccomp_rule_at(int n) {
  fake.seccomp_rule_ret = -EINVAL;
  fake.seccomp_rule_fail_at = n;
}

/* Cores are disabled even when nothing is asked for, and RLIMIT_NPROC is
   left alone. Every inherited fd above stderr is closed at the end. */
void test_setup_rlimits_default(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.setrlimit_calls_count == 1);
  assert(fake.last_rlimit_resource == RLIMIT_CORE);
  assert(fake.last_rlimit_cur == 0);
  assert(fake.last_rlimit_max == 0);
  assert(fake.close_range_calls_count == 1);
  assert(fake.last_close_range_first == 3);
  assert(fake.last_close_range_last == ~0U);
  assert(fake.last_close_range_flags == 0);
  /* fds are closed only after the seccomp filter is installed */
  assert(fake.close_range_seen_loads == 1);
}

/* --max-procs sets RLIMIT_NPROC, with the hard limit equal to the soft one */
void test_setup_max_procs(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.max_procs = 64;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.setrlimit_calls_count == 2);
  assert(fake.last_rlimit_resource == RLIMIT_NPROC);
  assert(fake.last_rlimit_cur == 64);
  assert(fake.last_rlimit_max == 64);
}

/* a failing RLIMIT_CORE aborts the setup before any ruleset exists */
void test_setup_rlimit_core_error(void) {
  setup_reaches_seccomp();
  fake.setrlimit_ret = -1;
  fake.setrlimit_err = EPERM;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_RLIMIT);
  assert(fake.create_calls_count == 0);
  assert(fake.close_range_calls_count == 0);
}

/* the RLIMIT_CORE call succeeds and RLIMIT_NPROC is the one that fails */
void test_setup_rlimit_nproc_error(void) {
  setup_reaches_seccomp();
  fake.setrlimit_ret = -1;
  fake.setrlimit_err = EPERM;
  fake.setrlimit_fail_at = 2;

  struct caged_opts opts = {0};
  opts.max_procs = 64;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_RLIMIT);
  assert(fake.setrlimit_calls_count == 2);
  assert(fake.create_calls_count == 0);
}

/* failing to close the inherited fds is an error, after the filter loaded */
void test_setup_close_fds_error(void) {
  setup_reaches_seccomp();
  fake.close_range_ret = -1;
  fake.close_range_err = EINVAL;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_CLOSE_FDS);
  assert(fake.seccomp_load_calls_count == 1);
}

/* With no report descriptor the sweep is the single range above stderr. */
void test_close_inherited_fds_no_report(void) {
  reset_fake();

  assert(caged_close_inherited_fds(0) == 0);
  assert(fake.close_range_calls_count == 1);
  assert(fake.last_close_range_first == 3);
  assert(fake.last_close_range_last == ~0U);
}

/* A report descriptor at 3 (the first one above stderr) leaves nothing below
   it: the range below would be empty, and the kernel rejects first > last. */
void test_close_inherited_fds_report_fd_three(void) {
  reset_fake();

  assert(caged_close_inherited_fds(3) == 0);
  assert(fake.close_range_calls_count == 1);
  assert(fake.last_close_range_first == 4);
  assert(fake.last_close_range_last == ~0U);
}

/* A higher report descriptor splits the sweep around it. */
void test_close_inherited_fds_report_fd_higher(void) {
  reset_fake();

  assert(caged_close_inherited_fds(7) == 0);
  assert(fake.close_range_calls_count == 2);
  assert(fake.last_close_range_first == 8);
  assert(fake.last_close_range_last == ~0U);
}

/* failing the first half of a split sweep aborts the setup */
void test_close_inherited_fds_report_fd_error(void) {
  reset_fake();
  fake.close_range_ret = -1;
  fake.close_range_err = EINVAL;

  assert(caged_close_inherited_fds(7) < 0);
  assert(fake.close_range_calls_count == 1);
}

/* --report-fd is claimed before anything else: the descriptor is marked
   close-on-exec and kept open across the sweep, so the command never inherits
   it but the front end can still report a failure. */
void test_setup_report_fd(void) {
  setup_reaches_seccomp();
  int fd = open("/dev/null", O_WRONLY);
  assert(fd >= 3);

  struct caged_opts opts = {0};
  opts.report_fd = fd;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.close_range_calls_count >= 1);
  assert(fake.last_close_range_last == ~0U);
  int flags = fcntl(fd, F_GETFD);
  assert(flags >= 0);
  assert((flags & FD_CLOEXEC) != 0);
  close(fd);
}

/* A descriptor that cannot be claimed is a setup failure, not a silent
   "nothing was reported": the caller must never mistake a broken sandbox for
   the command's own exit status. */
void test_setup_report_fd_error(void) {
  setup_reaches_seccomp();

  /*
    A valid descriptor number that fcntl refuses. Pointing at a descriptor the
    process does not own takes the same path, and valgrind then counts the
    invalid fd in a syscall as an error of its own.
  */
  struct caged_opts opts = {0};
  opts.report_fd = 4;
  fake.fcntl_ret = -1;
  fake.fcntl_err = EBADF;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_REPORT_FD);
  assert(errno == EBADF);
  assert(fake.create_calls_count == 0);
  assert(fake.close_range_calls_count == 0);
}

/* By default the filter denies unix and network sockets: all rules run and
   the filter is loaded exactly once. */
void test_setup_seccomp_defaults(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.seccomp_rule_calls_count ==
         family_rules() + 7 + clone_ns_rules() + sysv_rules() + deny_rules());
  assert(fake.seccomp_load_calls_count == 1);
  assert(fake.seccomp_release_calls_count == 1);
  assert(fake.last_seccomp_action == SCMP_ACT_ERRNO(ENOSYS));
  assert(seccomp_detail == 0);
  assert(seccomp_failed_family == -1);
  assert(seccomp_failed_syscall == NULL);
}

/* --allow-unix-sockets skips the AF_UNIX rule */
void test_setup_seccomp_allow_unix(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.allow_unix_sockets = 1;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.seccomp_rule_calls_count ==
         family_rules() + 6 + clone_ns_rules() + sysv_rules() + deny_rules());
  assert(fake.seccomp_load_calls_count == 1);
}

/* --allow-network-sockets skips the three network family rules */
void test_setup_seccomp_allow_network(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.allow_network_sockets = 1;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.seccomp_rule_calls_count ==
         family_rules() + 4 + clone_ns_rules() + sysv_rules() + deny_rules());
  assert(fake.seccomp_load_calls_count == 1);
}

/* both flags together skip four rules */
void test_setup_seccomp_allow_both(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.allow_unix_sockets = 1;
  opts.allow_network_sockets = 1;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.seccomp_rule_calls_count ==
         family_rules() + 3 + clone_ns_rules() + sysv_rules() + deny_rules());
}

/* --allow-sysv-ipc skips the whole SysV IPC table */
void test_setup_seccomp_allow_sysv_ipc(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.allow_sysv_ipc = 1;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.seccomp_rule_calls_count ==
         family_rules() + 7 + clone_ns_rules() + deny_rules());
  /* the dangerous table is unconditional, so it still resolves its names */
  assert(fake.seccomp_resolve_calls_count == deny_rules());
  assert(fake.seccomp_load_calls_count == 1);
}

/* a SysV rule fails: the code says so and the filter is not loaded */
void test_setup_seccomp_sysv_ipc_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 7 + clone_ns_rules() + 1);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_SYSVIPC);
  assert(seccomp_detail == -EINVAL);
  assert(seccomp_failed_family == -1);
  assert(fake.seccomp_load_calls_count == 0);
  assert(fake.seccomp_release_calls_count == 1);
}

/* the last SysV rule fails: the loop runs the whole table before giving up */
void test_setup_seccomp_sysv_ipc_last_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 7 + clone_ns_rules() + sysv_rules());

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_SYSVIPC);
  assert(fake.seccomp_resolve_calls_count == sysv_rules());
  assert(fake.seccomp_load_calls_count == 0);
}

/* a syscall name libseccomp cannot resolve fails closed */
void test_setup_seccomp_sysv_ipc_resolve_error(void) {
  setup_reaches_seccomp();
  fake.seccomp_resolve_fail_at = 3;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_SYSVIPC);
  assert(seccomp_detail == -ENOSYS);
  assert(fake.seccomp_rule_calls_count ==
         family_rules() + 7 + clone_ns_rules() + 2);
  assert(fake.seccomp_load_calls_count == 0);
}

/* the first dangerous syscall rule fails: the code says so and names it */
void test_setup_seccomp_syscalls_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 7 + clone_ns_rules() + sysv_rules() +
                       1);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_SYSCALLS);
  assert(seccomp_detail == -EINVAL);
  assert(strcmp(seccomp_failed_syscall, caged_deny_syscalls[0]) == 0);
  assert(fake.seccomp_load_calls_count == 0);
  assert(fake.seccomp_release_calls_count == 1);
}

/* the last dangerous rule fails: the whole table is walked first */
void test_setup_seccomp_syscalls_last_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 7 + clone_ns_rules() + sysv_rules() +
                       deny_rules());

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_SYSCALLS);
  assert(strcmp(seccomp_failed_syscall, caged_deny_syscalls[deny_rules() - 1]) == 0);
  assert(fake.seccomp_resolve_calls_count == sysv_rules() + deny_rules());
  assert(fake.seccomp_load_calls_count == 0);
}

/* a dangerous name libseccomp cannot resolve fails closed and is reported */
void test_setup_seccomp_syscalls_resolve_error(void) {
  setup_reaches_seccomp();
  fake.seccomp_resolve_fail_at = sysv_rules() + 2;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_SYSCALLS);
  assert(seccomp_detail == -ENOSYS);
  assert(strcmp(seccomp_failed_syscall, caged_deny_syscalls[1]) == 0);
  assert(fake.seccomp_rule_calls_count ==
         family_rules() + 7 + clone_ns_rules() + sysv_rules() + 1);
  assert(fake.seccomp_load_calls_count == 0);
}

void test_setup_seccomp_init_error(void) {
  setup_reaches_seccomp();
  fake.seccomp_init_null = 1;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_INIT);
  assert(fake.seccomp_rule_calls_count == 0);
  assert(fake.seccomp_load_calls_count == 0);
}

/* a family rule fails: the code says so and reports which family */
void test_setup_seccomp_families_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(1);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_FAMILIES);
  assert(seccomp_detail == -EINVAL);
  assert(seccomp_failed_family == 0);
  assert(fake.seccomp_release_calls_count == 1);
  assert(fake.seccomp_load_calls_count == 0);
}

/* the "above AF_MAX" rule fails: no family is to blame */
void test_setup_seccomp_above_af_max_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules());

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_FAMILIES);
  assert(seccomp_detail == -EINVAL);
  assert(seccomp_failed_family == -1);
}

void test_setup_seccomp_inet_raw_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 1);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_INET_RAW);
  assert(seccomp_detail == -EINVAL);
  assert(seccomp_failed_family == -1);
  assert(fake.seccomp_load_calls_count == 0);
}

/* the second raw rule (AF_INET6) fails */
void test_setup_seccomp_inet6_raw_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 2);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_INET_RAW);
  assert(seccomp_detail == -EINVAL);
  assert(fake.seccomp_load_calls_count == 0);
}

void test_setup_seccomp_netlink_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 3);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_NETLINK);
  assert(seccomp_failed_family == -1);
}

void test_setup_seccomp_unix_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 4);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_UNIX);
}

void test_setup_seccomp_network_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 5);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_NETWORK);
}

/* the second and third network rules (AF_INET6, AF_NETLINK) fail */
void test_setup_seccomp_network_inet6_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 6);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_NETWORK);
  assert(seccomp_detail == -EINVAL);
  assert(fake.seccomp_load_calls_count == 0);
}

void test_setup_seccomp_network_netlink_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 7);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_NETWORK);
  assert(fake.seccomp_load_calls_count == 0);
}

/* the first namespace flag rule fails */
void test_setup_seccomp_clone_ns_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 8);

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_CLONE_NS);
  assert(seccomp_detail == -EINVAL);
  assert(fake.seccomp_load_calls_count == 0);
  assert(fake.seccomp_release_calls_count == 1);
}

/* the last namespace flag rule fails: every flag is walked first */
void test_setup_seccomp_clone_ns_last_error(void) {
  setup_reaches_seccomp();
  fail_seccomp_rule_at(family_rules() + 7 + clone_ns_rules());

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_CLONE_NS);
  assert(seccomp_detail == -EINVAL);
  assert(fake.seccomp_load_calls_count == 0);
}

/* the filter is built but cannot be installed */
void test_setup_seccomp_load_error(void) {
  setup_reaches_seccomp();
  fake.seccomp_load_ret = -EPERM;

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_LOAD);
  assert(fake.seccomp_load_calls_count == 1);
  assert(fake.seccomp_release_calls_count == 1);
}

/* --tsync also reaches the seccomp layer: the TSYNC attribute is set on the
   context, so the filter lands on every thread of the thread group */
void test_setup_seccomp_tsync(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.restrict_flags = LANDLOCK_RESTRICT_SELF_TSYNC;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.seccomp_attr_calls_count == 1);
  assert(fake.last_seccomp_attr == SCMP_FLTATR_CTL_TSYNC);
  assert(fake.last_seccomp_attr_value == 1);
  assert(fake.seccomp_load_calls_count == 1);
  assert(fake.seccomp_release_calls_count == 1);
}

/* without --tsync the attribute is never touched */
void test_setup_seccomp_no_tsync(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.seccomp_attr_calls_count == 0);
  assert(fake.seccomp_load_calls_count == 1);
}

/* the attribute cannot be set: no libseccomp API level 2 or kernel < 3.17 */
void test_setup_seccomp_tsync_error(void) {
  setup_reaches_seccomp();
  fake.seccomp_attr_ret = -EINVAL;

  struct caged_opts opts = {0};
  opts.restrict_flags = LANDLOCK_RESTRICT_SELF_TSYNC;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_TSYNC);
  assert(seccomp_detail == -EINVAL);
  assert(fake.seccomp_rule_calls_count == 0);
  assert(fake.seccomp_load_calls_count == 0);
  assert(fake.seccomp_release_calls_count == 1);
}

/* a failed synchronization returns the tid of the offending thread, a
   positive value: it must not be mistaken for success */
void test_setup_seccomp_load_tid(void) {
  setup_reaches_seccomp();
  fake.seccomp_load_ret = 1234;

  struct caged_opts opts = {0};
  opts.restrict_flags = LANDLOCK_RESTRICT_SELF_TSYNC;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_SECCOMP_LOAD);
  assert(fake.seccomp_load_calls_count == 1);
  assert(fake.seccomp_release_calls_count == 1);
}

/*
  --loopback-only: the sandbox builds a user and a network namespace of its
  own, brings loopback up, drops every capability -- and only then builds the
  policy, because the namespaces have to exist before seccomp denies the
  unshare() that makes them.
*/
void test_setup_loopback_only_ok(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  /* user namespace first, network namespace after the maps */
  assert(fake.unshare_calls_count == 2);
  assert(fake.last_unshare_flags == (unsigned long)CLONE_NEWNET);
  /* setgroups, uid_map, gid_map, in that order: the kernel requires it */
  assert(fake.proc_open_calls_count == 3);
  assert(strcmp(fake.proc_paths[0], "/proc/self/setgroups") == 0);
  assert(strcmp(fake.proc_paths[1], "/proc/self/uid_map") == 0);
  assert(strcmp(fake.proc_paths[2], "/proc/self/gid_map") == 0);
  assert(strcmp(fake.proc_writes[0], "deny") == 0);
  char expected[64];
  snprintf(expected, sizeof expected, "%u %u 1\n", (unsigned)geteuid(),
           (unsigned)geteuid());
  assert(strcmp(fake.proc_writes[1], expected) == 0);
  snprintf(expected, sizeof expected, "%u %u 1\n", (unsigned)getegid(),
           (unsigned)getegid());
  assert(strcmp(fake.proc_writes[2], expected) == 0);
  /* loopback is brought up. Only IFF_UP is requested: IFF_RUNNING is not
     settable from userspace, the kernel recomputes it from the device. */
  assert(fake.socket_calls_count == 1);
  assert(fake.last_socket_family == AF_INET);
  assert(fake.last_socket_type == (SOCK_DGRAM | SOCK_CLOEXEC));
  assert(fake.ioctl_calls_count == 2);
  assert(fake.last_ioctl_request == SIOCSIFFLAGS);
  assert((fake.last_ioctl_flags & IFF_UP) != 0);
  /* the bounding set is what execve may hand out: it is emptied first */
  assert(fake.capbset_drop_calls_count == CAP_LAST_CAP + 1);
  assert(fake.last_capbset_cap == CAP_LAST_CAP);
  assert(fake.ambient_calls_count == 1);
  assert(fake.last_ambient_option == PR_CAP_AMBIENT_CLEAR_ALL);
  assert(fake.capset_calls_count == 1);
  assert(fake.last_capset_version == _LINUX_CAPABILITY_VERSION_3);
  assert(fake.last_capset_permitted == 0);
  assert(fake.last_capset_effective == 0);
  /* and the policy still happens, with the filter loaded */
  assert(fake.create_calls_count == 1);
  assert(fake.seccomp_load_calls_count == 1);
}

/* without the flag nothing namespace-related happens */
void test_setup_no_loopback_by_default(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.unshare_calls_count == 0);
  assert(fake.proc_open_calls_count == 0);
  assert(fake.ioctl_calls_count == 0);
  assert(fake.capbset_drop_calls_count == 0);
  assert(fake.capset_calls_count == 0);
  assert(fake.mount_calls_count == 0);
  assert(fake.create_calls_count == 1);
}

/* the host forbids user namespaces (EPERM) or the process has more than one
   thread (EINVAL): the setup fails instead of running without the namespace */
void test_setup_loopback_userns_unavailable(void) {
  setup_reaches_seccomp();
  fake.unshare_ret = -1;
  fake.unshare_err = EPERM;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_USERNS_UNAVAILABLE);
  assert(errno == EPERM);
  assert(fake.create_calls_count == 0);
  assert(fake.proc_open_calls_count == 0);
  assert(fake.close_range_calls_count == 0);
}

/* setgroups cannot be written: no gid map is possible after it */
void test_setup_loopback_setgroups_error(void) {
  setup_reaches_seccomp();
  fake.proc_open_fail = 1;
  fake.proc_open_fail_at = 1;
  fake.proc_open_err = EACCES;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_USERNS_MAP);
  assert(errno == EACCES);
  assert(fake.write_calls_count == 0);
  assert(fake.create_calls_count == 0);
}

/* the uid map cannot be opened */
void test_setup_loopback_uid_map_error(void) {
  setup_reaches_seccomp();
  fake.proc_open_fail = 1;
  fake.proc_open_fail_at = 2;
  fake.proc_open_err = EACCES;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_USERNS_MAP);
  assert(fake.proc_open_calls_count == 2);
  /* the network namespace is only created after both maps */
  assert(fake.unshare_calls_count == 1);
}

/* the gid map cannot be opened */
void test_setup_loopback_gid_map_error(void) {
  setup_reaches_seccomp();
  fake.proc_open_fail = 1;
  fake.proc_open_fail_at = 3;
  fake.proc_open_err = EACCES;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_USERNS_MAP);
  assert(fake.proc_open_calls_count == 3);
  assert(fake.unshare_calls_count == 1);
}

/* the entry opens but the write fails */
void test_setup_loopback_write_error(void) {
  setup_reaches_seccomp();
  fake.write_ret = -1;
  fake.write_err = ENOSPC;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_USERNS_MAP);
  assert(errno == ENOSPC);
}

/* a short write is an error: a truncated id map maps the wrong thing */
void test_setup_loopback_write_short(void) {
  setup_reaches_seccomp();
  fake.write_ret = 1;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_USERNS_MAP);
  assert(errno == EIO);
}

/* the second unshare (the network namespace) fails */
void test_setup_loopback_netns_error(void) {
  setup_reaches_seccomp();
  fake.unshare_ret = -1;
  fake.unshare_err = EINVAL;
  fake.unshare_fail_at = 2;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_NETNS);
  assert(errno == EINVAL);
  assert(fake.create_calls_count == 0);
  assert(fake.socket_calls_count == 0);
}

/* the socket used to bring loopback up cannot be created */
void test_setup_loopback_socket_error(void) {
  setup_reaches_seccomp();
  fake.socket_fd = -1;
  fake.socket_err = EMFILE;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_NETNS);
  assert(errno == EMFILE);
  assert(fake.ioctl_calls_count == 0);
}

/* reading the current interface flags fails */
void test_setup_loopback_get_flags_error(void) {
  setup_reaches_seccomp();
  fake.ioctl_ret = -1;
  fake.ioctl_err = EINVAL;
  fake.ioctl_fail_at = 1;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_NETNS);
  assert(fake.ioctl_calls_count == 1);
  /* the socket is not leaked on the error path */
  assert(fake.socket_close_calls_count == 1);
}

/* setting the interface up fails */
void test_setup_loopback_set_flags_error(void) {
  setup_reaches_seccomp();
  fake.ioctl_ret = -1;
  fake.ioctl_err = EINVAL;
  fake.ioctl_fail_at = 2;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_NETNS);
  assert(fake.ioctl_calls_count == 2);
  assert(fake.socket_close_calls_count == 1);
  assert(fake.capset_calls_count == 0);
}

/* dropping a capability from the bounding set fails */
void test_setup_loopback_capbset_error(void) {
  setup_reaches_seccomp();
  fake.capbset_drop_ret = -1;
  fake.capbset_drop_err = EPERM;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_CAPABILITIES);
  assert(errno == EPERM);
  /* it stops at the first one instead of walking the whole set */
  assert(fake.capbset_drop_calls_count == 1);
  assert(fake.create_calls_count == 0);
}

/* EINVAL only means this kernel does not know that capability number */
void test_setup_loopback_capbset_unknown_cap(void) {
  setup_reaches_seccomp();
  fake.capbset_drop_ret = -1;
  fake.capbset_drop_err = EINVAL;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.capbset_drop_calls_count == CAP_LAST_CAP + 1);
  assert(fake.capset_calls_count == 1);
}

/* the ambient set cannot be cleared */
void test_setup_loopback_ambient_error(void) {
  setup_reaches_seccomp();
  fake.ambient_ret = -1;
  fake.ambient_err = EINVAL;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_CAPABILITIES);
  assert(fake.capset_calls_count == 0);
  assert(fake.create_calls_count == 0);
}

/* the capability sets cannot be cleared */
void test_setup_loopback_capset_error(void) {
  setup_reaches_seccomp();
  fake.capset_ret = -1;
  fake.capset_err = EPERM;

  struct caged_opts opts = {0};
  opts.loopback_only = 1;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_CAPABILITIES);
  assert(fake.capset_calls_count == 1);
  assert(fake.create_calls_count == 0);
}

/*
  --private-tmp: the sandbox builds a mount namespace of its own, makes the
  root private (a mount must not propagate to the host's peer groups) and
  mounts a fresh tmpfs over /tmp.
*/
void test_setup_private_tmp_tmpfs_ok(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.private_tmp = 1;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  /* user namespace first (it is what grants the mount), then the mount one */
  assert(fake.unshare_calls_count == 2);
  assert(fake.unshare_flags[0] == (unsigned long)CLONE_NEWUSER);
  assert(fake.unshare_flags[1] == (unsigned long)CLONE_NEWNS);
  /* no network namespace: the flags are orthogonal */
  assert(fake.ioctl_calls_count == 0);
  /* "/" becomes recursively private before anything is mounted */
  assert(fake.mount_calls_count == 2);
  assert(fake.mount_sources[0] == NULL);
  assert(strcmp(fake.mount_targets[0], "/") == 0);
  assert(fake.mount_fstypes[0] == NULL);
  assert(fake.mount_flags[0] == (unsigned long)(MS_REC | MS_PRIVATE));
  assert(fake.mount_data[0] == NULL);
  /* then the tmpfs, with a size ceiling and the sticky-bit mode */
  assert(strcmp(fake.mount_sources[1], "tmpfs") == 0);
  assert(strcmp(fake.mount_targets[1], "/tmp") == 0);
  assert(strcmp(fake.mount_fstypes[1], "tmpfs") == 0);
  assert(strcmp(fake.mount_data[1], "mode=1777,size=1g") == 0);
  assert(fake.mount_flags[1] == (unsigned long)(MS_NOSUID | MS_NODEV));
  /* the capabilities of the user namespace are dropped once, after the mount */
  assert(fake.capset_calls_count == 1);
  /* and the policy is still built against the new /tmp */
  assert(fake.create_calls_count == 1);
  assert(fake.seccomp_load_calls_count == 1);
}

/* --private-tmp PATH binds the given directory over /tmp instead */
void test_setup_private_tmp_bind_ok(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.private_tmp = 1;
  opts.private_tmp_src = "/tmp/llm-bridge";

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.unshare_calls_count == 2);
  assert(fake.mount_calls_count == 3);
  /* the bind itself */
  assert(strcmp(fake.mount_sources[1], "/tmp/llm-bridge") == 0);
  assert(strcmp(fake.mount_targets[1], "/tmp") == 0);
  assert(fake.mount_fstypes[1] == NULL);
  assert(fake.mount_flags[1] == (unsigned long)(MS_BIND | MS_REC));
  /* the second mount() is what applies nosuid/nodev to the bind */
  assert(fake.mount_sources[2] == NULL);
  assert(strcmp(fake.mount_targets[2], "/tmp") == 0);
  assert(fake.mount_fstypes[2] == NULL);
  assert(fake.mount_flags[2] == (unsigned long)(MS_BIND | MS_REMOUNT |
                                               MS_NOSUID | MS_NODEV));
  assert(fake.mount_data[2] == NULL);
  assert(fake.capset_calls_count == 1);
}

/* both namespace options share one user namespace and drop the capabilities
   once, at the end */
void test_setup_private_tmp_and_loopback(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.private_tmp = 1;
  opts.private_tmp_src = "/tmp/llm-bridge";
  opts.loopback_only = 1;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.unshare_calls_count == 3);
  assert(fake.unshare_flags[0] == (unsigned long)CLONE_NEWUSER);
  assert(fake.unshare_flags[1] == (unsigned long)CLONE_NEWNS);
  assert(fake.unshare_flags[2] == (unsigned long)CLONE_NEWNET);
  assert(fake.mount_calls_count == 3);
  assert(fake.ioctl_calls_count == 2);
  assert(fake.capbset_drop_calls_count == CAP_LAST_CAP + 1);
  assert(fake.capset_calls_count == 1);
  assert(fake.create_calls_count == 1);
}

/* the host forbids user namespaces: nothing is mounted */
void test_setup_private_tmp_userns_error(void) {
  setup_reaches_seccomp();
  fake.unshare_ret = -1;
  fake.unshare_err = EPERM;

  struct caged_opts opts = {0};
  opts.private_tmp = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_USERNS_UNAVAILABLE);
  assert(errno == EPERM);
  assert(fake.mount_calls_count == 0);
  assert(fake.create_calls_count == 0);
}

/* the mount namespace itself cannot be created */
void test_setup_private_tmp_mountns_error(void) {
  setup_reaches_seccomp();
  fake.unshare_ret = -1;
  fake.unshare_err = EINVAL;
  fake.unshare_fail_at = 2;

  struct caged_opts opts = {0};
  opts.private_tmp = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_MOUNT);
  assert(errno == EINVAL);
  assert(fake.unshare_calls_count == 2);
  assert(fake.mount_calls_count == 0);
  assert(fake.create_calls_count == 0);
}

/* "/" cannot be made private: a mount now would propagate to the host */
void test_setup_private_tmp_private_root_error(void) {
  setup_reaches_seccomp();
  fake.mount_ret = -1;
  fake.mount_err = EPERM;
  fake.mount_fail_at = 1;

  struct caged_opts opts = {0};
  opts.private_tmp = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_MOUNT);
  assert(errno == EPERM);
  assert(fake.mount_calls_count == 1);
  assert(fake.capset_calls_count == 0);
  assert(fake.create_calls_count == 0);
}

/* the tmpfs cannot be mounted (a read-only kernel, no memory...) */
void test_setup_private_tmp_tmpfs_error(void) {
  setup_reaches_seccomp();
  fake.mount_ret = -1;
  fake.mount_err = ENODEV;
  fake.mount_fail_at = 2;

  struct caged_opts opts = {0};
  opts.private_tmp = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_MOUNT);
  assert(errno == ENODEV);
  assert(fake.mount_calls_count == 2);
  assert(fake.capset_calls_count == 0);
}

/* the bind of the source fails */
void test_setup_private_tmp_bind_error(void) {
  setup_reaches_seccomp();
  fake.mount_ret = -1;
  fake.mount_err = ENOENT;
  fake.mount_fail_at = 2;

  struct caged_opts opts = {0};
  opts.private_tmp = 1;
  opts.private_tmp_src = "/tmp/nope";

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_MOUNT);
  assert(errno == ENOENT);
  assert(fake.mount_calls_count == 2);
  assert(fake.capset_calls_count == 0);
}

/* the remount that applies nosuid/nodev fails: a bind with the source's
   flags is not what was asked for */
void test_setup_private_tmp_remount_error(void) {
  setup_reaches_seccomp();
  fake.mount_ret = -1;
  fake.mount_err = EINVAL;
  fake.mount_fail_at = 3;

  struct caged_opts opts = {0};
  opts.private_tmp = 1;
  opts.private_tmp_src = "/tmp/llm-bridge";

  assert(caged_setup(&opts, NULL) == CAGED_ERR_MOUNT);
  assert(fake.mount_calls_count == 3);
  assert(fake.capset_calls_count == 0);
  assert(fake.create_calls_count == 0);
}

/* dropping the capabilities fails after the mount: the setup still aborts */
void test_setup_private_tmp_capset_error(void) {
  setup_reaches_seccomp();
  fake.capset_ret = -1;
  fake.capset_err = EPERM;

  struct caged_opts opts = {0};
  opts.private_tmp = 1;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_CAPABILITIES);
  assert(fake.mount_calls_count == 2);
  assert(fake.create_calls_count == 0);
}

/*
  --private-shm: the same mount namespace as --private-tmp, with a fresh tmpfs
  over /dev/shm instead.
*/
void test_setup_private_shm_tmpfs_ok(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.private_shm = 1;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.unshare_calls_count == 2);
  assert(fake.unshare_flags[0] == (unsigned long)CLONE_NEWUSER);
  assert(fake.unshare_flags[1] == (unsigned long)CLONE_NEWNS);
  assert(fake.ioctl_calls_count == 0);
  /* "/" private, then the tmpfs over /dev/shm: /tmp is untouched */
  assert(fake.mount_calls_count == 2);
  assert(fake.mount_sources[0] == NULL);
  assert(strcmp(fake.mount_targets[0], "/") == 0);
  assert(fake.mount_flags[0] == (unsigned long)(MS_REC | MS_PRIVATE));
  assert(strcmp(fake.mount_sources[1], "tmpfs") == 0);
  assert(strcmp(fake.mount_targets[1], "/dev/shm") == 0);
  assert(strcmp(fake.mount_fstypes[1], "tmpfs") == 0);
  assert(strcmp(fake.mount_data[1], "mode=1777,size=1g") == 0);
  assert(fake.mount_flags[1] == (unsigned long)(MS_NOSUID | MS_NODEV));
  assert(fake.capset_calls_count == 1);
  /* the policy is built against the new /dev/shm as well */
  assert(fake.create_calls_count == 1);
  assert(fake.seccomp_load_calls_count == 1);
}

/* both private directories share a single mount namespace */
void test_setup_private_tmp_and_shm(void) {
  setup_reaches_seccomp();

  struct caged_opts opts = {0};
  opts.private_tmp = 1;
  opts.private_shm = 1;

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.unshare_calls_count == 2);
  assert(fake.unshare_flags[0] == (unsigned long)CLONE_NEWUSER);
  assert(fake.unshare_flags[1] == (unsigned long)CLONE_NEWNS);
  /* "/" private once, then /tmp, then /dev/shm */
  assert(fake.mount_calls_count == 3);
  assert(strcmp(fake.mount_targets[0], "/") == 0);
  assert(strcmp(fake.mount_targets[1], "/tmp") == 0);
  assert(strcmp(fake.mount_targets[2], "/dev/shm") == 0);
  assert(fake.capset_calls_count == 1);
}

/* the tmpfs over /dev/shm cannot be mounted: nothing else runs */
void test_setup_private_shm_mount_error(void) {
  setup_reaches_seccomp();
  fake.mount_ret = -1;
  fake.mount_err = EPERM;
  fake.mount_fail_at = 2;

  struct caged_opts opts = {0};
  opts.private_shm = 1;

  errno = 0;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_MOUNT);
  assert(errno == EPERM);
  assert(fake.mount_calls_count == 2);
  assert(fake.capset_calls_count == 0);
  assert(fake.create_calls_count == 0);
}

/* test if every  return code have a message */
void test_strreturn(void) {
  enum caged_return codes[] = {
      CAGED_OK,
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
  for (size_t i = 0; i < sizeof codes / sizeof codes[0]; i++) {
    const char *msg = caged_strreturn(codes[i]);
    assert(msg != NULL);
    assert(msg[0] != '\0');
  }
}

void test_strreturn_unknown_error(void) {
  assert(strcmp(caged_strreturn((enum caged_return)999), "unknown error") == 0);
}

/*
  Runs warn_unsupported_features() with stderr redirected and copies the
  captured text. The warnings are the front end's job (cli.c), not the
  library's, so they are tested here directly.
*/
static void capture_warnings(long abi, char *buf, size_t size) {
  int pipefd[2];
  assert(pipe(pipefd) == 0);

  fflush(stderr);
  int saved = dup(STDERR_FILENO);
  assert(saved >= 0);
  assert(dup2(pipefd[1], STDERR_FILENO) >= 0);
  close(pipefd[1]);

  warn_unsupported_features(abi);

  fflush(stderr);
  assert(dup2(saved, STDERR_FILENO) >= 0);
  close(saved);

  ssize_t n = read(pipefd[0], buf, size - 1);
  if (n < 0) {
    n = 0;
  }
  buf[n] = '\0';
  close(pipefd[0]);
}

/* a kernel new enough for everything prints no warning at all */
void test_warn_none_when_all_supported(void) {
  char buf[1024];
  caged_warnings_disabled = 0;
  capture_warnings(9, buf, sizeof buf);
  assert(buf[0] == '\0');
}

/* only the features the ABI lacks are listed */
void test_warn_partial(void) {
  char buf[2048];
  caged_warnings_disabled = 0;
  capture_warnings(6, buf, sizeof buf);

  assert(strstr(buf, "does not support some features") != NULL);
  assert(strstr(buf, "restrict-self log flags (needs ABI 7)") != NULL);
  assert(strstr(buf, "restrict-self TSYNC (needs ABI 8)") != NULL);
  assert(strstr(buf, "UNIX socket name resolution (needs ABI 9)") != NULL);
  /* features already supported by ABI 6 are not warned about */
  assert(strstr(buf, "network access control") == NULL);
  assert(strstr(buf, "ioctl on device files") == NULL);
  assert(strstr(buf, "IPC scopes") == NULL);
}

/* an old ABI lists every feature */
void test_warn_all_when_none_supported(void) {
  char buf[4096];
  caged_warnings_disabled = 0;
  capture_warnings(1, buf, sizeof buf);

  assert(strstr(buf, "network access control (needs ABI 4)") != NULL);
  assert(strstr(buf, "ioctl on device files (needs ABI 5)") != NULL);
  assert(strstr(buf, "IPC scopes (needs ABI 6)") != NULL);
  assert(strstr(buf, "restrict-self log flags (needs ABI 7)") != NULL);
  assert(strstr(buf, "restrict-self TSYNC (needs ABI 8)") != NULL);
  assert(strstr(buf, "UNIX socket name resolution (needs ABI 9)") != NULL);
}

/* the switch recorded by caged_setup silences the warnings. It is a lib
   global so the front end can still honour CAGED_DISABLE_WARNINGS after
   the environment was replaced. */
void test_warn_disabled_by_switch(void) {
  char buf[1024];
  caged_warnings_disabled = 1;
  capture_warnings(6, buf, sizeof buf);
  assert(buf[0] == '\0');
  caged_warnings_disabled = 0;
}

static void test_setup_mount_ro(void) {
  const char *paths[] = {"/one", "/two"};
  struct caged_opts opts = {.mount_ro = paths, .n_mount_ro = 2};

  setup_reaches_seccomp();
  assert(caged_setup(&opts, NULL) == CAGED_OK);
  assert(fake.unshare_calls_count == 2);
  assert(fake.mount_calls_count == 3);
  assert(fake.mount_setattr_calls == 2);
  for (int i = 0; i < 2; i++) {
    assert(strcmp(fake.mount_sources[i + 1], paths[i]) == 0);
    assert(strcmp(fake.mount_targets[i + 1], paths[i]) == 0);
    assert(fake.mount_flags[i + 1] == (MS_BIND | MS_REC));
  }

  setup_reaches_seccomp();
  fake.mount_ret = -1;
  fake.mount_err = ENOENT;
  fake.mount_fail_at = 2;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_MOUNT);
  assert(fake.mount_calls_count == 2);
  assert(fake.mount_setattr_calls == 0);
  assert(fake.create_calls_count == 0);

  setup_reaches_seccomp();
  fake.mount_setattr_err = ENOSYS;
  assert(caged_setup(&opts, NULL) == CAGED_ERR_MOUNT);
  assert(fake.mount_calls_count == 2);
  assert(fake.mount_setattr_calls == 1);
  assert(fake.create_calls_count == 0);
}

/*
  --forward-port without a namespace of its own would put the listener on the
  host loopback, over whatever already listens there.
*/
void test_setup_forward_without_loopback(void) {
  setup_reaches_seccomp();

  struct caged_forward_port ports[] = {{8080, 0}};
  struct caged_opts opts = {0};
  opts.forward_ports = ports;
  opts.n_forward = 1;
  opts.forward_ctl_fd = 4;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_FORWARD);
  assert(fake.create_calls_count == 0);
}

/*
  --forward-port without the channel descriptor cannot expose anything: the
  caller asked for a proxy and did not provide the way to reach it.
*/
void test_setup_forward_without_channel(void) {
  setup_reaches_seccomp();

  struct caged_forward_port ports[] = {{8080, 0}};
  struct caged_opts opts = {0};
  opts.forward_ports = ports;
  opts.n_forward = 1;
  opts.loopback_only = 1;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_FORWARD);
  /* the failure comes before the ruleset exists */
  assert(fake.create_calls_count == 0);
}

/* A channel that cannot take the listener stops the setup. */
void test_setup_forward_channel_error(void) {
  setup_reaches_seccomp();

  struct caged_forward_port ports[] = {{8080, 0}};
  struct caged_opts opts = {0};
  opts.forward_ports = ports;
  opts.n_forward = 1;
  opts.loopback_only = 1;
  /* A descriptor number the channel send refuses. A descriptor the process
     does not own takes the same path, and valgrind counts it as an error. */
  opts.forward_ctl_fd = 4;
  fake.sendmsg_ret = -1;
  fake.sendmsg_err = EBADF;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_FORWARD_CHANNEL);
  assert(fake.create_calls_count == 0);
}

/* The listener is born inside the namespace and travels over the channel. */
void test_setup_forward_ok(void) {
  setup_reaches_seccomp();

  int ctl[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  unsigned short port = 1;
  struct caged_forward_port ports[] = {{8080, 0}};
  struct caged_opts opts = {0};
  opts.forward_ports = ports;
  opts.n_forward = 1;
  opts.loopback_only = 1;
  opts.forward_ctl_fd = ctl[0];

  assert(caged_setup(&opts, NULL) == CAGED_OK);
  int fd = caged_forward_recv_fd(ctl[1], &port);
  assert(fd >= 0);
  assert(port == 0);

  close(fd);
  close(ctl[0]);
  close(ctl[1]);
}

/* caged_setup cannot turn the caller into a PID 1, so it refuses the option
   instead of running with the host's /proc. */
void test_setup_private_proc_rejected(void) {
  reset_fake();

  struct caged_opts opts = {0};
  opts.private_proc = 1;

  assert(caged_setup(&opts, NULL) == CAGED_ERR_PRIVATE_PROC);
  assert(fake.create_calls_count == 0);
}

/* caged_setup_pid1 is the first stage of a private /proc: the namespaces,
   including the mount namespace the procfs needs, and the pid namespace. */
void test_setup_pid1_requires_private_proc(void) {
  reset_fake();

  struct caged_opts opts = {0};

  assert(caged_setup_pid1(&opts) == CAGED_ERR_PIDNS);
  assert(fake.unshare_calls_count == 0);
}

void test_setup_pid1_userns_error(void) {
  reset_fake();
  fake.unshare_ret = -1;
  fake.unshare_err = EPERM;
  fake.unshare_fail_at = 1;

  struct caged_opts opts = {0};
  opts.private_proc = 1;

  assert(caged_setup_pid1(&opts) == CAGED_ERR_USERNS_UNAVAILABLE);
  assert(fake.unshare_calls_count == 1);
}

void test_setup_pid1_unshare_error(void) {
  reset_fake();
  fake.unshare_ret = -1;
  fake.unshare_err = EPERM;
  fake.unshare_fail_at = 3;

  struct caged_opts opts = {0};
  opts.private_proc = 1;

  assert(caged_setup_pid1(&opts) == CAGED_ERR_PIDNS);
  assert(fake.unshare_flags[2] == CLONE_NEWPID);
  assert(fake.create_calls_count == 0);
}

/* The mount namespace is built even without --private-tmp, and the capability
   drop waits for the PID 1, which needs CAP_SYS_ADMIN to mount the procfs. */
void test_setup_pid1_ok(void) {
  reset_fake();

  struct caged_opts opts = {0};
  opts.private_proc = 1;

  assert(caged_setup_pid1(&opts) == CAGED_OK);
  assert(fake.unshare_calls_count == 3);
  assert(abi_found == 6);
  assert(fake.unshare_flags[0] == CLONE_NEWUSER);
  assert(fake.unshare_flags[1] == CLONE_NEWNS);
  assert(fake.unshare_flags[2] == CLONE_NEWPID);
  assert(fake.create_calls_count == 0);
  assert(fake.capset_calls_count == 0);
}

int main(void) {
  test_setup_mount_ro();
  test_setup_forward_without_loopback();
  test_setup_forward_without_channel();
  test_setup_forward_channel_error();
  test_setup_forward_ok();
  test_setup_private_proc_rejected();
  test_setup_pid1_requires_private_proc();
  test_setup_pid1_userns_error();
  test_setup_pid1_unshare_error();
  test_setup_pid1_ok();
  test_setup_ok();
  test_setup_released_net_general();
  test_setup_net_port_rules();
  test_setup_connect_rule_error();
  test_setup_bind_rule_error();
  test_setup_net_unsupported_abi();
  test_setup_released_scope();
  test_setup_scopes_unsupported_abi();
  test_setup_restrict_flags();
  test_setup_restrict_flags_unsupported_abi();
  test_setup_restrict_flags_abi_7();
  test_setup_no_landlock();
  test_setup_require_abi_met();
  test_setup_require_abi_newer_kernel();
  test_setup_require_abi_too_old();
  test_setup_require_abi_unset();
  test_setup_require_abi_no_landlock();
  test_setup_create_ruleset_error();
  test_setup_allow_ro_error();
  test_setup_allow_rw_error();
  test_setup_restrict_prctl_error();
  test_setup_restrict_syscall_error();
  test_setup_rlimits_default();
  test_setup_max_procs();
  test_setup_rlimit_core_error();
  test_setup_rlimit_nproc_error();
  test_setup_close_fds_error();
  test_close_inherited_fds_no_report();
  test_close_inherited_fds_report_fd_three();
  test_close_inherited_fds_report_fd_higher();
  test_close_inherited_fds_report_fd_error();
  test_setup_report_fd();
  test_setup_report_fd_error();
  test_setup_seccomp_defaults();
  test_setup_seccomp_allow_unix();
  test_setup_seccomp_allow_network();
  test_setup_seccomp_allow_both();
  test_setup_seccomp_allow_sysv_ipc();
  test_setup_seccomp_init_error();
  test_setup_seccomp_families_error();
  test_setup_seccomp_above_af_max_error();
  test_setup_seccomp_inet_raw_error();
  test_setup_seccomp_inet6_raw_error();
  test_setup_seccomp_netlink_error();
  test_setup_seccomp_unix_error();
  test_setup_seccomp_network_error();
  test_setup_seccomp_network_inet6_error();
  test_setup_seccomp_network_netlink_error();
  test_setup_seccomp_clone_ns_error();
  test_setup_seccomp_clone_ns_last_error();
  test_setup_seccomp_sysv_ipc_error();
  test_setup_seccomp_sysv_ipc_last_error();
  test_setup_seccomp_sysv_ipc_resolve_error();
  test_setup_seccomp_syscalls_error();
  test_setup_seccomp_syscalls_last_error();
  test_setup_seccomp_syscalls_resolve_error();
  test_setup_seccomp_load_error();
  test_setup_seccomp_tsync();
  test_setup_seccomp_no_tsync();
  test_setup_seccomp_tsync_error();
  test_setup_seccomp_load_tid();
  test_setup_loopback_only_ok();
  test_setup_no_loopback_by_default();
  test_setup_loopback_userns_unavailable();
  test_setup_loopback_setgroups_error();
  test_setup_loopback_uid_map_error();
  test_setup_loopback_gid_map_error();
  test_setup_loopback_write_error();
  test_setup_loopback_write_short();
  test_setup_loopback_netns_error();
  test_setup_loopback_socket_error();
  test_setup_loopback_get_flags_error();
  test_setup_loopback_set_flags_error();
  test_setup_loopback_capbset_error();
  test_setup_loopback_capbset_unknown_cap();
  test_setup_loopback_ambient_error();
  test_setup_loopback_capset_error();
  test_setup_private_tmp_tmpfs_ok();
  test_setup_private_tmp_bind_ok();
  test_setup_private_tmp_and_loopback();
  test_setup_private_tmp_userns_error();
  test_setup_private_tmp_mountns_error();
  test_setup_private_tmp_private_root_error();
  test_setup_private_tmp_tmpfs_error();
  test_setup_private_tmp_bind_error();
  test_setup_private_tmp_remount_error();
  test_setup_private_tmp_capset_error();
  test_setup_private_shm_tmpfs_ok();
  test_setup_private_tmp_and_shm();
  test_setup_private_shm_mount_error();
  test_strreturn();
  test_strreturn_unknown_error();
  test_warn_none_when_all_supported();
  test_warn_partial();
  test_warn_all_when_none_supported();
  test_warn_disabled_by_switch();

  printf("OK\n");
  return 0;
}
