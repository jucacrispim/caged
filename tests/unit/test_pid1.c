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
  The private /proc and the init of its pid namespace. Every kernel call is
  faked: fork() would run the child path into execve, and mounting for real
  would change the test machine.
*/

#define _GNU_SOURCE

#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <unistd.h>

#include "fake_syscalls.h"
#include "../../caged_internal.h"

/* Drops a signal a previous test may have left pending. */
static void clear_signal(void) { (void)caged_pid1_take_signal(); }

/* The options a private /proc run needs, with everything else off. */
static struct caged_opts proc_opts(void) {
  struct caged_opts opts = {0};

  opts.private_proc = 1;
  return opts;
}

/* --- the mount ---------------------------------------------------------- */

void test_mount_private_proc_ok(void) {
  reset_fake();

  assert(caged_mount_private_proc() == 0);
  assert(fake.mount_calls_count == 1);
  assert(strcmp(fake.mount_sources[0], "proc") == 0);
  assert(strcmp(fake.mount_targets[0], CAGED_PRIVATE_PROC) == 0);
  assert(strcmp(fake.mount_fstypes[0], "proc") == 0);
  assert((fake.mount_flags[0] & MS_RDONLY) != 0);
  assert((fake.mount_flags[0] & MS_NOSUID) != 0);
  assert((fake.mount_flags[0] & MS_NODEV) != 0);
  assert((fake.mount_flags[0] & MS_NOEXEC) != 0);
}

void test_mount_private_proc_error(void) {
  reset_fake();
  fake.mount_ret = -1;
  fake.mount_err = EPERM;
  fake.mount_fail_at = 1;

  assert(caged_mount_private_proc() < 0);
}

/* --- the setup as PID 1 ------------------------------------------------- */

void test_pid1_setup_not_pid1(void) {
  reset_fake();
  fake.getpid_ret = 4242;

  struct caged_opts opts = proc_opts();
  assert(caged_pid1_setup(&opts, NULL) == CAGED_ERR_NOT_PID1);
  assert(fake.mount_calls_count == 0);
}

void test_pid1_setup_mount_error(void) {
  reset_fake();
  fake.getpid_ret = 1;
  fake.mount_ret = -1;
  fake.mount_err = EPERM;
  fake.mount_fail_at = 1;

  struct caged_opts opts = proc_opts();
  assert(caged_pid1_setup(&opts, NULL) == CAGED_ERR_PROC);
  assert(fake.capset_calls_count == 0);
}

void test_pid1_setup_cap_drop_error(void) {
  reset_fake();
  fake.getpid_ret = 1;
  fake.capset_ret = -1;
  fake.capset_err = EPERM;

  struct caged_opts opts = proc_opts();
  assert(caged_pid1_setup(&opts, NULL) == CAGED_ERR_CAPABILITIES);
  assert(fake.create_calls_count == 0);
}

/* The mount and the drop happen before Landlock, and the rule for /proc is
   the grant the mount needs. */
void test_pid1_setup_ok(void) {
  reset_fake();
  fake.getpid_ret = 1;
  fake.isdir_ret = 1;

  struct caged_opts opts = proc_opts();
  char **env = NULL;

  assert(caged_pid1_setup(&opts, &env) == CAGED_OK);
  assert(env != NULL);
  assert(fake.mount_calls_count == 1);
  assert(fake.capset_calls_count == 1);
  assert(fake.create_calls_count == 1);
  assert(fake.restrict_calls_count == 1);
  assert(fake.open_calls_count == 1);
  assert(strcmp(fake.last_open.path, CAGED_PRIVATE_PROC) == 0);
  assert(fake.last_allowed_access == CAGED_PERMS_READ);

  free(env);
}

void test_pid1_setup_proc_rule_error(void) {
  reset_fake();
  fake.getpid_ret = 1;
  fake.add_rule_ret = -1;
  fake.add_rule_err = EINVAL;

  struct caged_opts opts = proc_opts();
  assert(caged_pid1_setup(&opts, NULL) == CAGED_ERR_READ_ACCESS);
}

void test_pid1_setup_finish_error(void) {
  reset_fake();
  fake.getpid_ret = 1;
  fake.abi = 0;

  struct caged_opts opts = proc_opts();
  assert(caged_pid1_setup(&opts, NULL) == CAGED_ERR_NO_LANDLOCK);
}

/* --- the status of the command ----------------------------------------- */

void test_status_from_wait(void) {
  assert(caged_status_from_wait(0) == 0);
  assert(caged_status_from_wait(7 << 8) == 7);
  assert(caged_status_from_wait(SIGTERM) == 128 + SIGTERM);
}

/* A stopped or traced status is neither an exit nor a signal. */
void test_status_from_wait_unknown(void) {
  assert(caged_status_from_wait(0x7f) == CAGED_EXIT_SETUP_FAILED);
}

/* --- the signal forwarding --------------------------------------------- */

void test_signal_roundtrip(void) {
  clear_signal();

  assert(caged_pid1_take_signal() == 0);
  caged_pid1_handle_signal(SIGTERM);
  assert(caged_pid1_take_signal() == SIGTERM);
  assert(caged_pid1_take_signal() == 0);
}

void test_install_handlers_ok(void) {
  reset_fake();

  assert(caged_pid1_install_handlers() == 0);
  assert(fake.sigaction_calls_count == 5);
}

void test_install_handlers_error(void) {
  reset_fake();
  fake.sigaction_fail_at = 3;
  fake.sigaction_err = EINVAL;

  assert(caged_pid1_install_handlers() < 0);
  assert(fake.sigaction_calls_count == 3);
}

/* A pending signal is forwarded to the command before the next wait. */
void test_shim_loop_forwards_signal(void) {
  reset_fake();
  clear_signal();
  fake.waitpid_pending_calls = 1;
  fake.waitpid_ret = 4242;
  int status = 0;

  caged_pid1_handle_signal(SIGTERM);
  assert(caged_shim_loop(4242, &status) == CAGED_OK);
  assert(fake.kill_calls_count == 1);
  assert(fake.last_kill_pid == 4242);
  assert(fake.last_kill_sig == SIGTERM);
  assert(fake.waitpid_calls_count == 2);
  assert(fake.nanosleep_calls_count == 1);
}

/* A wait interrupted by a signal is retried, not treated as an error. */
void test_shim_loop_eintr(void) {
  reset_fake();
  clear_signal();
  fake.waitpid_eintr_calls = 1;
  fake.waitpid_ret = 4242;
  int status = 0;

  assert(caged_shim_loop(4242, &status) == CAGED_OK);
  assert(fake.waitpid_calls_count == 2);
  assert(fake.kill_calls_count == 0);
}

void test_shim_loop_wait_error(void) {
  reset_fake();
  clear_signal();
  fake.waitpid_ret = -1;
  fake.waitpid_err = ECHILD;
  int status = 0;

  assert(caged_shim_loop(4242, &status) == CAGED_ERR_WAIT);
  assert(fake.nanosleep_calls_count == 0);
}

/* --- the whole PID 1 run ------------------------------------------------ */

void test_run_as_pid1_not_pid1(void) {
  reset_fake();
  fake.getpid_ret = 4242;

  struct caged_opts opts = proc_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_run_as_pid1(&opts, cmd, &status) == CAGED_ERR_NOT_PID1);
  assert(fake.fork_calls_count == 0);
}

void test_run_as_pid1_setup_error(void) {
  reset_fake();
  fake.getpid_ret = 1;
  fake.mount_ret = -1;
  fake.mount_err = EPERM;
  fake.mount_fail_at = 1;

  struct caged_opts opts = proc_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_run_as_pid1(&opts, cmd, &status) == CAGED_ERR_PROC);
  assert(fake.sigaction_calls_count == 0);
}

void test_run_as_pid1_signal_error(void) {
  reset_fake();
  fake.getpid_ret = 1;
  fake.sigaction_fail_at = 2;
  fake.sigaction_err = EINVAL;

  struct caged_opts opts = proc_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_run_as_pid1(&opts, cmd, &status) == CAGED_ERR_SIGNAL);
  assert(fake.fork_calls_count == 0);
}

void test_run_as_pid1_fork_error(void) {
  reset_fake();
  fake.getpid_ret = 1;
  fake.fork_ret = -1;
  fake.fork_err = EAGAIN;

  struct caged_opts opts = proc_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_run_as_pid1(&opts, cmd, &status) == CAGED_ERR_FORK);
  assert(fake.waitpid_calls_count == 0);
}

void test_run_as_pid1_shim_error(void) {
  reset_fake();
  fake.getpid_ret = 1;
  fake.fork_ret = 4242;
  fake.waitpid_ret = -1;
  fake.waitpid_err = ECHILD;

  struct caged_opts opts = proc_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_run_as_pid1(&opts, cmd, &status) == CAGED_ERR_WAIT);
}

/* The command dies by signal, and the shim reports it as 128 + N. */
void test_run_as_pid1_ok(void) {
  reset_fake();
  clear_signal();
  fake.getpid_ret = 1;
  fake.fork_ret = 4242;
  fake.waitpid_ret = 4242;
  fake.waitpid_status = SIGTERM;

  struct caged_opts opts = proc_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_run_as_pid1(&opts, cmd, &status) == CAGED_OK);
  assert(status == 128 + SIGTERM);
  assert(fake.fork_calls_count == 1);
  assert(fake.sigaction_calls_count == 5);
  assert(fake.mount_calls_count == 1);
}

int main(void) {
  test_mount_private_proc_ok();
  test_mount_private_proc_error();
  test_pid1_setup_not_pid1();
  test_pid1_setup_mount_error();
  test_pid1_setup_cap_drop_error();
  test_pid1_setup_ok();
  test_pid1_setup_proc_rule_error();
  test_pid1_setup_finish_error();
  test_status_from_wait();
  test_status_from_wait_unknown();
  test_signal_roundtrip();
  test_install_handlers_ok();
  test_install_handlers_error();
  test_shim_loop_forwards_signal();
  test_shim_loop_eintr();
  test_shim_loop_wait_error();
  test_run_as_pid1_not_pid1();
  test_run_as_pid1_setup_error();
  test_run_as_pid1_signal_error();
  test_run_as_pid1_fork_error();
  test_run_as_pid1_shim_error();
  test_run_as_pid1_ok();

  printf("OK\n");
  return 0;
}
