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
  The supervisor of a private /proc: the process that forks the PID 1,
  forwards it the signals and translates its exit status. fork(), waitpid(),
  kill() and sigaction() are faked, so the process tree never leaves the test
  binary: a real fork would run the child into execve.
*/

#define _GNU_SOURCE

#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>

#include "fake_syscalls.h"
#include "../../caged_internal.h"
#include "../../cli_internal.h"

/* Drops a signal a previous test may have left pending. */
static void clear_signal(void) { (void)caged_supervisor_take_signal(); }

/* The options a supervisor run needs, with nothing else on. */
static struct caged_opts super_opts(void) {
  struct caged_opts opts = {0};

  opts.private_proc = 1;
  return opts;
}

/* --- the forwarding handlers ------------------------------------------- */

void test_install_handlers_ok(void) {
  reset_fake();

  assert(caged_supervisor_install_handlers() == 0);
  assert(fake.sigaction_calls_count == 5);
}

void test_install_handlers_error(void) {
  reset_fake();
  fake.sigaction_fail_at = 2;
  fake.sigaction_err = EINVAL;

  assert(caged_supervisor_install_handlers() < 0);
  assert(fake.sigaction_calls_count == 2);
}

void test_signal_roundtrip(void) {
  clear_signal();

  assert(caged_supervisor_take_signal() == 0);
  caged_supervisor_handle_signal(SIGINT);
  assert(caged_supervisor_take_signal() == SIGINT);
  assert(caged_supervisor_take_signal() == 0);
}

/* --- the run ----------------------------------------------------------- */

void test_supervise_requires_private_proc(void) {
  reset_fake();

  struct caged_opts opts = {0};
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_supervise(&opts, cmd, &status) == CAGED_ERR_PIDNS);
  assert(status == CAGED_EXIT_SETUP_FAILED);
  assert(fake.sigaction_calls_count == 0);
  assert(fake.fork_calls_count == 0);
}

void test_supervise_signal_error(void) {
  reset_fake();
  fake.sigaction_fail_at = 1;
  fake.sigaction_err = EINVAL;

  struct caged_opts opts = super_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_supervise(&opts, cmd, &status) == CAGED_ERR_SIGNAL);
  assert(status == CAGED_EXIT_SETUP_FAILED);
  assert(fake.fork_calls_count == 0);
}

void test_supervise_fork_error(void) {
  reset_fake();
  fake.fork_ret = -1;
  fake.fork_err = EAGAIN;

  struct caged_opts opts = super_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_supervise(&opts, cmd, &status) == CAGED_ERR_FORK);
  assert(status == CAGED_EXIT_SETUP_FAILED);
  assert(fake.waitpid_calls_count == 0);
}

/* A signal that interrupts the wait is forwarded to the PID 1, and the wait
   is retried instead of reported as an error. */
void test_supervise_forwards_and_reaps(void) {
  reset_fake();
  clear_signal();
  fake.fork_ret = 4242;
  fake.waitpid_eintr_calls = 1;
  fake.waitpid_ret = 4242;
  fake.waitpid_status = 7 << 8;

  struct caged_opts opts = super_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  caged_supervisor_handle_signal(SIGTERM);
  assert(caged_supervise(&opts, cmd, &status) == CAGED_OK);
  assert(fake.kill_calls_count == 1);
  assert(fake.last_kill_pid == 4242);
  assert(fake.last_kill_sig == SIGTERM);
  assert(fake.waitpid_calls_count == 2);
  assert(status == 7);
}

/* The PID 1 dying by a signal becomes 128 + N: the supervisor cannot re-raise
   it against itself. */
void test_supervise_status_from_signal(void) {
  reset_fake();
  clear_signal();
  fake.fork_ret = 4242;
  fake.waitpid_ret = 4242;
  fake.waitpid_status = SIGTERM;

  struct caged_opts opts = super_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_supervise(&opts, cmd, &status) == CAGED_OK);
  assert(status == 128 + SIGTERM);
  assert(fake.kill_calls_count == 0);
}

void test_supervise_wait_error(void) {
  reset_fake();
  clear_signal();
  fake.fork_ret = 4242;
  fake.waitpid_ret = -1;
  fake.waitpid_err = ECHILD;

  struct caged_opts opts = super_opts();
  char *cmd[] = {(char *)"sh", NULL};
  int status = 0;

  assert(caged_supervise(&opts, cmd, &status) == CAGED_ERR_WAIT);
  assert(status == CAGED_EXIT_SETUP_FAILED);
  assert(fake.waitpid_calls_count == 1);
}

/* A caller that does not want the status gets the same run. */
void test_supervise_null_status(void) {
  reset_fake();
  clear_signal();
  fake.fork_ret = 4242;
  fake.waitpid_ret = 4242;
  fake.waitpid_status = 0;

  struct caged_opts opts = super_opts();
  char *cmd[] = {(char *)"sh", NULL};

  assert(caged_supervise(&opts, cmd, NULL) == CAGED_OK);
  assert(fake.kill_calls_count == 0);
}

int main(void) {
  test_install_handlers_ok();
  test_install_handlers_error();
  test_signal_roundtrip();
  test_supervise_requires_private_proc();
  test_supervise_signal_error();
  test_supervise_fork_error();
  test_supervise_forwards_and_reaps();
  test_supervise_status_from_signal();
  test_supervise_wait_error();
  test_supervise_null_status();

  printf("OK\n");
  return 0;
}
