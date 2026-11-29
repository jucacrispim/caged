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
  The supervisor: the process that owns the PID 1 of a private /proc.

  Only the PID 1 of a pid namespace can mount a procfs, and it needs the
  capabilities the drop removes. The front end therefore builds the namespace,
  forks the PID 1 and stays here, forwarding the signals it receives and
  translating the child's exit status.
*/

#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "caged.h"
#include "caged_internal.h"
#include "cli.h"

/*
  The signals the supervisor forwards. A signal sent to the supervisor alone
  (kill <caged>) never reaches the pid namespace, so this is the only path
  from it to the command.
*/
static const int FORWARDED[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGWINCH};

static volatile sig_atomic_t pending_signal;

void caged_supervisor_handle_signal(int sig) { pending_signal = sig; }

int caged_supervisor_take_signal(void) {
  int sig = (int)pending_signal;

  pending_signal = 0;
  return sig;
}

/*
  Installs the forwarding handlers, without SA_RESTART: the wait loop relies on
  the signal interrupting waitpid() so the forwarding happens before the next
  wait.
*/
int caged_supervisor_install_handlers(void) {
  struct sigaction sa = {0};
  size_t n = sizeof FORWARDED / sizeof FORWARDED[0];

  sa.sa_handler = caged_supervisor_handle_signal;
  sigemptyset(&sa.sa_mask);
  for (size_t k = 0; k < n; k++) {
    if (sigaction(FORWARDED[k], &sa, NULL) < 0) {
      return -1;
    }
  }
  return 0;
}

/*
  Forks the PID 1, forwards it the signals and waits for it. caged_setup_pid1
  must have run first: without the pid namespace the child is not a PID 1 and
  its setup fails.
*/
enum caged_return caged_supervise(const struct caged_opts *opts,
                                  char *const cmd[], int *status) {
  if (status != NULL) {
    *status = CAGED_EXIT_SETUP_FAILED;
  }
  if (!opts->private_proc) {
    return CAGED_ERR_PIDNS;
  }
  if (caged_supervisor_install_handlers() < 0) {
    return CAGED_ERR_SIGNAL;
  }
  pid_t child = fork();
  if (child < 0) {
    return CAGED_ERR_FORK;
  }
  /* GCOV_EXCL_START */
  if (child == 0) {
    /* The death signal keeps the PID 1 from outliving the supervisor. */
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0) {
      _exit(CAGED_EXIT_SETUP_FAILED);
    }
    int code = 0;
    enum caged_return r = caged_run_as_pid1(opts, cmd, &code);
    if (r != CAGED_OK) {
      report_line(opts->report_fd, caged_strreturn(r));
      _exit(CAGED_EXIT_SETUP_FAILED);
    }
    _exit(code);
  }
  /* GCOV_EXCL_STOP */
  int raw = 0;
  for (;;) {
    int sig = caged_supervisor_take_signal();

    if (sig != 0) {
      (void)kill(child, sig);
    }
    pid_t r = waitpid(child, &raw, 0);
    if (r == child) {
      break;
    }
    /*
      A blocking waitpid() returns the child or -1: EINTR means another of our
      signals arrived during the wait, and anything else is a real failure.
    */
    if (errno != EINTR) {
      return CAGED_ERR_WAIT;
    }
  }
  if (status != NULL) {
    *status = caged_status_from_wait(raw);
  }
  return CAGED_OK;
}
