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
  The private /proc and the init of its pid namespace.

  Only the PID 1 of a pid namespace can mount a procfs, and the kernel drops
  the default signal actions on that process. The command therefore cannot be
  the PID 1 (it would ignore SIGTERM), so the PID 1 forks it and forwards the
  signals.
*/

#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "caged_internal.h"

/* Mounts a fresh, read-only procfs over /proc. */
int caged_mount_private_proc(void) {
  return mount("proc", CAGED_PRIVATE_PROC, "proc",
               MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY, NULL);
}

/* The signals the shim forwards to the command. Without a controlling
   terminal the kernel does not deliver SIGWINCH to the command, and the PID 1
   is the one that receives it. */
static const int FORWARDED[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGWINCH};

static volatile sig_atomic_t pending_signal;

void caged_pid1_handle_signal(int sig) { pending_signal = sig; }

int caged_pid1_take_signal(void) {
  int sig = (int)pending_signal;

  pending_signal = 0;
  return sig;
}

int caged_pid1_install_handlers(void) {
  struct sigaction sa = {0};
  size_t n = sizeof FORWARDED / sizeof FORWARDED[0];

  sa.sa_handler = caged_pid1_handle_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  for (size_t k = 0; k < n; k++) {
    if (sigaction(FORWARDED[k], &sa, NULL) < 0) {
      return -1;
    }
  }
  return 0;
}

/*
  Translates a wait status into the code the caller exits with. A PID 1 cannot
  re-raise the signal against itself, so death by signal N becomes 128 + N.
*/
int caged_status_from_wait(int status) {
  if (WIFSIGNALED(status)) {
    return 128 + WTERMSIG(status);
  }
  if (WIFEXITED(status)) {
    return WEXITSTATUS(status);
  }
  return CAGED_EXIT_SETUP_FAILED;
}

/*
  The setup as the PID 1: the procfs mount needs the capabilities the drop
  removes, so the two happen here, in that order, and the rest is the second
  stage caged_setup runs too.
*/
enum caged_return caged_pid1_setup(const struct caged_opts *opts, char ***env) {
  if (env != NULL) {
    *env = NULL;
  }
  if (getpid() != 1) {
    return CAGED_ERR_NOT_PID1;
  }
  if (caged_mount_private_proc() < 0) {
    return CAGED_ERR_PROC;
  }
  if (caged_drop_capabilities() < 0) {
    return CAGED_ERR_CAPABILITIES;
  }
  return caged_finish(opts, env);
}

/*
  Waits for the command, forwarding whatever signal arrived, and returns when
  it is reaped. The tick keeps a signal from waiting for the waitpid that
  already returned.
*/
enum caged_return caged_shim_loop(pid_t child, int *status) {
  const struct timespec tick = {.tv_sec = 0, .tv_nsec = 10 * 1000 * 1000};

  for (;;) {
    int sig = caged_pid1_take_signal();

    if (sig != 0) {
      (void)kill(child, sig);
    }
    pid_t r = waitpid(child, status, WNOHANG);
    if (r == child) {
      return CAGED_OK;
    }
    if (r < 0 && errno != EINTR) {
      return CAGED_ERR_WAIT;
    }
    nanosleep(&tick, NULL);
  }
}

/* GCOV_EXCL_START */
/* Runs in the command's process, which never returns on success. */
static void exec_failed(int report_fd) {
  char line[512];

  snprintf(line, sizeof line, "caged: error execvpe: %s", strerror(errno));
  fprintf(stderr, "%s\n", line);
  if (report_fd >= 3) {
    dprintf(report_fd, "%s\n", line);
  }
  _exit(CAGED_EXIT_SETUP_FAILED);
}
/* GCOV_EXCL_STOP */

/*
  Runs the sandbox as the PID 1 of the private pid namespace: the setup, the
  fork of the command and the shim loop. On CAGED_OK, *status is the code the
  caller terminates with.
*/
enum caged_return caged_run_as_pid1(const struct caged_opts *opts,
                                    char *const cmd[], int *status) {
  char **env = NULL;
  enum caged_return r = caged_pid1_setup(opts, &env);

  if (r != CAGED_OK) {
    return r;
  }
  /* Installed before the fork so a signal in the fork-exec window is kept, and
     the exec resets the command's handlers to the default ones. */
  if (caged_pid1_install_handlers() < 0) {
    free(env);
    return CAGED_ERR_SIGNAL;
  }
  pid_t child = fork();
  if (child < 0) {
    free(env);
    return CAGED_ERR_FORK;
  }
  /* GCOV_EXCL_START */
  /* The command's own process never comes back from the exec. */
  if (child == 0) {
    execvpe(cmd[0], cmd, env);
    exec_failed(opts->report_fd);
  }
  /* GCOV_EXCL_STOP */
  /* The shim does not exec, so the array dies here. The entries point into
     environ and into the caller's argv, and only the array is ours. */
  free(env);
  r = caged_shim_loop(child, status);
  if (r != CAGED_OK) {
    return r;
  }
  *status = caged_status_from_wait(*status);
  return CAGED_OK;
}
