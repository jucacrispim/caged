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
  Command-line front end. It parses argv, asks caged_setup to build the
  sandbox and then replaces the process image with the command. The sandbox
  itself lives in caged.c; see caged.h for the interface.
*/

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "caged.h"
#include "caged_internal.h"
#include "cli.h"

/*
  Exit status 125 means "caged itself failed": the sandbox could not be built
  or the command could not be executed. 2 is the usage error returned by main
  itself.

  The command shares the status space, so no status can be reserved. A wrapper
  that needs certainty passes --report-fd, where report_line() writes every
  diagnostic of ours and nothing when the setup succeeded.
*/
#define EXIT_SETUP_FAILED 125

/* GCOV_EXCL_START */
static void die(int fd, const char *msg) {
  char line[512];
  snprintf(line, sizeof line, "%s: %s", msg, strerror(errno));
  report_line(fd, line);
  exit(EXIT_SETUP_FAILED);
}

/*
  Forks the --forward-port proxy and records the channel descriptor in opts.

  The fork has to happen before caged_setup: the listeners are born inside the
  network namespace that caged_setup creates, and only a process that stayed in
  the host network namespace can connect to the host afterwards.

  The proxy is a child of this process until the exec below, so
  PR_SET_PDEATHSIG covers every failure path and the death of the command, so
  no explicit kill is needed anywhere.
*/
static void start_proxy(struct caged_opts *opts) {
  int ctl[2];

  if (opts->n_forward == 0) {
    return;
  }
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, ctl) < 0) {
    die(0, "error creating the forward channel");
  }
  pid_t proxy = fork();
  if (proxy < 0) {
    die(0, "error forking the forward proxy");
  }
  if (proxy > 0) {
    close(ctl[1]);
    opts->forward_ctl_fd = ctl[0];
    return;
  }
  /*
    The proxy. Nothing here allocates or writes to a stream: it is a fresh
    fork and it never execs, so it keeps whatever the front end left behind
    until it closes it by hand.
  */
  close(ctl[0]);
  if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0) {
    _exit(EXIT_SETUP_FAILED);
  }
  if (dup2(ctl[1], CAGED_FORWARD_CTL_FD) < 0) {
    _exit(EXIT_SETUP_FAILED);
  }
  /*
    Everything above the channel goes: the parent's end of the pair, the
    report descriptor and whatever the launcher had open. A proxy holding the
    caller's stdout keeps the caller from ever reading EOF.
  */
  close_range(CAGED_FORWARD_CTL_FD + 1, ~0U, 0);
  int null = open("/dev/null", O_RDWR);
  if (null >= 0) {
    dup2(null, 0);
    dup2(null, 1);
    dup2(null, 2);
    if (null > 2) {
      close(null);
    }
  }
  signal(SIGPIPE, SIG_IGN);
  caged_apply_rlimits(0);
  /*
    The proxy creates AF_INET sockets and nothing else
  */
  if (caged_apply_seccomp(0, 1, 0, 0) != CAGED_OK) {
    _exit(EXIT_SETUP_FAILED);
  }
  _exit(caged_forward_child(CAGED_FORWARD_CTL_FD, opts->forward_ports,
                            opts->n_forward) == 0
            ? 0
            : EXIT_SETUP_FAILED);
}

int main(int argc, char *argv[]) {
  struct caged_opts opts = {0};
  char **cmd = NULL;

  if (parse_cmd_line(argc, argv, &opts, &cmd) < 0) {
    caged_opts_free(&opts);
    return 2;
  }

  if (opts.help) {
    print_help(stdout);
    caged_opts_free(&opts);
    return 0;
  }

  start_proxy(&opts);

  char **envp = NULL;
  enum caged_return r = caged_setup(&opts, &envp);
  if (r != CAGED_OK) {
    char line[512];
    if (seccomp_detail < -1) {
      errno = -seccomp_detail;
    }
    if (seccomp_failed_family >= 0) {
      snprintf(line, sizeof line, "caged: socket family %d",
               seccomp_failed_family);
      report_line(opts.report_fd, line);
    }
    if (seccomp_failed_syscall != NULL) {
      snprintf(line, sizeof line, "caged: syscall %s", seccomp_failed_syscall);
      report_line(opts.report_fd, line);
    }
    if (r == CAGED_ERR_ABI_TOO_OLD) {
      snprintf(line, sizeof line, "caged: Landlock ABI %ld, %ld required",
               abi_found, opts.require_abi);
      report_line(opts.report_fd, line);
    }
    die(opts.report_fd, caged_strreturn(r));
  }

  /* The library does not print: the warnings about what the kernel ABI
     cannot support are the front end's job, on the successful path only.
     caged_setup already replaced environ, so it recorded the
     CAGED_DISABLE_WARNINGS switch before doing that. */
  warn_unsupported_features(abi_found);

  caged_opts_free(&opts);
  /* execvpe searches for the binary with the *caller's* PATH, not with envp,
     so a cleared environment does not stop "caged -- sh" from finding sh. */
  if (execvpe(cmd[0], cmd, envp) < 0) {
    die(opts.report_fd, "error execvpe");
  }
  return EXIT_SETUP_FAILED;
}
/* GCOV_EXCL_STOP */
