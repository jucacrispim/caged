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
#include <string.h>
#include <unistd.h>

#include "fake_syscalls.h"
#include "../../cli_internal.h"

/* Redirects stdout, runs print_help() and copies the captured text. */
static void capture_help(char *buf, size_t size) {
  int pipefd[2];
  assert(pipe(pipefd) == 0);

  fflush(stdout);
  int saved = dup(STDOUT_FILENO);
  assert(saved >= 0);
  assert(dup2(pipefd[1], STDOUT_FILENO) >= 0);
  close(pipefd[1]);

  print_help(stdout);

  fflush(stdout);
  assert(dup2(saved, STDOUT_FILENO) >= 0);
  close(saved);

  ssize_t n = read(pipefd[0], buf, size - 1);
  if (n < 0) {
    n = 0;
  }
  buf[n] = '\0';
  close(pipefd[0]);
}

/* the help lists the usage line and every option group */
void test_print_help(void) {
  char buf[4096];
  capture_help(buf, sizeof buf);

  assert(strstr(buf, "usage: caged") != NULL);
  assert(strstr(buf, "--ro PATH") != NULL);
  assert(strstr(buf, "--rw PATH") != NULL);
  assert(strstr(buf, "--allow-connect-port") != NULL);
  assert(strstr(buf, "--allow-bind-port") != NULL);
  assert(strstr(buf, "--allow-connect-tcp") != NULL);
  assert(strstr(buf, "--allow-bind-tcp") != NULL);
  assert(strstr(buf, "--allow-scoped-signal") != NULL);
  assert(strstr(buf, "--allow-scoped-abstract-unix") != NULL);
  assert(strstr(buf, "--log-same-exec-off") != NULL);
  assert(strstr(buf, "--log-new-exec-on") != NULL);
  assert(strstr(buf, "--log-subdomains-off") != NULL);
  assert(strstr(buf, "--tsync") != NULL);
  assert(strstr(buf, "--allow-unix-sockets") != NULL);
  assert(strstr(buf, "--allow-network-sockets") != NULL);
  assert(strstr(buf, "--allow-sysv-ipc") != NULL);
  assert(strstr(buf, "--loopback-only") != NULL);
  assert(strstr(buf, "--private-tmp [PATH]") != NULL);
  assert(strstr(buf, "--private-shm") != NULL);
  assert(strstr(buf, "--private-proc") != NULL);
  assert(strstr(buf, "--max-procs N") != NULL);
  assert(strstr(buf, "--require-abi N") != NULL);
  assert(strstr(buf, "--keep-env") != NULL);
  assert(strstr(buf, "--env NAME=VALUE") != NULL);
  assert(strstr(buf, "--help") != NULL);
  assert(strstr(buf, "CAGED_DISABLE_WARNINGS") != NULL);
}

/* --help sets the help flag and stops parsing successfully */
void test_parse_help_long(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--help", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) == 0);
  assert(opts.help == 1);

  caged_opts_free(&opts);
}

/* -h is an alias for --help */
void test_parse_help_short(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "-h", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) == 0);
  assert(opts.help == 1);

  caged_opts_free(&opts);
}

/* Redirects stderr, runs parse_cmd_line with no arguments and copies the
   captured text. */
static void capture_no_args(char *buf, size_t size) {
  int pipefd[2];
  assert(pipe(pipefd) == 0);

  fflush(stderr);
  int saved = dup(STDERR_FILENO);
  assert(saved >= 0);
  assert(dup2(pipefd[1], STDERR_FILENO) >= 0);
  close(pipefd[1]);

  struct caged_opts opts = {0};
  assert(parse_cmd_line(1, (char *[]){"caged", NULL}, &opts, NULL) < 0);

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

/* running with no arguments prints the usage on stderr and fails */
void test_no_args_prints_help(void) {
  char buf[4096];
  capture_no_args(buf, sizeof buf);
  assert(strstr(buf, "usage: caged") != NULL);
}

/*
  Redirects stderr, runs report_setup_failure() and copies what it wrote. When
  fd is >= 3 the lines go to that descriptor too, which is how --report-fd is
  checked.
*/
static void capture_failure(int fd, long require_abi, enum caged_return r,
                            char *buf, size_t size) {
  int pipefd[2];
  assert(pipe(pipefd) == 0);

  fflush(stderr);
  int saved = dup(STDERR_FILENO);
  assert(saved >= 0);
  assert(dup2(pipefd[1], STDERR_FILENO) >= 0);
  close(pipefd[1]);

  report_setup_failure(fd, require_abi, r);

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

/* The message of the return code is the last line. */
void test_report_setup_failure_plain(void) {
  char buf[1024];
  seccomp_detail = 0;
  seccomp_failed_family = -1;
  seccomp_failed_syscall = NULL;
  abi_found = -1;

  capture_failure(0, 0, CAGED_ERR_RLIMIT, buf, sizeof buf);
  assert(strstr(buf, "error setting resource limits") != NULL);
  assert(strstr(buf, "socket family") == NULL);
  assert(strstr(buf, "syscall") == NULL);
}

/* Every detail the setup recorded gets its own line before the last one. */
void test_report_setup_failure_details(void) {
  char buf[2048];
  seccomp_detail = -EACCES;
  seccomp_failed_family = 17;
  seccomp_failed_syscall = "ptrace";
  abi_found = 6;

  capture_failure(0, 9, CAGED_ERR_ABI_TOO_OLD, buf, sizeof buf);
  assert(strstr(buf, "socket family 17") != NULL);
  assert(strstr(buf, "syscall ptrace") != NULL);
  assert(strstr(buf, "Landlock ABI 6, 9 required") != NULL);
  assert(strstr(buf, "Landlock ABI too old") != NULL);
  assert(strstr(buf, "Permission denied") != NULL);
}

/* A report descriptor gets the same lines stderr does. */
void test_report_setup_failure_writes_to_fd(void) {
  int out[2];
  char buf[256];
  char captured[256];

  assert(pipe(out) == 0);
  seccomp_detail = 0;
  seccomp_failed_family = -1;
  seccomp_failed_syscall = NULL;
  abi_found = -1;

  capture_failure(out[1], 0, CAGED_ERR_RLIMIT, captured, sizeof captured);
  close(out[1]);

  ssize_t n = read(out[0], buf, sizeof buf - 1);
  if (n < 0) {
    n = 0;
  }
  buf[n] = '\0';
  close(out[0]);

  assert(strstr(buf, "error setting resource limits") != NULL);
}

int main(void) {
  test_print_help();
  test_parse_help_long();
  test_parse_help_short();
  test_no_args_prints_help();
  test_report_setup_failure_plain();
  test_report_setup_failure_details();
  test_report_setup_failure_writes_to_fd();

  printf("OK\n");
  return 0;
}
