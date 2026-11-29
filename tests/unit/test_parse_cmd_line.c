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
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "fake_syscalls.h"
#include "../../cli_internal.h"

void test_ro_only_one_value(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--ro", "/usr", "--", "cat", NULL};

  assert(parse_cmd_line(5, argv, &opts, &cmd) == 0);
  assert(opts.n_r == 1);
  assert(opts.n_rw == 0);
  assert(strcmp(opts.r_dir[0], "/usr") == 0);
  assert(strcmp(cmd[0], "cat") == 0);

  caged_opts_free(&opts);
}

void test_rw_only_one_value(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--rw", "/tmp/x", "--", "sh", NULL};

  assert(parse_cmd_line(5, argv, &opts, &cmd) == 0);
  assert(opts.n_r == 0);
  assert(opts.n_rw == 1);
  assert(strcmp(opts.rw_dir[0], "/tmp/x") == 0);
  assert(strcmp(cmd[0], "sh") == 0);

  caged_opts_free(&opts);
}

void test_rw_ro_multiple_values(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--ro", "/a", "--rw", "/b",  "--ro",
                  "/c",    "--rw", "/d", "--",   "cmd", NULL};

  assert(parse_cmd_line(15, argv, &opts, &cmd) == 0);
  assert(opts.n_r == 2);
  assert(opts.n_rw == 2);
  assert(strcmp(opts.r_dir[0], "/a") == 0);
  assert(strcmp(opts.r_dir[1], "/c") == 0);
  assert(strcmp(opts.rw_dir[0], "/b") == 0);
  assert(strcmp(opts.rw_dir[1], "/d") == 0);
  assert(strcmp(cmd[0], "cmd") == 0);

  caged_opts_free(&opts);
}

void test_only_command_opt(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--", "/usr/bin/ls", "-la", NULL};

  assert(parse_cmd_line(5, argv, &opts, &cmd) == 0);
  assert(opts.n_r == 0);
  assert(strcmp(cmd[0], "/usr/bin/ls") == 0);
  assert(strcmp(cmd[1], "-la") == 0);

  caged_opts_free(&opts);
}

void test_missing_params_error(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", NULL};

  assert(parse_cmd_line(1, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_missing_ro_value_error(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--ro", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_missing_rw_value_error(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--rw", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_bad_param_error(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--bogus", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_sem_missing_command_error(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--ro", "/usr", NULL};

  assert(parse_cmd_line(3, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_separator_missing_command_error(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* many --ro values: no fixed upper limit, order is preserved */
void test_many_ro_values(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  /* 1 (argv[0]) + 2 * 100 (flag and value) + "--" + "true" + NULL */
  char *argv[2 * 100 + 4];
  int i = 1;
  argv[0] = "caged";
  for (int k = 0; k < 100; k++) {
    argv[i++] = "--ro";
    argv[i++] = "/x";
  }
  argv[i++] = "--";
  argv[i++] = "true";
  argv[i] = NULL;

  assert(parse_cmd_line(i, argv, &opts, &cmd) == 0);
  assert(opts.n_r == 100);
  assert(strcmp(opts.r_dir[0], "/x") == 0);
  assert(strcmp(opts.r_dir[99], "/x") == 0);
  assert(strcmp(cmd[0], "true") == 0);

  caged_opts_free(&opts);
}

/* many --rw values: no fixed upper limit, order is preserved */
void test_many_rw_values(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  /* 1 (argv[0]) + 2 * 100 (flag and value) + "--" + "true" + NULL */
  char *argv[2 * 100 + 4];
  int i = 1;
  argv[0] = "caged";
  for (int k = 0; k < 100; k++) {
    argv[i++] = "--rw";
    argv[i++] = "/y";
  }
  argv[i++] = "--";
  argv[i++] = "true";
  argv[i] = NULL;

  assert(parse_cmd_line(i, argv, &opts, &cmd) == 0);
  assert(opts.n_rw == 100);
  assert(strcmp(opts.rw_dir[0], "/y") == 0);
  assert(strcmp(opts.rw_dir[99], "/y") == 0);
  assert(strcmp(cmd[0], "true") == 0);

  caged_opts_free(&opts);
}

/* allocation failure while growing the --ro list -> error */
void test_ro_out_of_memory(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--ro", "/usr", "--", "cat", NULL};

  reset_fake();
  fake.fail_realloc = 1;
  fake.realloc_err = ENOMEM;

  errno = 0;
  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.n_r == 0);
  assert(errno == ENOMEM);

  caged_opts_free(&opts);
}

/* allocation failure while growing the --rw list -> error */
void test_rw_out_of_memory(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--rw", "/tmp/x", "--", "sh", NULL};

  reset_fake();
  fake.fail_realloc = 1;
  fake.realloc_err = ENOMEM;

  errno = 0;
  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.n_rw == 0);
  assert(errno == ENOMEM);

  caged_opts_free(&opts);
}

/* --allow-scoped-signal releases the signal scope */
void test_allow_scoped_signal(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-scoped-signal", "--", "true", NULL};

  reset_fake();
  assert(parse_cmd_line(4, argv, &opts, NULL) == 0);
  assert(opts.released_scopes == LANDLOCK_SCOPE_SIGNAL);

  caged_opts_free(&opts);
}

/* --allow-scoped-abstract-unix releases the abstract unix scope */
void test_allow_scoped_abstract_unix(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-scoped-abstract-unix", "--", "true", NULL};

  reset_fake();
  assert(parse_cmd_line(4, argv, &opts, NULL) == 0);
  assert(opts.released_scopes == LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET);

  caged_opts_free(&opts);
}

/* both scope flags combine, mixed with the path options */
void test_allow_scoped_combined(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-scoped-abstract-unix", "--ro", "/usr",
                  "--allow-scoped-signal", "--", "true", NULL};

  reset_fake();
  assert(parse_cmd_line(7, argv, &opts, NULL) == 0);
  assert(opts.n_r == 1);
  assert(strcmp(opts.r_dir[0], "/usr") == 0);
  assert(opts.released_scopes ==
         (LANDLOCK_SCOPE_SIGNAL | LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET));

  caged_opts_free(&opts);
}

/* --allow-connect-tcp releases the whole connect access */
void test_allow_connect_tcp(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-connect-tcp", "--", "true", NULL};

  assert(parse_cmd_line(4, argv, &opts, NULL) == 0);
  assert(opts.released_net == LANDLOCK_ACCESS_NET_CONNECT_TCP);

  caged_opts_free(&opts);
}

/* --allow-bind-tcp releases the whole bind access */
void test_allow_bind_tcp(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-bind-tcp", "--", "true", NULL};

  assert(parse_cmd_line(4, argv, &opts, NULL) == 0);
  assert(opts.released_net == LANDLOCK_ACCESS_NET_BIND_TCP);

  caged_opts_free(&opts);
}

/* --allow-connect-port accumulates ports, order preserved */
void test_allow_connect_port(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged",           "--allow-connect-port", "443",
                  "--allow-connect-port", "80", "--", "true", NULL};

  assert(parse_cmd_line(9, argv, &opts, NULL) == 0);
  assert(opts.n_connect == 2);
  assert(opts.connect_ports[0] == 443);
  assert(opts.connect_ports[1] == 80);
  assert(opts.released_net == 0);

  caged_opts_free(&opts);
}

/* --allow-bind-port accepts port 0 (ephemeral range) */
void test_allow_bind_port(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-bind-port", "0", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) == 0);
  assert(opts.n_bind == 1);
  assert(opts.bind_ports[0] == 0);

  caged_opts_free(&opts);
}

/* net flags mix with path options */
void test_allow_net_combined(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged",
                  "--allow-connect-port",
                  "443",
                  "--ro",
                  "/usr",
                  "--allow-bind-port",
                  "80",
                  "--",
                  "true",
                  NULL};

  assert(parse_cmd_line(10, argv, &opts, NULL) == 0);
  assert(opts.n_connect == 1);
  assert(opts.n_bind == 1);
  assert(opts.n_r == 1);
  assert(strcmp(opts.r_dir[0], "/usr") == 0);

  caged_opts_free(&opts);
}

void test_allow_connect_port_missing_value(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-connect-port", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_allow_bind_port_missing_value(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-bind-port", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_allow_connect_port_invalid(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-connect-port", "abc", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_allow_bind_port_invalid(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-bind-port", "70000", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* general flag then port flag for the same direction -> usage error */
void test_allow_connect_conflict(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged",     "--allow-connect-tcp", "--allow-connect-port",
                  "443", "--", "true", NULL};

  assert(parse_cmd_line(7, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* port flag then general flag for the same direction -> usage error */
void test_allow_connect_conflict_reverse(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged",     "--allow-connect-port", "443",
                  "--allow-connect-tcp", "--", "true", NULL};

  assert(parse_cmd_line(7, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* same conflict for bind */
void test_allow_bind_conflict(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged",     "--allow-bind-tcp", "--allow-bind-port",
                  "80", "--", "true", NULL};

  assert(parse_cmd_line(7, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_allow_bind_conflict_reverse(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged",     "--allow-bind-port", "80",
                  "--allow-bind-tcp", "--", "true", NULL};

  assert(parse_cmd_line(7, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* allocation failure while growing the connect ports list -> error */
void test_connect_port_out_of_memory(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-connect-port", "443", "--", "true", NULL};

  reset_fake();
  fake.fail_realloc = 1;
  fake.realloc_err = ENOMEM;

  errno = 0;
  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.n_connect == 0);
  assert(errno == ENOMEM);

  caged_opts_free(&opts);
}

/* allocation failure while growing the bind ports list -> error */
void test_bind_port_out_of_memory(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-bind-port", "80", "--", "true", NULL};

  reset_fake();
  fake.fail_realloc = 1;
  fake.realloc_err = ENOMEM;

  errno = 0;
  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.n_bind == 0);
  assert(errno == ENOMEM);

  caged_opts_free(&opts);
}

/* --allow-unix-sockets releases the AF_UNIX ban */
void test_allow_unix_sockets(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-unix-sockets", "--", "true", NULL};

  assert(parse_cmd_line(4, argv, &opts, NULL) == 0);
  assert(opts.allow_unix_sockets == 1);
  assert(opts.allow_network_sockets == 0);

  caged_opts_free(&opts);
}

/* --allow-network-sockets releases AF_INET, AF_INET6 and AF_NETLINK */
void test_allow_network_sockets(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-network-sockets", "--", "true", NULL};

  assert(parse_cmd_line(4, argv, &opts, NULL) == 0);
  assert(opts.allow_unix_sockets == 0);
  assert(opts.allow_network_sockets == 1);

  caged_opts_free(&opts);
}

/* --require-abi sets the ABI floor */
void test_require_abi(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--require-abi", "9", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) == 0);
  assert(opts.require_abi == 9);

  caged_opts_free(&opts);
}

void test_require_abi_missing_value(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--require-abi", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_require_abi_invalid(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--require-abi", "abc", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.require_abi == 0);

  caged_opts_free(&opts);
}

/* zero is not a floor; omit the option for "no requirement" */
void test_require_abi_zero(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--require-abi", "0", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

void test_require_abi_negative(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--require-abi", "-3", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* --keep-env is a boolean and defaults off (the environment is cleared) */
void test_keep_env(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--keep-env", "--", "true", NULL};

  assert(parse_cmd_line(4, argv, &opts, NULL) == 0);
  assert(opts.keep_env == 1);
  assert(opts.n_env == 0);

  caged_opts_free(&opts);
}

/* --env adds one NAME=VALUE entry */
void test_env_flag(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--env", "FOO=bar", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) == 0);
  assert(opts.keep_env == 0);
  assert(opts.n_env == 1);
  assert(strcmp(opts.env[0], "FOO=bar") == 0);

  caged_opts_free(&opts);
}

/* --env accumulates, order preserved, empty values allowed */
void test_env_flag_repeated(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--env", "A=1", "--env", "B=", "--", "true", NULL};

  assert(parse_cmd_line(7, argv, &opts, NULL) == 0);
  assert(opts.n_env == 2);
  assert(strcmp(opts.env[0], "A=1") == 0);
  assert(strcmp(opts.env[1], "B=") == 0);

  caged_opts_free(&opts);
}

void test_env_missing_value(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--env", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* an entry without '=' has no name to override */
void test_env_missing_equals(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--env", "FOO", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.n_env == 0);

  caged_opts_free(&opts);
}

/* an empty name is not a variable */
void test_env_empty_name(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--env", "=bar", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.n_env == 0);

  caged_opts_free(&opts);
}

/* the --env list grows by doubling: the second push over a full capacity
   takes the *cap * 2 branch */
void test_env_list_grows(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--env", "A=1", "--env", "B=2", "--env", "C=3",
                  "--env", "D=4", "--env", "E=5", "--", "true", NULL};

  assert(parse_cmd_line(13, argv, &opts, NULL) == 0);
  assert(opts.n_env == 5);
  assert(opts.cap_env >= 5);
  assert(strcmp(opts.env[0], "A=1") == 0);
  assert(strcmp(opts.env[4], "E=5") == 0);

  caged_opts_free(&opts);
}

/* allocation failure while growing the --env list -> error */
void test_env_out_of_memory(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--env", "FOO=bar", "--", "true", NULL};

  reset_fake();
  fake.fail_realloc = 1;
  fake.realloc_err = ENOMEM;

  errno = 0;
  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.n_env == 0);
  assert(errno == ENOMEM);

  caged_opts_free(&opts);
}

/* --max-procs sets the process limit */
void test_max_procs(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--max-procs", "64", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) == 0);
  assert(opts.max_procs == 64);

  caged_opts_free(&opts);
}

/* --max-procs without a value is a usage error */
void test_max_procs_missing_value(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--max-procs", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* a non-numeric value is a usage error */
void test_max_procs_invalid(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--max-procs", "abc", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.max_procs == 0);

  caged_opts_free(&opts);
}

/* zero is not a process limit */
void test_max_procs_zero(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--max-procs", "0", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* negative values are not a process limit */
void test_max_procs_negative(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--max-procs", "-1", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* trailing garbage after the digits is a usage error */
void test_max_procs_trailing_garbage(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--max-procs", "12abc", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* a value that overflows a long is a usage error */
void test_max_procs_overflow(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--max-procs", "99999999999999999999", "--", "true",
                  NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* --allow-sysv-ipc releases the SysV IPC ban */
void test_allow_sysv_ipc(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--allow-sysv-ipc", "--", "true", NULL};

  assert(parse_cmd_line(4, argv, &opts, NULL) == 0);
  assert(opts.allow_sysv_ipc == 1);
  assert(opts.allow_unix_sockets == 0);
  assert(opts.allow_network_sockets == 0);

  caged_opts_free(&opts);
}

/* both socket flags combine with the path options, order preserved */
void test_allow_sockets_combined(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged",     "--allow-unix-sockets", "--ro",
                  "/usr",      "--allow-network-sockets", "--allow-connect-port",
                  "443",       "--", "true", NULL};

  assert(parse_cmd_line(9, argv, &opts, NULL) == 0);
  assert(opts.allow_unix_sockets == 1);
  assert(opts.allow_network_sockets == 1);
  assert(opts.n_r == 1);
  assert(strcmp(opts.r_dir[0], "/usr") == 0);
  assert(opts.n_connect == 1);
  assert(opts.connect_ports[0] == 443);

  caged_opts_free(&opts);
}

/* the restrict-self flags are boolean and accumulate */
void test_restrict_flags(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged",
                  "--log-same-exec-off",
                  "--log-new-exec-on",
                  "--log-subdomains-off",
                  "--tsync",
                  "--",
                  "true",
                  NULL};

  assert(parse_cmd_line(8, argv, &opts, NULL) == 0);
  assert(opts.restrict_flags ==
         (LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF |
          LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON |
          LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF |
          LANDLOCK_RESTRICT_SELF_TSYNC));

  caged_opts_free(&opts);
}

/* a restrict flag mixes with path options, order preserved */
void test_restrict_flags_with_ro(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--ro", "/usr", "--tsync", "--", "true", NULL};

  reset_fake();
  assert(parse_cmd_line(6, argv, &opts, NULL) == 0);
  assert(opts.n_r == 1);
  assert(strcmp(opts.r_dir[0], "/usr") == 0);
  assert(opts.restrict_flags == LANDLOCK_RESTRICT_SELF_TSYNC);

  caged_opts_free(&opts);
}

/* --report-fd names the descriptor caged reports its own failures on */
void test_report_fd(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--report-fd", "7", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) == 0);
  assert(opts.report_fd == 7);

  caged_opts_free(&opts);
}

void test_report_fd_missing_value(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--report-fd", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* stdin, stdout and stderr already survive the setup: a report descriptor has
   to be above them */
void test_report_fd_too_small(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--report-fd", "2", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.report_fd == 0);

  caged_opts_free(&opts);
}

void test_report_fd_invalid(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--report-fd", "abc", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);
  assert(opts.report_fd == 0);

  caged_opts_free(&opts);
}

void test_report_fd_overflow(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--report-fd", "99999999999999999999", "--", "true",
                  NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* a number that does not fit in an int is not a descriptor */
void test_report_fd_above_int_max(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--report-fd", "2147483648", "--", "true", NULL};

  assert(parse_cmd_line(5, argv, &opts, NULL) < 0);

  caged_opts_free(&opts);
}

/* the last value wins, like every other repeatable option */
void test_report_fd_last_wins(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--report-fd", "4", "--report-fd", "5", "--", "true",
                  NULL};

  assert(parse_cmd_line(7, argv, &opts, NULL) == 0);
  assert(opts.report_fd == 5);

  caged_opts_free(&opts);
}

/* the prescan only looks at the options: a "--report-fd" among the command's
   own arguments is not one */
void test_report_fd_after_separator_is_ignored(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--", "sh", "-c", "--report-fd", "7", NULL};

  assert(parse_cmd_line(6, argv, &opts, NULL) == 0);
  assert(opts.report_fd == 0);

  caged_opts_free(&opts);
}

/* --loopback-only is a boolean: it builds a network namespace for the command
   and does not touch the socket families, which is what makes it orthogonal */
void test_loopback_only(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--loopback-only", "--", "true", NULL};

  assert(parse_cmd_line(4, argv, &opts, NULL) == 0);
  assert(opts.loopback_only == 1);
  assert(opts.allow_network_sockets == 0);
  assert(opts.allow_unix_sockets == 0);
  assert(opts.released_net == 0);

  caged_opts_free(&opts);
}

/* it mixes with the network and path options, order preserved */
void test_loopback_only_combined(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged",
                  "--loopback-only",
                  "--ro",
                  "/usr",
                  "--allow-network-sockets",
                  "--allow-bind-tcp",
                  "--",
                  "true",
                  NULL};

  /* a previous out-of-memory test leaves realloc failing */
  reset_fake();
  assert(parse_cmd_line(8, argv, &opts, NULL) == 0);
  assert(opts.loopback_only == 1);
  assert(opts.allow_network_sockets == 1);
  assert(opts.n_r == 1);
  assert(strcmp(opts.r_dir[0], "/usr") == 0);

  caged_opts_free(&opts);
}

/* --private-tmp on its own mounts a fresh tmpfs: there is no source to take */
void test_private_tmp_without_source(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--private-tmp", "--", "true", NULL};

  assert(parse_cmd_line(4, argv, &opts, NULL) == 0);
  assert(opts.private_tmp == 1);
  assert(opts.private_tmp_src == NULL);

  caged_opts_free(&opts);
}

/* --private-tmp PATH takes the next argument as the bind source */
void test_private_tmp_with_source(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--private-tmp", "/tmp/llm-bridge", "--", "true",
                  NULL};

  assert(parse_cmd_line(5, argv, &opts, &cmd) == 0);
  assert(opts.private_tmp == 1);
  assert(strcmp(opts.private_tmp_src, "/tmp/llm-bridge") == 0);
  assert(strcmp(cmd[0], "true") == 0);

  caged_opts_free(&opts);
}

/* the source is only taken when it is not an option: "--private-tmp --ro /usr"
   is a tmpfs plus a read grant, not a bind of "--ro" */
void test_private_tmp_followed_by_option(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--private-tmp", "--ro", "/usr", "--", "true", NULL};

  reset_fake();
  assert(parse_cmd_line(6, argv, &opts, NULL) == 0);
  assert(opts.private_tmp == 1);
  assert(opts.private_tmp_src == NULL);
  assert(opts.n_r == 1);

  caged_opts_free(&opts);
}

/* --private-tmp combines with --loopback-only and the path options */
void test_private_tmp_combined(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged",           "--loopback-only", "--private-tmp",
                  "--rw",           "/tmp",            "--",
                  "true",           NULL};

  reset_fake();
  assert(parse_cmd_line(7, argv, &opts, NULL) == 0);
  assert(opts.private_tmp == 1);
  assert(opts.private_tmp_src == NULL);
  assert(opts.loopback_only == 1);
  assert(opts.n_rw == 1);
  assert(strcmp(opts.rw_dir[0], "/tmp") == 0);

  caged_opts_free(&opts);
}

/* --private-tmp as the last argument has no source and no command */
/* --private-shm takes no value, so the next token is left alone */
void test_private_shm_without_source(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--private-shm", "--", "true", NULL};

  assert(parse_cmd_line(4, argv, &opts, &cmd) == 0);
  assert(opts.private_shm == 1);
  assert(opts.private_tmp == 0);
  assert(strcmp(cmd[0], "true") == 0);

  caged_opts_free(&opts);
}

/* --private-shm combines with --private-tmp: one mount namespace, two mounts */
void test_private_shm_combined(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--private-shm", "--private-tmp", "--rw",
                  "/dev/shm", "--", "true", NULL};

  reset_fake();
  assert(parse_cmd_line(8, argv, &opts, NULL) == 0);
  assert(opts.private_shm == 1);
  assert(opts.private_tmp == 1);
  assert(opts.private_tmp_src == NULL);
  assert(opts.n_rw == 1);
  assert(strcmp(opts.rw_dir[0], "/dev/shm") == 0);

  caged_opts_free(&opts);
}

void test_private_tmp_missing_command(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--private-tmp", NULL};

  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);
  assert(opts.private_tmp == 1);
  assert(opts.private_tmp_src == NULL);

  caged_opts_free(&opts);
}

/* Silences stderr for a test that expects a diagnostic on it. */
static int silence_stderr(void) {
  int saved = dup(STDERR_FILENO);
  assert(saved >= 0);
  int devnull = open("/dev/null", O_WRONLY);
  assert(devnull >= 0);
  assert(dup2(devnull, STDERR_FILENO) >= 0);
  close(devnull);
  return saved;
}

static void restore_stderr(int saved) {
  assert(dup2(saved, STDERR_FILENO) >= 0);
  close(saved);
}

/* Copies whatever is in the pipe; the write end must be closed first. */
static void read_pipe(int fd, char *buf, size_t size) {
  ssize_t n = read(fd, buf, size - 1);
  assert(n >= 0);
  buf[n] = '\0';
}

/* Without a descriptor report_line only writes stderr. */
void test_report_line_off(void) {
  int saved = silence_stderr();
  report_line(0, "off");
  restore_stderr(saved);
}

/* A usage error reaches the report descriptor even when the offending argument
   comes *before* --report-fd: the descriptor is the only unambiguous proof that
   caged, and not the command, was what failed. */
void test_report_fd_reports_usage_error_before_the_flag(void) {
  int fds[2];
  assert(pipe(fds) == 0);
  char fd[16];
  snprintf(fd, sizeof fd, "%d", fds[1]);
  char *argv[] = {"caged", "--bogus", "--report-fd", fd, NULL};
  struct caged_opts opts = {0};

  int saved = silence_stderr();
  assert(parse_cmd_line(4, argv, &opts, NULL) < 0);
  restore_stderr(saved);

  close(fds[1]);
  char buf[256];
  read_pipe(fds[0], buf, sizeof buf);
  close(fds[0]);
  assert(strstr(buf, "unknown option") != NULL);

  caged_opts_free(&opts);
}

/* The prescan cannot use a value the parser would reject either: with one of
   those in the command line the diagnostic only goes to stderr. */
void test_report_fd_prescan_rejects_bad_values(void) {
  char *bad[][4] = {
      {"caged", "--bogus", "--report-fd", "abc"},
      {"caged", "--bogus", "--report-fd", "2"},
      {"caged", "--bogus", "--report-fd", "2147483648"},
  };
  for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++) {
    struct caged_opts opts = {0};
    int saved = silence_stderr();
    assert(parse_cmd_line(4, bad[k], &opts, NULL) < 0);
    restore_stderr(saved);
    assert(opts.report_fd == 0);
    caged_opts_free(&opts);
  }
}

static void test_mount_ro(void) {
  struct caged_opts opts = {0};
  char *argv[] = {"caged", "--mount-ro", "/one", "--mount-ro", "/two",
                  "--", "sh", NULL};
  char *missing[] = {"caged", "--mount-ro", "--", "sh", NULL};

  reset_fake();
  assert(parse_cmd_line(2, argv, &opts, NULL) < 0);
  assert(parse_cmd_line(4, missing, &opts, NULL) < 0);
  fake.fail_realloc = 1;
  fake.realloc_err = ENOMEM;
  assert(parse_cmd_line(7, argv, &opts, NULL) < 0);
  assert(opts.n_mount_ro == 0);
  reset_fake();
  assert(parse_cmd_line(7, argv, &opts, NULL) >= 0);
  assert(opts.n_mount_ro == 2);
  assert(strcmp(opts.mount_ro[0], "/one") == 0);
  assert(strcmp(opts.mount_ro[1], "/two") == 0);
  caged_opts_free(&opts);
}

/* --- --forward-port ----------------------------------------------------- */

/* argc of a NULL-terminated argv, separator included. */
#define ARGC(argv) ((int)(sizeof(argv) / sizeof(argv[0])) - 1)

/* The sandbox port defaults to the host port. */
void test_forward_port_default_sandbox_port(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged",      "--loopback-only",
                  "--allow-network-sockets", "--allow-connect-port", "8080",
                  "--forward-port", "8080", "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) == 0);
  assert(opts.n_forward == 1);
  assert(opts.forward_ports[0].host_port == 8080);
  assert(opts.forward_ports[0].sandbox_port == 8080);
  assert(strcmp(cmd[0], "sh") == 0);

  caged_opts_free(&opts);
}

/* HOST:SANDBOX is the mapping, and the two numbers stay apart. */
void test_forward_port_explicit_sandbox_port(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--loopback-only", "--allow-network-sockets",
                  "--allow-connect-port", "2222", "--forward-port", "22:2222",
                  "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) == 0);
  assert(opts.forward_ports[0].host_port == 22);
  assert(opts.forward_ports[0].sandbox_port == 2222);

  caged_opts_free(&opts);
}

/* --allow-connect-tcp covers every forwarded port. */
void test_forward_port_with_allow_connect_tcp(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--loopback-only", "--allow-network-sockets",
                  "--allow-connect-tcp", "--forward-port", "8080", "--", "sh",
                  NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) == 0);
  assert(opts.n_forward == 1);

  caged_opts_free(&opts);
}

/* Two entries keep the order they were given in. */
void test_forward_port_repeated(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--loopback-only", "--allow-network-sockets",
                  "--allow-connect-tcp", "--forward-port", "8080",
                  "--forward-port", "22:2222", "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) == 0);
  assert(opts.n_forward == 2);
  assert(opts.forward_ports[0].sandbox_port == 8080);
  assert(opts.forward_ports[1].host_port == 22);

  caged_opts_free(&opts);
}

/* Without a namespace of its own the listener would land on the host. */
void test_forward_port_needs_loopback_only(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--allow-network-sockets", "--allow-connect-port",
                  "8080", "--forward-port", "8080", "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) < 0);
  caged_opts_free(&opts);
}

/* Without the family released the sandbox cannot create the socket. */
void test_forward_port_needs_network_sockets(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--loopback-only", "--allow-connect-port", "8080",
                  "--forward-port", "8080", "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) < 0);
  caged_opts_free(&opts);
}

/* Without the Landlock grant the connect from inside is denied. */
void test_forward_port_needs_connect_port(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--loopback-only", "--allow-network-sockets",
                  "--allow-connect-port", "9090", "--forward-port", "8080",
                  "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) < 0);
  caged_opts_free(&opts);
}

void test_forward_port_missing_value(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--forward-port", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) < 0);
  caged_opts_free(&opts);
}

/* Anything that is not one port, or two, in 1..65535 is a usage error. */
void test_forward_port_invalid(void) {
  static const char *bad[] = {"abc",   "0",     "808080", "8080:",
                              ":8080", "8080:0", "8080:99999", "8080:x"};
  size_t n = sizeof bad / sizeof bad[0];

  for (size_t k = 0; k < n; k++) {
    struct caged_opts opts = {0};
    char **cmd = NULL;
    char *argv[] = {"caged", "--loopback-only", "--allow-network-sockets",
                    "--allow-connect-tcp", "--forward-port", (char *)bad[k],
                    "--", "sh", NULL};

    assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) < 0);
    caged_opts_free(&opts);
  }
}

/* Two entries on the same sandbox port would collide on bind. */
void test_forward_port_duplicate_sandbox_port(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--loopback-only", "--allow-network-sockets",
                  "--allow-connect-tcp", "--forward-port", "80:8080",
                  "--forward-port", "81:8080", "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) < 0);
  caged_opts_free(&opts);
}

/* The list has a ceiling, and going over it is a usage error. */
void test_forward_port_too_many(void) {
  /* 4 fixed options, two arguments per entry (one over the ceiling), "--",
     "sh" and the NULL terminator. */
  char *argv[4 + 2 * (CAGED_FORWARD_MAX_PORTS + 1) + 3];
  char ports[CAGED_FORWARD_MAX_PORTS + 1][8];
  struct caged_opts opts = {0};
  char **cmd = NULL;
  int n = 0;

  argv[n++] = "caged";
  argv[n++] = "--loopback-only";
  argv[n++] = "--allow-network-sockets";
  argv[n++] = "--allow-connect-tcp";
  for (int k = 0; k <= CAGED_FORWARD_MAX_PORTS; k++) {
    snprintf(ports[k], sizeof ports[k], "%d", 8000 + k);
    argv[n++] = "--forward-port";
    argv[n++] = ports[k];
  }
  argv[n++] = "--";
  argv[n++] = "sh";
  assert(n < (int)(sizeof argv / sizeof argv[0]));
  argv[n] = NULL;

  assert(parse_cmd_line(n, argv, &opts, &cmd) < 0);
  caged_opts_free(&opts);
}

/* The forward list is the only one the parser allocates that caged_opts_free
   used to leave behind; valgrind is what fails when it does. */
void test_opts_free_releases_forward_ports(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--loopback-only", "--allow-network-sockets",
                  "--allow-connect-tcp", "--forward-port", "8080", "--", "sh",
                  NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) == 0);
  assert(opts.forward_ports != NULL);

  caged_opts_free(&opts);
  assert(opts.forward_ports == NULL);
  assert(opts.n_forward == 0);
  assert(opts.cap_forward == 0);
}

/* --- --private-proc ----------------------------------------------------- */

/* The option only records itself. */
void test_private_proc(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--private-proc", "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) == 0);
  assert(opts.private_proc == 1);

  caged_opts_free(&opts);
}

/* Off by default. */
void test_private_proc_off_by_default(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) == 0);
  assert(opts.private_proc == 0);

  caged_opts_free(&opts);
}

/* Without the private mount a grant on /proc names the host's directory. */
void test_proc_grant_needs_private_proc(void) {
  struct caged_opts top = {0};
  struct caged_opts deep = {0};
  struct caged_opts rw = {0};
  struct caged_opts rw_deep = {0};
  char **cmd = NULL;
  char *top_argv[] = {"caged", "--ro", "/proc", "--", "sh", NULL};
  char *deep_argv[] = {"caged", "--ro", "/proc/1/status", "--", "sh", NULL};
  char *rw_argv[] = {"caged", "--rw", "/proc", "--", "sh", NULL};
  char *rw_deep_argv[] = {"caged", "--rw", "/proc/1/status", "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(top_argv), top_argv, &top, &cmd) < 0);
  caged_opts_free(&top);

  assert(parse_cmd_line(ARGC(deep_argv), deep_argv, &deep, &cmd) < 0);
  caged_opts_free(&deep);

  assert(parse_cmd_line(ARGC(rw_argv), rw_argv, &rw, &cmd) < 0);
  caged_opts_free(&rw);

  assert(parse_cmd_line(ARGC(rw_deep_argv), rw_deep_argv, &rw_deep, &cmd) < 0);
  caged_opts_free(&rw_deep);
}

/* A path that only starts with the same letters is not /proc. */
void test_proc_prefix_sibling_allowed(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--ro", "/procfs", "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) == 0);
  assert(opts.n_r == 1);

  caged_opts_free(&opts);
}

/* Repeating the grant the option already makes is accepted. */
void test_private_proc_allows_ro_proc(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--private-proc", "--ro", "/proc", "--", "sh",
                  NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) == 0);
  assert(opts.private_proc == 1);
  assert(opts.n_r == 1);

  caged_opts_free(&opts);
}

/* The private mount is read-only, so a write grant says nothing. */
void test_private_proc_rejects_rw_proc(void) {
  struct caged_opts top = {0};
  struct caged_opts deep = {0};
  char **cmd = NULL;
  char *top_argv[] = {"caged", "--private-proc", "--rw", "/proc", "--", "sh",
                      NULL};
  char *deep_argv[] = {"caged", "--private-proc", "--rw", "/proc/1/status",
                       "--", "sh", NULL};

  assert(parse_cmd_line(ARGC(top_argv), top_argv, &top, &cmd) < 0);
  caged_opts_free(&top);

  assert(parse_cmd_line(ARGC(deep_argv), deep_argv, &deep, &cmd) < 0);
  caged_opts_free(&deep);
}

/* Grants outside /proc pass through. */
void test_private_proc_allows_other_grants(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged",      "--private-proc", "--rw",  "/tmp/x",
                  "--mount-ro", "/usr",           "--",    "sh",
                  NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) == 0);
  assert(opts.private_proc == 1);
  assert(opts.n_rw == 1);
  assert(opts.n_mount_ro == 1);

  caged_opts_free(&opts);
}

/* And --mount-ro on /proc says nothing either. */
void test_private_proc_rejects_mount_ro_proc(void) {
  struct caged_opts opts = {0};
  char **cmd = NULL;
  char *argv[] = {"caged", "--private-proc", "--mount-ro", "/proc", "--", "sh",
                  NULL};

  assert(parse_cmd_line(ARGC(argv), argv, &opts, &cmd) < 0);
  caged_opts_free(&opts);
}

int main(void) {
  test_mount_ro();
  test_ro_only_one_value();
  test_rw_only_one_value();
  test_rw_ro_multiple_values();
  test_only_command_opt();
  test_missing_params_error();
  test_missing_ro_value_error();
  test_missing_rw_value_error();
  test_bad_param_error();
  test_sem_missing_command_error();
  test_separator_missing_command_error();
  test_many_ro_values();
  test_many_rw_values();
  test_ro_out_of_memory();
  test_rw_out_of_memory();
  test_allow_scoped_signal();
  test_allow_scoped_abstract_unix();
  test_allow_scoped_combined();
  test_allow_connect_tcp();
  test_allow_bind_tcp();
  test_allow_connect_port();
  test_allow_bind_port();
  test_allow_net_combined();
  test_allow_connect_port_missing_value();
  test_allow_bind_port_missing_value();
  test_allow_connect_port_invalid();
  test_allow_bind_port_invalid();
  test_allow_connect_conflict();
  test_allow_connect_conflict_reverse();
  test_allow_bind_conflict();
  test_allow_bind_conflict_reverse();
  test_connect_port_out_of_memory();
  test_bind_port_out_of_memory();
  test_restrict_flags();
  test_restrict_flags_with_ro();
  test_allow_unix_sockets();
  test_allow_network_sockets();
  test_allow_sysv_ipc();
  test_allow_sockets_combined();
  test_max_procs();
  test_max_procs_missing_value();
  test_max_procs_invalid();
  test_max_procs_zero();
  test_max_procs_negative();
  test_max_procs_trailing_garbage();
  test_max_procs_overflow();
  test_require_abi();
  test_require_abi_missing_value();
  test_require_abi_invalid();
  test_require_abi_zero();
  test_require_abi_negative();
  test_keep_env();
  test_env_flag();
  test_env_flag_repeated();
  test_env_missing_value();
  test_env_missing_equals();
  test_env_empty_name();
  test_env_list_grows();
  test_env_out_of_memory();
  test_report_fd();
  test_report_fd_missing_value();
  test_report_fd_too_small();
  test_report_fd_invalid();
  test_report_fd_overflow();
  test_report_fd_above_int_max();
  test_report_fd_last_wins();
  test_report_fd_after_separator_is_ignored();
  test_loopback_only();
  test_loopback_only_combined();
  test_private_tmp_without_source();
  test_private_tmp_with_source();
  test_private_tmp_followed_by_option();
  test_private_tmp_combined();
  test_private_shm_without_source();
  test_private_shm_combined();
  test_private_tmp_missing_command();
  test_report_line_off();
  test_report_fd_reports_usage_error_before_the_flag();
  test_report_fd_prescan_rejects_bad_values();
  test_forward_port_default_sandbox_port();
  test_forward_port_explicit_sandbox_port();
  test_forward_port_with_allow_connect_tcp();
  test_forward_port_repeated();
  test_forward_port_needs_loopback_only();
  test_forward_port_needs_network_sockets();
  test_forward_port_needs_connect_port();
  test_forward_port_missing_value();
  test_forward_port_invalid();
  test_forward_port_duplicate_sandbox_port();
  test_forward_port_too_many();
  test_opts_free_releases_forward_ports();
  test_private_proc();
  test_private_proc_off_by_default();
  test_proc_grant_needs_private_proc();
  test_proc_prefix_sibling_allowed();
  test_private_proc_allows_ro_proc();
  test_private_proc_rejects_rw_proc();
  test_private_proc_allows_other_grants();
  test_private_proc_rejects_mount_ro_proc();

  printf("OK\n");
  return 0;
}
