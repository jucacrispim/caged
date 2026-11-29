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
  Command-line front end: argument parsing, usage text and ABI warnings.
  None of this is part of the sandbox. caged.c holds the library, the
  environment included.
*/

#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cli.h"
#include "cli_internal.h"

/* Landlock features named in the ABI warnings, each with the ABI that
   introduced it. */
struct feature {
  long min_abi;
  const char *name;
};

static const struct feature FEATURES[] = {
    {4, "network access control"},
    {5, "ioctl on device files"},
    {6, "IPC scopes"},
    {7, "restrict-self log flags"},
    {8, "restrict-self TSYNC"},
    {9, "UNIX socket name resolution"},
};

/*
  Descriptor the parse diagnostics go to (--report-fd). It is found by
  prescan_report_fd() before the options are walked, so a usage error is
  reported through it even when the mistake comes first. 0 means "off".
*/
static int report_fd;

static int fatal(const char *msg) {
  report_line(report_fd, msg);
  return -1;
}

void report_line(int fd, const char *line) {
  fprintf(stderr, "%s\n", line);
  if (fd >= 3) {
    dprintf(fd, "%s\n", line);
  }
}

/*
  Prints the diagnostic of a failed setup, one line per recorded detail and a
  last one naming the return code. errno is restored from the libseccomp error
  the setup recorded, so the last line carries the reason and not leftovers.
*/
void report_setup_failure(int fd, long require_abi, enum caged_return r) {
  char line[512];

  if (seccomp_detail < -1) {
    errno = -seccomp_detail;
  }
  if (seccomp_failed_family >= 0) {
    snprintf(line, sizeof line, "caged: socket family %d",
             seccomp_failed_family);
    report_line(fd, line);
  }
  if (seccomp_failed_syscall != NULL) {
    snprintf(line, sizeof line, "caged: syscall %s", seccomp_failed_syscall);
    report_line(fd, line);
  }
  if (r == CAGED_ERR_ABI_TOO_OLD) {
    snprintf(line, sizeof line, "caged: Landlock ABI %ld, %ld required",
             abi_found, require_abi);
    report_line(fd, line);
  }
  snprintf(line, sizeof line, "%s: %s", caged_strreturn(r), strerror(errno));
  report_line(fd, line);
}

void print_help(FILE *out) {
  fprintf(
      out,
      "usage: caged [OPTIONS] -- CMD [ARGS...]\n"
      "\n"
      "Run CMD in a Landlock sandbox. Filesystem, network and IPC access\n"
      "is denied by default; only what is explicitly allowed is "
      "reachable.\n"
      "\n"
      "Options:\n"
      "  --ro PATH                      allow reading PATH (file or "
      "directory)\n"
      "  --rw PATH                      allow reading and writing PATH\n"
      "  --allow-connect-port PORT      allow TCP connect to PORT (0 = "
      "ephemeral)\n"
      "  --allow-bind-port PORT         allow TCP bind to PORT (0 = "
      "ephemeral)\n"
      "  --allow-connect-tcp            allow TCP connect to any port\n"
      "  --allow-bind-tcp               allow TCP bind to any port\n"
      "  --allow-scoped-signal          allow signalling outside the "
      "sandbox\n"
      "  --allow-scoped-abstract-unix   allow abstract unix socket "
      "connects\n"
      "  --log-same-exec-off            no audit log before execve (ABI >= "
      "7)\n"
      "  --log-new-exec-on              audit log after execve (ABI >= 7)\n"
      "  --log-subdomains-off           no audit log for subdomains (ABI >= "
      "7)\n"
      "  --tsync                        apply the sandbox to all threads "
      "(Landlock: ABI >= 8)\n"
      "  --allow-unix-sockets           allow AF_UNIX sockets (IPC)\n"
      "  --allow-network-sockets        allow AF_INET, AF_INET6, AF_NETLINK\n"
      "  --allow-sysv-ipc               allow System V IPC (shm, msg, sem)\n"
      "  --loopback-only                give the command its own network\n"
      "                                 namespace with only loopback up\n"
      "  --forward-port HOST[:SANDBOX]  publish host TCP port HOST on the\n"
      "                                 sandbox loopback as port SANDBOX\n"
      "                                 (default: HOST). Needs --loopback-only,\n"
      "                                 --allow-network-sockets and\n"
      "                                 --allow-connect-port SANDBOX\n"
      "  --private-tmp [PATH]           give the command its own /tmp: a fresh\n"
      "                                 1G tmpfs, or PATH bind-mounted on it\n"
      "  --mount-ro PATH               mount PATH read-only (repeatable)\n"
      "  --private-shm                  give the command its own /dev/shm (1G\n"
      "                                 tmpfs)\n"
      "  --private-proc                 give the command its own /proc, in a\n"
      "                                 pid namespace, with read access\n"
      "  --max-procs N                  set RLIMIT_NPROC to N (default: no "
      "limit)\n"
      "  --require-abi N                fail unless Landlock ABI >= N\n"
      "  --keep-env                     keep the inherited environment\n"
      "  --env NAME=VALUE               set NAME in the command's "
      "environment\n"
      "  --report-fd N                  report caged's own failures on "
      "descriptor N (>= 3)\n"
      "  -h, --help                     show this help and exit\n"
      "\n"
      "Environment:\n"
      "  CAGED_DISABLE_WARNINGS=1       silence kernel ABI compatibility "
      "warnings\n");
}

void warn_unsupported_features(long abi) {
  if (caged_warnings_disabled) {
    return;
  }
  size_t n = sizeof FEATURES / sizeof FEATURES[0];
  int warned = 0;
  for (size_t k = 0; k < n; k++) {
    if (FEATURES[k].min_abi > abi) {
      if (!warned) {
        fprintf(stderr,
                "caged: warning: Landlock ABI %ld does not support some "
                "features; they are unavailable:\n",
                abi);
        warned = 1;
      }
      fprintf(stderr, "caged: warning:   - %s (needs ABI %ld)\n",
              FEATURES[k].name, FEATURES[k].min_abi);
    }
  }
}

int caged_push_path(const char ***list, int *n, int *cap, const char *path) {
  if (*n == *cap) {
    int new_cap = *cap ? *cap * 2 : 4;
    const char **grown =
        realloc((void *)*list, (size_t)new_cap * sizeof **list);
    if (grown == NULL) {
      return -1;
    }
    *list = grown;
    *cap = new_cap;
  }
  (*list)[(*n)++] = path;
  return 0;
}

int caged_parse_port(const char *s, unsigned short *out) {
  char *end;
  errno = 0;
  unsigned long v = strtoul(s, &end, 10);
  if (end == s || *end != '\0' || errno != 0 || v > 65535) {
    return -1;
  }
  *out = (unsigned short)v;
  return 0;
}

int caged_parse_positive(const char *s, long *out) {
  char *end;
  errno = 0;
  long v = strtol(s, &end, 10);
  if (end == s || *end != '\0' || errno != 0 || v <= 0) {
    return -1;
  }
  *out = v;
  return 0;
}

/*
  Finds the --report-fd value before the options are parsed, so a usage error
  is reported even when the offending argument comes first. Only the options
  are scanned, the last valid one wins, and 0 means off.
*/
static int prescan_report_fd(int argc, char *argv[]) {
  int fd = 0;
  for (int i = 1; i + 1 < argc; i++) {
    long v;
    if (strcmp(argv[i], "--") == 0) {
      break;
    }
    if (strcmp(argv[i], "--report-fd") != 0) {
      continue;
    }
    if (caged_parse_positive(argv[i + 1], &v) < 0) {
      continue;
    }
    if (v < 3 || v > INT_MAX) {
      continue;
    }
    fd = (int)v;
  }
  return fd;
}

int caged_push_port(unsigned short **list, int *n, int *cap,
                     unsigned short port) {
  if (*n == *cap) {
    int new_cap = *cap ? *cap * 2 : 4;
    unsigned short *grown = realloc(*list, (size_t)new_cap * sizeof **list);
    if (grown == NULL) {
      return -1;
    }
    *list = grown;
    *cap = new_cap;
  }
  (*list)[(*n)++] = port;
  return 0;
}

int caged_push_env(char ***list, int *n, int *cap, const char *entry) {
  if (*n == *cap) {
    int new_cap = *cap ? *cap * 2 : 4;
    char **grown = realloc(*list, (size_t)new_cap * sizeof **list);
    if (grown == NULL) {
      return -1;
    }
    *list = grown;
    *cap = new_cap;
  }
  (*list)[(*n)++] = (char *)entry;
  return 0;
}

int caged_push_forward(struct caged_forward_port **list, int *n, int *cap,
                       struct caged_forward_port entry) {
  if (*n == CAGED_FORWARD_MAX_PORTS) {
    return -1;
  }
  if (*n == *cap) {
    int new_cap = *cap ? *cap * 2 : 4;
    struct caged_forward_port *grown =
        realloc(*list, (size_t)new_cap * sizeof **list);
    if (grown == NULL) {
      return -1;
    }
    *list = grown;
    *cap = new_cap;
  }
  (*list)[(*n)++] = entry;
  return 0;
}

/*
  Parses HOST_PORT[:SANDBOX_PORT] and appends the entry.

  Two entries cannot share the sandbox port: the second bind would fail with
  EADDRINUSE and the message would not say which entry it was.
*/
static int parse_forward_port(const char *s, struct caged_opts *opts) {
  const char *colon = strchr(s, ':');
  size_t host_len = strlen(s);
  struct caged_forward_port entry = {0};

  if (colon != NULL) {
    host_len = (size_t)(colon - s);
  }
  /* a port is at most five digits, and the value itself is checked below */
  if (host_len == 0 || host_len >= 6) {
    return -1;
  }
  char host[6];
  memcpy(host, s, host_len);
  host[host_len] = '\0';
  const char *sandbox = colon == NULL ? host : colon + 1;

  if (caged_parse_port(host, &entry.host_port) < 0) {
    return -1;
  }
  if (caged_parse_port(sandbox, &entry.sandbox_port) < 0) {
    return -1;
  }
  if (entry.host_port == 0 || entry.sandbox_port == 0) {
    return -1;
  }
  for (int k = 0; k < opts->n_forward; k++) {
    if (opts->forward_ports[k].sandbox_port == entry.sandbox_port) {
      return -1;
    }
  }
  return caged_push_forward(&opts->forward_ports, &opts->n_forward,
                            &opts->cap_forward, entry);
}

/* True when Landlock lets the command connect to `port`. */
static int connect_port_allowed(const struct caged_opts *opts,
                                unsigned short port) {
  if (opts->released_net & LANDLOCK_ACCESS_NET_CONNECT_TCP) {
    return 1;
  }
  for (int k = 0; k < opts->n_connect; k++) {
    if (opts->connect_ports[k] == port) {
      return 1;
    }
  }
  return 0;
}

/*
  Checks --forward-port against the rest of the options once the whole list is
  read, since the options come in any order: the listener needs a namespace,
  the command needs the socket family, and the connect needs the Landlock
  grant.
*/
static int validate_forward(const struct caged_opts *opts) {
  if (opts->n_forward == 0) {
    return 0;
  }
  if (!opts->loopback_only) {
    return fatal("--forward-port needs --loopback-only");
  }
  if (!opts->allow_network_sockets) {
    return fatal("--forward-port needs --allow-network-sockets");
  }
  for (int k = 0; k < opts->n_forward; k++) {
    if (!connect_port_allowed(opts, opts->forward_ports[k].sandbox_port)) {
      return fatal(
          "--forward-port needs --allow-connect-port on its sandbox port");
    }
  }
  return 0;
}

/* True for /proc itself and for any path below it. */
static int is_proc_path(const char *path) {
  return strcmp(path, "/proc") == 0 || strncmp(path, "/proc/", 6) == 0;
}

/*
  Checks the /proc grants, once the whole command line is read.

  Without --private-proc a grant on /proc names the host's directory, where
  every process of the same uid has its environment readable. With it, the
  mount is already read-only, so --rw and --mount-ro on /proc say nothing.

  --ro /proc with --private-proc is accepted: it repeats the grant the option
  already makes.
*/
static int validate_private_proc(const struct caged_opts *opts) {
  if (opts->private_proc) {
    for (int k = 0; k < opts->n_rw; k++) {
      if (is_proc_path(opts->rw_dir[k])) {
        return fatal("--private-proc mounts /proc read-only, so no --rw /proc");
      }
    }
    for (int k = 0; k < opts->n_mount_ro; k++) {
      if (is_proc_path(opts->mount_ro[k])) {
        return fatal("--private-proc already mounts /proc read-only");
      }
    }
    return 0;
  }
  for (int k = 0; k < opts->n_r; k++) {
    if (is_proc_path(opts->r_dir[k])) {
      return fatal("a grant on /proc needs --private-proc");
    }
  }
  for (int k = 0; k < opts->n_rw; k++) {
    if (is_proc_path(opts->rw_dir[k])) {
      return fatal("a grant on /proc needs --private-proc");
    }
  }
  return 0;
}

int parse_cmd_line(int argc, char *argv[], struct caged_opts *opts,
                   char ***cmd) {
  if (cmd != NULL) {
    *cmd = NULL;
  }
  if (argc <= 1) {
    print_help(stderr);
    return -1;
  }
  report_fd = prescan_report_fd(argc, argv);
  opts->report_fd = report_fd;
  int i = 1;
  while (argc > i) {
    if (strcmp(argv[i], "--ro") == 0) {
      if (i + 1 >= argc) {
        return fatal("--ro must have a value");
      }
      if (caged_push_path(&opts->r_dir, &opts->n_r, &opts->cap_r, argv[i + 1]) <
          0) {
        return fatal("out of memory");
      }
      i += 2;
    } else if (strcmp(argv[i], "--rw") == 0) {
      if (i + 1 >= argc) {
        return fatal("--rw must have a value");
      }
      if (caged_push_path(&opts->rw_dir, &opts->n_rw, &opts->cap_rw,
                          argv[i + 1]) < 0) {
        return fatal("out of memory");
      }
      i += 2;
    } else if (strcmp(argv[i], "--allow-scoped-signal") == 0) {
      opts->released_scopes |= LANDLOCK_SCOPE_SIGNAL;
      i += 1;
    } else if (strcmp(argv[i], "--allow-scoped-abstract-unix") == 0) {
      opts->released_scopes |= LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET;
      i += 1;
    } else if (strcmp(argv[i], "--log-same-exec-off") == 0) {
      opts->restrict_flags |= LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF;
      i += 1;
    } else if (strcmp(argv[i], "--log-new-exec-on") == 0) {
      opts->restrict_flags |= LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON;
      i += 1;
    } else if (strcmp(argv[i], "--log-subdomains-off") == 0) {
      opts->restrict_flags |= LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF;
      i += 1;
    } else if (strcmp(argv[i], "--tsync") == 0) {
      opts->restrict_flags |= LANDLOCK_RESTRICT_SELF_TSYNC;
      i += 1;
    } else if (strcmp(argv[i], "--allow-unix-sockets") == 0) {
      opts->allow_unix_sockets = 1;
      i += 1;
    } else if (strcmp(argv[i], "--allow-network-sockets") == 0) {
      opts->allow_network_sockets = 1;
      i += 1;
    } else if (strcmp(argv[i], "--allow-sysv-ipc") == 0) {
      opts->allow_sysv_ipc = 1;
      i += 1;
    } else if (strcmp(argv[i], "--loopback-only") == 0) {
      opts->loopback_only = 1;
      i += 1;
    } else if (strcmp(argv[i], "--private-tmp") == 0) {
      opts->private_tmp = 1;
      i += 1;
      /*
        The bind source is optional: the next argument is only taken when it
        is not an option or the "--" separator, so "--private-tmp -- cmd"
        means a fresh tmpfs. A source whose path starts with "-" is not
        expressible here. Use `./-weird-name`.
      */
      if (i < argc && argv[i][0] != '-') {
        opts->private_tmp_src = argv[i];
        i += 1;
      }
    } else if (strcmp(argv[i], "--forward-port") == 0) {
      if (i + 1 >= argc) {
        return fatal("--forward-port must have a value");
      }
      if (parse_forward_port(argv[i + 1], opts) < 0) {
        return fatal("--forward-port must be HOST_PORT[:SANDBOX_PORT], both "
                     "in 1..65535, one entry per sandbox port");
      }
      i += 2;
    } else if (strcmp(argv[i], "--mount-ro") == 0) {
      if (i + 1 >= argc || argv[i + 1][0] == '-') {
        return fatal("--mount-ro must have a path");
      }
      if (caged_push_path(&opts->mount_ro, &opts->n_mount_ro,
                          &opts->cap_mount_ro, argv[i + 1]) < 0) {
        return fatal("out of memory");
      }
      i += 2;
    } else if (strcmp(argv[i], "--private-shm") == 0) {
      opts->private_shm = 1;
      i += 1;
    } else if (strcmp(argv[i], "--private-proc") == 0) {
      opts->private_proc = 1;
      i += 1;
    } else if (strcmp(argv[i], "--max-procs") == 0) {
      if (i + 1 >= argc) {
        return fatal("--max-procs must have a value");
      }
      if (caged_parse_positive(argv[i + 1], &opts->max_procs) < 0) {
        return fatal("--max-procs must be a positive number");
      }
      i += 2;
    } else if (strcmp(argv[i], "--require-abi") == 0) {
      if (i + 1 >= argc) {
        return fatal("--require-abi must have a value");
      }
      if (caged_parse_positive(argv[i + 1], &opts->require_abi) < 0) {
        return fatal("--require-abi must be a positive number");
      }
      i += 2;
    } else if (strcmp(argv[i], "--report-fd") == 0) {
      long fd;
      if (i + 1 >= argc) {
        return fatal("--report-fd must have a value");
      }
      if (caged_parse_positive(argv[i + 1], &fd) < 0 || fd < 3 ||
          fd > INT_MAX) {
        return fatal("--report-fd must be a descriptor number (>= 3)");
      }
      opts->report_fd = (int)fd;
      report_fd = opts->report_fd;
      i += 2;
    } else if (strcmp(argv[i], "--keep-env") == 0) {
      opts->keep_env = 1;
      i += 1;
    } else if (strcmp(argv[i], "--env") == 0) {
      if (i + 1 >= argc) {
        return fatal("--env must have a value");
      }
      if (strchr(argv[i + 1], '=') == NULL || argv[i + 1][0] == '=') {
        return fatal("--env must have the form NAME=VALUE");
      }
      if (caged_push_env(&opts->env, &opts->n_env, &opts->cap_env,
                         argv[i + 1]) < 0) {
        return fatal("out of memory");
      }
      i += 2;
    } else if (strcmp(argv[i], "--allow-connect-tcp") == 0) {
      if (opts->n_connect > 0) {
        return fatal("--allow-connect-tcp conflicts with --allow-connect-port");
      }
      opts->released_net |= LANDLOCK_ACCESS_NET_CONNECT_TCP;
      i += 1;
    } else if (strcmp(argv[i], "--allow-bind-tcp") == 0) {
      if (opts->n_bind > 0) {
        return fatal("--allow-bind-tcp conflicts with --allow-bind-port");
      }
      opts->released_net |= LANDLOCK_ACCESS_NET_BIND_TCP;
      i += 1;
    } else if (strcmp(argv[i], "--allow-connect-port") == 0) {
      unsigned short port;
      if (i + 1 >= argc) {
        return fatal("--allow-connect-port must have a value");
      }
      if (opts->released_net & LANDLOCK_ACCESS_NET_CONNECT_TCP) {
        return fatal("--allow-connect-port conflicts with --allow-connect-tcp");
      }
      if (caged_parse_port(argv[i + 1], &port) < 0) {
        return fatal("--allow-connect-port must be a port number (0..65535)");
      }
      if (caged_push_port(&opts->connect_ports, &opts->n_connect,
                          &opts->cap_connect, port) < 0) {
        return fatal("out of memory");
      }
      i += 2;
    } else if (strcmp(argv[i], "--allow-bind-port") == 0) {
      unsigned short port;
      if (i + 1 >= argc) {
        return fatal("--allow-bind-port must have a value");
      }
      if (opts->released_net & LANDLOCK_ACCESS_NET_BIND_TCP) {
        return fatal("--allow-bind-port conflicts with --allow-bind-tcp");
      }
      if (caged_parse_port(argv[i + 1], &port) < 0) {
        return fatal("--allow-bind-port must be a port number (0..65535)");
      }
      if (caged_push_port(&opts->bind_ports, &opts->n_bind, &opts->cap_bind,
                          port) < 0) {
        return fatal("out of memory");
      }
      i += 2;
    } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
      opts->help = 1;
      return 0;
    } else if (strcmp(argv[i], "--") == 0) {
      if (i + 1 >= argc) {
        return fatal("missing command after --");
      }
      if (validate_forward(opts) < 0 || validate_private_proc(opts) < 0) {
        return -1;
      }
      i++;
      if (cmd != NULL) {
        *cmd = &argv[i];
      }
      return 0;
    } else {
      return fatal("unknown option (use --help)");
    }
  }
  return fatal("missing command (use -- cmd)");
}
