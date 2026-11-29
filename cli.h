/*
  Command-line front end, shared by main.c and the unit tests.

  Nothing here belongs to the library: these helpers exist to turn argv into
  a struct caged_opts, to print the usage and to warn about the kernel ABI. The
  sandbox and the command environment are in caged.h / caged.c.
*/

#ifndef CAGED_CLI_H
#define CAGED_CLI_H

#include <stdio.h>

#include "caged.h"

/* The contract is documented in caged.h, where parse_cmd_line is declared. */
int parse_cmd_line(int argc, char *argv[], struct caged_opts *opts,
                   char ***cmd);

void print_help(FILE *out);

/*
  Writes one diagnostic line to stderr and, when fd is a report descriptor
  (>= 3, see --report-fd), to that descriptor too.

  The exit status space is shared with the command, so no status can be
  reserved. A caller that passed --report-fd and got nothing back knows the
  failure, if any, was the command's.
*/
void report_line(int fd, const char *line);

/*
  Warns on stderr about every Landlock feature the running ABI cannot support.
  It is a warning, not an error. CAGED_DISABLE_WARNINGS=1 silences it, read by
  caged_setup before it replaces environ, and the ABI comes from abi_found.
*/
void warn_unsupported_features(long abi);

#endif
