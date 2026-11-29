#!/bin/sh
# Functional (integration) tests for caged.
# Runs the real production binary (build/caged) against the real kernel and
# asserts the observable sandbox behaviour. This is the layer that covers
# what unit tests cannot: main(), die(), execvp() and the actual Landlock
# enforcement by the kernel.
#
# Each case is a test_* function that creates its own fixtures, so the tests
# are independent and can run in any order.
#
# Usage: sh tests/functional/run.sh      (or: make functional)
set -u

CAGED=${CAGED:-build/caged}

if [ ! -x "$CAGED" ]; then
  echo "caged binary not found at '$CAGED' (run: make)" >&2
  exit 1
fi

# minimal read perms needed to run basic shell commands
RO="--ro /usr --ro /bin --ro /lib"

# Several tests use python3 (sockets, ctypes). Its prefix is not always /usr:
# pyenv and venvs keep the interpreter elsewhere, and then it cannot even
# start inside the cage. Derive the granted trees from the interpreter itself
# instead of assuming /usr. PYTHON may be set from outside to pick another one.
PYTHON=${PYTHON:-$(command -v python3 2>/dev/null || true)}
PY_REAL=$(readlink -f "$PYTHON" 2>/dev/null || printf '%s' "$PYTHON")
PY_PREFIX=$(dirname "$(dirname "$PY_REAL")")
# extra trees: dynamic loader, locale, and the interpreter's own two levels
# (a pyenv shim needs both the shim dir and the real prefix)
RO_PY="$RO --ro /lib64 --ro /etc --ro $PY_PREFIX --ro $(dirname "$PYTHON")"

pass=0
fail=0

ok()  { pass=$((pass + 1)); printf 'ok   - %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$1"; }

# check NAME EXPECTED ACTUAL  (string equality)
check() {
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected '$2', got '$3')"; fi
}

# check_ne NAME NOT_EXPECTED ACTUAL
check_ne() {
  if [ "$2" != "$3" ]; then ok "$1"; else bad "$1 (should not be '$2')"; fi
}

# A python3 that cannot start inside the cage makes a whole batch of tests
# fail for one reason, so say it up front instead of leaving bare mismatches.
if [ -z "$PYTHON" ] ||
   ! $CAGED $RO_PY -- "$PYTHON" -c 'pass' >/dev/null 2>&1; then
  printf 'WARN - python3 (%s) does not run inside the cage; the python-based\n' \
    "${PYTHON:-not found}" >&2
  printf '       tests will fail. Set PYTHON=/path/to/python3 to override.\n' >&2
fi

# The namespace options (--loopback-only, --private-tmp, --private-shm) need
# unprivileged user namespaces, and a usable /proc to write the id maps. A host
# that forbids them (kernel.unprivileged_userns_clone = 0, AppArmor on Ubuntu
# 23.10+) cannot run these tests at all, and neither can a caged running inside
# another sandbox that denies /proc. Probe once, so one environmental cause does
# not look like a dozen broken tests.
USER_NS=1
if ! CAGED_DISABLE_WARNINGS=1 $CAGED $RO --loopback-only -- true >/dev/null 2>&1; then
  USER_NS=0
  printf 'WARN - user namespaces are unavailable; the --loopback-only,\n' >&2
  printf '       --private-tmp and --private-shm tests will be skipped.\n' >&2
fi

# skip_no_userns NAME  (returns 1 when the test must not run)
skip_no_userns() {
  if [ "$USER_NS" -eq 0 ]; then
    ok "$1 (skipped: user namespaces unavailable)"
    return 1
  fi
  return 0
}

# --private-proc builds a pid namespace and mounts a fresh procfs over /proc.
# Only the PID 1 of a pid namespace can mount a procfs, and a PID 1 ignores the
# default signal actions, so the command cannot be that PID 1: the shim is PID
# 1, the command is PID 2, and the shim forwards the signals. It needs the same
# unprivileged user namespace as the other namespace options.
PRIVATE_PROC=1
if [ "$USER_NS" -eq 0 ] ||
   ! CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-proc -- true >/dev/null 2>&1; then
  PRIVATE_PROC=0
  printf 'WARN - --private-proc is unavailable; its tests will be skipped.\n' >&2
fi

# skip_no_private_proc NAME  (returns 1 when the test must not run)
skip_no_private_proc() {
  if [ "$PRIVATE_PROC" -eq 0 ]; then
    ok "$1 (skipped: --private-proc unavailable)"
    return 1
  fi
  return 0
}

# Creates a socket from inside the cage and prints "created" or the errno of
# the failure. $1 = extra caged flags, $2 = python expression creating it.
socket_probe() {
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY $1 -- "$PYTHON" -c "
import socket
try:
    $2
except OSError as e:
    print(e.errno)
else:
    print('created')
" 2>&1
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT


test_read_file_allowed() {
  printf 'hello\n' > "$work/readable.txt"
  out=$($CAGED $RO --ro "$work/readable.txt" -- cat "$work/readable.txt" 2>/dev/null)
  rc=$?
  check "read allowed with --ro file" 0 "$rc"
  check "--ro file yields the content" "hello" "$out"
}

test_read_outside_denied() {
  mkdir -p "$work/outside"
  printf 'secret\n' > "$work/outside/secret.txt"
  $CAGED $RO -- cat "$work/outside/secret.txt" >/dev/null 2>&1
  check_ne "read denied outside granted trees" 0 $?
}

test_ro_file_does_not_grant_sibling() {
  printf 'hello\n' > "$work/readable.txt"
  printf 'other\n' > "$work/other.txt"
  $CAGED $RO --ro "$work/readable.txt" -- cat "$work/other.txt" >/dev/null 2>&1
  check_ne "--ro file does not grant its sibling" 0 $?
}

test_ro_file_does_not_grant_parent() {
  printf 'hello\n' > "$work/readable.txt"
  mkdir -p "$work/outside"
  printf 'secret\n' > "$work/outside/secret.txt"
  $CAGED $RO --ro "$work/readable.txt" -- cat "$work/outside/secret.txt" >/dev/null 2>&1
  check_ne "--ro file does not grant the parent dir" 0 $?
}

test_multiple_ro_are_honoured() {
  $CAGED $RO -- ls /usr >/dev/null 2>&1
  check "multiple --ro are honoured" 0 $?
}

test_write_inside_rw_allowed() {
  mkdir -p "$work/rw"
  $CAGED $RO --rw "$work/rw" -- sh -c "echo data > '$work/rw/created.txt'" 2>/dev/null
  check "write allowed inside --rw" 0 $?
  if [ -f "$work/rw/created.txt" ]; then
    ok "--rw actually created the file"
  else
    bad "--rw actually created the file"
  fi
}

test_write_inside_ro_denied() {
  mkdir -p "$work/rw"
  $CAGED $RO --ro "$work/rw" -- sh -c "echo data > '$work/rw/denied.txt'" 2>/dev/null
  check_ne "write denied inside --ro" 0 $?
}

test_write_outside_rw_denied() {
  mkdir -p "$work/rw" "$work/outside"
  $CAGED $RO --rw "$work/rw" -- sh -c "echo data > '$work/outside/x.txt'" 2>/dev/null
  check_ne "write denied outside --rw" 0 $?
}

test_remove_inside_rw_allowed() {
  mkdir -p "$work/rw"
  printf 'x\n' > "$work/rw/todelete.txt"
  $CAGED $RO --rw "$work/rw" -- rm "$work/rw/todelete.txt" 2>/dev/null
  check "remove allowed inside --rw" 0 $?
  if [ -f "$work/rw/todelete.txt" ]; then
    bad "--rw actually removed the file"
  else
    ok "--rw actually removed the file"
  fi
}


test_append_rw_file_allowed() {
  printf 'base\n' > "$work/file.log"
  $CAGED $RO --rw "$work/file.log" -- sh -c "echo more >> '$work/file.log'" 2>/dev/null
  check "append allowed with --rw file" 0 $?
  if grep -q more "$work/file.log"; then
    ok "--rw file was appended"
  else
    bad "--rw file was appended"
  fi
}

test_write_ro_file_denied() {
  printf 'hello\n' > "$work/readable.txt"
  $CAGED $RO --ro "$work/readable.txt" -- sh -c "echo x >> '$work/readable.txt'" 2>/dev/null
  check_ne "write denied with --ro file" 0 $?
}


test_ro_without_value_exits_2() {
  $CAGED --ro 2>/dev/null
  check "--ro without value exits 2" 2 $?
}

test_rw_without_value_exits_2() {
  $CAGED --rw 2>/dev/null
  check "--rw without value exits 2" 2 $?
}

test_unknown_option_exits_2() {
  $CAGED --bogus 2>/dev/null
  check "unknown option exits 2" 2 $?
}

test_missing_separator_exits_2() {
  $CAGED --ro /usr 2>/dev/null
  check "missing -- exits 2" 2 $?
}

test_empty_command_exits_2() {
  $CAGED --ro /usr -- 2>/dev/null
  check "empty command after -- exits 2" 2 $?
}

test_no_arguments_exits_2() {
  err=$($CAGED 2>&1 >/dev/null)
  check "no arguments exits 2" 2 $?
  case "$err" in
  *"usage: caged"*) ok "no arguments prints the help" ;;
  *) bad "no arguments prints the help" ;;
  esac
}


test_nonexistent_path_exits_125() {
  $CAGED --ro /no/such/path -- true 2>/dev/null
  check "nonexistent path exits 125" 125 $?
}

test_missing_program_exits_125() {
  $CAGED $RO -- /nonexistent/prog 2>/dev/null
  check "missing program path exits 125" 125 $?
}

test_unknown_command_exits_125() {
  $CAGED $RO -- no_such_command_xyz 2>/dev/null
  check "unknown command exits 125" 125 $?
}


# signalling a process outside the sandbox is denied unless the signal scope
# is allowed with --allow-scoped-signal
test_scope_signal_denied_by_default() {
  sleep 30 &
  victim=$!
  $CAGED $RO -- sh -c "kill -0 $victim" 2>/dev/null
  rc=$?
  kill "$victim" 2>/dev/null
  wait "$victim" 2>/dev/null
  check_ne "signal to outside process denied by default" 0 $rc
}

test_scope_signal_allowed_with_flag() {
  sleep 30 &
  victim=$!
  $CAGED $RO --allow-scoped-signal -- sh -c "kill -0 $victim" 2>/dev/null
  rc=$?
  kill "$victim" 2>/dev/null
  wait "$victim" 2>/dev/null
  check "signal allowed with --allow-scoped-signal" 0 $rc
}

# connecting to an abstract unix socket outside the sandbox is denied unless
# the abstract unix scope is allowed with --allow-scoped-abstract-unix
start_abs_server() {
  "$PYTHON" -c "
import socket, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind('\0$1')
s.listen(1)
time.sleep(30)
" >/dev/null 2>&1 &
  echo $!
}

test_scope_abstract_unix_denied_by_default() {
  name="caged-abs-$$-dd"
  srv=$(start_abs_server "$name")
  sleep 1
  $CAGED $RO_PY -- "$PYTHON" -c "
import socket, sys
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect('\0$name')
except PermissionError:
    sys.exit(3)
except OSError:
    sys.exit(4)
sys.exit(0)
" 2>/dev/null
  rc=$?
  kill "$srv" 2>/dev/null
  wait "$srv" 2>/dev/null
  check "abstract unix connect denied by default" 3 "$rc"
}

test_scope_abstract_unix_allowed_with_flag() {
  name="caged-abs-$$-ok"
  srv=$(start_abs_server "$name")
  sleep 1
  $CAGED $RO_PY --allow-unix-sockets --allow-scoped-abstract-unix -- "$PYTHON" -c "
import socket, sys
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect('\0$name')
except OSError:
    sys.exit(3)
sys.exit(0)
" 2>/dev/null
  rc=$?
  kill "$srv" 2>/dev/null
  wait "$srv" 2>/dev/null
  check "abstract unix connect allowed with --allow-scoped-abstract-unix" 0 "$rc"
}


# starts a TCP server on 127.0.0.1 with an ephemeral port; sets TCP_PID/TCP_PORT
# used for the NET access tests
start_tcp_server() {
  portfile=$(mktemp)
  "$PYTHON" -c "
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 0))
s.listen(1)
open('$portfile', 'w').write(str(s.getsockname()[1]))
s.settimeout(30)
try:
    s.accept()
except Exception:
    pass
" >/dev/null 2>&1 &
  TCP_PID=$!
  i=0
  while [ ! -s "$portfile" ] && [ "$i" -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
  done
  TCP_PORT=$(cat "$portfile")
  rm -f "$portfile"
}

stop_tcp_server() {
  kill "$TCP_PID" 2>/dev/null
  wait "$TCP_PID" 2>/dev/null
}

# connects from inside the sandbox; $1 = net flags (may be empty), $2 = port
# exit 3 = PermissionError (denied), exit 4 = other error, exit 0 = connected
tcp_connect_rc() {
  $CAGED $RO_PY $1 -- "$PYTHON" -c "
import socket, sys
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(('127.0.0.1', $2))
except PermissionError:
    sys.exit(3)
except OSError:
    sys.exit(4)
sys.exit(0)
" 2>/dev/null
}

# binds to an ephemeral port from inside the sandbox; $1 = net flags
# exit 3 = PermissionError (denied), exit 4 = other error, exit 0 = bound
tcp_bind_rc() {
  $CAGED $RO_PY $1 -- "$PYTHON" -c "
import socket, sys
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('127.0.0.1', 0))
except PermissionError:
    sys.exit(3)
except OSError:
    sys.exit(4)
sys.exit(0)
" 2>/dev/null
}

test_net_connect_denied_by_default() {
  start_tcp_server
  tcp_connect_rc "" "$TCP_PORT"
  rc=$?
  stop_tcp_server
  check "tcp connect denied by default" 3 "$rc"
}

test_net_connect_allowed_by_port() {
  start_tcp_server
  tcp_connect_rc "--allow-network-sockets --allow-connect-port $TCP_PORT" "$TCP_PORT"
  rc=$?
  stop_tcp_server
  check "tcp connect allowed with --allow-connect-port" 0 "$rc"
}

test_net_connect_allowed_general() {
  start_tcp_server
  tcp_connect_rc "--allow-network-sockets --allow-connect-tcp" "$TCP_PORT"
  rc=$?
  stop_tcp_server
  check "tcp connect allowed with --allow-connect-tcp" 0 "$rc"
}

test_net_bind_denied_by_default() {
  tcp_bind_rc ""
  rc=$?
  check "tcp bind denied by default" 3 "$rc"
}

test_net_bind_allowed_by_port() {
  tcp_bind_rc "--allow-network-sockets --allow-bind-port 0"
  rc=$?
  check "tcp bind allowed with --allow-bind-port 0" 0 "$rc"
}

test_net_bind_allowed_general() {
  tcp_bind_rc "--allow-network-sockets --allow-bind-tcp"
  rc=$?
  check "tcp bind allowed with --allow-bind-tcp" 0 "$rc"
}

# Socket families: these exercise the seccomp filter against the real kernel,
# not just its pseudo code. The expected errno is 13 (EACCES) throughout. That
# matters: outside the cage SOCK_RAW and AF_PACKET fail with EPERM (1), so a
# 13 here can only come from the filter.

# AF_PACKET is outside the family allowlist, so it is denied either way
test_af_packet_is_denied() {
  out=$(socket_probe "" "socket.socket(socket.AF_PACKET, socket.SOCK_RAW)")
  check "AF_PACKET is denied" 13 "$out"
  out=$(socket_probe "--allow-network-sockets --allow-unix-sockets" \
        "socket.socket(socket.AF_PACKET, socket.SOCK_RAW)")
  check "AF_PACKET stays denied with every family allowed" 13 "$out"
}

# the raw rule is only observable once the family itself is released
test_sock_raw_is_denied() {
  out=$(socket_probe "--allow-network-sockets" \
        "socket.socket(socket.AF_INET, socket.SOCK_RAW)")
  check "SOCK_RAW is denied even with --allow-network-sockets" 13 "$out"
  out=$(socket_probe "--allow-network-sockets" \
        "socket.socket(socket.AF_INET6, socket.SOCK_RAW)")
  check "AF_INET6 SOCK_RAW is denied" 13 "$out"
  # control: a non-raw socket in the same family is created
  out=$(socket_probe "--allow-network-sockets" \
        "socket.socket(socket.AF_INET, socket.SOCK_STREAM)")
  check "TCP socket is created once the family is allowed" created "$out"
}

# SOCK_CLOEXEC lives in the high bits of the type argument, so a plain
# equality check would let it through; the mask is what makes this pass
test_sock_raw_cloexec_is_denied() {
  out=$(socket_probe "--allow-network-sockets" \
        "socket.socket(socket.AF_INET, socket.SOCK_RAW | socket.SOCK_CLOEXEC)")
  check "SOCK_RAW|SOCK_CLOEXEC is denied" 13 "$out"
}

# UDP is denied by the family rule, not by the Landlock port rules (which only
# govern TCP)
test_udp_socket_is_denied() {
  out=$(socket_probe "" "socket.socket(socket.AF_INET, socket.SOCK_DGRAM)")
  check "UDP is denied by default" 13 "$out"
  out=$(socket_probe "--allow-network-sockets" \
        "socket.socket(socket.AF_INET, socket.SOCK_DGRAM)")
  check "UDP is created with --allow-network-sockets" created "$out"
}

# NETLINK_USERSOCK is an IPC channel and is always denied; other netlink
# protocols must survive, or getifaddrs()/if_nameindex() break
test_netlink_usersock_is_denied() {
  out=$(socket_probe "--allow-network-sockets" \
        "socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 2)")
  check "NETLINK_USERSOCK is denied" 13 "$out"
  out=$(socket_probe "--allow-network-sockets" \
        "socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)")
  check "NETLINK_ROUTE is still created" created "$out"
}

test_unix_socket_is_denied() {
  out=$(socket_probe "" "socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)")
  check "AF_UNIX is denied by default" 13 "$out"
  out=$(socket_probe "--allow-unix-sockets" \
        "socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)")
  check "AF_UNIX is created with --allow-unix-sockets" created "$out"
}

# the catch-all rule: a family number above this build's AF_MAX fails with
# EACCES, not with the kernel's EAFNOSUPPORT (97)
test_family_above_af_max_is_denied() {
  out=$(socket_probe "--allow-network-sockets --allow-unix-sockets" \
        "socket.socket(999, socket.SOCK_STREAM)")
  check "family above AF_MAX is denied" 13 "$out"
}

# the practical claim from RISKS.md: the daemon outside the cage is not
# reachable from inside it
test_docker_sock_is_unreachable() {
  if [ ! -S /run/docker.sock ]; then
    ok "docker.sock is unreachable (skipped: no /run/docker.sock)"
    return
  fi
  out=$(socket_probe "" \
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect('/run/docker.sock')")
  check "docker.sock is unreachable from the cage" 13 "$out"
}

# --loopback-only is topology, not a filter: the sandbox builds a network
# namespace with nothing but loopback in it, so an external address does not
# get denied, it does not exist. The errno is therefore ENETUNREACH (101), not
# the EACCES (13) of a seccomp rule -- that contrast is the point of these
# tests. Client and server both run inside the same cage: from the outside
# this namespace has no address at all.

# the combination that makes loopback usable: the namespace, the socket
# family and both TCP directions
LOOPBACK_OK="--loopback-only --allow-network-sockets --allow-connect-tcp --allow-bind-tcp"

test_loopback_only_connect() {
  if ! skip_no_userns "loopback-only: loopback is reachable inside the sandbox"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY $LOOPBACK_OK -- "$PYTHON" -c "
import socket, sys
try:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(('127.0.0.1', 0))
    srv.listen(1)
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.connect(srv.getsockname())
except OSError as e:
    print(e.errno)
else:
    print('connected')
" 2>&1)
  check "loopback-only: loopback is reachable inside the sandbox" connected "$out"
}

# the same command without the namespace reaches the host's localhost, so a
# 101 below can only come from the namespace
test_loopback_only_blocks_outbound_tcp() {
  if ! skip_no_userns "loopback-only: outbound TCP fails with ENETUNREACH"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY $LOOPBACK_OK -- "$PYTHON" -c "
import socket
try:
    socket.create_connection(('1.1.1.1', 443), timeout=5)
except OSError as e:
    print(e.errno)
else:
    print('connected')
" 2>&1)
  check "loopback-only: outbound TCP fails with ENETUNREACH" 101 "$out"
}

# UDP is the case no other layer covers: with --allow-network-sockets it is
# open for the whole internet, because Landlock only governs TCP. Here the
# namespace closes it without a rule.
test_loopback_only_blocks_outbound_udp() {
  if ! skip_no_userns "loopback-only: outbound UDP fails with ENETUNREACH"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY $LOOPBACK_OK -- "$PYTHON" -c "
import socket
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b'x', ('1.1.1.1', 53))
except OSError as e:
    print(e.errno)
else:
    print('sent')
" 2>&1)
  check "loopback-only: outbound UDP fails with ENETUNREACH" 101 "$out"
}

# a fresh network namespace starts with lo down; the sandbox brings it up
test_loopback_only_keeps_lo_up() {
  if ! skip_no_userns "loopback-only: lo is up inside the sandbox"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY $LOOPBACK_OK -- "$PYTHON" -c "
import fcntl, socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
# struct ifreq is 40 bytes and the kernel copies the whole thing back, so the
# request has to be that long or the copy runs past the buffer. unpack_from
# then reads only the 16sH prefix (name + flags); the rest is the union, which
# SIOCGIFFLAGS does not touch.
req = struct.pack('16sH', b'lo', 0).ljust(40, b'\x00')
flags = struct.unpack_from('16sH', fcntl.ioctl(s, 0x8913, req))[1]
up = bool(flags & 0x1)          # IFF_UP
loopback = bool(flags & 0x8)    # IFF_LOOPBACK
print('up' if up and loopback else 'down (0x%x)' % flags)
" 2>&1)
  check "loopback-only: lo is up inside the sandbox" up "$out"
}

# the flag is topology only: it does not release the socket families
test_loopback_only_keeps_families_denied() {
  if ! skip_no_userns "loopback-only does not release AF_INET"; then
    return
  fi
  out=$(socket_probe "--loopback-only" \
        "socket.socket(socket.AF_INET, socket.SOCK_STREAM)")
  check "loopback-only does not release AF_INET" 13 "$out"
}

# the sandbox did not lose the ability to create a namespace: what it lost is
# the right to make a second one
test_loopback_only_still_denies_unshare() {
  if ! skip_no_userns "loopback-only: the command cannot create a user namespace"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY $LOOPBACK_OK -- "$PYTHON" -c "
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.unshare.argtypes = [ctypes.c_int]
libc.unshare.restype = ctypes.c_int
r = libc.unshare(0x10000000)
print(r, ctypes.get_errno())
" 2>/dev/null)
  check "loopback-only: the command cannot create a user namespace" "-1 38" "$out"
}

# --private-tmp is a mount namespace, not a filter: /tmp inside the cage is a
# fresh tmpfs (or the bind of a directory), so the host's /tmp is invisible from
# inside and the sandbox's is invisible from outside. --rw /tmp then grants the
# private directory, not the shared one -- which is the whole point.

# --- --forward-port -------------------------------------------------------
# A port of the host is published inside the sandbox network namespace. The
# service runs outside the cage, on the host loopback, and the command reaches
# it as its own 127.0.0.1; a port that was not listed does not exist there, so
# the connect is refused (111) instead of denied (13).

# Starts a one-shot TCP service on the host and leaves its pid in srv_pid. The
# ephemeral port it got is written to the file in $1.
spawn_host_service() {
  $PYTHON -c "
import socket
s = socket.socket()
s.bind(('127.0.0.1', 0))
s.listen(1)
print(s.getsockname()[1], flush=True)
c, _ = s.accept()
c.recv(64)
c.sendall(b'pong')
c.close()
s.close()
" > "$1" &
  srv_pid=$!
}

# Waits for the service of spawn_host_service to print its port.
wait_for_port() {
  i=0
  while [ ! -s "$1" ] && [ "$i" -lt 200 ]; do
    sleep 0.05
    i=$((i + 1))
  done
  cat "$1"
}

test_forward_port_reaches_the_host() {
  if ! skip_no_userns "forward-port: the listed host port answers inside"; then
    return
  fi
  spawn_host_service "$work/fwd.port"
  fwd_pid=$srv_pid
  spawn_host_service "$work/other.port"
  other_pid=$srv_pid
  fwd=$(wait_for_port "$work/fwd.port")
  other=$(wait_for_port "$work/other.port")

  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY --loopback-only \
        --allow-network-sockets --allow-connect-port "$fwd" \
        --forward-port "$fwd" -- "$PYTHON" -c "
import socket
c = socket.create_connection(('127.0.0.1', $fwd), timeout=5)
c.sendall(b'ping')
print(c.recv(64).decode())
" 2>&1)
  check "forward-port: the listed host port answers inside" pong "$out"

  # the other service is listening on the host too, and the Landlock grant for
  # its port is there: a 111 can only come from the namespace
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY --loopback-only \
        --allow-network-sockets --allow-connect-port "$other" \
        --allow-connect-port "$fwd" --forward-port "$fwd" -- "$PYTHON" -c "
import socket
try:
    socket.create_connection(('127.0.0.1', $other), timeout=2)
except OSError as e:
    print(e.errno)
else:
    print('connected')
" 2>&1)
  check "forward-port: a port that was not listed is not published" 111 "$out"

  kill "$other_pid" 2>/dev/null
  wait "$fwd_pid" 2>/dev/null
}

# Without a namespace of its own the listener would land on the host loopback,
# where it either collides with the real service or shadows it.
test_forward_port_needs_the_namespace() {
  $CAGED --forward-port 8080 -- true >/dev/null 2>&1
  check "forward-port without --loopback-only is a usage error" 2 $?
}

# --- --private-proc -------------------------------------------------------
# The PID 1 mounts the procfs and forks the command, so the command is PID 2
# and /proc/self points to it. The option grants read on /proc by itself: the
# mount replaces the directory that grant resolves against.

test_private_proc_command_is_pid2() {
  if ! skip_no_private_proc "private-proc: the command is PID 2 of its namespace"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY --private-proc -- "$PYTHON" -c "
import os
print(os.getpid(), os.readlink('/proc/self'))
" 2>&1)
  check "private-proc: the command is PID 2 of its namespace" "2 2" "$out"
}

# The shim is the parent of the command, and the pid inside the namespace is
# what /proc reports: not the host pid of the same process.
test_private_proc_status() {
  if ! skip_no_private_proc "private-proc: Pid 2, PPid 1, NSpid 2"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY --private-proc -- "$PYTHON" -c "
st = dict(line.split(':', 1) for line in open('/proc/self/status') if ':' in line)
print(st['Pid'].strip(), st['PPid'].strip(), st['NSpid'].strip())
" 2>&1)
  check "private-proc: Pid 2, PPid 1, NSpid 2" "2 1 2" "$out"
}

# A pid namespace renumbers from 1, so a pid of the host does not exist in
# this /proc: the namespace holds the shim and the command, nothing else.
test_private_proc_hides_host_pids() {
  if ! skip_no_private_proc "private-proc: the host's processes are not in /proc"; then
    return
  fi
  sleep 30 &
  host_pid=$!
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY --private-proc -- "$PYTHON" -c "
import os
pids = sorted(int(p) for p in os.listdir('/proc') if p.isdigit())
print(' '.join(str(p) for p in pids), os.path.exists('/proc/$host_pid'))
" 2>&1)
  kill "$host_pid" 2>/dev/null
  wait "$host_pid" 2>/dev/null
  check "private-proc: the host's processes are not in /proc" "1 2 False" "$out"
}

# /proc/self/maps is what valgrind and the sanitizers read, and it is the
# reason the option exists.
test_private_proc_maps_readable() {
  if ! skip_no_private_proc "private-proc: /proc/self/maps is readable"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY --private-proc -- "$PYTHON" -c "
data = open('/proc/self/maps').read()
print('ok' if data.strip() else 'empty')
" 2>&1)
  check "private-proc: /proc/self/maps is readable" ok "$out"
}

# The grant is /proc and nothing else.
test_private_proc_grants_only_proc() {
  if ! skip_no_private_proc "private-proc grants /proc and nothing else"; then
    return
  fi
  printf 'secret\n' > "$work/private-proc-secret.txt"
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-proc -- \
      cat "$work/private-proc-secret.txt" >/dev/null 2>&1
  check_ne "private-proc grants /proc and nothing else" 0 $?
}

# The mount is read-only. /proc/self/comm is a file the process may change, so
# a permission error would mean the mount is not what refuses it: the errno
# has to be EROFS (30).
test_private_proc_mount_is_read_only() {
  if ! skip_no_private_proc "private-proc: the private /proc is read-only"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY --private-proc --rw / -- \
        "$PYTHON" -c "
try:
    open('/proc/self/comm', 'w').write('x')
except OSError as e:
    print(e.errno)
else:
    print('written')
" 2>&1)
  check "private-proc: the private /proc is read-only" 30 "$out"
}

# The command's own exit status is what the caller sees.
test_private_proc_keeps_the_exit_status() {
  if ! skip_no_private_proc "private-proc: the command's exit status is kept"; then
    return
  fi
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-proc -- sh -c 'exit 7' 2>/dev/null
  check "private-proc: the command's exit status is kept" 7 $?
}

# A signal sent to the supervisor crosses two process boundaries: the
# supervisor forwards it to the PID 1, which forwards it to the command. The
# command's own trap is what proves the whole chain worked, since 7 is a status
# neither process of the cage produces by itself.
test_private_proc_sigterm_reaches_the_command() {
  if ! skip_no_private_proc "private-proc: SIGTERM reaches the command"; then
    return
  fi
  # The trap only runs while the shell is busy in a foreground command.
  # `sleep 30 & wait` would also do it, but dash redirects the stdin of a
  # background job from /dev/null, which the cage does not grant: the job dies
  # before the signal arrives and the shell exits 0.
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-proc -- \
      sh -c 'trap "exit 7" TERM; while :; do sleep 0.05; done' 2>/dev/null &
  cage=$!
  sleep 1
  kill -TERM "$cage" 2>/dev/null
  wait "$cage" 2>/dev/null
  check "private-proc: SIGTERM reaches the command" 7 $?
}

# Ctrl-C is the same path with SIGINT.
test_private_proc_sigint_reaches_the_command() {
  if ! skip_no_private_proc "private-proc: SIGINT reaches the command"; then
    return
  fi
  # Ctrl-C is the same path with SIGINT. --default-signal undoes the
  # disposition the test shell gives a background job: SIGINT ignored, which
  # survives exec and keeps the trap from being installed at all.
  env --default-signal=INT CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-proc -- \
      sh -c 'trap "exit 9" INT; while :; do sleep 0.05; done' 2>/dev/null &
  cage=$!
  sleep 1
  kill -INT "$cage" 2>/dev/null
  wait "$cage" 2>/dev/null
  check "private-proc: SIGINT reaches the command" 9 $?
}

# A command killed by a signal becomes 128 + N: neither the shim nor the
# supervisor can re-raise a signal against itself.
test_private_proc_signal_status() {
  if ! skip_no_private_proc "private-proc: a signal death becomes 128 + N"; then
    return
  fi
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-proc -- sleep 30 2>/dev/null &
  cage=$!
  sleep 1
  kill -TERM "$cage" 2>/dev/null
  wait "$cage" 2>/dev/null
  check "private-proc: a signal death becomes 128 + N" 143 $?
}

# Without the private mount a grant on /proc names the host's directory, where
# every process of the same uid has its environment readable.
test_ro_proc_without_private_proc_exits_2() {
  $CAGED --ro /proc -- true >/dev/null 2>&1
  check "--ro /proc without --private-proc exits 2" 2 $?
}

# The private mount is read-only, so a write grant on it says nothing.
test_rw_proc_with_private_proc_exits_2() {
  $CAGED --private-proc --rw /proc -- true >/dev/null 2>&1
  check "--rw /proc with --private-proc exits 2" 2 $?
}

test_mount_ro_proc_with_private_proc_exits_2() {
  $CAGED --private-proc --mount-ro /proc -- true >/dev/null 2>&1
  check "--mount-ro /proc with --private-proc exits 2" 2 $?
}

# /tmp is writable when it is granted
test_private_tmp_writes() {
  if ! skip_no_userns "private-tmp: /tmp is writable when granted"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-tmp --rw /tmp -- \
        sh -c 'echo hi > /tmp/x && cat /tmp/x' 2>&1)
  check "private-tmp: /tmp is writable when granted" hi "$out"
}

# a file the host put in /tmp does not exist inside the sandbox
test_private_tmp_hides_host_tmp() {
  if ! skip_no_userns "private-tmp: the host's /tmp is not visible inside"; then
    return
  fi
  host_file="/tmp/caged-private-tmp-host.$$"
  printf 'host\n' > "$host_file"
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-tmp --rw /tmp -- \
      cat "$host_file" >/dev/null 2>&1
  rc=$?
  rm -f "$host_file"
  check_ne "private-tmp: the host's /tmp is not visible inside" 0 "$rc"
}

# and the other direction: what the sandbox writes disappears with it
test_private_tmp_does_not_leak_to_host() {
  if ! skip_no_userns "private-tmp: writes stay inside the sandbox"; then
    return
  fi
  leak="/tmp/caged-private-tmp-leak.$$"
  rm -f "$leak"
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-tmp --rw /tmp -- \
      sh -c "echo leaked > $leak" >/dev/null 2>&1
  if [ -e "$leak" ]; then
    bad "private-tmp: writes stay inside the sandbox ($leak exists on the host)"
    rm -f "$leak"
  else
    ok "private-tmp: writes stay inside the sandbox"
  fi
}

# --private-tmp PATH binds PATH over /tmp: it is the same directory seen twice,
# so a file written inside shows up outside
test_private_tmp_bind_source() {
  if ! skip_no_userns "private-tmp: a bind source is shared with the sandbox"; then
    return
  fi
  mkdir -p "$work/shared"
  printf 'from-host\n' > "$work/shared/in.txt"
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-tmp "$work/shared" \
        --rw /tmp -- sh -c 'cat /tmp/in.txt && echo x > /tmp/out.txt' 2>&1)
  check "private-tmp: a bind source is shared with the sandbox" from-host "$out"
  if [ -f "$work/shared/out.txt" ]; then
    ok "private-tmp: what the sandbox writes reaches the bind source"
  else
    bad "private-tmp: what the sandbox writes reaches the bind source"
  fi
}

# the option does not grant anything by itself: without --rw /tmp the private
# directory is as unreachable as any other path
test_private_tmp_without_rw_is_denied() {
  if ! skip_no_userns "private-tmp does not grant /tmp"; then
    return
  fi
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-tmp -- \
      sh -c 'echo x > /tmp/x' >/dev/null 2>&1
  check_ne "private-tmp does not grant /tmp" 0 $?
}

# the tmpfs is capped: without a size the kernel would allow half of the RAM
test_private_tmp_tmpfs_size() {
  if ! skip_no_userns "private-tmp: the tmpfs is capped at 1 GiB"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO_PY --private-tmp -- \
        "$PYTHON" -c "
import os
st = os.statvfs('/tmp')
total = st.f_frsize * st.f_blocks
# 1 GiB, allowing for a kernel that rounds the size down to a page
print('ok' if 1000 * 1024 * 1024 <= total <= 1024 ** 3 else total)
" 2>&1)
  check "private-tmp: the tmpfs is capped at 1 GiB" ok "$out"
}

# --private-shm is the same mount namespace as --private-tmp, with a fresh
# tmpfs over /dev/shm: shared memory is a second world-writable exchange point,
# and --rw /dev/shm on the host reaches every other process of the session.

# /dev/shm is writable when it is granted
test_mount_ro() {
  if skip_no_userns "mount-ro: protects a subtree under --rw"; then
    mount_root=$(mktemp -d)
    mkdir "$mount_root/protected"
    CAGED_DISABLE_WARNINGS=1 $CAGED $RO --rw "$mount_root" \
      --mount-ro "$mount_root/protected" -- sh -c '
        if (printf blocked > "$1/protected/file"); then exit 1; fi
        printf allowed > "$1/sibling"
      ' sh "$mount_root" 2>/dev/null
    check "mount-ro: blocks only the protected subtree" 0 "$?"
    printf host > "$mount_root/protected/file"
    check "mount-ro: host can still write" 0 "$?"
    rm -rf "$mount_root"
  fi
}

test_private_shm_writes() {
  if ! skip_no_userns "private-shm: /dev/shm is writable when granted"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-shm --rw /dev/shm -- \
        sh -c 'echo hi > /dev/shm/x && cat /dev/shm/x' 2>&1)
  check "private-shm: /dev/shm is writable when granted" hi "$out"
}

# a file the host left in /dev/shm does not exist inside the sandbox
test_private_shm_hides_host_shm() {
  if ! skip_no_userns "private-shm: the host's /dev/shm is not visible inside"; then
    return
  fi
  host_file="/dev/shm/caged-private-shm-host.$$"
  if ! printf 'host\n' > "$host_file" 2>/dev/null; then
    ok "private-shm: hides the host's /dev/shm (skipped: host /dev/shm unwritable)"
    return
  fi
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-shm --rw /dev/shm -- \
      cat "$host_file" >/dev/null 2>&1
  rc=$?
  rm -f "$host_file"
  check_ne "private-shm: the host's /dev/shm is not visible inside" 0 "$rc"
}

# and the other direction: what the sandbox writes disappears with it
test_private_shm_does_not_leak_to_host() {
  if ! skip_no_userns "private-shm: writes stay inside the sandbox"; then
    return
  fi
  leak="/dev/shm/caged-private-shm-leak.$$"
  rm -f "$leak" 2>/dev/null
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-shm --rw /dev/shm -- \
      sh -c "echo leaked > $leak" >/dev/null 2>&1
  if [ -e "$leak" ]; then
    bad "private-shm: writes stay inside the sandbox ($leak exists on the host)"
    rm -f "$leak" 2>/dev/null
  else
    ok "private-shm: writes stay inside the sandbox"
  fi
}

# the option does not grant anything by itself
test_private_shm_without_rw_is_denied() {
  if ! skip_no_userns "private-shm does not grant /dev/shm"; then
    return
  fi
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-shm -- \
      sh -c 'echo x > /dev/shm/x' >/dev/null 2>&1
  check_ne "private-shm does not grant /dev/shm" 0 $?
}

# both private directories live in the same mount namespace
test_private_tmp_and_shm() {
  if ! skip_no_userns "private-tmp and private-shm share one mount namespace"; then
    return
  fi
  out=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO --private-tmp --private-shm \
        --rw /tmp --rw /dev/shm -- \
        sh -c 'echo a > /tmp/a && echo b > /dev/shm/b && cat /tmp/a /dev/shm/b')
  check "private-tmp and private-shm share one mount namespace" "a b" \
    "$(printf '%s' "$out" | tr '\n' ' ' | sed 's/ $//')"
}

test_sysv_ipc_denied() {
  $CAGED $RO -- ipcmk -M 1024 >/dev/null 2>&1
  check_ne "sysv IPC denied by default" 0 $?
}

test_sysv_ipc_allowed_with_flag() {
  out=$(LC_ALL=C $CAGED $RO --allow-sysv-ipc -- ipcmk -M 1024 2>/dev/null)
  rc=$?
  check "sysv IPC allowed with --allow-sysv-ipc" 0 "$rc"
  # ipcmk reports the new segment as the last field of its output
  id=$(printf '%s\n' "$out" | sed -n 's/.*: *//p')
  if [ -n "$id" ]; then
    ipcrm -m "$id" 2>/dev/null
    ok "sysv IPC segment was created"
  else
    bad "sysv IPC segment was created (output: '$out')"
  fi
}

# a descriptor inherited from outside the sandbox is closed before exec
test_inherited_fd_is_closed() {
  $CAGED $RO 9</dev/null -- sh -c 'cat <&9' >/dev/null 2>&1
  check_ne "inherited fd is closed" 0 $?
}

# --report-fd is the out-of-band channel for caged's own failures. The exit
# status space is shared with the command (caged execs it), so no status can be
# reserved: only the descriptor tells the two apart.
test_report_fd_silent_on_success() {
  : > "$work/report"
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --report-fd 9 -- true 9>"$work/report" 2>/dev/null
  rc=$?
  check "report-fd run succeeds" 0 "$rc"
  check "report-fd is empty on success" 0 "$(wc -c < "$work/report")"
}

# the status is the command's, and that is exactly why the descriptor exists:
# a command that legitimately exits 2 or 125 must not look like a caged failure
test_report_fd_silent_when_command_exits_like_caged() {
  for code in 2 125; do
    : > "$work/report"
    CAGED_DISABLE_WARNINGS=1 $CAGED $RO --report-fd 9 -- sh -c "exit $code" \
      9>"$work/report" 2>/dev/null
    rc=$?
    check "command exit $code stays the command's own" "$code" "$rc"
    check "report-fd is empty when only the command failed (exit $code)" 0 \
      "$(wc -c < "$work/report")"
  done
}

test_report_fd_carries_setup_failure() {
  : > "$work/report"
  CAGED_DISABLE_WARNINGS=1 $CAGED --ro /no/such/path --report-fd 9 -- true \
    9>"$work/report" 2>/dev/null
  rc=$?
  check "setup failure still exits 125" 125 "$rc"
  case "$(cat "$work/report")" in
  *"error allowing read access"*) ok "report-fd carries the setup error" ;;
  *) bad "report-fd carries the setup error ('$(cat "$work/report")')" ;;
  esac
}

# the descriptor is found before the options are parsed, so the mistake does
# not have to come after --report-fd
test_report_fd_carries_usage_error() {
  : > "$work/report"
  CAGED_DISABLE_WARNINGS=1 $CAGED --report-fd 9 --bogus 9>"$work/report" 2>/dev/null
  rc=$?
  check "usage error still exits 2" 2 "$rc"
  case "$(cat "$work/report")" in
  *"unknown option"*) ok "report-fd carries the usage error" ;;
  *) bad "report-fd carries the usage error ('$(cat "$work/report")')" ;;
  esac

  : > "$work/report"
  CAGED_DISABLE_WARNINGS=1 $CAGED --bogus --report-fd 9 9>"$work/report" 2>/dev/null
  check "usage error exits 2 with the flag last" 2 $?
  case "$(cat "$work/report")" in
  *"unknown option"*) ok "report-fd is honoured before the flag" ;;
  *) bad "report-fd is honoured before the flag ('$(cat "$work/report")')" ;;
  esac
}

# it is marked close-on-exec: the command never inherits the channel
test_report_fd_not_inherited() {
  CAGED_DISABLE_WARNINGS=1 $CAGED $RO --report-fd 9 -- sh -c 'cat <&9' \
    9>/dev/null >/dev/null 2>&1
  check_ne "the command does not inherit the report descriptor" 0 $?
}

# core dumps would write process memory wherever the confined process points
# its cwd
test_core_dump_disabled() {
  out=$($CAGED $RO -- sh -c 'ulimit -c' 2>/dev/null)
  check "core dump disabled" 0 "$out"
}

# --max-procs is passed through as RLIMIT_NPROC (dash has no `ulimit -u`)
test_max_procs_set() {
  out=$($CAGED $RO_PY --max-procs 32 -- "$PYTHON" -c \
        'import resource; print(resource.getrlimit(resource.RLIMIT_NPROC)[0])' 2>/dev/null)
  check "--max-procs is applied" 32 "$out"
}

# ptrace/io_uring need the same uid or no privilege at all, so seccomp is the
# layer that has to stop them. Both answer ENOSYS, the "not implemented"
# error, and the helpers below print "<ret> <errno>".
test_ptrace_is_denied() {
  out=$($CAGED $RO_PY -- "$PYTHON" -c "
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p,
                        ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
r = libc.ptrace(0, 0, None, None)
print(r, ctypes.get_errno())
" 2>/dev/null)
  check "ptrace denied with ENOSYS" "-1 38" "$out"
}

# 425 is io_uring_setup on every architecture with unified numbering
test_io_uring_is_denied() {
  out=$($CAGED $RO_PY -- "$PYTHON" -c "
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
params = ctypes.create_string_buffer(120)
r = libc.syscall(425, 2, params)
print(r, ctypes.get_errno())
" 2>/dev/null)
  check "io_uring_setup denied with ENOSYS" "-1 38" "$out"
}

# a new namespace would be a fresh view of the system: a mount namespace can
# overmount what Landlock granted, a user namespace hands out CAP_SYS_ADMIN.
# 0x10000000 is CLONE_NEWUSER.
test_unshare_is_denied() {
  out=$($CAGED $RO_PY -- "$PYTHON" -c "
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.unshare.argtypes = [ctypes.c_int]
libc.unshare.restype = ctypes.c_int
r = libc.unshare(0x10000000)
print(r, ctypes.get_errno())
" 2>/dev/null)
  check "unshare(CLONE_NEWUSER) denied with ENOSYS" "-1 38" "$out"
}

# mount() as a non-root user fails with EPERM, so 38 here can only come from
# the filter
test_mount_is_denied() {
  out=$($CAGED $RO_PY -- "$PYTHON" -c "
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                       ctypes.c_ulong, ctypes.c_void_p]
libc.mount.restype = ctypes.c_int
r = libc.mount(None, b'/nonexistent', None, 0, None)
print(r, ctypes.get_errno())
" 2>/dev/null)
  check "mount denied with ENOSYS" "-1 38" "$out"
}

# clone3 cannot be filtered by flag (its flags sit behind a pointer seccomp
# does not dereference), so the whole syscall is denied. 435 is clone3 on
# every architecture with unified numbering; an empty argument block is
# rejected with EINVAL by the kernel, so nothing is ever created here.
test_clone3_is_denied() {
  out=$($CAGED $RO_PY -- "$PYTHON" -c "
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
r = libc.syscall(435, None, 0)
print(r, ctypes.get_errno())
" 2>/dev/null)
  check "clone3 denied with ENOSYS" "-1 38" "$out"
}

# the filter is a denylist of syscalls, not a "deny everything": ordinary
# syscalls still work
test_ordinary_syscalls_still_work() {
  out=$($CAGED $RO_PY -- "$PYTHON" -c "import os; print(os.getpid() > 0)" 2>/dev/null)
  check "ordinary syscalls still work" True "$out"
}

# The environment is cleared by default: a caller's secrets do not reach the
# command, while PATH/HOME/LANG and the LC_* categories survive. The `env`
# binary is used instead of python, which injects LC_CTYPE into os.environ.
test_env_is_cleared_by_default() {
  out=$(FOO=secret SSH_AUTH_SOCK=/run/user/1000/agent \
        CAGED_DISABLE_WARNINGS=1 $CAGED $RO -- env 2>/dev/null |
        grep -c '^\(FOO\|SSH_AUTH_SOCK\)=')
  check "secrets are not inherited by default" 0 "$out"
}

test_env_keeps_path_and_locale() {
  out=$(PATH=/usr/bin:/bin LANG=pt_BR.UTF-8 LC_ALL=pt_BR.UTF-8 \
        CAGED_DISABLE_WARNINGS=1 $CAGED $RO -- env 2>/dev/null |
        grep '^\(PATH\|LANG\|LC_ALL\)=' | sort | tr '\n' ' ')
  check "PATH and the locale survive by default" \
        "LANG=pt_BR.UTF-8 LC_ALL=pt_BR.UTF-8 PATH=/usr/bin:/bin " "$out"
}

test_keep_env_inherits_all() {
  out=$(FOO=secret CAGED_DISABLE_WARNINGS=1 $CAGED $RO --keep-env -- env 2>/dev/null |
        grep '^FOO=')
  check "--keep-env inherits the caller's environment" "FOO=secret" "$out"
}

test_env_flag_sets_variable() {
  out=$(FOO=old CAGED_DISABLE_WARNINGS=1 $CAGED $RO --env FOO=new -- env 2>/dev/null |
        grep '^FOO=')
  check "--env sets the variable" "FOO=new" "$out"
}

test_env_flag_overrides_without_duplicating() {
  out=$(FOO=old CAGED_DISABLE_WARNINGS=1 \
        $CAGED $RO --keep-env --env FOO=new -- env 2>/dev/null | grep -c '^FOO=')
  check "--env overrides without duplicating" 1 "$out"
}

# restrict-self flags ar for abi >= 7. On my system it is abi 6, so what I
# test here is that the flags don't break the caged run. Warnings will show
# the user what is not enabled due to kernel version.
test_restrict_flags_accepted() {
  $CAGED $RO --log-same-exec-off --log-new-exec-on --log-subdomains-off --tsync \
    -- true 2>/dev/null
  check "restrict-self flags are accepted" 0 $?
}

# --tsync reaches the seccomp layer too: the filter is loaded with the TSYNC
# attribute, and if the kernel refused it the setup would fail with exit 125.
test_tsync_applies_seccomp() {
  out=$(socket_probe "--tsync" "socket.socket(socket.AF_INET, socket.SOCK_DGRAM)")
  check "--tsync keeps the seccomp filter in force" 13 "$out"
}

# on an old kernel stderr carries the warnings; on a recent enough kernel
# there is simply nothing to warn about (both are fine)
test_warnings_printed_by_default() {
  err=$($CAGED $RO -- true 2>&1 >/dev/null)
  case "$err" in
  "") ok "no ABI warnings on a recent kernel" ;;
  *"caged: warning"*) ok "unsupported features are warned about by default" ;;
  *) bad "unexpected warning output '$err'" ;;
  esac
}

test_warnings_disabled_by_env() {
  base=$($CAGED $RO -- true 2>&1 >/dev/null)
  err=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO -- true 2>&1 >/dev/null)
  check "CAGED_DISABLE_WARNINGS=1 silences the warnings" "" "$err"
  if [ -n "$base" ]; then
    ok "warnings were present by default and got suppressed"
  fi
}

# --require-abi turns the ABI warning into a hard failure: a floor the kernel
# cannot meet must fail before the sandbox is built.
test_require_abi_unmet_exits_125() {
  err=$(CAGED_DISABLE_WARNINGS=1 $CAGED $RO --require-abi 99 -- true 2>&1 >/dev/null)
  check "--require-abi above the kernel ABI exits 125" 125 $?
  case "$err" in
  *"Landlock ABI"*"required"*) ok "--require-abi reports both numbers" ;;
  *) bad "--require-abi reports both numbers ('$err')" ;;
  esac
}

test_require_abi_met_runs() {
  $CAGED $RO --require-abi 1 -- true 2>/dev/null
  check "--require-abi 1 is satisfied by any kernel" 0 $?
}

test_help_long() {
  out=$($CAGED --help 2>/dev/null)
  check "--help exits 0" 0 $?
  case "$out" in
  "usage: caged"*) ok "--help prints the usage line" ;;
  *) bad "--help prints the usage line" ;;
  esac
}

test_help_short() {
  out=$($CAGED -h 2>/dev/null)
  check "-h exits 0" 0 $?
  case "$out" in
  "usage: caged"*) ok "-h prints the usage line" ;;
  *) bad "-h prints the usage line" ;;
  esac
}

main() {
  test_read_file_allowed
  test_read_outside_denied
  test_ro_file_does_not_grant_sibling
  test_ro_file_does_not_grant_parent
  test_multiple_ro_are_honoured
  test_write_inside_rw_allowed
  test_write_inside_ro_denied
  test_write_outside_rw_denied
  test_remove_inside_rw_allowed
  test_append_rw_file_allowed
  test_write_ro_file_denied
  test_ro_without_value_exits_2
  test_rw_without_value_exits_2
  test_unknown_option_exits_2
  test_missing_separator_exits_2
  test_empty_command_exits_2
  test_no_arguments_exits_2
  test_nonexistent_path_exits_125
  test_missing_program_exits_125
  test_unknown_command_exits_125

  test_scope_signal_denied_by_default
  test_scope_signal_allowed_with_flag
  test_scope_abstract_unix_denied_by_default
  test_scope_abstract_unix_allowed_with_flag

  test_net_connect_denied_by_default
  test_net_connect_allowed_by_port
  test_net_connect_allowed_general
  test_net_bind_denied_by_default
  test_net_bind_allowed_by_port
  test_net_bind_allowed_general

  test_af_packet_is_denied
  test_sock_raw_is_denied
  test_sock_raw_cloexec_is_denied
  test_udp_socket_is_denied
  test_netlink_usersock_is_denied
  test_unix_socket_is_denied
  test_family_above_af_max_is_denied
  test_docker_sock_is_unreachable

  test_loopback_only_connect
  test_loopback_only_blocks_outbound_tcp
  test_loopback_only_blocks_outbound_udp
  test_loopback_only_keeps_lo_up
  test_loopback_only_keeps_families_denied
  test_loopback_only_still_denies_unshare

  test_forward_port_reaches_the_host
  test_forward_port_needs_the_namespace

  test_private_proc_command_is_pid2
  test_private_proc_status
  test_private_proc_hides_host_pids
  test_private_proc_maps_readable
  test_private_proc_grants_only_proc
  test_private_proc_mount_is_read_only
  test_private_proc_keeps_the_exit_status
  test_private_proc_sigterm_reaches_the_command
  test_private_proc_sigint_reaches_the_command
  test_private_proc_signal_status
  test_ro_proc_without_private_proc_exits_2
  test_rw_proc_with_private_proc_exits_2
  test_mount_ro_proc_with_private_proc_exits_2

  test_private_tmp_writes
  test_private_tmp_hides_host_tmp
  test_private_tmp_does_not_leak_to_host
  test_private_tmp_bind_source
  test_private_tmp_without_rw_is_denied
  test_private_tmp_tmpfs_size
  test_mount_ro
  test_private_shm_writes
  test_private_shm_hides_host_shm
  test_private_shm_does_not_leak_to_host
  test_private_shm_without_rw_is_denied
  test_private_tmp_and_shm

  test_sysv_ipc_denied
  test_sysv_ipc_allowed_with_flag

  test_inherited_fd_is_closed
  test_core_dump_disabled
  test_max_procs_set

  test_report_fd_silent_on_success
  test_report_fd_silent_when_command_exits_like_caged
  test_report_fd_carries_setup_failure
  test_report_fd_carries_usage_error
  test_report_fd_not_inherited

  test_ptrace_is_denied
  test_io_uring_is_denied
  test_unshare_is_denied
  test_mount_is_denied
  test_clone3_is_denied
  test_ordinary_syscalls_still_work

  test_env_is_cleared_by_default
  test_env_keeps_path_and_locale
  test_keep_env_inherits_all
  test_env_flag_sets_variable
  test_env_flag_overrides_without_duplicating

  test_restrict_flags_accepted
  test_tsync_applies_seccomp

  test_warnings_printed_by_default
  test_require_abi_unmet_exits_125
  test_require_abi_met_runs
  test_warnings_disabled_by_env

  test_help_long
  test_help_short

  printf '\n%d passed, %d failed\n' "$pass" "$fail"
  [ "$fail" -eq 0 ]
}

main
