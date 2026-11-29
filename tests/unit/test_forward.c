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
  The --forward-port relay. Unlike the rest of the suite, most of it runs over
  real descriptors: a relay of descriptors cannot be told apart from a fake one.
  The fakes in fake_syscalls.c delegate to the kernel and only fail when the
  test asks for it.
*/

#define _GNU_SOURCE

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include "fake_syscalls.h"
#include "../../caged_internal.h"

/* A listener on 127.0.0.1 with an ephemeral port, and the port it got. */
static int listen_loopback(unsigned short *port) {
  struct sockaddr_in addr = {0};
  socklen_t len = sizeof addr;
  int fd = socket(AF_INET, SOCK_STREAM, 0);

  assert(fd >= 0);
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  assert(bind(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
  assert(listen(fd, 8) == 0);
  assert(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
  *port = ntohs(addr.sin_port);
  return fd;
}

static int connect_loopback(unsigned short port) {
  struct sockaddr_in addr = {0};
  int fd = socket(AF_INET, SOCK_STREAM, 0);

  assert(fd >= 0);
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  assert(connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
  return fd;
}

/* A proxy holding nothing: the starting point of most cases. */
static void proxy_init(struct caged_forward_proxy *proxy) {
  memset(proxy, 0, sizeof *proxy);
  for (int k = 0; k < CAGED_FORWARD_MAX_CONN; k++) {
    for (int d = 0; d < 2; d++) {
      proxy->conns[k].sock[d] = -1;
      proxy->conns[k].pipe_fd[d][0] = -1;
      proxy->conns[k].pipe_fd[d][1] = -1;
    }
  }
}

/* An empty connection slot. */
static void conn_init(struct caged_forward_conn *conn) {
  memset(conn, 0, sizeof *conn);
  for (int d = 0; d < 2; d++) {
    conn->sock[d] = -1;
    conn->pipe_fd[d][0] = -1;
    conn->pipe_fd[d][1] = -1;
  }
}

/*
  A connection wired the way the relay has it, but with two socket pairs instead
  of a client and a service: `sandbox` is the far end of sock[0] and `host` the
  far end of sock[1]. Both are non-blocking, like the descriptors accept4 and the
  upstream socket produce.
*/
static void conn_connected(struct caged_forward_conn *conn, int *sandbox,
                           int *host) {
  int a[2];
  int b[2];
  int p[2];
  int q[2];

  conn_init(conn);
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0);
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, b) == 0);
  assert(pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0);
  assert(pipe2(q, O_CLOEXEC | O_NONBLOCK) == 0);
  conn->sock[0] = a[0];
  conn->sock[1] = b[0];
  conn->pipe_fd[0][0] = p[0];
  conn->pipe_fd[0][1] = p[1];
  conn->pipe_fd[1][0] = q[0];
  conn->pipe_fd[1][1] = q[1];
  conn->open[0] = 1;
  conn->open[1] = 1;
  assert(caged_forward_nonblock(conn->sock[0]) == 0);
  assert(caged_forward_nonblock(conn->sock[1]) == 0);
  if (sandbox != NULL) {
    *sandbox = a[1];
  }
  if (host != NULL) {
    *host = b[1];
  }
}

/* --- the channel ------------------------------------------------------- */

void test_send_and_receive_one_fd(void) {
  int ctl[2];
  unsigned short port = 0;
  struct caged_forward_port ports[] = {{8080, 8080}};
  struct caged_forward_proxy proxy;

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  int fd = memfd_create("listener", MFD_CLOEXEC);
  assert(fd >= 0);

  assert(caged_forward_send_fd(ctl[0], fd, 8080) == 0);
  assert(caged_forward_receive(ctl[1], ports, 1, &proxy) == 0);
  assert(proxy.n_listeners == 1);
  assert(proxy.listener_fd[0] >= 0);
  assert(proxy.host_port[0] == 8080);
  close(proxy.listener_fd[0]);

  assert(caged_forward_send_fd(ctl[0], fd, 8080) == 0);
  int got = caged_forward_recv_fd(ctl[1], &port);
  assert(got >= 0);
  assert(port == 8080);
  close(got);

  close(fd);
  close(ctl[0]);
  close(ctl[1]);
}

/* sendmsg failing is a channel error, not a port error. */
void test_send_fd_fails(void) {
  int ctl[2];

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  fake.sendmsg_ret = -1;
  fake.sendmsg_err = EPIPE;

  errno = 0;
  assert(caged_forward_send_fd(ctl[0], ctl[1], 80) < 0);
  assert(errno == EPIPE);
  assert(fake.sendmsg_calls_count == 1);

  close(ctl[0]);
  close(ctl[1]);
}

/* A payload of the wrong size is a truncated message. */
void test_recv_fd_wrong_payload_size(void) {
  int ctl[2];
  unsigned short port = 0;

  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  assert(send(ctl[0], "x", 1, 0) == 1);
  assert(caged_forward_recv_fd(ctl[1], &port) < 0);

  close(ctl[0]);
  close(ctl[1]);
}

/* A datagram without ancillary data carries no descriptor. */
void test_recv_fd_without_control_message(void) {
  int ctl[2];
  unsigned short port = 0;

  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  assert(send(ctl[0], "ab", 2, 0) == 2);
  assert(caged_forward_recv_fd(ctl[1], &port) < 0);

  close(ctl[0]);
  close(ctl[1]);
}

/*
  With SO_PASSCRED the kernel attaches SCM_CREDENTIALS to every message, which
  is a control message of a type the channel does not accept.
*/
void test_recv_fd_with_other_control_message(void) {
  int ctl[2];
  unsigned short port = 0;
  int on = 1;

  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  assert(setsockopt(ctl[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof on) == 0);
  assert(send(ctl[0], "ab", 2, 0) == 2);
  assert(caged_forward_recv_fd(ctl[1], &port) < 0);

  close(ctl[0]);
  close(ctl[1]);
}

/*
  A datagram socket has no end of stream, so a channel that yields nothing is
  seen as a failed read: the receiving end is non-blocking, like nothing in the
  proxy, and the missing message comes back as EAGAIN.
*/
void test_receive_without_a_message(void) {
  int ctl[2];
  struct caged_forward_port ports[] = {{80, 8080}};
  struct caged_forward_proxy proxy;

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  assert(caged_forward_nonblock(ctl[1]) == 0);
  assert(caged_forward_receive(ctl[1], ports, 1, &proxy) < 0);
  assert(proxy.n_listeners == 0);
  close(ctl[0]);
  close(ctl[1]);
}

/* The second message fails, so the listener of the first one is closed. */
void test_receive_closes_what_it_already_got(void) {
  int ctl[2];
  struct caged_forward_port ports[] = {{80, 8080}, {443, 8443}};
  struct caged_forward_proxy proxy;
  int fd;

  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  fd = memfd_create("listener", MFD_CLOEXEC);
  assert(fd >= 0);
  assert(caged_forward_send_fd(ctl[0], fd, 8080) == 0);
  assert(caged_forward_nonblock(ctl[1]) == 0);
  assert(caged_forward_receive(ctl[1], ports, 2, &proxy) < 0);
  assert(proxy.n_listeners == 0);
  close(fd);
  close(ctl[1]);
}

/* A port the parent never announced cannot be trusted. */
void test_receive_unknown_port(void) {
  int ctl[2];
  struct caged_forward_port ports[] = {{80, 8080}};
  struct caged_forward_proxy proxy;
  int fd;

  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  fd = memfd_create("listener", MFD_CLOEXEC);
  assert(fd >= 0);
  assert(caged_forward_send_fd(ctl[0], fd, 9999) == 0);
  assert(caged_forward_receive(ctl[1], ports, 1, &proxy) < 0);
  assert(proxy.n_listeners == 0);
  close(fd);
  close(ctl[0]);
  close(ctl[1]);
}

/* --- exposing the ports ------------------------------------------------ */

/* One listener per entry, each one sent to the proxy and closed here. */
void test_expose_one_port(void) {
  int ctl[2];
  struct caged_forward_port ports[] = {{8080, 0}};
  unsigned short port = 1;

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  assert(caged_forward_expose(ctl[0], ports, 1) == CAGED_OK);
  int fd = caged_forward_recv_fd(ctl[1], &port);
  assert(fd >= 0);
  assert(port == 0);
  close(fd);
  close(ctl[0]);
  close(ctl[1]);
}

void test_expose_no_ports(void) {
  assert(caged_forward_expose(-1, NULL, 0) == CAGED_OK);
}

void test_expose_socket_fails(void) {
  int ctl[2];
  struct caged_forward_port ports[] = {{8080, 0}};

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  fake.stream_socket_ret = -1;
  fake.stream_socket_err = EMFILE;

  assert(caged_forward_expose(ctl[0], ports, 1) == CAGED_ERR_FORWARD);
  close(ctl[0]);
  close(ctl[1]);
}

/* The port is already taken inside the namespace. */
void test_expose_bind_fails(void) {
  int ctl[2];
  unsigned short taken = 0;
  int busy;
  struct caged_forward_port ports[1];

  reset_fake();
  busy = listen_loopback(&taken);
  ports[0] = (struct caged_forward_port){8080, taken};
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  assert(caged_forward_expose(ctl[0], ports, 1) == CAGED_ERR_FORWARD);
  close(busy);
  close(ctl[0]);
  close(ctl[1]);
}

void test_expose_listen_fails(void) {
  int ctl[2];
  struct caged_forward_port ports[] = {{8080, 0}};

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  fake.listen_ret = -1;
  fake.listen_err = ENOBUFS;

  assert(caged_forward_expose(ctl[0], ports, 1) == CAGED_ERR_FORWARD);
  close(ctl[0]);
  close(ctl[1]);
}

void test_expose_channel_fails(void) {
  int ctl[2];
  struct caged_forward_port ports[] = {{8080, 0}};

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  close(ctl[1]);
  fake.sendmsg_ret = -1;
  fake.sendmsg_err = EPIPE;

  assert(caged_forward_expose(ctl[0], ports, 1) == CAGED_ERR_FORWARD_CHANNEL);
  close(ctl[0]);
}

/* --- non-blocking mode ------------------------------------------------- */

void test_nonblock(void) {
  int ctl[2];

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  assert(caged_forward_nonblock(ctl[0]) == 0);
  assert((fcntl(ctl[0], F_GETFL, 0) & O_NONBLOCK) != 0);
  close(ctl[0]);
  close(ctl[1]);
}

void test_nonblock_bad_descriptor(void) {
  assert(caged_forward_nonblock(-1) < 0);
}

/* F_GETFL works, F_SETFL is the one that fails. */
void test_nonblock_setfl_fails(void) {
  int ctl[2];

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  fake.fcntl_ret = -1;
  fake.fcntl_err = EIO;
  fake.fcntl_fail_at = 2;

  assert(caged_forward_nonblock(ctl[0]) < 0);
  close(ctl[0]);
  close(ctl[1]);
}

/* --- closing a connection ---------------------------------------------- */

/* A connection that never got a descriptor skips it instead of closing -1. */
void test_close_conn_skips_absent_fds(void) {
  struct caged_forward_conn conn;
  int ctl[2];

  conn_init(&conn);
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  conn.sock[0] = ctl[0];
  conn.sock[1] = ctl[1];
  caged_forward_close_conn(&conn);

  assert(conn.sock[0] == -1);
  assert(conn.sock[1] == -1);
  assert(conn.pipe_fd[0][0] == -1);
}

void test_close_conn_closes_everything(void) {
  struct caged_forward_conn conn;
  int a[2];
  int b[2];

  conn_init(&conn);
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, conn.sock) == 0);
  assert(pipe2(a, O_CLOEXEC) == 0);
  assert(pipe2(b, O_CLOEXEC) == 0);
  conn.pipe_fd[0][0] = a[0];
  conn.pipe_fd[0][1] = a[1];
  conn.pipe_fd[1][0] = b[0];
  conn.pipe_fd[1][1] = b[1];
  conn.open[0] = 1;
  conn.open[1] = 1;
  caged_forward_close_conn(&conn);

  /* a second close finds every descriptor already at -1 */
  caged_forward_close_conn(&conn);
  assert(conn.pipe_fd[1][1] == -1);
  assert(conn.open[0] == 0);
}

/* --- moving bytes ------------------------------------------------------ */

/* Bytes go from the sandbox end to the host end. */
void test_pump_moves_bytes(void) {
  struct caged_forward_conn conn;
  char buf[8] = {0};
  int sandbox;
  int host;

  reset_fake();
  conn_connected(&conn, &sandbox, &host);
  assert(write(sandbox, "abc", 3) == 3);
  assert(caged_forward_pump(&conn, 0) == 0);
  assert(conn.pending[0] == 0);
  assert(read(host, buf, sizeof buf) == 3);
  assert(strcmp(buf, "abc") == 0);
  caged_forward_close_conn(&conn);
  close(sandbox);
  close(host);
}

/* Nothing to read yet: the pass moves nothing and reports no error. */
void test_pump_waits_for_data(void) {
  struct caged_forward_conn conn;
  int sandbox;
  int host;

  reset_fake();
  conn_connected(&conn, &sandbox, &host);
  assert(caged_forward_pump(&conn, 1) == 0);
  assert(conn.pending[1] == 0);
  caged_forward_close_conn(&conn);
  close(sandbox);
  close(host);
}

/* The host end is gone: end of that direction. */
void test_pump_reports_end_of_stream(void) {
  struct caged_forward_conn conn;
  int sandbox;
  int host;

  reset_fake();
  conn_connected(&conn, &sandbox, &host);
  close(host);
  assert(caged_forward_pump(&conn, 1) == 1);
  caged_forward_close_conn(&conn);
  close(sandbox);
}

/* A source that cannot be read is a real error. */
void test_pump_source_error(void) {
  struct caged_forward_conn conn;
  int sandbox;
  int host;

  reset_fake();
  conn_connected(&conn, &sandbox, &host);
  fake.splice_ret = -1;
  fake.splice_err = EIO;
  assert(caged_forward_pump(&conn, 0) < 0);
  caged_forward_close_conn(&conn);
  close(sandbox);
  close(host);
}

/*
  When the destination cannot take the bytes yet they stay in the pipe, and the
  next pass drains them.
*/
void test_pump_keeps_what_does_not_fit(void) {
  struct caged_forward_conn conn;
  char buf[8] = {0};
  int sandbox;
  int host;

  reset_fake();
  conn_connected(&conn, &sandbox, &host);
  assert(write(sandbox, "abc", 3) == 3);

  /* the fill moves the bytes and the destination takes none of them */
  fake.splice_ret = -1;
  fake.splice_err = EAGAIN;
  fake.splice_fail_at = 2;
  assert(caged_forward_pump(&conn, 0) == 0);
  assert(conn.pending[0] == 3);

  fake.splice_fail_at = 0;
  fake.splice_ret = 0;
  assert(caged_forward_pump(&conn, 0) == 0);
  assert(conn.pending[0] == 0);
  assert(read(host, buf, sizeof buf) == 3);
  assert(strcmp(buf, "abc") == 0);

  caged_forward_close_conn(&conn);
  close(sandbox);
  close(host);
}

/* A destination that refuses the bytes is a real error. */
void test_pump_destination_error(void) {
  struct caged_forward_conn conn;
  int sandbox;
  int host;

  reset_fake();
  conn_connected(&conn, &sandbox, &host);
  assert(write(sandbox, "abc", 3) == 3);
  fake.splice_ret = -1;
  fake.splice_fail_at = 2;
  fake.splice_err = EPIPE;
  assert(caged_forward_pump(&conn, 0) < 0);
  caged_forward_close_conn(&conn);
  close(sandbox);
  close(host);
}

/* A drain that moves zero bytes would spin forever, so it is an error. */
void test_pump_zero_from_splice(void) {
  struct caged_forward_conn conn;
  int sandbox;
  int host;

  reset_fake();
  conn_connected(&conn, &sandbox, &host);
  conn.pending[0] = 3;
  fake.splice_zero = 1;
  assert(caged_forward_pump(&conn, 0) < 0);
  caged_forward_close_conn(&conn);
  close(sandbox);
  close(host);
}

/* --- taking a connection ----------------------------------------------- */

/*
  The whole path: a listener bound in the namespace, a service on the other
  side of the host and one connection between them.
*/
void test_accept_connects_upstream(void) {
  unsigned short sandbox_port = 0;
  unsigned short host_port = 0;
  struct caged_forward_proxy proxy;
  int srv;
  int listener;
  int client;
  int upstream;
  char buf[4] = {0};

  reset_fake();
  srv = listen_loopback(&host_port);
  listener = listen_loopback(&sandbox_port);
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = host_port;

  client = connect_loopback(sandbox_port);
  assert(caged_forward_accept(&proxy, 0) == 0);
  assert(proxy.conns[0].sock[0] >= 0);
  assert(proxy.conns[0].open[0] == 1);
  assert(proxy.conns[0].open[1] == 1);
  assert(fake.last_connect_port == (int)host_port);
  assert((fcntl(proxy.conns[0].sock[1], F_GETFL, 0) & O_NONBLOCK) != 0);

  upstream = accept(srv, NULL, NULL);
  assert(upstream >= 0);
  assert(write(client, "hi", 2) == 2);
  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(read(upstream, buf, sizeof buf) == 2);

  caged_forward_close_conn(&proxy.conns[0]);
  close(client);
  close(upstream);
  close(srv);
  close(listener);
}

/* The listener reports readiness but accept fails: the relay stops. */
void test_accept_failure_stops_the_relay(void) {
  struct caged_forward_proxy proxy;
  int listener = memfd_create("listener", MFD_CLOEXEC);

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;

  assert(caged_forward_iterate(&proxy, 0) < 0);
  close(listener);
}

/* A signal in the middle of accept is not a broken listener. */
void test_accept_interrupted(void) {
  unsigned short sandbox_port = 0;
  struct caged_forward_proxy proxy;
  int listener = listen_loopback(&sandbox_port);
  int client;

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = 1;

  client = connect_loopback(sandbox_port);
  fake.accept_ret = -1;
  fake.accept_err = EINTR;
  assert(caged_forward_accept(&proxy, 0) == 0);
  assert(proxy.conns[0].sock[0] == -1);

  close(client);
  close(listener);
}

/* Every slot taken: the connection is dropped and the relay keeps going. */
void test_accept_without_free_slots(void) {
  unsigned short sandbox_port = 0;
  struct caged_forward_proxy proxy;
  int listener = listen_loopback(&sandbox_port);
  int client;

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = 1;
  for (int k = 0; k < CAGED_FORWARD_MAX_CONN; k++) {
    /* any non-negative value stands for a slot in use */
    proxy.conns[k].sock[0] = 0;
  }

  client = connect_loopback(sandbox_port);
  int before = fake.connect_calls_count;
  assert(caged_forward_accept(&proxy, 0) == 0);
  assert(fake.connect_calls_count == before);

  close(client);
  close(listener);
}

void test_accept_upstream_socket_fails(void) {
  unsigned short sandbox_port = 0;
  struct caged_forward_proxy proxy;
  int listener = listen_loopback(&sandbox_port);
  int client;

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = 1;

  client = connect_loopback(sandbox_port);
  fake.stream_socket_ret = -1;
  fake.stream_socket_err = EMFILE;
  assert(caged_forward_accept(&proxy, 0) == 0);
  assert(proxy.conns[0].sock[0] == -1);

  close(client);
  close(listener);
}

/* Nothing listens on the host port: drop the connection, keep the port. */
void test_accept_upstream_refuses(void) {
  unsigned short closed_port = 0;
  struct caged_forward_proxy proxy;
  unsigned short sandbox_port = 0;
  int probe;
  int listener;
  int client;

  reset_fake();
  probe = listen_loopback(&closed_port);
  close(probe);
  listener = listen_loopback(&sandbox_port);
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = closed_port;

  client = connect_loopback(sandbox_port);
  int before = fake.connect_calls_count;
  assert(caged_forward_accept(&proxy, 0) == 0);
  assert(proxy.conns[0].sock[0] == -1);
  assert(fake.connect_calls_count == before + 1);

  close(client);
  close(listener);
}

void test_accept_nonblock_fails(void) {
  unsigned short sandbox_port = 0;
  unsigned short host_port = 0;
  struct caged_forward_proxy proxy;
  int srv = listen_loopback(&host_port);
  int listener = listen_loopback(&sandbox_port);
  int client;

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = host_port;

  client = connect_loopback(sandbox_port);
  /* the first F_GETFL of the relay is the one that fails */
  fake.fcntl_ret = -1;
  fake.fcntl_err = EIO;
  fake.fcntl_fail_at = 1;
  assert(caged_forward_accept(&proxy, 0) == 0);
  assert(proxy.conns[0].sock[0] == -1);

  close(client);
  close(srv);
  close(listener);
}

void test_accept_first_pipe_fails(void) {
  unsigned short sandbox_port = 0;
  unsigned short host_port = 0;
  struct caged_forward_proxy proxy;
  int srv = listen_loopback(&host_port);
  int listener = listen_loopback(&sandbox_port);
  int client;

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = host_port;

  client = connect_loopback(sandbox_port);
  fake.pipe2_ret = -1;
  fake.pipe2_err = EMFILE;
  fake.pipe2_fail_at = 1;
  assert(caged_forward_accept(&proxy, 0) == 0);
  assert(proxy.conns[0].sock[0] == -1);

  close(client);
  close(srv);
  close(listener);
}

void test_accept_second_pipe_fails(void) {
  unsigned short sandbox_port = 0;
  unsigned short host_port = 0;
  struct caged_forward_proxy proxy;
  int srv = listen_loopback(&host_port);
  int listener = listen_loopback(&sandbox_port);
  int client;

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = host_port;

  client = connect_loopback(sandbox_port);
  fake.pipe2_ret = -1;
  fake.pipe2_err = EMFILE;
  fake.pipe2_fail_at = 2;
  assert(caged_forward_accept(&proxy, 0) == 0);
  assert(proxy.conns[0].sock[0] == -1);
  assert(fake.pipe2_calls_count == 2);

  close(client);
  close(srv);
  close(listener);
}

/* --- the pass ---------------------------------------------------------- */

/* Nothing to wait for at all. */
void test_iterate_without_descriptors(void) {
  struct caged_forward_proxy proxy;

  reset_fake();
  proxy_init(&proxy);
  assert(caged_forward_iterate(&proxy, 0) < 0);
}

void test_iterate_poll_interrupted(void) {
  struct caged_forward_proxy proxy;
  int listener = memfd_create("listener", MFD_CLOEXEC);

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  fake.poll_ret = -1;
  fake.poll_err = EINTR;
  assert(caged_forward_iterate(&proxy, 0) == 0);

  fake.poll_err = EIO;
  assert(caged_forward_iterate(&proxy, 0) < 0);
  close(listener);
}

/* A pass with nothing ready does nothing. */
void test_iterate_nothing_ready(void) {
  unsigned short sandbox_port = 0;
  struct caged_forward_proxy proxy;
  int listener = listen_loopback(&sandbox_port);

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(fake.last_poll_timeout == 0);
  close(listener);
}

/*
  A connection with bytes waiting in its pipe asks for the destination to
  become writable instead of the source to become readable.
*/
void test_iterate_waits_on_the_destination(void) {
  struct caged_forward_proxy proxy;
  int sandbox;
  int host;

  reset_fake();
  proxy_init(&proxy);
  conn_connected(&proxy.conns[0], &sandbox, &host);
  assert(write(proxy.conns[0].pipe_fd[0][1], "x", 1) == 1);
  proxy.conns[0].pending[0] = 1;

  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(proxy.conns[0].pending[0] == 0);
  caged_forward_close_conn(&proxy.conns[0]);
  close(sandbox);
  close(host);
}

/* The two ends of one connection, end to end. */
void test_iterate_relays_both_directions(void) {
  unsigned short sandbox_port = 0;
  unsigned short host_port = 0;
  struct caged_forward_proxy proxy;
  int srv = listen_loopback(&host_port);
  int listener = listen_loopback(&sandbox_port);
  int client;
  int upstream;
  char buf[8] = {0};

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = host_port;

  client = connect_loopback(sandbox_port);
  assert(caged_forward_iterate(&proxy, 0) == 0);
  upstream = accept(srv, NULL, NULL);
  assert(upstream >= 0);

  assert(write(client, "abc", 3) == 3);
  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(read(upstream, buf, sizeof buf) == 3);
  assert(strcmp(buf, "abc") == 0);

  memset(buf, 0, sizeof buf);
  assert(write(upstream, "xyz", 3) == 3);
  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(read(client, buf, sizeof buf) == 3);
  assert(strcmp(buf, "xyz") == 0);

  /* the host side closes: the sandbox side keeps its read half */
  close(upstream);
  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(proxy.conns[0].open[1] == 0);
  assert(proxy.conns[0].open[0] == 1);
  assert(read(client, buf, sizeof buf) == 0);

  /* and then the sandbox side closes too, which ends the connection */
  close(client);
  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(proxy.conns[0].sock[0] == -1);

  close(srv);
  close(listener);
}

/*
  The sandbox side can close first: the host side keeps its read half, and the
  connection only ends when that one ends too.
*/
void test_iterate_closes_sandbox_side_first(void) {
  unsigned short sandbox_port = 0;
  unsigned short host_port = 0;
  struct caged_forward_proxy proxy;
  int srv;
  int listener;
  int client;
  int upstream;

  reset_fake();
  srv = listen_loopback(&host_port);
  listener = listen_loopback(&sandbox_port);
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = host_port;

  client = connect_loopback(sandbox_port);
  assert(caged_forward_iterate(&proxy, 0) == 0);
  upstream = accept(srv, NULL, NULL);
  assert(upstream >= 0);

  close(client);
  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(proxy.conns[0].open[0] == 0);
  assert(proxy.conns[0].open[1] == 1);
  assert(proxy.conns[0].sock[0] >= 0);

  close(upstream);
  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(proxy.conns[0].sock[0] == -1);

  close(srv);
  close(listener);
}

/* A direction that already ended asks for nothing on the poll set. */
void test_iterate_skips_closed_direction(void) {
  struct caged_forward_proxy proxy;
  int sandbox;
  int host;

  reset_fake();
  proxy_init(&proxy);
  conn_connected(&proxy.conns[0], &sandbox, &host);
  proxy.conns[0].open[1] = 0;
  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(fake.last_poll_nfds == 1);
  caged_forward_close_conn(&proxy.conns[0]);
  close(sandbox);
  close(host);
}

/* A move that fails closes the connection and the pass carries on. */
void test_iterate_closes_on_error(void) {
  struct caged_forward_proxy proxy;
  int sandbox;
  int host;

  reset_fake();
  proxy_init(&proxy);
  conn_connected(&proxy.conns[0], &sandbox, &host);
  assert(write(sandbox, "abc", 3) == 3);
  fake.splice_ret = -1;
  fake.splice_err = EIO;
  assert(caged_forward_iterate(&proxy, 0) == 0);
  assert(proxy.conns[0].sock[0] == -1);
  close(sandbox);
  close(host);
}

/* --- the loop ---------------------------------------------------------- */

/*
  The relay serves a pass and only then gives up: the first connection is taken,
  the second one finds the listener broken.
*/
void test_run_keeps_going_until_a_pass_fails(void) {
  unsigned short sandbox_port = 0;
  unsigned short closed_port = 0;
  struct caged_forward_proxy proxy;
  int probe;
  int listener;
  int first;
  int second;

  reset_fake();
  probe = listen_loopback(&closed_port);
  close(probe);
  listener = listen_loopback(&sandbox_port);
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  proxy.host_port[0] = closed_port;

  first = connect_loopback(sandbox_port);
  second = connect_loopback(sandbox_port);
  fake.accept_ret = -1;
  fake.accept_err = EIO;
  fake.accept_fail_at = 2;

  assert(caged_forward_run(&proxy) < 0);
  assert(fake.accept_calls_count == 2);

  close(first);
  close(second);
  close(listener);
}

/* The relay has no exit of its own, so the only way out is a broken pass. */
void test_run_stops_when_a_pass_fails(void) {
  struct caged_forward_proxy proxy;
  int listener = memfd_create("listener", MFD_CLOEXEC);

  reset_fake();
  proxy_init(&proxy);
  proxy.n_listeners = 1;
  proxy.listener_fd[0] = listener;
  assert(caged_forward_run(&proxy) < 0);
  assert(fake.poll_calls_count == 1);
  close(listener);
}

/* --- the child --------------------------------------------------------- */

/* A descriptor that is not a socket cannot be a listener: the child gives up. */
void test_child_with_a_descriptor_that_is_not_a_listener(void) {
  int ctl[2];
  struct caged_forward_port ports[] = {{8080, 0}};
  int fd;

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  fd = memfd_create("listener", MFD_CLOEXEC);
  assert(fd >= 0);
  assert(caged_forward_send_fd(ctl[0], fd, 0) == 0);
  assert(caged_forward_child(ctl[1], ports, 1) < 0);
  close(fd);
  close(ctl[0]);
  close(ctl[1]);
}

/* A channel that carries nothing is a setup error. */
void test_child_without_a_channel(void) {
  int ctl[2];
  struct caged_forward_port ports[] = {{8080, 0}};

  reset_fake();
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, ctl) == 0);
  assert(caged_forward_nonblock(ctl[1]) == 0);
  assert(caged_forward_child(ctl[1], ports, 1) < 0);
  close(ctl[0]);
  close(ctl[1]);
}

/* The sandbox port of the message selects the host port it stands for. */
void test_find_port(void) {
  struct caged_forward_port ports[] = {{80, 8080}, {443, 8443}};

  assert(caged_forward_find_port(ports, 2, 8443) == 1);
  assert(caged_forward_find_port(ports, 2, 22) == -1);
  assert(caged_forward_find_port(ports, 0, 8080) == -1);
}

int main(void) {
  test_send_and_receive_one_fd();
  test_send_fd_fails();
  test_recv_fd_wrong_payload_size();
  test_recv_fd_without_control_message();
  test_recv_fd_with_other_control_message();
  test_receive_without_a_message();
  test_receive_closes_what_it_already_got();
  test_receive_unknown_port();
  test_expose_one_port();
  test_expose_no_ports();
  test_expose_socket_fails();
  test_expose_bind_fails();
  test_expose_listen_fails();
  test_expose_channel_fails();
  test_nonblock();
  test_nonblock_bad_descriptor();
  test_nonblock_setfl_fails();
  test_close_conn_skips_absent_fds();
  test_close_conn_closes_everything();
  test_pump_moves_bytes();
  test_pump_waits_for_data();
  test_pump_reports_end_of_stream();
  test_pump_source_error();
  test_pump_keeps_what_does_not_fit();
  test_pump_destination_error();
  test_pump_zero_from_splice();
  test_accept_connects_upstream();
  test_accept_failure_stops_the_relay();
  test_accept_interrupted();
  test_accept_without_free_slots();
  test_accept_upstream_socket_fails();
  test_accept_upstream_refuses();
  test_accept_nonblock_fails();
  test_accept_first_pipe_fails();
  test_accept_second_pipe_fails();
  test_iterate_without_descriptors();
  test_iterate_poll_interrupted();
  test_iterate_nothing_ready();
  test_iterate_waits_on_the_destination();
  test_iterate_relays_both_directions();
  test_iterate_closes_sandbox_side_first();
  test_iterate_skips_closed_direction();
  test_iterate_closes_on_error();
  test_run_keeps_going_until_a_pass_fails();
  test_run_stops_when_a_pass_fails();
  test_child_with_a_descriptor_that_is_not_a_listener();
  test_child_without_a_channel();
  test_find_port();

  printf("OK\n");
  return 0;
}
