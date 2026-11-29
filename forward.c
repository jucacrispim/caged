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
  --forward-port: a TCP port of the host published inside the network
  namespace of the sandbox. The listener is bound to 127.0.0.1 there, so the
  command reaches it as its own loopback, and a proxy forked before the
  namespace existed owns the other half and connects to the host.
*/

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include "caged_internal.h"

/*
  Sends one listener to the proxy, tagged with the sandbox port it serves.

  The payload is the sandbox port, and it is not optional: SCM_RIGHTS travels
  in the control message, and a datagram without a payload is indistinguishable
  from the end of the channel.

  MSG_NOSIGNAL because a proxy that already died turns the failed send into
  SIGPIPE, and the process would die by signal instead of reporting the channel
  error.
*/
int caged_forward_send_fd(int ctl_fd, int fd, unsigned short port) {
  struct msghdr msg = {0};
  struct iovec iov = {.iov_base = &port, .iov_len = sizeof port};
  /*
    CMSG_SPACE is larger than CMSG_LEN by the padding that aligns the next
    control message. The kernel reads up to cmsg_len, but the whole buffer
    reaches sendmsg(), so the zero initializer covers the padding.
  */
  union {
    struct cmsghdr header;
    char buffer[CMSG_SPACE(sizeof fd)];
  } control = {0};

  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control.buffer;
  msg.msg_controllen = sizeof control.buffer;

  /* The buffer holds exactly one control message, so its header is the first
     field of the union: taking it there keeps the alignment and skips the
     "buffer too small" branch CMSG_FIRSTHDR carries. */
  struct cmsghdr *cm = &control.header;
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  cm->cmsg_len = CMSG_LEN(sizeof fd);
  memcpy(CMSG_DATA(cm), &fd, sizeof fd);

  if (sendmsg(ctl_fd, &msg, MSG_NOSIGNAL) != (ssize_t)sizeof port) {
    return -1;
  }
  return 0;
}

/*
  Receives one listener and the sandbox port it serves.

  Level is not checked: SOL_SOCKET is the only level a socket control message
  carries. The type is, because SCM_CREDENTIALS arrives here too whenever the
  receiving descriptor has SO_PASSCRED set.
*/
int caged_forward_recv_fd(int ctl_fd, unsigned short *port) {
  struct msghdr msg = {0};
  struct iovec iov = {.iov_base = port, .iov_len = sizeof *port};
  char control[CMSG_SPACE(sizeof(int))];
  int fd;

  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = control;
  msg.msg_controllen = sizeof control;

  if (recvmsg(ctl_fd, &msg, 0) != (ssize_t)sizeof *port) {
    return -1;
  }
  struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
  if (cm == NULL) {
    return -1;
  }
  if (cm->cmsg_type != SCM_RIGHTS) {
    return -1;
  }
  memcpy(&fd, CMSG_DATA(cm), sizeof fd);
  return fd;
}

/* Index of the entry serving `sandbox_port`, or -1. */
int caged_forward_find_port(const struct caged_forward_port *ports, int n,
                            unsigned short sandbox_port) {
  for (int i = 0; i < n; i++) {
    if (ports[i].sandbox_port == sandbox_port) {
      return i;
    }
  }
  return -1;
}

/* Closes the listeners received so far and marks the proxy empty. */
static void caged_forward_close_listeners(struct caged_forward_proxy *proxy) {
  for (int i = 0; i < proxy->n_listeners; i++) {
    close(proxy->listener_fd[i]);
  }
  proxy->n_listeners = 0;
}

/*
  Fills `proxy` with the listeners the parent sends over the channel: one
  message per entry, in any order, matched back by the sandbox port.

  A port that is not in `ports` fails the whole relay. The parent builds both
  sides of the channel, so a mismatch means the message arrived corrupted and
  the mapping can no longer be trusted.
*/
int caged_forward_receive(int ctl_fd, const struct caged_forward_port *ports,
                          int n, struct caged_forward_proxy *proxy) {
  memset(proxy, 0, sizeof *proxy);
  for (int k = 0; k < CAGED_FORWARD_MAX_CONN; k++) {
    for (int d = 0; d < 2; d++) {
      proxy->conns[k].sock[d] = -1;
      proxy->conns[k].pipe_fd[d][0] = -1;
      proxy->conns[k].pipe_fd[d][1] = -1;
    }
  }
  for (int i = 0; i < n; i++) {
    unsigned short port = 0;
    int fd = caged_forward_recv_fd(ctl_fd, &port);
    if (fd < 0) {
      caged_forward_close_listeners(proxy);
      return -1;
    }
    int idx = caged_forward_find_port(ports, n, port);
    if (idx < 0) {
      close(fd);
      caged_forward_close_listeners(proxy);
      return -1;
    }
    proxy->listener_fd[i] = fd;
    proxy->host_port[i] = ports[idx].host_port;
    proxy->n_listeners = i + 1;
  }
  return 0;
}

/*
  Binds one listener inside the namespace, on loopback only. A wildcard address
  would publish the port on every interface the namespace happens to have, and
  a forward entry is loopback by definition.
*/
static int caged_forward_bind(int fd, unsigned short port) {
  struct sockaddr_in addr = {0};

  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return bind(fd, (struct sockaddr *)&addr, sizeof addr);
}

/*
  Creates one listener per entry inside the current network namespace and hands
  each one to the proxy.

  It runs before Landlock and seccomp, which deny both the AF_INET socket and
  the channel write once they are installed.
*/
enum caged_return caged_forward_expose(int ctl_fd,
                                       const struct caged_forward_port *ports,
                                       int n) {
  for (int i = 0; i < n; i++) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      return CAGED_ERR_FORWARD;
    }
    if (caged_forward_bind(fd, ports[i].sandbox_port) < 0) {
      close(fd);
      return CAGED_ERR_FORWARD;
    }
    if (listen(fd, CAGED_FORWARD_BACKLOG) < 0) {
      close(fd);
      return CAGED_ERR_FORWARD;
    }
    if (caged_forward_send_fd(ctl_fd, fd, ports[i].sandbox_port) < 0) {
      close(fd);
      return CAGED_ERR_FORWARD_CHANNEL;
    }
    close(fd);
  }
  return CAGED_OK;
}

/*
  Puts one descriptor in non-blocking mode. splice() on a blocking socket
  ignores SPLICE_F_NONBLOCK, so every socket the relay holds needs this.
*/
int caged_forward_nonblock(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);

  if (flags < 0) {
    return -1;
  }
  if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    return -1;
  }
  return 0;
}

/* Closes both sockets and both pipes of a connection. Fds already closed, and
   the -1 of a connection that never got that far, are skipped. */
void caged_forward_close_conn(struct caged_forward_conn *conn) {
  for (int d = 0; d < 2; d++) {
    if (conn->pipe_fd[d][0] >= 0) {
      close(conn->pipe_fd[d][0]);
      conn->pipe_fd[d][0] = -1;
    }
    if (conn->pipe_fd[d][1] >= 0) {
      close(conn->pipe_fd[d][1]);
      conn->pipe_fd[d][1] = -1;
    }
    if (conn->sock[d] >= 0) {
      close(conn->sock[d]);
      conn->sock[d] = -1;
    }
    conn->pending[d] = 0;
    conn->open[d] = 0;
  }
}

/*
  Moves whatever the kernel already buffered for one direction: fills the pipe
  when it is empty, then drains it into the destination. What does not fit in
  the destination stays in the pipe for the next pass.

  Returns 0 when there is nothing more to move now, 1 when the source reached
  its end, -1 on a real error.
*/
int caged_forward_pump(struct caged_forward_conn *conn, int dir) {
  ssize_t n;

  if (conn->pending[dir] == 0) {
    n = splice(conn->sock[dir], NULL, conn->pipe_fd[dir][1], NULL,
               CAGED_FORWARD_SLICE, SPLICE_F_NONBLOCK | SPLICE_F_MOVE);
    if (n < 0) {
      return errno == EAGAIN ? 0 : -1;
    }
    if (n == 0) {
      return 1;
    }
    conn->pending[dir] = (size_t)n;
  }
  while (conn->pending[dir] > 0) {
    n = splice(conn->pipe_fd[dir][0], NULL, conn->sock[1 - dir], NULL,
               conn->pending[dir], SPLICE_F_NONBLOCK | SPLICE_F_MOVE);
    if (n < 0) {
      return errno == EAGAIN ? 0 : -1;
    }
    if (n == 0) {
      /* the destination is gone; the pending bytes have nowhere to go */
      return -1;
    }
    conn->pending[dir] -= (size_t)n;
  }
  return 0;
}

/*
  Takes one connection from a listener: accepts it, opens the matching socket
  on the host side and gives it the two pipes.

  A connection that cannot be served is dropped and the relay keeps going: the
  service of the host being down is not a reason to stop every other port.
*/
int caged_forward_accept(struct caged_forward_proxy *proxy, int idx) {
  int client = accept4(proxy->listener_fd[idx], NULL, NULL,
                       SOCK_NONBLOCK | SOCK_CLOEXEC);

  if (client < 0) {
    /* EINTR means the pass was interrupted, not that the listener is broken */
    return errno == EINTR ? 0 : -1;
  }
  int slot = -1;
  for (int k = 0; k < CAGED_FORWARD_MAX_CONN; k++) {
    if (proxy->conns[k].sock[0] < 0) {
      slot = k;
      break;
    }
  }
  if (slot < 0) {
    close(client);
    return 0;
  }
  int upstream = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (upstream < 0) {
    close(client);
    return 0;
  }
  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(proxy->host_port[idx]);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  /*
    connect() on loopback finishes inside the call: either the service took it
    or it is not listening. The descriptor goes non-blocking only after that,
    because a non-blocking connect reports EINPROGRESS and would need a third
    state per connection.
  */
  if (connect(upstream, (struct sockaddr *)&addr, sizeof addr) < 0) {
    close(client);
    close(upstream);
    return 0;
  }
  if (caged_forward_nonblock(upstream) < 0) {
    close(client);
    close(upstream);
    return 0;
  }
  int a[2];
  int b[2];
  if (pipe2(a, O_CLOEXEC | O_NONBLOCK) < 0) {
    close(client);
    close(upstream);
    return 0;
  }
  if (pipe2(b, O_CLOEXEC | O_NONBLOCK) < 0) {
    close(a[0]);
    close(a[1]);
    close(client);
    close(upstream);
    return 0;
  }
  struct caged_forward_conn *c = &proxy->conns[slot];
  c->sock[0] = client;
  c->sock[1] = upstream;
  c->pipe_fd[0][0] = a[0];
  c->pipe_fd[0][1] = a[1];
  c->pipe_fd[1][0] = b[0];
  c->pipe_fd[1][1] = b[1];
  c->pending[0] = 0;
  c->pending[1] = 0;
  c->open[0] = 1;
  c->open[1] = 1;
  return 0;
}

/* Moves bytes of one direction and closes the connection when both directions
   are done or the move fails. */
static void caged_forward_service(struct caged_forward_proxy *proxy, int k,
                                  int dir) {
  struct caged_forward_conn *c = &proxy->conns[k];
  int r = caged_forward_pump(c, dir);

  if (r < 0) {
    caged_forward_close_conn(c);
    return;
  }
  if (r == 0) {
    return;
  }
  /*
    End of this direction. The other one keeps its read half open, so the
    answer to what was already sent still comes back.
  */
  (void)shutdown(c->sock[1 - dir], SHUT_WR);
  c->open[dir] = 0;
  if (c->open[0] == 0) {
    if (c->open[1] == 0) {
      caged_forward_close_conn(c);
    }
  }
}

/*
  One pass of the relay: builds the poll set, waits and serves what is ready.

  Each direction of each connection asks for one of two things: the source
  readable when its pipe is empty, or the destination writable while the pipe
  still holds bytes from the previous pass.
*/
int caged_forward_iterate(struct caged_forward_proxy *proxy, int timeout) {
  struct pollfd pfds[CAGED_FORWARD_MAX_PORTS + 2 * CAGED_FORWARD_MAX_CONN];
  int slot_conn[CAGED_FORWARD_MAX_PORTS + 2 * CAGED_FORWARD_MAX_CONN];
  int slot_dir[CAGED_FORWARD_MAX_PORTS + 2 * CAGED_FORWARD_MAX_CONN];
  int nfds = 0;

  for (int i = 0; i < proxy->n_listeners; i++) {
    pfds[nfds].fd = proxy->listener_fd[i];
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    slot_conn[nfds] = -1;
    slot_dir[nfds] = i;
    nfds++;
  }
  for (int k = 0; k < CAGED_FORWARD_MAX_CONN; k++) {
    struct caged_forward_conn *c = &proxy->conns[k];
    if (c->sock[0] < 0) {
      continue;
    }
    for (int d = 0; d < 2; d++) {
      if (c->open[d] == 0) {
        continue;
      }
      pfds[nfds].fd = c->sock[d];
      pfds[nfds].events = POLLIN;
      if (c->pending[d] > 0) {
        pfds[nfds].fd = c->sock[1 - d];
        pfds[nfds].events = POLLOUT;
      }
      pfds[nfds].revents = 0;
      slot_conn[nfds] = k;
      slot_dir[nfds] = d;
      nfds++;
    }
  }
  if (nfds == 0) {
    return -1;
  }
  int ready = poll(pfds, (nfds_t)nfds, timeout);
  if (ready < 0) {
    return errno == EINTR ? 0 : -1;
  }
  for (int i = 0; i < nfds; i++) {
    if (pfds[i].revents == 0) {
      continue;
    }
    if (slot_conn[i] < 0) {
      if (caged_forward_accept(proxy, slot_dir[i]) < 0) {
        return -1;
      }
      continue;
    }
    caged_forward_service(proxy, slot_conn[i], slot_dir[i]);
  }
  return 0;
}

/* Runs the relay until a pass fails. The proxy has no other way out: it lives
   until the sandbox it serves dies. */
int caged_forward_run(struct caged_forward_proxy *proxy) {
  while (caged_forward_iterate(proxy, -1) == 0) {
  }
  return -1;
}

/*
  The proxy entry point: receives the listeners from the channel and relays
  them.

  The channel descriptor arrives ready to use: moving it to CAGED_FORWARD_CTL_FD
  and closing everything above it is the front end's job, which is also the one
  that installs the death signal, the resource limits and the seccomp filter.
*/
int caged_forward_child(int ctl_fd, const struct caged_forward_port *ports,
                        int n) {
  struct caged_forward_proxy proxy;

  if (caged_forward_receive(ctl_fd, ports, n, &proxy) < 0) {
    return -1;
  }
  return caged_forward_run(&proxy);
}
