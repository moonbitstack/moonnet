#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <afunix.h>
#include <io.h>

static int moonnet_wsa_ready = 0;

static int ensure_wsa(void) {
  if (moonnet_wsa_ready) return 0;
  WSADATA wsa;
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
  moonnet_wsa_ready = 1;
  return 0;
}

static void close_fd(intptr_t fd) {
  if (fd >= 0) closesocket((SOCKET)fd);
}

static void set_nonblock(intptr_t fd, int on) {
  u_long mode = on ? 1 : 0;
  ioctlsocket((SOCKET)fd, FIONBIO, &mode);
}

static int would_block(void) {
  int err = WSAGetLastError();
  return err == WSAEWOULDBLOCK || err == WSAEINTR;
}

static void unlink_path(const char *path) {
  if (path && path[0]) _unlink(path);
}
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int ensure_wsa(void) { return 0; }

static void close_fd(intptr_t fd) {
  if (fd >= 0) close((int)fd);
}

static void set_nonblock(intptr_t fd, int on) {
  int flags = fcntl((int)fd, F_GETFL, 0);
  if (flags < 0) return;
  if (on) {
    fcntl((int)fd, F_SETFL, flags | O_NONBLOCK);
  } else {
    fcntl((int)fd, F_SETFL, flags & ~O_NONBLOCK);
  }
}

static int would_block(void) {
  return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static void unlink_path(const char *path) {
  if (path && path[0]) unlink(path);
}
#endif

static int fill_un(struct sockaddr_un *addr, const char *path) {
  if (!path) return -1;
  size_t n = strlen(path);
  if (n == 0 || n >= sizeof(addr->sun_path)) return -1;
  memset(addr, 0, sizeof(*addr));
  addr->sun_family = AF_UNIX;
  memcpy(addr->sun_path, path, n + 1);
  return 0;
}

int32_t moonnet_unix_listen(const char *path) {
  if (ensure_wsa() != 0) return -1;
  struct sockaddr_un addr;
  if (fill_un(&addr, path) != 0) return -1;
  unlink_path(path);
#ifdef _WIN32
  SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s == INVALID_SOCKET) return -1;
  if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    closesocket(s);
    return -1;
  }
  if (listen(s, 64) != 0) {
    closesocket(s);
    unlink_path(path);
    return -1;
  }
  set_nonblock((intptr_t)s, 1);
  return (int32_t)s;
#else
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s < 0) return -1;
  if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(s);
    return -1;
  }
  if (listen(s, 64) != 0) {
    close(s);
    unlink_path(path);
    return -1;
  }
  set_nonblock((intptr_t)s, 1);
  return (int32_t)s;
#endif
}

int32_t moonnet_unix_accept(int32_t listener_fd) {
  if (listener_fd < 0) return -1;
#ifdef _WIN32
  SOCKET c = accept((SOCKET)(intptr_t)listener_fd, NULL, NULL);
  if (c == INVALID_SOCKET) {
    return would_block() ? -2 : -1;
  }
  set_nonblock((intptr_t)c, 1);
  return (int32_t)c;
#else
  int c = accept(listener_fd, NULL, NULL);
  if (c < 0) {
    return would_block() ? -2 : -1;
  }
  set_nonblock((intptr_t)c, 1);
  return (int32_t)c;
#endif
}

int32_t moonnet_unix_connect(const char *path) {
  if (ensure_wsa() != 0) return -1;
  struct sockaddr_un addr;
  if (fill_un(&addr, path) != 0) return -1;
#ifdef _WIN32
  SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s == INVALID_SOCKET) return -1;
  if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    closesocket(s);
    return -1;
  }
  set_nonblock((intptr_t)s, 1);
  return (int32_t)s;
#else
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s < 0) return -1;
  if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    close(s);
    return -1;
  }
  set_nonblock((intptr_t)s, 1);
  return (int32_t)s;
#endif
}

int32_t moonnet_unix_read(int32_t fd, uint8_t *dst, int32_t len) {
  if (fd < 0 || !dst || len < 0) return -1;
  if (len == 0) return 0;
#ifdef _WIN32
  int n = recv((SOCKET)(intptr_t)fd, (char *)dst, len, 0);
  if (n < 0) return would_block() ? -2 : -1;
  return (int32_t)n;
#else
  ssize_t n = recv(fd, dst, (size_t)len, 0);
  if (n < 0) return would_block() ? -2 : -1;
  return (int32_t)n;
#endif
}

int32_t moonnet_unix_write(int32_t fd, const uint8_t *src, int32_t len) {
  if (fd < 0 || !src || len < 0) return -1;
  if (len == 0) return 0;
#ifdef _WIN32
  int n = send((SOCKET)(intptr_t)fd, (const char *)src, len, 0);
  if (n < 0) return would_block() ? -2 : -1;
  return (int32_t)n;
#else
  ssize_t n = send(fd, src, (size_t)len, 0);
  if (n < 0) return would_block() ? -2 : -1;
  return (int32_t)n;
#endif
}

void moonnet_unix_close(int32_t fd) {
  close_fd((intptr_t)fd);
}

void moonnet_unix_unlink(const char *path) {
  unlink_path(path);
}
