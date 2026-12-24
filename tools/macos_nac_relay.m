// SPDX-License-Identifier: GPL-3.0-or-later
//
// Minimal loopback-only macOS NAC (Absinthe) test relay for iDroid iCloud login
// verification. Dynamically loads native macOS AppleAccount.framework at runtime
// and serves POST /absinthe-sign on 127.0.0.1:<port> (default 19836).
// Zero PII: never logs request payloads or raw signatures.

#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static id g_signer = nil;
static pthread_mutex_t g_sign_mu = PTHREAD_MUTEX_INITIALIZER;

static void on_sig(int sig) {
  (void)sig;
  g_stop = 1;
}

static bool init_signer(void) {
  void *h = dlopen("/System/Library/PrivateFrameworks/AppleAccount.framework/AppleAccount", RTLD_NOW);
  if (!h) {
    fprintf(stderr, "[nac-relay] dlopen AppleAccount failed: %s\n", dlerror());
    return false;
  }
  Class cls = objc_getClass("AAAbsintheSigner");
  if (!cls) {
    fprintf(stderr, "[nac-relay] AAAbsintheSigner class not found\n");
    return false;
  }
  SEL sharedSel = sel_registerName("sharedSigner");
  if ([(id)cls respondsToSelector:sharedSel]) {
    g_signer = ((id (*)(id, SEL))objc_msgSend)((id)cls, sharedSel);
  }
  if (!g_signer) {
    g_signer = [[cls alloc] init];
  }
  if (!g_signer) {
    fprintf(stderr, "[nac-relay] failed to instantiate AAAbsintheSigner\n");
    return false;
  }
  return true;
}

static NSData *sign_absinthe(NSData *body, NSError **outErr) {
  if (!g_signer || !body) return nil;
  pthread_mutex_lock(&g_sign_mu);
  __block NSData *sig = nil;
  __block NSError *err = nil;
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  SEL sel = sel_registerName("signatureForData:completion:");
  void (^comp)(NSData *, NSError *) = ^(NSData *s, NSError *e) {
    sig = s;
    err = e;
    dispatch_semaphore_signal(sem);
  };
  ((void (*)(id, SEL, id, id))objc_msgSend)(g_signer, sel, body, comp);
  long waited = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 15LL * NSEC_PER_SEC));
  pthread_mutex_unlock(&g_sign_mu);
  if (waited != 0) {
    if (outErr) {
      *outErr = [NSError errorWithDomain:@"IDroidNACRelay" code:ETIMEDOUT
                                userInfo:@{NSLocalizedDescriptionKey: @"sign timeout"}];
    }
    return nil;
  }
  if (outErr) *outErr = err;
  return sig;
}

static void send_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t w = write(fd, p, len);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) break;
    p += w;
    len -= (size_t)w;
  }
}

static void write_http(int fd, int code, const char *reason, const char *ctype,
                       const void *body, size_t len) {
  char hdr[256];
  int hl = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 %d %s\r\n"
                    "Content-Type: %s\r\n"
                    "Content-Length: %zu\r\n"
                    "Connection: close\r\n\r\n",
                    code, reason, ctype, len);
  if (hl > 0) send_all(fd, hdr, (size_t)hl);
  if (body && len > 0) send_all(fd, body, len);
}

static void handle_client(int fd) {
  @autoreleasepool {
    struct timeval tv = {15, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    size_t cap = 8192, len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) { close(fd); return; }

    ssize_t hdr_end = -1;
    size_t content_len = 0;
    while (len < 1024 * 1024) {
      if (len + 4096 > cap) {
        cap *= 2;
        uint8_t *nb = (uint8_t *)realloc(buf, cap);
        if (!nb) { free(buf); close(fd); return; }
        buf = nb;
      }
      ssize_t r = read(fd, buf + len, 4096);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) break;
      len += (size_t)r;
      if (hdr_end < 0 && len >= 4) {
        for (size_t i = 0; i + 3 < len; ++i) {
          if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            hdr_end = (ssize_t)(i + 4);
            char *hdrs = (char *)malloc((size_t)hdr_end + 1);
            if (hdrs) {
              memcpy(hdrs, buf, (size_t)hdr_end);
              hdrs[hdr_end] = '\0';
              char *cl = strcasestr(hdrs, "\r\nContent-Length:");
              if (cl) content_len = strtoull(cl + 17, NULL, 10);
              free(hdrs);
            }
            break;
          }
        }
      }
      if (hdr_end >= 0 && len >= (size_t)hdr_end + content_len) break;
    }

    if (hdr_end < 0) {
      free(buf);
      close(fd);
      return;
    }

    char method[16] = "", path[128] = "";
    sscanf((const char *)buf, "%15s %127s", method, path);
    if (strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) {
      const char *ok = "{\"ok\":true,\"signer\":\"AAAbsintheSigner\"}";
      write_http(fd, 200, "OK", "application/json", ok, strlen(ok));
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/absinthe-sign") == 0) {
      size_t blen = (len > (size_t)hdr_end) ? (len - (size_t)hdr_end) : 0;
      if (content_len > 0 && blen > content_len) blen = content_len;
      NSData *reqData = [NSData dataWithBytes:(buf + hdr_end) length:blen];
      NSError *err = nil;
      NSData *sig = sign_absinthe(reqData, &err);
      if (sig.length > 0) {
        fprintf(stderr, "[nac-relay] POST /absinthe-sign in=%zu -> sig=%lu B\n",
                blen, (unsigned long)sig.length);
        write_http(fd, 200, "OK", "application/octet-stream", sig.bytes, sig.length);
      } else {
        fprintf(stderr, "[nac-relay] POST /absinthe-sign in=%zu FAILED err=%s:%ld\n",
                blen, err ? (err.domain.UTF8String ?: "?") : "nil",
                err ? (long)err.code : 0L);
        const char *fail = "{\"ok\":false}";
        write_http(fd, 503, "Service Unavailable", "application/json", fail, strlen(fail));
      }
    } else {
      const char *nf = "{\"error\":\"not_found\"}";
      write_http(fd, 404, "Not Found", "application/json", nf, strlen(nf));
    }

    free(buf);
    close(fd);
  }
}

int main(int argc, char **argv) {
  @autoreleasepool {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    uint16_t port = 19836;
    bool self_test = false;
    for (int i = 1; i < argc; ++i) {
      if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
        port = (uint16_t)atoi(argv[++i]);
      } else if (strcmp(argv[i], "--test") == 0) {
        self_test = true;
      }
    }

    if (!init_signer()) return 1;

    if (self_test) {
      NSData *sample = [@"<plist><dict><key>test</key><true/></dict></plist>" dataUsingEncoding:NSUTF8StringEncoding];
      NSError *err = nil;
      NSData *sig = sign_absinthe(sample, &err);
      if (sig.length > 0) {
        fprintf(stderr, "[nac-relay] SELF-TEST OK: in=%lu -> sig=%lu bytes\n",
                (unsigned long)sample.length, (unsigned long)sig.length);
        return 0;
      }
      fprintf(stderr, "[nac-relay] SELF-TEST FAILED: err=%s:%ld (%s)\n",
              err ? (err.domain.UTF8String ?: "?") : "nil",
              err ? (long)err.code : 0L,
              err ? (err.localizedDescription.UTF8String ?: "") : "");
      return 1;
    }

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
      perror("bind");
      close(srv);
      return 1;
    }
    if (listen(srv, 16) != 0) {
      perror("listen");
      close(srv);
      return 1;
    }
    fprintf(stderr, "[nac-relay] listening on http://127.0.0.1:%u\n", port);
    while (!g_stop) {
      int cfd = accept(srv, NULL, NULL);
      if (cfd < 0) {
        if (errno == EINTR) continue;
        usleep(50000);
        continue;
      }
      handle_client(cfd);
    }
    close(srv);
    return 0;
  }
}
