// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lightweight rootless TweakInject.dylib loader + process-scoped DYLD_INTERPOSE:
//   1. Keychain akpu/SecAccessControl -> cku remap (auth & store processes)
//   2. FairPlay Mach/XPC lookup short-circuit (store processes, since fairplayd.H2 is disabled)
//
// For non-matching processes (including SpringBoard and unrelated apps), every hook
// returns immediately with near-zero overhead.

#import <CoreFoundation/CoreFoundation.h>
#import <Security/Security.h>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef DYLD_INTERPOSE
#define DYLD_INTERPOSE(_replacement, _replacee) \
  __attribute__((used)) static struct { \
    const void *replacement; \
    const void *replacee; \
  } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
      (const void *)(unsigned long)&_replacement, \
      (const void *)(unsigned long)&_replacee \
  }
#endif

extern "C" {
int bootstrap_look_up(uint32_t bp, const char *service_name, uint32_t *sp);
int bootstrap_look_up2(uint32_t bp, const char *service_name, uint32_t *sp, pid_t target_pid, uint64_t flags);
void *idroid_orig_xpc_create_mach(const char *name, void *targetq, uint64_t flags)
    __asm__("_xpc_connection_create_mach_service");
void *xpc_connection_create(const char *name, void *targetq);
void *xpc_endpoint_create(void *connection);
void *xpc_connection_create_from_endpoint(void *endpoint);
void xpc_connection_set_target_queue(void *connection, void *targetq);
void xpc_connection_set_event_handler(void *connection, void (^handler)(void *event));
void xpc_connection_cancel(void *connection);
void xpc_connection_resume(void *connection);
void xpc_release(void *object);
}

static bool g_proc_checked = false;
static bool g_kc_remap_enabled = false;
static bool g_fp_guard_enabled = false;
static __thread int t_in_sec_item = 0;
static __thread int t_in_fp_xpc = 0;

static void check_proc_once(void) {
  if (g_proc_checked) return;
  const char *p = getprogname();
  static const char *const kKcProcs[] = {
      "akd", "accountsd", "appleaccountd", "cdpd", "cloudd", "apsd",
      "ind", "identityservicesd", "familycircled", "Preferences",
      "AppStore", "appstored", "amsaccountsd", "itunesstored", "amsengagementd",
      "storekitd", "jetpackassetd", "MobileStore", "Setup", "PurpleBuddy",
  };
  static const char *const kStoreProcs[] = {
      "AppStore", "appstored", "amsaccountsd", "itunesstored", "amsengagementd",
      "storekitd", "jetpackassetd", "MobileStore", "Weather", "weatherd",
      "WeatherWidget", "Stocks", "Music", "accountsd",
  };
  if (p) {
    for (size_t i = 0; i < sizeof(kKcProcs) / sizeof(kKcProcs[0]); ++i) {
      if (strcmp(p, kKcProcs[i]) == 0) {
        g_kc_remap_enabled = true;
        break;
      }
    }
    for (size_t i = 0; i < sizeof(kStoreProcs) / sizeof(kStoreProcs[0]); ++i) {
      if (strcmp(p, kStoreProcs[i]) == 0) {
        g_fp_guard_enabled = true;
        break;
      }
    }
  }
  g_proc_checked = true;
}

static bool is_fairplay_service_name(const char *name) {
  if (!name) return false;
  return strncmp(name, "com.apple.fairplayd", 19) == 0 ||
         strncmp(name, "com.apple.fpsd", 14) == 0;
}

// --- Keychain akpu -> cku interpose ---

static CFDictionaryRef adjust_kc_dict(CFDictionaryRef dict) {
  if (!dict || CFGetTypeID(dict) != CFDictionaryGetTypeID()) return NULL;
  CFTypeRef ac = CFDictionaryGetValue(dict, kSecAttrAccessControl);
  CFTypeRef acc = CFDictionaryGetValue(dict, kSecAttrAccessible);
  bool need = false;
  if (ac != NULL) {
    need = true;
  } else if (acc != NULL && CFGetTypeID(acc) == CFStringGetTypeID() &&
             CFEqual(acc, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly)) {
    need = true;
  }
  if (!need) return NULL;
  CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, dict);
  if (!copy) return NULL;
  if (ac != NULL) CFDictionaryRemoveValue(copy, kSecAttrAccessControl);
  CFDictionarySetValue(copy, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
  return copy;
}

static OSStatus hook_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
  check_proc_once();
  if (t_in_sec_item == 0 && g_kc_remap_enabled) {
    CFDictionaryRef adj = adjust_kc_dict(attributes);
    if (adj) {
      t_in_sec_item++;
      OSStatus st = SecItemAdd(adj, result);
      t_in_sec_item--;
      CFRelease(adj);
      return st;
    }
  }
  return SecItemAdd(attributes, result);
}

static OSStatus hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attrs) {
  check_proc_once();
  if (t_in_sec_item == 0 && g_kc_remap_enabled) {
    CFDictionaryRef adjQ = adjust_kc_dict(query);
    CFDictionaryRef adjA = adjust_kc_dict(attrs);
    if (adjQ || adjA) {
      t_in_sec_item++;
      OSStatus st = SecItemUpdate(adjQ ? adjQ : query, adjA ? adjA : attrs);
      t_in_sec_item--;
      if (adjQ) CFRelease(adjQ);
      if (adjA) CFRelease(adjA);
      return st;
    }
  }
  return SecItemUpdate(query, attrs);
}

// --- FairPlay IPC short-circuit (fairplayd.H2 is disabled on iDroid) ---

static int hook_bootstrap_look_up(uint32_t bp, const char *service_name, uint32_t *sp) {
  check_proc_once();
  if (g_fp_guard_enabled && is_fairplay_service_name(service_name)) {
    if (sp) *sp = 0;
    return 1102;  // BOOTSTRAP_UNKNOWN_SERVICE
  }
  return bootstrap_look_up(bp, service_name, sp);
}

static int hook_bootstrap_look_up2(uint32_t bp, const char *service_name, uint32_t *sp,
                                   pid_t target_pid, uint64_t flags) {
  check_proc_once();
  if (g_fp_guard_enabled && is_fairplay_service_name(service_name)) {
    if (sp) *sp = 0;
    return 1102;  // BOOTSTRAP_UNKNOWN_SERVICE
  }
  return bootstrap_look_up2(bp, service_name, sp, target_pid, flags);
}

static void *hook_xpc_create_mach(const char *name, void *targetq, uint64_t flags) {
  check_proc_once();
  if (g_fp_guard_enabled && t_in_fp_xpc == 0 && is_fairplay_service_name(name)) {
    t_in_fp_xpc++;
    void *client = NULL;
    void *listener = xpc_connection_create(NULL, NULL);
    if (listener) {
      void *ep = xpc_endpoint_create(listener);
      if (ep) {
        client = xpc_connection_create_from_endpoint(ep);
        if (client && targetq) xpc_connection_set_target_queue(client, targetq);
        xpc_release(ep);
      }
      xpc_connection_set_event_handler(listener, ^(void *) {});
      xpc_connection_cancel(listener);
      xpc_connection_resume(listener);
      xpc_release(listener);
    }
    t_in_fp_xpc--;
    if (client) return client;
  }
  return idroid_orig_xpc_create_mach(name, targetq, flags);
}

DYLD_INTERPOSE(hook_SecItemAdd, SecItemAdd);
DYLD_INTERPOSE(hook_SecItemUpdate, SecItemUpdate);
DYLD_INTERPOSE(hook_bootstrap_look_up, bootstrap_look_up);
DYLD_INTERPOSE(hook_bootstrap_look_up2, bootstrap_look_up2);
DYLD_INTERPOSE(hook_xpc_create_mach, idroid_orig_xpc_create_mach);

// --- Rootless TweakInject plugin loader ---

static bool cfarray_contains_cstr(CFArrayRef arr, const char *want) {
  if (!arr || CFGetTypeID(arr) != CFArrayGetTypeID() || !want || !want[0]) return false;
  CFStringRef ws = CFStringCreateWithCString(kCFAllocatorDefault, want, kCFStringEncodingUTF8);
  if (!ws) return false;
  CFIndex n = CFArrayGetCount(arr);
  bool found = false;
  for (CFIndex i = 0; i < n; ++i) {
    CFTypeRef item = CFArrayGetValueAtIndex(arr, i);
    if (item && CFGetTypeID(item) == CFStringGetTypeID() && CFEqual(item, ws)) {
      found = true;
      break;
    }
  }
  CFRelease(ws);
  return found;
}

static bool filter_matches_plist(const char *plist_path, const char *prog, const char *bundle_id) {
  int fd = open(plist_path, O_RDONLY);
  if (fd < 0) return false;
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > 262144) {
    close(fd);
    return false;
  }
  void *buf = malloc((size_t)st.st_size);
  if (!buf) {
    close(fd);
    return false;
  }
  ssize_t nr = read(fd, buf, (size_t)st.st_size);
  close(fd);
  if (nr != st.st_size) {
    free(buf);
    return false;
  }
  CFDataRef data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, (const UInt8 *)buf, nr, kCFAllocatorNull);
  CFPropertyListRef pl = data ? CFPropertyListCreateWithData(kCFAllocatorDefault, data, kCFPropertyListImmutable, NULL, NULL) : NULL;
  if (data) CFRelease(data);
  free(buf);
  if (!pl || CFGetTypeID(pl) != CFDictionaryGetTypeID()) {
    if (pl) CFRelease(pl);
    return false;
  }
  bool matched = false;
  CFDictionaryRef filter = (CFDictionaryRef)CFDictionaryGetValue((CFDictionaryRef)pl, CFSTR("Filter"));
  if (filter && CFGetTypeID(filter) == CFDictionaryGetTypeID()) {
    CFArrayRef exes = (CFArrayRef)CFDictionaryGetValue(filter, CFSTR("Executables"));
    CFArrayRef bundles = (CFArrayRef)CFDictionaryGetValue(filter, CFSTR("Bundles"));
    if (cfarray_contains_cstr(exes, prog) || cfarray_contains_cstr(bundles, bundle_id)) {
      matched = true;
    }
  }
  CFRelease(pl);
  return matched;
}

__attribute__((constructor))
static void tweakinject_loader_init(void) {
  const char *prog = getprogname();
  if (!prog || strcmp(prog, "launchd") == 0 || strncmp(prog, "idroid-", 7) == 0) return;

  char bid_buf[256] = {0};
  CFBundleRef main_bundle = CFBundleGetMainBundle();
  if (main_bundle) {
    CFStringRef bid = CFBundleGetIdentifier(main_bundle);
    if (bid) CFStringGetCString(bid, bid_buf, sizeof(bid_buf), kCFStringEncodingUTF8);
  }

  static const char *const kDir = "/var/jb/usr/lib/TweakInject";
  DIR *d = opendir(kDir);
  if (!d) return;
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    size_t nlen = strlen(ent->d_name);
    if (nlen <= 6 || strcmp(ent->d_name + nlen - 6, ".plist") != 0) continue;
    char ppath[512], dpath[512];
    snprintf(ppath, sizeof(ppath), "%s/%s", kDir, ent->d_name);
    if (!filter_matches_plist(ppath, prog, bid_buf)) continue;
    char stem[256];
    size_t slen = nlen - 6;
    if (slen >= sizeof(stem)) continue;
    memcpy(stem, ent->d_name, slen);
    stem[slen] = '\0';
    snprintf(dpath, sizeof(dpath), "%s/%s.dylib", kDir, stem);
    if (access(dpath, R_OK) == 0) {
      (void)dlopen(dpath, RTLD_NOW | RTLD_GLOBAL);
    }
  }
  closedir(d);
}
