// ============================================================================
//  iSSBypass — IOSSecuritySuite Bypass
//  Bypasses all detection vectors from IOSSecuritySuite v2.2.0
//
// ============================================================================

// ============================================================================
//  iSSBypass — IOSSecuritySuite Bypass
//  Bypasses all detection vectors from IOSSecuritySuite v2.2.0
//
//  Authors:
//    Leeksov — bypass & UI    (https://t.me/leeksov_coding)
//    Markuz  — legacy code    (https://t.me/markuz_coding)
// ============================================================================

#pragma mark - Imports

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonDigest.h>
#import <mach-o/getsect.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <os/lock.h>
#import <os/log.h>
#import <asl.h>
#import <copyfile.h>
#import "fishhook.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <errno.h>
#include <spawn.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>
#include <dirent.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/sysctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/attr.h>
#include <sys/utsname.h>

// ============================================================================
#pragma mark - Jailbreak Path Lists
// ============================================================================

// Paths checked by JailbreakChecker.swift + FileChecker.swift
static NSArray *suspiciousPaths = nil;

// Paths used by is_jailbreak_path() for containsString matching
static BOOL is_jailbreak_path(const char *path) {
    static NSArray *jbPaths = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        jbPaths = @[
            // --- Dopamine / rootless jailbreak ---
            @"/var/jb",
            @"/var/jb/basebin/jbinit",
            @"/var/jb/basebin/launchd",
            @"/var/jb/basebin/roothelper",
            @"/var/jb/basebin/devhelper",
            @"/var/jb/basebin/bootstrap.db",
            @"/var/jb/basebin/dopamine.json",
            @"/var/jb/usr/lib/libjailbreak.dylib",
            @"/var/jb/usr/lib/libdopamine.dylib",
            @"/var/jb/usr/lib/pspawn_payload.dylib",
            @"/var/jb/usr/lib/systemhook.dylib",
            @"/var/jb/usr/lib/libdopamine-tweak.dylib",
            @"/var/jb/usr/lib/libdopamine-inject.dylib",
            @"/var/jb/usr/lib/libjailbreak-updater.dylib",
            @"/var/jb/usr/lib/libjbd_payload.dylib",
            @"/var/jb/usr/lib/libsysinfo_dopamine.dylib",
            @"/var/jb/usr/lib/TweakInject",
            @"/var/jb/usr/lib/TweakInject/Dopamine.dylib",
            @"/var/jb/usr/lib/TweakInject/GlobalHooks.plist",
            @"/var/jb/usr/lib/TweakInject/PSpawn.dylib",
            @"/var/jb/usr/lib/TweakInject/PreBoot.dylib",
            @"/var/jb/usr/lib/hook/HookSpringBoard.dylib",
            @"/var/jb/usr/lib/hook/HookBackboard.dylib",
            @"/var/jb/usr/lib/hook/HookSecurityd.dylib",
            @"/var/jb/usr/lib/hook/HookAMFID.dylib",
            @"/var/jb/usr/lib/hook/HookDetector.dylib",
            @"/var/jb/usr/lib/systemhook/launchd_hook.dylib",
            @"/var/jb/usr/lib/systemhook/antidetect.dylib",
            @"/var/jb/usr/lib/debug/libdopamine.dSYM",
            @"/var/jb/usr/lib/debug/libjailbreak.dSYM",
            @"/var/jb/usr/libexec/jailbreakd",
            @"/var/jb/usr/libexec/trustcache_rebuild",
            @"/var/jb/usr/libexec/jbctl",
            @"/var/jb/usr/libexec/jbdaemon",
            @"/var/jb/usr/libexec/amfid_payload.dylib",
            @"/var/jb/usr/libexec/trustcachectl",
            @"/var/jb/usr/libexec/launchd_jb",
            @"/var/jb/usr/libexec/substrate_helper",
            @"/var/jb/usr/libexec/filza",
            @"/var/jb/usr/libexec/xpc/DopamineXPCService.xpc",
            @"/var/jb/usr/libexec/xpc/com.opa334.jailbreakd.xpc",
            @"/var/jb/usr/libexec/jbd_xpc_service",
            @"/var/jb/usr/share/sandbox/Dopamine.sb",
            @"/var/jb/usr/share/sandbox/jailbreakd.sb",
            @"/var/jb/usr/share/sandbox/DopamineTweak.sb",
            @"/var/jb/Library/LaunchDaemons/com.opa334.jailbreakd.plist",
            @"/var/jb/Library/LaunchDaemons/com.opa334.trustcache_rebuild.plist",
            @"/var/jb/Library/MobileSubstrate/DynamicLibraries/DopamineHooks.dylib",
            @"/var/jb/Library/MobileSubstrate/DynamicLibraries/AppSync.dylib",
            @"/var/jb/Library/PreferenceBundles/CranePrefs.bundle",
            @"/var/jb/Library/PreferenceBundles/LibertyLite.bundle",
            @"/var/jb/etc/dopamine/bootstrap.tar",
            @"/var/jb/etc/dopamine/launchd.conf",
            @"/var/jb/etc/dopamine/jailbreakd.conf",
            @"/var/jb/Applications/Filza.app",
            @"/var/jb/Applications/NewTerm.app",
            @"/var/jb/Applications/iCleaner.app",
            @"/var/jb/private/preboot/active.dopamine",
            @"/var/jb/private/var/db/kernelcache",
            @"/var/jb/private/var/db/.kernel_patch_v2",
            @"/var/jb/private/var/mobile/kernel_patches",
            @"/var/jb/private/var/mobile/.dopamine_safehouse",
            @"/var/jb/System/Library/Extensions/Jailbreak.kext",
            @"/var/jb/System/Library/Extensions/DopaminePlugins.kext",
            @"/var/jb/System/Library/CoreServices/SystemVersion_dopamine.plist",
            @"/var/jb/System/Library/PrivateFrameworks/JailbreakKit.framework",
            @"/var/jb/var/log/dopamine.log",
            @"/var/jb/var/log/dopamine_jit.log",
            @"/var/jb/var/log/jailbreakd_crash.log",
            @"/var/jb/var/mobile/Library/Preferences/com.opa334.Dopamine.plist",
            @"/var/jb/var/mobile/Library/Preferences/com.opa334.shadow.plist",
            @"/var/jb/var/mobile/Library/Logs/CrashReporter/DopamineJIT.crash",
            @"/var/jb/var/mobile/Library/Logs/CrashReporter/Jailbreakd.crash",
            @"/var/jb/var/mobile/Library/Signatures/dopamine.sig",
            @"/var/jb/var/mobile/Library/Signatures/tweak_cert.db",
            @"/var/jb/var/mobile/Library/Updates/DopamineOTA.plist",
            @"/var/jb/var/mobile/Library/Dopamine",
            @"/var/jb/var/mobile/Library/Dopamine/ManagedPreferences",
            @"/var/jb/var/mobile/Library/Dopamine/Repositories",
            @"/var/jb/var/mobile/Library/Caches/RocketBootstrap",
            @"/var/jb/var/mobile/Library/Caches/com.opa334.dopamine.cache",
            @"/var/jb/var/mobile/Library/Caches/com.opa334.Dopamine",
            @"/var/jb/var/mobile/Media/dopamine_backup.tar",
            @"/var/jb/var/tmp/dopamine_loader",
            @"/var/jb/var/tmp/bootstrap.tmp",
            @"/var/jb/var/tmp/jailbreakd.lock",
            @"/var/jb/var/backups/dopamine_bootstrap.bak",
            @"/var/jb/.dopamine_installed",
            @"/var/jb/.jbinit_override",
            @"/var/jb/.ellekit_magic",

            // --- Classic jailbreak paths (checked by iSS) ---
            @"/Applications/Cydia.app",
            @"/Applications/TrollStore.app",
            @"/Library/MobileSubstrate/MobileSubstrate.dylib",
            @"/Library/MobileSubstrate/DynamicLibraries/",
            @"/usr/sbin/sshd",
            @"/usr/bin/ssh",
            @"/usr/bin/sshd",
            @"/usr/lib/libhooker.dylib",
            @"/usr/lib/libellekit.dylib",
            @"/usr/lib/libkrw",
            @"/usr/lib/libsubstitute.dylib",
            @"/usr/lib/ellekit.dylib",
            @"/usr/lib/TweakLoader.dylib",
            @"/usr/lib/substrate",
            @"/usr/libexec/trollstored",
            @"/bin/bash",
            @"/etc/apt/",
            @"/etc/apt/sources.list.d/sileo.sources",
            @"/etc/ssh/sshd_config",
            @"/private/var/jb",
            @"/private/etc/alternatives",
            @"/private/var/tmp/cydia.log",
            @"/var/containers/Bundle/jb",
            @"/var/containers/TrollStore",
            @"/var/lib/dpkg/info/mobilesubstrate.md5sums",
            @"/var/mobile/Library/Application Support/TrollStore",
            @"/var/mobile/Library/Preferences/ABPattern",
            @"/var/mobile/Library/Preferences/me.jjolano.shadow.plist",
            @"/var/mobile/Library/Preferences/com.ichitaso.choicy.plist",

            // --- iSS JailbreakChecker specific paths ---
            @"/Library/MobileSubstrate/DynamicLibraries.plist",
            @"/System/Library/LaunchDaemons/com.ikey.bbot.plist",
            @"/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
            @"/var/cache/apt",
            @"/var/lib/apt",
            @"/var/lib/cydia",
            @"/var/log/syslog",
            @"/bin/sh",
            @"/usr/bin/dpkg",
            @"/usr/sbin/frida-server",
            @"/usr/bin/cycript",
            @"/usr/local/bin/cycript",
            @"/Applications/Sileo.app",
            @"/Applications/Zebra.app",
            @"/Applications/Substitute.app",
        ];
    });

    if (!path || path[0] == '\0') return NO;
    NSString *nsPath = [NSString stringWithUTF8String:path];
    for (NSString *jbPath in jbPaths) {
        if ([nsPath containsString:jbPath]) return YES;
    }
    return NO;
}

// ============================================================================
#pragma mark - DYLD Hooks (bypasses iSS dyld image inspection)
// ============================================================================

namespace DYLDHook {

static const char* (*orig_dyld_get_image_name)(uint32_t);
static uint32_t (*orig_dyld_image_count)(void);
static const struct mach_header* (*orig_dyld_get_image_header)(uint32_t);
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t);

// Libraries detected by iSS JailbreakChecker + ReverseEngineeringToolsChecker
static NSArray* getSuspiciousLibraries() {
    static NSArray *suspicious;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        suspicious = @[
            // Substrate / Substitute / Hooking
            @"systemhook.dylib", @"SubstrateLoader.dylib",
            @"MobileSubstrate.dylib", @"TweakInject.dylib",
            @"CydiaSubstrate", @"cynject",
            @"SubstrateInserter", @"SubstrateBootstrap",
            @"libhooker", @"Substitute",
            @"ellekit", @"libkrw", @"libroot",
            @"libdopamine-tweak.dylib",
            @"libjailbreak-updater.dylib",
            @"amfid_payload.dylib",
            @"pspawn_payload",
            // SSL bypass tools
            @"SSLKillSwitch2.dylib", @"SSLKillSwitch.dylib", @"SSLKillSwitch3.dylib",
            // Reverse engineering (iSS ReverseEngineeringToolsChecker)
            @"FridaGadget", @"frida", @"libcycript",
            // Tweaks & anti-detection
            @"Shadow", @"ABypass", @"FlyJB",
            @"Cephei", @"PreferenceLoader",
            @"RocketBootstrap", @"WeeLoader",
            @"CustomWidgetIcons", @"Flex",
            @"Electra", @"AppSyncUnified-FrontBoard.dylib",
            @"coc.dylib", @"Dopamine",
            @"libjailbreak", @"sandbox", @"basebin",
            @"trustcachectl",
        ];
    });
    return suspicious;
}

static bool isSuspiciousLibrary(const char* name) {
    if (!name) return false;
    NSString *imageName = [NSString stringWithUTF8String:name];
    for (NSString *lib in getSuspiciousLibraries()) {
        if ([imageName containsString:lib]) return true;
    }
    return false;
}

const char* replaced_dyld_get_image_name(uint32_t idx) {
    static NSString *appPath;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ appPath = [[NSBundle mainBundle] executablePath]; });
    if (idx == 0) return [appPath UTF8String];
    const char* original = orig_dyld_get_image_name(idx);
    if (isSuspiciousLibrary(original)) {
        NSLog(@"[iSSBypass] Blocked dyld image: %s", original);
        return "/usr/lib/libc++.1.dylib";
    }
    return original;
}

uint32_t replaced_dyld_image_count() { return orig_dyld_image_count(); }

const struct mach_header* replaced_dyld_get_image_header(uint32_t idx) {
    return isSuspiciousLibrary(orig_dyld_get_image_name(idx))
        ? orig_dyld_get_image_header(0)
        : orig_dyld_get_image_header(idx);
}

intptr_t replaced_dyld_get_image_vmaddr_slide(uint32_t idx) {
    return isSuspiciousLibrary(orig_dyld_get_image_name(idx))
        ? orig_dyld_get_image_vmaddr_slide(0)
        : orig_dyld_get_image_vmaddr_slide(idx);
}

} // namespace DYLDHook

// ============================================================================
#pragma mark - Network Hooks (bypasses iSS port scanning)
// ============================================================================
// iSS ReverseEngineeringToolsChecker checks ports: 27042 (Frida), 4444 (Needle),
// 22 (SSH), 44 (checkra1n). We also block common debug ports.

namespace NetworkHook {

static const int blocked_ports[] = {22, 44, 4444, 12345, 1337, 27042, 31337, 19999};
static const size_t blocked_ports_count = sizeof(blocked_ports) / sizeof(blocked_ports[0]);
static int (*orig_connect)(int, const struct sockaddr *, socklen_t);

int hooked_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (addr && addr->sa_family == AF_INET) {
        int port = ntohs(reinterpret_cast<const struct sockaddr_in*>(addr)->sin_port);
        for (size_t i = 0; i < blocked_ports_count; ++i) {
            if (port == blocked_ports[i]) {
                NSLog(@"[iSSBypass] Blocked port: %d", port);
                errno = ECONNREFUSED;
                return -1;
            }
        }
    }
    return orig_connect(sockfd, addr, addrlen);
}

} // namespace NetworkHook

// ============================================================================
#pragma mark - URL Scheme Hook (bypasses iSS canOpenURL check)
// ============================================================================
// iSS checks: undecimus://, sileo://, zbra://, filza://

static BOOL (*original_canOpenURL)(id, SEL, NSURL*);

static BOOL replaced_canOpenURL(id self, SEL _cmd, NSURL *url) {
    static NSSet *blocked;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        blocked = [NSSet setWithObjects:
            @"cydia", @"sileo", @"zbra", @"filza", @"tipa",
            @"undecimus", @"activator", nil];
    });
    NSString *scheme = [[url scheme] lowercaseString];
    if (scheme && [blocked containsObject:scheme]) {
        NSLog(@"[iSSBypass] Blocked canOpenURL: %@", scheme);
        return NO;
    }
    return original_canOpenURL(self, _cmd, url);
}

// ============================================================================
#pragma mark - Process Hiding (bypasses iSS sysctl checks)
// ============================================================================
// iSS DebuggerChecker uses sysctl for P_TRACED and parent PID checks

static const char *hidden_processes[] = {
    "jailbreakd", "Dopamine", "jbdaemon", "amfid_payload",
    "trustcachectl", "jbctl", "sbreload", "substrated",
    "ellekitd", "fakeprocd", "libhooker", "rocketd",
    "trollstored", "TrollStore", "trollstorehelper",
    "frida-server", "cycript",
};
static const size_t hidden_processes_count = sizeof(hidden_processes) / sizeof(hidden_processes[0]);

static bool should_hide_process(const char *name) {
    for (size_t i = 0; i < hidden_processes_count; i++) {
        if (strstr(name, hidden_processes[i])) return true;
    }
    return false;
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);

int hooked_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int result = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (result != 0 || !oldp) return result;

    if (namelen == 4 && name[0] == CTL_KERN && name[1] == KERN_PROC) {
        if (name[2] == KERN_PROC_ALL) {
            // Filter hidden processes from list
            struct kinfo_proc *list = (struct kinfo_proc *)oldp;
            size_t count = *oldlenp / sizeof(struct kinfo_proc);
            size_t new_count = 0;
            for (size_t i = 0; i < count; i++) {
                if (!should_hide_process(list[i].kp_proc.p_comm)) {
                    list[new_count++] = list[i];
                }
            }
            *oldlenp = new_count * sizeof(struct kinfo_proc);
        } else if (name[2] == KERN_PROC_PID) {
            struct kinfo_proc *proc = (struct kinfo_proc *)oldp;
            if (proc) {
                // iSS DebuggerChecker: clear P_TRACED flag
                proc->kp_proc.p_flag &= ~P_TRACED;

                if (should_hide_process(proc->kp_proc.p_comm)) {
                    memset(proc, 0, sizeof(struct kinfo_proc));
                    *oldlenp = 0;
                }
            }
        }
    }
    return result;
}

// ============================================================================
#pragma mark - File System Hooks (bypasses iSS FileChecker)
// ============================================================================
// iSS FileChecker uses: stat, fopen, access, statvfs, statfs, getfsstat

static int (*orig_stat)(const char *, struct stat *);
static FILE* (*orig_fopen)(const char*, const char*);
static int (*orig_access)(const char *, int);
static int (*orig_openat)(int, const char*, int, mode_t);
static int (*orig_fstatat)(int, const char*, struct stat*, int);
static ssize_t (*orig_readlink)(const char*, char*, size_t);
static int (*orig_open)(const char *, int, ...);
static int (*orig_lstat)(const char *, struct stat *);
static void *(*orig_dlopen)(const char *, int);
static DIR *(*orig_opendir)(const char *);
static int (*orig_fcntl)(int, int, ...);
static int (*orig_fstat)(int, struct stat*);
static int (*orig_fstat64)(int, struct stat*);
static os_unfair_lock open_lock = OS_UNFAIR_LOCK_INIT;

int hooked_stat(const char *path, struct stat *buf) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    return [suspiciousPaths containsObject:nsPath] ? -1 : orig_stat(path, buf);
}

FILE* hooked_fopen(const char* path, const char* mode) {
    NSString *nsPath = [NSString stringWithUTF8String:path];
    return [suspiciousPaths containsObject:nsPath] ? NULL : orig_fopen(path, mode);
}

int hooked_access(const char *path, int mode) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    return [suspiciousPaths containsObject:nsPath] ? -1 : orig_access(path, mode);
}

int hooked_openat(int fd, const char *path, int flags, mode_t mode) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([suspiciousPaths containsObject:nsPath]) { errno = ENOENT; return -1; }
    return orig_openat(fd, path, flags, mode);
}

int hooked_fstatat(int fd, const char *path, struct stat *buf, int flags) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    return [suspiciousPaths containsObject:nsPath] ? -1 : orig_fstatat(fd, path, buf, flags);
}

ssize_t hooked_readlink(const char *path, char *buf, size_t size) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([suspiciousPaths containsObject:nsPath]) { errno = ENOENT; return -1; }
    return orig_readlink(path, buf, size);
}

int hooked_open(const char *pathname, int flags, ...) {
    os_unfair_lock_lock(&open_lock);
    if (!pathname || is_jailbreak_path(pathname)) {
        errno = ENOENT;
        os_unfair_lock_unlock(&open_lock);
        return -1;
    }
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args; va_start(args, flags);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
    }
    int result = orig_open(pathname, flags, mode);
    os_unfair_lock_unlock(&open_lock);
    return result;
}

int hooked_lstat(const char *path, struct stat *buf) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([suspiciousPaths containsObject:nsPath] || is_jailbreak_path(path)) {
        errno = ENOENT; return -1;
    }
    return orig_lstat(path, buf);
}

// Bypasses iSS dlopen-based library detection
void *hooked_dlopen(const char *path, int mode) {
    if (path && DYLDHook::isSuspiciousLibrary(path)) {
        NSLog(@"[iSSBypass] Blocked dlopen: %s", path);
        return NULL;
    }
    return orig_dlopen(path, mode);
}

DIR *hooked_opendir(const char *name) {
    NSString *nsPath = [NSString stringWithUTF8String:name];
    if ([suspiciousPaths containsObject:nsPath] || is_jailbreak_path(name)) {
        errno = ENOENT; return NULL;
    }
    return orig_opendir(name);
}

// ============================================================================
#pragma mark - fcntl / fstat Hooks
// ============================================================================

int hooked_fcntl(int fd, int cmd, ...) {
    va_list args; va_start(args, cmd);
    void *arg = va_arg(args, void *); va_end(args);
    int result = orig_fcntl(fd, cmd, arg);
    if (cmd == F_GETPATH && result == 0) {
        char *path = static_cast<char *>(arg);
        const char* jb[] = {"/var/jb", "/jb", "/private/var/jb"};
        for (auto p : jb) {
            if (strstr(path, p)) {
                memset(path, 0, strlen(p));
                errno = ENOENT; return -1;
            }
        }
    }
    return result;
}

int hooked_fstat(int fd, struct stat *buf) {
    int result = orig_fstat(fd, buf);
    if (result == 0) {
        char path[PATH_MAX];
        if (fcntl(fd, F_GETPATH, path) != -1) {
            if (strstr(path, "/jb") || strstr(path, "Dopamine"))
                memset(buf, 0, sizeof(struct stat));
        }
    }
    return result;
}

int hooked_fstat64(int fd, struct stat *buf) {
    int result = orig_fstat64(fd, buf);
    if (result == 0) {
        char path[PATH_MAX];
        if (fcntl(fd, F_GETPATH, path) != -1) {
            if (strstr(path, "/jb") || strstr(path, "Dopamine"))
                memset(buf, 0, sizeof(struct stat));
        }
    }
    return result;
}

// ============================================================================
#pragma mark - NSFileManager Hook (bypasses iSS fileExistsAtPath)
// ============================================================================

static BOOL (*original_fileExistsAtPath)(NSFileManager *, SEL, NSString *);

static BOOL replaced_fileExistsAtPath(NSFileManager *self, SEL _cmd, NSString *path) {
    return [suspiciousPaths containsObject:path] ? NO : original_fileExistsAtPath(self, _cmd, path);
}

// ============================================================================
#pragma mark - Directory Entry Filtering
// ============================================================================

extern "C" {
    static int (*orig_faccessat)(int, const char *, int, int);
    static struct dirent *(*orig_readdir)(DIR *);
    static int (*orig_statfs)(const char *, struct statfs *);
    static int (*orig_statvfs)(const char *, struct statvfs *);
    static int (*orig_unlink)(const char *);
    static int (*orig_unlinkat)(int, const char*, int);
    static mach_port_t (*orig_mach_task_self)(void);
    static int (*orig_getattrlist)(const char *, struct attrlist *, void *, size_t, unsigned int);
    static int (*orig_getattrlistbulk)(int, struct attrlist *, void *, size_t, uint64_t);
    static ssize_t (*orig_pread)(int, void*, size_t, off_t);
    static ssize_t (*orig_read)(int, void*, size_t);
    static int (*orig_sysctlnametomib)(const char*, int*, size_t*);
}

extern "C" int hooked_faccessat(int fd, const char *path, int mode, int flags) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([suspiciousPaths containsObject:nsPath] || is_jailbreak_path(path)) {
        errno = ENOENT; return -1;
    }
    return orig_faccessat(fd, path, mode, flags);
}

extern "C" struct dirent *hooked_readdir(DIR *dirp) {
    static const char* hidden[] = {
        "libhooker", "ellekit", "substrate", "MobileSubstrate",
        "TweakInject", "Dopamine", "jb-", ".jb_"
    };
    struct dirent *entry;
    while ((entry = orig_readdir(dirp)) != NULL) {
        bool blocked = false;
        for (size_t i = 0; i < sizeof(hidden)/sizeof(hidden[0]); i++) {
            if (strstr(entry->d_name, hidden[i])) { blocked = true; break; }
        }
        if (!blocked) {
            NSString *name = [NSString stringWithUTF8String:entry->d_name];
            blocked = [suspiciousPaths containsObject:name] || is_jailbreak_path(entry->d_name);
        }
        if (!blocked) break;
    }
    return entry;
}

extern "C" int hooked_statfs(const char *path, struct statfs *buf) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([suspiciousPaths containsObject:nsPath] || is_jailbreak_path(path)) {
        errno = ENOENT; return -1;
    }
    return orig_statfs(path, buf);
}

extern "C" int hooked_statvfs(const char *path, struct statvfs *buf) {
    if (!path) return -1;
    NSString *nsPath = [NSString stringWithUTF8String:path ?: ""];
    if ([suspiciousPaths containsObject:nsPath] || is_jailbreak_path(path)) {
        errno = ENOENT; return -1;
    }
    return orig_statvfs(path, buf);
}

extern "C" int hooked_unlink(const char *pathname) {
    NSString *nsPath = [NSString stringWithUTF8String:pathname];
    if ([suspiciousPaths containsObject:nsPath] || is_jailbreak_path(pathname)) {
        errno = EPERM; return -1;
    }
    return orig_unlink(pathname);
}

extern "C" int hooked_unlinkat(int fd, const char *path, int flags) {
    NSString *nsPath = [NSString stringWithUTF8String:path];
    if ([suspiciousPaths containsObject:nsPath] || is_jailbreak_path(path)) {
        errno = EPERM; return -1;
    }
    return orig_unlinkat(fd, path, flags);
}

extern "C" mach_port_t hooked_mach_task_self() {
    static mach_port_t fake_task = MACH_PORT_NULL;
    if (fake_task == MACH_PORT_NULL)
        mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &fake_task);
    return fake_task;
}

extern "C" int hooked_getattrlist(const char *path, struct attrlist *al, void *buf, size_t bufSize, unsigned int opts) {
    if (!path || !al) { errno = EINVAL; return -1; }
    if (is_jailbreak_path(path)) { errno = ENOENT; return -1; }
    int result = orig_getattrlist(path, al, buf, bufSize, opts);
    if (result == 0 && (al->commonattr & ATTR_CMN_NAME)) {
        char *namePtr = ((char *)buf) + sizeof(u_int32_t);
        NSString *fileName = [NSString stringWithUTF8String:namePtr];
        if ([suspiciousPaths containsObject:fileName])
            memset(namePtr, 0, strlen(namePtr));
    }
    return result;
}

extern "C" int hooked_getattrlistbulk(int dirfd, struct attrlist *al, void *buf, size_t bufSize, uint64_t flags) {
    int count = orig_getattrlistbulk(dirfd, al, buf, bufSize, flags);
    if (count > 0) {
        char *cur = (char *)buf;
        int filtered = 0;
        for (int i = 0; i < count; i++) {
            u_int32_t len = *(u_int32_t *)cur;
            char *name = cur + sizeof(u_int32_t);
            if (!is_jailbreak_path(name)) {
                memmove((char *)buf + filtered * len, cur, len);
                filtered++;
            }
            cur += len;
        }
        return filtered;
    }
    return count;
}

// ============================================================================
#pragma mark - Read Hooks
// ============================================================================

extern "C" ssize_t hooked_pread(int fd, void *buf, size_t nbyte, off_t offset) {
    char path[PATH_MAX];
    if (fcntl(fd, F_GETPATH, path) != -1 && is_jailbreak_path(path)) {
        errno = EPERM; return -1;
    }
    return orig_pread(fd, buf, nbyte, offset);
}

extern "C" ssize_t hooked_read(int fd, void *buf, size_t nbyte) {
    char path[PATH_MAX];
    if (fcntl(fd, F_GETPATH, path) != -1 && is_jailbreak_path(path)) {
        errno = EPERM; return -1;
    }
    return orig_read(fd, buf, nbyte);
}

extern "C" int hooked_sysctlnametomib(const char *name, int *mibp, size_t *sizep) {
    const char* blocked[] = {"kern.jailbreak", "vm.loadavg", "hw.machine"};
    for (size_t i = 0; i < sizeof(blocked)/sizeof(blocked[0]); i++) {
        if (strstr(name, blocked[i])) return ENOENT;
    }
    return orig_sysctlnametomib(name, mibp, sizep);
}

// ============================================================================
#pragma mark - Task Info Hook (bypasses iSS DYLD info inspection)
// ============================================================================

static kern_return_t (*orig_task_info)(task_inspect_t, task_flavor_t, task_info_t, mach_msg_type_number_t *);
static os_unfair_lock task_info_lock = OS_UNFAIR_LOCK_INIT;

kern_return_t hooked_task_info(task_inspect_t target, task_flavor_t flavor,
    task_info_t info_out, mach_msg_type_number_t *cnt) {
    if (!info_out || !cnt) return KERN_INVALID_ARGUMENT;
    if (target == MACH_PORT_NULL) return KERN_INVALID_TASK;

    os_unfair_lock_lock(&task_info_lock);
    kern_return_t kr = orig_task_info(target, flavor, info_out, cnt);
    if (kr == KERN_SUCCESS && flavor == TASK_DYLD_INFO && *cnt >= TASK_DYLD_INFO_COUNT) {
        struct task_dyld_info *di = (struct task_dyld_info *)info_out;
        static uint64_t orig_addr = di->all_image_info_addr;
        static uint64_t orig_size = di->all_image_info_size;
        if (target != mach_task_self()) {
            di->all_image_info_addr = 0;
            di->all_image_info_size = 0;
        } else {
            di->all_image_info_addr = orig_addr;
            di->all_image_info_size = orig_size;
        }
    }
    os_unfair_lock_unlock(&task_info_lock);
    return kr;
}

// ============================================================================
#pragma mark - System Info Hooks
// ============================================================================

static int (*orig_uname)(struct utsname *);
static int (*orig_getxattr)(const char *, const char *, void *, size_t, u_int32_t);

int hooked_uname(struct utsname *uts) {
    int result = orig_uname(uts);
    if (result == 0) {
        strncpy(uts->version, "Darwin Kernel Version 23.5.0...", sizeof(uts->version) - 1);
        strncpy(uts->release, "23.5.0", sizeof(uts->release) - 1);
        strncpy(uts->sysname, "Darwin", sizeof(uts->sysname) - 1);
        memset(uts->version + strlen(uts->version), 0, sizeof(uts->version) - strlen(uts->version));
    }
    return result;
}

int hooked_getxattr(const char *path, const char *name, void *value, size_t size, u_int32_t pos) {
    if (strcmp(name, "com.apple.rootless") == 0) return -1;
    return orig_getxattr(path, name, value, size, pos);
}

// ============================================================================
#pragma mark - Environment Hook (bypasses DYLD env detection)
// ============================================================================

extern "C" char ***_NSGetEnviron(void);

static void hook_environ() {
    char ***env = _NSGetEnviron();
    static char *disguise = strdup("DISGUISE_ENV=1");
    for (int i = 0; (*env)[i] != NULL; i++) {
        if (strstr((*env)[i], "DYLD_") || strstr((*env)[i], "DOPAMINE") || strstr((*env)[i], "TROLLSTORE"))
            (*env)[i] = disguise;
    }
}

// ============================================================================
#pragma mark - Terminal / Debug Hooks (bypasses iSS DebuggerChecker)
// ============================================================================

static int (*orig_isatty)(int);

int hooked_isatty(int fd) {
    char path[PATH_MAX];
    if (fcntl(fd, F_GETPATH, path) != -1) {
        const char *dangerous[] = {"/dev/ttys", "/var/jb", "com.apple.dyld_debug"};
        for (size_t i = 0; i < sizeof(dangerous)/sizeof(dangerous[0]); i++) {
            if (strstr(path, dangerous[i])) return 0;
        }
    }
    if (fd == STDIN_FILENO || fd == STDOUT_FILENO || fd == STDERR_FILENO) return 0;
    return orig_isatty(fd);
}

// ============================================================================
#pragma mark - Fork Hook (bypasses iSS fork sandbox check)
// ============================================================================
// iSS JailbreakChecker calls fork() — on stock iOS fork returns -1,
// on jailbroken it succeeds. We make it always fail.

static pid_t (*orig_fork)(void);

pid_t hooked_fork(void) {
    NSLog(@"[iSSBypass] Blocked fork()");
    errno = EAGAIN;
    return -1;
}

// ============================================================================
#pragma mark - Execution Hooks
// ============================================================================

static int (*orig_system)(const char *);
static FILE *(*orig_popen)(const char *, const char *);
static int (*orig_syscall)(int, ...);
static int (*orig_dladdr)(const void *, Dl_info *);

int hooked_system(const char *cmd) {
    if (cmd) {
        NSString *nsCmd = [NSString stringWithUTF8String:cmd];
        if ([nsCmd containsString:@"Cydia"] || [nsCmd containsString:@"apt-get"] ||
            [nsCmd containsString:@"/Applications/"] || [nsCmd containsString:@"sshd"])
            return -1;
    }
    return orig_system(cmd);
}

FILE *hooked_popen(const char *cmd, const char *mode) {
    if (cmd) {
        NSString *nsCmd = [NSString stringWithUTF8String:cmd];
        if ([nsCmd containsString:@"jailbreak"] || [nsCmd containsString:@"Dopamine"])
            return NULL;
    }
    return orig_popen(cmd, mode);
}

int hooked_syscall(int number, ...) {
    va_list args; va_start(args, number);
    const char *path = NULL;

    switch (number) {
        case SYS_open:
            path = va_arg(args, const char*);
            if (is_jailbreak_path(path)) { va_end(args); errno = ENOENT; return -1; }
            break;
        case SYS_openat:
            va_arg(args, int);
            path = va_arg(args, const char*);
            if (is_jailbreak_path(path)) { va_end(args); errno = ENOENT; return -1; }
            break;
        case SYS_stat: case SYS_lstat:
            path = va_arg(args, const char*);
            if (is_jailbreak_path(path)) { va_end(args); errno = ENOENT; return -1; }
            break;
    }
    va_end(args);

    va_start(args, number);
    int ret = 0;
    switch (number) {
        case SYS_open: {
            const char *p = va_arg(args, const char*);
            int f = va_arg(args, int); mode_t m = (mode_t)va_arg(args, int);
            ret = orig_syscall(number, p, f, m); break;
        }
        case SYS_openat: {
            int fd = va_arg(args, int); const char *p = va_arg(args, const char*);
            int f = va_arg(args, int); mode_t m = (mode_t)va_arg(args, int);
            ret = orig_syscall(number, fd, p, f, m); break;
        }
        case SYS_stat: {
            const char *p = va_arg(args, const char*);
            struct stat *b = va_arg(args, struct stat*);
            ret = orig_syscall(number, p, b); break;
        }
        default: ret = orig_syscall(number, args);
    }
    va_end(args);
    return ret;
}

// Bypasses iSS RuntimeHookChecker (dladdr-based detection)
int hooked_dladdr(const void *addr, Dl_info *info) {
    int result = orig_dladdr(addr, info);
    if (result != 0 && info && info->dli_fname) {
        if (DYLDHook::isSuspiciousLibrary(info->dli_fname)) {
            memset(info, 0, sizeof(Dl_info));
            return 0;
        }
    }
    return result;
}

// ============================================================================
#pragma mark - Logging Suppression
// ============================================================================

static void (*orig_os_log_impl)(void *, os_log_type_t, const char *, ...);
static void (*orig_asl_log)(aslclient, aslmsg, int, const char *, ...);

void hooked_os_log_impl(void *stream, os_log_type_t type, const char *format, ...) {
    if (format && (strstr(format, "jailbreak") || strstr(format, "Dopamine"))) return;
    va_list args; va_start(args, format);
    if (orig_os_log_impl) orig_os_log_impl(stream, type, format, args);
    va_end(args);
}

void hooked_asl_log(aslclient client, aslmsg msg, int level, const char *format, ...) {
    if (format && (strstr(format, "jailbreak") || strstr(format, "tweak"))) return;
    va_list args; va_start(args, format);
    if (orig_asl_log) orig_asl_log(client, msg, level, format, args);
    va_end(args);
}

// ============================================================================
#pragma mark - Misc Hooks
// ============================================================================

static char* (*orig_realpath)(const char*, char*);
static int (*orig_copyfile_state_get)(copyfile_state_t, uint32_t, void *);

char* hooked_realpath(const char *path, char *resolved) {
    if (is_jailbreak_path(path)) { errno = ENOENT; return NULL; }
    return orig_realpath(path, resolved);
}

int hooked_copyfile_state_get(copyfile_state_t state, uint32_t flag, void *dst) {
    int result = orig_copyfile_state_get(state, flag, dst);
    if (result == 0 && flag == COPYFILE_STATE_SRC_FD) {
        int fd = *(int*)dst;
        char path[PATH_MAX];
        if (fcntl(fd, F_GETPATH, path) != -1 && is_jailbreak_path(path)) return -1;
    }
    return result;
}

// Bypasses iSS objc_getClass("ShadowRuleset") check
static Class (*orig_objc_getClass)(const char *);
Class my_objc_getClass(const char *name) {
    if (strcmp(name, "ShadowRuleset") == 0) {
        NSLog(@"[iSSBypass] Blocked objc_getClass: ShadowRuleset");
        return NULL;
    }
    return orig_objc_getClass(name);
}

// ============================================================================
#pragma mark - Writability Hook (bypasses iSS restricted dir write check)
// ============================================================================
// iSS JailbreakChecker tries to write to /, /root/, /private/, /jb/
// We hook NSFileManager's isWritableFileAtPath: to deny these

static BOOL (*original_isWritableFileAtPath)(NSFileManager *, SEL, NSString *);

static BOOL replaced_isWritableFileAtPath(NSFileManager *self, SEL _cmd, NSString *path) {
    static NSArray *restricted;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        restricted = @[@"/", @"/root/", @"/private/", @"/jb/", @"/var/jb/",
                       @"/private/var/jb/", @"/var/jb"];
    });
    for (NSString *r in restricted) {
        if ([path isEqualToString:r] || [path hasPrefix:@"/var/jb"]) return NO;
    }
    return original_isWritableFileAtPath(self, _cmd, path);
}

// ============================================================================
#pragma mark - Configuration & Initialization
// ============================================================================

static bool isTweakEnabled() {
    NSString *plistPath = @"/var/jb/var/mobile/Library/Preferences/com.glesquad.issbypass.plist";
    NSDictionary *prefs = [NSDictionary dictionaryWithContentsOfFile:plistPath];
    if (![[prefs objectForKey:@"iSSBypassActive"] boolValue]) return false;
    NSString *currentBundleID = [[NSBundle mainBundle] bundleIdentifier];
    if (!currentBundleID) return false;
    NSDictionary *enabledApps = [prefs objectForKey:@"enabledApps"];
    return [[enabledApps objectForKey:currentBundleID] boolValue];
}

__attribute__((constructor)) static void init() {
    // Create prefs if missing
    NSString *plistPath = @"/var/jb/var/mobile/Library/Preferences/com.glesquad.issbypass.plist";
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:plistPath]) {
        [@{@"iSSBypassActive": @NO, @"enabledApps": @{}} writeToFile:plistPath atomically:YES];
        [fm setAttributes:@{NSFileOwnerAccountName: @"mobile",
            NSFileGroupOwnerAccountName: @"mobile",
            NSFilePosixPermissions: @0644} ofItemAtPath:plistPath error:nil];
    }

    if (!isTweakEnabled()) {
        NSLog(@"[iSSBypass] Disabled for %@, skipping", [[NSBundle mainBundle] bundleIdentifier]);
        return;
    }

    NSLog(@"[iSSBypass] Enabled for %@, initializing hooks...", [[NSBundle mainBundle] bundleIdentifier]);

    // Initialize suspicious paths array
    suspiciousPaths = @[
        @"/var/jb", @"/var/jb/basebin/jbinit", @"/var/jb/basebin/launchd", @"/var/jb/basebin/roothelper", @"/var/jb/basebin/devhelper",
        @"/var/jb/usr/lib/libjailbreak.dylib", @"/var/jb/usr/lib/libdopamine.dylib", @"/var/jb/usr/lib/pspawn_payload.dylib", @"/var/jb/usr/lib/systemhook.dylib",
        @"/var/jb/Library/LaunchDaemons/com.opa334.jailbreakd.plist", @"/var/jb/Library/LaunchDaemons/com.opa334.trustcache_rebuild.plist", @"/var/jb/usr/libexec/jailbreakd", @"/var/jb/usr/libexec/trustcache_rebuild", @"/var/jb/etc/dopamine/bootstrap.tar",
        @"/var/jb/etc/dopamine/launchd.conf", @"/var/jb/etc/dopamine/jailbreakd.conf", @"/var/jb/var/mobile/Library/Preferences/com.opa334.Dopamine.plist", @"/var/jb/usr/lib/TweakInject",
        @"/var/jb/usr/lib/TweakInject/Dopamine.dylib", @"/var/jb/usr/lib/TweakInject/GlobalHooks.plist", @"/var/jb/usr/lib/TweakInject/PSpawn.dylib", @"/var/jb/usr/lib/TweakInject/PreBoot.dylib",
        @"/var/jb/Library/MobileSubstrate/DynamicLibraries/DopamineHooks.dylib", @"/var/jb/usr/lib/hook/HookSpringBoard.dylib",
        @"/var/jb/usr/lib/hook/HookBackboard.dylib", @"/var/jb/usr/lib/hook/HookSecurityd.dylib", @"/var/jb/usr/lib/hook/HookAMFID.dylib",
        @"/var/jb/usr/lib/systemhook/launchd_hook.dylib", @"/var/jb/usr/lib/systemhook/antidetect.dylib", @"/var/jb/private/preboot/active.dopamine",
        @"/var/jb/private/var/db/kernelcache", @"/var/jb/private/var/db/.kernel_patch_v2", @"/var/jb/private/var/mobile/kernel_patches",
        @"/var/jb/System/Library/Extensions/Jailbreak.kext", @"/var/jb/var/log/dopamine.log", @"/var/jb/var/log/jailbreakd_crash.log",
        @"/var/jb/var/mobile/Library/Logs/CrashReporter/DopamineJIT.crash", @"/var/jb/var/mobile/Library/Logs/CrashReporter/Jailbreakd.crash",
        @"/var/jb/var/mobile/Library/Signatures/dopamine.sig", @"/var/jb/var/mobile/Library/Signatures/tweak_cert.db",
        @"/var/jb/Applications/Filza.app", @"/var/jb/Applications/NewTerm.app", @"/var/jb/Library/PreferenceBundles/CranePrefs.bundle",
        @"/var/jb/Library/MobileSubstrate/DynamicLibraries/AppSync.dylib", @"/var/jb/Library/PreferenceBundles/LibertyLite.bundle",
        @"/var/jb/Applications/iCleaner.app", @"/var/jb/usr/libexec/xpc/DopamineXPCService.xpc", @"/var/jb/usr/libexec/xpc/com.opa334.jailbreakd.xpc",
        @"/var/jb/usr/libexec/jbd_xpc_service", @"/var/jb/var/tmp/dopamine_loader", @"/var/jb/var/tmp/bootstrap.tmp",
        @"/var/jb/var/tmp/jailbreakd.lock", @"/var/jb/var/backups/dopamine_bootstrap.bak", @"/var/jb/var/mobile/Media/dopamine_backup.tar",
        @"/var/jb/var/mobile/Library/Updates/DopamineOTA.plist", @"/var/jb/.dopamine_installed", @"/var/jb/.jbinit_override", @"/var/jb/.ellekit_magic",
        @"/var/jb/private/var/mobile/.dopamine_safehouse", @"/var/mobile/Library/Preferences/ABPattern",
        @"/usr/lib/libhooker.dylib", @"/usr/lib/substrate", @"/Library/MobileSubstrate/MobileSubstrate.dylib",
        @"/Applications/Cydia.app", @"/etc/apt/sources.list.d/sileo.sources", @"/var/lib/dpkg/info/mobilesubstrate.md5sums",
        @"/usr/sbin/sshd", @"/usr/bin/ssh", @"/etc/ssh/sshd_config",
        @"/usr/lib/libellekit.dylib", @"/usr/lib/libkrw", @"/usr/lib/libsubstitute.dylib", @"/usr/lib/TweakLoader.dylib",
        @"/var/mobile/Library/Preferences/me.jjolano.shadow.plist", @"/var/mobile/Library/Preferences/com.ichitaso.choicy.plist",
        @"/var/jb/var/mobile/Library/Preferences/com.opa334.shadow.plist", @"/var/jb/System/Library/CoreServices/SystemVersion_dopamine.plist",
        @"/var/jb/System/Library/PrivateFrameworks/JailbreakKit.framework", @"/var/jb/usr/lib/libsysinfo_dopamine.dylib",
        @"/var/jb/usr/libexec/launchd_jb", @"/var/jb/usr/libexec/substrate_helper", @"/var/jb/usr/libexec/filza",
        @"/var/jb/usr/lib/debug/libdopamine.dSYM", @"/var/jb/usr/lib/debug/libjailbreak.dSYM",
        @"/var/jb/usr/share/sandbox/Dopamine.sb", @"/var/jb/usr/share/sandbox/jailbreakd.sb", @"/var/jb/usr/share/sandbox/DopamineTweak.sb",
        @"/var/jb/var/mobile/Library/Caches/RocketBootstrap", @"/var/jb/var/mobile/Library/Caches/com.opa334.dopamine.cache",
        @"/var/jb/System/Library/Extensions/Jailbreak.kext", @"/var/jb/System/Library/Extensions/DopaminePlugins.kext",
        @"/var/jb/usr/lib/libjbd_payload.dylib", @"/var/jb/usr/lib/hook/HookDetector.dylib",
        @"/var/jb/usr/lib/libdopamine-inject.dylib", @"/var/jb/usr/lib/libdopamine-tweak.dylib",
        @"/var/jb/var/mobile/Library/Dopamine", @"/var/jb/usr/libexec/jbctl", @"/var/jb/basebin/bootstrap.db",
        @"/var/jb/basebin/dopamine.json", @"/var/jb/usr/lib/libjailbreak-updater.dylib",
        @"/var/jb/var/mobile/Library/Dopamine/ManagedPreferences", @"/var/jb/var/mobile/Library/Dopamine/Repositories",
        @"/var/jb/usr/libexec/jbdaemon", @"/var/jb/usr/libexec/amfid_payload.dylib", @"/var/jb/usr/libexec/trustcachectl",
        @"/private/var/jb", @"/private/etc/alternatives", @"/var/containers/Bundle/jb",
        @"/var/jb/var/mobile/Library/Caches/com.opa334.Dopamine", @"/var/jb/var/log/dopamine_jit.log",
        @"/usr/lib/libsubstitute.dylib", @"/usr/lib/ellekit.dylib", @"/etc/apt/",
        @"/private/var/tmp/cydia.log", @"/bin/bash", @"/usr/bin/sshd", @"/Library/MobileSubstrate/DynamicLibraries/",
        @"/var/containers/TrollStore", @"/usr/libexec/trollstored", @"/Applications/TrollStore.app",
        @"/var/mobile/Library/Application Support/TrollStore",
        // iSS-specific paths
        @"/Library/MobileSubstrate/DynamicLibraries.plist",
        @"/System/Library/LaunchDaemons/com.ikey.bbot.plist",
        @"/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
        @"/var/cache/apt", @"/var/lib/apt", @"/var/lib/cydia", @"/var/log/syslog",
        @"/bin/sh", @"/usr/bin/dpkg", @"/usr/sbin/frida-server",
        @"/usr/bin/cycript", @"/usr/local/bin/cycript",
        @"/Applications/Sileo.app", @"/Applications/Zebra.app", @"/Applications/Substitute.app",
    ];

    hook_environ();

    // --- fishhook rebindings ---
    struct rebinding rebindings[] = {
        // DYLD hooks
        {"_dyld_get_image_name",       (void*)DYLDHook::replaced_dyld_get_image_name,       (void**)&DYLDHook::orig_dyld_get_image_name},
        {"_dyld_image_count",          (void*)DYLDHook::replaced_dyld_image_count,          (void**)&DYLDHook::orig_dyld_image_count},
        {"_dyld_get_image_header",     (void*)DYLDHook::replaced_dyld_get_image_header,     (void**)&DYLDHook::orig_dyld_get_image_header},
        {"_dyld_get_image_vmaddr_slide",(void*)DYLDHook::replaced_dyld_get_image_vmaddr_slide,(void**)&DYLDHook::orig_dyld_get_image_vmaddr_slide},
        // File system
        {"stat",    (void*)hooked_stat,    (void**)&orig_stat},
        {"fopen",   (void*)hooked_fopen,   (void**)&orig_fopen},
        {"access",  (void*)hooked_access,  (void**)&orig_access},
        {"openat",  (void*)hooked_openat,  (void**)&orig_openat},
        {"open",    (void*)hooked_open,    (void**)&orig_open},
        {"fstatat", (void*)hooked_fstatat, (void**)&orig_fstatat},
        {"readlink",(void*)hooked_readlink,(void**)&orig_readlink},
        {"lstat",   (void*)hooked_lstat,   (void**)&orig_lstat},
        {"fstat",   (void*)hooked_fstat,   (void**)&orig_fstat},
        {"fstat64", (void*)hooked_fstat64, (void**)&orig_fstat64},
        {"fcntl",   (void*)hooked_fcntl,   (void**)&orig_fcntl},
        {"opendir", (void*)hooked_opendir, (void**)&orig_opendir},
        {"readdir", (void*)hooked_readdir, (void**)&orig_readdir},
        {"statfs",  (void*)hooked_statfs,  (void**)&orig_statfs},
        {"statvfs", (void*)hooked_statvfs, (void**)&orig_statvfs},
        {"faccessat",(void*)hooked_faccessat,(void**)&orig_faccessat},
        {"unlink",  (void*)hooked_unlink,  (void**)&orig_unlink},
        {"unlinkat",(void*)hooked_unlinkat,(void**)&orig_unlinkat},
        {"getattrlist",    (void*)hooked_getattrlist,    (void**)&orig_getattrlist},
        {"getattrlistbulk",(void*)hooked_getattrlistbulk,(void**)&orig_getattrlistbulk},
        {"pread",  (void*)hooked_pread,  (void**)&orig_pread},
        {"read",   (void*)hooked_read,   (void**)&orig_read},
        // Process / system
        {"sysctl",           (void*)hooked_sysctl,           (void**)&orig_sysctl},
        {"sysctlnametomib",  (void*)hooked_sysctlnametomib,  (void**)&orig_sysctlnametomib},
        {"task_info",        (void*)hooked_task_info,        (void**)&orig_task_info},
        {"uname",            (void*)hooked_uname,            (void**)&orig_uname},
        {"getxattr",         (void*)hooked_getxattr,         (void**)&orig_getxattr},
        {"mach_task_self",   (void*)hooked_mach_task_self,   (void**)&orig_mach_task_self},
        // Network
        {"connect", (void*)NetworkHook::hooked_connect, (void**)&NetworkHook::orig_connect},
        // Execution
        {"fork",    (void*)hooked_fork,    (void**)&orig_fork},
        {"system",  (void*)hooked_system,  (void**)&orig_system},
        {"popen",   (void*)hooked_popen,   (void**)&orig_popen},
        {"syscall", (void*)hooked_syscall, (void**)&orig_syscall},
        {"dlopen",  (void*)hooked_dlopen,  (void**)&orig_dlopen},
        {"dladdr",  (void*)hooked_dladdr,  (void**)&orig_dladdr},
        // Terminal / debug
        {"isatty",  (void*)hooked_isatty,  (void**)&orig_isatty},
        // Logging
        {"os_log_impl",        (void*)hooked_os_log_impl,        (void**)&orig_os_log_impl},
        {"asl_log",            (void*)hooked_asl_log,            (void**)&orig_asl_log},
        // Misc
        {"realpath",           (void*)hooked_realpath,           (void**)&orig_realpath},
        {"copyfile_state_get", (void*)hooked_copyfile_state_get, (void**)&orig_copyfile_state_get},
        // ObjC runtime (bypasses iSS ShadowRuleset detection)
        {"objc_getClass",      (void*)my_objc_getClass,          (void**)&orig_objc_getClass},
    };
    int rbResult = rebind_symbols(rebindings, sizeof(rebindings) / sizeof(rebindings[0]));
    NSLog(@"[iSSBypass] fishhook rebind result: %d (%zu hooks)", rbResult, sizeof(rebindings) / sizeof(rebindings[0]));

    // --- ObjC method swizzling ---

    // NSFileManager -fileExistsAtPath:
    Method m1 = class_getInstanceMethod([NSFileManager class], @selector(fileExistsAtPath:));
    original_fileExistsAtPath = (BOOL(*)(NSFileManager*, SEL, NSString*))method_getImplementation(m1);
    method_setImplementation(m1, (IMP)replaced_fileExistsAtPath);

    // NSFileManager -isWritableFileAtPath: (bypasses iSS restricted dir write check)
    Method m2 = class_getInstanceMethod([NSFileManager class], @selector(isWritableFileAtPath:));
    if (m2) {
        original_isWritableFileAtPath = (BOOL(*)(NSFileManager*, SEL, NSString*))method_getImplementation(m2);
        method_setImplementation(m2, (IMP)replaced_isWritableFileAtPath);
    }

    // UIApplication -canOpenURL:
    Method m3 = class_getInstanceMethod([UIApplication class], @selector(canOpenURL:));
    original_canOpenURL = (BOOL(*)(id, SEL, NSURL*))method_getImplementation(m3);
    method_setImplementation(m3, (IMP)replaced_canOpenURL);

    NSLog(@"[iSSBypass] All hooks initialized successfully");
}
