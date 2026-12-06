// ============================================================================
//  iSSPrefsPath.h — shared prefs path resolver (tweak + prefs bundle)
//
//  Sandboxed apps get EPERM on the real /var/mobile/Library/Preferences/*,
//  so prefs must live inside the jailbreak root, which every process can read:
//    roothide : jbroot("/var/mobile/...")  (resolved via dlsym, no link dep)
//    rootless : /var/jb/var/mobile/...
//    rootful  : /var/mobile/...           (unsandboxed paths readable there)
// ============================================================================
#pragma once
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <unistd.h>

#define ISS_PREFS_REL    "/var/mobile/Library/Preferences/com.glesquad.issbypass.plist"
#define ISS_PREFS_LEGACY @ISS_PREFS_REL

static inline NSString *ISSPrefsPath(void) {
    static NSString *path;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        typedef const char *(*jbroot_t)(const char *);
        jbroot_t jbroot = (jbroot_t)dlsym(RTLD_DEFAULT, "jbroot");
        if (jbroot) {
            const char *p = jbroot(ISS_PREFS_REL);
            if (p && strcmp(p, ISS_PREFS_REL) != 0) { path = @(p); return; }
        }
        if (access("/var/jb/var/mobile/Library/Preferences", F_OK) == 0) {
            path = @"/var/jb" ISS_PREFS_LEGACY;
            return;
        }
        path = ISS_PREFS_LEGACY;
    });
    return path;
}

// Read prefs: new location first, then legacy (pre-1.1.2) location.
static inline NSDictionary *ISSReadPrefs(void) {
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:ISSPrefsPath()];
    if (!d && ![ISSPrefsPath() isEqualToString:ISS_PREFS_LEGACY])
        d = [NSDictionary dictionaryWithContentsOfFile:ISS_PREFS_LEGACY];
    return d;
}
