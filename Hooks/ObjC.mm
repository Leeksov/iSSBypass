// ============================================================================
//  ObjC.mm — NSFileManager / UIApplication method swizzles
//  Covers iSS fileExistsAtPath, restricted-dir write probes, and canOpenURL.
// ============================================================================

#import "ObjC.h"
#import "Paths.h"
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

namespace ObjC {

static BOOL (*orig_fileExistsAtPath)(NSFileManager *, SEL, NSString *);
static BOOL (*orig_isWritableFileAtPath)(NSFileManager *, SEL, NSString *);
static BOOL (*orig_canOpenURL)(id, SEL, NSURL *);

static BOOL replaced_fileExistsAtPath(NSFileManager *self, SEL _cmd, NSString *path) {
    return [Paths::suspicious containsObject:path] ? NO : orig_fileExistsAtPath(self, _cmd, path);
}

// iSS JailbreakChecker tries to write to /, /root/, /private/, /jb/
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
    return orig_isWritableFileAtPath(self, _cmd, path);
}

// iSS checks: undecimus://, sileo://, zbra://, filza://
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
    return orig_canOpenURL(self, _cmd, url);
}

void install() {
    Method m1 = class_getInstanceMethod([NSFileManager class], @selector(fileExistsAtPath:));
    if (m1) {
        orig_fileExistsAtPath = (BOOL(*)(NSFileManager *, SEL, NSString *))method_getImplementation(m1);
        method_setImplementation(m1, (IMP)replaced_fileExistsAtPath);
    }

    Method m2 = class_getInstanceMethod([NSFileManager class], @selector(isWritableFileAtPath:));
    if (m2) {
        orig_isWritableFileAtPath = (BOOL(*)(NSFileManager *, SEL, NSString *))method_getImplementation(m2);
        method_setImplementation(m2, (IMP)replaced_isWritableFileAtPath);
    }

    Method m3 = class_getInstanceMethod([UIApplication class], @selector(canOpenURL:));
    if (m3) {
        orig_canOpenURL = (BOOL(*)(id, SEL, NSURL *))method_getImplementation(m3);
        method_setImplementation(m3, (IMP)replaced_canOpenURL);
    }
}

} // namespace ObjC
