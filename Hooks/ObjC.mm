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
static BOOL (*orig_isReadableFileAtPath)(NSFileManager *, SEL, NSString *);
static BOOL (*orig_isWritableFileAtPath)(NSFileManager *, SEL, NSString *);
static BOOL (*orig_canOpenURL)(id, SEL, NSURL *);
static NSString *(*orig_destinationOfSymbolicLinkAtPath)(NSFileManager *, SEL, NSString *, NSError **);
static NSArray<NSString *> *(*orig_contentsOfDirectoryAtPath)(NSFileManager *, SEL, NSString *, NSError **);

static BOOL replaced_fileExistsAtPath(NSFileManager *self, SEL _cmd, NSString *path) {
    const char *fsPath = [path fileSystemRepresentation];
    return ([Paths::suspicious containsObject:path] || Paths::isJailbreak(fsPath))
        ? NO : orig_fileExistsAtPath(self, _cmd, path);
}

static BOOL replaced_isReadableFileAtPath(NSFileManager *self, SEL _cmd, NSString *path) {
    const char *fsPath = [path fileSystemRepresentation];
    return ([Paths::suspicious containsObject:path] || Paths::isJailbreak(fsPath))
        ? NO : orig_isReadableFileAtPath(self, _cmd, path);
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

// iSS 2.3.0 checks: undecimus, sileo, zbra, filza, dopamine and palera1n.
static BOOL replaced_canOpenURL(id self, SEL _cmd, NSURL *url) {
    static NSSet *blocked;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        blocked = [NSSet setWithObjects:
            @"cydia", @"sileo", @"zbra", @"filza", @"tipa",
            @"undecimus", @"activator", @"dopamine", @"palera1n", nil];
    });
    NSString *scheme = [[url scheme] lowercaseString];
    if (scheme && [blocked containsObject:scheme]) {
        NSLog(@"[iSSBypass] Blocked canOpenURL: %@", scheme);
        return NO;
    }
    return orig_canOpenURL(self, _cmd, url);
}

static NSString *replaced_destinationOfSymbolicLinkAtPath(NSFileManager *self, SEL _cmd,
                                                           NSString *path, NSError **error) {
    static NSSet<NSString *> *issSymlinkPaths;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        issSymlinkPaths = [NSSet setWithArray:@[
            @"/var/lib/undecimus/apt", @"/Applications", @"/Library/Ringtones",
            @"/Library/Wallpaper", @"/usr/arm-apple-darwin9", @"/usr/include",
            @"/usr/libexec", @"/usr/share"
        ]];
    });

    if (Paths::isJailbreak([path fileSystemRepresentation]) || [issSymlinkPaths containsObject:path]) {
        if (error) {
            *error = [NSError errorWithDomain:NSCocoaErrorDomain
                                         code:NSFileNoSuchFileError
                                     userInfo:@{NSFilePathErrorKey: path ?: @""}];
        }
        return nil;
    }
    return orig_destinationOfSymbolicLinkAtPath(self, _cmd, path, error);
}

static NSArray<NSString *> *replaced_contentsOfDirectoryAtPath(NSFileManager *self, SEL _cmd,
                                                                NSString *path, NSError **error) {
    NSArray<NSString *> *contents = orig_contentsOfDirectoryAtPath(self, _cmd, path, error);
    if (![path isEqualToString:@"/var"] || !contents) return contents;

    NSIndexSet *visible = [contents indexesOfObjectsPassingTest:^BOOL(NSString *name, NSUInteger idx, BOOL *stop) {
        return ![name hasPrefix:@".jbroot-"];
    }];
    return [contents objectsAtIndexes:visible];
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

    Method mReadable = class_getInstanceMethod([NSFileManager class], @selector(isReadableFileAtPath:));
    if (mReadable) {
        orig_isReadableFileAtPath = (BOOL(*)(NSFileManager *, SEL, NSString *))method_getImplementation(mReadable);
        method_setImplementation(mReadable, (IMP)replaced_isReadableFileAtPath);
    }

    Method m3 = class_getInstanceMethod([UIApplication class], @selector(canOpenURL:));
    if (m3) {
        orig_canOpenURL = (BOOL(*)(id, SEL, NSURL *))method_getImplementation(m3);
        method_setImplementation(m3, (IMP)replaced_canOpenURL);
    }


    Method mSymlink = class_getInstanceMethod([NSFileManager class], @selector(destinationOfSymbolicLinkAtPath:error:));
    if (mSymlink) {
        orig_destinationOfSymbolicLinkAtPath = (NSString *(*)(NSFileManager *, SEL, NSString *, NSError **))method_getImplementation(mSymlink);
        method_setImplementation(mSymlink, (IMP)replaced_destinationOfSymbolicLinkAtPath);
    }

    Method mContents = class_getInstanceMethod([NSFileManager class], @selector(contentsOfDirectoryAtPath:error:));
    if (mContents) {
        orig_contentsOfDirectoryAtPath = (NSArray<NSString *> *(*)(NSFileManager *, SEL, NSString *, NSError **))method_getImplementation(mContents);
        method_setImplementation(mContents, (IMP)replaced_contentsOfDirectoryAtPath);
    }
}

} // namespace ObjC
