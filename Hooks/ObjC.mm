// ============================================================================
//  ObjC.mm — NSFileManager / UIApplication method swizzles
//  iSS: fileExistsAtPath / isReadableFileAtPath (suspicious files),
//  canOpenURL (URL schemes), destinationOfSymbolicLinkAtPath and
//  contentsOfDirectoryAtPath:@"/var" (symbolic links / RootHide jbroot).
// ============================================================================

#import "ObjC.h"
#import "Paths.h"
#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

namespace ObjC {

static BOOL (*orig_fileExistsAtPath)(NSFileManager *, SEL, NSString *);
static BOOL (*orig_isReadableFileAtPath)(NSFileManager *, SEL, NSString *);
static BOOL (*orig_canOpenURL)(id, SEL, NSURL *);
static NSString *(*orig_destinationOfSymbolicLinkAtPath)(NSFileManager *, SEL, NSString *, NSError **);
static NSArray<NSString *> *(*orig_contentsOfDirectoryAtPath)(NSFileManager *, SEL, NSString *, NSError **);

static BOOL replaced_fileExistsAtPath(NSFileManager *self, SEL _cmd, NSString *path) {
    const char *fsPath = [path fileSystemRepresentation];
    return Paths::isJailbreak(fsPath) ? NO : orig_fileExistsAtPath(self, _cmd, path);
}

static BOOL replaced_isReadableFileAtPath(NSFileManager *self, SEL _cmd, NSString *path) {
    const char *fsPath = [path fileSystemRepresentation];
    return Paths::isJailbreak(fsPath) ? NO : orig_isReadableFileAtPath(self, _cmd, path);
}

// JailbreakChecker.checkURLSchemes: undecimus, sileo, zbra, filza, dopamine, palera1n.
static BOOL replaced_canOpenURL(id self, SEL _cmd, NSURL *url) {
    static NSSet *blocked;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        blocked = [NSSet setWithObjects:
            @"undecimus", @"sileo", @"zbra", @"filza", @"dopamine", @"palera1n", nil];
    });
    NSString *scheme = [[url scheme] lowercaseString];
    if (scheme && [blocked containsObject:scheme]) {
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

    // JailbreakChecker.checkSymbolicLinks: /var/jb + its 8 system paths
    if ([path isEqualToString:@"/var/jb"] || [issSymlinkPaths containsObject:path]) {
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
