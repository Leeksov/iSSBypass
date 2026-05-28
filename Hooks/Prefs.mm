// ============================================================================
//  Prefs.mm — Tweak preferences read by Tweak.mm init
// ============================================================================

#import "Prefs.h"
#import <Foundation/Foundation.h>

namespace Prefs {

static NSString * const kPath = @"/var/jb/var/mobile/Library/Preferences/com.glesquad.issbypass.plist";

bool isTweakEnabled() {
    NSDictionary *prefs = [NSDictionary dictionaryWithContentsOfFile:kPath];
    if (![[prefs objectForKey:@"iSSBypassActive"] boolValue]) return false;
    NSString *currentBundleID = [[NSBundle mainBundle] bundleIdentifier];
    if (!currentBundleID) return false;
    NSDictionary *enabledApps = [prefs objectForKey:@"enabledApps"];
    return [[enabledApps objectForKey:currentBundleID] boolValue];
}

void ensureFile() {
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:kPath]) {
        [@{@"iSSBypassActive": @NO, @"enabledApps": @{}} writeToFile:kPath atomically:YES];
        [fm setAttributes:@{NSFileOwnerAccountName: @"mobile",
                            NSFileGroupOwnerAccountName: @"mobile",
                            NSFilePosixPermissions: @0644}
             ofItemAtPath:kPath error:nil];
    }
}

} // namespace Prefs
