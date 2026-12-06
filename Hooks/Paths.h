#pragma once
#import <Foundation/Foundation.h>

namespace Paths {
    // Exact paths probed by IOSSecuritySuite 2.3.0 (JailbreakChecker +
    // ReverseEngineeringToolsChecker). Nothing outside iSS's own lists.
    extern NSSet<NSString *> *suspicious;
    void init();
    BOOL isJailbreak(const char *path);
}
