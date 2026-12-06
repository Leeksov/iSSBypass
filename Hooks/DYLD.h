#pragma once
#import <mach-o/dyld.h>

namespace DYLD {
    // true if `name` matches IOSSecuritySuite's suspicious-library lists
    bool isSuspicious(const char *name);
    void install();
}
