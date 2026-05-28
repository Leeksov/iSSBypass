#pragma once
#import <mach-o/dyld.h>

namespace DYLD {
    bool isSuspicious(const char *name);
    void install();
}
