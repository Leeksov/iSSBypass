#pragma once
#import <Foundation/Foundation.h>

namespace Paths {
    extern NSArray *suspicious;
    void init();
    BOOL isJailbreak(const char *path);
}
