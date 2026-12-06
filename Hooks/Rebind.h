#pragma once
#import "../fishhook.h"
#include <stddef.h>

namespace Rebind {
    // Rebind symbols only in images that live inside the app bundle (main
    // executable + embedded frameworks, where IOSSecuritySuite is linked).
    // System libraries and other tweaks keep the real functions.
    // Applies to already-loaded images and to bundle images loaded later.
    void app(struct rebinding *rebindings, size_t count);
}
