// ============================================================================
//  Network.mm — iSS ReverseEngineeringToolsChecker.checkOpenedPorts and
//  ProxyChecker.amIProxied.
// ============================================================================

#import "Network.h"
#import "Rebind.h"
#import <Foundation/Foundation.h>
#import <CFNetwork/CFNetwork.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>

namespace Network {

// ReverseEngineeringToolsChecker.checkOpenedPorts: Frida, Needle, OpenSSH, checkra1n
static const int kPorts[] = {27042, 4444, 22, 44};

static int (*orig_connect)(int, const struct sockaddr *, socklen_t);
static CFDictionaryRef (*orig_CFNetworkCopySystemProxySettings)(void);

static int hooked_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (addr && addr->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        if (in->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
            int port = ntohs(in->sin_port);
            for (int p : kPorts) if (port == p) { errno = ECONNREFUSED; return -1; }
        }
    }
    return orig_connect(fd, addr, len);
}

// ProxyChecker: HTTPProxy / HTTPSProxy keys (+ __SCOPED__ for the VPN variant)
static CFDictionaryRef hooked_CFNetworkCopySystemProxySettings(void) {
    CFDictionaryRef settings = orig_CFNetworkCopySystemProxySettings();
    if (!settings) return NULL;
    CFMutableDictionaryRef s = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, settings);
    CFRelease(settings);
    if (!s) return NULL;
    CFDictionaryRemoveValue(s, CFSTR("HTTPProxy"));
    CFDictionaryRemoveValue(s, CFSTR("HTTPSProxy"));
    CFDictionaryRemoveValue(s, CFSTR("__SCOPED__"));
    return s;
}

void install() {
    struct rebinding rb[] = {
        {"connect", (void *)hooked_connect, (void **)&orig_connect},
        {"CFNetworkCopySystemProxySettings", (void *)hooked_CFNetworkCopySystemProxySettings,
                                             (void **)&orig_CFNetworkCopySystemProxySettings},
    };
    Rebind::app(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace Network
