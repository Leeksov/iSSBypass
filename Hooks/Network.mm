// ============================================================================
//  Network.mm — Blocks iSS port scanning
//  Ports: 27042 (Frida), 4444 (Needle), 22 (SSH), 44 (checkra1n) + debug ports
// ============================================================================

#import "Network.h"
#import <Foundation/Foundation.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#import "../fishhook.h"

namespace Network {

static const int kBlockedPorts[] = {22, 44, 4444, 12345, 1337, 27042, 31337, 19999};
static const size_t kBlockedPortsCount = sizeof(kBlockedPorts) / sizeof(kBlockedPorts[0]);

static int (*orig_connect)(int, const struct sockaddr *, socklen_t);

static int hooked_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (addr && addr->sa_family == AF_INET) {
        int port = ntohs(reinterpret_cast<const struct sockaddr_in *>(addr)->sin_port);
        for (size_t i = 0; i < kBlockedPortsCount; ++i) {
            if (port == kBlockedPorts[i]) {
                NSLog(@"[iSSBypass] Blocked port: %d", port);
                errno = ECONNREFUSED;
                return -1;
            }
        }
    }
    return orig_connect(sockfd, addr, addrlen);
}

void install() {
    struct rebinding rb[] = {
        {"connect", (void *)hooked_connect, (void **)&orig_connect},
    };
    rebind_symbols(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace Network
