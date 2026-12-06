// ============================================================================
//  Process.mm — iSS DebuggerChecker.amIDebugged (P_TRACED) and
//  ReverseEngineeringToolsChecker.checkPSelectFlag (P_SELECT):
//  sysctl {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid}.
// ============================================================================

#import "Process.h"
#import "Rebind.h"
#include <sys/sysctl.h>

namespace Process {

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);

static int hooked_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (r == 0 && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc) &&
        namelen == 4 && name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID) {
        ((struct kinfo_proc *)oldp)->kp_proc.p_flag &= ~(P_TRACED | P_SELECT);
    }
    return r;
}

void install() {
    struct rebinding rb[] = {
        {"sysctl", (void *)hooked_sysctl, (void **)&orig_sysctl},
    };
    Rebind::app(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace Process
