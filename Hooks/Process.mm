// ============================================================================
//  Process.mm — Process hiding & task info spoofing
//  Bypasses iSS sysctl checks (P_TRACED, parent PID) and DYLD info inspection.
// ============================================================================

#import "Process.h"
#import <Foundation/Foundation.h>
#include <sys/sysctl.h>
#include <mach/mach.h>
#include <os/lock.h>
#include <string.h>
#import "../fishhook.h"

namespace Process {

static const char *kHiddenProcs[] = {
    "jailbreakd", "Dopamine", "jbdaemon", "amfid_payload",
    "trustcachectl", "jbctl", "sbreload", "substrated",
    "ellekitd", "fakeprocd", "libhooker", "rocketd",
    "trollstored", "TrollStore", "trollstorehelper",
    "frida-server", "cycript",
};
static const size_t kHiddenProcsCount = sizeof(kHiddenProcs) / sizeof(kHiddenProcs[0]);

static bool shouldHideProcess(const char *name) {
    for (size_t i = 0; i < kHiddenProcsCount; i++) {
        if (strstr(name, kHiddenProcs[i])) return true;
    }
    return false;
}

static int       (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int       (*orig_sysctlnametomib)(const char *, int *, size_t *);
static kern_return_t (*orig_task_info)(task_inspect_t, task_flavor_t, task_info_t, mach_msg_type_number_t *);
static mach_port_t   (*orig_mach_task_self)(void);

static os_unfair_lock task_info_lock = OS_UNFAIR_LOCK_INIT;

static int hooked_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int result = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (result != 0 || !oldp) return result;

    if (namelen == 4 && name[0] == CTL_KERN && name[1] == KERN_PROC) {
        if (name[2] == KERN_PROC_ALL) {
            struct kinfo_proc *list = (struct kinfo_proc *)oldp;
            size_t count = *oldlenp / sizeof(struct kinfo_proc);
            size_t new_count = 0;
            for (size_t i = 0; i < count; i++) {
                if (!shouldHideProcess(list[i].kp_proc.p_comm)) {
                    list[new_count++] = list[i];
                }
            }
            *oldlenp = new_count * sizeof(struct kinfo_proc);
        } else if (name[2] == KERN_PROC_PID) {
            struct kinfo_proc *proc = (struct kinfo_proc *)oldp;
            if (proc) {
                // iSS DebuggerChecker and ReverseEngineeringToolsChecker.
                proc->kp_proc.p_flag &= ~(P_TRACED | P_SELECT);
                if (shouldHideProcess(proc->kp_proc.p_comm)) {
                    memset(proc, 0, sizeof(struct kinfo_proc));
                    *oldlenp = 0;
                }
            }
        }
    }
    return result;
}

static int hooked_sysctlnametomib(const char *name, int *mibp, size_t *sizep) {
    const char *blocked[] = {"kern.jailbreak", "vm.loadavg", "hw.machine"};
    for (size_t i = 0; i < sizeof(blocked) / sizeof(blocked[0]); i++) {
        if (strstr(name, blocked[i])) return ENOENT;
    }
    return orig_sysctlnametomib(name, mibp, sizep);
}

static kern_return_t hooked_task_info(task_inspect_t target, task_flavor_t flavor,
                                      task_info_t info_out, mach_msg_type_number_t *cnt) {
    if (!info_out || !cnt) return KERN_INVALID_ARGUMENT;
    if (target == MACH_PORT_NULL) return KERN_INVALID_TASK;

    os_unfair_lock_lock(&task_info_lock);
    kern_return_t kr = orig_task_info(target, flavor, info_out, cnt);
    if (kr == KERN_SUCCESS && flavor == TASK_DYLD_INFO && *cnt >= TASK_DYLD_INFO_COUNT) {
        struct task_dyld_info *di = (struct task_dyld_info *)info_out;
        static uint64_t orig_addr = di->all_image_info_addr;
        static uint64_t orig_size = di->all_image_info_size;
        if (target != mach_task_self()) {
            di->all_image_info_addr = 0;
            di->all_image_info_size = 0;
        } else {
            di->all_image_info_addr = orig_addr;
            di->all_image_info_size = orig_size;
        }
    }
    os_unfair_lock_unlock(&task_info_lock);
    return kr;
}

static mach_port_t hooked_mach_task_self() {
    static mach_port_t fake_task = MACH_PORT_NULL;
    if (fake_task == MACH_PORT_NULL)
        mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &fake_task);
    return fake_task;
}

void install() {
    struct rebinding rb[] = {
        {"sysctl",          (void *)hooked_sysctl,          (void **)&orig_sysctl},
        {"sysctlnametomib", (void *)hooked_sysctlnametomib, (void **)&orig_sysctlnametomib},
        {"task_info",       (void *)hooked_task_info,       (void **)&orig_task_info},
        {"mach_task_self",  (void *)hooked_mach_task_self,  (void **)&orig_mach_task_self},
    };
    rebind_symbols(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace Process
