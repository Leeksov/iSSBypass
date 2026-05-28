// ============================================================================
//  Logging.mm — Suppress jailbreak-tagged log entries
// ============================================================================

#import "Logging.h"
#import <Foundation/Foundation.h>
#include <os/log.h>
#include <asl.h>
#include <string.h>
#include <stdarg.h>
#import "../fishhook.h"

namespace Logging {

static void (*orig_os_log_impl)(void *, os_log_type_t, const char *, ...);
static void (*orig_asl_log)(aslclient, aslmsg, int, const char *, ...);

static void hooked_os_log_impl(void *stream, os_log_type_t type, const char *format, ...) {
    if (format && (strstr(format, "jailbreak") || strstr(format, "Dopamine"))) return;
    va_list args; va_start(args, format);
    if (orig_os_log_impl) orig_os_log_impl(stream, type, format, args);
    va_end(args);
}

static void hooked_asl_log(aslclient client, aslmsg msg, int level, const char *format, ...) {
    if (format && (strstr(format, "jailbreak") || strstr(format, "tweak"))) return;
    va_list args; va_start(args, format);
    if (orig_asl_log) orig_asl_log(client, msg, level, format, args);
    va_end(args);
}

void install() {
    struct rebinding rb[] = {
        {"os_log_impl", (void *)hooked_os_log_impl, (void **)&orig_os_log_impl},
        {"asl_log",     (void *)hooked_asl_log,     (void **)&orig_asl_log},
    };
    rebind_symbols(rb, sizeof(rb) / sizeof(rb[0]));
}

} // namespace Logging
