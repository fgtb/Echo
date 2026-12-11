#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <libproc.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifndef ECHO_PRIMARY_EXECUTABLE
#define ECHO_PRIMARY_EXECUTABLE ""
#endif

static volatile sig_atomic_t stopping = 0;

static void stop(int sig) {
    (void)sig;
    stopping = 1;
}

static int echo_running(void) {
    int bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (bytes <= 0 || bytes > INT_MAX - 4096) return -1;
    int cap = bytes + 4096;
    pid_t *pids = calloc(1, (size_t)cap);
    if (!pids) return -1;
    int got = proc_listpids(PROC_ALL_PIDS, 0, pids, cap);
    if (got < 0) {
        free(pids);
        return -1;
    }
    if (got > cap) got = cap;
    int n = got / (int)sizeof(pid_t);
    int found = 0;
    for (int i = 0; i < n; i++) {
        char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
        if (proc_pidpath(pids[i], path, (uint32_t)(sizeof(path) - 1)) <= 0) continue;
        path[sizeof(path) - 1] = '\0';
        const char *name = strrchr(path, '/');
        if (!name) continue;
        if ((strncmp(path, "/Library/Application Support/EchoRSI/releases/",
                     sizeof("/Library/Application Support/EchoRSI/releases/") - 1) == 0 &&
             (strcmp(name, "/server") == 0 || strcmp(name, "/discord_agent") == 0)) ||
            (ECHO_PRIMARY_EXECUTABLE[0] != '\0' && strcmp(path, ECHO_PRIMARY_EXECUTABLE) == 0)) {
            found = 1;
            break;
        }
    }
    free(pids);
    return found;
}

int main(void) {
    struct sigaction sa = {0};
    sa.sa_handler = stop;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    IOPMAssertionID assertion = kIOPMNullAssertionID;
    while (!stopping) {
        int active = echo_running();
        if (active == 1 && assertion == kIOPMNullAssertionID) {
            IOReturn r = IOPMAssertionCreateWithName(
                kIOPMAssertionTypePreventUserIdleSystemSleep,
                kIOPMAssertionLevelOn,
                CFSTR("Echo services running: keep system awake; allow screen lock and display sleep"),
                &assertion);
            if (r != kIOReturnSuccess) {
                (void)fprintf(stderr, "Echo sleep assertion failed: %x\n", (unsigned int)r);
                return 1;
            }
            (void)fputs("Echo active: system sleep prevented; display sleep allowed\n", stdout);
            (void)fflush(stdout);
        } else if (active == 0 && assertion != kIOPMNullAssertionID) {
            IOPMAssertionRelease(assertion);
            assertion = kIOPMNullAssertionID;
            (void)fputs("Echo stopped: normal system sleep restored\n", stdout);
            (void)fflush(stdout);
        }
        sleep(5);
    }
    if (assertion != kIOPMNullAssertionID) IOPMAssertionRelease(assertion);
    return 0;
}
