// SPDX-License-Identifier: Apache-2.0
// Native-Linux (musl) stubs for storageproxyd's Android-only dependencies.
//
// The vold/fstab checkpointing (Android A/B OTA) and the binder notification
// thread are not relevant on postmarketOS, so they are stubbed out; the
// property and wakelock calls become no-ops; the watchdog becomes a no-op.
// Everything functional (tipc, RPMB over SG_IO, the file-backed storage) is
// the unmodified AOSP code.
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

#include "checkpoint_handling.h"
#include "watchdog.h"

/* cutils/properties.h */
int property_set(const char* key, const char* value) {
    (void)key;
    (void)value;
    return 0;
}

/* hardware_legacy/power.h (wakelocks) */
int acquire_wake_lock(int lock, const char* id) {
    (void)lock;
    (void)id;
    return 0;
}
int release_wake_lock(const char* id) {
    (void)id;
    return 0;
}

/* android/binder_process.h (only used to receive vold notifications) */
void ABinderProcess_startThreadPool(void) {}
bool ABinderProcess_setThreadPoolMaxThreadCount(unsigned int numThreads) {
    (void)numThreads;
    return true;
}

/* checkpoint_handling.h (vold A/B-OTA checkpointing; not applicable) */
int is_data_checkpoint_active(bool* active) {
    if (active) *active = false;
    return 0;
}
bool is_gsi_running(void) { return false; }
int vold_connect(void) { return 0; }
int checkpointing_get_state(struct storage_msg* msg, const void* req, size_t req_len,
                            struct watcher* watcher) {
    (void)msg;
    (void)req;
    (void)req_len;
    (void)watcher;
    return 0;
}

/* watchdog.h (timeout logger; a real non-NULL handle, no background timer) */
struct watcher* watch_start(const char* id, const struct storage_msg* request) {
    (void)id;
    (void)request;
    return (struct watcher*)malloc(1);
}
void watch_progress(struct watcher* watcher, const char* state) {
    (void)watcher;
    (void)state;
}
void watch_finish(struct watcher* watcher) { free(watcher); }
