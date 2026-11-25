/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#define PARTIAL_WAKE_LOCK 1
int acquire_wake_lock(int lock, const char* id);
int release_wake_lock(const char* id);
