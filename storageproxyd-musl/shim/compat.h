/* SPDX-License-Identifier: Apache-2.0 */
/* musl compatibility: provide the glibc/bionic bits storageproxyd expects. */
#pragma once
#include <errno.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/time.h>
#ifndef TEMP_FAILURE_RETRY
#define TEMP_FAILURE_RETRY(exp) ({                              \
    __typeof__(exp) _rc;                                         \
    do { _rc = (exp); } while (_rc == -1 && errno == EINTR);     \
    _rc; })
#endif
