/* SPDX-License-Identifier: Apache-2.0 */
/* Minimal replacement for Android liblog: route logging to stderr. */
#pragma once
#include <stdio.h>
#include <stdlib.h>

#ifndef LOG_TAG
#define LOG_TAG "storageproxyd"
#endif

/* android_LogPriority, values as in Android's <android/log.h>. */
typedef enum {
    ANDROID_LOG_UNKNOWN = 0,
    ANDROID_LOG_DEFAULT,
    ANDROID_LOG_VERBOSE,
    ANDROID_LOG_DEBUG,
    ANDROID_LOG_INFO,
    ANDROID_LOG_WARN,
    ANDROID_LOG_ERROR,
    ANDROID_LOG_FATAL,
    ANDROID_LOG_SILENT,
} android_LogPriority;

#define LOG_PRI(prio, tag, ...)                        \
    do {                                               \
        (void)(prio);                                  \
        fprintf(stderr, "%s: ", tag);                  \
        fprintf(stderr, __VA_ARGS__);                  \
        fputc('\n', stderr);                           \
    } while (0)

#define ALOGE(...) do { fprintf(stderr, "%s E: ", LOG_TAG); fprintf(stderr, __VA_ARGS__); } while (0)
#define ALOGW(...) do { fprintf(stderr, "%s W: ", LOG_TAG); fprintf(stderr, __VA_ARGS__); } while (0)
#define ALOGI(...) do { fprintf(stderr, "%s I: ", LOG_TAG); fprintf(stderr, __VA_ARGS__); } while (0)
#define ALOGD(...) do { fprintf(stderr, "%s D: ", LOG_TAG); fprintf(stderr, __VA_ARGS__); } while (0)
#define ALOGV(...) ((void)0)

#define LOG_ALWAYS_FATAL(...) do { fprintf(stderr, "FATAL: "); fprintf(stderr, __VA_ARGS__); abort(); } while (0)
#define LOG_ALWAYS_FATAL_IF(c, ...) do { if (c) LOG_ALWAYS_FATAL(__VA_ARGS__); } while (0)
