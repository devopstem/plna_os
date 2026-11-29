#pragma once

/* libplna_sdk frozen ABI.
 * PLNA_SDK_VERSION_* is the SDK contract reported by plna_sdk_version()
 * and plna::sdk::Client::Version().
 * PLNA_SDK_ABI_LEVEL is the integer stored in manifest sdk_min / sdk_target.
 * Bump MAJOR and ABI_LEVEL together when a C signature or the 0/-1 error
 * convention changes. Bump MINOR when adding functions. Bump PATCH for
 * fixes that keep this header's behavior.
 */

#define PLNA_SDK_VERSION_MAJOR 1
#define PLNA_SDK_VERSION_MINOR 0
#define PLNA_SDK_VERSION_PATCH 0

#define PLNA_SDK_ABI_LEVEL 1

#define PLNA_SDK_VERSION_STRING "1.0.0"
