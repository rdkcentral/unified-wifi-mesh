/************************************************************************************
  If not stated otherwise in this file or this component's LICENSE file the
  following copyright and licenses apply:

  Copyright 2025 RDK Management

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
 **************************************************************************/

#ifndef EM_FWDNLD_DEVICE_INFO_H
#define EM_FWDNLD_DEVICE_INFO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Provisional firmware subtype under the Comcast protocol OUI.
 * Confirm the allocation with the OUI owner before upstream submission. */
#define EM_FWDNLD_DEVICE_INFO_SUBTYPE 0xf101U
#define EM_FWDNLD_DEVICE_INFO_VERSION 2U
#define EM_FWDNLD_VERSION_MAX_LEN 64U
#define EM_FWDNLD_MANUFACTURER_MAX_LEN 64U /* WSC Manufacturer */
#define EM_FWDNLD_MODEL_MAX_LEN 32U        /* WSC Model Name */
#define EM_FWDNLD_OUI_STR_LEN 6U
#define EM_FWDNLD_DEVICE_INFO_MAX_WIRE_LEN (11U + 2U * EM_FWDNLD_VERSION_MAX_LEN)

/* C-compatible, pointer-free records. Never serialize their object representation. */
typedef struct {
    char manufacturer_oui[EM_FWDNLD_OUI_STR_LEN + 1U];
    char hardware_version[EM_FWDNLD_VERSION_MAX_LEN + 1U];
    char software_version[EM_FWDNLD_VERSION_MAX_LEN + 1U];
} em_fwdnld_device_info_t;

typedef struct {
    char manufacturer[EM_FWDNLD_MANUFACTURER_MAX_LEN + 1U];
    char model[EM_FWDNLD_MODEL_MAX_LEN + 1U];
    em_fwdnld_device_info_t device_info;
} em_fwdnld_identity_t;

/* M2 event observation, not an onboarding or authorization status. */
typedef enum {
    em_fwdnld_identity_not_observed = 0,
    em_fwdnld_identity_absent,
    em_fwdnld_identity_invalid,
    em_fwdnld_identity_valid,
} em_fwdnld_identity_status_t;

/* Text is length-delimited; output is NUL terminated. No partial output on error. */
bool em_fwdnld_copy_text(const uint8_t *src, size_t len, char *out, size_t capacity);

/* Accept a bus string with or without a terminal NUL in its reported length. */
bool em_fwdnld_copy_platform_text(const void *src, size_t len, char *out, size_t capacity);

/* Accept six hexadecimal digits, optionally prefixed by 0x; never truncate. */
bool em_fwdnld_normalize_oui(const char *src, size_t len, char out[EM_FWDNLD_OUI_STR_LEN + 1U]);

bool em_fwdnld_validate_identity(const em_fwdnld_identity_t *identity);

/* Full vendor TLV value (including the protocol OUI and subtype, not the outer TLV header).
 * Return 0 on invalid input/insufficient space, leaving the output unchanged. */
size_t em_fwdnld_encode_device_info(const em_fwdnld_device_info_t *info,
    const uint8_t vendor_oui[3], uint8_t *out, size_t capacity);

bool em_fwdnld_is_device_info(const uint8_t *data, size_t len, const uint8_t vendor_oui[3]);

bool em_fwdnld_decode_device_info(const uint8_t *data, size_t len, const uint8_t vendor_oui[3], em_fwdnld_device_info_t *out);

/* Decode standard WSC Manufacturer and Model Name from the same M1.
 * On success updates only manufacturer/model, not the vendor device_info fields. */
bool em_fwdnld_decode_wsc_identity(const uint8_t *data, size_t len, em_fwdnld_identity_t *out);

#ifdef __cplusplus
}
#endif
#endif /* EM_FWDNLD_DEVICE_INFO_H */
