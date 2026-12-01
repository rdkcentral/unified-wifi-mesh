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

#include "em_fwdnld_device_info.h"

#include <cstring>

namespace {
constexpr size_t vendor_header_len = 5; // OUI (3), subtype (2)
constexpr size_t fixed_wire_len = 11;   // header, version, OUI, two lengths
constexpr uint16_t wsc_manufacturer = 0x1021;
constexpr uint16_t wsc_model_name = 0x1023;

int is_valid_hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool is_valid_text(const uint8_t *src, size_t len)
{
    if (!src || len == 0) return false;
    bool nonblank = false;
    for (size_t i = 0; i < len; ++i) {
        if (src[i] < 32U || src[i] == 127U) return false;
        if (src[i] != ' ') nonblank = true;
    }
    return nonblank;
}

template <size_t N> bool string_length(const char (&str)[N], size_t &len)
{
    const auto *end = static_cast<const char *>(std::memchr(str, '\0', N));
    if (!end) return false;
    len = static_cast<size_t>(end - str);
    return is_valid_text(reinterpret_cast<const uint8_t *>(str), len);
}

bool is_valid_device_info(const em_fwdnld_device_info_t &info, size_t &hw_len, size_t &sw_len)
{
    char normalized[EM_FWDNLD_OUI_STR_LEN + 1U] = {};
    if (info.manufacturer_oui[EM_FWDNLD_OUI_STR_LEN] != '\0' ||
        !em_fwdnld_normalize_oui(info.manufacturer_oui, EM_FWDNLD_OUI_STR_LEN, normalized) ||
        std::memcmp(normalized, info.manufacturer_oui, sizeof(normalized)) != 0) {
        return false;
    }
    return string_length(info.hardware_version, hw_len) && string_length(info.software_version, sw_len);
}

bool read_text(const uint8_t *data, size_t len, size_t &pos, char *out, size_t capacity)
{
    if (pos >= len) return false;
    const size_t count = data[pos++];
    if (count > len - pos || !em_fwdnld_copy_text(data + pos, count, out, capacity)) return false;
    pos += count;
    return true;
}
} // namespace

bool em_fwdnld_copy_text(const uint8_t *src, size_t len, char *out, size_t capacity)
{
    if (!out || capacity == 0 || len >= capacity || !is_valid_text(src, len)) return false;
    std::memmove(out, src, len);
    std::memset(out + len, 0, capacity - len);
    return true;
}

bool em_fwdnld_copy_platform_text(const void *src, size_t len, char *out, size_t capacity)
{
    if (!src || len == 0 || len > capacity) return false;
    const auto *bytes = static_cast<const uint8_t *>(src);
    if (bytes[len - 1] == 0) --len;
    return em_fwdnld_copy_text(bytes, len, out, capacity);
}

bool em_fwdnld_normalize_oui(const char *src, size_t len, char out[EM_FWDNLD_OUI_STR_LEN + 1U])
{
    if (!src || !out) return false;
    if (len == 8 && src[0] == '0' && (src[1] == 'x' || src[1] == 'X')) {
        src += 2;
        len -= 2;
    }
    if (len != EM_FWDNLD_OUI_STR_LEN) return false;
    constexpr char digits[] = "0123456789ABCDEF";
    char normalized[EM_FWDNLD_OUI_STR_LEN + 1U] = {};
    for (size_t i = 0; i < len; ++i) {
        const int value = is_valid_hex_value(src[i]);
        if (value < 0) return false;
        normalized[i] = digits[value];
    }
    // All-ones is not a manufacturer identifier. Do not infer an OUI from a MAC.
    if (std::strcmp(normalized, "FFFFFF") == 0) return false;
    std::memcpy(out, normalized, sizeof(normalized));
    return true;
}

bool em_fwdnld_validate_identity(const em_fwdnld_identity_t *identity)
{
    if (!identity) return false;
    size_t manufacturer_len = 0, model_len = 0, hw_len = 0, sw_len = 0;
    return string_length(identity->manufacturer, manufacturer_len) &&
        string_length(identity->model, model_len) &&
        is_valid_device_info(identity->device_info, hw_len, sw_len);
}

size_t em_fwdnld_encode_device_info(const em_fwdnld_device_info_t *info,
    const uint8_t vendor_oui[3], uint8_t *out, size_t capacity)
{
    size_t hw_len = 0, sw_len = 0;
    if (!info || !vendor_oui || !out || !is_valid_device_info(*info, hw_len, sw_len)) return 0;
    const size_t needed = fixed_wire_len + hw_len + sw_len;
    if (capacity < needed) return 0;

    std::memcpy(out, vendor_oui, 3);
    out[3] = static_cast<uint8_t>(EM_FWDNLD_DEVICE_INFO_SUBTYPE >> 8U);
    out[4] = static_cast<uint8_t>(EM_FWDNLD_DEVICE_INFO_SUBTYPE & 0xffU);
    out[5] = EM_FWDNLD_DEVICE_INFO_VERSION;
    for (size_t i = 0; i < 3; ++i) {
        out[6 + i] = static_cast<uint8_t>((is_valid_hex_value(info->manufacturer_oui[2 * i]) << 4) |
            is_valid_hex_value(info->manufacturer_oui[2 * i + 1]));
    }
    size_t pos = 9;
    out[pos++] = static_cast<uint8_t>(hw_len);
    std::memcpy(out + pos, info->hardware_version, hw_len);
    pos += hw_len;
    out[pos++] = static_cast<uint8_t>(sw_len);
    std::memcpy(out + pos, info->software_version, sw_len);
    return pos + sw_len;
}

bool em_fwdnld_is_device_info(const uint8_t *data, size_t len, const uint8_t vendor_oui[3])
{
    return data && vendor_oui && len >= vendor_header_len &&
        std::memcmp(data, vendor_oui, 3) == 0 &&
        data[3] == static_cast<uint8_t>(EM_FWDNLD_DEVICE_INFO_SUBTYPE >> 8U) &&
        data[4] == static_cast<uint8_t>(EM_FWDNLD_DEVICE_INFO_SUBTYPE & 0xffU);
}

bool em_fwdnld_decode_device_info(const uint8_t *data, size_t len,
    const uint8_t vendor_oui[3], em_fwdnld_device_info_t *out)
{
    if (!out || !em_fwdnld_is_device_info(data, len, vendor_oui) ||
        len < fixed_wire_len || len > EM_FWDNLD_DEVICE_INFO_MAX_WIRE_LEN ||
        data[5] != EM_FWDNLD_DEVICE_INFO_VERSION) {
        return false;
    }
    em_fwdnld_device_info_t decoded{};
    constexpr char digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < 3; ++i) {
        decoded.manufacturer_oui[2 * i] = digits[data[6 + i] >> 4U];
        decoded.manufacturer_oui[2 * i + 1] = digits[data[6 + i] & 0x0fU];
    }
    size_t pos = 9;
    if (!read_text(data, len, pos, decoded.hardware_version, sizeof(decoded.hardware_version)) ||
        !read_text(data, len, pos, decoded.software_version, sizeof(decoded.software_version)) || pos != len) {
        return false;
    }
    size_t hw_len = 0, sw_len = 0;
    if (!is_valid_device_info(decoded, hw_len, sw_len)) return false;
    *out = decoded;
    return true;
}

bool em_fwdnld_decode_wsc_identity(const uint8_t *data, size_t len, em_fwdnld_identity_t *out)
{
    if (!data || !out) return false;
    em_fwdnld_identity_t decoded{};
    bool manufacturer_seen = false, model_seen = false;
    size_t pos = 0;
    while (pos < len) {
        if (len - pos < 4) return false;
        const auto id = static_cast<uint16_t>((static_cast<uint16_t>(data[pos]) << 8U) | data[pos + 1]);
        const auto count = static_cast<size_t>((static_cast<uint16_t>(data[pos + 2]) << 8U) | data[pos + 3]);
        pos += 4;
        if (count > len - pos) return false;
        if (id == wsc_manufacturer) {
            if (manufacturer_seen || !em_fwdnld_copy_text(data + pos, count,
                decoded.manufacturer, sizeof(decoded.manufacturer))) return false;
            manufacturer_seen = true;
        } else if (id == wsc_model_name) {
            if (model_seen || !em_fwdnld_copy_text(data + pos, count,
                decoded.model, sizeof(decoded.model))) return false;
            model_seen = true;
        }
        pos += count;
    }
    if (!manufacturer_seen || !model_seen) return false;
    std::memcpy(out->manufacturer, decoded.manufacturer, sizeof(out->manufacturer));
    std::memcpy(out->model, decoded.model, sizeof(out->model));
    return true;
}
