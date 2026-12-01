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

#include "em_fwdnld_input.h"
#include <cstring>
#include <new>
#include <string_view>
#include <utility>

struct em_fwdnld_string_field_t {
    const char *name;
    std::string em_fwdnld_request_t::*member;
    size_t max;
    bool required;
};

static constexpr em_fwdnld_string_field_t strings[] = {
    {"ExtFwDwnldReqId", &em_fwdnld_request_t::request_id, 64, true},
    {"Manufacturer", &em_fwdnld_request_t::manufacturer, 128, false},
    {"ManufacturerOUI", &em_fwdnld_request_t::oui, 6, true},
    {"HardwareModel", &em_fwdnld_request_t::model, 128, true},
    {"HardwareVersion", &em_fwdnld_request_t::hardware_version, 64, true},
    {"TargetFirmwareVersion", &em_fwdnld_request_t::target_version, 64, true},
    {"FirmwareName", &em_fwdnld_request_t::image_name, 128, false},
    {"URL", &em_fwdnld_request_t::url, 2048, true},
    {"CheckSumAlgorithm", &em_fwdnld_request_t::checksum_algorithm, 16, true},
};

static constexpr size_t string_count = sizeof(strings) / sizeof(strings[0]);
static constexpr size_t field_count = string_count + 4;

static bool get_string(const raw_data_t &v, size_t max, std::string &out)
{
    const auto n = static_cast<size_t>(v.raw_data_len);
    if (v.data_type != bus_data_type_string || !v.raw_data.bytes || n == 0 || n > max + 1)
        return false;

    const auto *s = static_cast<const char *>(v.raw_data.bytes);

    if (s[n - 1] != '\0' || std::memchr(s, '\0', n - 1))
        return false;

    for (size_t i = 0; i < n - 1; ++i) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 32 || c == 127) {
            return false;
        }
    }
    out.assign(s, n - 1);
    return true;
}

static bool get_uint(const raw_data_t &v, uint32_t &out)
{
    if (v.data_type != bus_data_type_uint32 || v.raw_data_len != sizeof(uint32_t))
        return false;

    out = v.raw_data.u32;
    return true;
}

static bool valid_hex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static bool valid_id(const std::string &s)
{
    for (char c : s) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
            return false;
    }
    return !s.empty();
}

// Preliminary scheme/authority check, not a complete URI parser or SSRF policy.
static bool https_url(const std::string &s)
{
    constexpr std::string_view scheme = "https://";

    if (s.compare(0, scheme.size(), scheme) != 0)
        return false;

    const auto end = s.find_first_of("/?#", scheme.size());
    const auto authority = s.substr(scheme.size(), end == std::string::npos ? end : end - scheme.size());

    if (authority.empty() || authority.find('@') != std::string::npos)
        return false;

    for (char c : s) {
        if (static_cast<unsigned char>(c) <= 32 || c == '\\' || c == '#')
            return false;
    }
    return true;
}

static size_t checksum_length(const std::string &algorithm)
{
    if (algorithm == "SHA-256") {
        return 32;
    }
    if (algorithm == "SHA-384") {
        return 48;
    }
    if (algorithm == "SHA-512") {
        return 64;
    }
    return 0;
}

bus_error_t em_fwdnld_parse_input(const bus_data_prop_t *input, em_fwdnld_request_t &output)
{
    try {
        em_fwdnld_request_t r;
        bool seen[field_count] = {};
        size_t count = 0;
        for (auto *p = input; p; p = p->next_data) {
            if (++count > field_count + 1)
                return bus_error_invalid_input;

            if (!p->is_data_set) {
                if (p != input || p->name_len != 0) {
                    return bus_error_invalid_input;
                }
                continue;
            }

            const size_t n = p->name_len;
            if (n < 2 || n > sizeof(p->name) || p->name[n - 1] != '\0' || std::memchr(p->name, '\0', n - 1))
                return bus_error_invalid_input;

            const std::string_view name(p->name, n - 1);
            size_t i = 0;

            for (; i < string_count; ++i) {
                if (name == strings[i].name)
                    break;
            }
            if (i < string_count) {
                if (seen[i] || !get_string(p->value, strings[i].max, r.*(strings[i].member)))
                    return bus_error_invalid_input;
            } else if (name == "FileSize") {
                i = string_count;
                if (!get_uint(p->value, r.file_size) || r.file_size == 0)
                    return bus_error_invalid_input;
            } else if (name == "MaxRetryCount") {
                i = string_count + 1;
                if (!get_uint(p->value, r.max_retries) || r.max_retries > 10)
                    return bus_error_invalid_input;
            } else if (name == "AutoActivate") {
                i = string_count + 2;
                if (p->value.data_type != bus_data_type_boolean || p->value.raw_data_len != sizeof(bool))
                    return bus_error_invalid_input;
                r.auto_activate = p->value.raw_data.b;
            } else if (name == "CheckSum") {
                i = string_count + 3;
                const auto nbytes = p->value.raw_data_len;
                if (p->value.data_type != bus_data_type_bytes || !p->value.raw_data.bytes || nbytes == 0 || nbytes > 64)
                    return bus_error_invalid_input;
                const auto *b = static_cast<const uint8_t *>(p->value.raw_data.bytes);
                r.checksum.assign(b, b + nbytes);
            } else {
                return bus_error_invalid_input;
            }

            if (seen[i])
                return bus_error_invalid_input;

            seen[i] = true;
        }
        for (size_t i = 0; i < string_count; ++i) {
            if (strings[i].required && (!seen[i] || (r.*(strings[i].member)).find_first_not_of(' ') == std::string::npos))
                return bus_error_invalid_input;
        }

        if (!seen[string_count + 2] || !seen[string_count + 3] || !valid_id(r.request_id) ||
            !https_url(r.url) || r.oui.size() != 6) {
            return bus_error_invalid_input;
        }

        for (char &c : r.oui) {
            if (!valid_hex(c)) {
                return bus_error_invalid_input;
            }
            if (c >= 'a' && c <= 'f') {
                c = static_cast<char>(c - 'a' + 'A');
            }
        }
        const size_t expected = checksum_length(r.checksum_algorithm);

        if (!expected || r.checksum.size() != expected)
            return bus_error_invalid_input;

        output = std::move(r);
        return bus_error_success;

    } catch (const std::bad_alloc &) {
        return bus_error_out_of_resources;
    }
}
