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

#ifndef EM_FWDNLD_INPUT_H
#define EM_FWDNLD_INPUT_H

#include "bus.h"
#include "em_fwdnld_device_info.h"
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// Device-level identities. Neither is a radio identifier or a CMDU message ID.
using em_fwdnld_al_mac_t = std::array<uint8_t, 6>;
using em_fwdnld_transaction_id_t = std::array<uint8_t, 16>;

enum class em_fwdnld_service_status_t : uint8_t {
    success = 0,
    already_current = 1,
    service_busy = 2,
    service_not_ready = 3,
    internal_error = 4
};

enum class em_fwdnld_service_kind_t : uint8_t { not_service, invalid, request, response };

// Decoded, owned event data, never serialized as its object representation.
struct em_fwdnld_service_message_t {
    em_fwdnld_service_kind_t kind = em_fwdnld_service_kind_t::not_service;
    em_fwdnld_al_mac_t source{};
    em_fwdnld_al_mac_t destination{};
    em_fwdnld_transaction_id_t transaction{};
    uint16_t message_id = 0;
    std::array<char, EM_FWDNLD_VERSION_MAX_LEN + 1> target_version{};
    em_fwdnld_service_status_t status = em_fwdnld_service_status_t::internal_error;
};

inline bool em_fwdnld_valid_service_status(em_fwdnld_service_status_t status) noexcept
{
    return static_cast<uint8_t>(status) <=
        static_cast<uint8_t>(em_fwdnld_service_status_t::internal_error);
}

inline bool em_fwdnld_valid_al_mac(const em_fwdnld_al_mac_t &mac) noexcept
{
    if ((mac[0] & 1U) != 0) {
        return false;
    }
    for (const auto octet : mac) {
        if (octet != 0) {
            return true;
        }
    }
    return false;
}

inline bool em_fwdnld_valid_transaction_id(const em_fwdnld_transaction_id_t &id) noexcept
{
    for (const auto octet : id) {
        if (octet != 0) {
            return true;
        }
    }
    return false;
}

struct em_fwdnld_request_t {
    std::string request_id{};
    std::string manufacturer{};
    std::string oui{};
    std::string model{};
    std::string hardware_version{};
    std::string target_version{};
    std::string image_name{};
    std::string url{};
    std::string checksum_algorithm{};
    std::vector<uint8_t> checksum{};
    uint32_t file_size = 0;
    uint32_t max_retries = 3;
    // true: Activate firmware by rebooting after successful installation.
    // false: Defer activation until the configured maintenance window.
    bool auto_activate = false;
};

// On failure, output remains unchanged. Input is borrowed only during parsing.
bus_error_t em_fwdnld_parse_input(const bus_data_prop_t *input, em_fwdnld_request_t &output);

#endif // EM_FWDNLD_INPUT_H
