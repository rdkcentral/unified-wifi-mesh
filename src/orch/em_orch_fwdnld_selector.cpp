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

#include "em_orch_fwdnld_selector.h"
#include <algorithm>

em_orch_fwdnld_selector_t::reason em_orch_fwdnld_selector_t::observe(
    const em_fwdnld_request_t &request, const unsigned char *al_mac,
    bool local, const em_fwdnld_inventory_snapshot_t &snapshot)
{
    using state = em_fwdnld_inventory_state_t;
    using status = em_orch_fwdnld_t::selection_status;
    if (local) {
        return reason::local_device;
    }
    if (!em_fwdnld_inventory_t::valid_mac(al_mac)) {
        return reason::invalid_mac;
    }
    if (m_result.status == status::capacity_exceeded) {
        return reason::capacity;
    }
    em_fwdnld_al_mac_t al{};
    std::copy_n(al_mac, al.size(), al.begin());
    for (size_t i = 0; i < m_result.remote_count; ++i) {
        if (m_observations[i].agent == al) {
            return reason::duplicate;
        }
    }
    if (m_result.remote_count == m_observations.size()) {
        m_result.status = status::capacity_exceeded;
        return reason::capacity;
    }
    auto &observation = m_observations[m_result.remote_count++];
    observation.agent = al;
    const auto record = [&observation](reason value) {
        observation.outcome = value;
        return value;
    };
    if (snapshot.state == state::not_observed || snapshot.state == state::conflict) {
        ++m_result.unavailable;
        return record(reason::unavailable);
    }
    if (snapshot.state == state::absent) {
        return record(reason::absent);
    }
    if (snapshot.state != state::valid || !em_fwdnld_validate_identity(&snapshot.identity)) {
        return record(reason::invalid_identity);
    }
    const auto &identity = snapshot.identity;
    const auto &info = identity.device_info;
    // All comparisons are exact. US-06 and US-03 normalize OUI to six uppercase digits.
    if (!request.manufacturer.empty() && request.manufacturer != identity.manufacturer) {
        return record(reason::manufacturer);
    }
    if (request.oui != info.manufacturer_oui) {
        return record(reason::oui);
    }
    if (request.model != identity.model) {
        return record(reason::model);
    }
    if (request.hardware_version != info.hardware_version) {
        return record(reason::hardware_version);
    }
    if (request.target_version == info.software_version) {
        return record(reason::already_current);
    }
    // The Agent independently checks the target version during service negotiation.
    m_result.agents[m_result.count++] = al;
    return record(reason::matched);
}

em_orch_fwdnld_t::selection_t em_orch_fwdnld_selector_t::result() const
{
    using status = em_orch_fwdnld_t::selection_status;
    auto out = m_result;
    if (out.status == status::capacity_exceeded) {
        out.agents = {};
        out.count = 0;
    } else if (out.count != 0) {
        // Deterministic output independent of hash-map iteration order.
        std::sort(out.agents.begin(), out.agents.begin() + static_cast<std::ptrdiff_t>(out.count));
        out.status = status::matched;
    } else if (out.unavailable == 0) {
        out.status = status::no_match;
    }
    return out;
}

const char *em_orch_fwdnld_selector_t::reason_name(reason value)
{
    switch (value) {
        case reason::matched: return "matched";
        case reason::local_device: return "local_device";
        case reason::invalid_mac: return "invalid_mac";
        case reason::duplicate: return "duplicate";
        case reason::unavailable: return "inventory_unavailable";
        case reason::absent: return "identity_absent";
        case reason::invalid_identity: return "identity_not_valid";
        case reason::manufacturer: return "manufacturer_mismatch";
        case reason::oui: return "oui_mismatch";
        case reason::model: return "model_mismatch";
        case reason::hardware_version: return "hardware_version_mismatch";
        case reason::already_current: return "already_up_to_date";
        case reason::capacity: return "capacity_exceeded";
    }
    return "unknown";
}
