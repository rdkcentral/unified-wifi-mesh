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

#ifndef EM_ORCH_FWDNLD_SELECTOR_H
#define EM_ORCH_FWDNLD_SELECTOR_H

#include "em_orch_fwdnld.h"
#include "em_fwdnld_inventory.h"

class em_orch_fwdnld_selector_t {
public:
    enum class reason { matched, local_device, invalid_mac, duplicate,
        unavailable, absent, invalid_identity, manufacturer, oui, model,
        hardware_version, already_current, capacity };

    struct observation_t {
        em_fwdnld_al_mac_t agent{};
        reason outcome = reason::unavailable;
    };
    // Only the first observation per distinct remote AL is recorded. The
    // caller consumes these diagnostics immediately; no model pointers escape.
    const auto &observations() const { return m_observations; }
    size_t observation_count() const { return m_result.remote_count; }

    reason observe(const em_fwdnld_request_t &request, const unsigned char *al_mac,
        bool local, const em_fwdnld_inventory_snapshot_t &snapshot);
    em_orch_fwdnld_t::selection_t result() const;
    static const char *reason_name(reason value);

private:
    std::array<observation_t, em_orch_fwdnld_t::max_devices> m_observations{};
    em_orch_fwdnld_t::selection_t m_result{};
};

#endif // EM_ORCH_FWDNLD_SELECTOR_H
