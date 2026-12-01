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

#ifndef EM_FWDNLD_INVENTORY_H
#define EM_FWDNLD_INVENTORY_H

#include "em_base.h"
#include <array>
#include <cstring>
#include <map>
#include <new>

// Runtime state of the complete device identity, not of an individual M1.
enum class em_fwdnld_inventory_state_t {
    not_observed,
    absent,
    invalid,
    conflict,
    valid,
};

struct em_fwdnld_inventory_snapshot_t {
    em_fwdnld_inventory_state_t state = em_fwdnld_inventory_state_t::not_observed;
    em_fwdnld_identity_t identity{};
};

// One remote Agent entry in the controller runtime inventory.
// Keep bounded per-radio evidence so conflicting M1s cannot silently select
// the last writer. Expose one device-level identity only when observations agree.
class em_fwdnld_inventory_t {
    struct radio_observation_t {
        mac_address_t radio{};
        em_fwdnld_identity_status_t status = em_fwdnld_identity_not_observed;
        em_fwdnld_identity_t identity{};
    };

    std::array<radio_observation_t, EM_MAX_RADIO_PER_AGENT> m_radios{};
    bool m_overflow = false;

    static bool equal(const em_fwdnld_identity_t &a, const em_fwdnld_identity_t &b)
    {
        const auto &x = a.device_info;
        const auto &y = b.device_info;
        // Both identities have passed validation, including NUL termination.
        return std::strcmp(a.manufacturer, b.manufacturer) == 0 &&
            std::strcmp(a.model, b.model) == 0 &&
            std::strcmp(x.manufacturer_oui, y.manufacturer_oui) == 0 &&
            std::strcmp(x.hardware_version, y.hardware_version) == 0 &&
            std::strcmp(x.software_version, y.software_version) == 0;
    }

public:
    static bool valid_mac(const unsigned char *mac)
    {
        const mac_address_t zero{};
        return mac && (mac[0] & 1U) == 0U &&
            std::memcmp(mac, zero, sizeof(zero)) != 0;
    }

    static const char *state_name(em_fwdnld_inventory_state_t state)
    {
        switch (state) {
            case em_fwdnld_inventory_state_t::absent: return "absent";
            case em_fwdnld_inventory_state_t::invalid: return "invalid";
            case em_fwdnld_inventory_state_t::conflict: return "conflict";
            case em_fwdnld_inventory_state_t::valid: return "valid";
            default: return "not_observed";
        }
    }

    void clear()
    {
        m_radios = {};
        m_overflow = false;
    }

    // Return an owned copy. An unavailable snapshot never exposes an old identity.
    em_fwdnld_inventory_snapshot_t snapshot() const
    {
        using state_t = em_fwdnld_inventory_state_t;
        if (m_overflow) {
            return {state_t::invalid, {}};
        }

        const radio_observation_t *first = nullptr;
        bool conflict = false;
        for (const auto &entry : m_radios) {
            if (entry.status == em_fwdnld_identity_not_observed) {
                continue;
            }
            if (entry.status == em_fwdnld_identity_invalid) {
                return {state_t::invalid, {}};
            }
            if (!first) {
                first = &entry;
            } else if (first->status != entry.status ||
                    (entry.status == em_fwdnld_identity_valid &&
                     !equal(first->identity, entry.identity))) {
                conflict = true;
            }
        }

        if (!first) {
            return {};
        }
        if (conflict) {
            return {state_t::conflict, {}};
        }
        if (first->status == em_fwdnld_identity_absent) {
            return {state_t::absent, {}};
        }
        return {state_t::valid, first->identity};
    }

    // Return true only if the effective device-level state/identity changed.
    // Non-WSC M2 producers (not_observed) do not supply identity evidence.
    bool observe(const unsigned char *radio, uint8_t status, const em_fwdnld_identity_t &identity)
    {
        if (status == em_fwdnld_identity_not_observed || !valid_mac(radio) || m_overflow) {
            return false;
        }

        auto next = em_fwdnld_identity_invalid;
        if (status == em_fwdnld_identity_valid && em_fwdnld_validate_identity(&identity)) {
            next = em_fwdnld_identity_valid;
        } else if (status == em_fwdnld_identity_absent) {
            next = em_fwdnld_identity_absent;
        }

        radio_observation_t *slot = nullptr;
        radio_observation_t *free_slot = nullptr;
        for (auto &entry : m_radios) {
            if (entry.status == em_fwdnld_identity_not_observed) {
                if (!free_slot) {
                    free_slot = &entry;
                }
            } else if (std::memcmp(entry.radio, radio, sizeof(entry.radio)) == 0) {
                slot = &entry;
                break;
            }
        }
        if (slot && slot->status == next &&
                (next != em_fwdnld_identity_valid || equal(slot->identity, identity))) {
            return false;
        }

        const auto before = snapshot();
        if (!slot) {
            slot = free_slot;
        }
        if (!slot) {
            // Do not evict evidence and accidentally turn a conflict into a valid identity.
            // A new/reset device model is required to recover from capacity overflow.
            m_overflow = true;
        } else {
            std::memcpy(slot->radio, radio, sizeof(slot->radio));
            slot->status = next;
            slot->identity = next == em_fwdnld_identity_valid ? identity : em_fwdnld_identity_t{};
        }
        const auto after = snapshot();
        return before.state != after.state ||
            (after.state == em_fwdnld_inventory_state_t::valid &&
             !equal(before.identity, after.identity));
    }
};

// Controller-only, bounded device registry. All access is serialized by the
// controller event thread. A model instance ID prevents reuse after recreation.
enum class em_fwdnld_inventory_update_t {
    ignored,
    unchanged,
    updated,
    full,
    no_memory,
};

class em_fwdnld_inventory_registry_t {
    using key_t = std::array<unsigned char, sizeof(mac_address_t)>;
    struct entry_t {
        int instance_id = 0;
        em_fwdnld_inventory_t inventory{};
    };
    std::map<key_t, entry_t> m_entries{};

    static key_t key(const unsigned char *al)
    {
        key_t result{};
        std::memcpy(result.data(), al, result.size());
        return result;
    }

public:
    em_fwdnld_inventory_update_t observe(const unsigned char *al, int instance_id,
        const unsigned char *radio, uint8_t status, const em_fwdnld_identity_t &identity,
        em_fwdnld_inventory_snapshot_t &snapshot)
    {
        using result_t = em_fwdnld_inventory_update_t;
        snapshot = {};
        if (instance_id <= 0 || !em_fwdnld_inventory_t::valid_mac(al) ||
            !em_fwdnld_inventory_t::valid_mac(radio) ||
            status == em_fwdnld_identity_not_observed) {
            return result_t::ignored;
        }
        const auto al_key = key(al);
        auto it = m_entries.find(al_key);
        if (it == m_entries.end()) {
            if (m_entries.size() >= EM_MAX_DEVICES) {
                return result_t::full;
            }
            try {
                it = m_entries.emplace(al_key, entry_t{}).first;
            } catch (const std::bad_alloc &) {
                return result_t::no_memory;
            }
        }
        if (it->second.instance_id != instance_id) {
            it->second.inventory.clear();
            it->second.instance_id = instance_id;
        }
        const bool changed = it->second.inventory.observe(radio, status, identity);
        snapshot = it->second.inventory.snapshot();
        return changed ? result_t::updated : result_t::unchanged;
    }

    em_fwdnld_inventory_snapshot_t snapshot(const unsigned char *al, int instance_id) const
    {
        if (instance_id <= 0 || !em_fwdnld_inventory_t::valid_mac(al)) {
            return {};
        }
        const auto it = m_entries.find(key(al));
        if (it == m_entries.end() || it->second.instance_id != instance_id) {
            return {};
        }
        return it->second.inventory.snapshot();
    }

    void erase(const unsigned char *al)
    {
        if (em_fwdnld_inventory_t::valid_mac(al)) {
            m_entries.erase(key(al));
        }
    }

    void clear() { m_entries.clear(); }
};

#endif // EM_FWDNLD_INVENTORY_H
