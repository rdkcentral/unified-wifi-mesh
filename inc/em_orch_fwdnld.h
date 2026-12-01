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

#ifndef EM_ORCH_FWDNLD_H
#define EM_ORCH_FWDNLD_H

#include "em_fwdnld_input.h"
#include <array>
#include <chrono>
#include <cstddef>
#include <mutex>
#include <string_view>

enum class em_fwdnld_admission_t { accepted, duplicate, conflict, full, not_ready };
enum class em_fwdnld_reservation_t { reserved, duplicate, busy, invalid, not_ready, full };
enum class em_fwdnld_device_state_t {
    free, reserved, failed, cancelled, request_sent, service_accepted,
    already_current, service_rejected, response_timeout, handoff_timeout
};

// Owned by em_orch_ctrl_t. Only admit() is called from the RBUS thread.
// All remaining mutations belong to the controller event thread.
// No EM pointers, radio states, generic command statistics or generic orchestration queues.
class em_orch_fwdnld_t {
public:
    using clock = std::chrono::steady_clock;
    static constexpr size_t max_requests = 16;
    static constexpr size_t max_devices = 64;

    // admission-only lifetime, not a firmware transfer timeout.
    static constexpr auto admission_ttl = std::chrono::seconds(60);
    static constexpr auto retention = std::chrono::seconds(60);
    static constexpr auto response_timeout = std::chrono::seconds(10);
    // Bounded placeholder until the Layer-3 handoff consumer is implemented.
    // Shorter than the Agent's 60-second lease even after response latency.
    static constexpr auto handoff_timeout = std::chrono::seconds(30);

    // A selection is a one-time snapshot of eligible, onboarded remote AL MACs.
    enum class selection_status { pending, matched, no_match, capacity_exceeded, expired, inventory_unavailable };
    struct selection_t {
        std::array<em_fwdnld_al_mac_t, max_devices> agents{};
        size_t count = 0;
        size_t remote_count = 0;
        size_t unavailable = 0;
        selection_status status = selection_status::pending;
    };

    enum class notice_kind { awaiting_inventory, expired, retention_expired };
    struct notice_t {
        std::array<char, 65> request_id{};
        notice_kind kind = notice_kind::awaiting_inventory;
        size_t released_devices = 0;
    };
    struct device_notice_t {
        std::array<char, 65> request_id{};
        em_fwdnld_al_mac_t agent{};
        uint16_t message_id = 0;
        em_fwdnld_device_state_t state = em_fwdnld_device_state_t::free;
    };
    struct progress_t {
        std::array<notice_t, max_requests> notices{};
        size_t notice_count = 0;
        std::array<device_notice_t, max_devices> device_notices{};
        size_t device_notice_count = 0;
    };

    // Input must have passed em_fwdnld_parse_input(). Moves only on acceptance.
    em_fwdnld_admission_t admit(em_fwdnld_request_t &&request, clock::time_point now = clock::now());
    progress_t process(clock::time_point now = clock::now());

    // Copies a live request for the inventory selector.
    // No references into the registry escape the lock. On failure, output is unchanged.
    bool copy_request(std::string_view request_id, em_fwdnld_request_t &output, clock::time_point now = clock::now());

    // Commit one final selection, retained with the request for duplicate admission.
    // A match enters dispatching; all other final outcomes become terminal.
    bool complete_selection(std::string_view request_id, const selection_t &selection, clock::time_point now = clock::now());
    bool copy_selection(std::string_view request_id, selection_t &output, clock::time_point now = clock::now());

    // Caller must supply a freshly verified eligible remote AL in the committed
    // selection, both local identities and a unique nonzero transaction ID.
    em_fwdnld_reservation_t reserve_device(std::string_view request_id,
        const em_fwdnld_al_mac_t &agent, const em_fwdnld_al_mac_t &controller,
        const em_fwdnld_al_mac_t &colocated, const em_fwdnld_transaction_id_t &transaction,
        uint16_t message_id, clock::time_point now = clock::now());

    bool finish_device(std::string_view request_id, const em_fwdnld_al_mac_t &agent,
        const em_fwdnld_transaction_id_t &transaction, em_fwdnld_device_state_t outcome,
        clock::time_point now = clock::now());

    // Close dispatch; successfully submitted requests await individual responses.
    bool complete_dispatch(std::string_view request_id, clock::time_point now = clock::now());

    enum class response_result { recorded, duplicate, mismatch, unknown, expired, not_pending };
    struct response_t {
        response_result result = response_result::unknown;
        std::array<char, 65> request_id{};
    };
    // Only the controller event thread records a response. Match both AL MACs,
    // the original MID and the transaction ID. Rejected responses never mutate state.
    response_t record_service_response(const em_fwdnld_service_message_t &message,
        clock::time_point now = clock::now());

    // Success-gated retrieval for the future Layer-3 handoff, with no escaping references.
    bool copy_service_request(const em_fwdnld_service_message_t &response,
        em_fwdnld_request_t &output, clock::time_point now = clock::now());

    bool cancel_request(std::string_view request_id, clock::time_point now = clock::now());

private:
    enum class request_state { free, admitted, awaiting_inventory, dispatching, awaiting_service, terminal };
    struct request_slot {
        em_fwdnld_request_t request{};
        request_state state = request_state::free;
        clock::time_point deadline{};
        selection_t selection{};
    };
    struct device_slot {
        size_t parent = 0;
        em_fwdnld_al_mac_t agent{};
        em_fwdnld_transaction_id_t transaction{};
        em_fwdnld_device_state_t state = em_fwdnld_device_state_t::free;
        em_fwdnld_al_mac_t controller{};
        uint16_t message_id = 0;
        clock::time_point deadline{};
        em_fwdnld_service_status_t response_status = em_fwdnld_service_status_t::internal_error;
        bool response_recorded = false;
    };
    std::mutex m_mutex{};
    std::array<request_slot, max_requests> m_requests{};
    std::array<device_slot, max_devices> m_devices{};

    size_t find_request(std::string_view id) const;
    static bool active(em_fwdnld_device_state_t state);
    bool has_active_devices(size_t parent) const;
    static bool matches(const device_slot &device, const em_fwdnld_service_message_t &message);
    void terminate(size_t index, clock::time_point now);
};

#endif // EM_ORCH_FWDNLD_H
