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

#include "em_orch_fwdnld.h"
#include <algorithm>
#include <new>
#include <utility>
#include <type_traits>

static_assert(std::is_nothrow_move_assignable<em_fwdnld_request_t>::value,
    "Admission must not allocate after reserving a request slot");

static bool same_request(const em_fwdnld_request_t &a, const em_fwdnld_request_t &b)
{
    return a.request_id == b.request_id && a.manufacturer == b.manufacturer &&
        a.oui == b.oui && a.model == b.model && a.hardware_version == b.hardware_version &&
        a.target_version == b.target_version &&
        a.image_name == b.image_name && a.url == b.url &&
        a.checksum_algorithm == b.checksum_algorithm && a.checksum == b.checksum &&
        a.file_size == b.file_size && a.max_retries == b.max_retries &&
        a.auto_activate == b.auto_activate;
}

size_t em_orch_fwdnld_t::find_request(std::string_view id) const
{
    for (size_t i = 0; i < m_requests.size(); ++i) {
        if (m_requests[i].state != request_state::free && std::string_view(m_requests[i].request.request_id) == id)
            return i;
    }
    return m_requests.size();
}

em_fwdnld_admission_t em_orch_fwdnld_t::admit(em_fwdnld_request_t &&request, clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t existing = find_request(request.request_id);
    if (existing != m_requests.size()) {
        return same_request(m_requests[existing].request, request) ?
            em_fwdnld_admission_t::duplicate : em_fwdnld_admission_t::conflict;
    }
    for (auto &slot : m_requests) {
        if (slot.state == request_state::free) {
            slot.request = std::move(request);
            slot.deadline = now + admission_ttl;
            slot.state = request_state::admitted;
            return em_fwdnld_admission_t::accepted;
        }
    }
    return em_fwdnld_admission_t::full;
}

bool em_orch_fwdnld_t::active(em_fwdnld_device_state_t state)
{
    using device_state = em_fwdnld_device_state_t;
    return state == device_state::reserved || state == device_state::request_sent ||
        state == device_state::service_accepted;
}

bool em_orch_fwdnld_t::has_active_devices(size_t parent) const
{
    for (const auto &device : m_devices) {
        if (device.parent == parent && active(device.state))
            return true;
    }
    return false;
}

bool em_orch_fwdnld_t::matches(const device_slot &device, const em_fwdnld_service_message_t &message)
{
    return device.agent == message.source && device.controller == message.destination &&
        device.transaction == message.transaction && device.message_id == message.message_id;
}

void em_orch_fwdnld_t::terminate(size_t index, clock::time_point now)
{
    for (auto &device : m_devices) {
        if (device.parent == index && active(device.state))
            device.state = em_fwdnld_device_state_t::cancelled;
    }
    m_requests[index].state = request_state::terminal;
    m_requests[index].deadline = now + retention;
}

em_orch_fwdnld_t::progress_t em_orch_fwdnld_t::process(clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    progress_t result{};
    // At most one notice per request slot per invocation. Fixed-size IDs avoid
    // allocations on the controller event thread. US-06 bounds IDs to 64 bytes.
    const auto record = [&result](const request_slot &slot, notice_kind kind) {
        auto &notice = result.notices[result.notice_count++];
        const auto count = std::min(slot.request.request_id.size(), notice.request_id.size() - 1);
        std::copy_n(slot.request.request_id.begin(), count, notice.request_id.begin());
        notice.kind = kind;
    };
    const auto record_device = [&result](const request_slot &slot, const device_slot &device) {
        auto &notice = result.device_notices[result.device_notice_count++];
        const auto count = std::min(slot.request.request_id.size(), notice.request_id.size() - 1);
        std::copy_n(slot.request.request_id.begin(), count, notice.request_id.begin());
        notice.agent = device.agent;
        notice.message_id = device.message_id;
        notice.state = device.state;
    };
    for (size_t i = 0; i < m_requests.size(); ++i) {
        auto &slot = m_requests[i];
        if (slot.state == request_state::free)
            continue;
        if (slot.state == request_state::terminal) {
            if (now >= slot.deadline) {
                size_t released = 0;
                for (auto &device : m_devices) {
                    if (device.state != em_fwdnld_device_state_t::free && device.parent == i) {
                        device = device_slot{};
                        ++released;
                    }
                }
                record(slot, notice_kind::retention_expired);
                result.notices[result.notice_count - 1].released_devices = released;
                slot = request_slot{};
            }
        } else if (slot.state == request_state::awaiting_service) {
            using device_state = em_fwdnld_device_state_t;
            for (auto &device : m_devices) {
                if (device.parent != i || now < device.deadline)
                    continue;
                if (device.state == device_state::request_sent)
                    device.state = device_state::response_timeout;
                else if (device.state == device_state::service_accepted)
                    device.state = device_state::handoff_timeout;
                else
                    continue;
                record_device(slot, device);
            }
            if (!has_active_devices(i))
                terminate(i, now);
        } else if (now >= slot.deadline) {
            if (slot.state != request_state::dispatching) {
                slot.selection = selection_t{};
                slot.selection.status = selection_status::expired;
            }
            terminate(i, now);
            record(slot, notice_kind::expired);
        } else if (slot.state == request_state::admitted) {
            // US-08 selects once. Later inventory/onboarding events never reopen it.
            slot.state = request_state::awaiting_inventory;
            record(slot, notice_kind::awaiting_inventory);
        }
    }
    return result;
}

bool em_orch_fwdnld_t::copy_request(std::string_view request_id, em_fwdnld_request_t &output, clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::awaiting_inventory ||
        now >= m_requests[parent].deadline)
        return false;
    try {
        em_fwdnld_request_t copy(m_requests[parent].request);
        output = std::move(copy);
        return true;
    } catch (const std::bad_alloc &) {
        return false;
    }
}

bool em_orch_fwdnld_t::complete_selection(std::string_view request_id, const selection_t &selection, clock::time_point now)
{
    if (selection.count > selection.agents.size() || selection.remote_count > selection.agents.size() ||
        selection.count > selection.remote_count || selection.unavailable > selection.remote_count - selection.count ||
        (selection.status == selection_status::no_match && selection.unavailable != 0) ||
        (selection.status == selection_status::inventory_unavailable && selection.unavailable == 0) ||
        (selection.status != selection_status::matched && selection.status != selection_status::no_match &&
         selection.status != selection_status::capacity_exceeded &&
         selection.status != selection_status::inventory_unavailable) ||
        (selection.status == selection_status::matched) != (selection.count != 0)) {
        return false;
    }
    for (size_t i = 0; i < selection.count; ++i) {
        if (!em_fwdnld_valid_al_mac(selection.agents[i])) {
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (selection.agents[i] == selection.agents[j]) {
                return false;
            }
        }
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::awaiting_inventory ||
        now >= m_requests[parent].deadline) {
        return false;
    }
    // Never close a request that already owns a service transaction.
    for (const auto &device : m_devices) {
        if (device.parent == parent && device.state != em_fwdnld_device_state_t::free) {
            return false;
        }
    }
    auto &slot = m_requests[parent];
    slot.selection = selection;
    if (selection.status == selection_status::matched) {
        slot.state = request_state::dispatching;
    } else {
        terminate(parent, now);
    }
    return true;
}

bool em_orch_fwdnld_t::copy_selection(std::string_view request_id, selection_t &output,
    clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::terminal ||
        m_requests[parent].selection.status == selection_status::pending || now >= m_requests[parent].deadline) {
        return false;
    }
    output = m_requests[parent].selection;
    return true;
}

em_fwdnld_reservation_t em_orch_fwdnld_t::reserve_device(std::string_view request_id,
    const em_fwdnld_al_mac_t &agent, const em_fwdnld_al_mac_t &controller,
    const em_fwdnld_al_mac_t &colocated, const em_fwdnld_transaction_id_t &transaction,
    uint16_t message_id, clock::time_point now)
{
    if (!em_fwdnld_valid_al_mac(agent) || !em_fwdnld_valid_al_mac(controller) || !em_fwdnld_valid_al_mac(colocated) ||
        agent == controller || agent == colocated || message_id == 0 ||
        !em_fwdnld_valid_transaction_id(transaction))
        return em_fwdnld_reservation_t::invalid;

    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::dispatching ||
        now >= m_requests[parent].deadline)
        return em_fwdnld_reservation_t::not_ready;

    const auto &selection = m_requests[parent].selection;
    const auto end = selection.agents.begin() + static_cast<std::ptrdiff_t>(selection.count);
    if (std::find(selection.agents.begin(), end, agent) == end) {
        return em_fwdnld_reservation_t::invalid;
    }

    device_slot *available = nullptr;
    for (auto &device : m_devices) {
        if (device.state == em_fwdnld_device_state_t::free) {
            if (!available)
                available = &device;
            continue;
        }
        if (device.parent == parent && device.agent == agent)
            return em_fwdnld_reservation_t::duplicate;
        if (device.transaction == transaction)
            return em_fwdnld_reservation_t::invalid;
        if (device.agent == agent && active(device.state))
            return em_fwdnld_reservation_t::busy;
    }
    if (!available)
        return em_fwdnld_reservation_t::full;
    *available = device_slot{};
    available->parent = parent;
    available->agent = agent;
    available->transaction = transaction;
    available->controller = controller;
    available->message_id = message_id;
    available->state = em_fwdnld_device_state_t::reserved;
    return em_fwdnld_reservation_t::reserved;
}

bool em_orch_fwdnld_t::finish_device(std::string_view request_id, const em_fwdnld_al_mac_t &agent,
    const em_fwdnld_transaction_id_t &transaction, em_fwdnld_device_state_t outcome, clock::time_point now)
{
    if (outcome != em_fwdnld_device_state_t::request_sent && outcome != em_fwdnld_device_state_t::failed &&
        outcome != em_fwdnld_device_state_t::cancelled)
        return false;
    // Record a synchronous transport result even if the admission deadline elapsed.
    // All dispatch mutations run on the controller event thread.
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::dispatching)
        return false;
    for (auto &device : m_devices) {
        if (device.parent == parent && device.agent == agent && device.transaction == transaction &&
            device.state == em_fwdnld_device_state_t::reserved) {
            device.state = outcome;
            if (outcome == em_fwdnld_device_state_t::request_sent)
                device.deadline = now + response_timeout;
            return true;
        }
    }
    return false;
}

bool em_orch_fwdnld_t::complete_dispatch(std::string_view request_id, clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state != request_state::dispatching)
        return false;
    for (const auto &device : m_devices) {
        if (device.parent == parent && device.state == em_fwdnld_device_state_t::reserved)
            return false;
    }
    if (has_active_devices(parent))
        m_requests[parent].state = request_state::awaiting_service;
    else
        terminate(parent, now);
    return true;
}

em_orch_fwdnld_t::response_t em_orch_fwdnld_t::record_service_response(
    const em_fwdnld_service_message_t &message, clock::time_point now)
{
    using device_state = em_fwdnld_device_state_t;
    using service_status = em_fwdnld_service_status_t;
    response_t result{};
    if (message.kind != em_fwdnld_service_kind_t::response ||
            !em_fwdnld_valid_service_status(message.status)) {
        result.result = response_result::mismatch;
        return result;
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto &device : m_devices) {
        if (device.state == device_state::free || device.transaction != message.transaction)
            continue;
        auto &slot = m_requests[device.parent];
        const auto count = std::min(slot.request.request_id.size(), result.request_id.size() - 1);
        std::copy_n(slot.request.request_id.begin(), count, result.request_id.begin());
        if (!matches(device, message)) {
            result.result = response_result::mismatch;
        } else if (device.state == device_state::response_timeout ||
                device.state == device_state::handoff_timeout ||
                (device.state == device_state::request_sent && now >= device.deadline) ||
                (device.state == device_state::service_accepted && now >= device.deadline) ||
                (slot.state == request_state::terminal && now >= slot.deadline)) {
            result.result = response_result::expired;
        } else if (device.response_recorded) {
            result.result = device.response_status == message.status ? response_result::duplicate :
                response_result::mismatch;
        } else if (slot.state != request_state::awaiting_service || device.state != device_state::request_sent) {
            result.result = response_result::not_pending;
        } else {
            device.response_recorded = true;
            device.response_status = message.status;
            if (message.status == service_status::success) {
                device.state = device_state::service_accepted;
                device.deadline = now + handoff_timeout;
            } else if (message.status == service_status::already_current) {
                device.state = device_state::already_current;
            } else {
                device.state = device_state::service_rejected;
            }
            if (!has_active_devices(device.parent))
                terminate(device.parent, now);
            result.result = response_result::recorded;
        }
        return result;
    }
    return result;
}

bool em_orch_fwdnld_t::copy_service_request(const em_fwdnld_service_message_t &response,
    em_fwdnld_request_t &output, clock::time_point now)
{
    if (response.kind != em_fwdnld_service_kind_t::response ||
            response.status != em_fwdnld_service_status_t::success)
        return false;
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto &device : m_devices) {
        if (device.state != em_fwdnld_device_state_t::service_accepted ||
                now >= device.deadline || !matches(device, response) ||
                m_requests[device.parent].state != request_state::awaiting_service)
            continue;
        try {
            em_fwdnld_request_t copy(m_requests[device.parent].request);
            output = std::move(copy);
            return true;
        } catch (const std::bad_alloc &) {
            return false;
        }
    }
    return false;
}

bool em_orch_fwdnld_t::cancel_request(std::string_view request_id, clock::time_point now)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t parent = find_request(request_id);
    if (parent == m_requests.size() || m_requests[parent].state == request_state::terminal)
        return false;
    terminate(parent, now);
    return true;
}
