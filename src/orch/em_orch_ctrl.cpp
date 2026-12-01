/**
 * Copyright 2023 Comcast Cable Communications Management, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <assert.h>
#include <vector>
#include "em_base.h"
#include "em_cmd.h"
#include "em_cmd_exec.h"
#include "em_configuration.h"
#include "em_orch_ctrl.h"
#include "em_cmd_ctrl.h"
#include "em_ctrl.h"
#include "em_orch_fwdnld_selector.h"
#include "em_mgr.h"
#include <algorithm>
#include <cstring>
#include <openssl/rand.h>
#include <utility>

namespace {

// The manager protects insertion/removal of EM nodes with m_mutex. Do not keep
// a registry lock or node-map lock while submitting an IEEE 1905 frame.
class fwdnld_node_map_lock_t {
public:
    explicit fwdnld_node_map_lock_t(pthread_mutex_t &mutex)
        : m_mutex(mutex), m_locked(pthread_mutex_lock(&m_mutex) == 0)
    {
    }
    ~fwdnld_node_map_lock_t()
    {
        if (m_locked) {
            pthread_mutex_unlock(&m_mutex);
        }
    }
    fwdnld_node_map_lock_t(const fwdnld_node_map_lock_t &) = delete;
    fwdnld_node_map_lock_t &operator=(const fwdnld_node_map_lock_t &) = delete;
    explicit operator bool() const { return m_locked; }

private:
    pthread_mutex_t &m_mutex;
    bool m_locked;
};

const char *fwdnld_reservation_name(em_fwdnld_reservation_t result)
{
    switch (result) {
        case em_fwdnld_reservation_t::reserved: return "reserved";
        case em_fwdnld_reservation_t::duplicate: return "duplicate";
        case em_fwdnld_reservation_t::busy: return "busy";
        case em_fwdnld_reservation_t::invalid: return "invalid";
        case em_fwdnld_reservation_t::not_ready: return "not_ready";
        case em_fwdnld_reservation_t::full: return "full";
    }
    return "unknown";
}

const char *fwdnld_send_result_name(em_fwdnld_send_result_t result) noexcept
{
    switch (result) {
        case em_fwdnld_send_result_t::sent: return "request_sent";
        case em_fwdnld_send_result_t::invalid_input: return "invalid_input";
        case em_fwdnld_send_result_t::transport_unavailable: return "transport_unavailable";
        case em_fwdnld_send_result_t::transport_failed: return "transport_failed";
    }
    return "unknown";
}

} // namespace

em_fwdnld_admission_t em_orch_ctrl_t::submit_fwdnld_request(em_fwdnld_request_t &&request)
{
    // Keep the complete request in the registry, the service request message carries no metadata.	
    return m_fwdnld.admit(std::move(request));
}

const char *em_orch_ctrl_t::get_fwdnld_local_device_reason(dm_easy_mesh_t *dm)
{
    if (!dm)
        return nullptr;

    if (dm->is_controller())
        return "controller_device";

    if (dm->get_colocated())
        return "colocated_agent";

    const auto *al = dm->get_agent_al_interface_mac();
    const auto *controller_al = dm->get_ctrl_al_interface_mac();

    if (!em_fwdnld_inventory_t::valid_mac(al) || !em_fwdnld_inventory_t::valid_mac(controller_al))
        return nullptr;

    if (std::memcmp(al, controller_al, sizeof(mac_address_t)) == 0)
        return "local_device";

    // The Controller network model also records the colocated Agent AL MAC.
    // Use this identity even if the Agent model's colocated flag is not set.
    auto *controller_dm = m_mgr ? m_mgr->get_data_model(GLOBAL_NET_ID, controller_al) : nullptr;
    if (controller_dm && controller_dm->is_controller()) {
        const auto *colocated_al = controller_dm->get_network()->get_colocated_agent_interface_mac();
        if (em_fwdnld_inventory_t::valid_mac(colocated_al) && std::memcmp(al, colocated_al, sizeof(mac_address_t)) == 0)
            return "colocated_agent";
    }
    return nullptr;
}

bool em_orch_ctrl_t::is_fwdnld_agent_onboarded(const em_fwdnld_al_mac_t &agent)
{
    if (!m_mgr || !em_fwdnld_valid_al_mac(agent)) {
        return false;
    }
    auto *dm = m_mgr->get_data_model(GLOBAL_NET_ID, agent.data());
    if (!dm || get_fwdnld_local_device_reason(dm) || !std::equal(agent.begin(), agent.end(), dm->get_agent_al_interface_mac())) {
        return false;
    }

    // A data model is created before WSC onboarding completes. Conservatively
    // require at least one configured Controller-side radio for this exact model.
    // This is a read-only check, not a radio orchestration operation.
    fwdnld_node_map_lock_t lock(m_mgr->m_mutex);
    if (!lock) {
        return false;
    }
    for (auto *radio = static_cast<em_t *>(hash_map_get_first(m_mgr->m_em_map)); radio;
            radio = static_cast<em_t *>(hash_map_get_next(m_mgr->m_em_map, radio))) {
        if (!radio->is_al_interface_em() && radio->get_service_type() == em_service_type_ctrl &&
                radio->get_data_model() == dm && radio->get_state() == em_state_ctrl_configured) {
            return true;
        }
    }
    return false;
}

bool em_orch_ctrl_t::dispatch_fwdnld_request(const em_fwdnld_request_t &request,
    const em_fwdnld_al_mac_t &agent)
{
    using reservation = em_fwdnld_reservation_t;
    using device_state = em_fwdnld_device_state_t;
    const char *id = request.request_id.c_str();
    const auto reject = [&](const char *reason) {
        em_printfout("FW_DISPATCH: request=%s agent=" MACSTRFMT " status=%s", id,
            MAC2STR(agent.data()), reason);
        return false;
    };

    // Re-resolve the model and reuse the US-07 selector just before dispatch.
    // A device can disappear or become ineligible after selection.
    auto *ctrl = static_cast<em_ctrl_t *>(m_mgr);
    auto *dm_ctrl = ctrl ? ctrl->get_dm_ctrl() : nullptr;
    if (!dm_ctrl || !dm_ctrl->is_initialized()) {
        return reject("controller_not_ready");
    }
    auto *dm = dm_ctrl->get_data_model(GLOBAL_NET_ID, agent.data());
    if (!dm) 
        return reject("agent_not_ready");
    
    if (const char *local_reason = get_fwdnld_local_device_reason(dm))
        return reject(local_reason);
    
    if (!is_fwdnld_agent_onboarded(agent))
        return reject("agent_not_ready");
    
    em_orch_fwdnld_selector_t selector{};
    const auto reason = selector.observe(request, agent.data(), false,
        dm_ctrl->get_fwdnld_inventory(agent.data()));
    if (reason != em_orch_fwdnld_selector_t::reason::matched) {
        return reject(em_orch_fwdnld_selector_t::reason_name(reason));
    }

    // The Controller creates its AL node under the "_al" key at startup.
    // get_phy_al_node() instead looks for a separate, unsuffixed radio node,
    // which need not exist on a Controller. The AL node survives delete_nodes().
    em_t *transport = nullptr;
    {
        fwdnld_node_map_lock_t lock(m_mgr->m_mutex);
        if (lock) {
            transport = m_mgr->get_al_node();
        }
    }
    if (!transport || transport->get_service_type() != em_service_type_ctrl ||
            !transport->is_al_interface_em()) {
        return reject("transport_unavailable");
    }
    const auto *source = transport->get_al_interface_mac();
    const auto *expected_source = dm->get_ctrl_al_interface_mac();
    if (!em_fwdnld_inventory_t::valid_mac(source) ||
            !em_fwdnld_inventory_t::valid_mac(expected_source)) {
        return reject("invalid_controller_al");
    }
    em_fwdnld_al_mac_t controller{};
    std::copy_n(source, controller.size(), controller.begin());
    if (!std::equal(controller.begin(), controller.end(), expected_source) || agent == controller) {
        return reject("invalid_controller_al");
    }

    // The colocated Agent may share the Controller AL or have its own AL.
    // Reject any local identity, not merely the last colocated model observed.
    em_fwdnld_al_mac_t colocated = controller;
    auto *controller_dm = dm_ctrl->get_data_model(GLOBAL_NET_ID, controller.data());
    if (controller_dm && controller_dm->is_controller()) {
        const auto *colocated_al = controller_dm->get_network()->get_colocated_agent_interface_mac();
        if (em_fwdnld_inventory_t::valid_mac(colocated_al)) {
            std::copy_n(colocated_al, colocated.size(), colocated.begin());
        }
    }

    if (agent == colocated)
        return reject("colocated_agent");

    for (auto *local = dm_ctrl->get_first_dm(); local; local = dm_ctrl->get_next_dm(local)) {
        const char *local_reason = get_fwdnld_local_device_reason(local);
        if (!local_reason) {	    
            continue;
        }
        const auto *local_mac = local->get_agent_al_interface_mac();
        if (!em_fwdnld_inventory_t::valid_mac(local_mac)) {
            continue;
        }
        if (std::equal(agent.begin(), agent.end(), local_mac)) {
            return reject("local_reason");
        }
        if (local->get_colocated()) {
            std::copy_n(local_mac, colocated.size(), colocated.begin());
        }
    }

    em_fwdnld_transaction_id_t transaction{};
    if (RAND_bytes(transaction.data(), static_cast<int>(transaction.size())) != 1 ||
            !em_fwdnld_valid_transaction_id(transaction)) {
        return reject("transaction_id_failed");
    }
    const uint16_t message_id = m_mgr->get_next_msg_id();
    const auto reserved = m_fwdnld.reserve_device(id, agent, controller, colocated,
        transaction, message_id);
    if (reserved != reservation::reserved) {
        em_printfout("FW_DISPATCH: request=%s agent=" MACSTRFMT " status=reservation_rejected reason=%s",
            id, MAC2STR(agent.data()), fwdnld_reservation_name(reserved));
        return false;
    }

    // Synchronous submission only. Neither the registry lock nor the map lock
    // is held across transport I/O; no generic command or radio state is changed.
    const auto result = transport->send_fwdnld_service_request_msg(agent, transaction,
        message_id, request.target_version);
    const auto outcome = result == em_fwdnld_send_result_t::sent ?
        device_state::request_sent : device_state::failed;
    if (!m_fwdnld.finish_device(id, agent, transaction, outcome)) {
        return reject("transaction_update_failed");
    }
    em_printfout("FW_DISPATCH: request=%s agent=" MACSTRFMT " mid=0x%04x status=%s", id,
        MAC2STR(agent.data()), static_cast<unsigned int>(message_id), fwdnld_send_result_name(result));
    return outcome == device_state::request_sent;
}

void em_orch_ctrl_t::handle_fwdnld_service_response(const em_fwdnld_service_message_t &response)
{
    using result_t = em_orch_fwdnld_t::response_result;
    const auto result = m_fwdnld.record_service_response(response);
    const char *status = "unknown_transaction";
    switch (result.result) {
        case result_t::recorded:
            switch (response.status) {
                case em_fwdnld_service_status_t::success: status = "service_accepted"; break;
                case em_fwdnld_service_status_t::already_current: status = "already_current"; break;
                case em_fwdnld_service_status_t::service_busy: status = "service_busy"; break;
                case em_fwdnld_service_status_t::service_not_ready: status = "service_not_ready"; break;
                case em_fwdnld_service_status_t::internal_error: status = "internal_error"; break;
            }
            break;
        case result_t::duplicate: status = "duplicate_response"; break;
        case result_t::mismatch: status = "response_mismatch"; break;
        case result_t::unknown: break;
        case result_t::expired: status = "response_expired"; break;
        case result_t::not_pending: status = "response_not_pending"; break;
    }
    em_printfout("FW_SERVICE: request=%s agent=" MACSTRFMT " mid=0x%04x code=%u status=%s",
        result.request_id.data(), MAC2STR(response.source.data()), static_cast<unsigned int>(response.message_id),
        static_cast<unsigned int>(response.status), status);
    // US-09 stops at negotiation. An accepted record retains its metadata for
    // the future Layer-3 handoff; duplicates and rejections never initiate work.
}

void em_orch_ctrl_t::process_fwdnld_requests()
{
    // Controller event thread only; one immutable AL selection per admission.
    const auto progress = m_fwdnld.process();
    for (size_t i = 0; i < progress.device_notice_count; ++i) {
        const auto &notice = progress.device_notices[i];
        em_printfout("FW_SERVICE: request=%s agent=" MACSTRFMT " mid=0x%04x status=%s",
            notice.request_id.data(), MAC2STR(notice.agent.data()), static_cast<unsigned int>(notice.message_id),
            notice.state == em_fwdnld_device_state_t::response_timeout ? "response_timeout" : "handoff_timeout");
    }
    auto *ctrl = static_cast<em_ctrl_t *>(m_mgr);
    auto *dm_ctrl = ctrl ? ctrl->get_dm_ctrl() : nullptr;
    using status = em_orch_fwdnld_t::selection_status;
    using reason = em_orch_fwdnld_selector_t::reason;

    for (size_t i = 0; i < progress.notice_count; ++i) {
        const auto &notice = progress.notices[i];
        const char *id = notice.request_id.data();
        if (notice.kind == em_orch_fwdnld_t::notice_kind::retention_expired) {
            em_printfout("FW_REQUEST: request=%s status=retention_expired released_devices=%zu",
                id, notice.released_devices);
            continue;
        }
        if (notice.kind == em_orch_fwdnld_t::notice_kind::expired) {
            em_printfout("FW_SELECTION: request=%s status=expired", id);
            continue;
        }
        em_fwdnld_request_t request{};
        if (!dm_ctrl || !dm_ctrl->is_initialized() || !m_fwdnld.copy_request(id, request)) {
            m_fwdnld.cancel_request(id);
            em_printfout("FW_SELECTION: request=%s status=controller_not_ready", id);
            continue;
        }

        em_orch_fwdnld_selector_t selector{};
        for (auto *dm = dm_ctrl->get_first_dm(); dm; dm = dm_ctrl->get_next_dm(dm)) {
            const auto *al = dm->get_agent_al_interface_mac();
            if (!em_fwdnld_inventory_t::valid_mac(al) || dm_ctrl->get_data_model(GLOBAL_NET_ID, al) != dm) {
                continue;
            }

	    // Local devices are not remote candidates, regardless of radio state.
            if (const char *local_reason = get_fwdnld_local_device_reason(dm)) {
                em_printfout("FW_SELECTION: request=%s agent=" MACSTRFMT " reason=%s",
                    id, MAC2STR(al), local_reason);
                continue;
            }
            em_fwdnld_al_mac_t agent{};
            std::copy_n(al, agent.size(), agent.begin());
            if (!is_fwdnld_agent_onboarded(agent)) {
                em_printfout("FW_SELECTION: request=%s agent=" MACSTRFMT " reason=agent_not_ready",
                    id, MAC2STR(agent.data()));
                continue;
            }
            const auto snapshot = dm_ctrl->get_fwdnld_inventory(al);
            if (selector.observe(request, al, false, snapshot) == reason::capacity) {
                break;
            }
        }

        auto selection = selector.result();
        // US-07 pending meant unavailable inventory. US-08 never reselects
        // later, so a no-match with unavailable inventory is a final outcome.
        if (selection.status == status::pending) {
            selection.status = status::inventory_unavailable;
        }
        if (!m_fwdnld.complete_selection(id, selection)) {
            m_fwdnld.cancel_request(id);
            em_printfout("FW_SELECTION: request=%s status=selection_commit_failed", id);
            continue;
        }

        const char *outcome = "unknown";
        switch (selection.status) {
            case status::matched: outcome = "matched"; break;
            case status::no_match: outcome = "no_match"; break;
            case status::capacity_exceeded: outcome = "capacity_exceeded"; break;
            case status::inventory_unavailable: outcome = "inventory_unavailable"; break;
            default: break;
        }
        em_printfout("FW_SELECTION: request=%s status=%s matched=%zu remote=%zu unavailable=%zu",
            id, outcome, selection.count, selection.remote_count, selection.unavailable);
        for (size_t j = 0; j < selector.observation_count(); ++j) {
            const auto &observation = selector.observations()[j];
            em_printfout("FW_SELECTION: request=%s agent=" MACSTRFMT " reason=%s", id,
                MAC2STR(observation.agent.data()), em_orch_fwdnld_selector_t::reason_name(observation.outcome));
        }
        if (selection.status != status::matched) {
            continue;
        }

        size_t sent = 0;
        for (size_t j = 0; j < selection.count; ++j) {
            const auto &al = selection.agents[j];
            em_printfout("FW_SELECTION: request=%s matched_al=" MACSTRFMT, id, MAC2STR(al.data()));
            if (dispatch_fwdnld_request(request, al)) {
                ++sent;
            }
        }
        if (!m_fwdnld.complete_dispatch(id)) {
            m_fwdnld.cancel_request(id);
            em_printfout("FW_DISPATCH: request=%s status=dispatch_completion_failed", id);
            continue;
        }
        em_printfout("FW_DISPATCH: request=%s status=dispatch_complete selected=%zu sent=%zu not_sent=%zu",
            id, selection.count, sent, selection.count - sent);
    }
}

void em_orch_ctrl_t::orch_transient(em_cmd_t *pcmd, em_t *em)
{
    em_cmd_stats_t *stats;
    em_short_string_t key;

    snprintf(key, sizeof(em_short_string_t), "%d", pcmd->get_type());

    stats = static_cast<em_cmd_stats_t *>(hash_map_get(m_cmd_map, key));
    assert(stats != NULL);
	
	//printf("%s:%d: Orchestration:%s(%s) state:%s, time in transient:%d\n", __func__, __LINE__, 
		//em_cmd_t::get_orch_op_str(pcmd->get_orch_op()), em_cmd_t::get_cmd_type_str(pcmd->m_type), 
		//em_t::state_2_str(em->get_state()), stats->time);
	
	switch (pcmd->m_type) {

        case em_cmd_type_em_config:
        {
            dm_easy_mesh_t *dm = em->get_data_model();
            std::vector<em_t *> all_em_radios;
            em->get_mgr()->get_all_em_for_al_mac(dm->get_agent_al_interface_mac(), all_em_radios);
            // Special handling for Topology Sync command.
            if (pcmd->get_orch_op() == dm_orch_type_topo_sync && em->get_state() == em_state_ctrl_topo_sync_pending) {
                if (all_em_radios.empty()) return;
                unsigned int base_time = EM_MAX_CMD_GEN_TTL + EM_MAX_CMD_EXT_TTL;

                // Check if any radio has SSID mismatch within this AL set.
                bool ssid_mismatch_present = std::any_of(all_em_radios.begin(), all_em_radios.end(), [](em_t *radio) {
                    return radio->get_ssid_mismatch();
                });

                // Cancel command if time exceeded and no ssid mismatch
                if (stats->time > base_time && !ssid_mismatch_present) {
                    em_printfout("Canceling cmd: %s because time limit exceeded.",pcmd->get_cmd_name());
                    // Reset the mismatch and topo_query_last sent values before sending topo query
                    dm->set_ssid_mismatch_check_time(0);
                    dm->set_last_topo_query_sent_time(0);
                    cancel_command(pcmd->get_type(), all_em_radios);
                    /* Escalate like the SSID-mismatch path so a stuck agent redoes WSC;
                     * the renew tx budget re-arms at the threshold, keeping this bounded. */
                    em_printfout("Topology sync did not complete within TTL, sending Autoconfig Renew on all radios and transitioning to misconfigured state");
                    for (em_t *radio : all_em_radios) {
                        em_configuration_t *cfg = static_cast<em_configuration_t *>(radio);
                        radio->set_state(em_state_ctrl_misconfigured);
                        if (cfg->send_autoconfig_renew_msg() < 0) {
                            em_printfout("Autoconfig Renew send failed for radio:%s", util::mac_to_string(radio->get_radio_interface_mac()).c_str());
                        }
                    }
                    return;
                }

                // Handle SSID mismatch scenario.
                if (ssid_mismatch_present) {
                    // Start timer on first detection
                    if (!dm->get_ssid_mismatch_check_time()) {
                        // ssid_mismatch_check_time records the time when the mismatch was first detected
                        dm->set_ssid_mismatch_check_time(stats->time);
                        em_printfout("SSID mismatch detected, starting %ds timer at time: %ds",EM_SSID_MISMATCH_TTL, stats->time);
                    }

                    // Transition to misconfigured if mismatch persists
                    // EM_SSID_MISMATCH_TTL (120) is used as the timeout threshold
                    if ((stats->time - (dm->get_ssid_mismatch_check_time())) > EM_SSID_MISMATCH_TTL) {
                        //If 120s have passed since ssid mismatch detected, cancel the command and transition to misconfigured state
                        em_printfout("%ds since SSID mismatch detected - canceling (SSID mismatch recovery failed)", EM_SSID_MISMATCH_TTL);
                        for (em_t *radio : all_em_radios) {
                            radio->set_ssid_mismatch(false);
                        }
                        //Reset the mismatch and topo_query_last sent values
                        dm->set_ssid_mismatch_check_time(0);
                        dm->set_last_topo_query_sent_time(0);
                        cancel_command(pcmd->get_type(), all_em_radios);

                        // Notify all radios by sending an Autoconfig Renew on each radio interface
                        em_printfout("SSID Mismatch recovery failed, sending Autoconfig Renew on all radios and transitioning to misconfigured state");
                        for (em_t *radio : all_em_radios) {
                            em_configuration_t *cfg = static_cast<em_configuration_t *>(radio);
                            // Move radio to misconfigured before issuing renew to resync config
                            radio->set_state(em_state_ctrl_misconfigured);
                            if (cfg->send_autoconfig_renew_msg() < 0) {
                                em_printfout("Autoconfig Renew send failed for radio:%s", util::mac_to_string(radio->get_radio_interface_mac()).c_str());
                            }
                        }
                        return;
                    }

                    // Send Topology Query every query_interval seconds
                    //EM_MAX_CMD_GEN_TTL(10s) is used as the query interval
                    if (!dm->get_last_topo_query_sent_time() ||
                       (stats->time - (dm->get_last_topo_query_sent_time())) >= EM_MAX_CMD_GEN_TTL) {
                        // Resend Topology Query every 10s if SSID mismatch is still present
                        for (em_t *radio : all_em_radios) {
                            if (radio->get_state() != em_state_ctrl_topo_sync_pending) {
                                radio->set_state(em_state_ctrl_topo_sync_pending);
                            }
                        }
                        em_printfout("Re-sent Topology Query due to SSID mismatch at time: %ds",stats->time);
                        static_cast<em_configuration_t*>(all_em_radios.front())->send_topology_query_msg();
                        // Update last query time
                        dm->set_last_topo_query_sent_time(stats->time);
                    }
                }
            } else if (stats->time > (EM_MAX_CMD_GEN_TTL + EM_MAX_CMD_EXT_TTL)) {
                em_printfout("Canceling cmd: %s because time limit exceeded",pcmd->get_cmd_name());
                // Reset the mismatch and topo_query_last sent values before canceling
                dm->set_ssid_mismatch_check_time(0);
                dm->set_last_topo_query_sent_time(0);
                cancel_command(pcmd->get_type());
            }
            break;
        }

        default:
        if (stats->time > EM_MAX_CMD_GEN_TTL)
        {
            em_printfout("Canceling cmd: %s because time limit exceeded",pcmd->get_cmd_name());
            cancel_command(pcmd->get_type());
        }
        break;
    }
}

bool em_orch_ctrl_t::is_em_ready_for_orch_fini(em_cmd_t *pcmd, em_t *em)
{
    // if the command is SetSSID and 5 renews have been sent transition to fini
    switch (pcmd->m_type) {
        case em_cmd_type_set_ssid:
        case em_cmd_type_cfg_renew:
		case em_cmd_type_set_radio:
            if (em->get_renew_tx_count() >= EM_MAX_RENEW_TX_THRESH) {
                em->set_renew_tx_count(0);
                printf("%s:%d: Maximum renew tx threshold crossed, transitioning to fini\n", __func__, __LINE__);
                return true;
            } else if (em->get_state() == em_state_ctrl_wsc_m2_sent) {
                return true;
			}
            break;

        case em_cmd_type_em_config:
            if (em->get_state() == em_state_ctrl_configured) {
                em->set_topo_query_tx_count(0);
                em->set_channel_pref_query_tx_count(0);
				em->set_channel_sel_req_tx_count(0);
                return true;
            } else if (em->get_state() == em_state_ctrl_ap_cap_report_received) {
                return true;
            } else if (em->get_state() == em_state_ctrl_topo_synchronized) {
                return true;
            } else if (em->get_state() == em_state_ctrl_channel_queried) {
                return true;
            } else if (em->get_state() == em_state_ctrl_configured) {
                return true;
            } else if (em->get_state() == em_state_ctrl_wsc_m2_sent) {
                // A second M1/M2 exchange on 2.4GHz regresses the per band state machine back to em_state_ctrl_m2_sent,
                // so the controller never reaches/maintains the topo_synch_pending.
                // Because of thisTopology Query is never sent.
                // Added changes to move state machine to topo_sync_pending if it brought
                // back to m2_sent
                em->set_state(em_state_ctrl_topo_sync_pending);
                return false;
            }
			//printf("%s:%d: em not ready orchestration:%s(%s) because of incorrect state, state:%s\n", __func__, __LINE__,
                    //em_cmd_t::get_orch_op_str(pcmd->get_orch_op()), em_cmd_t::get_cmd_type_str(pcmd->m_type), 
					//em_t::state_2_str(em->get_state()));
            break;
        
        case em_cmd_type_set_channel:
            if (em->get_state() == em_state_ctrl_configured) {
                return true;
            }
	    break;
        case em_cmd_type_scan_channel:
            if (em->get_state() == em_state_ctrl_configured) {                               
                return true;
            }
            break;

        case em_cmd_type_sta_assoc:
            if (em->get_cap_query_tx_count() >= EM_MAX_CAP_QUERY_TX_THRESH) {
                em->set_cap_query_tx_count(0);
                em_printfout("Maximum renew tx threshold crossed, transitioning to fini");
                em->set_state(em_state_ctrl_configured);
                return true;
            } else if (em->get_state() == em_state_ctrl_sta_cap_confirmed) {
                em->set_state(em_state_ctrl_configured);
                return true;
            } else if (em->get_state() == em_state_ctrl_topo_synchronized) {
                return true;
            } else if (em->get_state() == em_state_ctrl_configured) {
                return true;
            }
            break;

        case em_cmd_type_sta_link_metrics:
            if (em->get_state() == em_state_ctrl_configured) {
                return true;
            }
            break;
        case em_cmd_type_sta_steer:
            if (em->get_client_steering_req_tx_count() >= EM_MAX_CLIENT_STEER_REQ_TX_THRESH
                || (em->get_state() == em_state_ctrl_steer_btm_req_ack_rcvd)) {
                em->set_client_steering_req_tx_count(0);
                em->set_state(em_state_ctrl_configured);
                printf("%s:%d: Maximum client steering req threshold crossed, transitioning to fini\n", __func__, __LINE__);
                return true;
            } else if (em->get_state() == em_state_ctrl_configured) {
                return true;
            }
            break;

        case em_cmd_type_client_assoc_ctrl_req:
            if (em->get_state() == em_state_ctrl_configured) {
                return true;
            }
            break;

        case em_cmd_type_sta_disassoc:
            if (em->get_client_assoc_ctrl_req_tx_count() >= EM_MAX_CLIENT_ASSOC_CTRL_REQ_TX_THRESH) {
                em->set_client_assoc_ctrl_req_tx_count(0);
                em->set_state(em_state_ctrl_configured);
                printf("%s:%d: Maximum client assoc control req threshold crossed, transitioning to fini\n", __func__, __LINE__);
                return true;
            } else if (em->get_state() == em_state_ctrl_configured) {
                return true;
            }

            break;

		case em_cmd_type_set_policy:
            if (em->get_state() == em_state_ctrl_configured) {
                // Commit policies from the command DM to the live data model and DB
                dm_easy_mesh_t *cmd_dm = pcmd->get_data_model();
                dm_easy_mesh_t *live_dm = em->get_data_model();
                if (cmd_dm != NULL && live_dm != NULL) {
                    for (dm_policy_t *pol = cmd_dm->m_policy_map ? static_cast<dm_policy_t *>(hash_map_get_first(cmd_dm->m_policy_map)) : NULL;
                         pol != NULL;
                         pol = static_cast<dm_policy_t *>(hash_map_get_next(cmd_dm->m_policy_map, pol))) {
                        em_printfout("orch set_policy: committing policy type=%d to live_dm", pol->m_policy.id.type);
                        live_dm->set_policy(*pol);
                    }
                    // Trigger DB write
                    cmd_dm->set_db_cfg_param(db_cfg_type_policy_list_update, "");
                    m_mgr->update_tables(cmd_dm);
                }
                return true;
            }
			break;

        case em_cmd_type_mld_reconfig:
            if (em->get_state() == em_state_ctrl_ap_mld_configured) {
                em->set_state(em_state_ctrl_configured);
                return true;
            }

			break;
        case em_cmd_type_start_dpp:
            return true;

        case em_cmd_type_bsta_cap:
            if (em->get_state() == em_state_ctrl_configured) {
                return true;
            }
            break;

	case em_cmd_type_unassoc_sta_query:
            if (em->get_state() == em_state_ctrl_configured) {
                return true;
            }
            break;

        case em_cmd_type_beacon_query:
            if (em->get_state() == em_state_beacon_report_complete) {
                return true;
            }
            break;

        default:
            break;
    }

    return false;
}

bool em_orch_ctrl_t::is_em_ready_for_orch_exec(em_cmd_t *pcmd, em_t *em)
{
    switch (pcmd->m_type) {
        case em_cmd_type_set_ssid:
        case em_cmd_type_set_radio:
        case em_cmd_type_mld_reconfig:
        case em_cmd_type_start_dpp:
            return true;

        case em_cmd_type_em_config:
        case em_cmd_type_cfg_renew:
            if (em->get_state() == em_state_ctrl_unconfigured) {
				return true;
            } else if (em->get_state() == em_state_ctrl_wsc_m2_sent) {
                return true;
            } else if (em->get_state() == em_state_ctrl_ap_cap_report_received){
                return true;
            } else if (em->get_state() == em_state_ctrl_topo_synchronized) {
                return true;
            } else if (em->get_state() == em_state_ctrl_channel_queried) {
                return true;
            } else if (em->get_state() == em_state_ctrl_channel_selected) {
                return true;
            } else if (em->get_state() == em_state_ctrl_configured) {
                return true;
            } else if (em->get_state() == em_state_ctrl_misconfigured) {
                return true;
            }
            break;

        case em_cmd_type_sta_assoc:
            if (em->get_state() >= em_state_ctrl_topo_synchronized) {
                // Count only the Client Capability Queries of this command
                em->set_cap_query_tx_count(0);
                return true;
            }
            break;

	case em_cmd_type_set_channel:
	   if (em->get_state() == em_state_ctrl_configured) {
                return true;
            } else if (em->get_state() == em_state_ctrl_misconfigured) {
                return true;
            } else if( em->get_state() == em_state_ctrl_channel_selected) {
		return true;
	    }
	break;
        case em_cmd_type_sta_steer:
        case em_cmd_type_sta_disassoc:
        case em_cmd_type_sta_link_metrics:
        case em_cmd_type_scan_channel:
        case em_cmd_type_set_policy:
        case em_cmd_type_bsta_cap:
	case em_cmd_type_unassoc_sta_query:
        case em_cmd_type_client_assoc_ctrl_req:
            if (em->get_state() == em_state_ctrl_configured) {
                return true;
            }
            break;
        case em_cmd_type_beacon_query:
            if (em->get_state() >= em_state_ctrl_topo_synchronized) {
                return true;
            }
            break;
        default:
            break;
    }
    return false;
}

void em_orch_ctrl_t::pre_process_cancel(em_cmd_t *pcmd, em_t *em)
{
	em_event_t  ev;
    em_bus_event_t *bev;
    em_bus_event_type_cfg_renew_params_t    *raw;
	em_ctrl_t *ctrl = static_cast<em_ctrl_t *>(m_mgr);
	em_cmd_ctrl_t *cmd_ctrl = ctrl->get_ctrl_cmd();

	switch (pcmd->get_type()) {
		case em_cmd_type_em_config:
           	em->set_state(em_state_ctrl_misconfigured);
            em->set_topo_query_tx_count(0);
            em->set_channel_pref_query_tx_count(0);
            em->set_cap_query_tx_count(0);
			// send cfg renew so that controller can orchestrate renew
			ev.type = em_event_type_bus;
    		bev = &ev.u.bevt;
    		bev->type = em_bus_event_type_cfg_renew;
            raw = reinterpret_cast<em_bus_event_type_cfg_renew_params_t *>(bev->u.raw_buff);
    		memcpy(raw->radio, em->get_radio_interface_mac(), sizeof(mac_address_t));
            cmd_ctrl->send_cmd(em_service_type_ctrl, reinterpret_cast<unsigned char *>(&ev), sizeof(em_event_t));
			break;
		
		case em_cmd_type_cfg_renew:
           	em->set_state(em_state_ctrl_misconfigured);
            em->set_renew_tx_count(0);
			break;

        case em_cmd_type_set_channel:
            em_printfout("Cancel received for Set Channel command, transitioning to configured state radio: %s",
                util::mac_to_string(em->get_radio_interface_mac()).c_str());
            em->set_state(em_state_ctrl_configured);
            // Reset the count of active channel selection requests
            // Currently this counter is not used, reset for future use of this counter
            em->set_channel_sel_req_tx_count(0);
            break;

        case em_cmd_type_set_policy:
            em_printfout("Cancel received for Set Policy command, transitioning to configured state radio: %s",
                util::mac_to_string(em->get_radio_interface_mac()).c_str());
            em->set_state(em_state_ctrl_configured);
            break;

        case em_cmd_type_beacon_query:
            em_printfout("Cancel received for Beacon Metrics Query command, transitioning to configured state radio: %s",
                util::mac_to_string(em->get_radio_interface_mac()).c_str());
            em->set_state(em_state_ctrl_configured);
            break;

        default:
            break;
	}
}

bool em_orch_ctrl_t::pre_process_orch_op(em_cmd_t *pcmd)
{
    em_t *em;
    em_ctrl_t *ctrl = static_cast<em_ctrl_t *>(m_mgr);
    dm_easy_mesh_ctrl_t *dm_ctrl = reinterpret_cast<dm_easy_mesh_ctrl_t *>(ctrl->get_data_model(GLOBAL_NET_ID));
    dm_easy_mesh_t *dm = &pcmd->m_data_model;
    dm_easy_mesh_t *mgr_dm;
    mac_addr_str_t	mac_str;
    em_commit_target_t config;
	mac_address_t radio_mac, dev_mac;
	em_2xlong_string_t criteria;

    //printf("%s:%d: Orchestration operation: %s\n", __func__, __LINE__, em_cmd_t::get_orch_op_str(pcmd->get_orch_op()));
    switch (pcmd->get_orch_op()) {
        case dm_orch_type_db_reset:
            dm_ctrl->reset_config();
            break;	

        case dm_orch_type_em_reset:
            m_mgr->delete_nodes();
            break;

        case dm_orch_type_em_delete:
			em = dm->get_em();
            m_mgr->delete_node(em->get_radio_interface());
            break;
        
        case dm_orch_type_db_cfg:
            dm_ctrl->set_config(dm);
            dm_ctrl->set_initialized();
            break;

        case dm_orch_type_al_insert:
            mgr_dm = m_mgr->get_data_model(GLOBAL_NET_ID, pcmd->get_al_interface_mac());
            if (mgr_dm == NULL) {
                break;
            }
			dm_easy_mesh_t::macbytes_to_string(pcmd->get_al_interface_mac(), mac_str);	
			//printf("%s:%d: DM of net_id: %s, AL MAC: %s Manager dm: %p\n", __func__, __LINE__, GLOBAL_NET_ID, mac_str, mgr_dm);
            
            // for device insert, just create the al interface em and return, do not submit command
            em = m_mgr->create_node(pcmd->get_ctrl_al_interface(), em_freq_band_unknown, mgr_dm, true, em_profile_type_3, em_service_type_ctrl);
            if (em != NULL) {
                config.type = em_commit_target_em;
                // since this does not have to go through orchestration of M1 M2, commit the data model
                em->get_data_model()->commit_config(pcmd->m_data_model, config);
            }
            break;

        case dm_orch_type_tx_cfg_renew:
            break;

        case dm_orch_type_db_delete:
			dm->set_db_cfg_param(db_cfg_type_device_list_delete, "");
			dm->set_db_cfg_param(db_cfg_type_radio_list_delete, "");
			dm->set_db_cfg_param(db_cfg_type_bss_list_delete, "");
			dm->set_db_cfg_param(db_cfg_type_op_class_list_delete, "");
            m_mgr->update_tables(dm);
			break;

		case dm_orch_type_dm_delete:
			printf("%s:%d: Deleting data model\n", __func__, __LINE__);
			m_mgr->delete_data_model((dm->get_device())->m_device_info.id.net_id, (dm->get_device())->m_device_info.id.dev_mac);
			break;

		case dm_orch_type_dm_delete_all:
			printf("%s:%d: Deleting all data models\n", __func__, __LINE__);
			m_mgr->delete_all_data_models();
			break;

		case dm_orch_type_em_update:
        case dm_orch_type_em_test:
        case dm_orch_type_sta_cap:
        case dm_orch_type_sta_link_metrics:
        case dm_orch_type_mld_reconfig:
            break;  

        case dm_orch_type_net_ssid_update:
            m_mgr->load_net_ssid_table();
            break;  

		case dm_orch_type_bss_delete:
			if (pcmd->get_type() != em_cmd_type_em_config) {
				break;
			}
			if (pcmd->m_param.u.args.num_args != 2) {
				break;
			}	
			dm_easy_mesh_t::string_to_macbytes(pcmd->m_param.u.args.args[0], radio_mac);
			dm_easy_mesh_t::string_to_macbytes(pcmd->m_param.u.args.args[1], dev_mac);
			
			mgr_dm = m_mgr->get_data_model(GLOBAL_NET_ID, dev_mac);
            if (mgr_dm == NULL) {
                break;
            }		
			snprintf(criteria, sizeof(em_2xlong_string_t), "radio=%s", pcmd->m_param.u.args.args[0]);
			mgr_dm->set_db_cfg_param(db_cfg_type_bss_list_delete, criteria);
			break;

        case dm_orch_type_topo_update:
            if (pcmd->get_type() == em_cmd_type_em_config) {
                break;
            }
            m_mgr->update_network_topology();
            break;

        case dm_orch_type_policy_cfg:
        {
            // Update dev_dm flat array so the next SET comparison sees the updated
            // baseline and doesn't re-detect the same change as new.
            dm_easy_mesh_t *dev_dm = m_mgr->get_data_model(GLOBAL_NET_ID, dm->m_device.m_device_info.intf.mac);
            if (dev_dm != nullptr) {
                for (dm_policy_t *pol = dm->m_policy_map ? static_cast<dm_policy_t *>(hash_map_get_first(dm->m_policy_map)) : NULL;
                     pol != NULL;
                     pol = static_cast<dm_policy_t *>(hash_map_get_next(dm->m_policy_map, pol))) {
                    dev_dm->set_policy(*pol);
                }
            }
            break;
        }

        case dm_orch_type_topo_publish:
        case dm_orch_type_bsta_cap_query:
        case dm_orch_type_client_assoc:
        case dm_orch_type_beacon_query:
			break;

        default:
            break;
    }

    return pcmd->get_orch_submit();
}

unsigned int em_orch_ctrl_t::build_candidates(em_cmd_t *pcmd)
{
    em_t *em;
    dm_easy_mesh_t *dm;
    mac_address_t   rad_mac, dev_mac;
    unsigned int count = 0, i;
    em_disassoc_params_t *disassoc_param;
    dm_sta_t *sta;
    mac_address_t null_mac = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    if (pcmd->m_type == em_cmd_type_em_config) {
        em = static_cast<em_t *>(hash_map_get(m_mgr->m_em_map, pcmd->m_param.u.args.args[0]));
        if (em != NULL) {
            queue_push(pcmd->m_em_candidates, em);
            count++;
        }
        return count;
    }

    if (pcmd->m_type == em_cmd_type_set_policy) {
        dm = pcmd->get_data_model();
        std::vector<em_t *> em_radios;
        m_mgr->get_all_em_for_al_mac(dm->get_agent_al_interface_mac(), em_radios);
        if (!em_radios.empty()) {
            em_printfout("Set Policy: %s pushed to queue", util::mac_to_string(em_radios.front()->get_radio_interface_mac()).c_str());
            queue_push(pcmd->m_em_candidates, em_radios.front());
            count++;
        }
        return count;
    }

    pthread_mutex_lock(&m_mgr->m_mutex);
    em = static_cast<em_t *>(hash_map_get_first(m_mgr->m_em_map));
    while (em != NULL) {
        switch (pcmd->m_type) {
            case em_cmd_type_set_ssid:
                if (em->is_al_interface_em() == false) {
                    //mac_addr_str_t mac_str;
                    //dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                    //em_printfout("Set SSID: %s push to queue", mac_str);
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;

            case em_cmd_type_dev_test:
                if (em->is_dev_test_candidate()) {
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;

            case em_cmd_type_reset:
                if (em->is_tx_cfg_renew_candidate()) {
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;

            case em_cmd_type_cfg_renew:
                dm = pcmd->get_data_model();
                dm_easy_mesh_t::string_to_macbytes(pcmd->m_param.u.args.args[0], dm->m_radio[0].m_radio_info.intf.mac);
                // check if the radio is null mac
                if ((memcmp(null_mac, dm->m_radio[0].m_radio_info.intf.mac, sizeof(mac_address_t)) == 0) &&
                    (em->is_al_interface_em() == false)) {
                    //em_printfout("Push to queue since null mac");	
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                } else if ((memcmp(em->get_radio_interface_mac(), dm->m_radio[0].m_radio_info.intf.mac, sizeof(mac_address_t)) == 0) &&
                    (em->is_al_interface_em() == false)) {
                    //mac_addr_str_t mac_str;
                    //dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                    //em_printfout("Auto config renew %s push to queue since mac matches", mac_str);
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;

            case em_cmd_type_sta_assoc:
                dm = em->get_data_model();
                dm_easy_mesh_t::string_to_macbytes(pcmd->m_param.u.args.args[0], dev_mac);
                if ((em->is_al_interface_em() == false) &&
                    (memcmp(dm->get_agent_al_interface_mac(), dev_mac, sizeof(mac_address_t)) == 0) &&
                    (count == 0)) {
                    em_printfout("sta_assoc: using radio %s for dev %s orch_op: %s",
                        util::mac_to_string(em->get_radio_interface_mac()).c_str(),
                        pcmd->m_param.u.args.args[0],
                        em_cmd_t::get_orch_op_str(pcmd->get_orch_op()));
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;

            case em_cmd_type_sta_link_metrics:
                if ((em->is_al_interface_em() == false) && (em->get_state() == em_state_ctrl_configured)  && 
                    (em->has_at_least_one_associated_sta() == true)) {
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;
            case em_cmd_type_set_channel:
                if ((em->is_al_interface_em() == false) && (!pcmd->m_param.u.args.num_args)) {
                    dm = pcmd->get_data_model();
                    if (memcmp(em->get_radio_interface_mac(), dm->m_radio[0].m_radio_info.intf.mac, sizeof(mac_address_t)) == 0) {
                        queue_push(pcmd->m_em_candidates, em);
                        count++;
                    }
                } else if (em->is_al_interface_em() == false) {
                    for (i = 0; i < pcmd->m_param.u.args.num_args; i++) {
                        if (atoi(pcmd->m_param.u.args.args[i]) == em->get_band()) {
                            //mac_addr_str_t mac_str;
                            //dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                            //em_printfout("Set Channel: %s push to queue", mac_str);
                            queue_push(pcmd->m_em_candidates, em);
                            count++;
                            break;
                        }
                    }
                }
                break;

            case em_cmd_type_scan_channel:
                dm = pcmd->get_data_model();
                if (em->is_al_interface_em() == false) {
                    if (memcmp(em->get_radio_interface_mac(), dm->m_radio[0].m_radio_info.intf.mac, sizeof(mac_address_t)) == 0) {
                        //mac_addr_str_t mac_str;
                        //dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                        //em_printfout("Channel Scan: %s pushed to queue", mac_str);
                        queue_push(pcmd->m_em_candidates, em);
                        count++;
                    }
                }
                break;

            case em_cmd_type_sta_steer:
                if (em->find_sta(pcmd->m_param.u.steer_params.sta_mac, pcmd->m_param.u.steer_params.source) != NULL) {
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;

            case em_cmd_type_client_assoc_ctrl_req:
                if (em->is_al_interface_em() == false) {
                    em_cmd_client_assoc_params_t *assoc = &pcmd->m_param.u.client_assoc_params;

                    if (em->find_bss(assoc->bssid) == NULL) {
                        em_printfout("Skipping radio (BSSID not owned by this EM)\n");
                        break;
                    }
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;

            case em_cmd_type_sta_disassoc:
                dm = pcmd->get_data_model();
                for (i = 0; i < pcmd->m_param.u.disassoc_params.num; i++) {
                    disassoc_param = &pcmd->m_param.u.disassoc_params.params[i];
                    if ((sta = em->find_sta(disassoc_param->sta_mac, disassoc_param->bssid)) != NULL) {
                        queue_push(pcmd->m_em_candidates, em);
                        count++;
                    }
                }
                break;

            case em_cmd_type_set_policy:
                // handled before the loop
                break;

            case em_cmd_type_set_radio:
                dm = pcmd->get_data_model();
                for (i = 0; i < dm->get_num_radios(); i++) {
                    if (memcmp(em->get_radio_interface_mac(), dm->m_radio[i].m_radio_info.intf.mac, sizeof(mac_address_t)) == 0) {
                        //mac_addr_str_t mac_str;
                        //dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                        //em_printfout("Set Radio: %s pushed to queue", mac_str);
                        queue_push(pcmd->m_em_candidates, em);
                        count++;
                        break;
                    }
                }
                break;

            case em_cmd_type_mld_reconfig:
                if (em->is_al_interface_em()) {
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;
            case em_cmd_type_start_dpp:
                if (em->is_al_interface_em()) {
                    // TODO: Add additional checks for provisioning state or more if needed 
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;

            case em_cmd_type_bsta_cap:
                dm_easy_mesh_t::string_to_macbytes(pcmd->m_param.u.args.args[0], rad_mac);
                //search this radio em of for this agent al device to filter the em
                dm = em->get_data_model();
                if ((memcmp(em->get_radio_interface_mac(), rad_mac, sizeof(mac_address_t)) == 0)) {
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                    em_printfout("BSTA CAP count: %d; push to queue for em radio: %s", count, util::mac_to_string(em->get_radio_interface_mac()).c_str());
                    break;
                }
                break;
            case em_cmd_type_unassoc_sta_query:
                if (count == 0 && memcmp(em->get_data_model()->get_agent_al_interface_mac(),
                    pcmd->m_param.u.unassoc_sta_query_params.al_mac, sizeof(mac_address_t)) == 0) {
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;

            case em_cmd_type_beacon_query:
                // An MLD/multi-link STA can have a dm_sta_t record on more than one
                // radio; cap to the first match (mirroring em_cmd_type_unassoc_sta_query
                // above) so the query is only sent/completed once instead of on every
                // affiliated link's radio.
                if (count == 0 && em->find_sta(pcmd->m_param.u.beacon_metrics_params.sta_mac_addr) != NULL) {
                    queue_push(pcmd->m_em_candidates, em);
                    count++;
                }
                break;

            default:
                break;
        }
        em = static_cast<em_t *>(hash_map_get_next(m_mgr->m_em_map, em));
    }

    pthread_mutex_unlock(&m_mgr->m_mutex);

    return count;
}

em_orch_ctrl_t::em_orch_ctrl_t(em_mgr_t *mgr)
{
    m_mgr = mgr;
}
