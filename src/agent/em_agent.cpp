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

#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <assert.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <cjson/cJSON.h>
#include "em_agent.h"
#include "em_ext_hooks.h"
#include "em_eth.h"
#include "em_msg.h"
#include "ieee80211.h"
#include "em_cmd_agent.h"
#include "em_orch_agent.h"
#include "em_cmd_backhaul_steer.h"
#include "ec_util.h"
#include "util.h"

#include <string>
#include <vector>
#include <fstream>
#include <cctype>
#ifdef AL_SAP
#include "al_service_access_point.h"
#endif

#define RETRY_SLEEP_INTERVAL_IN_MS 1000
#define EM_CFG_FILE_WAIT_RETRIES 60
#define EM_CFG_DIR "/nvram"

#define EMEX_AIRTIES_CLIENT_ID      "Device.Services.X_AIRTIES_Edge.AuthConfig.ClientID"
#define EMEX_AIRTIES_CLIENT_SECRET  "Device.Services.X_AIRTIES_Edge.AuthConfig.ClientPassword"
#define EMEX_FILE_BOOT_ID           "/proc/sys/kernel/random/boot_id"

em_agent_t g_agent;
#ifdef AL_SAP
AlServiceAccessPoint* g_sap;
MacAddress g_al_mac_sap;
#endif

void em_agent_t::handle_sta_list(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if ((num = static_cast<unsigned int>(m_data_model.analyze_sta_list(evt, pcmd))) == 0) {
        printf("analyze_sta_list failed\n");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        printf("analyze_sta_list submit complete\n");
    }
}

void em_agent_t::handle_sta_link_metrics(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        printf("analyze_sta_link_metrics in progress\n");
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_sta_link_metrics(evt, pcmd))) == 0) {
        printf("analyze_sta_link_metrics failed\n");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        printf("analyze_sta_link_metrics submit complete\n");
    }
}

void em_agent_t::handle_ap_cap_query(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        m_agent_cmd->send_result(em_cmd_out_status_prev_cmd_in_progress);
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_ap_cap_query(evt, pcmd))) == 0) {
        m_agent_cmd->send_result(em_cmd_out_status_no_change);
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        m_agent_cmd->send_result(em_cmd_out_status_success);
    } else {
        m_agent_cmd->send_result(em_cmd_out_status_not_ready);
    }

}

void em_agent_t::handle_radio_config(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        m_agent_cmd->send_result(em_cmd_out_status_prev_cmd_in_progress);
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_radio_config(evt, pcmd))) == 0) {
        m_agent_cmd->send_result(em_cmd_out_status_no_change);
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        m_agent_cmd->send_result(em_cmd_out_status_success);
    } else {
        m_agent_cmd->send_result(em_cmd_out_status_not_ready);
    }

}

void em_agent_t::handle_vap_config(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        m_agent_cmd->send_result(em_cmd_out_status_prev_cmd_in_progress);
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_vap_config(evt, pcmd))) == 0) {
        m_agent_cmd->send_result(em_cmd_out_status_no_change);
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        m_agent_cmd->send_result(em_cmd_out_status_success);
    } else {
        m_agent_cmd->send_result(em_cmd_out_status_not_ready);
    }

}

void em_agent_t::handle_dev_init(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if (m_orch->is_cmd_type_in_progress(evt)) {
        m_agent_cmd->send_result(em_cmd_out_status_prev_cmd_in_progress);
        return;
    }
    if ((num = static_cast<unsigned int>(m_data_model.analyze_dev_init(evt, pcmd))) == 0) {
        m_agent_cmd->send_result(em_cmd_out_status_no_change);
        return;
    }
    if (m_orch->submit_commands(pcmd, num) == 0) {
        m_agent_cmd->send_result(em_cmd_out_status_not_ready);
        return;
    }

    wifi_bus_desc_t *desc;

    if((desc = get_bus_descriptor()) == NULL) {
       printf("descriptor is null");
       return;
    }

    // Iterate through all of the BSSs and subscribe to receive management action frames
    for (unsigned int bss_idx = 0; bss_idx < m_data_model.m_num_bss; bss_idx++) {
        auto bss_info = m_data_model.get_bss_info(bss_idx);
        unsigned int vap_index = bss_info->vap_index; // The actual OneWifi VAP index

// TODO: TEMP CODE: 
//  Since HE-BUS can only subscribe to one index path at a time, we will only be subscribing to the backhaul BSSs
//  Once HE-BUS supports multiple index paths or is no-longer used, this can be removed...
        if (bss_info->id.haul_type != em_haul_type_backhaul && bss_info->id.haul_type != em_haul_type_fronthaul) {
            continue; // Only subscribe for backhaul BSSs
        }
        // TODO: Will need to come back to once Mediatek supports sending off-channel action frames in STA mode
        if (bss_info->vap_mode != em_vap_mode_ap) {
            continue; // Only subscribe for AP mode
        }
// END: TEMP CODE


        //TODO: BTM Response Frame is forwarded to EM Agent. Implement code to process the BTM Response Frame in Onewifi,
        //send the response only back to the EM Agent.
        std::string path = "Device.WiFi.AccessPoint." + std::to_string(vap_index + 1) + ".RawFrame.Mgmt.Action.Rx";
        if (desc->bus_event_subs_fn(&m_bus_hdl, path.c_str(), reinterpret_cast<void *>(&em_agent_t::mgmt_action_frame_cb), NULL, 0) != 0) {
            em_printfout("Subscription failed for path %s", path.c_str());
            continue;
        }
        em_printfout("Subscribed to receive management action frames for VAP %d", vap_index);
    }

    if (do_start_dpp_onboarding) {
        try_start_dpp_onboarding();
        // TODO: check if dpp onboarding is successful and manage result
    }
    
    m_agent_cmd->send_result(em_cmd_out_status_success);
}

void em_agent_t::handle_channel_pref_query(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        m_agent_cmd->send_result(em_cmd_out_status_prev_cmd_in_progress);
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_channel_pref_query(evt, pcmd))) == 0) {
        printf("%s:%d query send fail \n", __func__, __LINE__);
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        printf("%s:%d send success \n", __func__, __LINE__);
    }
}

void em_agent_t::handle_channel_sel_req(em_bus_event_t *evt)
{
    unsigned int num;
    wifi_bus_desc_t *desc;

    if((desc = get_bus_descriptor()) == NULL) {
       printf("descriptor is null");
    }

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        m_agent_cmd->send_result(em_cmd_out_status_prev_cmd_in_progress);
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_channel_sel_req(evt, desc, &m_bus_hdl))) == 0) {
            printf("handle_channel_sel_req complete");
    }
}

void em_agent_t::handle_csa_beacon_frame(em_bus_event_t *evt)
{
    unsigned int num;
    wifi_bus_desc_t *desc;

    if((desc = get_bus_descriptor()) == NULL) {
       printf("descriptor is null");
    }

    if ((num = static_cast<unsigned int>(m_data_model.analyze_csa_beacon_frame(evt, desc, &m_bus_hdl))) == 1) {
        printf("analyze_csa_beacon_frame completed\n");
    }
}

void em_agent_t::handle_ap_mld_update(em_bus_event_t *evt)
{
    em_bus_event_type_ap_mld_update_params_t update;
    dm_easy_mesh_t *dm;
    unsigned int i;

    if (evt->data_len != sizeof(update)) {
        em_printfout("Invalid AP MLD update length: %u", evt->data_len);
        return;
    }
    memcpy(&update, evt->u.raw_buff, sizeof(update));
    if (update.num_ap_mld > em_haul_type_max) {
        em_printfout("Invalid AP MLD update count: %u", update.num_ap_mld);
        return;
    }
    dm = &m_data_model;
    for (i = 0; i < update.num_ap_mld; i++) {
        dm->apply_ap_mld_update(&update.info[i]);
    }
}

void em_agent_t::handle_bsta_mld_update(em_bus_event_t *evt)
{
    em_bus_event_type_bsta_mld_update_params_t update;

    if (evt->data_len != sizeof(update)) {
        em_printfout("Invalid BSTA MLD update length: %u", evt->data_len);
        return;
    }
    memcpy(&update, evt->u.raw_buff, sizeof(update));
    if (update.clear) {
        m_data_model.clear_bsta_mld_info();
    } else {
        m_data_model.update_bsta_mld_info(&update.info);
    }
}

void em_agent_t::handle_m2ctrl_configuration(em_bus_event_t *evt)
{
    unsigned int num;
    wifi_bus_desc_t *desc;

    if((desc = get_bus_descriptor()) == NULL) {
       printf("descriptor is null");
    }

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        m_agent_cmd->send_result(em_cmd_out_status_prev_cmd_in_progress);
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_m2ctrl_configuration(evt, desc, &m_bus_hdl))) == 0) {
	    printf("analyze_onewifi_private_subdoc complete");
    }
}

void em_agent_t::handle_onewifi_private_cb(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;
    wifi_bus_desc_t *desc;

    if ((desc = get_bus_descriptor()) == NULL) {
        em_printfout("descriptor is null");
    }

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        m_agent_cmd->send_result(em_cmd_out_status_prev_cmd_in_progress);
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_onewifi_vap_cb(evt, pcmd))) == 0) {
        em_printfout("analyze_onewifi_vap_cb completed\n");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        em_printfout("submitted command for orchestration");
    }
}

void em_agent_t::handle_onewifi_mesh_sta_cb(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;
    wifi_bus_desc_t *desc;

    if ((desc = get_bus_descriptor()) == NULL) {
        em_printfout("descriptor is null");
    }

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        m_agent_cmd->send_result(em_cmd_out_status_prev_cmd_in_progress);
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_onewifi_vap_cb(evt, pcmd))) == 0) {
        em_printfout("analyze_onewifi_vap_cb completed");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        em_printfout("submitted command for orchestration");
    }
}

void em_agent_t::handle_onewifi_radio_cb(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;
    wifi_bus_desc_t *desc;

    if ((desc = get_bus_descriptor()) == NULL) {
        em_printfout("descriptor is null");
    }

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        m_agent_cmd->send_result(em_cmd_out_status_prev_cmd_in_progress);
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_onewifi_radio_cb(evt, pcmd))) == 0) {
        em_printfout("analyze_onewifi_radio_cb completed");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        em_printfout("submitted command for orchestration");
    }
}

void em_agent_t::handle_vendor_public_action_frame(struct ieee80211_mgmt *frame)
{

}

void em_agent_t::handle_public_action_frame(struct ieee80211_mgmt *frame)
{

    switch (frame->u.action.u.vs_public_action.action) {
        case WLAN_PA_VENDOR_SPECIFIC:
            handle_vendor_public_action_frame(frame);
            break;

        default:
            break;

    }

}

void em_agent_t::handle_action_frame(struct ieee80211_mgmt *frame)
{
    switch (frame->u.action.category) {
        case WLAN_ACTION_PUBLIC:
            handle_public_action_frame(frame);
            break;

        default:
            break;

    }
}

void em_agent_t::handle_frame_event(em_frame_event_t *evt)
{
    struct ieee80211_frame *frame;

    frame = reinterpret_cast<struct ieee80211_frame *>(evt->frame);
    assert(IEEE80211_IS_MGMT(frame));

    printf("%s:%d: Received management 'frame event' type %d\n", __func__, __LINE__, frame->i_fc[0] & 0x0f);
    
    // handle action frames only 
    if ((frame->i_fc[0] & 0x0f) == IEEE80211_FC0_SUBTYPE_ACTION) {
        handle_action_frame(reinterpret_cast<struct ieee80211_mgmt *>(frame));
    }
}

void em_agent_t::handle_autoconfig_renew(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
	printf("handle_autoconfig_renew in progress\n");
    }  else if ((num = static_cast<unsigned int>(m_data_model.analyze_autoconfig_renew(evt, pcmd))) == 0) {
        printf("handle_autoconfig_renew cmd creation failed\n");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
    }

}

void em_agent_t::handle_btm_request_action_frame(em_bus_event_t *evt)
{
    em_t *al_node = get_al_node();
    int num;
    unsigned int state = em_state_agent_unconfigured;
    wifi_bus_desc_t *desc;

    if((desc = get_bus_descriptor()) == NULL) {
       printf("descriptor is null");
    }

    m_data_model.dialog_token++;
    for(int i = 0; i < EM_MAX_BTM_REQ_COUNT; i++) {
        if(al_node != NULL) {
            state = al_node->get_state();
        }

        if(state == em_state_agent_steer_btm_rpt_pending) {
            printf("BTM Response received for Req:%d\n", i);
            return;
        }

        if ((num = m_data_model.analyze_btm_request_action_frame(evt, desc, &m_bus_hdl)) == -1) {
	        printf("analyze_btm_request_action_frame failed\n");
        }
    }
}

void em_agent_t::handle_recv_assoc_status(em_bus_event_t *event)
{
    if (event == nullptr) {
        em_printfout("NULL event!");
        return;
    }
    rdk_sta_data_t *sta_data = reinterpret_cast<rdk_sta_data_t *>(event->u.raw_buff);

    // Deliver the result to any EM node that has a BH Steering operation in flight.
    // This cancels the 10-second timeout and sends the actual BH Steering Response.
    em_t *em = static_cast<em_t *>(hash_map_get_first(m_em_map));
    while (em != nullptr) {
        if (em->handle_bh_steer_result(sta_data->bss_info.bssid,
                                        static_cast<int>(sta_data->stats.connect_status))) {
            // The steer is answered, its timeout is not needed any more.
            m_orch->cancel_command(em_cmd_type_backhaul_steer);
            break;  // Found the pending node, stop iterating
        }
        em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
    }

    // Only the `ec_manager_t` (which belongs only to the AL node) needs to get live association status at this time
    em_t *al_node = get_al_node();
    if (al_node == nullptr) {
        em_printfout("AL node is nullptr!");
        return;
    }

    if (!al_node->m_ec_manager->handle_assoc_status(*sta_data)) {
        em_printfout("EC managed failed to handle association status event!");
        return;
    }
}

void em_agent_t::handle_recv_failed_conn(em_bus_event_t *event)
{
    em_bss_info_t *target_bss = nullptr;
    mac_address_t bssid = {0};
    mac_address_t sta_mac = {0};
    unsigned short status_code = 0;
    unsigned short reason_code = 0;
    bool reason_code_present = false;
    em_t *em = nullptr;
    em_event_t *qevt = nullptr;
    em_connection_status_evt_data_t *evt_copy = nullptr;
    std::string ruid_str;

    if (event == nullptr) {
        em_printfout("NULL event!");
        return;
    }

    if (event->u.raw_buff == nullptr || event->data_len == 0) {
        em_printfout("NULL failed connection payload!");
        return;
    }

    // event->u.raw_buff is a fixed-length copy of the bus payload and is not
    // guaranteed to be NUL-terminated; copy it into a NUL-terminated buffer
    // before treating it as a C string.
    std::vector<char> payload(event->data_len + 1, '\0');
    memcpy(payload.data(), event->u.raw_buff, event->data_len);

    cJSON *obj = cJSON_Parse(payload.data());
    if (obj == nullptr) {
        em_printfout("Failed connection JSON parse failed, raw: %s", payload.data());
        return;
    }

    cJSON *bssid_item = cJSON_GetObjectItem(obj, "bssid");
    cJSON *sta_item = cJSON_GetObjectItem(obj, "sta_mac");
    cJSON *status_item = cJSON_GetObjectItem(obj, "status");
    cJSON *reason_item = cJSON_GetObjectItem(obj, "reason");

    if (!cJSON_IsString(bssid_item) || !cJSON_IsString(sta_item) || !cJSON_IsNumber(status_item)) {
        em_printfout("Failed connection JSON missing/invalid mandatory fields (bssid/sta_mac/status), raw: %s", payload.data());
        cJSON_Delete(obj);
        return;
    }

    dm_easy_mesh_t::string_to_macbytes(bssid_item->valuestring, bssid);
    dm_easy_mesh_t::string_to_macbytes(sta_item->valuestring, sta_mac);
    status_code = static_cast<unsigned short>(status_item->valueint);

    if (reason_item && cJSON_IsNumber(reason_item)) {
        reason_code = static_cast<unsigned short>(reason_item->valueint);
        reason_code_present = true;
    }

    cJSON_Delete(obj);

    target_bss = m_data_model.get_bss_info_with_mac(bssid);
    if (target_bss == nullptr) {
        em_printfout("No BSS for bssid=%s, drop", util::mac_to_string(bssid).c_str());
        return;
    }

    ruid_str = util::mac_to_string(target_bss->ruid.mac);
    em = static_cast<em_t *>(hash_map_get(g_agent.m_em_map, ruid_str.c_str()));
    if (em == nullptr) {
        em_printfout("No radio EM for bssid=%s, drop", util::mac_to_string(bssid).c_str());
        return;
    }

    qevt = static_cast<em_event_t *>(calloc(1, sizeof(em_event_t)));
    if (qevt == nullptr) {
        em_printfout("Failed to alloc failed connection event");
        return;
    }

    evt_copy = static_cast<em_connection_status_evt_data_t *>(calloc(1, sizeof(em_connection_status_evt_data_t)));
    if (evt_copy == nullptr) {
        em_printfout("Failed to alloc failed connection payload");
        free(qevt);
        return;
    }

    memcpy(evt_copy->bssid, bssid, sizeof(mac_address_t));
    memcpy(evt_copy->sta_mac, sta_mac, sizeof(mac_address_t));
    evt_copy->status_code = status_code;
    evt_copy->reason_code = reason_code;
    evt_copy->reason_code_present = reason_code_present;

    qevt->type = em_event_type_cmd;
    qevt->u.cevt.type = em_cmd_event_type_failed_connection;
    qevt->u.cevt.cmd_ptr = evt_copy;

    em_printfout("Queue failed connection: sta=%s bssid=%s status=%u reason=%u",
                 util::mac_to_string(evt_copy->sta_mac).c_str(),
                 util::mac_to_string(evt_copy->bssid).c_str(),
                 evt_copy->status_code,
                 evt_copy->reason_code);

    em->push_to_queue(qevt);
}

void em_agent_t::handle_recv_client_disassoc_stats(em_bus_event_t *event)
{
    em_bss_info_t *target_bss = nullptr;
    em_t *em = nullptr;
    em_event_t *qevt = nullptr;
    em_client_disassoc_stats_evt_data_t *evt_copy = nullptr;
    std::string ruid_str;

    if (event == nullptr) {
        em_printfout("NULL event!");
        return;
    }
    if (event->u.raw_buff == nullptr || event->data_len == 0) {
        em_printfout("NULL client disassoc stats payload!");
        return;
    }

    // Fixed-length copy of the bus payload, not guaranteed to be NUL-terminated.
    std::vector<char> payload(event->data_len + 1, '\0');
    memcpy(payload.data(), event->u.raw_buff, event->data_len);

    cJSON *obj = cJSON_Parse(payload.data());
    if (obj == nullptr) {
        em_printfout("Client disassoc stats JSON parse failed, raw: %s", payload.data());
        return;
    }

    cJSON *bssid_item = cJSON_GetObjectItem(obj, "BSSID");
    cJSON *sta_item = cJSON_GetObjectItem(obj, "STA MacAddress");
    cJSON *reason_item = cJSON_GetObjectItem(obj, "Reason Code");
    cJSON *stats_item = cJSON_GetObjectItem(obj, "Traffic Stats");

    if (!cJSON_IsString(bssid_item) || !cJSON_IsString(sta_item) || !cJSON_IsNumber(reason_item) ||
        !cJSON_IsObject(stats_item)) {
        em_printfout("Client disassoc stats JSON missing/invalid fields (BSSID/STA MacAddress/Reason Code/Traffic Stats), raw: %s",
            payload.data());
        cJSON_Delete(obj);
        return;
    }

    evt_copy = static_cast<em_client_disassoc_stats_evt_data_t *>(calloc(1, sizeof(em_client_disassoc_stats_evt_data_t)));
    if (evt_copy == nullptr) {
        em_printfout("Failed to alloc client disassoc stats payload");
        cJSON_Delete(obj);
        return;
    }

    dm_easy_mesh_t::string_to_macbytes(bssid_item->valuestring, evt_copy->bssid);
    dm_easy_mesh_t::string_to_macbytes(sta_item->valuestring, evt_copy->sta_mac);
    evt_copy->reason_code = static_cast<unsigned short>(reason_item->valueint);

    const struct {
        const char *name;
        unsigned int *dst;
    } counters[] = {
        { "BytesSent", &evt_copy->bytes_sent },
        { "BytesReceived", &evt_copy->bytes_recv },
        { "PacketsSent", &evt_copy->packets_sent },
        { "PacketsReceived", &evt_copy->packets_recv },
        { "TxPacketsErrors", &evt_copy->tx_packets_errors },
        { "RxPacketsErrors", &evt_copy->rx_packets_errors },
        { "RetransmissionCount", &evt_copy->retrans_count },
    };
    for (const auto &c : counters) {
        cJSON *item = cJSON_GetObjectItem(stats_item, c.name);
        if (!cJSON_IsNumber(item)) {
            em_printfout("Client disassoc stats JSON missing/invalid Traffic Stats.%s, raw: %s", c.name, payload.data());
            cJSON_Delete(obj);
            free(evt_copy);
            return;
        }
        // The TLV counters are 32-bit; OneWifi reports 64-bit values.
        *c.dst = static_cast<unsigned int>(static_cast<unsigned long long>(item->valuedouble));
    }
    cJSON_Delete(obj);

    target_bss = m_data_model.get_bss_info_with_mac(evt_copy->bssid);
    if (target_bss == nullptr) {
        em_printfout("No BSS for bssid=%s, drop", util::mac_to_string(evt_copy->bssid).c_str());
        free(evt_copy);
        return;
    }
    ruid_str = util::mac_to_string(target_bss->ruid.mac);
    em = static_cast<em_t *>(hash_map_get(g_agent.m_em_map, ruid_str.c_str()));
    if (em == nullptr) {
        em_printfout("No radio EM for bssid=%s, drop", util::mac_to_string(evt_copy->bssid).c_str());
        free(evt_copy);
        return;
    }

    qevt = static_cast<em_event_t *>(calloc(1, sizeof(em_event_t)));
    if (qevt == nullptr) {
        em_printfout("Failed to alloc client disassoc stats event");
        free(evt_copy);
        return;
    }
    qevt->type = em_event_type_cmd;
    qevt->u.cevt.type = em_cmd_event_type_client_disassoc_stats;
    qevt->u.cevt.cmd_ptr = evt_copy;

    em_printfout("Queue client disassoc stats: sta=%s bssid=%s reason=%u",
                 util::mac_to_string(evt_copy->sta_mac).c_str(),
                 util::mac_to_string(evt_copy->bssid).c_str(),
                 evt_copy->reason_code);
    em->push_to_queue(qevt);
}

void em_agent_t::handle_bss_info(em_bus_event_t *event)
{
    if (event == nullptr) {
        em_printfout("NULL event!");
        return;
    }

    const size_t expected_size = sizeof(wifi_bss_info_t);
    unsigned int len = event->data_len;

    if (len % expected_size != 0) {
        em_printfout("Expected event size divisible by %zu, got %u, not handling", expected_size, event->data_len);
        return;
    }

    wifi_bss_info_t *bss_info_buff = reinterpret_cast<wifi_bss_info_t *>(event->u.raw_buff);

    em_t *al_node = get_al_node();
    if (al_node == nullptr) {
        em_printfout("AL node is nullptr!");
        return;
    }

    if (len == 0 || bss_info_buff == NULL) {
        // Publish that no scan results contained a CCE IE
        if (!al_node->m_ec_manager->handle_bss_info_event({})) {
            em_printfout("EC manager failed to handle empty scan result!");
        }
        return;
    }

    unsigned int bss_count = static_cast<unsigned int>(len / expected_size);
    std::vector<wifi_bss_info_t> heard_bsses(bss_info_buff, bss_info_buff + bss_count);

    if (!al_node->m_ec_manager->handle_bss_info_event(heard_bsses)) {
        em_printfout("EC manager failed to handle a BSS info event!");
    }
}

void em_agent_t::handle_recv_gas_frame(em_bus_event_t *evt)
{
    if (!evt) {
        printf("%s:%d: NULL bus event!\n", __func__, __LINE__);
        return;
    }
    const size_t full_frame_length = evt->data_len;
    const size_t mgmt_hdr_len = offsetof(struct ieee80211_mgmt, u);
    ieee80211_mgmt *mgmt_frame = reinterpret_cast<ieee80211_mgmt *>(evt->u.raw_buff);

    std::string dest_mac_str = util::mac_to_string(mgmt_frame->da);
    // Validate that it is a broadcast frame or we have a node that should have received it
    em_t* dest_radio_node = nullptr;

    bool is_bcast = (memcmp(mgmt_frame->da, BROADCAST_MAC_ADDR, ETH_ALEN) == 0);
    if (is_bcast) {
        printf("Received GAS action frame with broadcast destination MAC address\n");
    } else {
        // Dest MAC is not necsessarily the same as the radio node's MAC address, so we need to look it up
        em_bss_info_t* dest_bss = m_data_model.get_bss_info_with_mac(mgmt_frame->da);
        if (dest_bss == NULL) {
            em_printfout("No BSS found for dest mac %s\n", dest_mac_str.c_str());
            return;
        }

        std::string ruid_str = util::mac_to_string(dest_bss->ruid.mac);
        dest_radio_node = static_cast<em_t*>(hash_map_get(g_agent.m_em_map, ruid_str.c_str()));
        if (dest_radio_node == NULL) {
            em_printfout("No radio node found for dest mac %s\n", dest_mac_str.c_str());
            return;
        }
    }

    em_t* al_node = get_al_node();

    auto gas_frame_base = reinterpret_cast<ec_gas_frame_base_t *>(evt->u.raw_buff + mgmt_hdr_len);

    bool is_wfa_ec_gas = false;

    switch (gas_frame_base->action) {
    case dpp_gas_action_type_t::dpp_gas_initial_req: {
        printf("%s:%d: Received GAS Initial Request\n", __func__, __LINE__);
        ec_gas_initial_request_frame_t *gas_initial_req_frame =
            reinterpret_cast<ec_gas_initial_request_frame_t *>(gas_frame_base);
        uint8_t *ap_proto_id = gas_initial_req_frame->ape_id;
        if (ap_proto_id[0] == 0xDD) {
            // Vendor specific GAS frame
            if (memcmp(ap_proto_id, DPP_GAS_CONFIG_REQ_PROTO_ID,
                       sizeof(DPP_GAS_CONFIG_REQ_PROTO_ID)) == 0) {
                // DPP GAS frame
                is_wfa_ec_gas = true;
            }
        }
        break;
    }
    case dpp_gas_action_type_t::dpp_gas_initial_resp: {
        printf("%s:%d: Received GAS Initial Response\n", __func__, __LINE__);
        ec_gas_initial_response_frame_t *gas_initial_resp_frame =
            reinterpret_cast<ec_gas_initial_response_frame_t *>(gas_frame_base);
        uint8_t *ap_proto_id = gas_initial_resp_frame->ape_id;
        if (ap_proto_id[0] == 0xDD) {
            // Vendor specific GAS frame
            if (memcmp(ap_proto_id, DPP_GAS_CONFIG_REQ_PROTO_ID,
                       sizeof(DPP_GAS_CONFIG_REQ_PROTO_ID)) == 0) {
                // DPP GAS frame
                is_wfa_ec_gas = true;
            }
        }
        break;
    }
    case dpp_gas_action_type_t::dpp_gas_comeback_req: {
        printf("%s:%d: Received GAS Comeback Request\n", __func__, __LINE__);
        is_wfa_ec_gas = true;
        break;
    }
    case dpp_gas_action_type_t::dpp_gas_comeback_resp: {
        printf("%s:%d: Received GAS Comeback Response\n", __func__, __LINE__);
        ec_gas_comeback_response_frame_t *cb_resp_frame = reinterpret_cast<ec_gas_comeback_response_frame_t*>(gas_frame_base);
        if (cb_resp_frame->ape_id[0] == 0xDD && memcmp(cb_resp_frame->ape_id, DPP_GAS_CONFIG_REQ_PROTO_ID, sizeof(DPP_GAS_CONFIG_REQ_PROTO_ID)) == 0) {
            is_wfa_ec_gas = true;
        }
        break;
    }
    default:
        printf("%s:%d: Received unknown GAS action type '0x%x'\n", __func__, __LINE__,
               gas_frame_base->action);
        return;
    }

    if (is_wfa_ec_gas) {
        printf("%s:%d: Received WFA EC GAS frame\n", __func__, __LINE__);
                                
        if (al_node != NULL) {
            if (!al_node->get_ec_mgr().handle_recv_gas_pub_action_frame(
                gas_frame_base, full_frame_length - mgmt_hdr_len, mgmt_frame->sa)) {
                printf("%s:%d: EC manager failed to handle GAS frame!\n", __func__, __LINE__);
            }
            return;
        }
        printf("%s:%d: Did not find an AL node for handling WFA EC GAS frame!\n", __func__, __LINE__);
    }
}

void em_agent_t::handle_disassoc_client(em_bus_event_t *evt)
{
    em_cmd_disassoc_params_t *disassoc_stas = reinterpret_cast<em_cmd_disassoc_params_t *>(evt->u.raw_buff);
    wifi_bus_desc_t *desc;
    raw_data_t raw;
    mac_addr_str_t sta_mac_str, bssid_str;

    if (disassoc_stas == NULL) {
        em_printfout("handle_disassoc_client: NULL disassoc_stas");
        return;
    }

    if ((desc = get_bus_descriptor()) == NULL) {
        em_printfout("handle_disassoc_client: bus descriptor is null");
        return;
    }

    for(unsigned int i = 0; i < disassoc_stas->num; i++) {
        dm_easy_mesh_t::macbytes_to_string(disassoc_stas->params[i].sta_mac, sta_mac_str);
        dm_easy_mesh_t::macbytes_to_string(disassoc_stas->params[i].bssid, bssid_str);

        if (!m_data_model.is_sta_associated(disassoc_stas->params[i].bssid, disassoc_stas->params[i].sta_mac)) {
            em_printfout("STA=%s is disassociated from BSSID=%s", sta_mac_str, bssid_str);
            continue;
        }

        memset(&raw, 0, sizeof(raw_data_t));
        raw.data_type = bus_data_type_bytes;
        raw.raw_data.bytes = reinterpret_cast<void *>(&disassoc_stas->params[i]);
        raw.raw_data_len = sizeof(em_disassoc_params_t);

        if (desc->bus_set_fn(&m_bus_hdl, WIFI_EM_DISASSOC_CLIENT, &raw) != 0) {
            em_printfout("Failed to send disassoc client to OneWifi via bus");
            return;
        }
        em_printfout("Sent disassoc client STA=%s BSSID=%s to OneWifi with reason=%u silent=%d", sta_mac_str, bssid_str,
            disassoc_stas->params[i].reason,disassoc_stas->params[i].silent);
    }
}

void em_agent_t::handle_recv_wfa_action_frame(em_bus_event_t *evt)
{
    uint8_t* mgmt_frame_buff = reinterpret_cast<uint8_t*>(evt->u.raw_buff);
    size_t frame_len = evt->data_len;
    unsigned int recv_freq = 0;

    // The frequency (and other wifi data) is prepended to the action frame data
    auto* frame_info = reinterpret_cast<wifi_frame_t*>(evt->u.raw_buff);
    em_printfout("Received WFA action frame at frequency %d MHz", frame_info->recv_freq);

    mgmt_frame_buff += sizeof(wifi_frame_t);
    frame_len       -= sizeof(wifi_frame_t);
    recv_freq        = frame_info->recv_freq;

    const size_t mgmt_hdr_len = offsetof(struct ieee80211_mgmt, u);
    const size_t fixed_full_header_len = 
        mgmt_hdr_len +
        // Action category + VS Public Action fixed fields
        sizeof(uint8_t) +  // category field
        sizeof(uint8_t) +  // action field
        sizeof(uint8_t[3]);  // oui field

    if (frame_len <= fixed_full_header_len){
        em_printfout("Error: Received WFA Action frame is too short! Must have at least the OUI type in the data field");
        return;
    }
    auto mgmt_frame = reinterpret_cast<struct ieee80211_mgmt *>(mgmt_frame_buff);
    auto vs_action_data = mgmt_frame->u.action.u.vs_public_action.variable;
    auto vs_data_len = frame_len - fixed_full_header_len;

    em_printfout("Received WFA action frame: Full Length: %zu, VS Action Data Length: %zu", frame_len, vs_data_len);

    std::string dest_mac_str = util::mac_to_string(mgmt_frame->da);
    em_printfout("Dest Mac Str: %s", dest_mac_str.c_str());

    // Validate either this is a broadcast frame or we have a node that should have received it
    // even though (for DPP_OUI) we are processing it all in the AL node
    em_t* dest_radio_node = nullptr;

    bool is_bcast = (memcmp(mgmt_frame->da, BROADCAST_MAC_ADDR, ETH_ALEN) == 0);
    if (is_bcast) {
        em_printfout("Received WFA action frame with broadcast destination MAC address");
    } else {
        // Dest MAC is not necsessarily the same as the radio node's MAC address, so we need to look it up
        em_bss_info_t* dest_bss = m_data_model.get_bss_info_with_mac(mgmt_frame->da);
        if (dest_bss == NULL) {
            em_printfout("No BSS found for dest mac %s", dest_mac_str.c_str());
            return;
        }

        std::string ruid_str = util::mac_to_string(dest_bss->ruid.mac);
        dest_radio_node = static_cast<em_t*>(hash_map_get(g_agent.m_em_map, ruid_str.c_str()));
        if (dest_radio_node == NULL) {
            em_printfout("No radio node found for dest mac %s", dest_mac_str.c_str());
            return;
        }
    }

    // First byte is the OUI type
    uint8_t oui_type = *vs_action_data;

    size_t full_action_frame_len = frame_len - mgmt_hdr_len;
    auto ec_frame = reinterpret_cast<ec_frame_t*>(mgmt_frame_buff + mgmt_hdr_len);

    switch (oui_type) {
    case DPP_OUI_TYPE: {
        em_printfout("Received DPP action frame");
        em_t* al_node = get_al_node();

        if (al_node != NULL) {
            if (!al_node->get_ec_mgr().handle_recv_ec_action_frame(ec_frame, full_action_frame_len, mgmt_frame->sa, recv_freq)) {
                em_printfout("EC manager failed to handle action frame!");
            }
            return;
        }
        em_printfout("Did not find an AL node for handling DPP action frame!");
    }
    default:
        break;
    }
}

void em_agent_t::handle_btm_query_action_frame(em_bus_event_t *evt)
{
    if (m_data_model.analyze_btm_query_action_frame(evt, NULL, &m_bus_hdl) != 1) {
        em_printfout("analyze_btm_query_action_frame failed");
    }
}

void em_agent_t::handle_btm_response_action_frame(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;
    struct ieee80211_mgmt *btm_frame = reinterpret_cast<struct ieee80211_mgmt *>(&evt->u.raw_buff);

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        em_printfout("analyze_btm_response_action_frame in progress\n");
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_btm_response_action_frame(evt, pcmd))) == 0) {
        em_printfout("analyze_btm_response_action_frame failed\n");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        em_printfout("submitted handle_btm_response_action_frame command for orchestration\n");
    }

    if(btm_frame->u.action.u.bss_tm_resp.status_code == BTM_STATUS_ACCEPT) {
        bool is_sta_assoc = true;
        is_sta_assoc = m_data_model.is_sta_associated(btm_frame->bssid, btm_frame->sa);
        if(!is_sta_assoc) {
            cancel_sta_timer(static_cast<em_sta_timer_type_t>(em_sta_timer_type_disassoc | em_sta_timer_type_steer_opp), btm_frame->sa);
        }
    }
}

void em_agent_t::handle_client_assoc_ctrl_req(em_bus_event_t *evt)
{
    wifi_bus_desc_t *desc;

    if ((evt == NULL) || (evt->u.raw_buff == NULL) || (evt->data_len == 0)) {
        em_printfout("%s:%d Invalid event (evt=%p buff=%p len=%u)", __func__, __LINE__, evt,
            (evt ? evt->u.raw_buff : NULL), (evt ? evt->data_len : 0));
        return;
    }

    em_client_assoc_ctrl_req_t *client_assoc = reinterpret_cast<em_client_assoc_ctrl_req_t *>(evt->u.raw_buff);
    if ((desc = get_bus_descriptor()) == NULL) {
        em_printfout("%s:%d bus descriptor is null", __func__, __LINE__);
        return;
    }

    const size_t fixed_len = sizeof(bssid_t) + sizeof(unsigned char) + sizeof(unsigned short) + sizeof(unsigned char);
    if (evt->data_len < fixed_len) {
        em_printfout("%s:%d Invalid CACR payload (data_len=%u expected_min=%zu)",
            __func__, __LINE__, evt->data_len, fixed_len);
        return;
    }

    const uint8_t sta_count = client_assoc->sta_count;
    const size_t required_len = fixed_len + (static_cast<size_t>(sta_count) * sizeof(mac_address_t));
    if (sta_count == 0 || sta_count > MAX_STA_LIST || evt->data_len < required_len) {
        em_printfout("%s:%d Invalid CACR payload (sta_count=%u data_len=%u required_min=%zu max=%u)",
            __func__, __LINE__, sta_count, evt->data_len, required_len, MAX_STA_LIST);
        return;
    }

    cJSON *root = cJSON_CreateObject();
    if (!root) {
        em_printfout("%s:%d Failed to create JSON root object", __func__, __LINE__);
        return;
    }

    cJSON_AddStringToObject(root, "Version", "1.0");
    cJSON_AddStringToObject(root, "SubDocName", "ClientAssocCtrlRequest");

    cJSON *req = cJSON_AddObjectToObject(root, "ClientAssocCtrlRequest");
    if (!req) {
        cJSON_Delete(root);
        return;
    }

    std::string bssid_str = util::mac_to_string(client_assoc->bssid);
    cJSON_AddStringToObject(req, "Bssid", bssid_str.c_str());

    cJSON_AddNumberToObject(req, "AssocControl", client_assoc->assoc_control);

    uint16_t vp = ntohs(client_assoc->validity_period);
    cJSON_AddNumberToObject(req, "ValidityPeriod", vp);

    cJSON *sta_arr = cJSON_AddArrayToObject(req, "StaMacList");
    if (!sta_arr) {
        cJSON_Delete(root);
        return;
    }

    for (uint8_t i = 0; i < client_assoc->sta_count; i++) {
        std::string mac_str = util::mac_to_string(client_assoc->sta_list[i]);
        cJSON_AddItemToArray(sta_arr, cJSON_CreateString(mac_str.c_str()));
    }

    char *json_str = cJSON_Print(root);
    if (!json_str) {
        em_printfout("%s:%d JSON serialization failed", __func__, __LINE__);
        cJSON_Delete(root);
        return;
    }

    em_printfout("%s:%d Received data for event [%s] and data:\n%s\n ", __func__, __LINE__,WIFI_EM_CLIENT_ASSOC_CTRL_REQ, json_str );

    raw_data_t bus_data;
    memset(&bus_data, 0, sizeof(bus_data));

    bus_data.data_type = bus_data_type_string;
    bus_data.raw_data.bytes = json_str;
    bus_data.raw_data_len = strlen(json_str);

    if (desc->bus_set_fn(&m_bus_hdl, WIFI_EM_CLIENT_ASSOC_CTRL_REQ, &bus_data) != 0) {
        em_printfout("%s:%d Failed to send CACR subdoc", __func__, __LINE__);
    } else {
        em_printfout("%s:%d Sent CACR subdoc successfully", __func__, __LINE__);
    }

    cJSON_free(json_str);
    cJSON_Delete(root);
}

void em_agent_t::handle_channel_scan_result(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if ((num = static_cast<unsigned int>(m_data_model.analyze_scan_result(evt, pcmd))) == 0) {
        printf("scan results failed\n");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
		;
    }
}

void em_agent_t::handle_channel_scan_params(em_bus_event_t *evt)
{
    printf("%s:%d: Scan Parameters received\n", __func__, __LINE__);
#ifdef SCAN_RESULT_TEST
	m_simulator.configure(m_data_model, reinterpret_cast<em_scan_params_t *>(evt->u.raw_buff));
#endif
    wifi_bus_desc_t *desc;

    if((desc = get_bus_descriptor()) == NULL) {
       printf("descriptor is null");
    }

    if (!send_scan_request(reinterpret_cast<em_scan_params_t *>(&evt->u.raw_buff), true)) {
        printf("send_scan_request failed\n");
        return;
    }
}

void em_agent_t::handle_unassoc_sta_result(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if ((num = m_data_model.analyze_unassoc_sta_result(evt, pcmd)) == 0) {
        em_printfout("Unassoc STA Links results failed\n");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        em_printfout("Unassoc submitting commands");
    }
}

int em_agent_t::send_unassoc_sta_query_subdoc(wifi_bus_desc_t *desc, bus_handle_t *bus_hdl, em_unassoc_work_list_t *work)
{
    unsigned int vap_index = 0;
    bool found = false;
    mac_address_t target_ruid = {0};

    if ((desc == NULL) || (bus_hdl == NULL) || (work == NULL)) {
        em_printfout("%s:%d Invalid input params desc=%p bus_hdl=%p work=%p",
                     __func__, __LINE__, desc, bus_hdl, work);
        return -1;
    }

    cJSON *root = cJSON_CreateObject();
    if (root == NULL) {
        em_printfout("%s:%d root creation failed", __func__, __LINE__);
        return -1;
    }

    cJSON_AddStringToObject(root, "Version", "1.0");
    cJSON_AddStringToObject(root, "SubDocName", "UnassocStaQuery");

    cJSON *query_list = cJSON_AddArrayToObject(root, "UnassocStaQueryList");

    if (query_list == NULL) {
        em_printfout("%s:%d query_list creation failed", __func__, __LINE__);
        cJSON_Delete(root);
        return -1;
    }

    for (uint8_t i = 0; i < work->num_opclass; i++) {
        em_unassoc_work_opclass_t *op = &work->opclass_list[i];

        if (op->num_channels == 0) {
            continue;
        }

        cJSON *op_obj = cJSON_CreateObject();
        if (op_obj == NULL) {
            continue;
        }

        cJSON_AddNumberToObject(op_obj, "opclass", op->op_class);
 
        cJSON_AddNumberToObject(op_obj, "channels_length", op->num_channels);
        cJSON *channels = cJSON_AddArrayToObject(op_obj, "channels");
        if (channels == NULL) {
            cJSON_Delete(op_obj);
            continue;
        }

        for (uint8_t ch_idx = 0; ch_idx < op->num_channels; ch_idx++) {
            em_unassoc_work_channel_t *ch = &op->channel_list[ch_idx];

            cJSON *ch_obj = cJSON_CreateObject();
            if (ch_obj == NULL) {
                continue;
            }

            cJSON_AddNumberToObject(ch_obj, "channel", ch->channel);
            cJSON_AddNumberToObject(ch_obj, "sta_list_length", ch->num_sta);
            cJSON *sta_arr = cJSON_AddArrayToObject(ch_obj, "sta_macs");
           if (sta_arr == NULL) {
                cJSON_Delete(ch_obj);
                continue;
            }

            for (uint8_t sta_idx = 0; sta_idx < ch->num_sta; sta_idx++)
            {
                char mac_str[32] = {0};

                snprintf(mac_str,
                         sizeof(mac_str),
                         "%02X:%02X:%02X:%02X:%02X:%02X",
                         ch->sta_list[sta_idx][0],
                         ch->sta_list[sta_idx][1],
                         ch->sta_list[sta_idx][2],
                         ch->sta_list[sta_idx][3],
                         ch->sta_list[sta_idx][4],
                         ch->sta_list[sta_idx][5]);

                cJSON_AddItemToArray(sta_arr, cJSON_CreateString(mac_str));
            }
            cJSON_AddItemToArray(channels, ch_obj);
        }
        cJSON_AddItemToArray(query_list, op_obj);
    }
    char *json_str = cJSON_Print(root);

    if (json_str == NULL) {
        em_printfout("%s:%d JSON serialization failed",  __func__, __LINE__);
        cJSON_Delete(root);
        return -1;
    }

    em_printfout("========== Unassoc STA Query Subdoc ==========\n%s\n==============================================",
        json_str);

    raw_data_t bus_data;
    memset(&bus_data, 0, sizeof(raw_data_t));
    bus_data.data_type = bus_data_type_string;
    bus_data.raw_data.bytes = json_str;
    bus_data.raw_data_len = strlen(json_str);

    if (cJSON_GetArraySize(query_list) == 0) {
        em_printfout("%s:%d Unassoc STA query has no operating classes", __func__, __LINE__);
        free(json_str);
        cJSON_Delete(root);
        return -1;
    }

    bool ruid_resolved = false;
    for (unsigned int i = 0; i < m_data_model.get_num_op_class(); i++) {
        dm_op_class_t *opclass = m_data_model.get_op_class(i);

        if (opclass == nullptr) {
            continue;
        }

        if (opclass->m_op_class_info.op_class == work->opclass_list[0].op_class) {
            memcpy(target_ruid, opclass->m_op_class_info.id.ruid, sizeof(mac_address_t));
            ruid_resolved = true;
            break;
        }
    }

    if (!ruid_resolved) {
        em_printfout("%s:%d Failed to resolve RUID for opclass=%u", __func__, __LINE__, (unsigned int)work->opclass_list[0].op_class);
        free(json_str);
        cJSON_Delete(root);
        return -1;
    }

    /* Find AP BSS for this RUID */
    for (unsigned int i = 0; i < m_data_model.get_num_bss(); i++) {
        em_bss_info_t *bss = m_data_model.get_bss_info(i);
        if (bss == nullptr) {
            continue;
        }

        if (bss->vap_mode != em_vap_mode_ap) {
            continue;
        }

        if (memcmp(bss->ruid.mac, target_ruid, sizeof(mac_address_t)) == 0) {
            vap_index = bss->vap_index;
            found = true;
            break;
        }
    }

    if (!found) {
        em_printfout("%s:%d Failed to resolve AP VAP index for opclass=%u", __func__, __LINE__,
                      static_cast<unsigned int>(work->opclass_list[0].op_class));
        free(json_str);
        cJSON_Delete(root);
        return -1;
    }

    char bus_path[128] = {0};
    snprintf(bus_path, sizeof(bus_path), "Device.WiFi.AccessPoint.%u.X_RDKCENTRAL-COM_GetNaSta", vap_index + 1);

    raw_data_t out_data;
    memset(&out_data, 0, sizeof(raw_data_t));

    int rc = desc->bus_method_invoke_fn(bus_hdl,NULL, bus_path, &bus_data, &out_data, 1);
    if (rc != bus_error_success) {
        em_printfout("%s:%d Unassoc STA subdoc send failed",  __func__, __LINE__);
        free(json_str);
        cJSON_Delete(root);	
        return -1;
    }
    em_printfout("%s:%d Unassoc STA Link Metrics Query subdoc send success", __func__, __LINE__);
    
    free(json_str);
    cJSON_Delete(root);

    return 0;
}

bool em_agent_t::send_scan_request(em_scan_params_t* scan_params, bool perform_fresh_scan, bool is_sta_vap){
    unsigned i, j;
    raw_data_t l_bus_data;
    

    std::string ruid_str = util::mac_to_string(scan_params->ruid);
    em_printfout("Radio: %s Num of Op Classes: %d", ruid_str.c_str(), scan_params->num_op_classes);

    channel_scan_request_t scan_data;
    memset(&scan_data, 0, sizeof(channel_scan_request_t));

    scan_data.perform_fresh_scan = perform_fresh_scan;
    scan_data.num_radios = 1;

    memcpy(scan_data.ruid, scan_params->ruid, sizeof(mac_address_t));

    scan_data.num_operating_classes = std::min(scan_params->num_op_classes, static_cast<unsigned int>(EM_MAX_OPERATING_CLASS));
    for (i = 0; i < scan_params->num_op_classes && i < EM_MAX_OPERATING_CLASS; i++) {
        scan_data.operating_classes[i].operating_class = scan_params->op_class[i].op_class;
        scan_data.operating_classes[i].num_channels = std::min(scan_params->op_class[i].num_channels, static_cast<unsigned int>(EM_MAX_CHANNELS));
        printf("Op Class: %d ", scan_params->op_class[i].op_class);
        printf("Channels: ");
        for (j = 0; j < scan_params->op_class[i].num_channels && j < EM_MAX_CHANNELS; j++) {
            scan_data.operating_classes[i].channels[j] = scan_params->op_class[i].channels[j];
            printf("%d ", scan_params->op_class[i].channels[j]);
        }
        printf("\n");
    }

    l_bus_data.data_type = bus_data_type_bytes;
    l_bus_data.raw_data.bytes = static_cast<void *>(&scan_data);
    l_bus_data.raw_data_len = sizeof(channel_scan_request_t);

    wifi_bus_desc_t *desc;

    if((desc = get_bus_descriptor()) == NULL) {
       printf("descriptor is null");
       return false;
    }

    std::string path = (is_sta_vap) ? WIFI_EC_SEND_TRIG_STA_SCAN : WIFI_EM_CHANNEL_SCAN_REQUEST;
    em_printfout("Sending channel scan request to: %s", path.c_str());

    if (desc->bus_set_fn(&m_bus_hdl, path.c_str(), &l_bus_data) != 0) {
        em_printfout("Failed to send channel scan request to bus");
        return false;
    }
    em_printfout("Sent channel scan request to bus\n");
    return true;
}

void em_agent_t::handle_unassoc_sta_link_metrics_qry(em_bus_event_t *evt)
{
    wifi_bus_desc_t *desc = get_bus_descriptor();

    if ((evt == NULL) || (desc == NULL) || (evt->u.raw_buff == NULL) || (evt->data_len == 0)) {
        em_printfout("%s:%d Invalid input evt=%p desc=%p buff=%p len=%u", __func__, __LINE__, evt, desc, (evt ? evt->u.raw_buff : NULL),
                                                                                                 (evt ? evt->data_len : 0));
        return;
    }

    unsigned char *buff = reinterpret_cast<unsigned char *>(evt->u.raw_buff);
    unsigned int len = evt->data_len;
    int pos = 0;

    em_unassoc_work_list_t work;
    memset(&work, 0, sizeof(work));
    int op_idx = 0;

    while ((pos + 2) <= (int)len && op_idx < EM_MAX_OP_CLASS) {
        auto &op = work.opclass_list[op_idx];

        op.op_class = buff[pos++];
        op.num_channels = buff[pos++];

        if (op.num_channels > EM_MAX_CHANNELS_PER_OPCLASS) {
            em_printfout("%s:%d invalid num_channels=%u", __func__, __LINE__, op.num_channels);
            return;
        }

        int chan_idx = 0;
        for (int j = 0; j < op.num_channels; j++) {
            if ((pos + 2) > (int)len) {
                em_printfout("%s:%d buffer underrun channel", __func__, __LINE__);
                return;
            }

            auto &ch = op.channel_list[chan_idx];
            ch.channel = buff[pos++];
            ch.num_sta = buff[pos++];

            if (ch.num_sta > EM_MAX_STA_PER_CHANNEL) {
                em_printfout("%s:%d invalid num_sta=%u", __func__, __LINE__, ch.num_sta);
                return;
            }

            for (int k = 0; k < ch.num_sta; k++) {
                if ((pos + sizeof(mac_address_t)) > (int)len) {
                    em_printfout("%s:%d buffer underrun STA", __func__, __LINE__);
                    return;
                }

                memcpy(ch.sta_list[k], &buff[pos], sizeof(mac_address_t));
                pos += sizeof(mac_address_t);
            }
            chan_idx++;
        }
        op.num_channels = chan_idx;
        op_idx++;
    }

    work.num_opclass = op_idx;

    int rc = this->send_unassoc_sta_query_subdoc(desc, &m_bus_hdl, &work);

    if (rc < 0) {
        em_printfout("%s:%d Failed send subdoc rc=%d", __func__, __LINE__, rc);
    } else {
        em_printfout("%s:%d Successfully sent subdoc", __func__, __LINE__);
    }
}

void em_agent_t::handle_set_policy(em_bus_event_t *evt)
{
    unsigned int num;
    wifi_bus_desc_t *desc;

    if((desc = get_bus_descriptor()) == NULL) {
       printf("descriptor is null");
    }

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        printf("set policy in progress\n");
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_set_policy(evt, desc, &m_bus_hdl))) == 0) {
        printf("set policy failed\n");
    }
}

void em_agent_t::send_beacon_query(em_bus_event_t *evt)
{
    raw_data_t l_bus_data;
    beacon_query_params_t beacon_query = {0};
    wifi_BeaconRequest_t *beacon_req = &beacon_query.data;
    em_beacon_metrics_query_t *query_params = reinterpret_cast<em_beacon_metrics_query_t *>(evt->u.raw_buff);
    bus_error_t rc;
    wifi_bus_desc_t *desc;
    int total_ch = 0;
    const int max_hal_ch = MAX_CHANNELS_REPORT;

    if (evt->data_len < sizeof(em_beacon_metrics_query_t)) {
         em_printfout("Beacon Query event payload too short (len=%u)", evt->data_len);
         return;
    }
    if ((memcmp(query_params->sta_mac_addr, ZERO_MAC_ADDR, sizeof(mac_address_t)) == 0)) {
        em_beacon_metrics_query_t *subdoc_query = reinterpret_cast<em_beacon_metrics_query_t *>(evt->u.subdoc.buff);
        if (memcmp(subdoc_query->sta_mac_addr, ZERO_MAC_ADDR, sizeof(mac_address_t)) != 0) {
            em_printfout("Beacon Query payload found in subdoc buffer, using fallback decode path");
            query_params = subdoc_query;
        }
    }

    em_printfout("Beacon Query forwarding to OW for sta: %s", util::mac_to_string(query_params->sta_mac_addr).c_str());
    beacon_req->opClass = query_params->op_class;
    beacon_req->channel = query_params->channel_num;

    // The Beacon Metrics Query TLV carries neither the measurement mode nor the duration.
    // An active measurement of 20 TU is requested on every channel.
    beacon_req->mode = 1;           // Active
    beacon_req->duration = 20;      // TU
    em_printfout("Beacon Query: channel=%u mode=%u duration=%u",
        query_params->channel_num, beacon_req->mode, beacon_req->duration);

    memcpy(beacon_req->bssid, query_params->bssid, sizeof(mac_address_t));
    beacon_req->ssidPresent = (query_params->ssid_len > 0);
    if (beacon_req->ssidPresent) {
        size_t ssid_copy_len = query_params->ssid_len;
        if (ssid_copy_len >= sizeof(beacon_req->ssid)) {
            ssid_copy_len = sizeof(beacon_req->ssid) - 1;
        }
        memcpy(beacon_req->ssid, query_params->ssid, ssid_copy_len);
        beacon_req->ssid[ssid_copy_len] = '\0';
    }
    em_printfout("SSID Name: %s[%s]", beacon_req->ssid, util::mac_to_string(beacon_req->bssid).c_str());
    beacon_req->reportingDetail = query_params->rprt_detail;

    for (int i = 0; i < query_params->num_ap_channel_rprt && total_ch < max_hal_ch; i++) {
        // All entries share the same op_class (single-band query); use the first.
        if (i == 0) {
            beacon_req->channelReport.opClass = query_params->ap_channel_rprt[i].ap_channel_op_class;
        }
        int num_ch = query_params->ap_channel_rprt[i].ap_channel_rprt_len - 1;
        for (int j = 0; j < num_ch && total_ch < max_hal_ch; j++) {
            uint8_t ch = query_params->ap_channel_rprt[i].ap_channel_list[j];
            em_printfout("Ap Channel Report[%d] - OpClass: %d Channel: %d", i,
                beacon_req->channelReport.opClass, ch);
            beacon_req->channelReport.channels[total_ch++] = ch;
        }
    }
    em_printfout("Total channels accumulated into HAL channelReport: %d", total_ch);
    beacon_req->channelReportPresent = (query_params->num_ap_channel_rprt > 0);
    // Clamp to both the HAL destination capacity and the source array size: the
    // subdoc path reaches here without the wire-TLV parser's num_element_id clamp.
    size_t max_ids = sizeof(beacon_req->requestedElementIDS.ids) / sizeof(beacon_req->requestedElementIDS.ids[0]);
    size_t src_ids = sizeof(query_params->element_list.element_list) / sizeof(query_params->element_list.element_list[0]);
    if (src_ids < max_ids) {
        max_ids = src_ids;
    }
    size_t ids_to_copy = static_cast<size_t>(query_params->element_list.num_element_id);
    if (ids_to_copy > max_ids) {
        ids_to_copy = max_ids;
    }
    for (size_t i = 0; i < ids_to_copy; i++) {
        beacon_req->requestedElementIDS.ids[i] = query_params->element_list.element_list[i];
        em_printfout("Requested Element ID: %d", beacon_req->requestedElementIDS.ids[i]);
    }

    if((desc = get_bus_descriptor()) == NULL) {
       em_printfout("descriptor is null");
       return;
    }

    l_bus_data.data_type = bus_data_type_bytes;
    l_bus_data.raw_data.bytes = (void *)&beacon_query;
    l_bus_data.raw_data_len = sizeof(beacon_query_params_t);

    memcpy(beacon_query.sta_mac, query_params->sta_mac_addr, sizeof(mac_address_t));
    if ((rc = desc->bus_set_fn(&m_bus_hdl, "Device.WiFi.EM.BeaconQuery", &l_bus_data)) != 0) {
        em_printfout("Failed to send Beacon Query to bus rc=%d len=%u", rc, l_bus_data.raw_data_len);
        return;
    }
    em_printfout("Successfully sent Beacon Query to bus");
}

void em_agent_t::handle_beacon_report(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num = 0;

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        em_printfout("analyze_beacon_report in progress");
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_beacon_report(evt, pcmd))) == 0) {
        em_printfout("analyze_beacon_report failed");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        em_printfout("submitted beacon report cmd for orchestration");
    }
}

void em_agent_t::handle_ap_metrics_report(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    // populate data model first
    if ((num = static_cast<unsigned int>(m_data_model.analyze_ap_metrics_report(evt, pcmd))) == 0) {
        em_printfout("analyze_ap_metrics_report failed");
        return;
    }

    // push directly to the matching em thread — same ruid selection as build_candidates
    for (unsigned int i = 0; i < num; i++) {
        if (pcmd[i] == NULL) continue;

        em_t *em = static_cast<em_t *>(hash_map_get_first(m_em_map));
        while (em != NULL) {
            if (!em->is_al_interface_em() &&
                memcmp(pcmd[i]->m_param.u.ap_metrics_params.ruid,
                       em->get_radio_interface_mac(), sizeof(mac_address_t)) == 0) {

                em_event_t *qevt = static_cast<em_event_t *>(malloc(sizeof(em_event_t)));
                if (qevt != NULL) {
                    memset(qevt, 0, sizeof(em_event_t));
                    qevt->type = em_event_type_cmd;
                    qevt->u.cevt.type = em_cmd_event_type_ap_metrics_report;
                    qevt->u.cevt.cmd_ptr = pcmd[i]; // store pointer directly
                    em->push_to_queue(qevt);
                    pcmd[i] = NULL;
                } else {
                    em_printfout("failed to allocate event for ap_metrics_report, dropping for radio %s",
                        util::mac_to_string(em->get_radio_interface_mac()).c_str());
                    pcmd[i]->deinit();
                    delete pcmd[i];
                    pcmd[i] = NULL;
                }
                break; // found the matching em, no need to continue
            }
            em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
        }
        // if no matching em was found, pcmd[i] still non-null here, clean it up
        if (pcmd[i] != NULL) {
            pcmd[i]->deinit();
            delete pcmd[i];
            pcmd[i] = NULL;
        }
    }
}

void em_agent_t::handle_link_stats_report(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        em_printfout("analyze_link_report in progress");
    } else if ((num = static_cast<unsigned int>(m_data_model.analyze_link_report(evt, pcmd))) == 0) {
        em_printfout("analyze_link_report failed");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        em_printfout("Submitted Link Stats report cmd for orch");
    }
}

void em_agent_t::handle_vendor_data(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if ((num = static_cast<unsigned int>(m_data_model.analyze_vendor_data(evt, pcmd))) == 0) {
        em_printfout("analyze_vendor_data failed");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        em_printfout("Submitted vendor data cmd for orch");
    }
}

void em_agent_t::handle_backhaul_steer(em_bus_event_t *evt)
{
    em_t *al_node = get_al_node();
    if (al_node == nullptr) {
        em_printfout("AL node is nullptr, cannot handle BH Steer request");
        return;
    }

    // Start, result and timeout of the steer are all handled on this thread.
    em_bh_steering_req_t *bh_req = reinterpret_cast<em_bh_steering_req_t *>(evt->u.raw_buff);
    if (al_node->is_bh_steer_repeated(bh_req) == true) {
        em_printfout("BH Steering Request repeated while the steer is in progress");
        return;
    }

    // A different request replaces the steer in progress: its timeout goes with it.
    // The steer is recorded before the request is handed over.
    m_orch->cancel_command(em_cmd_type_backhaul_steer);
    al_node->begin_bh_steer(bh_req);

    wifi_bus_desc_t *desc = get_bus_descriptor();
    if (desc == NULL) {
        em_printfout("Bus descriptor is null, cannot forward BH Steer request");
        al_node->handle_bh_steer_timeout();
        return;
    }

    raw_data_t l_bus_data;
    memset(&l_bus_data, 0, sizeof(raw_data_t));
    l_bus_data.data_type = bus_data_type_bytes;
    l_bus_data.raw_data.bytes = (void *)evt->u.raw_buff;
    l_bus_data.raw_data_len = sizeof(em_bh_steering_req_t);

    int bus_rc = desc->bus_set_fn(&m_bus_hdl, WIFI_EM_BACKHAUL_STEER, &l_bus_data);
    if (bus_rc != 0) {
        // Forward to OneWifi failed: fail now instead of waiting for the timeout.
        em_printfout("bus_set_fn failed for path " WIFI_EM_BACKHAUL_STEER " rc=%d; failing BH steer immediately", bus_rc);
        al_node->handle_bh_steer_timeout();
        return;
    }

    // Submit orchestration command to track timeout for the pending BH steer.
    em_cmd_backhaul_steer_params_t params{};
    memcpy(params.sta_mac, bh_req->bh_sta_mac_addr, sizeof(mac_address_t));
    memcpy(params.target_bssid, bh_req->target_bssid, sizeof(bssid_t));
    params.op_class = bh_req->op_class;
    params.channel = bh_req->channel_numb;

    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    pcmd[0] = new em_cmd_backhaul_steer_t(params, em_service_type_agent);
    if (m_orch->submit_commands(pcmd, 1) > 0) {
        em_printfout("Submitted BH steer command for agent-side orchestration");
    } else {
        // Nothing tracks the timeout: fail now.
        em_printfout("BH steer command not submitted; failing BH steer immediately");
        al_node->handle_bh_steer_timeout();
    }
}

void em_agent_t::add_sta_timer(em_sta_timer_t *sta_timer_params)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);

    long time_sec  = sta_timer_params->duration_ms / EM_SEC_TO_MSEC;
    long time_nsec = static_cast<long> (sta_timer_params->duration_ms % EM_SEC_TO_MSEC) * EM_NSEC_TO_SEC/EM_SEC_TO_MSEC;
    sta_timer_params->expire_time.tv_sec  = now.tv_sec  + time_sec;
    sta_timer_params->expire_time.tv_nsec = now.tv_nsec + time_nsec;
    if (sta_timer_params->expire_time.tv_nsec >= EM_NSEC_TO_SEC) {
        sta_timer_params->expire_time.tv_sec++;
        sta_timer_params->expire_time.tv_nsec -= EM_NSEC_TO_SEC;
    }

    em_sta_timer_t *new_timer_entry = static_cast<em_sta_timer_t *> (malloc(sizeof(em_sta_timer_t)));
    if (new_timer_entry == NULL) {
        em_printfout("Failed to allocate sta_timer entry");
        return;
    }
    memcpy(new_timer_entry, sta_timer_params, sizeof(em_sta_timer_t));

    em_sta_timer_t **new_sta_timers_ptr = static_cast<em_sta_timer_t **> (realloc(m_data_model.m_sta_timers, (m_data_model.m_sta_timer_count + 1) * sizeof(em_sta_timer_t *)));
    if(new_sta_timers_ptr == NULL) {
        em_printfout("Failed to allocate sta_timer array");
        free(new_timer_entry);
        return;
    }
    m_data_model.m_sta_timers = new_sta_timers_ptr;
    m_data_model.m_sta_timers[m_data_model.m_sta_timer_count] = new_timer_entry;
    ++m_data_model.m_sta_timer_count;

    em_printfout("Added timer type %d for STA %s, %u ms (total timers: %u)", sta_timer_params->type, util::mac_to_string(sta_timer_params->sta_mac).c_str(),
        sta_timer_params->duration_ms, m_data_model.m_sta_timer_count);
}

void em_agent_t::remove_sta_timer(unsigned int idx)
{
    unsigned int sta_timer_count = m_data_model.m_sta_timer_count, last_entry_idx = m_data_model.m_sta_timer_count - 1;
    dm_sta_t *sta = NULL;
    if (sta_timer_count == 0 || idx >= sta_timer_count) {
        em_printfout("Invalid index for removing sta timer: %u", idx);
        return;
    }

    sta = m_data_model.find_sta(m_data_model.m_sta_timers[idx]->sta_mac, m_data_model.m_sta_timers[idx]->source_bssid);
    if (sta != NULL) {
        em_printfout("Removed timer type %d for STA %s", m_data_model.m_sta_timers[idx]->type, util::mac_to_string(m_data_model.m_sta_timers[idx]->sta_mac).c_str());
        sta->m_sta_info.sta_timer_active = static_cast<em_sta_timer_type_t>(sta->m_sta_info.sta_timer_active & ~m_data_model.m_sta_timers[idx]->type);
    }

    if(idx != last_entry_idx) {
        em_sta_timer_t *tmp_sta_entry = m_data_model.m_sta_timers[last_entry_idx];
        m_data_model.m_sta_timers[last_entry_idx] = m_data_model.m_sta_timers[idx];
        m_data_model.m_sta_timers[idx]  = tmp_sta_entry;
    }

    free(m_data_model.m_sta_timers[last_entry_idx]);
    m_data_model.m_sta_timers[last_entry_idx] = NULL;

    --m_data_model.m_sta_timer_count;
    if (m_data_model.m_sta_timer_count == 0) {
        free(m_data_model.m_sta_timers);
        m_data_model.m_sta_timers = NULL;
    } else {
        em_sta_timer_t **new_ptr = static_cast<em_sta_timer_t **> (realloc(m_data_model.m_sta_timers, (m_data_model.m_sta_timer_count) * sizeof(em_sta_timer_t *)));
        if(new_ptr == NULL) {
            em_printfout("Failed to reallocate sta_timer array");
            return;
        }
        m_data_model.m_sta_timers = new_ptr;
    }
}

void em_agent_t::cancel_sta_timer(em_sta_timer_type_t type, mac_address_t sta_mac)
{
    em_event_t *evt = NULL;
    dm_sta_t *sta = NULL;

    for (int idx = static_cast<int> (m_data_model.m_sta_timer_count) - 1; idx >= 0; idx--) {
        em_sta_timer_t *sta_timer = m_data_model.m_sta_timers[idx];
        sta = m_data_model.find_sta(m_data_model.m_sta_timers[idx]->sta_mac, m_data_model.m_sta_timers[idx]->source_bssid);
        if ((sta_timer->type & type) && memcmp(sta_timer->sta_mac, sta_mac, sizeof(mac_address_t)) == 0) {
            if(sta_timer->type == em_sta_timer_type_steer_opp) {
                evt = static_cast<em_event_t *>(malloc(sizeof(em_event_t)));
                if (evt) {
                    memset(evt, 0, sizeof(em_event_t));
                    evt->type = em_event_type_bus;
                    evt->u.bevt.type = em_bus_event_type_steering_window_expired;
                    memcpy(evt->u.bevt.u.raw_buff,reinterpret_cast<unsigned char *>(sta_timer), sizeof(em_sta_timer_t));
                    evt->u.bevt.data_len = sizeof(em_sta_timer_t);

                    push_to_queue(evt);
                }
            }
            em_printfout("Removing timer type %d for STA %s", type, util::mac_to_string(sta_mac).c_str());
            remove_sta_timer(static_cast<unsigned int> (idx));
            if((sta != NULL) && (sta->m_sta_info.sta_timer_active == (em_sta_timer_type_disassoc | em_sta_timer_type_steer_opp))) {
                sta->m_sta_info.sta_timer_active = static_cast<em_sta_timer_type_t>(sta->m_sta_info.sta_timer_active - sta_timer->type);
                continue;
            }
            return;
        }
    }
}

void em_agent_t::start_sta_timer(em_bus_event_t *evt)
{
    em_sta_timer_t *params = reinterpret_cast<em_sta_timer_t *>(evt->u.raw_buff);

    add_sta_timer(params);
}

void em_agent_t::process_sta_timer()
{
    struct timespec now;
    em_event_t *evt;
    clock_gettime(CLOCK_MONOTONIC, &now);

    for (int idx = static_cast<int> (m_data_model.m_sta_timer_count) - 1; idx >= 0; idx--) {
        em_sta_timer_t *sta_timer = m_data_model.m_sta_timers[idx];

        if (now.tv_sec < sta_timer->expire_time.tv_sec ||
            (now.tv_sec == sta_timer->expire_time.tv_sec &&
             now.tv_nsec < sta_timer->expire_time.tv_nsec)) {
            continue;
        }

        em_printfout("Timer type %d expired: STA %s BSS %s", sta_timer->type, util::mac_to_string(sta_timer->sta_mac).c_str(),
            util::mac_to_string(sta_timer->source_bssid).c_str());

        evt = static_cast<em_event_t *>(malloc(sizeof(em_event_t)));
        if (evt) {
            memset(evt, 0, sizeof(em_event_t));
            evt->type = em_event_type_bus;
            evt->u.bevt.type = (sta_timer->type == em_sta_timer_type_disassoc) ?
                em_bus_event_type_disassoc_timer_expired : em_bus_event_type_steering_window_expired;

            memcpy(evt->u.bevt.u.raw_buff,reinterpret_cast<unsigned char *>(sta_timer), sizeof(em_sta_timer_t));
            evt->u.bevt.data_len = sizeof(em_sta_timer_t);

            push_to_queue(evt);
        } else {
            em_printfout("Failed to allocate memory for event %d for STA %s from BSS %s", sta_timer->type, util::mac_to_string(sta_timer->sta_mac).c_str(),
                util::mac_to_string(sta_timer->source_bssid).c_str());
        }

        remove_sta_timer(static_cast<unsigned int> (idx));
    }
}

void em_agent_t::handle_disassoc_timer_expired(em_bus_event_t *evt)
{
    em_sta_timer_t *sta_timer_params = reinterpret_cast<em_sta_timer_t *>(evt->u.raw_buff);
    mac_addr_str_t sta_mac_str, bssid_str;
    unsigned char cac_buff[MAX_EM_BUFF_SZ];
    unsigned char disassoc_buff[MAX_EM_BUFF_SZ];
    em_cmd_disassoc_params_t *disassoc_param;
    dm_sta_t *sta = NULL;

    dm_easy_mesh_t::macbytes_to_string(sta_timer_params->sta_mac, sta_mac_str);
    dm_easy_mesh_t::macbytes_to_string(sta_timer_params->source_bssid, bssid_str);

    sta = m_data_model.find_sta(sta_timer_params->sta_mac, sta_timer_params->source_bssid);
    if (sta != NULL) {
        em_client_assoc_ctrl_req_t *assoc_ctrl_req;

        assoc_ctrl_req = reinterpret_cast<em_client_assoc_ctrl_req_t *>(cac_buff);
        memset(assoc_ctrl_req, 0, sizeof(em_client_assoc_ctrl_req_t));

        memcpy(&assoc_ctrl_req->bssid, sta_timer_params->source_bssid, sizeof(bssid_t));
        assoc_ctrl_req->assoc_control = ASSOC_CONTROL_BLOCK;
        assoc_ctrl_req->sta_count = 1;
        assoc_ctrl_req->validity_period = htons(EM_CAC_REQ_VALIDITY_PERIOD);
        memcpy(assoc_ctrl_req->sta_list, sta->get_sta_info()->id, sizeof(mac_address_t));

        g_agent.io_process(em_bus_event_type_client_assoc_ctrl_req, reinterpret_cast<unsigned char *>(assoc_ctrl_req),
            sizeof(em_client_assoc_ctrl_req_t));
    } else {
        em_printfout("STA not found for CAC on disassoc timer expiry: sta=%s bssid=%s", sta_mac_str, bssid_str);
    }

    disassoc_param = reinterpret_cast<em_cmd_disassoc_params_t *>(disassoc_buff);
    memset(disassoc_param, 0, sizeof(em_cmd_disassoc_params_t));

    disassoc_param->num = 1;
    disassoc_param->params[0].reason = WLAN_REASON_BSS_TRANSITION_DISASSOC;
    disassoc_param->params[0].silent = false;
    disassoc_param->params[0].disassoc_time = 0;
    memcpy(disassoc_param->params[0].sta_mac, sta_timer_params->sta_mac, sizeof(mac_address_t));
    memcpy(disassoc_param->params[0].bssid, sta_timer_params->source_bssid, sizeof(bssid_t));

    g_agent.io_process(em_bus_event_type_disassoc_sta, reinterpret_cast<unsigned char *> (disassoc_param), sizeof(em_cmd_disassoc_params_t));
}

void em_agent_t::handle_steering_window_expired(em_bus_event_t *evt)
{
    em_cmd_t *pcmd[EM_MAX_CMD] = {NULL};
    unsigned int num;

    if (m_orch->is_cmd_type_in_progress(evt) == true) {
        em_printfout("analyze_steering_window_expired in progress\n");
    } else if ((num = static_cast<unsigned int> (m_data_model.analyze_steering_window_expired(evt, pcmd))) == 0) {
        em_printfout("analyze_steering_window_expired failed\n");
    } else if (m_orch->submit_commands(pcmd, num) > 0) {
        em_printfout("submitted handle_steering_window_expired command for orchestration\n");
    }
}

void em_agent_t::handle_bus_event(em_bus_event_t *evt)
{   

    switch (evt->type) {
        case em_bus_event_type_dev_init:
            handle_dev_init(evt);
            break;
        case em_bus_event_type_cfg_renew:
            handle_autoconfig_renew(evt);
            break;
        case em_bus_event_type_radio_config:
            handle_radio_config(evt);
            break;

        case em_bus_event_type_vap_config:
            handle_vap_config(evt);
            break;

        case em_bus_event_type_sta_list:
            handle_sta_list(evt);
            break;

        case em_bus_event_type_ap_cap_query:
            handle_ap_cap_query(evt);
            break;

        case em_bus_event_type_m2ctrl_configuration:
            handle_m2ctrl_configuration(evt);
            break;

        case em_bus_event_type_ap_mld_update:
            handle_ap_mld_update(evt);
            break;

        case em_bus_event_type_bsta_mld_update:
            handle_bsta_mld_update(evt);
            break;
		
	case em_bus_event_type_onewifi_private_cb:
            handle_onewifi_private_cb(evt);
            break;
        case em_bus_event_type_onewifi_mesh_sta_cb:
            handle_onewifi_mesh_sta_cb(evt);
            break;
		case em_bus_event_type_onewifi_radio_cb:
			handle_onewifi_radio_cb(evt);
			break;

		case em_bus_event_type_channel_pref_query:
			handle_channel_pref_query(evt);
			break;

		case em_bus_event_type_channel_sel_req:
			handle_channel_sel_req(evt);
			break;

		case em_bus_event_type_recv_csa_beacon_frame:
			handle_csa_beacon_frame(evt);
			break;

        case em_bus_event_type_sta_link_metrics:
            handle_sta_link_metrics(evt);
            break;

        case em_bus_event_type_bss_tm_req:
        case em_bus_event_type_bss_tm_req_profile_2:
            handle_btm_request_action_frame(evt);
            break;

        case em_bus_event_type_btm_query:
            handle_btm_query_action_frame(evt);
            break;

        case em_bus_event_type_btm_response:
            handle_btm_response_action_frame(evt);
            break;

        case em_bus_event_type_client_assoc_ctrl_req:
            handle_client_assoc_ctrl_req(evt);
            break;

        case em_bus_event_type_disassoc_sta:
            handle_disassoc_client(evt);
            break;

        case em_bus_event_type_channel_scan_params:
			handle_channel_scan_params(evt);
			break;

		case em_bus_event_type_scan_result:
			handle_channel_scan_result(evt);
			break;

        case em_bus_event_type_set_policy:
            handle_set_policy(evt);
            break;

        case em_bus_event_type_beacon_query:
            send_beacon_query(evt);
            break;

        case em_bus_event_type_beacon_report:
            handle_beacon_report(evt);
            break;
        case em_bus_event_type_recv_wfa_action_frame:
            handle_recv_wfa_action_frame(evt);
            break;

        case em_bus_event_type_recv_gas_frame:
            handle_recv_gas_frame(evt);
            break;

        case em_bus_event_type_assoc_status:
            handle_recv_assoc_status(evt);
            break;

        case em_bus_event_type_failed_conn:
            handle_recv_failed_conn(evt);
            break;

        case em_bus_event_type_client_disassoc_stats:
            handle_recv_client_disassoc_stats(evt);
            break;

        case em_bus_event_type_ap_metrics_report:
            handle_ap_metrics_report(evt);
            break;

        case em_bus_event_type_bss_info:
            handle_bss_info(evt);
            break;

        case em_bus_event_type_link_quality_report:
            handle_link_stats_report(evt);
            break;

        case em_bus_event_type_start_sta_timer:
            start_sta_timer(evt);
            break;

        case em_bus_event_type_disassoc_timer_expired:
            handle_disassoc_timer_expired(evt);
            break;

        case em_bus_event_type_steering_window_expired:
            handle_steering_window_expired(evt);
            break;

        case em_bus_event_type_unassoc_sta_link_metrics_query:
            handle_unassoc_sta_link_metrics_qry(evt);
            break;

        case em_bus_event_type_unassoc_sta_result:
            handle_unassoc_sta_result(evt);
            break;

        case em_bus_event_type_vendor_data:
            handle_vendor_data(evt);
            break;

        case em_bus_event_type_backhaul_change:
           handle_backhaul_change(evt);
           break;
        
        case em_bus_event_type_backhaul_steer:
            handle_backhaul_steer(evt);
            break;

        default:
            break;
    }    
}

void em_agent_t::handle_event(em_event_t *evt)
{
    switch(evt->type) {
        case em_event_type_frame:
            handle_frame_event(&evt->u.fevt);
            break;

        case em_event_type_bus:
            handle_bus_event(&evt->u.bevt);
            break;

        default:
            break;
    }

}

void em_agent_t::handle_5s_tick()
{
#ifdef SCAN_RESULT_TEST
	unsigned char *buff = NULL;
	em_cmd_params_t	params;

	if (m_simulator.run(m_data_model) == true) {
		io_process(em_bus_event_type_scan_result, buff, 0, m_simulator.get_cmd_param());	
	}
#endif
}

void em_agent_t::sync_associated_clients()
{
    wifi_bus_desc_t *desc;
    raw_data_t data;
    bus_error_t rc;
    unsigned int num_radios = 0;
    unsigned int events;
    em_t *em;

    em = static_cast<em_t *>(hash_map_get_first(m_em_map));
    while (em != NULL) {
        if (em->is_al_interface_em() == false) {
            if (em->get_state() != em_state_agent_configured) {
                return;
            }
            num_radios++;
        }
        em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
    }

    if ((num_radios == 0) || ((desc = get_bus_descriptor()) == NULL)) {
        return;
    }

    pthread_mutex_lock(&m_sta_list_mutex);
    events = m_sta_list_events;
    pthread_mutex_unlock(&m_sta_list_mutex);

    memset(&data, 0, sizeof(raw_data_t));
    if ((rc = desc->bus_data_get_fn(&m_bus_hdl, WIFI_WEBCONFIG_GET_ASSOC, &data)) != bus_error_success) {
        em_printfout("Associated clients read failed, error: %d, trying again", rc);
        return;
    }

    pthread_mutex_lock(&m_sta_list_mutex);
    if (events != m_sta_list_events) {
        // a list published during the read is newer than the list read and is queued before it
        em_printfout("Associated clients changed during the read, trying again");
    } else if ((data.raw_data.bytes == NULL) || (data.raw_data_len == 0) || (data.raw_data_len > EM_MAX_EVENT_DATA_LEN)) {
        m_assoc_clients_synced = true;
        em_printfout("Associated clients read from OneWifi cannot be used, len: %u", data.raw_data_len);
    } else {
        m_assoc_clients_synced = true;
        em_printfout("Associated clients read from OneWifi, len: %u", data.raw_data_len);
        io_process(em_bus_event_type_sta_list, reinterpret_cast<unsigned char *>(data.raw_data.bytes), data.raw_data_len);
    }
    pthread_mutex_unlock(&m_sta_list_mutex);

    if (desc->bus_data_free_fn != NULL) {
        desc->bus_data_free_fn(&data);
    } else {
        free(data.raw_data.bytes);
    }
}

void em_agent_t::handle_2s_tick()
{
    if (m_eth_backhaul_delivery_pending && m_eth_backhaul_state_known) {
        const int rc = publish_backhaul_status();
        if (rc == 1) {
            m_eth_backhaul_delivery_pending = false;
            em_printfout("EM_BH: retry succeeded ethernet_active=%u", m_eth_backhaul_active);
        }
        else
            em_printfout("EM_BH: retry failed rc=%d ethernet_active=%u", rc, m_eth_backhaul_active);
    }

    if (m_assoc_clients_synced == false) {
        sync_associated_clients();
    }
    /* The change detectors consume their snapshot, so keep the notification pending until it is sent */
    bool link_changed = em_eth_link_changed();
    bool neigh_changed = em_eth_neighbors_changed();

    m_eth_notif_pending = m_eth_notif_pending || link_changed || neigh_changed;
    if (m_eth_notif_pending) {
        em_t *al_em = get_al_node();
        if (al_em != NULL) {
            em_printfout("Ethernet topology changed, sending Topology Notification");
            if (al_em->send_topology_notification() >= 0) {
                m_eth_notif_pending = false;
            }
        }
    }
}

void em_agent_t::handle_1s_tick()
{

}

void em_agent_t::handle_250ms_tick()
{
    m_orch->handle_timeout();
    if (m_data_model.is_sta_timer_pending()) {
        process_sta_timer();
    }
}

int em_agent_t::refresh_onewifi_subdoc(const char * log_name, const webconfig_subdoc_type_t type)
{
    wifi_bus_desc_t *desc = get_bus_descriptor();
    ASSERT_NOT_NULL(desc, false, "%s:%d descriptor is null\n", __func__, __LINE__);
    
    return m_data_model.refresh_onewifi_subdoc(desc, &m_bus_hdl, log_name, type);
}

bool em_agent_t::refresh_current_radio_data(const unsigned char *ruid)
{
    if (ruid == nullptr) {
        return false;
    }

    const auto has_current_radio_channel = [this, ruid]() {
        for (unsigned int index = 0; index < m_data_model.get_num_op_class(); ++index) {
            em_op_class_info_t *op_class = m_data_model.get_op_class_info(index);
            if (op_class->id.type == em_op_class_type_current &&
                memcmp(op_class->id.ruid, ruid, sizeof(mac_address_t)) == 0 &&
                op_class->op_class != 0 && op_class->channel != 0) {
                return true;
            }
        }
        return false;
    };

    if (has_current_radio_channel()) {
        return true;
    }

    wifi_bus_desc_t *desc = get_bus_descriptor();
    raw_data_t data = {};
    if (desc == nullptr || desc->bus_data_get_fn == nullptr) {
        return false;
    }

    bus_error_t status = desc->bus_data_get_fn(&m_bus_hdl, WIFI_WEBCONFIG_INIT_DML_DATA, &data);
    if (status != bus_error_success || data.raw_data.bytes == nullptr) {
        em_printfout("Failed to read current OneWifi radio data: %d", status);
        if (data.raw_data.bytes != nullptr) {
            if (desc->bus_data_free_fn != nullptr) {
                desc->bus_data_free_fn(&data);
            } else {
                free(data.raw_data.bytes);
            }
        }
        return false;
    }

    // Too large for the stack (~800 KB), so allocate it
    dm_easy_mesh_agent_t *radio_snapshot = new dm_easy_mesh_agent_t();
    radio_snapshot->translate_onewifi_dml_data(reinterpret_cast<char *>(data.raw_data.bytes));
    if (desc->bus_data_free_fn != nullptr) {
        desc->bus_data_free_fn(&data);
    } else {
        free(data.raw_data.bytes);
    }

    unsigned int num_op_class = m_data_model.get_num_op_class();
    for (unsigned int index = 0; index < radio_snapshot->get_num_op_class(); ++index) {
        em_op_class_info_t *snapshot_op_class = radio_snapshot->get_op_class_info(index);
        if (snapshot_op_class->id.type != em_op_class_type_current ||
            memcmp(snapshot_op_class->id.ruid, ruid, sizeof(mac_address_t)) != 0 ||
            snapshot_op_class->op_class == 0 || snapshot_op_class->channel == 0) {
            continue;
        }

        unsigned int existing_index = 0;
        for (; existing_index < num_op_class; ++existing_index) {
            em_op_class_info_t *existing_op_class = m_data_model.get_op_class_info(existing_index);
            if (existing_op_class->id.type == em_op_class_type_current &&
                memcmp(existing_op_class->id.ruid, ruid, sizeof(mac_address_t)) == 0) {
                break;
            }
        }

        if (existing_index == num_op_class) {
            if (num_op_class >= EM_MAX_OPCLASS) {
                break;
            }
            m_data_model.set_num_op_class(++num_op_class);
        }
        *m_data_model.get_op_class_info(existing_index) = *snapshot_op_class;
    }

    delete radio_snapshot;
    return has_current_radio_channel();
}

bool em_agent_t::send_backhaul_action_frame(uint8_t dest_mac[ETH_ALEN], uint8_t *action_frame, size_t action_frame_len, unsigned int frequency, unsigned int wait_time_ms) {


    const em_bss_info_t *bss_info = m_data_model.get_backhaul_bss_info();
    em_printfout("Sending backhaul station action frame on frequency %d", frequency);
    EM_ASSERT_NOT_NULL(bss_info, false, "No backhaul bsta info found");

    return send_action_frame(dest_mac, action_frame, action_frame_len, bss_info->vap_index, frequency, wait_time_ms);
}


bool em_agent_t::send_action_frame(uint8_t dest_mac[ETH_ALEN], uint8_t *action_frame, size_t action_frame_len, unsigned int frequency, unsigned int wait_time_ms) {


    auto [op_class, channel] = util::em_freq_to_chan(frequency);
    unsigned int op_class_uint = static_cast<unsigned int>(op_class);
    EM_ASSERT_MSG_TRUE(op_class != 0 && channel != 0, false, "Invalid frequency %d, cannot convert", frequency);

    int vap_idx = -1;

    for (unsigned int bss_idx = 0; bss_idx < m_data_model.m_num_bss; bss_idx++) {
        auto bss_info = m_data_model.get_bss_info(bss_idx);
        if (bss_info == nullptr) {
            continue;
        }
        uint8_t* bss_mac = bss_info->bssid.mac;
        // Find opclasses for the BSS
        em_op_class_info_t* op_class_info = m_data_model.get_opclass_info_for_bss(bss_mac, &op_class_uint);
        if (op_class_info == nullptr) {
            continue;
        }
        vap_idx = static_cast<int>(bss_info->vap_index);
        // Found a matching BSS, no need to continue searching
        break;
    }
    if (vap_idx == -1) {
        em_printfout("No matching BSS found for frequency %d, op class %d, channel %d",
                     frequency, op_class, channel);
        return false;
    }

    return send_action_frame(dest_mac, action_frame, action_frame_len, vap_idx, frequency, wait_time_ms);
}

bool em_agent_t::send_action_frame(uint8_t dest_mac[ETH_ALEN], uint8_t *action_frame, size_t action_frame_len, uint8_t vap_idx, unsigned int frequency, unsigned int wait_time_ms) {

    wifi_bus_desc_t *desc = get_bus_descriptor();
    EM_ASSERT_NOT_NULL(desc, false, "descriptor is null");
    EM_ASSERT_NOT_NULL(dest_mac, false, "dest_mac is null");
    EM_ASSERT_NOT_NULL(action_frame, false, "action_frame is null");

    // Allocate memory for the action frame parameters, ieee80211 header and action frame body
    action_frame_params_t *act_frame_params = static_cast<action_frame_params_t *>(calloc(sizeof(action_frame_params_t) + action_frame_len, 1));
    EM_ASSERT_NOT_NULL(act_frame_params, false, "calloc failed");

    act_frame_params->ap_index = vap_idx;
    memcpy(act_frame_params->dest_addr, dest_mac, ETH_ALEN);
    act_frame_params->frequency = frequency;

    act_frame_params->wait_time_ms = wait_time_ms;

    act_frame_params->frame_len = action_frame_len;
    memcpy(act_frame_params->frame_data, action_frame, action_frame_len);

    raw_data_t raw_act_frame;
    memset(&raw_act_frame, 0, sizeof(raw_data_t));
    raw_act_frame.raw_data.bytes = reinterpret_cast<uint8_t *>(act_frame_params);
    raw_act_frame.raw_data_len = sizeof(action_frame_params_t) + action_frame_len;
    raw_act_frame.data_type = bus_data_type_bytes;

    
    char path[100] = {0};
    snprintf(path, sizeof(path), "Device.WiFi.AccessPoint.%d.RawFrame.Mgmt.Action.Tx", vap_idx+1);
    
    em_printfout("Sending action frame: VAP Idx (%d), Dest (" MACSTRFMT "), Frequency (%d), Dwell Time (%d), Length (%d)", vap_idx, MAC2STR(dest_mac), frequency, wait_time_ms, action_frame_len);
    // Send the action frame
    bus_error_t rc;
    if ((rc = desc->bus_set_fn(&m_bus_hdl, path,  &raw_act_frame)) != 0) {
        printf("%s:%d bus set failed (%d)\n", __func__, __LINE__, rc);
        free(act_frame_params);
        return false;
    }

    free(act_frame_params);
    return true;
}

bool em_agent_t::set_disconnected_steady_state()
{
    
    wifi_bus_desc_t *desc = get_bus_descriptor();
    ASSERT_NOT_NULL(desc, false, "%s:%d descriptor is null\n", __func__, __LINE__);

    raw_data_t empty_arg;
    memset(&empty_arg, 0, sizeof(raw_data_t));
    empty_arg.data_type = bus_data_type_none;
    if (desc->bus_set_fn(&m_bus_hdl, WIFI_SET_DISCONN_STEADY_STATE, &empty_arg)== 0) {
        em_printfout("Set Disconnected Steady State succeeded");
        return true;
    }
    em_printfout("Set Disconnected Steady State failed");
    return false;
}

bool em_agent_t::set_disconnected_scan_none_state()
{
    
    wifi_bus_desc_t *desc = get_bus_descriptor();
    ASSERT_NOT_NULL(desc, false, "%s:%d descriptor is null\n", __func__, __LINE__);

    raw_data_t empty_arg;
    memset(&empty_arg, 0, sizeof(raw_data_t));
    empty_arg.data_type = bus_data_type_none;
    if (desc->bus_set_fn(&m_bus_hdl, WIFI_SET_DISCONN_SCAN_NONE_STATE, &empty_arg)== 0) {
        em_printfout("Set Disconnected Scan None succeeded");
        return true;
    }
    em_printfout("Set Disconnected Scan None failed");
    return false;
}

bool em_agent_t::can_onboard_additional_aps()
{
    // XXX: TODO: Real business logic!
    return true;
}

void em_agent_t::input_listener()
{
    wifi_bus_desc_t *desc;
    dm_easy_mesh_t dm;
    raw_data_t data;
    int num_retry = 0;
    bus_error_t bus_error_val;
    char service_name[] = "EasyMesh_service_agent";

    bus_init(&m_bus_hdl);

    if((desc = get_bus_descriptor()) == NULL) {
        em_printfout("Error: descriptor is null");
    }

    if (desc->bus_open_fn(&m_bus_hdl, service_name) != 0) {
        em_printfout("Error: bus open failed");
        return;
    }

    em_printfout("bus open success");

    load_em_plus_cfg();
    fill_extended_device_info();

    // OneWifi serves Init_dml before its monitor is up; wait for it to avoid an empty radio/BSS config
    int monitor_retry = 0;
    while (true) {
        raw_data_t monitor_data = {};
        bus_error_val = desc->bus_data_get_fn(&m_bus_hdl, WIFI_EM_MONITOR_DONE, &monitor_data);
        bool monitor_done = (bus_error_val == bus_error_success) &&
            (monitor_data.data_type == bus_data_type_boolean) && monitor_data.raw_data.b;
        if (bus_error_val == bus_error_success && monitor_data.data_type != bus_data_type_boolean &&
            monitor_data.raw_data.bytes != nullptr) {
            desc->bus_data_free_fn(&monitor_data);
        }
        if (monitor_done) {
            break;
        }
        monitor_retry++;
        em_printfout("OneWifi monitor not ready (err: %d), retrying %d", bus_error_val, monitor_retry);
        usleep(RETRY_SLEEP_INTERVAL_IN_MS * 1000);
    }
    em_printfout("OneWifi monitor is ready");

    memset(&data, 0, sizeof(raw_data_t));

    em_printfout("Starting DML retrieval for %s", WIFI_WEBCONFIG_INIT_DML_DATA);

    while ((bus_error_val = desc->bus_data_get_fn(&m_bus_hdl, WIFI_WEBCONFIG_INIT_DML_DATA, &data)) != bus_error_success) {
        em_printfout("Error: bus get failed, error: %d", bus_error_val);
		usleep(RETRY_SLEEP_INTERVAL_IN_MS * EM_SEC_TO_MSEC);
		num_retry++;
		em_printfout("retrying %d", num_retry);

        if (num_retry % 5 == 0) {
            if (access(EM_CFG_FILE, F_OK) != -1) {
                em_printfout("Check that OneWifi is running.");
            } else {
                em_printfout("%s does not exist; it is created by the platform service start-up script", EM_CFG_FILE);
            }
        }
    }
    em_printfout("Received data:\r\n%s\r\n", reinterpret_cast<char *>(data.raw_data.bytes));

    g_agent.io_process(em_bus_event_type_dev_init, reinterpret_cast<unsigned char *>(data.raw_data.bytes), data.raw_data_len);
    free(data.raw_data.bytes);

    if (desc->bus_event_subs_fn(&m_bus_hdl, WIFI_WEBCONFIG_DOC_DATA_NORTH, reinterpret_cast<void *>(&em_agent_t::onewifi_cb), NULL, 0) != 0) {
        em_printfout("Error: bus get failed");
        return;
    }

    if (desc->bus_event_subs_fn(&m_bus_hdl, WIFI_WEBCONFIG_GET_ASSOC, reinterpret_cast<void *>(&em_agent_t::sta_cb), NULL, 0) != 0) {
        em_printfout("Error: bus get failed");
        return;
    }

    if (desc->bus_event_subs_fn(&m_bus_hdl, "Device.WiFi.EM.STALinkMetricsReport", reinterpret_cast<void *>(&em_agent_t::assoc_stats_cb), NULL, 0) != 0) {
        em_printfout("Error: bus get failed");
        return;
    }

    if (desc->bus_event_subs_fn(&m_bus_hdl, WIFI_EM_CHANNEL_SCAN_REPORT, reinterpret_cast<void *>(&em_agent_t::channel_scan_cb), NULL, 0) != 0) {
        em_printfout("Error: bus get failed");
        return;
    }

    if (desc->bus_event_subs_fn(&m_bus_hdl, "Device.WiFi.EM.BeaconReport", reinterpret_cast<void *>(&em_agent_t::beacon_report_cb), NULL, 0) != 0) {
        em_printfout("Error: bus get failed");
        return;
    }

    if (desc->bus_event_subs_fn(&m_bus_hdl, "Device.WiFi.EM.AssociationStatus", reinterpret_cast<void *>(&em_agent_t::association_status_cb), nullptr, 0) != 0) {
        em_printfout("Error: Failed to subscribe to 'Device.WiFi.EM.AssociationStatus'");
        return;
    }

    if (desc->bus_event_subs_fn(&m_bus_hdl, WIFI_EM_FAILED_CONNECTION, reinterpret_cast<void *>(&em_agent_t::failed_conn_cb), nullptr, 0) != 0) {
        em_printfout("Warning: Failed to subscribe to '" WIFI_EM_FAILED_CONNECTION "', Failed Connection reporting unavailable");
    }

    if (desc->bus_event_subs_fn(&m_bus_hdl, WIFI_EM_CLIENT_DISASSOC_STATS, reinterpret_cast<void *>(&em_agent_t::client_disassoc_stats_cb), nullptr, 0) != 0) {
        em_printfout("Warning: Failed to subscribe to '" WIFI_EM_CLIENT_DISASSOC_STATS "', Client Disassociation Stats reporting unavailable");
    }

    if (desc->bus_event_subs_fn(&m_bus_hdl, "Device.WiFi.EC.BSSInfo", reinterpret_cast<void *>(&em_agent_t::bss_info_cb), nullptr, 0) != 0) {
        em_printfout("Error: Failed to subscribe to 'Device.WiFi.EC.BSSInfo', dynamic DPP channel list for Reconfiguration Announcement is not available");
        // This is fine, not a fatal error
    }

    if (desc->bus_event_subs_fn(&m_bus_hdl, "Device.WiFi.EM.APMetricsReport", reinterpret_cast<void *>(&em_agent_t::report_cb), NULL, 0) != 0) {
        em_printfout("Error: bus get failed");
        return;
    }

    if (desc->bus_event_subs_fn(&m_bus_hdl,  WIFI_QUALITY_LINKREPORT, reinterpret_cast<void *>(&em_agent_t::report_cb), NULL, 0) != 0) {
        em_printfout("Error: bus get failed");
        return;
    }

   if(desc->bus_event_subs_fn(&m_bus_hdl, "Device.WiFi.CSABeaconFrameRecieved", reinterpret_cast<void *>(&em_agent_t::mgmt_csa_beacon_frame_cb), NULL, 0) != 0) {
        em_printfout("Error: bus get failed");
        return;
    }

   if(desc->bus_event_subs_fn(&m_bus_hdl, "Device.WiFi.EM.NaStaResponse", (void *)&em_agent_t::unassoc_sta_link_metrics_cb, NULL, 0) != 0) {
        printf("%s:%d bus get failed\n",__func__,__LINE__);
        return;
    }

    em_get_ext_hooks()->on_bus_ready(&m_bus_hdl, desc);

    io(NULL);
}

bool em_agent_t::request_runtime_tx_power(const unsigned char *ruid, int *tx_power)
{
    if (ruid == nullptr || tx_power == nullptr) {
        return false;
    }

    wifi_bus_desc_t *desc = get_bus_descriptor();
    if (desc == nullptr || desc->bus_data_get_fn == nullptr ||
        desc->bus_data_free_fn == nullptr) {
        em_printfout("Cannot GET refreshed transmit power: bus descriptor unavailable");
        return false;
    }

    if (pthread_mutex_lock(&m_tx_power_mutex) != 0) {
        em_printfout("Failed to lock transmit power GET mutex");
        return false;
    }

    raw_data_t data = {};
    bus_error_t status = desc->bus_data_get_fn(&m_bus_hdl, WIFI_EM_GET_TX_POWER, &data);
    if (pthread_mutex_unlock(&m_tx_power_mutex) != 0) {
        if (data.raw_data.bytes != nullptr) {
            desc->bus_data_free_fn(&data);
        }
        em_printfout("Failed to unlock transmit power GET mutex");
        return false;
    }

    if (status != bus_error_success) {
        em_printfout("Transmit power GET failed for %s, error: %d",
            WIFI_EM_GET_TX_POWER, status);
        if (data.raw_data.bytes != nullptr) {
            desc->bus_data_free_fn(&data);
        }
        return false;
    }

    em_tx_power_response_t tx_power_response = {};
    bool response_valid = get_tx_power_snapshot(data, &tx_power_response);
    if (data.raw_data.bytes != nullptr) {
        desc->bus_data_free_fn(&data);
    }
    if (!response_valid) {
        em_printfout("Transmit power snapshot from %s is invalid", WIFI_EM_GET_TX_POWER);
        return false;
    }

    for (uint32_t i = 0; i < tx_power_response.radio_count; i++) {
        if (memcmp(tx_power_response.radios[i].ruid, ruid, sizeof(mac_address_t)) == 0) {
            *tx_power = static_cast<int>(tx_power_response.radios[i].tx_power);
            return true;
        }
    }

    em_printfout("Transmit power snapshot from %s does not include %s",
        WIFI_EM_GET_TX_POWER, util::mac_to_string(ruid).c_str());
    return false;

}

bool em_agent_t::get_tx_power_snapshot(const raw_data_t &data, em_tx_power_response_t *response)
{

    if (response == nullptr || data.data_type != bus_data_type_bytes ||
        data.raw_data.bytes == nullptr ||
        data.raw_data_len < offsetof(em_tx_power_response_t, radios)) {
        return false;
    }

    uint32_t radio_count = 0;
    memcpy(&radio_count, data.raw_data.bytes, sizeof(radio_count));
    if (radio_count == 0 || radio_count > EM_MAX_RADIO_PER_AGENT) {
        return false;
    }
    size_t response_len = offsetof(em_tx_power_response_t, radios) +
        radio_count * sizeof(response->radios[0]);
    if (data.raw_data_len != response_len) {
        return false;
    }

    memset(response, 0, sizeof(*response));
    memcpy(response, data.raw_data.bytes, response_len);
    for (uint32_t i = 0; i < response->radio_count; i++) {
        if (response->radios[i].tx_power < INT8_MIN ||
            response->radios[i].tx_power > INT8_MAX) {
            return false;
        }
    }

    return true;
}

int em_agent_t::unassoc_sta_link_metrics_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    (void)event_name;
    (void)userData;

    if ((data == NULL) || (data->value.raw_data.bytes == NULL))
    {
        em_printfout("%s:%d invalid input", __func__,  __LINE__);
        return -1;
    }

    cJSON *json = cJSON_Parse((const char *)data->value.raw_data.bytes);

    if (json == NULL) {
        em_printfout("%s:%d JSON parse failed",  __func__,  __LINE__);
        return -1;
    }

    cJSON *subdoc_name = cJSON_GetObjectItemCaseSensitive(json, "SubDocName");

    if ((subdoc_name == NULL) || (!cJSON_IsString(subdoc_name))) {
        em_printfout("%s:%d SubDocName missing", __func__,  __LINE__);
        cJSON_Delete(json);
        return -1;
    }

    if (strcmp(subdoc_name->valuestring, "UnassocStaQuery") != 0) {
        em_printfout("%s:%d unexpected SubDocName=%s",__func__, __LINE__, subdoc_name->valuestring);
        cJSON_Delete(json);
        return -1;
    }

    cJSON *resp = cJSON_GetObjectItemCaseSensitive(json, "UnassociatedSTALinkMetricsResponse");
    if ((resp == NULL) || (!cJSON_IsObject(resp))) {
        em_printfout("%s:%d response array missing",__func__,__LINE__);
        cJSON_Delete(json);
        return -1;
    }

    char *str = cJSON_Print(json);
    if (str != NULL) {
        em_printfout("===== UNASSOC RESPONSE =====\n%s\n", str);
        free(str);
    }

    g_agent.io_process(em_bus_event_type_unassoc_sta_result, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes),
                                                                               data->value.raw_data_len);
    cJSON_Delete(json);

    return 1;
}

int em_agent_t::bss_info_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    if (data == nullptr) {
        em_printfout("NULL data from OneWifi callback!");
        return -1;
    }
    g_agent.io_process(em_bus_event_type_bss_info, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);
    return 1;
}

int em_agent_t::association_status_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    if (data == nullptr) {
        em_printfout("NULL data from OneWiFi callback!");
        return -1;
    }
    g_agent.io_process(em_bus_event_type_assoc_status, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);
    return 1;
}

int em_agent_t::failed_conn_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    if (data == nullptr) {
        em_printfout("NULL data from OneWiFi failed connection callback!");
        return -1;
    }
    g_agent.io_process(em_bus_event_type_failed_conn, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);
    return 1;
}

int em_agent_t::client_disassoc_stats_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    if (data == nullptr || data->value.raw_data.bytes == nullptr) {
        em_printfout("NULL data from OneWiFi client disassoc stats callback!");
        return -1;
    }
    /* io_process() copies the payload into an event buffer of EM_MAX_EVENT_DATA_LEN bytes. */
    if (data->value.raw_data_len == 0 || data->value.raw_data_len > EM_MAX_EVENT_DATA_LEN) {
        em_printfout("Client disassoc stats payload of %u bytes dropped", data->value.raw_data_len);
        return -1;
    }
    g_agent.io_process(em_bus_event_type_client_disassoc_stats, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);
    return 1;
}

int em_agent_t::channel_scan_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    (void)userData;
    cJSON *json, *channel_stats_arr;

    json = cJSON_Parse(reinterpret_cast<const char *>(data->value.raw_data.bytes));
    if (json != NULL) {
        channel_stats_arr = cJSON_GetObjectItem(json, "ChannelScanResponse");
        if ((channel_stats_arr == NULL) && (cJSON_IsObject(channel_stats_arr) == false)) {
            cJSON_Delete(json);
            return -1;
        }
        if (cJSON_IsArray(channel_stats_arr) && cJSON_GetArraySize(channel_stats_arr) == 0) {
            cJSON_Delete(json);
            return -1;
        }
        cJSON_Delete(json);
    }

    g_agent.io_process(em_bus_event_type_scan_result, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);

    return 1;
}

int em_agent_t::report_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    //em_printfout("Received Frame data for event [%s] and data :\n%s", event_name, data->value.raw_data.bytes);
    (void)userData;

    if (strncmp(event_name, "Device.WiFi.EM.APMetricsReport", sizeof("Device.WiFi.EM.APMetricsReport"))==0) {
        g_agent.io_process(em_bus_event_type_ap_metrics_report, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);
    } else if (strncmp(event_name, WIFI_QUALITY_LINKREPORT, sizeof(WIFI_QUALITY_LINKREPORT))==0) {
        cJSON *json = cJSON_Parse(reinterpret_cast<const char *>(data->value.raw_data.bytes));
        if (json != NULL) {
            cJSON *link_report_arr;
            cJSON *subdoc_name = cJSON_GetObjectItemCaseSensitive(json, "SubDocName");
            if ((strcmp(subdoc_name->valuestring, "LinkReport") == 0)) {
                //em_printfout("Found SubDocName: LinkReport");
                link_report_arr = cJSON_GetObjectItem(json, "LinkReport");
                if ((link_report_arr == NULL) && (cJSON_IsObject(link_report_arr) == false)) {
                    cJSON_Delete(json);
                    return 0;
                }
                if (cJSON_IsArray(link_report_arr) && cJSON_GetArraySize(link_report_arr) == 0) {
                    //em_printfout("LinkReport is NULL");
                    cJSON_Delete(json);
                    return -1;
                }
                //em_printfout("Received Frame data for event [%s] and data :\n%s", event_name, data->value.raw_data.bytes);
            }
            cJSON_Delete(json);
        }
        //g_agent.io_process(em_bus_event_type_link_quality_report, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);
    }

    return 0;
}

int em_agent_t::beacon_report_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    //printf("%s:%d Received Frame data for event [%s] and data :\n%s\n", __func__, __LINE__, event_name, data->value.raw_data.bytes);
    (void)userData;

    g_agent.io_process(em_bus_event_type_beacon_report, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);

    return 0;
}

int em_agent_t::mgmt_action_frame_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    (void)userData;
    em_printfout("Received Frame data for event [%s] and data of len: %d",event_name, data->value.raw_data_len);

    EM_ASSERT_MSG_TRUE(data != NULL && data->value.raw_data.bytes != NULL && data->value.raw_data_len > 0, -1,
                   "Invalid data in mgmt_action_frame_cb");

    uint8_t* mgmt_frame_data = reinterpret_cast<uint8_t *>(data->value.raw_data.bytes);
    unsigned int mgmt_hdr_len = data->value.raw_data_len;

    // The frequency (and other wifi data) is prepended to the action frame data
    mgmt_frame_data += sizeof(wifi_frame_t);
    mgmt_hdr_len -= sizeof(wifi_frame_t);

    struct ieee80211_mgmt *mgmt_frame = reinterpret_cast<struct ieee80211_mgmt *>(mgmt_frame_data);
    
    //util::print_hex_dump(data->value.raw_data_len, reinterpret_cast<uint8_t *>(data->value.raw_data.bytes));

    //printf("Received Frame data for event %s \n", event_name);
    if (mgmt_frame->u.action.category == WLAN_ACTION_WNM) {
        switch (mgmt_frame->u.action.u.bss_tm_resp.action) {
            case WLAN_WNM_BTM_RESPONSE:
                g_agent.io_process(em_bus_event_type_btm_response, mgmt_frame_data, mgmt_hdr_len);
                return 1;

            case WLAN_WNM_BTM_QUERY:
                g_agent.io_process(em_bus_event_type_btm_query, mgmt_frame_data, mgmt_hdr_len);
                return 1;
            default:
                break;
        }
    }

    if (mgmt_frame->u.action.u.vs_public_action.action == WLAN_PA_VENDOR_SPECIFIC) {
        // printf("Received Vendor Specific Public Action Frame\n");
        uint8_t wfa_oui[3] = {0x50, 0x6F, 0x9A};
        if (!memcmp(mgmt_frame->u.action.u.vs_public_action.oui, wfa_oui, sizeof(wfa_oui))){
            // Push WFA action frame back to main thread
            // Push all data to pass frequency as well
            g_agent.io_process(em_bus_event_type_recv_wfa_action_frame, reinterpret_cast<uint8_t*>(data->value.raw_data.bytes), data->value.raw_data_len);
        }
    }

    if (mgmt_frame->u.action.u.public_action.action >= WLAN_PA_GAS_INITIAL_REQ &&
        mgmt_frame->u.action.u.public_action.action <= WLAN_PA_GAS_COMEBACK_RESP) {
        printf("%s:%d: GAS frame rx'd\n", __func__, __LINE__);
        g_agent.io_process(em_bus_event_type_recv_gas_frame, mgmt_frame_data, mgmt_hdr_len);
    }

    return 0;
}

int em_agent_t::assoc_stats_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    (void)userData;
    //printf("%s:%d recv data:\r\n%s\r\n", __func__, __LINE__, reinterpret_cast<char *>(data->value.raw_data.bytes));
    cJSON *json, *assoc_stats_arr;

    json = cJSON_Parse(reinterpret_cast<const char *>(data->value.raw_data.bytes));
    if (json != NULL) {
        cJSON *subdoc_name = cJSON_GetObjectItemCaseSensitive(json, "SubDocName");
        if ((strcmp(subdoc_name->valuestring, "Easymesh STA link metrics") == 0)) {
            printf("%s:%d Found SubDocName: Easymesh STA link metrics\n", __func__, __LINE__);
        } else if ((strcmp(subdoc_name->valuestring, "AssociatedDeviceStats") == 0)) {
            printf("%s:%d Found SubDocName: AssociatedDeviceStats\n", __func__, __LINE__);
            assoc_stats_arr = cJSON_GetObjectItem(json, "AssociatedDeviceStats");
            if ((assoc_stats_arr == NULL) && (cJSON_IsObject(assoc_stats_arr) == false)) {
                cJSON_Delete(json);
                return -1;
            }
            if (cJSON_IsArray(assoc_stats_arr) && cJSON_GetArraySize(assoc_stats_arr) == 0) {
                printf("%s:%d AssociatedDeviceStats is NULL\n", __func__, __LINE__);
                cJSON_Delete(json);
                return -1;
            }
        }
    }

    g_agent.io_process(em_bus_event_type_sta_link_metrics, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);
    cJSON_Delete(json);

    return 1;
}

void em_agent_t::sta_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    (void)userData;
    //printf("%s:%d Recv data from onewifi:\r\n%s\r\n", __func__, __LINE__, reinterpret_cast<char *>(data->value.raw_data.bytes));
    pthread_mutex_lock(&g_agent.m_sta_list_mutex);
    g_agent.m_sta_list_events++;
    g_agent.io_process(em_bus_event_type_sta_list, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);
    pthread_mutex_unlock(&g_agent.m_sta_list_mutex);

}

void em_agent_t::onewifi_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
        (void)userData;
	const char *json_data = reinterpret_cast<char *>(data->value.raw_data.bytes);
	cJSON *json = cJSON_Parse(json_data);

	//printf("%s:%dRecv data from onewifi:\r\n%s\r\n", __func__, __LINE__, reinterpret_cast<char *>(data->value.raw_data.bytes));

	if (json == NULL) {
		em_printfout("Error parsing JSON");
        return;
	}
    cJSON *subdoc_name = cJSON_GetObjectItemCaseSensitive(json, "SubDocName");
    if (!cJSON_IsString(subdoc_name) || (subdoc_name->valuestring == NULL)) {
        cJSON_Delete(json);
        return;
    }

    em_printfout("Found SubDocName: %s", subdoc_name->valuestring);
    if ((strcmp(subdoc_name->valuestring, "private") == 0) || (strcmp(subdoc_name->valuestring, "Vap_6G") == 0) ||
        (strcmp(subdoc_name->valuestring, "Vap_5G") == 0) || (strcmp(subdoc_name->valuestring, "Vap_2.4G") == 0)) {
        g_agent.io_process(em_bus_event_type_onewifi_private_cb, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);

    } else if ((strcmp(subdoc_name->valuestring, "radio") == 0) || (strcmp(subdoc_name->valuestring, "radio_6G") == 0) ||
        (strcmp(subdoc_name->valuestring, "radio_5G") == 0) || (strcmp(subdoc_name->valuestring, "radio_2.4G") == 0)) {
        g_agent.io_process(em_bus_event_type_onewifi_radio_cb, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);

    } else if ((strcmp(subdoc_name->valuestring, "mesh_sta") == 0) || 
               (strcmp(subdoc_name->valuestring, "mesh backhaul sta") == 0)) {
        g_agent.io_process(em_bus_event_type_onewifi_mesh_sta_cb, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);

    } else {
        em_printfout("SubDocName (%s) not matching private, mesh_sta, or radio", subdoc_name->valuestring);
    }

    cJSON_Delete(json);

}

int em_agent_t::mgmt_csa_beacon_frame_cb(char *event_name, bus_data_prop_t *data, void *userData)
{
    printf("%s:%d Received Frame data for event [%s] and data of len:\n%d\n", __func__, __LINE__, event_name, data->value.raw_data_len);

    g_agent.io_process(em_bus_event_type_recv_csa_beacon_frame, reinterpret_cast<unsigned char *>(data->value.raw_data.bytes), data->value.raw_data_len);
    return 1;
}

int em_agent_t::data_model_init(const char *data_model_path)
{
    if (data_model_path != NULL) {
        snprintf(m_data_model_path, sizeof(m_data_model_path), "%s", data_model_path);
    } else {
        m_data_model_path[0] = 0;
    }

    if (m_data_model.init() != 0) {
        printf("%s:%d: data model init failed\n", __func__, __LINE__);
        return -1;
    }

    m_agent_cmd = new em_cmd_agent_t();

    return 0;
}

int em_agent_t::orch_init()
{
    m_orch = new em_orch_agent_t(this);
    return 0;
}

em_t *em_agent_t::find_em_for_msg_type(unsigned char *data, unsigned int len, em_t *al_em)
{
    em_raw_hdr_t *hdr;
    em_cmdu_t *cmdu;
    em_freq_band_t band = em_freq_band_unknown;
    dm_easy_mesh_t *dm;
    em_t *em = NULL;
    mac_address_t ruid;
    mac_addr_str_t mac_str1, mac_str2;
    bssid_t bss_mac;
    bool found = false;
    em_string_t al_mac_str;
    em_bss_info_t *em_bss = NULL;
    unsigned int i = 0, j = 0;
    mac_addr_t fallback_ruid;

    assert(len > ((sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))));
    if (len < ((sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)))) {
        return NULL;
    }
   
    hdr = reinterpret_cast<em_raw_hdr_t *>(data);

    if (hdr->type != htons(ETH_P_1905)) {
        return NULL;
    }
   
    cmdu = reinterpret_cast<em_cmdu_t *>(data + sizeof(em_raw_hdr_t));

    switch (htons(cmdu->type)) {
	case em_msg_type_autoconf_resp:
		found = false;
		if (em_msg_t(data + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)),
				len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_freq_band(&band) == false) {
			printf("%s:%d: Could not find frequency band\n", __func__, __LINE__);
			return NULL;
		}

        if (is_agent_dpp_onboarding()){
            return al_em;
        }

		em = static_cast<em_t *>(hash_map_get_first(m_em_map));
		while (em != NULL) {
			if (!(em->is_al_interface_em())) {
				if (em->is_matching_freq_band(&band) == true) {
					if ((em->get_state() != em_state_agent_autoconfig_renew_pending) && (em->get_state() !=em_state_agent_wsc_m2_pending) && 
                        (em->get_state() != em_state_agent_owconfig_pending) && (em->get_state() != em_state_agent_1905_securing) &&
                        (em->get_state() != em_state_agent_wsc_m2_processed)) {
						found = true;
						break;
					} else {
						printf("%s:%d: Found matching band%d but incorrect em state %d\n", __func__, __LINE__, band, em->get_state());
					}
				}
			}
			em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
		}
		if (found == false) {
			printf("%s:%d: Could not find em with matching band%d and expected state \n", __func__, __LINE__, band);
			return NULL;
		}

		break;
	case em_msg_type_autoconf_renew:
		found = false;
		if (em_msg_t(data + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)),
				len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_freq_band(&band) == false) {
			em_printfout("Could not find frequency band");
			return NULL;
		}

		if (em_msg_t(data + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)),
			len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_al_mac_address(ruid) == false) {
			em_printfout("Could not find AL MAC for em_msg_type_autoconf_renew");
			return NULL;
		}
		dm_easy_mesh_t::macbytes_to_string(ruid, al_mac_str);

		em = static_cast<em_t *>(hash_map_get_first(m_em_map));
		while (em != NULL) {
			if (!(em->is_al_interface_em())) {
				if (em->get_data_model() != NULL) {
					mac_address_t ctrl_al_mac = {0};
					unsigned char *ctrl_mac_ptr = em->get_data_model()->get_ctrl_al_interface_mac();
					if (ctrl_mac_ptr != NULL) {
						memcpy(ctrl_al_mac, ctrl_mac_ptr, sizeof(mac_address_t));
					}
					mac_address_t zero_mac = {0};
					// Check if the controller AL MAC is not zero and does not match the received AL MAC
					if ((memcmp(ctrl_al_mac, zero_mac, sizeof(mac_address_t)) != 0) &&
					    (memcmp(ruid, ctrl_al_mac, sizeof(mac_address_t)) != 0)) {
						dm_easy_mesh_t::macbytes_to_string(ctrl_al_mac, mac_str2);
						em_printfout("Received AL MAC %s does not match previously connected controller AL MAC %s", al_mac_str, mac_str2);
						em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
						//TODO : Need to check do we really need to check for next radio if match fails!
						continue;
					}
				}
				if (em->is_matching_freq_band(&band) == true) {
					/* Accept renew in owconfig_pending too: the apply confirmation
					 * never arrived and renew is the mechanism to recover that. */
					if ((em->get_state() != em_state_agent_autoconfig_renew_pending) &&
					    (em->get_state() != em_state_agent_wsc_m2_pending) &&
					    (em->get_state() != em_state_agent_wsc_m2_processed)) {
						em_printfout("Found matching band %d for autoconfig renew request, received controller AL MAC is %s", band, al_mac_str);
						found = true;
						break;
					} else {
						em_printfout("Found matching band %d but incorrect em state %d", band, em->get_state());
						return NULL;
					}
				}
			}
			em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
		}
		if (found == false) {
			em_printfout("Could not find em with matching band %d and expected state", band);
			return NULL;
		}
		break;
		case em_msg_type_autoconf_wsc:
			if (em_msg_t(data + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)),
                	len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_radio_id(&ruid) == false) {
				return NULL;
			}

			dm_easy_mesh_t::macbytes_to_string(ruid, mac_str1);
         if ((em = static_cast<em_t *>(hash_map_get(m_em_map, mac_str1))) != NULL) {
            	printf("%s:%d: Found existing radio:%s\n", __func__, __LINE__, mac_str1);
        	} else {
				return NULL;
			}
			break;

        case em_msg_type_ap_cap_query:
        case em_msg_type_topo_query:
        case em_msg_type_channel_pref_query:
            em_string_t al_mac_str;
            dm_easy_mesh_t::macbytes_to_string(hdr->dst, al_mac_str);
            strcat(al_mac_str, "_al");
            if ((em = static_cast<em_t *>(hash_map_get(m_em_map, al_mac_str))) != NULL) {
                em_printfout("Received query message, found al_mac agent:%s", al_mac_str);
            } else {
                em_printfout("Discarding query message, al_mac agent:%s not found",
                    al_mac_str);
                return NULL;
            }
            break;

        case em_msg_type_topo_notif:
            break;
		
        case  em_msg_type_channel_sel_req:
            if (em_msg_t(data + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)),
                	len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_radio_id(&ruid) == false) {
                printf("%s:%d: Could not find radio_id for em_msg_type_channel_pref_query\n", __func__, __LINE__);
                return NULL;
            }

            dm_easy_mesh_t::macbytes_to_string(ruid, mac_str1);
            if ((em = static_cast<em_t *>(hash_map_get(m_em_map, mac_str1))) != NULL) {
                if (em->is_al_interface_em() == false) {
                    printf("%s:%d: Received em_msg_type_channel_sel_req, found existing radio:%s\n", __func__, __LINE__, mac_str1);
                } else {
                    return NULL;
                }
            } else {
                printf("%s:%d: Could not find em for em_msg_type_channel_sel_req\n", __func__, __LINE__);
                return NULL;
            }

            break;

        case em_msg_type_channel_sel_rsp:
            printf("%s:%d: Received em_msg_type_channel_sel_resp\n", __func__, __LINE__);
            break;

        case  em_msg_type_client_cap_query:
            if (em_msg_t(data + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)),
                len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_bss_id(&bss_mac) == false) {
                printf("%s:%d: Could not find BSS mac for em_msg_type_client_cap_query\n", __func__, __LINE__);
                return NULL;
            }

            dm_easy_mesh_t::macbytes_to_string(bss_mac, mac_str1);
            if (m_data_model.is_ap_mld_mac(bss_mac) == false) {
                em_printfout("Client cap query bss=%s is not AP-MLD MAC, using direct BSS lookup", mac_str1);
                em = static_cast<em_t *>(hash_map_get_first(m_em_map));
                while (em != NULL) {
                    dm = em->get_data_model();
                    em_bss = dm->get_bss_info_with_mac(bss_mac);
                    if ((em_bss != NULL) &&
                        (memcmp(em_bss->ruid.mac, em->get_radio_interface_mac(), sizeof(bssid_t)) == 0)) {
                        em_printfout("Received client cap query: found radio for bss:%s", mac_str1);
                        break;
                    }
                    em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
                }
            } else {
                em_printfout("Client cap query bss=%s is AP-MLD MAC, resolving to affiliated radio", mac_str1);
                if (m_data_model.resolve_ap_mld_to_fallback_ruid(bss_mac, fallback_ruid)) {
                    dm_easy_mesh_t::macbytes_to_string(fallback_ruid, mac_str2);
                    em = static_cast<em_t *>(hash_map_get(m_em_map, mac_str2));
                    if (em != NULL) {
                        em_printfout("Client cap query AP-MLD bss=%s resolved to radio=%s", mac_str1, mac_str2);
                        break;
                    }
                }
            }
            if(em == NULL){
                dm_easy_mesh_t::macbytes_to_string(bss_mac, mac_str2);
                em_printfout("Received client cap query: Could not find radio:%s of bss:%s", mac_str1, mac_str2);
            }
            break;

        case em_msg_type_client_cap_rprt:
            break;

        case em_msg_type_op_channel_rprt:
            break;

        case em_msg_type_assoc_sta_link_metrics_query:
            printf("\n%s:%d: Rcvd Assoc STA Link Metrics Query\n", __func__, __LINE__);

            em = static_cast<em_t *>(hash_map_get_first(m_em_map));
            while (em != NULL) {
                if ((em->is_al_interface_em() == false)) {
                    break;
                }
                em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
            }
            break;

        case em_msg_type_assoc_sta_link_metrics_rsp:
            printf("%s:%d: Sending Assoc STA Link Metrics response\n", __func__, __LINE__);
            break;

        case em_msg_type_client_steering_req:
            printf("\n%s:%d: Rcvd Client steering request\n", __func__, __LINE__);
            em = static_cast<em_t *>(hash_map_get_first(m_em_map));
            while (em != NULL) {
                if ((em->is_al_interface_em() == false)) {
                    //printf("%s:%d: Found em\n", __func__, __LINE__);
                    break;
                }
                em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
            }
            break;

        case em_msg_type_client_steering_btm_rprt:
            printf("%s:%d: Sending Client BTM REPORT\n", __func__, __LINE__);
            break;

		case em_msg_type_channel_scan_req:
			if (em_msg_t(data + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)),
                	len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_radio_id(&ruid) == false) {
				return NULL;
			}

			dm_easy_mesh_t::macbytes_to_string(ruid, mac_str1);
         if ((em = static_cast<em_t *>(hash_map_get(m_em_map, mac_str1))) == NULL) {
				return NULL;
			}
			
			break;

        case  em_msg_type_ap_mld_config_req:
            printf("%s:%d: Received em_msg_type_ap_mld_config_req\n", __func__, __LINE__);

            em = static_cast<em_t *>(hash_map_get_first(m_em_map));
            while (em != NULL) {
                if ((em->is_al_interface_em() == false)) {
                    //printf("%s:%d: Found em\n", __func__, __LINE__);
                    break;
                }
                em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
            }

            break;
        
        case em_msg_type_autoconf_search:
        case em_msg_type_topo_resp:
        case em_msg_type_channel_pref_rprt:
        case em_msg_type_1905_ack:
        case em_msg_type_map_policy_config_req:
            em = static_cast<em_t *>(hash_map_get_first(m_em_map));
            while (em != NULL) {
                if ((em->is_al_interface_em() == false)) {
                    break;
                }
                em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
            }
            break;

		case em_msg_type_channel_scan_rprt:
        case em_msg_type_beacon_metrics_rsp:
        case em_msg_type_ap_mld_config_resp:
        case em_msg_type_ap_metrics_rsp:
            break;

        case em_msg_type_beacon_metrics_query:
            em = al_em;
            break;
        case em_msg_type_proxied_encap_dpp:
        case em_msg_type_direct_encap_dpp:
        case em_msg_type_chirp_notif:
        case em_msg_type_dpp_cce_ind:
        case em_msg_type_1905_rekey_req:
        case em_msg_type_1905_encap_eapol:
        case em_msg_type_bss_config_rsp:
        case em_msg_type_agent_list:
            em = al_em;
            break;
        case em_msg_type_topo_disc:
            em = NULL;
            break;

        case em_msg_type_bh_sta_cap_query:
            em = static_cast<em_t *>(hash_map_get_first(m_em_map));
            while (em != NULL) {
                if ((em->is_al_interface_em() == true)) {
                    em_printfout("Rcvd bsta cap Query");
                    break;
                }
                em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
            }
            break;

        case em_msg_type_bh_sta_cap_rprt:
            break;

        case em_msg_type_client_assoc_ctrl_req:
            em = static_cast<em_t *>(hash_map_get_first(m_em_map));
            while (em != NULL) {
	        if ((em->is_al_interface_em() == true)) {
	            em_printfout("Rceived client assoc ctrl request from controller");
	            break;
	        }
	        em = static_cast<em_t *>(hash_map_get_next(m_em_map, em));
           }
           break;

        case em_msg_type_steering_complete:
            em_printfout("Received steering complete message");
            break;

        case em_msg_type_unassoc_sta_link_metrics_query:
           em = (em_t *)hash_map_get_first(m_em_map);
           while (em != NULL) {
                if ((em->is_al_interface_em() == false)) {
                    break;
                }
                em = (em_t *)hash_map_get_next(m_em_map, em);
            }
            break;

        case em_msg_type_unassoc_sta_link_metrics_rsp:
            em_printfout("Sending Unassoc STA Link Metrics response");
            break;

        case em_msg_type_bh_steering_req:
        case em_msg_type_bh_steering_rsp:
            em = al_em;
            break;

        default:
            em_printfout("Frame: %d not handled in agent", htons(cmdu->type));
            em = NULL;
            break;	
	}

	return em;
}

bool em_agent_t::agent_output(void *data)
{
    // send configuration to OneWifi after translating
    return true;
}

void em_agent_t::io(void *data, bool input)
{
    em_long_string_t result;

    if (input == true) {
        m_agent_cmd->execute(result);
    } else {
        agent_output(data);
    }
}

void em_agent_t::start_complete()
{

}

bool em_agent_t::update_em_cfg(const mac_address_t al_mac)
{
    static const mac_address_t zero_mac = {0};
    if (memcmp(al_mac, zero_mac, sizeof(mac_address_t)) == 0) {
        em_printfout("Not updating %s, AL MAC is all zeros", EM_CFG_FILE);
        return false;
    }
    const std::string mac_str = util::mac_to_string(al_mac);

    // The file is created by the platform service start-up script, which runs
    // independently of the agent, so wait for it instead of failing at once.
    FILE *fp = fopen(EM_CFG_FILE, "r");
    for (unsigned int retry = 0; (fp == NULL) && (errno == ENOENT) && (retry < EM_CFG_FILE_WAIT_RETRIES); retry++) {
        em_printfout("Waiting for %s to be created by the start-up script, retry %u", EM_CFG_FILE, retry + 1);
        usleep(RETRY_SLEEP_INTERVAL_IN_MS * 1000);
        fp = fopen(EM_CFG_FILE, "r");
    }
    if (fp == NULL) {
        em_util_error_print(EM_STDOUT, "Could not open %s: %s, it is created by the platform service start-up script\n",
            EM_CFG_FILE, strerror(errno));
        return false;
    }
    std::string content;
    char buf[256];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
        content.append(buf, n);
    }

    cJSON *root = cJSON_Parse(content.c_str());
    if (!cJSON_IsObject(root)) {
        em_util_error_print(EM_STDOUT, "Could not parse %s as a JSON object, not overwriting it\n", EM_CFG_FILE);
        cJSON_Delete(root);
        fclose(fp);
        return false;
    }

    cJSON *cur = cJSON_GetObjectItem(root, "AL_MAC_ADDR");
    if (!cJSON_IsString(cur)) {
        em_util_error_print(EM_STDOUT, "%s has no AL_MAC_ADDR string, not updating it\n", EM_CFG_FILE);
        cJSON_Delete(root);
        fclose(fp);
        return false;
    }
    if ((cur->valuestring != NULL) && (strcasecmp(cur->valuestring, mac_str.c_str()) == 0)) {
        cJSON_Delete(root);
        fclose(fp);
        return true;
    }

    cJSON *val = cJSON_CreateString(mac_str.c_str());
    if (val == NULL) {
        cJSON_Delete(root);
        fclose(fp);
        return false;
    }
    cJSON_ReplaceItemInObject(root, "AL_MAC_ADDR", val);

    char *json_str = cJSON_Print(root);
    cJSON_Delete(root);
    if (json_str == NULL) {
        fclose(fp);
        return false;
    }

    // Publish a complete replacement with an atomic rename so readers never see a
    // partial file and a failed update leaves the old file intact.
    std::string out = std::string(json_str) + "\n";
    free(json_str);

    struct stat st;
    if (fstat(fileno(fp), &st) != 0) {
        em_util_error_print(EM_STDOUT, "Could not stat %s: %s\n", EM_CFG_FILE, strerror(errno));
        fclose(fp);
        return false;
    }
    fclose(fp);

    char tmp_path[] = EM_CFG_FILE ".XXXXXX";
    int fd = mkstemp(tmp_path);
    if (fd < 0) {
        em_util_error_print(EM_STDOUT, "Could not create temp file for %s: %s\n", EM_CFG_FILE, strerror(errno));
        return false;
    }

    const char *p = out.c_str();
    size_t left = out.size();
    bool ok = true;
    while (ok && (left > 0)) {
        ssize_t w = write(fd, p, left);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
        } else {
            p += w;
            left -= static_cast<size_t>(w);
        }
    }
    ok = ok && (fchmod(fd, st.st_mode & 07777) == 0) && (fchown(fd, st.st_uid, st.st_gid) == 0);
    ok = ok && (fsync(fd) == 0);
    ok = (close(fd) == 0) && ok;
    ok = ok && (rename(tmp_path, EM_CFG_FILE) == 0);
    if (!ok) {
        em_util_error_print(EM_STDOUT, "Failed to update %s: %s\n", EM_CFG_FILE, strerror(errno));
        unlink(tmp_path);
        return false;
    }

    int dir_fd = open(EM_CFG_DIR, O_RDONLY | O_DIRECTORY);
    if (dir_fd >= 0) {
        fsync(dir_fd);
        close(dir_fd);
    }

    em_printfout("Updated %s with AL_MAC_ADDR %s", EM_CFG_FILE, mac_str.c_str());
    return true;
}

void em_agent_t::load_em_plus_cfg()
{

    m_data_model.get_device_info()->is_emplus_agent = 0;

    FILE *fp = fopen(EM_PLUS_FILE, "r");
    if (fp == NULL) {
        return;
    }

    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return;
    }
    long sz = ftell(fp);
    rewind(fp);

    if (sz <= 0) {
        fclose(fp);
        return;
    }

    char *buf = static_cast<char *>(malloc(static_cast<size_t>(sz) + 1));
    if (buf == NULL) {
        fclose(fp);
        return;
    }
    size_t nread = fread(buf, 1, static_cast<size_t>(sz), fp);
    buf[nread] = '\0';
    fclose(fp);

    cJSON *root = cJSON_Parse(buf);
    free(buf);
    if (root == NULL) {
      return;
    }

    cJSON *item = cJSON_GetObjectItem(root, "EM_Plus");
    if (cJSON_IsBool(item) && cJSON_IsTrue(item)) {
        m_data_model.get_device_info()->is_emplus_agent = 1;
        em_printfout("EM+ agent mode enabled");
    }
    cJSON_Delete(root);
}

/**
 * Boot id from the kernel's per-boot UUID: stable for the boot, changes on reboot, no file of
 * our own to write or protect. Cached after the first read. Folded to 32 bits (FNV-1a) for the
 * TLV's uint32_t field.
 */
static uint32_t get_boot_id()
{
    static const uint32_t boot_id = []() -> uint32_t {
        std::ifstream boot_id_file(EMEX_FILE_BOOT_ID);
        std::string uuid;
        if (!boot_id_file || !std::getline(boot_id_file, uuid) || uuid.empty()) {
            em_printfout("Cannot read file " EMEX_FILE_BOOT_ID ", boot id set to 0");
            return 0;
        }

        uint32_t hash = 2166136261U;
        for (char ch : uuid) {
            unsigned char c = static_cast<unsigned char> (ch);
            if (std::isxdigit(c)) {
                hash = (hash ^ static_cast<uint32_t> (c)) * 16777619U;
            }
        }
        return hash;
    }();

    return boot_id;
}

int em_agent_t::fill_extended_device_info()
{
    em_ext_device_info_t *edi = &m_data_model.get_device_info()->extended_info;

    edi->boot_id = get_boot_id();

    /* Set before the bus lookup, these need no bus access to be valid. */

    /* Set as gateway by default, until it is implemented */
    edi->product_class = emex_product_class_gw;

    /* Set as controller by default, until it is implemented */
    edi->device_role = emex_device_role_controller;

    wifi_bus_desc_t *desc;
    if ((desc = get_bus_descriptor()) == NULL) {
        em_printfout("Error: Descriptor is null");
        return -1;
    }

    raw_data_t data;
    memset(&data, 0, sizeof(raw_data_t));
    bus_error_t bus_rc = desc->bus_data_get_fn(&m_bus_hdl, EMEX_AIRTIES_CLIENT_ID, &data);
    if (bus_rc != bus_error_success) {
        em_printfout("Error: Client ID not found");
    } else if (data.data_type == bus_data_type_string && data.raw_data.bytes != NULL) {
        const char *val = reinterpret_cast<const char *> (data.raw_data.bytes);
        size_t scan = (data.raw_data_len < sizeof(edi->client_id)) ? data.raw_data_len : sizeof(edi->client_id);
        size_t id_len = strnlen(val, scan);

        if (id_len == 0 || id_len > EMEX_MAX_CLIENT_ID_LEN) {
            em_printfout("Error: Client ID has invalid length");
        } else {
            edi->client_id_len = static_cast<unsigned char> (id_len);
            memcpy(edi->client_id, val, id_len);
            edi->client_id[id_len] = '\0';
        }
    } else {
        em_printfout("Error: Client ID has invalid type");
    }
    desc->bus_data_free_fn(&data);

    memset(&data, 0, sizeof(raw_data_t));
    bus_rc = desc->bus_data_get_fn(&m_bus_hdl, EMEX_AIRTIES_CLIENT_SECRET, &data);
    if (bus_rc != bus_error_success) {
        em_printfout("Error: Client Secret not found");
    } else if (data.data_type == bus_data_type_string && data.raw_data.bytes != NULL) {
        const char *val = reinterpret_cast<const char *> (data.raw_data.bytes);
        size_t scan = (data.raw_data_len < sizeof(edi->client_secret)) ? data.raw_data_len : sizeof(edi->client_secret);
        size_t sec_len = strnlen(val, scan);

        if (sec_len == 0 || sec_len > EMEX_MAX_CLIENT_SEC_LEN) {
            em_printfout("Error: Client Secret has invalid length");
        } else {
            edi->client_secret_len = static_cast<unsigned char> (sec_len);
            memcpy(edi->client_secret, val, sec_len);
            edi->client_secret[sec_len] = '\0';
        }
    } else {
        em_printfout("Error: Client Secret has invalid type");
    }
    desc->bus_data_free_fn(&data);

    return 0;
}

bool em_agent_t::try_start_dpp_onboarding()  {
    // Trying to do a cold start, no onboarding at all
    if (!do_start_dpp_onboarding) {
        return false;
    }
    if (m_data_model.get_colocated()){
        printf("%s:%d: Colocated mode is enabled, not starting DPP onboarding\n", __func__, __LINE__);
        return false;
    }

#if 0
    em_bss_info_t* bsta_info = m_data_model.get_bsta_bss_info(); 
    uint8_t* enrollee_mac = bsta_info->ruid.mac;
#else
    // TODO: Temporarily using the backhaul BSS info for enrollee MAC
    // instead of the BSTA until off-channel action frames can be sent from a station.
    em_bss_info_t* bss_info = m_data_model.get_backhaul_bss_info();
    uint8_t* enrollee_mac = bss_info->bssid.mac;
#endif

    if (enrollee_mac == NULL || memcmp(enrollee_mac, ZERO_MAC_ADDR, ETH_ALEN) == 0) {
        printf("%s:%d: Enrollee MAC address is not set, cannot start DPP onboarding\n", __func__, __LINE__);
        return false;
    }

    em_printf("Starting DPP onboarding for enrollee MAC: " MACSTRFMT " (RUID: " MACSTRFMT ")",
              MAC2STR(enrollee_mac), MAC2STR(bss_info->ruid.mac));

    em_t* al_node = get_al_node();
    EM_ASSERT_NOT_NULL(al_node, false, "AL Node is NULL, cannot start DPP onboarding");

    em_op_class_info_t *op_class_info = m_data_model.get_opclass_info_for_bss(bss_info->ruid.mac);
    EM_ASSERT_NOT_NULL(op_class_info, false, "Could not get current op class/channel from radio");

    // Generate new DPP bootstrapping data to ensure correct MAC address is used
    ec_data_t ec_data;
    if (!ec_util::get_dpp_boot_data(&ec_data, enrollee_mac, false, do_regen_dpp_uri, op_class_info)) {
        printf("%s:%d: Failed to get DPP bootstrapping data\n", __func__, __LINE__);
        return false;
    }
    printf("%s:%d: DPP bootstrapping data generated successfully\n", __func__, __LINE__);

    set_disconnected_steady_state();
    
    if (!al_node->get_ec_mgr().enrollee_start_onboarding(false, &ec_data, ethernet_onboarding)){
        printf("%s:%d: DPP onboarding failed to start\n", __func__, __LINE__);
        return false;
    }
    printf("%s:%d: DPP onboarding started successfully\n", __func__, __LINE__);
    return true;
}

void em_agent_t::handle_backhaul_change(em_bus_event_t *evt)
{
    if (evt == nullptr || evt->data_len != sizeof(em_backhaul_interface_notify_t)) {
        em_printfout("EM_BH: invalid event length=%u expected=%zu",
                     evt ? evt->data_len : 0U, sizeof(em_backhaul_interface_notify_t));
        return;
    }

    em_backhaul_interface_notify_t bh = {};
    memcpy(&bh, evt->u.raw_buff, sizeof(bh));

    if (bh.ethernet_backhaul_active) {
        if (memchr(bh.ifname, '\0', sizeof(bh.ifname)) == nullptr || bh.ifname[0] == '\0' ||
            bh.ifindex == 0 || bh.root_port == 0 || bh.port_state != em_stp_monitor_t::STP_FORWARDING ||
            (bh.mac_addr[0] & 0x01)) {
            em_printfout("EM_BH: rejected invalid forwarding root event");
            return;
        }
        constexpr uint8_t zero_mac[ETH_ALEN] = {};
        if (memcmp(bh.mac_addr, zero_mac, ETH_ALEN) == 0) {
            em_printfout("EM_BH: rejected zero MAC for interface=%s", bh.ifname);
            return;
        }
     }

    if (m_eth_backhaul_state_known && m_eth_backhaul_active == bh.ethernet_backhaul_active) {
        em_printfout("EM_BH: duplicate state=%u ignored", bh.ethernet_backhaul_active);
        return;
    }

    m_eth_backhaul_state_known = true;
    m_eth_backhaul_active = bh.ethernet_backhaul_active;
    em_printfout("EM_BH: transition ethernet_active=%u ifname=%s root_port=%u",
                 m_eth_backhaul_active, m_eth_backhaul_active ? bh.ifname : "<none>", bh.root_port);

    const int rc = publish_backhaul_status();
    m_eth_backhaul_delivery_pending = (rc != 1);
    if (rc != 1)
        em_printfout("EM_BH: publish failed rc=%d; retry scheduled", rc);
    else
        em_printfout("EM_BH: status subdoc submitted ethernet_active=%u", m_eth_backhaul_active);
}

int em_agent_t::publish_backhaul_status()
{
    wifi_bus_desc_t *desc = get_bus_descriptor();
    if (desc == nullptr || desc->bus_set_fn == nullptr) {
        em_printfout("EM_BH: bus descriptor unavailable; will retry");
        return -1;
    }

    cJSON *json = cJSON_CreateObject();
    if (json == nullptr)
        return -1;

    bool ok = cJSON_AddStringToObject(json, "Version", "1.0") != nullptr &&
        cJSON_AddStringToObject(json, "SubDocName", "mesh backhaul status") != nullptr &&
        cJSON_AddStringToObject(json, "BackhaulType",
        m_eth_backhaul_active ? "Ethernet" : "Wireless") != nullptr;

    char *wire = ok ? cJSON_PrintUnformatted(json) : nullptr;
    cJSON_Delete(json);
    if (wire == nullptr)
        return -1;

    raw_data_t data = {};
    data.data_type = bus_data_type_string;
    data.raw_data.bytes = wire;

    const size_t length = strlen(wire);
    data.raw_data_len = length;

    const int rc = desc->bus_set_fn(&m_bus_hdl, WIFI_WEBCONFIG_DOC_DATA_SOUTH, &data);
    em_printfout("EM_BH: status publish type=%s rc=%d bytes=%zu", m_eth_backhaul_active ? "Ethernet" : "Wireless", rc, length);
    
    cJSON_free(wire);
    return rc == 0 ? 1 : -1;
}

em_agent_t::em_agent_t()
    : m_orch(nullptr), m_data_model(), m_data_model_path{}, m_agent_cmd(nullptr), m_simulator(), m_bus_hdl{}
{

}

em_agent_t::~em_agent_t()
{
    if (pthread_mutex_destroy(&m_tx_power_mutex) != 0) {
        em_printfout("Failed to destroy transmit power GET mutex");
    }
}
#ifdef AL_SAP
AlServiceAccessPoint* em_agent_t::al_sap_register(const std::string& data_socket_path, const std::string& control_socket_path)
{
    AlServiceAccessPoint* sap = new AlServiceAccessPoint(data_socket_path.c_str(), control_socket_path.c_str());

    AlServiceRegistrationRequest registrationRequest(SAPActivation::SAP_ENABLE, ServiceType::EmAgent);
    sap->serviceAccessPointRegistrationRequest(registrationRequest);

    AlServiceRegistrationResponse registrationResponse = sap->serviceAccessPointRegistrationResponse();

    RegistrationResult result = registrationResponse.getResult();
    if (result == RegistrationResult::SUCCESS) {
        g_al_mac_sap = registrationResponse.getAlMacAddressLocal();
        std::cout << "Registration completed with MAC Address: ";
        for (auto byte : g_al_mac_sap) {
            std::cout << std::hex << static_cast<int>(byte) << " ";
        }
        std::cout << std::dec << std::endl;

        mac_address_t al_mac;
        memcpy(al_mac, g_al_mac_sap.data(), sizeof(mac_address_t));
        if (!update_em_cfg(al_mac)) {
            em_printfout("Failed to store the AL MAC in %s", EM_CFG_FILE);
            delete sap;
            return nullptr;
        }
    } else {
        std::cout << "Registration failed with error: " << static_cast<int>(result) << std::endl;
        delete sap;
        return nullptr;
    }

    return sap;
}
#endif
#ifndef UNIT_TEST
int main(int argc, const char *argv[])
{
    std::vector<std::string> args;
    // Skip the first argument which is the program name
    for (int i = 1; i < argc; i++) {
        args.push_back(argv[i]);
    }

    if ((args.size() == 1) && (args[0] == "--help" || args[0] == "-h")) {
        printf("Usage: %s [data-model-path] [--start-dpp-onboard] [--regen-dpp-uri]\n", argv[0]);
        return 0;
    }

    std::string data_model_path = "";

    for (auto arg : args) {
        if (arg == "--start-dpp-onboard") {
            g_agent.do_start_dpp_onboarding = true;
            continue;
        }
        if (arg == "--regen-dpp-uri") {
            g_agent.do_regen_dpp_uri = true;
            continue;
        }
        if (arg == "--ethernet") {
            g_agent.ethernet_onboarding = true;
            continue;
        }
        if (data_model_path.empty()) {
            data_model_path = arg;
            continue;
        }
        printf("Invalid argument: %s\n", arg.c_str());
        return -1;
    }

    if (!data_model_path.empty()) {
        printf("Using data model path: %s\n", data_model_path.c_str());
    }

    if (g_agent.init(data_model_path.empty() ? NULL : data_model_path.c_str()) == 0) {
#ifdef AL_SAP
    g_sap = g_agent.al_sap_register();
    if (nullptr == g_sap) {
        em_printfout("AL SAP registration failed, exiting");
        return -1;
    }
#endif
        g_agent.start();
    }

    return 0;
}
#endif
