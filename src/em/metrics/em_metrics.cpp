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
#include <stdlib.h>
#include <errno.h>
#include <assert.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/filter.h>
#include <netinet/ether.h>
#include <netpacket/packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/time.h>
#include <unistd.h>
#include <pthread.h>
#include <openssl/rand.h>
#include "em_metrics.h"
#include "em_eth.h"
#include "em_msg.h"
#include "dm_easy_mesh.h"
#include "em_cmd.h"
#include "util.h"
#include "em.h"
#include "em_mgr.h"
#include "em_cmd_exec.h"
#include "dm_easy_mesh_agent.h"
#include "em_cmd_unassoc_sta_query.h"
#include <algorithm>
#include <string>
#include <vector>

int em_metrics_t::handle_assoc_sta_link_metrics_tlv(unsigned char *buff,
                                                    unsigned int tlv_len)
{
    em_assoc_sta_link_metrics_t *sta_metrics;
    em_assoc_link_metrics_t *metrics;
    dm_sta_t sta;
    unsigned int i;
    dm_easy_mesh_t *dm;

    if (buff == NULL || tlv_len == 0 || tlv_len < 7) {
        return -1;
    }

    dm = get_data_model();
    if (dm == NULL) {
        em_printfout("Associated STA Link Metrics TLV has no data model");
        return -1;
    }

    sta_metrics = reinterpret_cast<em_assoc_sta_link_metrics_t *>(buff);

    unsigned int k = sta_metrics->num_bssids;
    unsigned int expected_len = 7 + (k * sizeof(em_assoc_link_metrics_t));

    if (tlv_len != expected_len) {
        return -1;
    }

    for (i = 0; i < sta_metrics->num_bssids; i++) {
        metrics = &sta_metrics->assoc_link_metrics[i];
        if (!dm->apply_sta_link_metrics(sta_metrics->sta_mac, *metrics, &sta)) {
            em_printfout("Skipping Associated STA Link Metrics: no row/mapping for STA %s BSSID %s",
                util::mac_to_string(sta_metrics->sta_mac).c_str(),
                util::mac_to_string(metrics->bssid).c_str());
            continue;
        }

        // RCPI-based beacon query trigger: if STA supports 802.11k beacon measurement
        // and its RCPI is below the configured steering threshold, request a beacon report.
        if (sta.m_sta_info.rcpi == 0 || !sta.m_sta_info.associated) {
            continue;
        }

        if (sta.supports_beacon_measurement() == false) {
            continue;
        }
        // Find the radio this BSS belongs to and check its RCPI threshold
        dm_radio_t *radio = NULL;
        for (unsigned int b = 0; b < dm->get_num_bss(); b++) {
            if (memcmp(dm->m_bss[b].m_bss_info.bssid.mac, metrics->bssid, sizeof(mac_address_t)) == 0) {
                radio = dm->get_radio(dm->m_bss[b].m_bss_info.id.ruid);
                break;
            }
        }
        if (radio != NULL) {
            em_radio_info_t *radio_info = radio->get_radio_info();
            unsigned int threshold = (radio_info != NULL) ? radio_info->rcpi_steering_threshold : 0;
            if (threshold > 0 && sta.m_sta_info.rcpi < static_cast<unsigned char>(threshold)) {
                em_printfout("STA %s RCPI=%u below threshold=%u, triggering beacon query",
                    util::mac_to_string(sta.m_sta_info.id).c_str(),
                    sta.m_sta_info.rcpi, threshold);
                send_beacon_metrics_query(sta.m_sta_info.id, sta.m_sta_info.bssid);
            }
        }
    }

    return 0;
}

int em_metrics_t::handle_assoc_sta_ext_link_metrics_tlv(unsigned char *buff, unsigned int tlv_len)
{
    em_assoc_sta_ext_link_metrics_t	*sta_metrics;
    em_assoc_ext_link_metrics_t *metrics;
    unsigned int i;
    dm_easy_mesh_t  *dm;

    if (buff == NULL || tlv_len == 0 || tlv_len < 7) {
            printf("Invalid input: null buffer or invalid tlv_len=%u\n", tlv_len);
            return -1;
    }

    dm = get_data_model();

    sta_metrics = reinterpret_cast<em_assoc_sta_ext_link_metrics_t *> (buff);

    unsigned int k = sta_metrics->num_bssids;
    unsigned int expected_len = offsetof(em_assoc_sta_ext_link_metrics_t, assoc_ext_link_metrics) + (k * sizeof(em_assoc_ext_link_metrics_t));

    if (tlv_len != expected_len) {
            return -1;
    }

    for (i = 0; i < sta_metrics->num_bssids; i++) {
        metrics	= &sta_metrics->assoc_ext_link_metrics[i];
        if (!dm->apply_sta_link_metrics(sta_metrics->sta_mac, *metrics)) {
            em_printfout("Skipping Associated STA Extended Link Metrics: no row/mapping for STA %s BSSID %s",
                util::mac_to_string(sta_metrics->sta_mac).c_str(),
                util::mac_to_string(metrics->bssid).c_str());
            continue;
        }
    }

    return 0;
}

int em_metrics_t::handle_assoc_sta_vendor_link_metrics_tlv(unsigned char *buff,
                                                           unsigned int len,
                                                           bool *first_client_type_seen)
{
    em_vendor_specific_t *vendor_metrics = reinterpret_cast<em_vendor_specific_t *> (buff);
    // vendor_metrics->data layout: [attr_id (1 byte)][vendor_data...]
    unsigned char *vendor_data = vendor_metrics->data + sizeof(unsigned char);
    em_assoc_sta_vendor_link_metrics_t *sta_metrics;
    dm_sta_t *sta = NULL;
    dm_easy_mesh_t  *dm;
    size_t client_type_len;

    if ((len < EM_VENDOR_OUI_SIZE + sizeof(unsigned char) + sizeof(em_assoc_sta_vendor_link_metrics_t)) ||
        (memcmp(vendor_metrics->vendor_oui, comcast_vendor_oui, EM_VENDOR_OUI_SIZE) != 0)) {
        return 0;
    }

    dm = get_data_model();
    sta_metrics = reinterpret_cast<em_assoc_sta_vendor_link_metrics_t *> (vendor_data);

    sta = dm->find_sta(sta_metrics->sta_mac, sta_metrics->bssid);
    if (sta != NULL) {
        client_type_len = strnlen(sta_metrics->sta_client_type,
                                  sizeof(sta_metrics->sta_client_type));
        if (client_type_len == sizeof(sta_metrics->sta_client_type)) {
            client_type_len--;
        }

        if (client_type_len > 0) {
            /* Metrics repeat periodically; report only the first value for a STA. */
            if (first_client_type_seen != NULL && sta->m_sta_info.sta_client_type[0] == '\0') {
                *first_client_type_seen = true;
            }
            memset(sta->m_sta_info.sta_client_type, 0,
                   sizeof(sta->m_sta_info.sta_client_type));
            memcpy(sta->m_sta_info.sta_client_type,
                   sta_metrics->sta_client_type, client_type_len);
        }
        em_printfout("Entering %s %d with client type as %s\n",
                     __func__, __LINE__, sta->m_sta_info.sta_client_type);
    }

    return 0;
}

int em_metrics_t::handle_associated_sta_link_metrics_query(unsigned char *buff, unsigned int len)
{
    mac_address_t sta;
    em_tlv_t *tlv;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    if (em_msg_t(em_msg_type_assoc_sta_link_metrics_query, em_profile_type_3, buff, len).validate(errors) == 0) {
        printf("%s:%d:Assoc STA Link Metrics query message validation failed\n",__func__,__LINE__);
        return -1;
    }

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    memcpy(sta, tlv->value, sizeof(mac_address_t));
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));

    send_associated_link_metrics_response(sta, ntohs(cmdu->id));
    set_state(em_state_agent_configured);

    return 0;
}

int em_metrics_t::handle_ap_metrics_response_msg(unsigned char *buff, unsigned int len)
{
    if (buff == NULL || len < sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t) ||
            len > EM_MAX_EVENT_DATA_LEN || get_mgr() == NULL) {
        em_printfout("Invalid AP Metrics Response context or length");
        return -1;
    }

    get_mgr()->io_process(em_bus_event_type_ap_metrics_response, buff, len);
    return 0;
}

int em_metrics_t::handle_associated_sta_link_metrics_resp_msg(unsigned char *buff, unsigned int len)
{
    dm_easy_mesh_t *dm = get_data_model();
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    em_profile_type_t peer_profile;
    em_profile_type_t validation_profile;
    em_tlv_t *tlv = NULL;
    size_t remaining;
    size_t tlv_total;

    if (buff == NULL || len < sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t) ||
            len > EM_MAX_EVENT_DATA_LEN || dm == NULL || get_mgr() == NULL) {
        em_printfout("Invalid Associated STA Link Metrics Response context or length");
        return -1;
    }

    peer_profile = dm->get_device()->get_peer_profile();
    validation_profile = peer_profile == em_profile_type_reserved ?
        em_profile_type_1 : std::min(get_profile_type(), peer_profile);
    if (em_msg_t(em_msg_type_assoc_sta_link_metrics_rsp, validation_profile, buff, len).validate(errors) == 0) {
        em_printfout("Associated STA Link Metrics Response validation failed");
        return -1;
    }

    tlv = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    remaining = len - sizeof(em_raw_hdr_t) - sizeof(em_cmdu_t);
    while (remaining >= sizeof(em_tlv_t) && tlv->type != em_tlv_type_eom) {
        tlv_total = sizeof(em_tlv_t) + static_cast<size_t>(ntohs(tlv->len));
        if (tlv_total > remaining) {
            em_printfout("Truncated Associated STA Link Metrics Response TLV");
            return -1;
        }
        if (tlv->type == em_tlv_type_assoc_sta_mld_conf_rep &&
                static_cast<em_t *>(this)->handle_assoc_sta_mld_conf_rep_tlv(
                    tlv->value, ntohs(tlv->len)) != 0) {
            return -1;
        }
        remaining -= tlv_total;
        tlv = reinterpret_cast<em_tlv_t *>(reinterpret_cast<unsigned char *>(tlv) + tlv_total);
    }

    get_mgr()->io_process(em_bus_event_type_assoc_sta_link_metrics_response, buff, len);
    return 0;
}

int em_metrics_t::handle_associated_sta_link_metrics_resp(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv, *tlv_start;
    size_t tmp_len, base_len;
    mac_address_t 	sta_mac;
    dm_easy_mesh_t  *dm;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    bool first_client_type_seen = false;

    dm = get_data_model();
    if (buff == NULL || len < sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t) ||
        dm == NULL || get_mgr() == NULL) {
        em_printfout("Invalid Associated STA Link Metrics Response context or length");
        return -1;
    }

    em_profile_type_t peer_profile = dm->get_device()->get_peer_profile();
    em_profile_type_t validation_profile = (peer_profile == em_profile_type_reserved) ?
        em_profile_type_1 : std::min(get_profile_type(), peer_profile);

    if (em_msg_t(em_msg_type_assoc_sta_link_metrics_rsp, validation_profile, buff, len).validate(errors) == 0) {
        printf("%s:%d: associated sta link metrics response msg validation failed\n", __func__, __LINE__);
        return -1;
    }

    tlv_start =  reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    base_len = static_cast<size_t> (len) - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    tlv = tlv_start;
    tmp_len = base_len;

    while ((tlv->type != em_tlv_type_eom) && (tmp_len > 0)) {
        if (tlv->type == em_tlv_type_assoc_sta_link_metric) {
            uint16_t tlv_len = ntohs(tlv->len);
            handle_assoc_sta_link_metrics_tlv(tlv->value, tlv_len);
        }
        tmp_len -= (sizeof(em_tlv_t) + static_cast<size_t> (ntohs(tlv->len)));
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + ntohs(tlv->len));
    }

    tlv = tlv_start;
    tmp_len = base_len;

    while ((tlv->type != em_tlv_type_eom) && (tmp_len > 0)) {
        if (tlv->type == em_tlv_type_error_code) {
            if (tlv->value[0] == 0x01) {
                memcpy(sta_mac, &tlv->value[1], sizeof(mac_address_t));
            } else if (tlv->value[0] == 0x02) {
                memcpy(sta_mac, &tlv->value[1], sizeof(mac_address_t));
            }
            break;
        }

        tmp_len -= (sizeof(em_tlv_t) + static_cast<size_t> (ntohs(tlv->len)));
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + ntohs(tlv->len));
    }

    tlv = tlv_start;
    tmp_len = base_len;

    while ((tlv->type != em_tlv_type_eom) && (tmp_len > 0)) {
        if (tlv->type == em_tlv_type_assoc_sta_ext_link_metric) {
            handle_assoc_sta_ext_link_metrics_tlv(tlv->value, ntohs(tlv->len));
        }

        tmp_len -= (sizeof(em_tlv_t) + static_cast<size_t> (ntohs(tlv->len)));
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + ntohs(tlv->len));
    }

    tlv = tlv_start;
    tmp_len = base_len;

    while ((tlv->type != em_tlv_type_eom) && (tmp_len > 0)) {
        if (tlv->type == em_tlv_type_vendor_specific) {
            handle_assoc_sta_vendor_link_metrics_tlv(tlv->value, ntohs(tlv->len),
                &first_client_type_seen);
        }

        tmp_len -= (sizeof(em_tlv_t) + static_cast<size_t> (ntohs(tlv->len)));
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + ntohs(tlv->len));
    }
    dm->set_db_cfg_param(db_cfg_type_sta_metrics_update, "");
    if (first_client_type_seen) {
        get_mgr()->publish_network_topology();
    }
    set_state(em_state_ctrl_configured);

    return 0;
}

int em_metrics_t::handle_beacon_metrics_query(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    size_t sz = 0;

    if (em_msg_t(em_msg_type_beacon_metrics_query, em_profile_type_2, buff, len).validate(errors) == 0) {
        em_printfout("Beacon Metrics query message validation failed");
        return -1;
    }

    em_printfout(" Rcvd Beacon Metrics Query");

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    unsigned char *tmp = tlv->value;

    const unsigned int tlv_payload_len = ntohs(tlv->len);
    const unsigned int max_ssid_len = sizeof(em_beacon_metrics_query_t{}.ssid);
    const unsigned int max_ap_channel_rprt = sizeof(em_beacon_metrics_query_t{}.ap_channel_rprt) /
        sizeof(em_beacon_metrics_query_t{}.ap_channel_rprt[0]);
    const unsigned int max_channels_in_list = sizeof(em_beacon_metrics_query_t{}.ap_channel_rprt[0].ap_channel_list) /
        sizeof(em_beacon_metrics_query_t{}.ap_channel_rprt[0].ap_channel_list[0]);
    const unsigned int max_element_ids = sizeof(em_beacon_metrics_query_t{}.element_list.element_list) /
        sizeof(em_beacon_metrics_query_t{}.element_list.element_list[0]);
    const unsigned int min_fixed_len = sizeof(mac_address_t) + sizeof(unsigned char) + sizeof(unsigned char) +
        sizeof(mac_address_t) + sizeof(unsigned char) + sizeof(unsigned char);

    if (tlv_payload_len < min_fixed_len) {
        em_printfout("Malformed Beacon Metrics Query TLV: payload too short (%u)", tlv_payload_len);
        return -1;
    }

    em_beacon_metrics_query_t query_params = {};
    memcpy(query_params.sta_mac_addr, tmp + sz, sizeof(mac_address_t));
    sz += sizeof(mac_address_t);

    query_params.op_class = *(tmp + sz);
    sz += sizeof(unsigned char);
    query_params.channel_num = *(tmp + sz);
    sz += sizeof(unsigned char);
    memcpy(query_params.bssid, tmp + sz, sizeof(mac_address_t));
    sz += sizeof(mac_address_t);

    query_params.rprt_detail = *(tmp + sz);
    sz += sizeof(unsigned char);

    unsigned int ssid_len = *(tmp + sz);
    sz += sizeof(unsigned char);
    if (sz + ssid_len > tlv_payload_len) {
        em_printfout("Malformed Beacon Metrics Query TLV: ssid_len %u exceeds payload %u",
            ssid_len, tlv_payload_len);
        return -1;
    }
    query_params.ssid_len = (ssid_len > max_ssid_len) ? max_ssid_len : ssid_len;
    if (query_params.ssid_len > 0) {
        memcpy(query_params.ssid, tmp + sz, query_params.ssid_len);
    }
    sz += ssid_len;

    if (sz + sizeof(unsigned char) > tlv_payload_len) {
        em_printfout("Malformed Beacon Metrics Query TLV: missing AP Channel Report count");
        return -1;
    }

    unsigned int num_ap_channel_rprt = *(tmp + sz);
    sz += sizeof(unsigned char);
    query_params.num_ap_channel_rprt = (num_ap_channel_rprt > max_ap_channel_rprt) ?
        max_ap_channel_rprt : num_ap_channel_rprt;

    for (unsigned int i = 0; i < num_ap_channel_rprt; i++) {
        unsigned int ap_channel_rprt_len;
        unsigned int num_channels;

        if (sz + sizeof(unsigned char) > tlv_payload_len) {
            em_printfout("Malformed Beacon Metrics Query TLV: missing AP Channel Report length");
            return -1;
        }

        ap_channel_rprt_len = *(tmp + sz);
        sz += sizeof(unsigned char);
        if (ap_channel_rprt_len < 1) {
            em_printfout("Malformed Beacon Metrics Query TLV: invalid AP Channel Report length %u",
                ap_channel_rprt_len);
            return -1;
        }
        if (sz + ap_channel_rprt_len > tlv_payload_len) {
            em_printfout("Malformed Beacon Metrics Query TLV: AP Channel Report overruns payload");
            return -1;
        }

        num_channels = ap_channel_rprt_len - 1;
        if (i < query_params.num_ap_channel_rprt) {
            query_params.ap_channel_rprt[i].ap_channel_rprt_len =
                (ap_channel_rprt_len > (max_channels_in_list + 1)) ?
                (max_channels_in_list + 1) : ap_channel_rprt_len;
            query_params.ap_channel_rprt[i].ap_channel_op_class = *(tmp + sz);
        }
        sz += sizeof(unsigned char);

        for (unsigned int j = 0; j < num_channels; j++) {
            if (i < query_params.num_ap_channel_rprt && j < max_channels_in_list) {
                query_params.ap_channel_rprt[i].ap_channel_list[j] = *(tmp + sz);
            }
            sz += sizeof(unsigned char);
        }
    }

    if (sz < tlv_payload_len) {
        unsigned int num_element_id = *(tmp + sz);
        sz += sizeof(unsigned char);
        if (sz + num_element_id > tlv_payload_len) {
            em_printfout("Malformed Beacon Metrics Query TLV: element list overruns payload");
            return -1;
        }
        query_params.element_list.num_element_id = (num_element_id > max_element_ids) ?
            max_element_ids : num_element_id;
        for (unsigned int i = 0; i < num_element_id; i++) {
            if (i < query_params.element_list.num_element_id) {
                query_params.element_list.element_list[i] = *(tmp + sz);
            }
            sz += sizeof(unsigned char);
        }
    }

    em_printfout("   STA MAC Address: %s", util::mac_to_string(query_params.sta_mac_addr).c_str());
    em_printfout("   Operating Class: %u", query_params.op_class);
    em_printfout("   Channel Number: %u", query_params.channel_num);
    em_printfout("   BSSID: %s", util::mac_to_string(query_params.bssid).c_str());
    em_printfout("   Reporting Detail: %u", query_params.rprt_detail);
    em_printfout("   SSID Length: %u", query_params.ssid_len);
    em_printfout("   SSID: %.*s", query_params.ssid_len, query_params.ssid);


    // Extract message ID for the ACK
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *>(buff + sizeof(em_raw_hdr_t));
    unsigned short msg_id = ntohs(cmdu->id);
    em_printfout("   msg_id: %u", msg_id);

    // Check if the STA is associated with any BSS on this agent
    dm_easy_mesh_t *dm = get_data_model();
    bool associated = false;
    for (dm_sta_t *sta = dm->get_first_sta(query_params.sta_mac_addr);
            sta != NULL;
            sta = dm->get_next_sta(query_params.sta_mac_addr, sta)) {
        if (sta->m_sta_info.associated) {
            associated = true;
            break;
        }
    }
    if (!associated) {
        em_printfout("STA %s not associated, sending error ACK (reason 0x02)",
            util::mac_to_string(query_params.sta_mac_addr).c_str());
        send_beacon_metrics_query_ack(query_params.sta_mac_addr, msg_id, 0x02);
        return -1;
    }

    // STA is associated — send ACK before forwarding the request to OneWifi
    send_beacon_metrics_query_ack(query_params.sta_mac_addr, msg_id, 0);

    get_mgr()->io_process(em_bus_event_type_beacon_query, reinterpret_cast<unsigned char *>(&query_params), sizeof(em_beacon_metrics_query_t));

    return 0;
}

int em_metrics_t::handle_unassoc_sta_link_metrics_tlv(unsigned char *buff, unsigned int tlv_len)
{
    dm_easy_mesh_t *dm = get_data_model();

    unsigned short pos = 0;
    mac_addr_str_t mac_str;

    if (tlv_len < 2) {
        em_printfout("%s:%d Invalid TLV length=%u\n", __func__, __LINE__, tlv_len);
        return -1;
    }

    unsigned char op_class = buff[pos++];
    unsigned char num_sta  = buff[pos++];

    unsigned int expected_len = static_cast<unsigned int>(2 + (num_sta * sizeof(em_unassoc_sta_metric_t)));

    if (tlv_len != expected_len) {
        em_printfout("%s:%d Malformed Unassoc STA Link Metrics TLV: " "num_sta=%u expected_len=%u actual_len=%u\n", __func__, __LINE__, num_sta, expected_len, tlv_len);
        return -1;
    }

    for (unsigned int i = 0; i < num_sta; i++)
    {
        if (pos + sizeof(em_unassoc_sta_metric_t) > tlv_len) {
            em_printfout("%s:%d Malformed Unassoc STA Link Metrics TLV: num_sta=%u parsed=%u tlv_len=%u\n", __func__, __LINE__, num_sta, i,tlv_len);
            return -1;
        }
        em_unassoc_sta_metric_t *metric = reinterpret_cast<em_unassoc_sta_metric_t *>(buff + pos);

        // Keep the latest result per STA and operating class, ordered oldest first:
        // a new result goes to the end and replaces the previous one of the same STA,
        // or the oldest entry when the store is full.
        unsigned int idx;
        for (idx = 0; idx < dm->m_num_unassoc_sta_metrics; idx++) {
            if ((memcmp(dm->m_unassoc_sta_metrics[idx].sta_mac, metric->sta_mac, sizeof(mac_address_t)) == 0) &&
                (dm->m_unassoc_sta_metrics[idx].op_class == op_class)) {
                break;
            }
        }
        if ((idx == dm->m_num_unassoc_sta_metrics) && (idx < EM_MAX_UNASSOC_STA)) {
            dm->m_num_unassoc_sta_metrics++;
        } else {
            if (idx == dm->m_num_unassoc_sta_metrics) {
                idx = 0;
            }
            memmove(&dm->m_unassoc_sta_metrics[idx], &dm->m_unassoc_sta_metrics[idx + 1],
                (dm->m_num_unassoc_sta_metrics - 1 - idx) * sizeof(dm->m_unassoc_sta_metrics[0]));
            idx = dm->m_num_unassoc_sta_metrics - 1;
        }

        memcpy(dm->m_unassoc_sta_metrics[idx].sta_mac, metric->sta_mac,sizeof(mac_address_t));
        dm->m_unassoc_sta_metrics[idx].channel = metric->channel;
        dm->m_unassoc_sta_metrics[idx].op_class = op_class;
        dm->m_unassoc_sta_metrics[idx].rcpi = metric->rcpi;
        dm->m_unassoc_sta_metrics[idx].time_delta = ntohl(metric->time_delta);
        dm_easy_mesh_t::macbytes_to_string(metric->sta_mac, mac_str);
        em_printfout("Unassoc STA %s op_class=%u channel=%u rcpi=%u", mac_str, op_class, metric->channel, metric->rcpi);

        pos += sizeof(em_unassoc_sta_metric_t);
    }
    return 0;
}

int em_metrics_t::handle_unassoc_sta_link_metrics_rsp(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv;
    unsigned int tmp_len = 0;
    unsigned int tlv_len = 0;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    if (m_unassoc_in_progress) {
        return -1;
    }

    m_unassoc_in_progress = true;

    if (em_msg_t(em_msg_type_unassoc_sta_link_metrics_rsp, get_profile_type(), buff, len).validate(errors) == 0) {
        em_printfout("Unassoc STA Link Metrics Response validation failed");
        m_unassoc_in_progress = false;
        return -1;
    }

    tlv = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    tmp_len = len - static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    while (tmp_len >= sizeof(em_tlv_t)) {
        if (tlv->type == em_tlv_type_eom) {
            break;
        }

        tlv_len = static_cast<unsigned int>(ntohs(tlv->len));

        if ((sizeof(em_tlv_t) + tlv_len) > tmp_len) {
            em_printfout("Malformed TLV detected in Unassoc STA Link Metrics Response");
            break;
        }
    
        if (tlv->type == em_tlv_type_unassoc_sta_link_metric_rsp) {
            if (handle_unassoc_sta_link_metrics_tlv(tlv->value, tlv_len) < 0) {
                em_printfout("%s:%d Failed to parse Unassoc STA Link Metrics TLV\n", __func__, __LINE__);
                m_unassoc_in_progress = false;
                return -1;
            }
        }
        tmp_len -= static_cast<unsigned int>(sizeof(em_tlv_t)) + tlv_len;
        tlv = reinterpret_cast<em_tlv_t *>(reinterpret_cast<unsigned char *>(tlv) + sizeof(em_tlv_t) + tlv_len);
    }

    m_unassoc_in_progress = false;

    // The command is complete, the orchestrator waits for configured to finish it.
    // A late response is stored but must not end another command.
    if (get_state() == em_state_ctrl_unassoc_sta_link_metrics_pending) {
        m_unassoc_query_sent = false;
        set_state(em_state_ctrl_configured);
    }
    return 0;
}

int em_metrics_t::handle_beacon_metrics_response(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned int tmp_len = 0;
    dm_sta_t *sta;
    em_beacon_metrics_resp_t *response = NULL;
    dm_easy_mesh_t  *dm;
    unsigned int report_len = 0;
    em_t *owner = nullptr;

    dm = get_data_model();

    if (em_msg_t(em_msg_type_beacon_metrics_rsp, em_profile_type_2, buff, len).validate(errors) == 0) {
        em_printfout("Beacon Metrics Response message validation failed on controller");
        return -1;
    }

    if (len < sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)) {
        em_printfout("Frame shorter than the 1905 headers");
        return -1;
    }

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tmp_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        /* Stop before a TLV that runs past the received bytes; tmp_len would underflow. */
        size_t tlv_total = sizeof(em_tlv_t) + static_cast<size_t> (ntohs(tlv->len));
        if (tmp_len < tlv_total) {
            em_printfout("Truncated beacon metrics TLV, stopping");
            break;
        }
        if (tlv->type == em_tlv_type_bcon_metric_rsp) {
            if (ntohs(tlv->len) < 8) {
                em_printfout("Beacon metrics TLV too short");
                return -1;
            }
            report_len = static_cast<unsigned int>(ntohs(tlv->len) - 8);
            if (report_len > sizeof(em_sta_info_t::beacon_report_elem)) {
                report_len = sizeof(em_sta_info_t::beacon_report_elem);
            }
            response = reinterpret_cast<em_beacon_metrics_resp_t *> (tlv->value);
            break;
        }
        tmp_len -= static_cast<unsigned int> (tlv_total);
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + tlv_total);
    }

    if (response == NULL) {
        em_printfout("Beacon Metrics Response: no beacon metrics response TLV found");
        return -1;
    }

    // Route to the radio that actually has this STA's query in flight, rather than
    // trusting that "this" (chosen by the caller as the first radio for the AL mac)
    // happens to be the right one. Done before the stub-measurement early return below
    // so a valid empty response still completes the command instead of leaving the
    // radio in em_state_beacon_report_pending until the generic orchestration timeout.
    std::vector<em_t *> em_radios;
    get_mgr()->get_all_em_for_al_mac(dm->get_agent_al_interface_mac(), em_radios);
    for (auto &candidate : em_radios) {
        em_cmd_t *cmd = candidate->get_current_cmd();
        if (cmd != NULL && cmd->m_type == em_cmd_type_beacon_query &&
            memcmp(cmd->get_param()->u.beacon_metrics_params.sta_mac_addr,
                response->sta_mac_addr, sizeof(mac_address_t)) == 0) {
            owner = candidate;
            break;
        }
    }
    if (owner != nullptr) {
        dm = owner->get_data_model();
    }

    // Raw 802.11 Measurement Report IE layout (beacon type):
    //   [0]=elem-id [1]=length [2]=token [3]=report-mode [4]=report-type
    //   [5]=op-class [6]=channel [7..14]=start-time [15..16]=duration
    //   [17]=frame-info [18]=RCPI [19]=RSNI [20..25]=BSSID
    static constexpr unsigned int BSSID_OFFSET_IN_BEACON_RPT_IE = 20;
    static constexpr unsigned int MIN_BEACON_RPT_IE_LEN = 26; // through BSSID
    if (response->meas_rprt_count > 0 &&
            report_len >= MIN_BEACON_RPT_IE_LEN) {
        const unsigned char *first_ie = response->meas_reports;
        mac_address_t null_bssid = {};
        if (memcmp(first_ie + BSSID_OFFSET_IN_BEACON_RPT_IE, null_bssid, sizeof(mac_address_t)) == 0) {
            em_printfout("Beacon Metrics Response: null BSSID in report, discarding stub measurement for sta:%s",
                util::mac_to_string(response->sta_mac_addr).c_str());
            if (owner != nullptr) {
                owner->set_state(em_state_beacon_report_complete);
            }
            em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *>(buff + sizeof(em_raw_hdr_t));
            send_beacon_metrics_ack(ntohs(cmdu->id));
            return 0;
        }
    }

    // The data model keeps an entry per BSS the STA has been seen on; the report
    // belongs to its current association, the entry the query and the getters use.
    sta = dm->get_first_sta(response->sta_mac_addr);
    while (sta != NULL && sta->m_sta_info.associated == false) {
        sta = dm->get_next_sta(response->sta_mac_addr, sta);
    }

    if (sta == NULL) {
        // The STA left while the query was in flight; the report is dropped, the
        // response is still acknowledged and the command completed below.
        em_printfout("Beacon Metrics Response: no associated entry for sta:%s in controller data model",
            util::mac_to_string(response->sta_mac_addr).c_str());
    } else {
        sta->m_sta_info.num_beacon_meas_report = response->meas_rprt_count;
        sta->m_sta_info.beacon_report_len = report_len;
        memcpy(sta->m_sta_info.beacon_report_elem, response->meas_reports, static_cast<size_t> (report_len));
        dm_sta_t::decode_beacon_report(sta);

        // Clear the timestamp so new queries can be sent immediately after a response
        sta->m_sta_info.beacon_query_sent_time = 0;

        em_printfout("Beacon Metrics Response rcvd for sta:%s reports:%u len:%u",
            util::mac_to_string(sta->m_sta_info.id).c_str(),
            sta->m_sta_info.num_beacon_meas_report, sta->m_sta_info.beacon_report_len);
    }

    // Reset controller state on the radio that actually owns this in-flight query
    // (found above), rather than "this" or "which radio owns the STA".
    if (owner != nullptr) {
        owner->set_state(em_state_beacon_report_complete);
    }

    // Send 1905 ACK back to the agent
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *>(buff + sizeof(em_raw_hdr_t));
    send_beacon_metrics_ack(ntohs(cmdu->id));

    return (sta != NULL) ? 0 : -1;
}

int em_metrics_t::send_beacon_metrics_ack(unsigned short msg_id)
{
    em_msg_builder_t msg;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    dm_easy_mesh_t *dm = get_data_model();

    // dst = agent, src = controller
    msg.add_1905_header(dm->get_agent_al_interface_mac(), dm->get_ctrl_al_interface_mac(), em_msg_type_1905_ack, msg_id);

    if (msg.add_eom() == false) {
        em_printfout("Beacon Metrics ACK build failed");
        return -1;
    }

    if (em_msg_t(em_msg_type_1905_ack, em_profile_type_2, msg.get_buff(), msg.get_len()).validate(errors) == 0) {
        em_printfout("Beacon Metrics ACK validation failed");
        return -1;
    }

    if (send_frame(msg.get_buff(), msg.get_len()) < 0) {
        em_printfout("Beacon Metrics response ACK send failed, error:%d", errno);
        return -1;
    }

    em_printfout("Beacon Metrics response ACK sent for msg_id=%u", msg_id);
    return static_cast<int>(msg.get_len());
}

int em_metrics_t::handle_device_metrics_vendor_tlv(unsigned char *buf, unsigned int len) {

    if (len < sizeof(em_radio_device_metrics_vendor_t)) {
        em_printfout("Invalid Radio Device Metrics TLV\n");
        return -1;
    }
    em_radio_device_metrics_vendor_t *device_metrics = reinterpret_cast<em_radio_device_metrics_vendor_t *> (buf);
    dm_easy_mesh_t  *dm;
    em_device_info_t *device_info = NULL;
    dm_radio_t *radio = NULL;
    em_radio_info_t *em_radio_info = NULL;
    unsigned char radio_num = device_metrics->radio_num;

    if (radio_num > EM_MAX_RADIO_PER_AGENT) {
        em_printfout("radio_num %d exceeds max %d", radio_num, EM_MAX_RADIO_PER_AGENT);
        return -1;
    }

    if (len < sizeof(em_radio_device_metrics_vendor_t) + static_cast<size_t>(radio_num) * sizeof(em_radio_metrics_t)) {
        em_printfout("Invalid Radio Device Metrics TLV");
        return -1;
    }

    dm = get_data_model();
    if (dm == NULL) {
        return -1;
    }

    device_info = dm->get_device_info();
    if (device_info != NULL) {
        device_info->uptime = ntohl(device_metrics->uptime);
        device_info->total_mem = ntohl(device_metrics->total_mem);
        device_info->free_mem = ntohl(device_metrics->free_mem);
        device_info->cached_mem = ntohl(device_metrics->cached_mem);
        device_info->cpu_load = device_metrics->cpu_load;
        device_info->cpu_temp = device_metrics->cpu_temp;
    }

    for (int i = 0 ; i < radio_num; i++) {
        radio = dm->get_radio(device_metrics->radios[i].radio_uid);
        if (radio != NULL) {
            em_radio_info = radio->get_radio_info();
            if (em_radio_info != NULL) {
                em_radio_info->radio_temp = device_metrics->radios[i].radio_temp;
            }
        } else {
            em_printfout("Radio not found");
            continue;
        }
    }

    return 0;
}

int em_metrics_t::handle_ap_metrics_tlv(unsigned char *buff, unsigned int tlv_len, bssid_t get_bssid)
{
    em_ap_metric_t *ap_metrics;
    em_bss_info_t *bss;
    mac_addr_str_t bss_str;
    mac_address_t zero_bssid = {0};

    if (buff == NULL || tlv_len < sizeof(em_ap_metric_t)) {
        return -1;
    }

    ap_metrics = reinterpret_cast<em_ap_metric_t *> (buff);

    /* Unconfigured VAP: its zeroed utilization would clobber the radio's real value. */
    if (memcmp(ap_metrics->bssid, zero_bssid, sizeof(mac_address_t)) == 0) {
        return 0;
    }

    bss = get_data_model()->get_bss_info_with_mac(ap_metrics->bssid);

    memcpy(get_bssid, ap_metrics->bssid, sizeof(mac_addr_t));
    if (bss != NULL) {
        bss->numberofsta = htons(ap_metrics->num_sta);
        bss->channel_util = ap_metrics->channel_util;
        /* ruid.mac holds the owning radio's interface MAC, which get_radio() matches. */
        dm_radio_t *radio = get_data_model()->get_radio(bss->ruid.mac);
        if (radio != NULL) {
            radio->m_radio_info.utilization = ap_metrics->channel_util;
        }
        dm_easy_mesh_t::macbytes_to_string(ap_metrics->bssid, bss_str);
    } else {
        dm_easy_mesh_t::macbytes_to_string(ap_metrics->bssid, bss_str);
        em_printfout("Error: BSS not found: %s", bss_str);
    }

    return 0;
}

int em_metrics_t::handle_ap_ext_metrics_tlv(unsigned char *buff, unsigned int tlv_len)
{
    em_ap_ext_metric_t *ap_ext_metrics;
    em_bss_info_t *bss;
    mac_addr_str_t bss_str;
    uint32_t bytes;

    if (buff == NULL || tlv_len < sizeof(em_ap_ext_metric_t)) {
        return -1;
    }

    ap_ext_metrics = reinterpret_cast<em_ap_ext_metric_t *> (buff);
    bss = get_data_model()->get_bss_info_with_mac(ap_ext_metrics->bssid);
    if (bss == NULL) {
        dm_easy_mesh_t::macbytes_to_string(ap_ext_metrics->bssid, bss_str);
        em_printfout("Error: BSS not found: %s", bss_str);
        return -1;
    }

    memcpy(&bytes, ap_ext_metrics->uni_bytes_sent, sizeof(bytes));
    bss->unicast_bytes_sent = ntohl(bytes);
    memcpy(&bytes, ap_ext_metrics->uni_bytes_recv, sizeof(bytes));
    bss->unicast_bytes_rcvd = ntohl(bytes);
    memcpy(&bytes, ap_ext_metrics->multi_bytes_sent, sizeof(bytes));
    bss->multicast_bytes_sent = ntohl(bytes);
    memcpy(&bytes, ap_ext_metrics->multi_bytes_recv, sizeof(bytes));
    bss->multicast_bytes_rcvd = ntohl(bytes);
    memcpy(&bytes, ap_ext_metrics->bcast_bytes_sent, sizeof(bytes));
    bss->broadcast_bytes_sent = ntohl(bytes);
    memcpy(&bytes, ap_ext_metrics->bcast_bytes_recv, sizeof(bytes));
    bss->broadcast_bytes_rcvd = ntohl(bytes);

    return 0;
}

int em_metrics_t::handle_affiliated_ap_metrics_tlv(unsigned char *buff, unsigned int tlv_len)
{
    em_affiliated_ap_metrics_t *tlv_metrics = NULL;
    em_affiliated_ap_metrics_t *bss_metrics = NULL;
    em_bss_info_t *bss = NULL;
    dm_easy_mesh_t *dm = get_data_model();

    // 17.2.101 allows reserved bytes after the defined fields, so only reject a shorter TLV
    if (buff == NULL || dm == NULL || tlv_len < sizeof(em_affiliated_ap_metrics_t)) {
        em_printfout("Invalid Affiliated AP Metrics payload or data model");
        return -1;
    }

    tlv_metrics = reinterpret_cast<em_affiliated_ap_metrics_t *> (buff);
    bss = dm->get_bss_info_with_mac(tlv_metrics->bssid);
    if (bss == NULL) {
        em_printfout("Affiliated AP Metrics BSSID not found: %s",
            util::mac_to_string(tlv_metrics->bssid).c_str());
        return -1;
    }

    bss_metrics = &bss->affiliated_ap_metrics;
    memcpy(bss_metrics, buff, sizeof(em_affiliated_ap_metrics_t));
    bss_metrics->packets_sent = ntohl(bss_metrics->packets_sent);
    bss_metrics->packets_received = ntohl(bss_metrics->packets_received);
    bss_metrics->packets_sent_errors = ntohl(bss_metrics->packets_sent_errors);
    bss_metrics->unicast_bytes_sent = ntohl(bss_metrics->unicast_bytes_sent);
    bss_metrics->unicast_bytes_received = ntohl(bss_metrics->unicast_bytes_received);
    bss_metrics->multicast_bytes_sent = ntohl(bss_metrics->multicast_bytes_sent);
    bss_metrics->multicast_bytes_received = ntohl(bss_metrics->multicast_bytes_received);
    bss_metrics->broadcast_bytes_sent = ntohl(bss_metrics->broadcast_bytes_sent);
    bss_metrics->broadcast_bytes_received = ntohl(bss_metrics->broadcast_bytes_received);

    return 0;
}

int em_metrics_t::handle_affiliated_sta_metrics_tlv(unsigned char *buff, unsigned int tlv_len)
{
    em_affiliated_sta_metrics_t metrics;
    dm_easy_mesh_t *dm = get_data_model();

    // 17.2.100 allows reserved bytes after the defined fields, so only reject a shorter TLV
    if (buff == NULL || dm == NULL || tlv_len < sizeof(em_affiliated_sta_metrics_t)) {
        em_printfout("Invalid Affiliated STA Metrics payload or data model");
        return -1;
    }

    memcpy(&metrics, buff, sizeof(metrics));
    metrics.bytes_sent = ntohl(metrics.bytes_sent);
    metrics.bytes_recv = ntohl(metrics.bytes_recv);
    metrics.packets_sent = ntohl(metrics.packets_sent);
    metrics.packets_recv = ntohl(metrics.packets_recv);
    metrics.tx_packets_errors = ntohl(metrics.tx_packets_errors);

    return dm->update_affiliated_sta_metrics(metrics);
}

int em_metrics_t::handle_radio_metrics_tlv(unsigned char *buff, unsigned int tlv_len)
{
    em_radio_metric_t *radio_metrics;
    dm_radio_t *radio;
    mac_addr_str_t radio_str;

    if (buff == NULL || tlv_len < sizeof(em_radio_metric_t)) {
        return -1;
    }

    radio_metrics = reinterpret_cast<em_radio_metric_t *> (buff);
    radio = get_data_model()->get_radio(radio_metrics->ruid);
    if (radio == NULL) {
        dm_easy_mesh_t::macbytes_to_string(radio_metrics->ruid, radio_str);
        em_printfout("Error: Radio not found: %s", radio_str);
        return -1;
    }

    radio->m_radio_info.noise = radio_metrics->noise;
    radio->m_radio_info.transmit = radio_metrics->transmit;
    radio->m_radio_info.receive_self = radio_metrics->rece_self;
    radio->m_radio_info.receive_other = radio_metrics->rece_other;

    return 0;
}

int em_metrics_t::handle_assoc_sta_traffic_stats(unsigned char *buff, unsigned int tlv_len, const bssid_t *bssid)
{
    em_assoc_sta_traffic_stats_t stats;
    dm_easy_mesh_t *dm = get_data_model();

    if (buff == NULL || dm == NULL || tlv_len < sizeof(em_assoc_sta_traffic_stats_t)) {
        em_printfout("Invalid Associated STA Traffic Stats payload or data model");
        return -1;
    }

    memcpy(&stats, buff, sizeof(stats));
    stats.tx_bytes = ntohl(stats.tx_bytes);
    stats.rx_bytes = ntohl(stats.rx_bytes);
    stats.tx_pkts = ntohl(stats.tx_pkts);
    stats.rx_pkts = ntohl(stats.rx_pkts);
    stats.tx_pkt_errors = ntohl(stats.tx_pkt_errors);
    stats.rx_pkt_errors = ntohl(stats.rx_pkt_errors);
    stats.retx_cnt = ntohl(stats.retx_cnt);

    return dm->update_sta_traffic_stats(stats, bssid);
}

int em_metrics_t::handle_link_stats_alarm_rprt_tlv(unsigned char *buff, size_t len)
{
    em_link_report_t *link_report;
    dm_sta_t *sta;
    dm_easy_mesh_t  *dm;
    mac_addr_str_t sta_str;
    unsigned char *tmp = buff;
    size_t alarm_offset = 0;

    dm = get_data_model();

    em_vendor_specific_t *vendor_data = reinterpret_cast<em_vendor_specific_t *> (tmp);

    if ((len <= EM_VENDOR_OUI_SIZE) ||
        (memcmp(vendor_data->vendor_oui, comcast_vendor_oui, EM_VENDOR_OUI_SIZE) != 0)) {
        return 0;
    }

    // vendor_data->data layout: [attr_id (1 byte)][payload...]
    unsigned char attr_id = vendor_data->data[0];
    em_printfout("vendor_data->attri [%d]", attr_id);

    if (attr_id != vendor_ext_attr_id_link_report) {
        return 0;
    }

    tmp += EM_VENDOR_OUI_SIZE + sizeof(attr_id);
    len -= static_cast<unsigned int>(EM_VENDOR_OUI_SIZE) + sizeof(attr_id);

    link_report = reinterpret_cast<em_link_report_t *> (tmp);

    while (link_report != NULL && len > 0) {
        alarm_offset = offsetof(em_link_report_t, alarm_sample);

        if (len < alarm_offset) {
            em_printfout("Invalid alarm report length");
            break;
        }
        em_printfout("length : %d", len);

        dm_easy_mesh_t::macbytes_to_string(link_report->sta_mac, sta_str);
        sta = dm->get_first_sta(link_report->sta_mac);
        while (sta != NULL) {
            if (memcmp(sta->m_sta_info.id, link_report->sta_mac, sizeof(mac_address_t)) == 0) {
                break;
            }
            sta = dm->get_next_sta(link_report->sta_mac, sta);
        }

        if(sta == NULL)
        {
            em_printfout("sta[%s] not found", sta_str);
            //todo: handle this case, shouldnot return, should goto next after incrementing
            return -1;
        }

        em_printfout("sta mac : %s", sta_str);
        memcpy(sta->m_sta_info.link_stats_report.reporting_timestamp, link_report->reporting_timestamp, 31);
        sta->m_sta_info.link_stats_report.reporting_timestamp[31] = '\0';
        sta->m_sta_info.link_stats_report.link_quality_threshold = link_report->link_quality_threshold;
        sta->m_sta_info.link_stats_report.alarm_triggered = link_report->alarm_triggered;

        em_printfout("\t\t===>>> Link Stats Alarm Report rcvd for STA [%s] <<<===", sta_str);
        em_printfout("\t\tReporting Timestamp: %s", sta->m_sta_info.link_stats_report.reporting_timestamp);
        em_printfout("\t\tLink Quality Threshold: %.2f", sta->m_sta_info.link_stats_report.link_quality_threshold);
        em_printfout("\t\tAlarm Triggered: %s", sta->m_sta_info.link_stats_report.alarm_triggered ? "True" : "False");

        /* sample_count is wire data: reject counts past the array or the received bytes. */
        if (link_report->sample_count < 0 ||
            static_cast<size_t>(link_report->sample_count) > EM_MAX_SAMPLES_PER_LINK_REPORT ||
            len < alarm_offset + static_cast<size_t>(link_report->sample_count) * sizeof(em_alarm_samples_t)) {
            em_printfout("Invalid alarm sample_count %d (len %zu)", link_report->sample_count, len);
            break;
        }

        sta->m_sta_info.link_stats_report.sample_count = link_report->sample_count;
        em_printfout("    Number of Samples: %d", sta->m_sta_info.link_stats_report.sample_count);

        for (int i = 0; i < link_report->sample_count; i++) {
            memcpy(&sta->m_sta_info.link_stats_report.alarm_sample[i],
                &link_report->alarm_sample[i],
                sizeof(em_alarm_samples_t));

            em_printfout("\t\treporting_time: %s", sta->m_sta_info.link_stats_report.alarm_sample[i].reporting_time);
            em_printfout("\t\tLink Quality score: %.2f", sta->m_sta_info.link_stats_report.alarm_sample[i].link_quality_score);
            em_printfout("\t\tSNR: %f dB", sta->m_sta_info.link_stats_report.alarm_sample[i].snr);
            em_printfout("\t\tPER Rate: %f ", sta->m_sta_info.link_stats_report.alarm_sample[i].per);
            em_printfout("\t\tPHY Rate: %f ", sta->m_sta_info.link_stats_report.alarm_sample[i].phy);
        }

        tmp += alarm_offset + (static_cast<size_t>(link_report->sample_count) * sizeof(em_alarm_samples_t));
        len -= alarm_offset + (static_cast<size_t>(link_report->sample_count) * sizeof(em_alarm_samples_t));

        link_report = reinterpret_cast<em_link_report_t *> (tmp);
    }

    //form json and send to cli/orchestrator
    get_mgr()->io_process(em_bus_event_type_link_quality_report, reinterpret_cast<char *>(dm->get_device_info()->id.dev_mac), sizeof(mac_address_t));

    return 0;
}

int em_metrics_t::handle_ap_metrics_response(unsigned char *buff, unsigned int len, em_profile_type_t peer_profile)
{
    em_tlv_t *tlv, *tlv_start;
    size_t tmp_len, base_len;
    dm_easy_mesh_t  *dm;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    bssid_t bssid = {};
    bool first_client_type_seen = false;
    bool handle_mlo_metrics = get_profile_type() > em_profile_type_2 &&
        peer_profile > em_profile_type_2;

    dm = get_data_model();

    if (buff == NULL || len < sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t) ||
            len > EM_MAX_EVENT_DATA_LEN || dm == NULL || get_mgr() == NULL) {
        em_printfout("Invalid AP Metrics Response context or length");
        return -1;
    }

    em_profile_type_t validation_profile = (peer_profile == em_profile_type_reserved) ? em_profile_type_1 : peer_profile;

    if (em_msg_t(em_msg_type_ap_metrics_rsp, validation_profile, buff, len).validate(errors) == 0) {
        em_printfout("%s:%d: AP Metrics metrics response msg validation failed\n", __func__, __LINE__);
        return -1;
    }

    tlv_start =  reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    base_len = static_cast<size_t> (len) - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    // Single-pass loop: maintain running BSSID context so per-STA TLVs can be associated with the correct BSS
    tlv = tlv_start;
    tmp_len = base_len;

    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        /* Stop before a TLV that runs past the received bytes; tmp_len would underflow. */
        size_t tlv_total = sizeof(em_tlv_t) + static_cast<size_t> (ntohs(tlv->len));
        if (tmp_len < tlv_total) {
            em_printfout("Truncated AP metrics TLV, stopping");
            break;
        }
        switch (tlv->type) {
            case em_tlv_type_ap_metrics:
                // Update current BSSID context; subsequent per-STA TLVs use this value.
                if (handle_ap_metrics_tlv(tlv->value, ntohs(tlv->len), bssid) != 0) {
                    em_printfout("ap_metrics_tlv failed, skipping TLV");
                }
                break;
            case em_tlv_type_ap_ext_metric:
                if (handle_ap_ext_metrics_tlv(tlv->value, ntohs(tlv->len)) != 0) {
                    em_printfout("ap_ext_metrics_tlv failed, skipping TLV");
                }
                break;
            case em_tlv_type_affiliated_sta_metrics:
                if (handle_mlo_metrics &&
                        handle_affiliated_sta_metrics_tlv(tlv->value, ntohs(tlv->len)) != 0) {
                    em_printfout("affiliated_sta_metrics_tlv failed, skipping TLV");
                }
                break;
            case em_tlv_type_affiliated_ap_metrics:
                if (handle_mlo_metrics &&
                        handle_affiliated_ap_metrics_tlv(tlv->value, ntohs(tlv->len)) != 0) {
                    em_printfout("affiliated_ap_metrics_tlv failed, skipping TLV");
                }
                break;
            case em_tlv_type_radio_metric:
                if (handle_radio_metrics_tlv(tlv->value, ntohs(tlv->len)) != 0) {
                    em_printfout("radio_metrics_tlv failed, skipping TLV");
                }
                break;
            case em_tlv_type_assoc_sta_traffic_sts:
                if (handle_assoc_sta_traffic_stats(tlv->value, ntohs(tlv->len),
                        handle_mlo_metrics ? NULL : &bssid) != 0) {
                    em_printfout("assoc_sta_traffic_stats failed, skipping TLV");
                }
                break;
            case em_tlv_type_assoc_sta_link_metric:
                if (handle_assoc_sta_link_metrics_tlv(tlv->value, ntohs(tlv->len)) != 0) {
                    em_printfout("assoc_sta_link_metrics_tlv failed, skipping TLV");
                }
                break;
            case em_tlv_type_assoc_sta_ext_link_metric:
                if (handle_assoc_sta_ext_link_metrics_tlv(tlv->value, ntohs(tlv->len)) != 0) {
                    em_printfout("assoc_sta_ext_link_metrics_tlv failed, skipping TLV");
                }
                break;
            case em_tlv_type_assoc_wifi6_sta_rprt:
                /* future implementation */
                break;
            case em_tlv_type_vendor_specific: {
                em_vendor_specific_t *vendor_tlv = reinterpret_cast<em_vendor_specific_t *> (tlv->value);
                size_t len = ntohs(tlv->len);
                uint16_t tlv_id;
                if ((len >= sizeof(airties_vendor_oui) + sizeof(tlv_id)) && (memcmp(vendor_tlv->vendor_oui, airties_vendor_oui, sizeof(airties_vendor_oui)) == 0)) {
                    memcpy(&tlv_id, vendor_tlv->data, sizeof(tlv_id));
                    tlv_id = ntohs(tlv_id);
                    if (tlv_id == em_tlv_type_device_metrics) {
                        len -= sizeof(airties_vendor_oui) + sizeof(tlv_id);
                        if (handle_device_metrics_vendor_tlv(vendor_tlv->data + sizeof(tlv_id), len) != 0) {
                            em_printfout("device_metrics_vendor_tlv failed, skipping TLV");
                        }
                    } else if (tlv_id == em_tlv_type_eth_stats) {
                        len -= sizeof(airties_vendor_oui) + sizeof(tlv_id);
                        if (handle_eth_stats_vendor_tlv(vendor_tlv->data + sizeof(tlv_id), static_cast<unsigned int> (len)) != 0) {
                            em_printfout("eth_stats_vendor_tlv failed, skipping TLV");
                        }
                    } else {
                        em_printfout("unknown Airties vendor tlv_id 0x%04x, skipping TLV", tlv_id);
                    }
                } else {
                    if (handle_assoc_sta_vendor_link_metrics_tlv(tlv->value, ntohs(tlv->len),
                            &first_client_type_seen) != 0) {
                        em_printfout("assoc_sta_vendor_link_metrics_tlv failed, skipping TLV");
                    }
                }
                break;
            }
            default:
                break;
        }
        tmp_len -= tlv_total;
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + tlv_total);
    }

    dm->set_db_cfg_param(db_cfg_type_sta_metrics_update, "");
    if (first_client_type_seen) {
        get_mgr()->publish_network_topology();
    }

    get_mgr()->publish_metrics_updated(dm);

    return 0;
}

int em_metrics_t::handle_vendor_msg(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv, *tlv_start;
    size_t tmp_len, base_len;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    if (em_msg_t(em_msg_type_topo_vendor, get_profile_type(), buff, len).validate(errors) == 0) {
        printf("%s:%d: Vendor msg validation failed\n", __func__, __LINE__);
        return -1;
    }

    tlv_start =  reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    base_len = static_cast<size_t> (len) - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    tlv = tlv_start;
    tmp_len = base_len;

    while ((tlv->type != em_tlv_type_eom) && (tmp_len > 0)) {
        if (tlv->type == em_tlv_type_vendor_specific) {
            handle_link_stats_alarm_rprt_tlv(tlv->value, ntohs(tlv->len));
        }
        tmp_len -= (sizeof(em_tlv_t) + static_cast<size_t> (ntohs(tlv->len)));
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + ntohs(tlv->len));
    }

    return 0;
}

int em_metrics_t::send_associated_sta_link_metrics_msg(mac_address_t sta_mac)
{
    em_msg_builder_t msg;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    dm_easy_mesh_t *dm = get_data_model();

    msg.add_1905_header(dm->get_agent_al_interface_mac(), dm->get_ctrl_al_interface_mac(),
        em_msg_type_assoc_sta_link_metrics_query, get_mgr()->get_next_msg_id());

    // One STA MAC Address Type TLV (see section 17.2.23).
    msg.add_tlv(em_tlv_type_sta_mac_addr, sta_mac, sizeof(mac_address_t));

    if (msg.add_eom() == false) {
        em_printfout("Associated STA Link Metrics Query build failed");
        return -1;
    }

    if (em_msg_t(em_msg_type_assoc_sta_link_metrics_query, em_profile_type_3, msg.get_buff(), msg.get_len()).validate(errors) == 0) {
        printf("Associated STA Link Metrics Query msg validation failed\n");
        return -1;
    }

    if (send_frame(msg.get_buff(), msg.get_len())  < 0) {
        printf("%s:%d: Associated STA Link Metrics Query send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }

    printf("%s:%d: Associated STA Link Metrics Query send success\n", __func__, __LINE__);
    return static_cast<int>(msg.get_len());
}

void em_metrics_t::send_all_associated_sta_link_metrics_msg()
{
    dm_easy_mesh_t *dm;
    dm_sta_t *sta;

    dm = get_data_model();
    sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
    while (sta != NULL) {
        if (sta->m_sta_info.associated == true) {
            send_associated_sta_link_metrics_msg(sta->m_sta_info.id);
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
    }
}

void em_metrics_t::send_associated_sta_link_metrics_resp_msg()
{
    dm_easy_mesh_t *dm;
    dm_sta_t *sta;

    dm = get_current_cmd()->get_data_model();
    sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_assoc_map));
    while (sta != NULL) {
        send_associated_link_metrics_response(sta->m_sta_info.id, dm->get_msg_id());
        sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_assoc_map, sta));
    }
    set_state(em_state_agent_configured);
}

int em_metrics_t::send_associated_link_metrics_response(mac_address_t sta_mac, unsigned short msg_id)
{
    em_msg_builder_t msg;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    dm_easy_mesh_t *dm = get_data_model();
    std::vector<dm_sta_t> stations;
    mac_addr_str_t mac_str;
    bool sta_found = false;
    dm_sta_t *sta = NULL;
    dm_sta_t affiliated_sta;
    em_assoc_sta_mld_info_t mld_rows[EM_MAX_ASSOC_STA_MLD];
    em_assoc_sta_mld_info_t *assoc_sta_mld_info = NULL;
    unsigned int num_mld = 0;
    unsigned int i;
    em_profile_type_t peer_profile = dm->get_device()->get_peer_profile();
    em_profile_type_t profile = (peer_profile == em_profile_type_reserved) ?
        em_profile_type_1 : std::min(get_profile_type(), peer_profile);

    dm->copy_sta_snapshot(stations);
    for (dm_sta_t &station : stations) {
        if (memcmp(station.m_sta_info.id, sta_mac, sizeof(mac_address_t)) == 0) {
            sta = &station;
            sta_found = true;
            break;
        }
    }

    if (sta == NULL) {
        //TODO: Have to fix Failed TLV while sending empty frame with error code
        return -1;
    }

    dm_easy_mesh_t::macbytes_to_string(sta_mac, mac_str);

    // For a Client MLD query, report metrics for each Affiliated STA (10.3.1)
    // and include the Associated STA MLD Configuration Report TLV (17.2.98).
    // Profile 1/2 peers keep the non-MLO reporting.
    if (profile > em_profile_type_2) {
        num_mld = dm->copy_assoc_sta_mld_info(mld_rows);
        for (i = 0; i < num_mld; i++) {
            if (memcmp(mld_rows[i].mac_addr, sta_mac, sizeof(mac_address_t)) == 0) {
                assoc_sta_mld_info = &mld_rows[i];
                break;
            }
        }
    }

    msg.add_1905_header(dm->get_ctl_mac(), dm->get_agent_al_interface_mac(), em_msg_type_assoc_sta_link_metrics_rsp, msg_id);

    if (assoc_sta_mld_info == NULL) {
        //Assoc sta link metrics 17.2.24
        msg.commit_tlv(em_tlv_type_assoc_sta_link_metric,
            create_assoc_sta_link_metrics_tlv(msg.tlv_value(), sta_mac, sta));
    } else {
        //Assoc sta link metrics 17.2.24 for each Affiliated STA
        for (i = 0; i < assoc_sta_mld_info->num_affiliated_sta; i++) {
            if (!dm->copy_affiliated_sta(assoc_sta_mld_info, &assoc_sta_mld_info->affiliated_sta[i], &affiliated_sta)) {
                continue;
            }
            msg.commit_tlv(em_tlv_type_assoc_sta_link_metric,
                create_assoc_sta_link_metrics_tlv(msg.tlv_value(),
                    assoc_sta_mld_info->affiliated_sta[i].link_addr, &affiliated_sta));
        }
    }

    //Error code  TLV 17.2.36
    msg.commit_tlv(em_tlv_type_error_code, create_error_code_tlv(msg.tlv_value(), sta_mac, sta_found, false));

    if (profile > em_profile_type_1 && assoc_sta_mld_info == NULL) {
        //assoc ext link metrics 17.2.62
        msg.commit_tlv(em_tlv_type_assoc_sta_ext_link_metric,
            create_assoc_ext_sta_link_metrics_tlv(msg.tlv_value(), sta_mac, sta));
    } else if (profile > em_profile_type_1) {
        //assoc ext link metrics 17.2.62 for each Affiliated STA
        for (i = 0; i < assoc_sta_mld_info->num_affiliated_sta; i++) {
            if (!dm->copy_affiliated_sta(assoc_sta_mld_info, &assoc_sta_mld_info->affiliated_sta[i], &affiliated_sta)) {
                continue;
            }
            msg.commit_tlv(em_tlv_type_assoc_sta_ext_link_metric,
                create_assoc_ext_sta_link_metrics_tlv(msg.tlv_value(),
                    assoc_sta_mld_info->affiliated_sta[i].link_addr, &affiliated_sta));
        }
    }

    //assoc vendor link metrics
    msg.commit_tlv(em_tlv_type_vendor_specific, create_assoc_vendor_sta_link_metrics_tlv(msg.tlv_value(), sta_mac, sta));

    //Associated STA MLD Configuration Report TLV 17.2.98 (Profile-3)
    if (assoc_sta_mld_info != NULL) {
        msg.commit_tlv(em_tlv_type_assoc_sta_mld_conf_rep,
            static_cast<em_t *>(this)->create_assoc_sta_mld_config_report_tlv(msg.tlv_value(), *assoc_sta_mld_info));
    }

    if (msg.add_eom() == false) {
        em_printfout("Associated STA Link Metrics build failed for %s", mac_str);
        return -1;
    }

    if (em_msg_t(em_msg_type_assoc_sta_link_metrics_rsp, profile, msg.get_buff(), msg.get_len()).validate(errors) == 0) {
        printf("%s:%d: Associated STA Link Metrics validation failed for %s\n", __func__, __LINE__, mac_str);
        return -1;
    }

    if (send_frame(msg.get_buff(), msg.get_len())  < 0) {
        printf("%s:%d: Associated STA Link Metrics  send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }
    printf("%s:%d: Associated STA Link Metrics for sta %s sent successfully\n", __func__, __LINE__, mac_str);

    return static_cast<int>(msg.get_len());
}

short em_metrics_t::send_single_beacon_metrics_query(mac_address_t sta_mac, bssid_t bssid)
{
    em_msg_builder_t msg;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    short sz = 0;
    dm_easy_mesh_t *dm;

    dm = get_data_model();
    em_cmd_t *cmd = get_current_cmd();
    bool ack_gated_retry = (cmd != NULL && cmd->get_data_model() != NULL &&
        cmd->supports_retry_state());

    // For beacon_report commands, send once and wait for ACK or orchestration timeout.
    static constexpr time_t BEACON_QUERY_TIMEOUT_SECS = 10;

    struct timespec ts;
    util::monotonic_now(&ts);
    time_t now = ts.tv_sec;
    if (ack_gated_retry == true) {
        time_t last_tx = cmd->get_query_tx_time();
        if (last_tx != 0) {
            em_printfout("Beacon Metrics Query already sent for sta:%s, waiting for ACK or timeout",
                util::mac_to_string(sta_mac).c_str());
            return 0;
        }
    } else {
        dm_sta_t *dm_sta = dm->find_sta(sta_mac, bssid);
        if (dm_sta != NULL && dm_sta->m_sta_info.beacon_query_sent_time != 0) {
            if ((now - dm_sta->m_sta_info.beacon_query_sent_time) < BEACON_QUERY_TIMEOUT_SECS) {
                // em_printfout("Beacon Metrics Query retry window active for sta:%s (sent %lds ago), skipping.......",
                // util::mac_to_string(sta_mac).c_str(),
                // static_cast<long>(now - dm_sta->m_sta_info.beacon_query_sent_time));
            return 0;
            }
        }
    }

    dm = get_data_model();

    em_printfout("Sending beacon metrics query for STA: %s", util::mac_to_string(sta_mac).c_str());

    unsigned short tracked_msg_id = 0;
    if (ack_gated_retry) {
        tracked_msg_id = cmd->get_data_model()->get_msg_id();
    }
    unsigned short query_msg_id = (tracked_msg_id != 0) ? tracked_msg_id : get_mgr()->get_next_msg_id();
    // em_printfout("  MID=%u for sta:%s", query_msg_id, util::mac_to_string(sta_mac).c_str());

    msg.add_1905_header(dm->get_agent_al_interface_mac(), dm->get_ctrl_al_interface_mac(), em_msg_type_beacon_metrics_query, query_msg_id);

    //Beacon Metrics Query TLV (see section 17.2.27).
    // When the controller is forwarding a received beacon query, use its cmd params directly.
    if (get_state() == em_state_beacon_report_pending && cmd != NULL) {
        em_cmd_beacon_metrics_param_t *params = &cmd->get_param()->u.beacon_metrics_params;
        sz = create_beacon_metrics_query_tlv(msg.tlv_value(), params->sta_mac_addr, params->bssid);
    } else {
        sz = create_beacon_metrics_query_tlv(msg.tlv_value(), sta_mac, bssid);
    }
    if (sz < 0) {
        em_printfout("Failed to create beacon metrics query tlv for sta:%s and bssid:%s", util::mac_to_string(sta_mac).c_str(), util::mac_to_string(bssid).c_str());
        return -1;
    }
    msg.commit_tlv(em_tlv_type_bcon_metric_query, sz);

    if (msg.add_eom() == false) {
        em_printfout("Beacon Metrics Query build failed");
        return -1;
    }

    if (em_msg_t(em_msg_type_beacon_metrics_query, em_profile_type_2, msg.get_buff(), msg.get_len()).validate(errors) == 0) {
        em_printfout("Beacon Metrics Query msg validation failed");
        return -1;
    }

    if (send_frame(msg.get_buff(), msg.get_len())  < 0) {
        em_printfout("Beacon Metrics Query send failed, error:%d", errno);
        return -1;
    }

    // Track outstanding query MID in the current command DM for ACK correlation.
    if (ack_gated_retry && tracked_msg_id == 0) {
        cmd->get_data_model()->set_msg_id(query_msg_id);
    }

    if (ack_gated_retry) {
        cmd->set_query_tx_time(now);
    }

    em_printfout("Beacon Metrics Query send success for sta:%s", util::mac_to_string(sta_mac).c_str());

    // For non command-local
    if (!ack_gated_retry) {
        dm_sta_t *sta_sent = dm->find_sta(sta_mac, bssid);
        if (sta_sent != NULL) {
            sta_sent->m_sta_info.beacon_query_sent_time = now;
        }
    }

    return static_cast<short>(msg.get_len());
}

short em_metrics_t::send_single_beacon_metrics_query_msg()
{
    dm_easy_mesh_t *dm = get_data_model();
    if (dm == NULL) {
        return 0;
    }

    em_cmd_t *cmd = get_current_cmd();
    if (cmd == NULL) {
        return 0;
    }

    send_single_beacon_metrics_query(cmd->get_param()->u.beacon_metrics_params.sta_mac_addr,
                                     cmd->get_param()->u.beacon_metrics_params.bssid);

    return 0;
}

short em_metrics_t::send_beacon_metrics_query(mac_address_t sta_mac, bssid_t bssid)
{
    dm_easy_mesh_t *dm = get_data_model();

    if (dm == NULL) {
        return 0;
    }

    /* For MLD clients, the HAL now expands a single query into per-link Beacon
     * Requests covering every established link, so only one query is sent here
     * to avoid sending duplicate over-the-air requests per affiliated link. */
    send_single_beacon_metrics_query(sta_mac, bssid);

    return 0;
}

int em_metrics_t::send_beacon_metrics_response()
{
    em_msg_builder_t msg;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    dm_easy_mesh_t *dm = get_data_model();
    bool sta_found = false;
    dm_sta_t *sta;

    sta = reinterpret_cast<dm_sta_t *> (hash_map_get_first(get_current_cmd()->get_data_model()->m_sta_map));
    if (sta == NULL) {
        em_printfout("No STA in beacon report data model, cannot send response");
        return -1;
    }

    msg.add_1905_header(dm->get_ctl_mac(), dm->get_agent_al_interface_mac(), em_msg_type_beacon_metrics_rsp, get_mgr()->get_next_msg_id());

    //Beacon Metrics Response 17.1.23
    msg.commit_tlv(em_tlv_type_bcon_metric_rsp, create_beacon_metrics_response_tlv(msg.tlv_value()));

    //Error code  TLV 17.2.36
    msg.commit_tlv(em_tlv_type_error_code, create_error_code_tlv(msg.tlv_value(), sta->m_sta_info.id, sta_found, false));

    if (msg.add_eom() == false) {
        em_printfout("Beacon Metrics Response build failed");
        return -1;
    }

    if (em_msg_t(em_msg_type_beacon_metrics_rsp, em_profile_type_2, msg.get_buff(), msg.get_len()).validate(errors) == 0) {
        em_printfout("Beacon Metrics Response validation failed");
        return -1;
    }

    if (send_frame(msg.get_buff(), msg.get_len())  < 0) {
        em_printfout("Beacon Metrics Response send failed, error:%d", errno);
        return -1;
    }

    em_printfout("Beacon Metrics Response send success for sta:%s reports:%u",
        util::mac_to_string(sta->m_sta_info.id).c_str(), sta->m_sta_info.num_beacon_meas_report);

    set_state(em_state_beacon_report_complete);
    return static_cast<int>(msg.get_len());
}

int em_metrics_t::send_link_quality_report()
{
    em_msg_builder_t msg;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    dm_easy_mesh_t *dm = get_data_model();
    mac_addr_str_t mac_str;

    msg.add_1905_header(dm->get_ctl_mac(), dm->get_agent_al_interface_mac(), em_msg_type_topo_vendor, get_mgr()->get_next_msg_id());

    //Add Link Stats alarm tlv
    //todo: add type id for future usage
    msg.commit_tlv(em_tlv_type_vendor_specific, create_link_stats_alarm_tlv(msg.tlv_value()));

    if (msg.add_eom() == false) {
        em_printfout("Link Stats msg build failed");
        return -1;
    }

    if (em_msg_t(em_msg_type_topo_vendor, em_profile_type_2, msg.get_buff(), msg.get_len()).validate(errors) == 0) {
        em_printfout("Link Stats msg validation failed for %s", mac_str);
        //return -1;
    }

    if (send_frame(msg.get_buff(), msg.get_len())  < 0) {
        em_printfout("Link Stats msg send failed, error:%d", errno);
        return -1;
    }

    em_printfout("Link Stats msg send success");

    set_state(em_state_agent_configured);

    return static_cast<int>(msg.get_len());
}


int em_metrics_t::send_ap_metrics_response(em_cmd_t *cmd)
{
    em_msg_builder_t msg;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    dm_easy_mesh_t *dm = get_data_model();
    em_cmd_ap_metrics_rprt_params_t *params = &cmd->get_param()->u.ap_metrics_params;
    std::vector<dm_sta_t> stations;
    int bss_index = 0;
    em_assoc_sta_mld_info_t *sta_mld_info = NULL;
    em_affiliated_sta_info_t *affiliated_sta = NULL;
    std::vector<em_ap_mld_info_t> ap_mld_rows;
    dm_sta_t link_sta;
    bool is_mld_associated = false;
    bool report_mlo = get_profile_type() > em_profile_type_2 &&
        dm->get_device()->get_peer_profile() > em_profile_type_2;
    em_assoc_sta_mld_info_t mld_rows[EM_MAX_ASSOC_STA_MLD];
    mac_address_t sta_link_mac = {0};
    bool is_link_found = false;
    unsigned int num_mld = 0;
    unsigned int mld_idx;
    unsigned int link_idx;

    dm->copy_sta_snapshot(stations);
    if (report_mlo) {
        num_mld = dm->copy_assoc_sta_mld_info(mld_rows);
        dm->copy_ap_mld_info(ap_mld_rows);
    }
    msg.add_1905_header(dm->get_ctl_mac(), dm->get_agent_al_interface_mac(), em_msg_type_ap_metrics_rsp, get_mgr()->get_next_msg_id());

    //AP Metrics Response 17.1.17
    //AP Metrics TLV (17.2.22)
    for (bss_index = 0; bss_index < static_cast<int>(dm->m_num_bss); bss_index++) {

        if(dm->m_bss[bss_index].get_bss_info()->vap_mode != em_vap_mode_ap) {
            em_printfout("Vap mode is not ap, skipping");
            continue;
        }

        mac_address_t zero_bssid = {0};
        if (memcmp(dm->m_bss[bss_index].get_bss_info()->bssid.mac, zero_bssid, sizeof(mac_address_t)) == 0) {
            /* Unconfigured VAP with no BSSID assigned; do not emit metrics for it. */
            continue;
        }

        msg.commit_tlv(em_tlv_type_ap_metrics, create_ap_metrics_tlv(msg.tlv_value(), dm->m_bss[bss_index], params));

        //AP Extended Metrics TLV (17.2.61)
        if (get_profile_type() > em_profile_type_1) {
            msg.commit_tlv(em_tlv_type_ap_ext_metric, create_ap_ext_metrics_tlv(msg.tlv_value(), dm->m_bss[bss_index], params));
        }

        //now search if this sta is associated to this
        for (dm_sta_t &station : stations) {
            dm_sta_t *sta = &station;
            if (memcmp(sta->get_sta_info()->bssid, dm->m_bss[bss_index].m_bss_info.bssid.mac, sizeof(mac_address_t)) != 0) {
                continue;
            }
            // The snapshot can hold retained disassociated rows; only currently associated STAs belong in AP metrics
            if (!sta->m_sta_info.associated) {
                continue;
            }
            // Profile 1/2 peers keep the non-MLO reporting
            sta_mld_info = NULL;
            for (mld_idx = 0; mld_idx < num_mld; mld_idx++) {
                if (memcmp(mld_rows[mld_idx].mac_addr, sta->m_sta_info.id, sizeof(mac_address_t)) == 0) {
                    sta_mld_info = &mld_rows[mld_idx];
                    break;
                }
            }

            //Associated STA Traffic Stats TLV (17.2.35)
            //Profile 3+ reports a Client MLD once with aggregated counters below (10.2.1).
            if (sta_mld_info == NULL) {
                msg.commit_tlv(em_tlv_type_assoc_sta_traffic_sts, create_assoc_sta_traffic_stats_tlv(msg.tlv_value(), sta));
            }

            // Non MLO client reports with its own MAC; Client MLD reports with the link address of this BSS
            is_link_found = false;
            if (sta_mld_info == NULL) {
                memcpy(sta_link_mac, sta->m_sta_info.id, sizeof(mac_address_t));
                is_link_found = true;
            } else {
                for (link_idx = 0; link_idx < sta_mld_info->num_affiliated_sta; link_idx++) {
                    affiliated_sta = &sta_mld_info->affiliated_sta[link_idx];
                    if (memcmp(affiliated_sta->bssid, sta->m_sta_info.bssid, sizeof(bssid_t)) == 0) {
                        memcpy(sta_link_mac, affiliated_sta->link_addr, sizeof(mac_address_t));
                        is_link_found = true;
                        break;
                    }
                }
            }

            // Link metrics need the link address, so skip them if the MLD mapping has no link for this BSS
            if (is_link_found) {
                //Associated STA Link Metrics TLV (17.2.24).
                msg.commit_tlv(em_tlv_type_assoc_sta_link_metric,
                    create_assoc_sta_link_metrics_tlv(msg.tlv_value(), sta_link_mac, sta));

                //Associated STA Extended Link Metrics TLV (17.2.62)
                if (get_profile_type() > em_profile_type_1) {
                    msg.commit_tlv(em_tlv_type_assoc_sta_ext_link_metric,
                        create_assoc_ext_sta_link_metrics_tlv(msg.tlv_value(), sta_link_mac, sta));
                }
            }

            //Associated Wi-Fi 6 STA Status Report TLV (17.2.73)
            //Profile-3 msg, hence failing even though optional
            if (get_profile_type() > em_profile_type_2) {
                msg.commit_tlv(em_tlv_type_assoc_wifi6_sta_rprt, create_assoc_wifi6_sta_sta_report_tlv(msg.tlv_value(), sta));
            }

            //assoc vendor link metrics
            msg.commit_tlv(em_tlv_type_vendor_specific, create_assoc_vendor_sta_link_metrics_tlv(msg.tlv_value(), sta->m_sta_info.id, sta));

        }
    }

    //Profile-3 Multi-Link metrics (10.2.1)
    if (report_mlo) {
        for (mld_idx = 0; mld_idx < num_mld; mld_idx++) {
            sta_mld_info = &mld_rows[mld_idx];

            // The MLD metadata outlives disassociation; do not report zeros for a departed Client MLD
            is_mld_associated = false;
            for (link_idx = 0; link_idx < sta_mld_info->num_affiliated_sta; link_idx++) {
                if (dm->copy_affiliated_sta(sta_mld_info, &sta_mld_info->affiliated_sta[link_idx], &link_sta) &&
                        link_sta.m_sta_info.associated) {
                    is_mld_associated = true;
                    break;
                }
            }
            if (!is_mld_associated) {
                continue;
            }

            //Associated STA Traffic Stats TLV (17.2.35), one per Client MLD
            msg.commit_tlv(em_tlv_type_assoc_sta_traffic_sts, create_assoc_sta_mld_traffic_stats_tlv(msg.tlv_value(), sta_mld_info));

            //Affiliated STA Metrics TLV (17.2.100), one per Affiliated STA
            for (link_idx = 0; link_idx < sta_mld_info->num_affiliated_sta; link_idx++) {
                affiliated_sta = &sta_mld_info->affiliated_sta[link_idx];
                // Report only links that are currently associated; a departed link is not an active affiliation of the Client MLD
                if (!dm->copy_affiliated_sta(sta_mld_info, affiliated_sta, &link_sta) || !link_sta.m_sta_info.associated) {
                    continue;
                }
                short sz = create_affiliated_sta_metrics_tlv(msg.tlv_value(), sta_mld_info, affiliated_sta);
                if (sz != 0) {
                    msg.commit_tlv(em_tlv_type_affiliated_sta_metrics, sz);
                }
            }
        }

        //Affiliated AP Metrics TLV (17.2.101), one per Affiliated AP operated by this Agent
        for (auto &ap_mld_info : ap_mld_rows) {
            for (link_idx = 0; link_idx < ap_mld_info.num_affiliated_ap; link_idx++) {
                if (ap_mld_info.affiliated_ap[link_idx].mac_addr_valid == false) {
                    continue;
                }
                short sz = create_affiliated_ap_metrics_tlv(msg.tlv_value(), &ap_mld_info.affiliated_ap[link_idx]);
                if (sz != 0) {
                    msg.commit_tlv(em_tlv_type_affiliated_ap_metrics, sz);
                }
            }
        }
    }

    for (int i = 0; i < params->num_radios; i++) {
        //Radio Metrics TLV (17.2.60)
        if (get_profile_type() > em_profile_type_1) {
            short sz = create_radio_metrics_tlv(msg.tlv_value(), i, params);
            if (sz == 0) {
                em_printfout("create_radio_metrics_tlv size equals to zero\n");
                continue;
            }
            msg.commit_tlv(em_tlv_type_radio_metric, sz);
        }
    }

    //Device Metrics vendor TLV (Airties): commit_tlv() drops it if the frame is full
    short vendor_sz = create_vendor_device_metrics_tlv(msg.tlv_value(), params);
    if (vendor_sz == 0) {
        em_printfout("create_vendor_device_metrics_tlv size equals to zero\n");
    } else {
        msg.commit_tlv(em_tlv_type_vendor_specific, vendor_sz);
    }

    //Ethernet Stats vendor TLV (Airties): omitted when the device has no Ethernet ports
    /* Keep room for this TLV's header and the EOM TLV, an overflow would fail the whole frame */
    unsigned int eth_used = msg.get_len() + static_cast<unsigned int> (2 * sizeof(em_tlv_t));
    size_t eth_room = (eth_used < EM_MAX_MSG_SZ) ? (EM_MAX_MSG_SZ - eth_used) : 0;
    short eth_sz = create_vendor_eth_stats_tlv(msg.tlv_value(), eth_room);
    if (eth_sz > 0) {
        msg.commit_tlv(em_tlv_type_vendor_specific, eth_sz);
    }

    if (msg.add_eom() == false) {
        em_printfout("AP Metrics Response build failed for agent:%s",
            util::mac_to_string(dm->get_agent_al_interface_mac()).c_str());
        return -1;
    }

    if (em_msg_t(em_msg_type_ap_metrics_rsp, get_profile_type(), msg.get_buff(), msg.get_len()).validate(errors) == 0) {
        em_printfout("AP Metrics Response validation failed for agent:%s, still sending",
            util::mac_to_string(dm->get_agent_al_interface_mac()).c_str());
        //return -1;
    }

    if (send_frame(msg.get_buff(), msg.get_len())  < 0) {
        em_printfout("AP Metrics Response send failed, error:%d\n", errno);
        return -1;
    }

    em_printfout("AP Metrics Response sent for %u BSSs, %d Radios", dm->m_num_bss, params->num_radios);

    return static_cast<int>(msg.get_len());
}

/* STA_MAC of the Associated STA Link Metrics (17.2.24) and Extended Link Metrics (17.2.62) TLVs.
 * For an MLD client this is the Affiliated STA MAC on the BSS, not the Client MLD MAC, which
 * stays in m_sta_info.id. Non-MLD clients have no link_mac and use their STA MAC. */
static const unsigned char *link_metrics_sta_mac(const dm_sta_t *const sta)
{
    static const mac_address_t zero_mac = { 0 };

    if (memcmp(sta->m_sta_info.link_mac, zero_mac, sizeof(mac_address_t)) != 0) {
        return sta->m_sta_info.link_mac;
    }
    return sta->m_sta_info.id;
}

short em_metrics_t::create_assoc_sta_link_metrics_tlv(unsigned char *buff, mac_address_t sta_mac, const dm_sta_t *const sta)
{
    size_t len = 0;
    em_assoc_sta_link_metrics_t *assoc_sta_metrics = reinterpret_cast<em_assoc_sta_link_metrics_t*> (buff);
    em_assoc_link_metrics_t *metrics;

    if (sta == NULL) {
        memcpy(&assoc_sta_metrics->sta_mac, sta_mac, sizeof(assoc_sta_metrics->sta_mac));
        len += sizeof(assoc_sta_metrics->sta_mac);

        assoc_sta_metrics->num_bssids = 0;
        len += sizeof(assoc_sta_metrics->num_bssids);
        return static_cast<short> (len);
    }
    else {
        metrics	= &assoc_sta_metrics->assoc_link_metrics[0];
        const unsigned char *reported_sta_mac =
            (memcmp(sta->m_sta_info.id, sta_mac, sizeof(mac_address_t)) == 0)
                ? link_metrics_sta_mac(sta) : sta_mac;
        memcpy(&assoc_sta_metrics->sta_mac, reported_sta_mac,
            sizeof(assoc_sta_metrics->sta_mac));
        len += sizeof(assoc_sta_metrics->sta_mac);

        assoc_sta_metrics->num_bssids = 1;
        len += sizeof(assoc_sta_metrics->num_bssids);

        memcpy(&metrics->bssid, &sta->m_sta_info.bssid, sizeof(metrics->bssid));
        len += sizeof(metrics->bssid);

        metrics->time_delta_ms = htonl(sta->m_sta_info.delta_ms);
        len += sizeof(metrics->time_delta_ms);

        metrics->est_mac_data_rate_dl = htonl(sta->m_sta_info.est_dl_rate);
        len += sizeof(metrics->est_mac_data_rate_dl);

        metrics->est_mac_data_rate_ul = htonl(sta->m_sta_info.est_ul_rate);
        len += sizeof(metrics->est_mac_data_rate_ul);

        metrics->rcpi = sta->m_sta_info.rcpi;
        len += sizeof(metrics->rcpi);
    }
    return static_cast<short> (len);
}

short em_metrics_t::create_assoc_ext_sta_link_metrics_tlv(unsigned char *buff, mac_address_t sta_mac, const dm_sta_t *const sta)
{
    size_t len = 0;
    em_assoc_sta_ext_link_metrics_t *assoc_sta_metrics = reinterpret_cast<em_assoc_sta_ext_link_metrics_t*> (buff);
    em_assoc_ext_link_metrics_t *metrics;

    if (sta == NULL) {
        memcpy(&assoc_sta_metrics->sta_mac, sta_mac, sizeof(assoc_sta_metrics->sta_mac));
        len += sizeof(assoc_sta_metrics->sta_mac);

        assoc_sta_metrics->num_bssids = 0;
        len += sizeof(assoc_sta_metrics->num_bssids);
        return static_cast<short> (len);
    }
    else {
        metrics	= &assoc_sta_metrics->assoc_ext_link_metrics[0];
        const unsigned char *reported_sta_mac =
            (memcmp(sta->m_sta_info.id, sta_mac, sizeof(mac_address_t)) == 0)
                ? link_metrics_sta_mac(sta) : sta_mac;
        memcpy(assoc_sta_metrics->sta_mac, reported_sta_mac,
            sizeof(assoc_sta_metrics->sta_mac));
        len += sizeof(assoc_sta_metrics->sta_mac);

        assoc_sta_metrics->num_bssids = 1;
        len += sizeof(assoc_sta_metrics->num_bssids);

        memcpy(metrics->bssid, sta->m_sta_info.bssid, sizeof(metrics->bssid));
        len += sizeof(metrics->bssid);

        metrics->last_data_dl_rate = htonl(sta->m_sta_info.last_dl_rate);
        len += sizeof(metrics->last_data_dl_rate);

        metrics->last_data_ul_rate = htonl(sta->m_sta_info.last_ul_rate);
        len += sizeof(metrics->last_data_ul_rate);

        metrics->util_receive = htonl(sta->m_sta_info.util_rx);
        len += sizeof(metrics->util_receive);

        metrics->util_transmit = htonl(sta->m_sta_info.util_tx);
        len += sizeof(metrics->util_transmit);
    }
    return static_cast<short> (len);
}

short em_metrics_t::create_assoc_vendor_sta_link_metrics_tlv(unsigned char *buff, mac_address_t sta_mac, const dm_sta_t *const sta)
{
    size_t len = 0;
    em_assoc_sta_vendor_link_metrics_t *assoc_sta_metrics = NULL;
    em_vendor_specific_t *vendor_metrics = reinterpret_cast<em_vendor_specific_t *> (buff);
    // vendor_metrics->data layout: [attr_id (1 byte)][vendor_data...]
    unsigned char *vendor_data = vendor_metrics->data + sizeof(unsigned char);

    assoc_sta_metrics = reinterpret_cast<em_assoc_sta_vendor_link_metrics_t *> (vendor_data);

    memcpy(vendor_metrics->vendor_oui, comcast_vendor_oui, sizeof(vendor_metrics->vendor_oui));
    len += sizeof(vendor_metrics->vendor_oui);

    vendor_metrics->data[0] = static_cast<unsigned char> (vendor_ext_attr_id_client_type);
    len += sizeof(unsigned char);

    if (sta == NULL) {
        memcpy(&assoc_sta_metrics->sta_mac, &sta_mac, sizeof(assoc_sta_metrics->sta_mac));
        len += sizeof(assoc_sta_metrics->sta_mac);

        /*assoc_sta_metrics->num_bssids = 0;
        len += sizeof(assoc_sta_metrics->num_bssids);*/
        return static_cast<short> (len);
    }
    else {
        if ((memcmp(sta->m_sta_info.id, sta_mac, sizeof(mac_address_t)) == 0)) {
            memcpy(assoc_sta_metrics->sta_mac, sta->m_sta_info.id, sizeof(assoc_sta_metrics->sta_mac));
            len += sizeof(assoc_sta_metrics->sta_mac);

            memcpy(&assoc_sta_metrics->bssid, sta->m_sta_info.bssid, sizeof(bssid_t));
            len += sizeof(bssid_t);

            strncpy(assoc_sta_metrics->sta_client_type, sta->m_sta_info.sta_client_type, sizeof(assoc_sta_metrics->sta_client_type));
            len += sizeof(assoc_sta_metrics->sta_client_type);
        }
    }
    return static_cast<short> (len);
}

short em_metrics_t::create_beacon_metrics_query_tlv(unsigned char *buff, mac_address_t sta_mac, bssid_t bssid)
{
    size_t len = 0;
    dm_easy_mesh_t *dm;
    ssid_t ssid = {0};
    dm_sta_t *sta;
    unsigned int j = 0;
    bool ssid_found = false;
    em_op_class_info_t *op_class = nullptr;
    unsigned char final_op_class;
    unsigned char final_channel;
    unsigned char final_rprt_detail;
    const em_cmd_beacon_metrics_param_t *req_params = NULL;

    dm = get_data_model();

    sta = reinterpret_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
    while(sta != NULL) {
        if (memcmp(sta->m_sta_info.id, sta_mac, sizeof(mac_address_t)) == 0) {
            break;
        }
        sta = reinterpret_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
    }

    if (sta == NULL) {
        em_printfout("STA not found for mac:%s", util::mac_to_string(sta_mac).c_str());
        return -1;
    }

    em_cmd_t *cmd = get_current_cmd();
    if (cmd != NULL && get_state() == em_state_beacon_report_pending) {
        req_params = &cmd->get_param()->u.beacon_metrics_params;
    }

    if (req_params != NULL) {
        // Honor the OperatingClass/Channel/SSID/ReportingDetail supplied
        final_op_class = req_params->op_class;
        final_channel = req_params->channel_num;
        final_rprt_detail = req_params->rprt_detail;
        snprintf(ssid, sizeof(ssid_t), "%.*s", req_params->ssid_len, req_params->ssid);
    } else {
        em_printfout("BSS lookup: sta_mac:%s sta->bssid:%s bssid_param:%s num_bss:%u",
            util::mac_to_string(sta_mac).c_str(),
            util::mac_to_string(sta->m_sta_info.bssid).c_str(),
            util::mac_to_string(bssid).c_str(),
            dm->get_num_bss());

        // Try bssid parameter first (from em_sta->bssid), then fall back to sta->m_sta_info.bssid
        for (j = 0; j < dm->get_num_bss(); j++) {
            em_printfout("  BSS[%u] bssid:%s ssid:%s", j,
                util::mac_to_string(dm->m_bss[j].m_bss_info.bssid.mac).c_str(),
                dm->m_bss[j].m_bss_info.ssid);
            if (memcmp(dm->m_bss[j].m_bss_info.bssid.mac, bssid, sizeof(bssid_t)) == 0) {
                snprintf(ssid, sizeof(ssid_t), "%s", dm->m_bss[j].m_bss_info.ssid);
                ssid_found = true;
                em_printfout("BSS found via bssid param: ssid:%s", ssid);
                break;
            }
        }

        if (ssid_found == false) {
            // Fallback: try sta->m_sta_info.bssid
            for (j = 0; j < dm->get_num_bss(); j++) {
                if (memcmp(dm->m_bss[j].m_bss_info.bssid.mac, sta->m_sta_info.bssid, sizeof(bssid_t)) == 0) {
                    snprintf(ssid, sizeof(ssid_t), "%s", dm->m_bss[j].m_bss_info.ssid);
                    ssid_found = true;
                    em_printfout("BSS found via sta->bssid fallback: ssid:%s", ssid);
                    break;
                }
            }
        }

        if (!ssid_found) {
            em_printfout("BSS not found for bssid_param:%s sta->bssid:%s, cannot populate SSID",
                util::mac_to_string(bssid).c_str(),
                util::mac_to_string(sta->m_sta_info.bssid).c_str());
            return -1;
        }

        // Derive op_class and channel from the operating channel report data
        for (unsigned int i = 0; i < dm->m_num_opclass; i++) {
            em_op_class_info_t *candidate = &dm->m_op_class[i].m_op_class_info;
            if ((memcmp(candidate->id.ruid, dm->m_bss[j].m_bss_info.id.ruid, sizeof(mac_address_t)) == 0) &&
                    (candidate->id.type == em_op_class_type_current)) {
                op_class = candidate;
                break;
            }
        }
        if (op_class == nullptr) {
            em_printfout("Could not get current op_class from operating channel report for ruid, cannot build beacon query");
            return -1;
        }

        final_op_class = op_class->op_class;
        final_channel = (op_class->channel == 0) ? 255 : static_cast<unsigned char>(op_class->channel);
        final_rprt_detail = 1;
        if (op_class->channel == 0) {
            em_printfout("Operating channel report had channel 0, falling back to channel 255 (wildcard)");
        } else {
            em_printfout("Using AP operating channel %u from operating channel report for beacon request", op_class->channel);
        }
    }

    em_beacon_metrics_query_t *beacon_metrics = reinterpret_cast<em_beacon_metrics_query_t*> (buff);

    memcpy(beacon_metrics->sta_mac_addr, sta_mac, sizeof(mac_addr_t));
    len += sizeof(beacon_metrics->sta_mac_addr);

    beacon_metrics->op_class = final_op_class;
    len += sizeof(beacon_metrics->op_class);

    beacon_metrics->channel_num = final_channel;
    len += sizeof(beacon_metrics->channel_num);

    memcpy(beacon_metrics->bssid, bssid, sizeof(bssid_t));
    len += sizeof(beacon_metrics->bssid);

    beacon_metrics->rprt_detail = final_rprt_detail;
    len += sizeof(beacon_metrics->rprt_detail);

    beacon_metrics->ssid_len = strlen(ssid);
    len += sizeof(beacon_metrics->ssid_len);

    memcpy(beacon_metrics->ssid, ssid, beacon_metrics->ssid_len);
    len += beacon_metrics->ssid_len;

    if (req_params != NULL && req_params->channel_num == 255 && req_params->num_ap_channel_rprt > 0) {
        // Forward the caller-supplied AP Channel Report list as-is
        uint8_t num_rprts = req_params->num_ap_channel_rprt;
        *(buff + len) = num_rprts;
        len += sizeof(uint8_t);

        for (unsigned int r = 0; r < num_rprts; r++) {
            const em_beacon_ap_channel_rprt_t *rprt = &req_params->ap_channel_rprt[r];
            *(buff + len) = rprt->ap_channel_rprt_len;
            len += sizeof(uint8_t);
            *(buff + len) = rprt->ap_channel_op_class;
            len += sizeof(uint8_t);

            unsigned int num_channels = static_cast<unsigned int>(rprt->ap_channel_rprt_len) - 1;
            for (unsigned int c = 0; c < num_channels; c++) {
                *(buff + len) = rprt->ap_channel_list[c];
                len += sizeof(uint8_t);
            }
        }
    } else {
        // Single AP Channel Report with only the current operating channel
        uint8_t num_rprts = 1;
        *(buff + len) = num_rprts;
        len += sizeof(uint8_t);

        // AP Channel Report: length = 2 (1 byte op_class + 1 byte channel)
        uint8_t rprt_len = 2;
        *(buff + len) = rprt_len;
        len += sizeof(uint8_t);

        *(buff + len) = final_op_class;
        len += sizeof(uint8_t);

        *(buff + len) = final_channel;
        len += sizeof(uint8_t);
    }

    if (req_params != NULL && final_rprt_detail == 1 && req_params->element_list.num_element_id > 0) {
        // Forward the caller-supplied ElementIDList (only meaningful when ReportingDetail == 1)
        *(buff + len) = req_params->element_list.num_element_id;
        len += sizeof(uint8_t);
        for (unsigned int e = 0; e < req_params->element_list.num_element_id; e++) {
            *(buff + len) = req_params->element_list.element_list[e];
            len += sizeof(uint8_t);
        }
    }

    // Print the filled data
    em_printfout("STA MAC Address: %s", util::mac_to_string(beacon_metrics->sta_mac_addr).c_str());
    em_printfout("Operating Class: %u", beacon_metrics->op_class);
    em_printfout("Channel Number: %u", beacon_metrics->channel_num);
    em_printfout("BSSID: %s", util::mac_to_string(beacon_metrics->bssid).c_str());
    em_printfout("Reporting Detail: %u", beacon_metrics->rprt_detail);
    em_printfout("SSID Length: %u", beacon_metrics->ssid_len);
    em_printfout("SSID: %.*s", beacon_metrics->ssid_len, beacon_metrics->ssid);

    return static_cast<short> (len);
}

short em_metrics_t::create_beacon_metrics_response_tlv(unsigned char *buff)
{
    size_t len = 0;
    dm_easy_mesh_t *dm;
    em_beacon_metrics_resp_t *response = reinterpret_cast<em_beacon_metrics_resp_t *> (buff);

    dm = get_current_cmd()->get_data_model();
    dm_sta_t *sta;
    sta = reinterpret_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
    if (sta != NULL) {
        memcpy(response->sta_mac_addr, sta->m_sta_info.id, sizeof(mac_addr_t));
        len += sizeof(response->sta_mac_addr);

        response->reserved = 0;
        len += sizeof(response->reserved);

        response->meas_rprt_count = static_cast<unsigned char> (sta->m_sta_info.num_beacon_meas_report);
        len += sizeof(response->meas_rprt_count);

        memcpy(response->meas_reports, sta->m_sta_info.beacon_report_elem, sta->m_sta_info.beacon_report_len);
        len += sta->m_sta_info.beacon_report_len;
    }

    return static_cast<short> (len);
}

short em_metrics_t::create_ap_metrics_tlv(unsigned char *buff, dm_bss_t &dm_bss, em_cmd_ap_metrics_rprt_params_t *params)
{
    size_t len = 0;
    em_ap_metric_t *ap_metrics = reinterpret_cast<em_ap_metric_t *> (buff);
    int i = 0;

 
    for(i = 0; i < params->num_radios; i++) {
        if (memcmp(dm_bss.m_bss_info.ruid.mac,
            params->ruid[i], sizeof(mac_addr_t)) == 0) {
            break;
        }
    }
    if (i < params->num_radios) {

        memcpy(ap_metrics->bssid, dm_bss.m_bss_info.bssid.mac, sizeof(mac_address_t));
        len += static_cast<size_t> (sizeof(mac_address_t));

        ap_metrics->channel_util = static_cast<unsigned char>(dm_bss.m_bss_info.channel_util);
        len += static_cast<size_t> (sizeof(unsigned char));

        ap_metrics->num_sta = htons(static_cast<uint16_t>(dm_bss.m_bss_info.numberofsta));
        len += static_cast<size_t> (sizeof(unsigned short));

        ap_metrics->est_service_params_BE_bit = 1;
        ap_metrics->est_service_params_BK_bit = (dm_bss.m_bss_info.inc_esp_ac_bk) ? 1 : 0;
        ap_metrics->est_service_params_VO_bit = (dm_bss.m_bss_info.inc_esp_ac_vo) ? 1 : 0;
        ap_metrics->est_service_params_VI_bit = (dm_bss.m_bss_info.inc_esp_ac_vi) ? 1 : 0;
        len += static_cast<size_t> (sizeof(unsigned char));

        if (dm_bss.m_bss_info.inc_esp_ac_be) {
            memcpy(ap_metrics->est_service_params_BE, dm_bss.m_bss_info.est_svc_params_be, sizeof(ap_metrics->est_service_params_BE));
        }
        len += static_cast<size_t> (sizeof(ap_metrics->est_service_params_BE));

        uint8_t *p = buff + len;
        if(dm_bss.m_bss_info.inc_esp_ac_bk)
        {
            memcpy(p, dm_bss.m_bss_info.est_svc_params_bk, EM_ESP_AC_PARAMS_LEN);
            p += EM_ESP_AC_PARAMS_LEN;
            len += EM_ESP_AC_PARAMS_LEN;
        }

        if(dm_bss.m_bss_info.inc_esp_ac_vo)
        {
            memcpy(p, dm_bss.m_bss_info.est_svc_params_vo, EM_ESP_AC_PARAMS_LEN);
            p += EM_ESP_AC_PARAMS_LEN;
            len += EM_ESP_AC_PARAMS_LEN;
        }

        if(dm_bss.m_bss_info.inc_esp_ac_vi)
        {
            memcpy(p, dm_bss.m_bss_info.est_svc_params_vi, EM_ESP_AC_PARAMS_LEN);
            p += EM_ESP_AC_PARAMS_LEN;
            len += EM_ESP_AC_PARAMS_LEN;
        }
    }
    return static_cast<short> (len);
}

short em_metrics_t::create_ap_ext_metrics_tlv(unsigned char *buff, dm_bss_t &dm_bss, em_cmd_ap_metrics_rprt_params_t *params)
{
    size_t len = 0;
    em_ap_ext_metric_t *ap_ext_metrics = reinterpret_cast<em_ap_ext_metric_t *> (buff);
    int i = 0;
    uint32_t bytes;

    for(i = 0; i < params->num_radios; i++) {
        if (memcmp(dm_bss.m_bss_info.ruid.mac,
            params->ruid[i], sizeof(mac_addr_t)) == 0) {
            break;
        }
    }

    if (i < params->num_radios) {
        memcpy(ap_ext_metrics->bssid, dm_bss.m_bss_info.bssid.mac, sizeof(mac_address_t));

        bytes = htonl(dm_bss.m_bss_info.unicast_bytes_sent);
        memcpy(ap_ext_metrics->uni_bytes_sent, &bytes, sizeof(bytes));

        bytes = htonl(dm_bss.m_bss_info.unicast_bytes_rcvd);
        memcpy(ap_ext_metrics->uni_bytes_recv, &bytes, sizeof(bytes));

        bytes = htonl(dm_bss.m_bss_info.multicast_bytes_sent);
        memcpy(ap_ext_metrics->multi_bytes_sent, &bytes, sizeof(bytes));

        bytes = htonl(dm_bss.m_bss_info.multicast_bytes_rcvd);
        memcpy(ap_ext_metrics->multi_bytes_recv, &bytes, sizeof(bytes));

        bytes = htonl(dm_bss.m_bss_info.broadcast_bytes_sent);
        memcpy(ap_ext_metrics->bcast_bytes_sent, &bytes, sizeof(bytes));

        bytes = htonl(dm_bss.m_bss_info.broadcast_bytes_rcvd);
        memcpy(ap_ext_metrics->bcast_bytes_recv, &bytes, sizeof(bytes));
    }

    len = static_cast<size_t> (sizeof(em_ap_ext_metric_t));

    return static_cast<short> (len);
}

static void eth_put_be48(unsigned char *p, uint64_t v)
{
    for (int i = EM_ETH_STATS_COUNTER_SZ - 1; i >= 0; i--) {
        p[i] = static_cast<unsigned char> (v & 0xff);
        v >>= 8;
    }
}

static unsigned int eth_count_set_bits(uint16_t mask)
{
    unsigned int n = 0;
    for (; mask != 0; mask >>= 1) {
        n += mask & 1;
    }
    return n;
}

static uint64_t eth_get_be48(const unsigned char *p)
{
    uint64_t v = 0;
    for (int i = 0; i < EM_ETH_STATS_COUNTER_SZ; i++) {
        v = (v << 8) | p[i];
    }
    return v;
}

short em_metrics_t::create_vendor_eth_stats_tlv(unsigned char *buff, size_t max_len)
{
    const size_t fixed_len = EM_VENDOR_OUI_SIZE + sizeof(uint16_t) + sizeof(em_eth_stats_hdr_t);
    /* port id + 6 mandatory counters + McastPacketsReceived */
    const size_t port_len = 1 + 7 * EM_ETH_STATS_COUNTER_SZ;
    em_vendor_specific_t *vendor = reinterpret_cast<em_vendor_specific_t *> (buff);
    std::vector<em_eth_stats_t> ports;

    for (const auto &port : em_eth_get_ports()) {
        em_eth_stats_t st;
        memset(&st, 0, sizeof(st));
        if (!em_eth_get_stats(port.first, st)) {
            em_printfout("Failed to get net dev stats for %s", port.first.c_str());
            continue;
        }
        st.port_id = port.second;
        ports.push_back(st);
    }

    if (ports.size() > EM_MAX_ETH_PORTS) {
        ports.resize(EM_MAX_ETH_PORTS);
    }
    while (!ports.empty() && (fixed_len + ports.size() * port_len) > max_len) {
        ports.pop_back();
    }
    if (ports.empty()) {
        return 0;
    }

    memcpy(vendor->vendor_oui, airties_vendor_oui, EM_VENDOR_OUI_SIZE);
    uint16_t tlv_id = htons(static_cast<uint16_t> (em_tlv_type_eth_stats));
    memcpy(vendor->data, &tlv_id, sizeof(tlv_id));

    em_eth_stats_hdr_t *hdr = reinterpret_cast<em_eth_stats_hdr_t *> (vendor->data + sizeof(tlv_id));
    hdr->supported_stats = htons(EM_ETH_STATS_MCAST_PKTS_RX_PRESENT);
    hdr->num_ports = static_cast<uint8_t> (ports.size());

    unsigned char *ptr = reinterpret_cast<unsigned char *> (hdr) + sizeof(*hdr);
    for (const auto &st : ports) {
        *ptr++ = st.port_id;
        const uint64_t counters[] = {st.bytes_sent, st.bytes_recv, st.packets_sent, st.packets_recv,
            st.tx_errors, st.rx_errors, st.mcast_packets_recv};
        for (uint64_t c : counters) {
            eth_put_be48(ptr, c);
            ptr += EM_ETH_STATS_COUNTER_SZ;
        }
    }

    return static_cast<short> (fixed_len + ports.size() * port_len);
}

int em_metrics_t::handle_eth_stats_vendor_tlv(unsigned char *buf, unsigned int len)
{
    if (len < sizeof(em_eth_stats_hdr_t)) {
        em_printfout("Invalid Ethernet Stats TLV");
        return -1;
    }

    uint16_t supported;
    memcpy(&supported, buf, sizeof(supported));
    supported = ntohs(supported);
    unsigned int num_ports = buf[sizeof(supported)];
    unsigned char *ptr = buf + sizeof(em_eth_stats_hdr_t);
    len -= static_cast<unsigned int> (sizeof(em_eth_stats_hdr_t));

    /* Six counters are mandatory, one more per set bit; bits 7:0 are future extensions to skip */
    unsigned int num_optional = eth_count_set_bits(supported);
    unsigned int num_counters = 6 + num_optional;
    size_t port_len = 1 + static_cast<size_t> (num_counters) * EM_ETH_STATS_COUNTER_SZ;

    if (num_ports == 0 || len < static_cast<size_t> (num_ports) * port_len) {
        em_printfout("Invalid Ethernet Stats TLV: ports=%u len=%u", num_ports, len);
        return -1;
    }

    dm_easy_mesh_t *dm = get_data_model();
    em_device_info_t *di = (dm == NULL) ? NULL : dm->get_device_info();
    if (di == NULL) {
        return -1;
    }

    /* The TLV lists every port: rebuild the whole stats table from it */
    em_eth_stats_t stats[EM_MAX_ETH_PORTS];
    unsigned int num = 0;

    memset(stats, 0, sizeof(stats));
    for (unsigned int i = 0; i < num_ports; i++, ptr += port_len) {
        const unsigned char *c = ptr + 1;

        if (num >= EM_MAX_ETH_PORTS) {
            em_printfout("Too many Ethernet ports, dropping port %u", ptr[0]);
            continue;
        }
        em_eth_stats_t *st = &stats[num++];
        st->port_id = ptr[0];

        /* The TLV carries KiB; the controller exposes byte counters in bytes to upper layers */
        st->bytes_sent = eth_get_be48(c + 0 * EM_ETH_STATS_COUNTER_SZ) * 1024;
        st->bytes_recv = eth_get_be48(c + 1 * EM_ETH_STATS_COUNTER_SZ) * 1024;
        st->packets_sent = eth_get_be48(c + 2 * EM_ETH_STATS_COUNTER_SZ);
        st->packets_recv = eth_get_be48(c + 3 * EM_ETH_STATS_COUNTER_SZ);
        st->tx_errors = eth_get_be48(c + 4 * EM_ETH_STATS_COUNTER_SZ);
        st->rx_errors = eth_get_be48(c + 5 * EM_ETH_STATS_COUNTER_SZ);

        /* Optional counters follow in bit order 15..8; locate McastPacketsReceived (bit 8) */
        if (supported & EM_ETH_STATS_MCAST_PKTS_RX_PRESENT) {
            unsigned int idx = 6 + eth_count_set_bits(static_cast<uint16_t> (supported & 0xfe00));
            st->mcast_packets_recv = eth_get_be48(c + idx * EM_ETH_STATS_COUNTER_SZ);
        }
    }

    {
        std::lock_guard<std::mutex> lock(em_eth_data_mutex());
        di->num_eth_stats = static_cast<uint8_t> (num);
        memcpy(di->eth_stats, stats, sizeof(stats));
    }

    return 0;
}

short em_metrics_t::create_radio_metrics_tlv(unsigned char *buff, int index, em_cmd_ap_metrics_rprt_params_t *params)
{
    size_t len = 0;
    dm_easy_mesh_t *dm = get_data_model();
    em_radio_metric_t *radio_metric = reinterpret_cast<em_radio_metric_t *> (buff);
    dm_radio_t *radio = NULL;
    em_radio_info_t *em_radio_info = NULL;
    radio = dm->get_radio(params->ruid[index]);

    if (radio != NULL) {
        em_radio_info = radio->get_radio_info();
        if (em_radio_info != NULL) {
            memcpy(radio_metric->ruid, em_radio_info->intf.mac, sizeof(mac_address_t));
            radio_metric->noise = static_cast<unsigned char>(em_radio_info->noise);
            radio_metric->transmit = static_cast<unsigned char>(em_radio_info->transmit);
            radio_metric->rece_self = static_cast<unsigned char>(em_radio_info->receive_self);
            radio_metric->rece_other = static_cast<unsigned char>(em_radio_info->receive_other);
            len = static_cast<size_t> (sizeof(em_radio_metric_t));
        }
    }

    return static_cast<short> (len);
}

//Function to get the Device Uptime
bool em_metrics_t::devicemetrics_get_uptime(struct timespec &ts)
{
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return false;
    }
    return true;
}

//Function to get the CPU temperature
bool em_metrics_t::devicemetrics_get_cpu_temp(uint8_t &cpu_temp)
{
    char buf[32] = {0};
    cpu_temp = 0;
    /* Open ACPI thermal zone sysfs file to read temperature. */
    FILE *fd = fopen(CPU_TEMP_FILE, "r");
    if (fd == NULL) {
        em_printfout("cannot open file " CPU_TEMP_FILE);
        return false;
    }

    if (fgets(buf, sizeof(buf), fd)) {
        /* Temperature resides as milidegree Celsius as denoted in Linux ACPI docs. */
        cpu_temp = atoi(buf) / 1000;
    }
    fclose(fd);
    return true;
}

//Function to get the CPU Load
bool em_metrics_t::devicemetrics_get_cpu_load(uint8_t &cpu_load)
{
    uint64_t cpu_total = 0, cpu_idle = 0;
    char buf[256] = {0};

    cpu_load = 0;

    FILE *fp = fopen(STAT_FILE, "r");
    if (fp == NULL) {
        em_printfout("cannot open file " STAT_FILE);
        return false;
    }

    if (!fgets(buf, sizeof(buf), fp)) {
        fclose(fp);
        return false;
    }
    fclose(fp);

    /* Check if we have expected string in read buffer. */
    if (strncmp(buf, STAT_CPU_TXT, strlen(STAT_CPU_TXT)) != 0) {
        em_printfout("Incorrect string read in CPU stats.");
        return false;
    }

    /* Point empty spaces and parse to get CPU stats: user nice system idle .. */
    int i = 0;
    char *token, *ctx;
    token = strtok_r(buf, " ", &ctx);
    while (token != NULL) {
        token = strtok_r(NULL, " ", &ctx);
        if (token != NULL) {
            cpu_total += static_cast<uint64_t>(atoll(token));
            /* IDLE ticks are stored in 4th column according to Linux documentation. */
            if (i == STAT_IDLE_IND) {
                cpu_idle = static_cast<uint64_t>(atoll(token));
            }
            i++;
        }
    }

    //em_printfout("cpu_idle_prev %llu cpu_idle %llu cpu_total_prev %llu cpu_total %llu\n", m_cpu_idle_prev, cpu_idle, m_cpu_total_prev, cpu_total);
    if (cpu_total > 0 && cpu_idle > 0 && cpu_total != m_cpu_total_prev) {
        double load = (1.0 - static_cast<double>(cpu_idle - m_cpu_idle_prev) / static_cast<double>(cpu_total - m_cpu_total_prev)) * 100.0;
        if (load < 0.0)   load = 0.0;
        if (load > 100.0) load = 100.0;
        cpu_load = static_cast<uint8_t>(load);
    }
    /* Keep previous data to get delta between cpu load changes. */
    m_cpu_idle_prev  = cpu_idle;
    m_cpu_total_prev = cpu_total;
    return true;
}

bool em_metrics_t::devicemetrics_get_meminfo(int32_t &memtotal, int32_t &memfree, int32_t &memcached)
{
    FILE *fp        = NULL;
    char buf[64]    = {0};
    int32_t membufs = -1;

    memtotal = -1;
    memfree = -1;
    memcached = -1;

    fp = fopen(MEMINFO_FILE, "r");
    if (fp == NULL) {
        em_printfout("cannot open file " MEMINFO_FILE);
        goto out;
    }
    /* Read meminfo file line by line to fetch free, cached and total sizes. */
    while (fgets(buf, sizeof(buf), fp) != NULL) {
        char *ctx = NULL, *fld = NULL, *val = NULL;
        fld = strtok_r(buf, " ", &ctx);
        if (fld == NULL) {
            continue;
        }
        /* Point empty spaces and parse to get mem info. */
        val = strtok_r(NULL, " ", &ctx);
        if (val == NULL) {
            continue;
        }
        if (strcmp(fld, MEMCACHED_TXT) == 0) {
            memcached = atoi(val);
        } else if (strcmp(fld, MEMFREE_TXT) == 0) {
            memfree = atoi(val);
        } else if (strcmp(fld, MEMTOTAL_TXT) == 0) {
            memtotal = atoi(val);
        } else if (strcmp(fld, MEMBUFFER_TXT) == 0) {
            membufs = atoi(val);
        }
        if (memcached >= 0 && memfree >= 0 && memtotal >= 0 && membufs >= 0) {
            /* We got all we need, break the loop. */
            break;
        }
    }
    if ((memcached < 0) || (memtotal < 0) || (memfree < 0) || (membufs < 0)) {
        em_printfout("Failed to read meminfo fields memcached: %d memtotal: %d memfree: %d  membufs: %d\n", memcached, memtotal, memfree, membufs);
        goto out;
    }
    memcached = memcached + membufs;
    fclose(fp);
    return true;
out:
    if (fp != NULL) {
        fclose(fp);
    }
    return false;
}

short em_metrics_t::create_vendor_device_metrics_tlv(unsigned char *buff, em_cmd_ap_metrics_rprt_params_t *params)
{
    size_t len = 0;
    unsigned char radio_num;
    struct timespec ts;
    uint8_t cpu_load, cpu_temp;
    int32_t total_mem, free_mem, cached_mem;
    em_vendor_specific_t *vendor = reinterpret_cast<em_vendor_specific_t *>(buff);

    memcpy(reinterpret_cast<unsigned char *> (vendor->vendor_oui), airties_vendor_oui, EM_VENDOR_OUI_SIZE);
    len += EM_VENDOR_OUI_SIZE;
    uint16_t tlv_type = htons(static_cast<uint16_t>(em_tlv_type_device_metrics));
    memcpy(reinterpret_cast<unsigned char *> (vendor->data), &tlv_type, sizeof(tlv_type));
    len += static_cast<short>(sizeof(tlv_type));
    uint8_t *ptr = vendor->data + sizeof(tlv_type);
    em_radio_device_metrics_vendor_t *device_metrics = reinterpret_cast<em_radio_device_metrics_vendor_t *> (ptr);

    if (devicemetrics_get_uptime(ts)) {
        device_metrics->uptime = htonl(ts.tv_sec);
    } else {
        em_printfout("Unable to fetch the clock time for updating the Device Metrics TLV");
        device_metrics->uptime = 0;
    }
    len += sizeof(device_metrics->uptime);

    if (devicemetrics_get_cpu_load(cpu_load)) {
        device_metrics->cpu_load = cpu_load;
    } else {
        em_printfout("Unable to fetch the CPU load for updating the Device Metrics TLV");
        device_metrics->cpu_load = 0;
    }
    len += sizeof(device_metrics->cpu_load);

    if (devicemetrics_get_cpu_temp(cpu_temp)) {
        device_metrics->cpu_temp = cpu_temp;
    } else {
        em_printfout("Unable to fetch the CPU Temp for updating the Device Metrics TLV");
        device_metrics->cpu_temp = 0;
    }
    len += sizeof(device_metrics->cpu_temp);

    if (devicemetrics_get_meminfo(total_mem, free_mem, cached_mem)) {
        device_metrics->total_mem = htonl(static_cast<uint32_t>(total_mem));
        device_metrics->free_mem = htonl(static_cast<uint32_t>(free_mem));
        device_metrics->cached_mem = htonl(static_cast<uint32_t>(cached_mem));
    } else {
        em_printfout("Unable to fetch the Memory Info for updating the Device Metrics TLV");
        device_metrics->total_mem  = 0;
        device_metrics->free_mem   = 0;
        device_metrics->cached_mem = 0;
    }
    len += sizeof(device_metrics->cached_mem);
    len += sizeof(device_metrics->free_mem);
    len += sizeof(device_metrics->total_mem);

    radio_num = params->num_radios;
    device_metrics->radio_num = radio_num;
    len += sizeof(device_metrics->radio_num);
    for (int i = 0; i < radio_num; i++) {
        device_metrics->radios[i].radio_temp = 0; //Radio temperature will be provided by the chip vendors, as there is no standardized way to obtain this information
        memcpy(device_metrics->radios[i].radio_uid, params->ruid[i], sizeof(mac_address_t));
        len += sizeof(em_radio_metrics_t);
    }

    return static_cast<short> (len);
}


short em_metrics_t::create_assoc_sta_traffic_stats_tlv(unsigned char *buff, const dm_sta_t *const sta)
{
    size_t len = 0;
    em_assoc_sta_traffic_sts_t *response = reinterpret_cast<em_assoc_sta_traffic_sts_t *> (buff);

    if (sta != NULL) {
        memcpy(response->sta_mac_addr, sta->m_sta_info.id, sizeof(mac_addr_t));
        len += sizeof(response->sta_mac_addr);

        response->bytes_sent = htonl(sta->m_sta_info.bytes_tx);
        len += sizeof(response->bytes_sent);

        response->bytes_recv = htonl(sta->m_sta_info.bytes_rx);
        len += sizeof(response->bytes_recv);

        response->packets_sent = htonl(sta->m_sta_info.pkts_tx);
        len += sizeof(response->packets_sent);

        response->packets_recv = htonl(sta->m_sta_info.pkts_rx);
        len += sizeof(response->packets_recv);

        response->tx_packets_errors = htonl(sta->m_sta_info.errors_tx);
        len += sizeof(response->tx_packets_errors);

        response->rx_packets_errors = htonl(sta->m_sta_info.errors_rx);
        len += sizeof(response->rx_packets_errors);

        response->retrans_count = htonl(sta->m_sta_info.retrans_count);
        len += sizeof(response->retrans_count);
    }

    return static_cast<short> (len);
}

short em_metrics_t::create_assoc_wifi6_sta_sta_report_tlv(unsigned char *buff, const dm_sta_t *const sta)
{
    size_t len = 0;

    len = static_cast<size_t> (sizeof(em_assoc_wifi6_sta_sts_t));

    return static_cast<short> (len);
}

short em_metrics_t::create_assoc_sta_mld_traffic_stats_tlv(unsigned char *buff, em_assoc_sta_mld_info_t *assoc_sta_mld_info)
{
    em_assoc_sta_traffic_sts_t *response = reinterpret_cast<em_assoc_sta_traffic_sts_t *> (buff);
    dm_easy_mesh_t *dm = get_data_model();
    dm_sta_t sta;
    unsigned int bytes_tx = 0, bytes_rx = 0, pkts_tx = 0, pkts_rx = 0;
    unsigned int errors_tx = 0, errors_rx = 0, retrans_count = 0;
    unsigned int i;

    // Periodic Client MLD totals use consolidated STA rows; final totals arrive in the disassociation event.
    for (i = 0; i < assoc_sta_mld_info->num_affiliated_sta; i++) {
        // Copy the row under the STA map lock; it can be deleted on disassociation
        if (!dm->copy_affiliated_sta(assoc_sta_mld_info, &assoc_sta_mld_info->affiliated_sta[i], &sta)) {
            continue;
        }

        bytes_tx += sta.m_sta_info.bytes_tx;
        bytes_rx += sta.m_sta_info.bytes_rx;
        pkts_tx += sta.m_sta_info.pkts_tx;
        pkts_rx += sta.m_sta_info.pkts_rx;
        errors_tx += sta.m_sta_info.errors_tx;
        errors_rx += sta.m_sta_info.errors_rx;
        retrans_count += sta.m_sta_info.retrans_count;
    }

    memcpy(response->sta_mac_addr, assoc_sta_mld_info->mac_addr, sizeof(mac_addr_t));
    response->bytes_sent = htonl(bytes_tx);
    response->bytes_recv = htonl(bytes_rx);
    response->packets_sent = htonl(pkts_tx);
    response->packets_recv = htonl(pkts_rx);
    response->tx_packets_errors = htonl(errors_tx);
    response->rx_packets_errors = htonl(errors_rx);
    response->retrans_count = htonl(retrans_count);

    return static_cast<short> (sizeof(em_assoc_sta_traffic_sts_t));
}

short em_metrics_t::create_affiliated_sta_metrics_tlv(unsigned char *buff,
    em_assoc_sta_mld_info_t *assoc_sta_mld_info, em_affiliated_sta_info_t *affiliated_sta)
{
    em_affiliated_sta_metrics_t *metrics = reinterpret_cast<em_affiliated_sta_metrics_t *> (buff);
    dm_easy_mesh_t *dm = get_data_model();
    dm_sta_t sta;

    if (buff == NULL || dm == NULL || assoc_sta_mld_info == NULL || affiliated_sta == NULL) {
        return 0;
    }

    if (!dm->copy_affiliated_sta(assoc_sta_mld_info, affiliated_sta, &sta)) {
        em_printfout("Affiliated STA Metrics: no STA row for MLD %s link %s BSSID %s; skipping TLV",
            util::mac_to_string(assoc_sta_mld_info->mac_addr).c_str(),
            util::mac_to_string(affiliated_sta->link_addr).c_str(),
            util::mac_to_string(affiliated_sta->bssid).c_str());
        return 0;
    }

    memset(metrics, 0, sizeof(em_affiliated_sta_metrics_t));
    memcpy(metrics->sta_mac_addr, affiliated_sta->link_addr, sizeof(mac_address_t));
    metrics->bytes_sent = htonl(sta.m_sta_info.bytes_tx);
    metrics->bytes_recv = htonl(sta.m_sta_info.bytes_rx);
    metrics->packets_sent = htonl(sta.m_sta_info.pkts_tx);
    metrics->packets_recv = htonl(sta.m_sta_info.pkts_rx);
    metrics->tx_packets_errors = htonl(sta.m_sta_info.errors_tx);

    return static_cast<short> (sizeof(em_affiliated_sta_metrics_t));
}

short em_metrics_t::create_affiliated_ap_metrics_tlv(unsigned char *buff, em_affiliated_ap_info_t *affiliated_ap)
{
    em_affiliated_ap_metrics_t *metrics = reinterpret_cast<em_affiliated_ap_metrics_t *> (buff);
    dm_easy_mesh_t *dm = get_data_model();
    em_bss_info_t *bss = NULL;

    if (buff == NULL || dm == NULL || affiliated_ap == NULL) {
        return 0;
    }

    // OneWifi reports Client MLD traffic of the BSS as cumulative counters, including departed links
    bss = dm->get_bss_info_with_mac(affiliated_ap->mac_addr);
    if (bss == NULL) {
        em_printfout("Affiliated AP Metrics: no BSS row for %s; skipping TLV",
            util::mac_to_string(affiliated_ap->mac_addr).c_str());
        return 0;
    }

    memset(metrics, 0, sizeof(em_affiliated_ap_metrics_t));
    memcpy(metrics->bssid, affiliated_ap->mac_addr, sizeof(bssid_t));
    metrics->packets_sent = htonl(bss->affiliated_ap_metrics.packets_sent);
    metrics->packets_received = htonl(bss->affiliated_ap_metrics.packets_received);
    metrics->packets_sent_errors = htonl(bss->affiliated_ap_metrics.packets_sent_errors);
    metrics->unicast_bytes_sent = htonl(bss->affiliated_ap_metrics.unicast_bytes_sent);
    metrics->unicast_bytes_received = htonl(bss->affiliated_ap_metrics.unicast_bytes_received);
    metrics->multicast_bytes_sent = htonl(bss->affiliated_ap_metrics.multicast_bytes_sent);
    metrics->multicast_bytes_received = htonl(bss->affiliated_ap_metrics.multicast_bytes_received);
    metrics->broadcast_bytes_sent = htonl(bss->affiliated_ap_metrics.broadcast_bytes_sent);
    metrics->broadcast_bytes_received = htonl(bss->affiliated_ap_metrics.broadcast_bytes_received);

    return static_cast<short> (sizeof(em_affiliated_ap_metrics_t));
}

int em_metrics_t::create_link_stats_alarm_tlv(unsigned char *buff)
{
    size_t len = 0;
    em_link_report_t *link_stats;
    unsigned char *tmp = buff;
    dm_sta_t *sta;
    dm_easy_mesh_t  *dm = get_current_cmd()->get_data_model();
    size_t alarm_offset = offsetof(em_link_report_t, alarm_sample);
    size_t record_len = 0;

    em_vendor_specific_t *vendor_data = reinterpret_cast<em_vendor_specific_t *> (buff);
    memcpy(reinterpret_cast<char *> (vendor_data->vendor_oui), comcast_vendor_oui, EM_VENDOR_OUI_SIZE);

    tmp += EM_VENDOR_OUI_SIZE;
    len += EM_VENDOR_OUI_SIZE;

    // vendor_data->data layout: [attr_id (1 byte)][payload...]
    unsigned char *attr_id = vendor_data->data;

    *attr_id = static_cast<unsigned char> (vendor_ext_attr_id_link_report);
    len += sizeof(unsigned char);
    tmp += sizeof(unsigned char);

    sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
    while (sta != NULL) {
        // one record per STA: the value is bounded by the TLV scratch area, check before writing
        record_len = alarm_offset +
            (static_cast<size_t>(sta->m_sta_info.link_stats_report.sample_count) * sizeof(em_alarm_samples_t));
        if (len + record_len > EM_MAX_TLV_VALUE_SZ) {
            em_printfout("Link Stats alarm TLV exceeds %d bytes at sta:%s, not sent", EM_MAX_TLV_VALUE_SZ,
                util::mac_to_string(sta->m_sta_info.id).c_str());
            return -1;
        }

        link_stats = reinterpret_cast<em_link_report_t *>(tmp);
        memcpy(link_stats->sta_mac, sta->m_sta_info.id, sizeof(mac_address_t));
        strncpy(reinterpret_cast<char*>(link_stats->reporting_timestamp),
            reinterpret_cast<const char*>(sta->m_sta_info.link_stats_report.reporting_timestamp), sizeof(link_stats->reporting_timestamp) - 1);
        link_stats->reporting_timestamp[sizeof(link_stats->reporting_timestamp) - 1] = '\0';

        link_stats->link_quality_threshold = sta->m_sta_info.link_stats_report.link_quality_threshold;
        link_stats->alarm_triggered = sta->m_sta_info.link_stats_report.alarm_triggered;
        link_stats->sample_count = sta->m_sta_info.link_stats_report.sample_count;

        em_printfout("   sta mac : %s", util::mac_to_string(link_stats->sta_mac).c_str());
        em_printfout("   reporting_timestamp : %s", link_stats->reporting_timestamp);
        em_printfout("   link_quality_threshold : %.2f", link_stats->link_quality_threshold);
        em_printfout("   alarm_triggered : %d", link_stats->alarm_triggered);
        em_printfout("create_link_stats_alarm_tlv: sample_count=%d", link_stats->sample_count);

        for (int j = 0; j < link_stats->sample_count; j++) {
            link_stats->alarm_sample[j].link_quality_score = sta->m_sta_info.link_stats_report.alarm_sample[j].link_quality_score;
            strncpy(reinterpret_cast<char*>(link_stats->alarm_sample[j].reporting_time),
                reinterpret_cast<const char*>(sta->m_sta_info.link_stats_report.alarm_sample[j].reporting_time), sizeof(link_stats->alarm_sample[j].reporting_time) - 1);
            link_stats->alarm_sample[j].reporting_time[sizeof(link_stats->alarm_sample[j].reporting_time) - 1] = '\0';
            link_stats->alarm_sample[j].snr = sta->m_sta_info.link_stats_report.alarm_sample[j].snr;
            link_stats->alarm_sample[j].per = sta->m_sta_info.link_stats_report.alarm_sample[j].per;
            link_stats->alarm_sample[j].phy = sta->m_sta_info.link_stats_report.alarm_sample[j].phy;

            em_printfout("   Sample %d:", j + 1);
            em_printfout("       link_quality_score : %.2f", link_stats->alarm_sample[j].link_quality_score);
            em_printfout("       reporting_time : %s", link_stats->alarm_sample[j].reporting_time);
            em_printfout("       snr : %f", link_stats->alarm_sample[j].snr);
            em_printfout("       per : %f", link_stats->alarm_sample[j].per);
            em_printfout("       phy : %f", link_stats->alarm_sample[j].phy);
        }

        len += record_len;
        tmp += record_len;
        em_printfout("framed report len: %d", len);
        sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
    }

    em_printfout("create_link_stats_alarm_tlv done of len: %d", len);

    return static_cast<int> (len);
}

short em_metrics_t::create_error_code_tlv(unsigned char *buff, mac_address_t sta, bool sta_found, bool is_associated)
{
    short len = 0;
    unsigned char *tmp = buff;
    unsigned char reason = 0;

    /* if(sta_found == false)
    {
        reason = 0x02;
    } */

    (void)sta_found;
    if (is_associated) {
        reason = 0x01;   // STA is associated (Unassoc Query error)
    } else {
        reason = 0x00;   // default / no error / legacy behavior
    }

    memcpy(tmp, &reason, sizeof(unsigned char));
    tmp += sizeof(unsigned char);
    len += static_cast<short> (sizeof(unsigned char));

    memcpy(tmp, sta, sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<short> (sizeof(mac_address_t));

    return len;
}

int em_metrics_t::handle_1905_ack(unsigned char *buff, unsigned int len)
{
    std::vector<em_t *> em_radios;
    em_t *matched_em = nullptr;
    mac_address_t src_mac;

    if (len < sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)) {
        em_printfout("1905 ACK frame too short (len=%u)", len);
        return -1;
    }

    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *>(buff + sizeof(em_raw_hdr_t));

    unsigned short response_msg_id = ntohs(cmdu->id);

    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(buff);

    memcpy(src_mac, hdr->src, sizeof(mac_address_t));

    get_mgr()->get_all_em_for_al_mac(src_mac, em_radios);

    for (auto &em : em_radios) {
        if ((em->get_state() == em_state_ctrl_unassoc_sta_link_metrics_pending) &&
            (response_msg_id == em->get_unassoc_sta_query_msg_id())) {
            matched_em = em;
            em->clear_unassoc_sta_query_msg_id();
            em_printfout("Unassociated STA Link Metrics Query Ack handled successfully");
            break;
        }

        em_cmd_t *cmd = em->get_current_cmd();
        if (cmd != NULL &&
            cmd->supports_retry_state() &&
            em->get_state() == em_state_beacon_report_pending &&
            cmd->get_data_model() != NULL &&
            response_msg_id == cmd->get_data_model()->get_msg_id()) {

            // Beacon Metrics Query (17.1.22): the 1905 Ack only confirms receipt, or
            // signals an immediate error (STA not associated) via an Error Code TLV.
            // On success there is no Error Code TLV, and the real answer arrives later
            // as a Beacon Metrics Response; let handle_beacon_metrics_response()
            // complete the command in that case instead.
            if (cmd->m_type == em_cmd_type_beacon_query) {
                em_tlv_t *tlv = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
                unsigned int tmp_len = len - static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
                bool has_error_code = false;

                while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
                    if (tlv->type == em_tlv_type_error_code) {
                        has_error_code = true;
                        break;
                    }
                    unsigned int tlv_total = sizeof(em_tlv_t) + ntohs(tlv->len);
                    if (tmp_len < tlv_total) {
                        break;
                    }
                    tmp_len -= tlv_total;
                    tlv = reinterpret_cast<em_tlv_t *>(reinterpret_cast<unsigned char *>(tlv) + tlv_total);
                }

                if (!has_error_code) {
                    continue;
                }
            }

            matched_em = em;
            cmd->get_data_model()->set_msg_id(0);
            cmd->clear_query_tx_time();
            matched_em->set_state(em_state_beacon_report_complete);
            em_printfout("1905 ACK received src_al_mac:%s msg_id:%u",
                util::mac_to_string(src_mac).c_str(), response_msg_id);
            break;
        }
    }

    em_radios.clear();

    return 0;
}

int em_metrics_t::send_1905_ack_unassoc_sta_query(mac_address_t *sta_list, 
		                        int sta_count, unsigned short msg_id)
{
    em_msg_builder_t msg;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    dm_easy_mesh_t *dm = get_data_model();

    msg.add_1905_header(dm->get_ctrl_al_interface_mac(), dm->get_agent_al_interface_mac(), em_msg_type_1905_ack, msg_id);

    // Error Code TLVs (if any)
    for (int i = 0; i < sta_count; i++) {
        msg.commit_tlv(em_tlv_type_error_code, create_error_code_tlv(msg.tlv_value(), sta_list[i], true, true));
    }

    if (msg.add_eom() == false) {
        em_printfout("ACK build failed (Unassoc STA Query)");
        return -1;
    }

    if (em_msg_t(em_msg_type_1905_ack, em_profile_type_3, msg.get_buff(), msg.get_len()).validate(errors) == 0) {
        printf("%s:%d: ACK validation failed\n", __func__, __LINE__);
        return -1;
    }

    if (send_frame(msg.get_buff(), msg.get_len()) < 0) {
        printf("%s:%d: ACK send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }
    printf("%s:%d: ACK sent (Unassoc STA Query)\n", __func__, __LINE__);

    return static_cast<int>(msg.get_len());
}

int em_metrics_t::handle_unassoc_sta_link_metrics_query(unsigned char *buff, unsigned int len)
{
    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    if (em_msg_t(em_msg_type_unassoc_sta_link_metrics_query, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("%s:%d validation failed", __func__,__LINE__);
        return -1;
    }

    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *>(buff + sizeof(em_raw_hdr_t));

    uint16_t msg_id = ntohs(cmdu->id);

    dm_easy_mesh_t *dm = get_data_model();
    dm->set_msg_id(msg_id);

    mac_address_t error_sta_list[EM_MAX_STA_PER_AGENT];
    int error_sta_count = 0;

    unsigned char work_buff[MAX_EM_BUFF_SZ] = {0};
    unsigned char *work_ptr = work_buff;

    auto remaining_work_buf = [&](unsigned char *ptr) -> size_t {
	    return MAX_EM_BUFF_SZ - static_cast<size_t>(ptr - work_buff);
        };

    unsigned char *tlv_ptr = buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t);

    unsigned char *cmdu_end = buff + len;

    while (tlv_ptr + sizeof(em_tlv_t) <= cmdu_end) {

        em_tlv_t *tlv = reinterpret_cast<em_tlv_t *>(tlv_ptr);

        if (tlv->type == em_tlv_type_eom) {
            break;
        }

        uint16_t tlv_len = ntohs(tlv->len);

        if ((tlv_ptr + sizeof(em_tlv_t) + tlv_len) > cmdu_end) {
            em_printfout("%s:%d TLV overflow", __func__,__LINE__);
            return -1;
        }

        if (tlv->type == em_tlv_type_unassoc_sta_link_metric_query) {

            unsigned char *query_ptr = tlv->value;
            unsigned char *query_end = query_ptr + tlv_len;

            while (query_ptr + 2 <= query_end) {

                uint8_t op_class = *query_ptr++;
                uint8_t num_channels = *query_ptr++;

                if (num_channels > EM_MAX_CHANNELS_PER_OPCLASS) {
                    em_printfout("%s:%d Invalid num_channels=%u (max=%u)", __func__, __LINE__, num_channels, EM_MAX_CHANNELS_PER_OPCLASS);
                    return -1;
                }

                if (remaining_work_buf(work_ptr) < 2) {
                    em_printfout("%s:%d work buffer exhausted", __func__, __LINE__);
                    return -1;
                }

                unsigned char *opclass_start = work_ptr;

                *work_ptr++ = op_class;

                uint8_t *num_channels_field = work_ptr++;
                uint8_t valid_channel_count = 0;

                for (uint8_t channel_idx = 0; channel_idx < num_channels; channel_idx++) {

                    if (query_ptr + 2 > query_end) {
                        break;
                    }

                    uint8_t channel = *query_ptr++;
                    uint8_t num_sta = *query_ptr++;

		    if (num_sta > EM_MAX_STA_PER_CHANNEL) {
                        em_printfout("%s:%d Invalid num_sta=%u (max=%u)",__func__, __LINE__, num_sta, EM_MAX_STA_PER_CHANNEL);
                        return -1;
                    }

                    constexpr size_t CHANNEL_BUF_SIZE = 2 + (EM_MAX_STA_PER_CHANNEL * sizeof(mac_address_t));

                    unsigned char channel_buf[CHANNEL_BUF_SIZE];
                    unsigned char *channel_ptr = channel_buf;

                    *channel_ptr++ = channel;

                    uint8_t *num_sta_field = channel_ptr++;
                    uint8_t valid_sta_count = 0;

                    for (uint8_t sta_idx = 0; sta_idx < num_sta; sta_idx++) {

                        if (query_ptr + sizeof(mac_address_t) > query_end) {
                            break;
                        }

                        mac_address_t sta;
                        memcpy(sta, query_ptr, sizeof(mac_address_t));

                        query_ptr += sizeof(mac_address_t);

			// Check if the STA is associated with any BSS on this agent
                        dm_sta_t *assoc_sta = dm->get_first_sta(sta);
		        bool sta_is_associated = (assoc_sta != NULL);
                        
		        if (sta_is_associated) {
                            bool already_added = false;

                            for (int err_idx = 0; err_idx < error_sta_count; err_idx++) {
                                if (memcmp(error_sta_list[err_idx], sta, sizeof(mac_address_t)) == 0) {
                                    already_added = true;
                                    break;
                                }
                            }

                            if (!already_added && error_sta_count < EM_MAX_STA_PER_AGENT) {
                                memcpy(error_sta_list[error_sta_count], sta, sizeof(mac_address_t));
                                error_sta_count++;
                            }
                        } else {
                            size_t required = sizeof(mac_address_t);

                            if (static_cast<size_t>(channel_ptr - channel_buf) + required > CHANNEL_BUF_SIZE) {

                                em_printfout("%s:%d channel buffer overflow",__func__, __LINE__);
                                return -1;
                            }

                            memcpy(channel_ptr, sta, sizeof(mac_address_t));
                            channel_ptr += sizeof(mac_address_t);
                            valid_sta_count++;
                        }
                    }

                    if (valid_sta_count > 0) {
                        *num_sta_field = valid_sta_count;

                        uint16_t channel_len = static_cast<uint16_t>(2 + (valid_sta_count * sizeof(mac_address_t)));

                        if (remaining_work_buf(work_ptr) < channel_len) {
                            em_printfout("%s:%d work buffer overflow", __func__,  __LINE__);
                            return -1;
                        }

                        memcpy(work_ptr, channel_buf, channel_len);
                        work_ptr += channel_len;
                        valid_channel_count++;
                    }
                }

                if (valid_channel_count == 0) {
                    /* rollback empty opclass */
                    work_ptr = opclass_start;
                } else {
                    *num_channels_field = valid_channel_count;
                }
            }
        }
        tlv_ptr += sizeof(em_tlv_t) + tlv_len;
    }
    send_1905_ack_unassoc_sta_query(error_sta_list, error_sta_count, msg_id);

    if (work_ptr > work_buff) {
        uint16_t work_len = static_cast<uint16_t>(work_ptr - work_buff);
        get_mgr()->io_process(em_bus_event_type_unassoc_sta_link_metrics_query, work_buff, work_len);
        em_printfout("%s:%d Sent Unassoc STA Query to Agent len=%u", __func__, __LINE__, work_len);
    }
    return 0;
}

unsigned short em_metrics_t::create_unassoc_sta_link_metrics_query_tlv(unsigned char *buff, em_unassoc_query_opclass_t *op)
{
    unsigned char *ptr = buff;
    unsigned short len = 0;

    if (op == NULL) {
        em_printfout("op is NULL");
        return 0;
    }

    *ptr++ = op->op_class;
    len++;

    *ptr++ = op->num_channels;
    len++;

    for (int j = 0; j < op->num_channels; j++) {
        auto &ch = op->channel_list[j];

	*ptr++ = ch.channel;
        len++;

        *ptr++ = ch.num_sta;
        len++;
        for (int k = 0; k < ch.num_sta; k++) {
            //Adding STA
            memcpy(ptr, ch.sta_list[k], sizeof(mac_address_t));
            ptr += sizeof(mac_address_t);
            len += static_cast<short>(sizeof(mac_address_t));	    
        }
    }
    return len;
}

int em_metrics_t::send_unassoc_sta_link_metrics_query_msg()
{
    em_msg_builder_t msg;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    dm_easy_mesh_t *dm = get_data_model();

    if (dm == NULL) {
        return -1;
    }

    em_cmd_unassoc_sta_query_t *cmd = static_cast<em_cmd_unassoc_sta_query_t *>(get_current_cmd());
    if (cmd == NULL) {
        return -1;
    }

    em_unassoc_query_list_t *query = cmd->get_query();

    if (query == NULL) {
        return -1;
    }

    // A retry of the unacknowledged query keeps its message id, so a late ACK still matches.
    unsigned short msg_id = (m_unassoc_sta_query_msg_id != 0) ? m_unassoc_sta_query_msg_id : get_mgr()->get_next_msg_id();

    msg.add_1905_header(dm->get_agent_al_interface_mac(), dm->get_ctrl_al_interface_mac(), em_msg_type_unassoc_sta_link_metrics_query, msg_id);

    // TLVs
    for (int i = 0; i < query->num_opclass; i++) {
        msg.commit_tlv(em_tlv_type_unassoc_sta_link_metric_query,
            create_unassoc_sta_link_metrics_query_tlv(msg.tlv_value(), &query->opclass_list[i]));
    }

    if (msg.add_eom() == false) {
        em_printfout("Unassociated STA Link Metrics Query build failed");
        return -1;
    }

    if (em_msg_t(em_msg_type_unassoc_sta_link_metrics_query, em_profile_type_3, msg.get_buff(), msg.get_len()).validate(errors) == 0) {
        em_printfout("Unassociated STA Link Metrics Query validation failed");
        return -1;
    }

    if (send_frame(msg.get_buff(), msg.get_len()) < 0) {
        em_printfout("%s:%d: Unassoc Query send failed errno=%d",__func__, __LINE__, errno);
        return -1;
    }

    em_printfout("%s:%d: Unassoc Query sent to Agent successfully", __func__, __LINE__);

    m_unassoc_sta_query_msg_id = msg_id;
    m_unassoc_query_sent = true;
    em_printfout("%s:%d Stored query msg_id=%u", __func__, __LINE__, m_unassoc_sta_query_msg_id);

    return static_cast<int>(msg.get_len());
}

//Unassociated STA Link Metrics Response Part
/*
 * create_unassoc_sta_link_metrics_tlv()
 *
 * Purpose:
 * --------
 * Creates ONE TLV for ONE operating class.
 *
 * Output:
 * -------
 * TLV contains:
 * - op_class
 * - num_sta
 * - all STA metrics for that op_class
 */

unsigned short em_metrics_t::create_unassoc_sta_link_metrics_resp_tlv(unsigned char *buff, unsigned char op_class, em_unassoc_sta_metrics_rsp_t *rsp)
{
    em_unassoc_sta_link_metrics_rsp_t *tlv = reinterpret_cast<em_unassoc_sta_link_metrics_rsp_t *>(buff);

    unsigned short len = 0;
    unsigned char count = 0;

    tlv->op_class = op_class;


    /*
     * Advance length for op_class field
     */
    len += 1;

    /*
     * Reserve space for num_sta field.
     *
     * We do not yet know how many STA entries
     * belong to this op_class.
     *
     * We'll fill tlv->num_sta later.
     */
    len += 1;

    /*
     * TLV buffer layout:
     *
     * --------------------------------------------------
     * | op_class | num_sta | STA metric entries ... |
     * --------------------------------------------------
     *
     * Each STA metric entry contains:
     *   - STA MAC
     *   - channel
     *   - time_delta
     *   - rcpi
     */
    for (unsigned int i = 0; i < rsp->num_entries; i++) {
        /*
         * Skip entries belonging to
         * different operating classes.
         */
        if (rsp->entry[i].op_class != op_class) {
            continue;
        }
        
        em_unassoc_sta_metric_t *sta_metric = reinterpret_cast<em_unassoc_sta_metric_t *>(buff + len);

        memcpy(sta_metric->sta_mac, rsp->entry[i].sta_mac, sizeof(mac_address_t));
        sta_metric->channel = rsp->entry[i].channel;
        sta_metric->time_delta = htonl(rsp->entry[i].time_delta);
        sta_metric->rcpi = rsp->entry[i].rcpi;
        len += sizeof(em_unassoc_sta_metric_t);
        count++;
    }

    tlv->num_sta = count;

    return len;
}

/*
 * send_unassoc_sta_link_metrics_response()
 *
 * Builds and sends ONE response message
 * containing ONE Unassoc STA Link Metrics TLV
 * for ONE operating class.
 */
void em_metrics_t::send_unassoc_sta_link_metrics_resp_msg()	
{
    em_msg_builder_t msg;
    bool sent_opclass[256] = {false};

    dm_easy_mesh_t *dm = get_data_model();
    unsigned short msg_id = dm->get_msg_id();
    em_unassoc_sta_metrics_rsp_t *rsp = &dm->m_unassoc_sta_metrics_rsp;

    msg.add_1905_header(dm->get_ctl_mac(), dm->get_agent_al_interface_mac(), em_msg_type_unassoc_sta_link_metrics_rsp, msg_id);

    for (unsigned int i = 0; i < rsp->num_entries; i++) {

        unsigned char op_class = rsp->entry[i].op_class;

        if (sent_opclass[op_class]) {
            continue;
        }

        msg.commit_tlv(em_tlv_type_unassoc_sta_link_metric_rsp,
            create_unassoc_sta_link_metrics_resp_tlv(msg.tlv_value(), op_class, rsp));
        sent_opclass[op_class] = true;
    }

    if (msg.add_eom() == false) {
        em_printfout("%s:%d: UnAssociated STA Link Metrics Response build failed", __func__, __LINE__);
        return;
    }

    if (send_frame(msg.get_buff(), msg.get_len()) < 0) {
        em_printfout("%s:%d: UnAssociated STA Link Metrics Response send failed, error:%d\n", __func__, __LINE__, errno);
	return;
    }
    /*
     * Clear the processed entries after successfully sending the response.
     * This prevents the same Unassociated STA metrics data from being
     * retransmitted if the command is executed again or the state handler 
     * is invoked multiple times for the same response object.
     */
    em_printfout("%s:%d Clearing num_entries after successful response send\n",__func__, __LINE__);
    rsp->num_entries = 0;
    set_state(em_state_agent_configured);
}

void em_metrics_t::process_msg(unsigned char *data, unsigned int len)
{
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (data + sizeof(em_raw_hdr_t));
    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(data);
    std::vector<em_t *> em_radios;

    switch (htons(cmdu->type)) {
        case em_msg_type_assoc_sta_link_metrics_rsp:
            handle_associated_sta_link_metrics_resp_msg(data, len);
            break;

        case em_msg_type_assoc_sta_link_metrics_query:
            handle_associated_sta_link_metrics_query(data, len);
            break;

        case em_msg_type_beacon_metrics_query:
            handle_beacon_metrics_query(data, len);
            break;

        case em_msg_type_beacon_metrics_rsp:
            em_radios.clear();
            get_mgr()->get_all_em_for_al_mac(hdr->src, em_radios);
            for (auto &em : em_radios) {
                em->handle_beacon_metrics_response(data, len);
                break;
            }
            break;

        case em_msg_type_ap_metrics_rsp:
            handle_ap_metrics_response_msg(data, len);
            break;
        case em_msg_type_topo_vendor:
            handle_vendor_msg(data, len);
            break;
        case em_msg_type_unassoc_sta_link_metrics_query:
            handle_unassoc_sta_link_metrics_query(data, len);
            break;
        case em_msg_type_unassoc_sta_link_metrics_rsp:
            handle_unassoc_sta_link_metrics_rsp(data, len);
            break;
        case em_msg_type_1905_ack:
            handle_1905_ack(data, len);
            break;

        case em_msg_type_failed_conn:
            get_mgr()->handle_failed_conn_msg(data, len);
            break;

        case em_msg_type_client_disassoc_stats:
            get_mgr()->handle_client_disassoc_stats_msg(data, len);
            break;

        default:
            break;
    }
}

void em_metrics_t::process_ctrl_state()
{
    switch (get_state()) {
        case em_state_ctrl_sta_link_metrics_pending:
            send_all_associated_sta_link_metrics_msg();
            break;
        case em_state_ctrl_unassoc_sta_link_metrics_pending:
            // One query per command, repeated only until the agent acknowledges it:
            // the agent measures on every query it receives.
            if ((m_unassoc_query_sent == false) || (m_unassoc_sta_query_msg_id != 0)) {
                send_unassoc_sta_link_metrics_query_msg();
            }
            break;

        case em_state_beacon_report_pending:
            send_single_beacon_metrics_query_msg();
            break;

        default:
            printf("%s:%d: unhandled case %s\n", __func__, __LINE__, em_t::state_2_str(get_state()));
            break;
    }
}

void em_metrics_t::process_agent_state()
{
    switch (get_state()) {
        case em_state_agent_sta_link_metrics_pending:
            send_associated_sta_link_metrics_resp_msg();
            break;

        case em_state_agent_link_quality_report_pending:
            send_link_quality_report();
            break;

        case em_state_agent_unassoc_sta_metrics_report_pending:
            send_unassoc_sta_link_metrics_resp_msg();
            break;

        case em_state_beacon_report_pending:
            send_beacon_metrics_response();
            break;

        default:
            break;
    }
}

void em_metrics_t::process_agent_state(em_cmd_event_type_t type, em_cmd_t *cmd)
{
    switch (type) {
        case em_cmd_event_type_ap_metrics_report:
            send_ap_metrics_response(cmd);
            break;

        default:
            break;
    }
}

int em_metrics_t::send_beacon_metrics_query_ack(mac_address_t sta_mac, unsigned short msg_id, unsigned char reason)
{
    em_msg_builder_t msg;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    dm_easy_mesh_t *dm = get_data_model();

    msg.add_1905_header(dm->get_ctrl_al_interface_mac(), dm->get_agent_al_interface_mac(), em_msg_type_1905_ack, msg_id);

    if (reason != 0) {
        // 17.2.36 Error Code TLV
        unsigned char ec[sizeof(unsigned char) + sizeof(mac_address_t)];
        ec[0] = reason;
        memcpy(ec + sizeof(unsigned char), sta_mac, sizeof(mac_address_t));
        msg.add_tlv(em_tlv_type_error_code, ec, sizeof(ec));
    }

    if (msg.add_eom() == false) {
        em_printfout("Beacon Metrics Query ACK build failed");
        return -1;
    }

    if (em_msg_t(em_msg_type_1905_ack, em_profile_type_2, msg.get_buff(), msg.get_len()).validate(errors) == 0) {
        em_printfout("Beacon Metrics Query ACK validation failed");
        return -1;
    }

    if (send_frame(msg.get_buff(), msg.get_len()) < 0) {
        em_printfout("Beacon Metrics Query ACK send failed, error:%d", errno);
        return -1;
    }

    em_printfout("Beacon Metrics Query ACK sent for msg_id=%u reason=%u", msg_id, reason);
    return static_cast<int>(msg.get_len());
}

em_metrics_t::em_metrics_t()
{

}

em_metrics_t::~em_metrics_t()
{

}
