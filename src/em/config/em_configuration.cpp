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
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <openssl/rand.h>
#include <assert.h>
#include <string>
#include <set>
#include <deque>
#include <mutex>
#include <ctime>
#include <vector>
#include <algorithm>
#include "em_configuration.h"
#include "em_mgr.h"
#include "em_eth.h"
#include "em_msg.h"
#include "dm_easy_mesh.h"
#include "em_cmd.h"
#include "util.h"
#include "em_crypto.h"
#include "em.h"
#include "em_cmd_exec.h"
#include "cjson_util.h"
#include "ec_ctrl_configurator.h"

#include "wifi_util.h"
#include "em_ext_hooks.h"

// Initialize the static member variables
unsigned short em_configuration_t::msg_id = 0;
std::deque<time_t> g_failed_conn_report_timestamps;
static std::mutex g_failed_conn_report_mutex;

static inline bool validate_tlv_length(unsigned int tlv_len, unsigned int buff_len)
{
    if (buff_len < (tlv_len + static_cast<unsigned int>(sizeof(em_tlv_t)))) {
        em_printfout("Mismatch between available buffer and TLV length");
        return false;
    }
    return true;
}

static bool allow_failed_conn_report(unsigned short max_reports_per_min)
{
    if (max_reports_per_min == 0) {
        return false;
    }

    std::lock_guard<std::mutex> lock(g_failed_conn_report_mutex);

    struct timespec ts_now;
    util::monotonic_now(&ts_now);
    time_t now = ts_now.tv_sec;
    while (!g_failed_conn_report_timestamps.empty() &&
           (now - g_failed_conn_report_timestamps.front()) >= 60) {
        g_failed_conn_report_timestamps.pop_front();
    }

    if (g_failed_conn_report_timestamps.size() >= max_reports_per_min) {
        return false;
    }

    g_failed_conn_report_timestamps.push_back(now);
    return true;
}

static unsigned short create_affiliated_sta_metrics_tlvs(unsigned char *buff,
                                                         dm_easy_mesh_t *dm,
                                                         const em_assoc_sta_mld_info_t *mld_info,
                                                         em_target_sta_map_t target_map)
{
    em_tlv_t *tlv;
    em_affiliated_sta_metrics_t *metrics;
    const em_affiliated_sta_info_t *aff_sta;
    em_sta_info_t *aff_sta_info;
    dm_bss_t *aff_bss;
    unsigned short sz;
    unsigned short total_len = 0;
    unsigned int j, r;
    mac_address_t aff_sta_mac = {0};
    bssid_t aff_bssid = {0};
    mac_address_t aff_radio_mac = {0};

    if ((dm == NULL) || (mld_info == NULL)) {
        return 0;
    }

    for (j = 0; j < mld_info->num_affiliated_sta; j++) {
        aff_sta = &mld_info->affiliated_sta[j];

        tlv = reinterpret_cast<em_tlv_t *>(buff + total_len);
        tlv->type = em_tlv_type_affiliated_sta_metrics;
        metrics = reinterpret_cast<em_affiliated_sta_metrics_t *>(tlv->value);
        memset(metrics, 0, sizeof(*metrics));
        memcpy(metrics->sta_mac_addr, aff_sta->link_addr, sizeof(mac_address_t));
        memcpy(aff_bssid, aff_sta->bssid, sizeof(bssid_t));

        aff_bss = NULL;
        for (r = 0; r < dm->get_num_radios(); r++) {
            aff_bss = dm->get_bss(dm->get_radio_info(r)->id.ruid, aff_bssid);
            if (aff_bss != NULL) {
                break;
            }
        }

        aff_sta_info = NULL;
        if (aff_bss != NULL) {
            memcpy(aff_sta_mac, aff_sta->link_addr, sizeof(mac_address_t));
            memcpy(aff_radio_mac, aff_bss->m_bss_info.ruid.mac, sizeof(mac_address_t));

            aff_sta_info = dm->get_sta_info(aff_sta_mac, aff_bssid, aff_radio_mac, target_map);
        }

        if (aff_sta_info != NULL) {
            metrics->bytes_sent = htonl(aff_sta_info->bytes_tx);
            metrics->bytes_recv = htonl(aff_sta_info->bytes_rx);
            metrics->packets_sent = htonl(aff_sta_info->pkts_tx);
            metrics->packets_recv = htonl(aff_sta_info->pkts_rx);
            metrics->tx_packets_errors = htonl(aff_sta_info->errors_tx);
        }

        sz = static_cast<unsigned short>(sizeof(em_affiliated_sta_metrics_t));
        tlv->len = htons(sz);
        total_len += static_cast<unsigned short>(sizeof(em_tlv_t) + sz);
    }

    return total_len;
}

/* Extract N bytes (ignore endianess) */
static inline void _EnB(uint8_t **packet_ppointer, void *memory_pointer, uint32_t n)
{
    memcpy(memory_pointer, *packet_ppointer, n);
    (*packet_ppointer) += n;
}

/*
 * Map an EasyMesh haul type to the corresponding MAP BSS type flag used
 * in the Multi-AP vendor extension (MAP_BSS_TYPE_*).
 *
 * Backhaul is explicitly mapped to MAP_BSS_TYPE_BACKHAUL; all other haul
 * types are treated as fronthaul per the specification.
 */
static inline unsigned char get_bss_type_for_haul(em_haul_type_t haul_type)
{
    return (haul_type == em_haul_type_backhaul) ? EM_MULTI_AP_EXT_BSS_BACKHAUL : EM_MULTI_AP_EXT_BSS_FRONTHAUL;
}

/* Translate WPS RF Band to 1905 AutoFreq Band */
static int translate_from_rfband_to_band(uint8_t rfband)
{
    switch (rfband) {
	case EM_RF_24GHZ:
	    return em_freq_band_24;
	case EM_RF_50GHZ:
	    return em_freq_band_5;
	case EM_RF_6GHZ:
	    return em_freq_band_6;
	default:
	    return em_freq_band_6;
    }
}

unsigned short em_configuration_t::create_client_assoc_event_tlv(unsigned char *buff, mac_address_t sta, bssid_t bssid, bool assoc)
{
    unsigned short len = 0;
    unsigned char *tmp;
    unsigned char joined = (assoc == true)?0x80:0x00;
    em_assoc_sta_mld_info_t rows[EM_MAX_ASSOC_STA_MLD];

    tmp = buff;

    dm_easy_mesh_t *dm = get_data_model();

    const unsigned int count = dm->copy_assoc_sta_mld_info(rows);
    unsigned int i;
    for (i = 0; i < count; i++) {
        if (memcmp(rows[i].mac_addr, sta, sizeof(mac_address_t)) == 0) {
            break;
        }
    }
    /* MLD encoding only when AP MLD MAC is usable; all-zero must not go on the wire. */
    static const mac_address_t zero_mac = {};
    if (i < count &&
        memcmp(rows[i].ap_mld_mac_addr, zero_mac, sizeof(mac_address_t)) != 0) {
        const em_assoc_sta_mld_info_t &assoc_sta_mld_info = rows[i];
        memcpy(tmp, assoc_sta_mld_info.mac_addr, sizeof(mac_address_t));
        memcpy(tmp + sizeof(mac_address_t), assoc_sta_mld_info.ap_mld_mac_addr, sizeof(mac_address_t));
    } else {
        memcpy(tmp, sta, sizeof(mac_address_t));
        memcpy(tmp + sizeof(mac_address_t), bssid, sizeof(bssid_t));
    }
    memcpy(tmp + 2*sizeof(mac_address_t), &joined, sizeof(unsigned char));

    len = 2*sizeof(mac_address_t) + sizeof(unsigned char);

    return len;
}


int em_configuration_t::send_client_disassoc_stats_msg(const em_client_disassoc_stats_evt_data_t *evt)
{
    unsigned short  msg_type = em_msg_type_client_disassoc_stats;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned int len = 0;
    unsigned short sz, tlv_total_len;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char buff[MAX_EM_BUFF_SZ];
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm;
    em_assoc_sta_mld_info_t mld_info_storage[EM_MAX_ASSOC_STA_MLD];
    em_assoc_sta_mld_info_t *mld_info = NULL;
    em_assoc_sta_traffic_sts_t *stats;

    if (evt == NULL) {
        em_printfout("Client disassoc stats: NULL event");
        return -1;
    }
    dm = get_data_model();

    // Ethernet header: dst (controller AL MAC), src (agent AL MAC), EtherType
    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int>(sizeof(mac_address_t));

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int>(sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *>(&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<unsigned int>(sizeof(unsigned short));

    // CMDU header
    cmdu = reinterpret_cast<em_cmdu_t *>(tmp);
    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<unsigned int>(sizeof(em_cmdu_t));

    // Resolve whether this STA belongs to an MLD client.
    const unsigned int count = dm->copy_assoc_sta_mld_info(mld_info_storage);
    for (unsigned int i = 0; i < count; i++) {
        if (memcmp(mld_info_storage[i].mac_addr, evt->sta_mac, sizeof(mac_address_t)) == 0) {
            mld_info = &mld_info_storage[i];
            break;
        }
    }

    // STA MAC Address Type TLV (17.2.23)
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_sta_mac_addr;
    memcpy(tlv->value, evt->sta_mac, sizeof(mac_address_t));
    tlv->len = htons(sizeof(mac_address_t));

    tmp += (sizeof(em_tlv_t) + sizeof(mac_address_t));
    len += static_cast<unsigned int>(sizeof(em_tlv_t) + sizeof(mac_address_t));

    // Reason Code TLV (17.2.64)
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_reason_code;
    em_reason_code_t *rc = reinterpret_cast<em_reason_code_t *>(tlv->value);
    rc->reason_code = htons(evt->reason_code);
    sz = static_cast<unsigned short>(sizeof(em_reason_code_t));
    tlv->len = htons(sz);

    tmp += (sizeof(em_tlv_t) + sz);
    len += static_cast<unsigned int>(sizeof(em_tlv_t) + sz);

    // Associated STA Traffic Stats TLV (17.2.35)
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_assoc_sta_traffic_sts;
    stats = reinterpret_cast<em_assoc_sta_traffic_sts_t *>(tlv->value);
    memcpy(stats->sta_mac_addr, evt->sta_mac, sizeof(mac_address_t));
    stats->bytes_sent = htonl(evt->bytes_sent);
    stats->bytes_recv = htonl(evt->bytes_recv);
    stats->packets_sent = htonl(evt->packets_sent);
    stats->packets_recv = htonl(evt->packets_recv);
    stats->tx_packets_errors = htonl(evt->tx_packets_errors);
    stats->rx_packets_errors = htonl(evt->rx_packets_errors);
    stats->retrans_count = htonl(evt->retrans_count);
    sz = static_cast<unsigned short>(sizeof(em_assoc_sta_traffic_sts_t));
    tlv->len = htons(sz);

    tmp += (sizeof(em_tlv_t) + sz);
    len += static_cast<unsigned int>(sizeof(em_tlv_t) + sz);

    // Zero or more Affiliated STA Metrics TLVs (17.2.100)
    tlv_total_len = create_affiliated_sta_metrics_tlvs(tmp, dm, mld_info, em_target_sta_map_disassoc);
    tmp += tlv_total_len;
    len += static_cast<unsigned int>(tlv_total_len);

    // End of message TLV
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += sizeof(em_tlv_t);
    len += static_cast<unsigned int>(sizeof(em_tlv_t));

    if (em_msg_t(em_msg_type_client_disassoc_stats, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("Client disassoc stats msg validation failed");
        return -1;
    }

    if (send_frame(buff, len) < 0) {
        em_printfout("Client disassoc stats send failed, err=%d", errno);
        return -1;
    }

    em_printfout("Client disassoc stats sent: sta=%s bssid=%s reason=%u",
        util::mac_to_string(evt->sta_mac).c_str(), util::mac_to_string(evt->bssid).c_str(), evt->reason_code);

    return static_cast<int>(len);
}

int em_configuration_t::send_failed_connection_msg(mac_address_t sta, bssid_t bssid,
                                                   unsigned short status_code,
                                                   unsigned short reason_code)
{
    unsigned short msg_type = em_msg_type_failed_conn;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned int len = 0;
    unsigned short sz;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char buff[MAX_EM_BUFF_SZ];
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm = get_data_model();

    if (dm == NULL) {
        em_printfout("%s:%d: Data model is NULL", __func__, __LINE__);
        return -1;
    }

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int>(sizeof(mac_address_t));

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int>(sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *>(&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<unsigned int>(sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *>(tmp);
    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<unsigned int>(sizeof(em_cmdu_t));

    // BSSID TLV (17.2.74)
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_bssid;
    tlv->len = htons(sizeof(mac_address_t));
    memcpy(tlv->value, bssid, sizeof(mac_address_t));

    tmp += (sizeof(em_tlv_t) + sizeof(mac_address_t));
    len += static_cast<unsigned int>(sizeof(em_tlv_t) + sizeof(mac_address_t));

    // STA MAC Address Type TLV (17.2.23)
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_sta_mac_addr;
    tlv->len = htons(sizeof(mac_address_t));
    memcpy(tlv->value, sta, sizeof(mac_address_t));

    tmp += (sizeof(em_tlv_t) + sizeof(mac_address_t));
    len += static_cast<unsigned int>(sizeof(em_tlv_t) + sizeof(mac_address_t));

    // Status Code TLV (17.2.63)
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_status_code;
    {
        em_status_code_t *status = reinterpret_cast<em_status_code_t *>(tlv->value);
        status->status_code = htons(status_code);
    }
    sz = static_cast<unsigned short>(sizeof(em_status_code_t));
    tlv->len = htons(sz);

    tmp += (sizeof(em_tlv_t) + sz);
    len += static_cast<unsigned int>(sizeof(em_tlv_t) + sz);

    // Reason Code TLV (17.2.64) is included only when Status Code is zero.
    if (status_code == 0) {
        tlv = reinterpret_cast<em_tlv_t *>(tmp);
        tlv->type = em_tlv_type_reason_code;
        {
            em_reason_code_t *reason = reinterpret_cast<em_reason_code_t *>(tlv->value);
            reason->reason_code = htons(reason_code);
        }
        sz = static_cast<unsigned short>(sizeof(em_reason_code_t));
        tlv->len = htons(sz);

        tmp += (sizeof(em_tlv_t) + sz);
        len += static_cast<unsigned int>(sizeof(em_tlv_t) + sz);
    }

    // End of message TLV
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += sizeof(em_tlv_t);
    len += static_cast<unsigned int>(sizeof(em_tlv_t));

    if (em_msg_t(em_msg_type_failed_conn, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("%s:%d: Failed Connection msg validation failed", __func__, __LINE__);
        return -1;
    }

    if (send_frame(buff, len) < 0) {
        em_printfout("%s:%d: Failed Connection msg send failed, error:%d", __func__, __LINE__, errno);
        return -1;
    }

    em_printfout("%s:%d: Failed Connection msg send success", __func__, __LINE__);
    return static_cast<int>(len);
}

void em_configuration_t::handle_failed_connection_event(const mac_address_t sta,
                                                       const bssid_t bssid,
                                                       unsigned short status_code,
                                                       unsigned short reason_code,
                                                       bool reason_code_present)
{
    dm_easy_mesh_t *dm = get_data_model();
    unsigned short max_rate;
    unsigned short final_reason_code;
    bssid_t bssid_copy = {0};
    mac_address_t sta_copy = {0};
    std::string sta_str;
    std::string bssid_str;

    if (dm == NULL) {
        em_printfout("FailedConn: data model is NULL, skipping");
        return;
    }

    em_device_info_t *device_info = dm->get_device_info();
    if (device_info == NULL) {
        em_printfout("FailedConn: device_info is NULL, skipping");
        return;
    }

    if (device_info->report_unsuccess_assocs == false) {
        //em_printfout("FailedConn: report_unsuccess_assocs=false, skipping");
        return;
    }

    max_rate = device_info->max_unsuccessful_assoc_report_rate;
    if (max_rate == 0) {
        max_rate = device_info->max_reporting_rate;
    }

    if (!allow_failed_conn_report(max_rate)) {
        em_printfout("FailedConn: rate limit reached (max_rate=%u per min), skipping", max_rate);
        return;
    }

    final_reason_code = 0;
    if ((status_code == 0) && reason_code_present && (reason_code != 0)) {
        final_reason_code = reason_code;
    }

    sta_str = util::mac_to_string(sta);
    bssid_str = util::mac_to_string(bssid);
    em_printfout("FailedConn: send sta=%s bssid=%s status=%u reason=%u has_reason=%d",
                 sta_str.c_str(), bssid_str.c_str(), status_code,
                 final_reason_code, static_cast<int>(reason_code_present));

    memcpy(sta_copy, sta, sizeof(mac_address_t));
    memcpy(bssid_copy, bssid, sizeof(bssid_t));

    send_failed_connection_msg(sta_copy, bssid_copy, status_code, final_reason_code);
}

int em_configuration_t::send_topology_notification_by_client(mac_address_t sta, bssid_t bssid, bool assoc)
{
    return send_topology_notification_msg(sta, bssid, assoc, true);
}

int em_configuration_t::send_topology_notification()
{
    mac_address_t sta = {0};
    bssid_t bssid = {0};

    return send_topology_notification_msg(sta, bssid, false, false);
}

int em_configuration_t::send_topology_notification_msg(mac_address_t sta, bssid_t bssid, bool assoc, bool with_client_event)
{
    unsigned short  msg_type = em_msg_type_topo_notif;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned int len = 0;
    unsigned short sz;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char buff[MAX_EM_BUFF_SZ];
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    mac_address_t   multi_addr = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x13};
    unsigned char joined = (assoc == true)?0x80:0x00;
    dm_easy_mesh_t *dm;

    dm = get_data_model();

    memcpy(tmp, reinterpret_cast<unsigned char *> (multi_addr), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<unsigned int> (sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<unsigned int> (sizeof(em_cmdu_t));

    // AL MAC Address type TLV
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_al_mac_address;
    tlv->len = htons(sizeof(mac_address_t));
    memcpy(tlv->value, get_al_interface_mac(), sizeof(mac_address_t));

    tmp += (sizeof (em_tlv_t) + sizeof(mac_address_t));
    len += static_cast<unsigned int> (sizeof (em_tlv_t) + sizeof(mac_address_t));

    // Client Association Event  17.2.20, zero or one per 17.1.5
    if (with_client_event) {
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_client_assoc_event;
        sz = create_client_assoc_event_tlv(tlv->value, sta, bssid, joined);
        tlv->len =  htons(sz);

        tmp += (sizeof(em_tlv_t) + sz);
        len += static_cast<unsigned int> (sizeof(em_tlv_t) + sz);
    }

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<unsigned int> (sizeof (em_tlv_t));

    em_printfout("Create topology notification msg successful, len:%d", len);

    if (em_msg_t(em_msg_type_topo_notif, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("Topology notification msg validation failed");
        return -1;
    }

    if (send_frame(buff, len)  < 0) {
        em_printfout("Topology notification send failed for sta %s, error:%d", util::mac_to_string(sta).c_str(), errno);
        return -1;
    }

    em_printfout("Topology notification Send Successful for sta %s", util::mac_to_string(sta).c_str());

    return static_cast<int> (len);
}

void em_configuration_t::handle_state_topology_notify()
{
    dm_easy_mesh_t *dm;
    dm_sta_t *sta;
    int notif_ret;
    std::string sta_str;

    dm = get_current_cmd()->get_data_model();

    sta = static_cast<dm_sta_t *>(hash_map_get_first(dm->m_sta_assoc_map));
    while (sta != NULL) {
        em_printfout("Sending topology notification for associated sta %s", util::mac_to_string(sta->m_sta_info.id).c_str());
        send_topology_notification_by_client(sta->m_sta_info.id, sta->m_sta_info.bssid, true);
        sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_assoc_map, sta));
    }

    sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_dassoc_map));
    while (sta != NULL) {
            sta_str = util::mac_to_string(sta->m_sta_info.id);
            notif_ret = send_topology_notification_by_client(sta->m_sta_info.id, sta->m_sta_info.bssid, false);
            if (notif_ret < 0) {
                em_printfout("topo notification: disassoc notif failed for sta=%s", sta_str.c_str());
            }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_dassoc_map, sta));
    }
    set_state(em_state_agent_configured);
}

int em_configuration_t::send_autoconfig_renew_msg()
{
    mac_addr_str_t mac_str;
    int len;

    len = send_autoconfig_renew_msg(get_data_model()->get_agent_al_interface_mac(), get_band());
    if (len < 0) {
        return -1;
    }

    dm_easy_mesh_t::macbytes_to_string (get_radio_interface_mac(), mac_str);
    m_renew_tx_cnt++;
    em_printfout("AutoConfig Renew (%d) Send Successful for %s freq band=%d\n", m_renew_tx_cnt, mac_str, get_band());

    return len;
}

int em_configuration_t::send_autoconfig_renew_msg(const unsigned char *agent_al_mac, em_freq_band_t band)
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_autoconf_renew;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm;
    unsigned char registrar = 0;
    em_freq_band_t freq_band;
    dm = get_data_model();

    memcpy(tmp, agent_al_mac, sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<unsigned int> (sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = (agent_al_mac[0] & 0x01) ? 1 : 0;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<unsigned int> (sizeof(em_cmdu_t));

    // AL MAC Address type TLV
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_al_mac_address;
    tlv->len = htons(sizeof(mac_address_t));
    memcpy(tlv->value, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));

    tmp += (sizeof (em_tlv_t) + sizeof(mac_address_t));
    len += static_cast<unsigned int> (sizeof (em_tlv_t) + sizeof(mac_address_t));

    //6-24—SupportedRole TLV
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_supported_role;
    tlv->len = htons(sizeof(unsigned char));
    memcpy(&tlv->value, &registrar, sizeof(unsigned char));

    tmp += (sizeof (em_tlv_t) + 1);
    len += static_cast<unsigned int> (sizeof (em_tlv_t) + 1);

    //6-25—supported freq_band TLV
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_supported_freq_band;
    tlv->len = htons(sizeof(unsigned char));
    freq_band = band;
    memcpy(&tlv->value, &freq_band, sizeof(unsigned char));

    tmp += (sizeof (em_tlv_t) + 1);
    len += static_cast<unsigned int> (sizeof (em_tlv_t) + 1);

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<unsigned int> (sizeof (em_tlv_t));
    
    if (em_msg_t(em_msg_type_autoconf_renew, em_profile_type_3, buff, len).validate(errors) == 0) {
        printf("Autoconfig Renew msg validation failed\n");

        return -1;
    }

    if (send_frame(buff, len)  < 0) {
        em_printfout("Autoconfig Renew send failed, error:%d for agent %s band %d", errno,
            util::mac_to_string(agent_al_mac).c_str(), band);
        return -1;
    }

    return static_cast<int> (len);
}

int em_configuration_t::send_topology_query_msg(unsigned short *query_id)
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_topo_query;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
	em_enum_type_t profile;	
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
	dm_easy_mesh_t *dm;

	dm = get_data_model();

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<unsigned int> (sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<unsigned int> (sizeof(em_cmdu_t));

    // One multiAP profile tlv 17.2.47
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_profile;
    tlv->len = htons(sizeof(em_enum_type_t));
    profile = em_profile_type_3;
    memcpy(tlv->value, &profile, sizeof(em_enum_type_t));

    tmp += (sizeof(em_tlv_t) + sizeof(em_enum_type_t));
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + sizeof(em_enum_type_t));

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<unsigned int> (sizeof (em_tlv_t));

    if (em_msg_t(em_msg_type_topo_query, em_profile_type_3, buff, len).validate(errors) == 0) {
        printf("Topology Query msg failed validation in tnx end\n");
        return -1;
    }

    if (send_frame(buff, len)  < 0) {
        printf("%s:%d: Topology Query send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }

    if (query_id != NULL) {
        *query_id = ntohs(cmdu->id);
    }
    m_topo_query_tx_cnt++;
    em_printfout("Topology Query (%d) Sent for radio:%s", m_topo_query_tx_cnt, util::mac_to_string(get_radio_interface_mac()).c_str());

	return static_cast<int> (len);
}

int em_configuration_t::create_operational_bss_tlv(unsigned char *buff)
{
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    em_ap_op_bss_t  *ap;
    em_ap_op_bss_radio_t    *radio;
    em_ap_operational_bss_t *bss;
    dm_easy_mesh_t  *dm;
    unsigned int i, j, all_bss_len = 0;
    unsigned short tlv_len = 0;

    dm = get_data_model();

    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_operational_bss;
    tlv_len = sizeof(em_ap_op_bss_t);
    printf("first tlv_len in em_configuration_t::create_operational_bss_tlv = %d\n",tlv_len);

    ap = reinterpret_cast<em_ap_op_bss_t *> (tlv->value);
    assert(ap->radios_num == dm->get_num_radios());
    ap->radios_num = static_cast<unsigned char> (dm->get_num_radios());
    radio = ap->radios;
	for (i = 0; i < dm->get_num_radios(); i++) {
		memcpy(radio->ruid, dm->get_radio_by_ref(i).get_radio_interface_mac(), sizeof(mac_address_t));
    	radio->bss_num = 0;
    	bss = radio->bss;
    	all_bss_len = 0;
    	for (j = 0; j < dm->get_num_bss(); j++) {
        	if (memcmp(dm->m_bss[j].m_bss_info.ruid.mac, get_radio_interface_mac(), sizeof(mac_address_t)) != 0) {
            	continue;
        	}
        	radio->bss_num++;
        	memcpy(bss->bssid, dm->m_bss[j].m_bss_info.bssid.mac, sizeof(mac_address_t));
        	strncpy(bss->ssid, dm->m_bss[j].m_bss_info.ssid, sizeof(ssid_t));
        	bss->ssid_len = static_cast<unsigned char> (strlen(dm->m_bss[j].m_bss_info.ssid) + 1);
        	all_bss_len += static_cast<unsigned int> (sizeof(em_ap_operational_bss_t) + bss->ssid_len);
        	bss = reinterpret_cast<em_ap_operational_bss_t *>(reinterpret_cast<unsigned char *> (bss) + sizeof(em_ap_operational_bss_t) + bss->ssid_len);
		}
    	radio = reinterpret_cast<em_ap_op_bss_radio_t *>(reinterpret_cast<unsigned char *> (radio) + sizeof(em_ap_op_bss_radio_t) + all_bss_len);
    	tlv_len += static_cast<short unsigned int> (sizeof(em_ap_op_bss_radio_t) + all_bss_len);
	}

    tlv->len = htons(tlv_len);
    print_ap_operational_bss_tlv(tlv->value, tlv->len);

    return tlv_len;
}

int em_configuration_t::create_operational_bss_tlv_topology(unsigned char *buff)
{
	em_tlv_t *tlv;
	unsigned char *tmp = buff;
	em_ap_op_bss_t	*ap;
	em_ap_op_bss_radio_t	*radio;
	em_ap_operational_bss_t *bss;
	dm_easy_mesh_t	*dm;
	unsigned int radio_index, bss_index, all_bss_len = 0;
	unsigned short tlv_len = 0;

	dm = get_data_model();

	tlv = reinterpret_cast<em_tlv_t *> (tmp);
	tlv->type = em_tlv_type_operational_bss;
	tlv_len = sizeof(em_ap_op_bss_t);
	printf("first tlv_len in em_configuration_t::create_operational_bss_tlv = %d\n",tlv_len);

	ap = reinterpret_cast<em_ap_op_bss_t *> (tlv->value);
	ap->radios_num = dm->get_num_radios();
	radio = ap->radios;
    for (radio_index = 0; radio_index < dm->get_num_radios(); radio_index++) {
        memcpy(radio->ruid, dm->get_radio_by_ref(radio_index).get_radio_interface_mac(), sizeof(mac_address_t));
        radio->bss_num = 0;
        bss = radio->bss;
        all_bss_len = 0;
        for (bss_index = 0; bss_index < dm->get_num_bss(); bss_index++) {
            if(dm->m_bss[bss_index].m_bss_info.enabled == false) {
                //Skip SSIDs that are disabled for operational bss list
                continue;
            }
            if (memcmp(dm->m_bss[bss_index].m_bss_info.ruid.mac, radio->ruid, sizeof(mac_address_t)) != 0) {
                continue;
            }
            radio->bss_num++;
            memcpy(bss->bssid, dm->m_bss[bss_index].m_bss_info.bssid.mac, sizeof(mac_address_t));
            strncpy(bss->ssid, dm->m_bss[bss_index].m_bss_info.ssid, sizeof(ssid_t));
            bss->ssid_len = static_cast<unsigned char>(strlen(dm->m_bss[bss_index].m_bss_info.ssid) + 1);
            all_bss_len += static_cast<unsigned int>(sizeof(em_ap_operational_bss_t) + bss->ssid_len);
            bss = reinterpret_cast<em_ap_operational_bss_t *>(reinterpret_cast<unsigned char *>(bss) + sizeof(em_ap_operational_bss_t) + bss->ssid_len);
        }
        radio = reinterpret_cast<em_ap_op_bss_radio_t *>(reinterpret_cast<unsigned char *>(radio) + sizeof(em_ap_op_bss_radio_t) + all_bss_len);
        tlv_len += static_cast<short unsigned int>(sizeof(em_ap_op_bss_radio_t) + all_bss_len);
    }

	tlv->len = htons(tlv_len);
	print_ap_operational_bss_tlv(tlv->value, tlv->len);

	return tlv_len;
}

int em_configuration_t::create_bss_config_rprt_tlv(unsigned char *buff)
{
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    em_bss_config_rprt_t    *rprt;
    em_radio_rprt_t    *rd_rprt;
    em_bss_rprt_t *bss_rprt;
    dm_easy_mesh_t  *dm;
    unsigned int i, j;
    unsigned int bss_rprt_len = 0;
    unsigned short tlv_len = 0;

    dm = get_data_model();

    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_bss_conf_rep;

    rprt = reinterpret_cast<em_bss_config_rprt_t *> (tlv->value);
    rprt->num_radios = static_cast<unsigned char> (dm->get_num_radios());

    tlv_len = sizeof(em_bss_config_rprt_t);

    rd_rprt = rprt->radio_rprt;
	
	for (i = 0; i < dm->get_num_radios(); i++) {
    	memcpy(rd_rprt->ruid, dm->get_radio_by_ref(i).get_radio_interface_mac(), sizeof(mac_address_t));
        rd_rprt->num_bss = 0;
    	bss_rprt = rd_rprt->bss_rprt;

    	for (j = 0; j < dm->get_num_bss(); j++) {
        	if (memcmp(rd_rprt->ruid, dm->m_bss[j].m_bss_info.ruid.mac, sizeof(mac_address_t)) != 0) {
            	continue;
        	}
        	bss_rprt_len += sizeof(em_bss_rprt_t);
        	memcpy(bss_rprt->bssid, dm->m_bss[j].m_bss_info.bssid.mac, sizeof(bssid_t));
        	size_t ssid_copy_len = strnlen(dm->m_bss[j].m_bss_info.ssid, sizeof(ssid_t) - 1);
        	memcpy(bss_rprt->ssid, dm->m_bss[j].m_bss_info.ssid, ssid_copy_len);
        	bss_rprt->ssid[ssid_copy_len] = '\0';
        	bss_rprt->ssid_len = static_cast<unsigned char>(ssid_copy_len + 1);
	
    	    bss_rprt_len += bss_rprt->ssid_len;

        	bss_rprt = reinterpret_cast<em_bss_rprt_t *> (reinterpret_cast<unsigned char *> (bss_rprt) + sizeof(em_bss_rprt_t) + bss_rprt->ssid_len);

        	rd_rprt->num_bss++;
    	}

    	rd_rprt = reinterpret_cast<em_radio_rprt_t *>(reinterpret_cast<unsigned char *> (rd_rprt) + sizeof(em_radio_rprt_t) + bss_rprt_len);
    	tlv_len += static_cast<short unsigned int> (sizeof(em_radio_rprt_t) + bss_rprt_len);
    	bss_rprt_len = 0;
	}

    tlv->len = htons(tlv_len);
    //print_bss_configuration_report_tlv(tlv->value, tlv->len);

    return sizeof(em_tlv_t) + tlv_len;
}

int em_configuration_t::create_device_info_type_tlv(unsigned char *buff)
{
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    em_device_info_type_t *dev_info;
    em_local_interface_t *local_intf;
    dm_easy_mesh_t  *dm;
    unsigned int i, j, no_of_bss = 0;
    unsigned short tlv_len = 0;

    dm = get_data_model();

    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_device_info;
    dev_info = reinterpret_cast<em_device_info_type_t *> (tlv->value);

    memcpy(dev_info->al_mac_addr, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    dev_info->local_interface_num = static_cast<unsigned char> (dm->get_num_bss());
    local_intf = dev_info->local_interface;
    tlv_len = sizeof(em_device_info_type_t);
	for (i = 0; i < dm->get_num_radios(); i++) {
    	for (j = 0; j < dm->get_num_bss(); j++) {
			if (memcmp(dm->m_bss[j].m_bss_info.ruid.mac, dm->get_radio_by_ref(i).get_radio_interface_mac(), sizeof(mac_address_t)) != 0) {
				continue;
            }
			no_of_bss++;
			if (dm->m_bss[j].m_bss_info.vap_mode == em_vap_mode_ap) {
				memcpy(local_intf->mac_addr, dm->m_bss[j].m_bss_info.bssid.mac, sizeof(mac_address_t));
			} else {
				memcpy(local_intf->mac_addr, dm->m_bss[j].m_bss_info.sta_mac, sizeof(mac_address_t));
			}
			// fill test data
			fill_media_data(&local_intf->media_data, &dm->m_bss[j]);

			local_intf = reinterpret_cast<em_local_interface_t *>(reinterpret_cast<unsigned char *> (local_intf) + sizeof(em_local_interface_t));
			tlv_len = tlv_len + sizeof(em_local_interface_t);
		}
	}

	dev_info->local_interface_num = static_cast<unsigned char> (no_of_bss);
    tlv->len = htons(tlv_len);

    return tlv_len;
}

int em_configuration_t::create_airties_device_info_tlv(unsigned char *buff, size_t buff_sz)
{
    unsigned char *start = buff;
    em_ext_device_info_t *edi = &get_device_info()->extended_info;
    size_t needed = EM_VENDOR_OUI_SIZE + // Vendor OUI
                    sizeof(uint16_t) + // TLV type
                    sizeof(uint32_t) + // Boot ID
                    sizeof(unsigned char) + // Client ID Length
                    edi->client_id_len + // Client ID
                    sizeof(unsigned char) + // Client Secret Length
                    edi->client_secret_len + // Client Secret
                    sizeof(unsigned char) + // Product Class
                    sizeof(unsigned char); // Device Role

    if (needed > buff_sz) {
        em_printfout("Warning: Airties device info TLV dropped, insufficient buffer, need %zu, have %zu", needed, buff_sz);
        return 0;
    }

    em_vendor_specific_t *vendor = reinterpret_cast<em_vendor_specific_t *> (buff);
    memcpy(reinterpret_cast<unsigned char *> (vendor->vendor_oui), airties_vendor_oui, EM_VENDOR_OUI_SIZE);

    uint16_t tlv_type = htons(static_cast<uint16_t> (em_tlv_type_airties_device_info));
    memcpy(reinterpret_cast<unsigned char *> (vendor->data), &tlv_type, sizeof(tlv_type));
    buff = reinterpret_cast<unsigned char *> (vendor->data) + sizeof(tlv_type);

    uint32_t boot_id = htonl(static_cast<uint32_t> (edi->boot_id));
    memcpy(buff, &boot_id, sizeof(boot_id));
    buff += sizeof(boot_id);

    *buff = edi->client_id_len;
    buff++;

    memcpy(buff, edi->client_id, edi->client_id_len);
    buff += edi->client_id_len;

    *buff = edi->client_secret_len;
    buff++;

    memcpy(buff, edi->client_secret, edi->client_secret_len);
    buff += edi->client_secret_len;

    *buff = static_cast<unsigned char> (edi->product_class);
    buff++;

    *buff = static_cast<unsigned char> (edi->device_role);
    buff++;

    return static_cast<unsigned short> (buff - start);
}

int em_configuration_t::handle_airties_device_info_tlv(unsigned char *buff, unsigned int len)
{
    dm_easy_mesh_t *dm;

    if ((dm = get_data_model()) == NULL) {
        em_printfout("Error: No dm found");
        return -1;
    }

    em_device_info_t *di = dm->get_device()->get_device_info();

    unsigned short min_tlv_len = sizeof(uint16_t) + // TLV type
                                 sizeof(uint32_t) + // Boot ID
                                 sizeof(unsigned char) + // Client ID Length
                                 sizeof(unsigned char) + // Client Secret Length
                                 sizeof(unsigned char) + // Product Class
                                 sizeof(unsigned char); // Device Role
    if (len < min_tlv_len) {
        em_printfout("Error: Minimal TLV size check failed");
        return -1;
    }

    unsigned char *data = buff;
    buff += 2;

    em_ext_device_info_t edi = {};
    uint32_t boot_id;
    memcpy(&boot_id, buff, sizeof(boot_id));
    edi.boot_id = ntohl(boot_id);
    buff += sizeof(boot_id);

    edi.client_id_len = *buff;
    buff++;

    /* +1 for the client secret length byte that must follow. */
    if (len <= (buff - data) + edi.client_id_len) {
        em_printfout("Error: Possible buffer overflow before getting client ID");
        return -1;
    }

    memcpy(edi.client_id, buff, edi.client_id_len);
    edi.client_id[edi.client_id_len] = '\0';
    buff += edi.client_id_len;

    edi.client_secret_len = *buff;
    buff++;

    /* Check exact buffer size after gathering all variable length elements */
    if (len != static_cast<unsigned int> (min_tlv_len) + edi.client_id_len + edi.client_secret_len) {
        em_printfout("Error: Size mismatch on payload");
        return -1;
    }

    memcpy(edi.client_secret, buff, edi.client_secret_len);
    edi.client_secret[edi.client_secret_len] = '\0';
    buff += edi.client_secret_len;

    edi.product_class = static_cast<emex_product_class_t> (*buff);
    buff++;

    edi.device_role = static_cast<emex_device_role_t> (*buff);
    buff++;

    edi.received = true;

    di->extended_info = edi;

    return 0;
}

int em_configuration_t::handle_vendor_specific_tlv(unsigned char *buff, unsigned int len)
{
    em_vendor_specific_t *vendor = reinterpret_cast<em_vendor_specific_t *> (buff);

    if (len >= (EM_VENDOR_OUI_SIZE + sizeof(uint16_t))) {
        /* Check for Airties TLV, OUI(3) + TLV_ID(2) */
        if (memcmp(vendor->vendor_oui, airties_vendor_oui, EM_VENDOR_OUI_SIZE) == 0) {
            uint16_t tlv_type;

            memcpy(&tlv_type, reinterpret_cast<unsigned char *> (vendor->data), sizeof(tlv_type));
            tlv_type = ntohs(tlv_type);

            switch (tlv_type) {
                case em_tlv_type_airties_device_info:
                    handle_airties_device_info_tlv(vendor->data, len - EM_VENDOR_OUI_SIZE);
                    break;

                default:
                    em_printfout("Warning: Unknown Airties TLV: %u", tlv_type);
                    break;
            }
        }
    } else {
        em_printfout("Warning: Invalid vendor specific TLV (len=%u)", len);
    }

    return 0;
}

int em_configuration_t::create_ap_mld_config_tlv(unsigned char *buff,
    const em_ap_mld_info_t *ap_mld_info_list, unsigned int num_info)
{
    em_ap_mld_config_t *ap_mld_conf;
    em_ap_mld_t *ap_mld;
    em_affiliated_ap_mld_t *affiliated_ap_mld;
    unsigned int i, j;
    unsigned char num_ap_mld = 0;
    unsigned short ap_mld_len = 0;
    unsigned short affiliated_ap_len = 0;
    unsigned short tlv_len = 0;

    if ((buff == NULL) || ((ap_mld_info_list == NULL) && (num_info > 0))) {
        return -1;
    }

    ap_mld_conf = reinterpret_cast<em_ap_mld_config_t *> (buff);
    memset(ap_mld_conf, 0, sizeof(em_ap_mld_config_t));

    tlv_len = static_cast<short unsigned int> (sizeof(em_ap_mld_config_t));

    ap_mld = ap_mld_conf->ap_mld;

    for (i = 0; i < num_info; i++) {
        const em_ap_mld_info_t& ap_mld_info = ap_mld_info_list[i];
        memset(ap_mld, 0, sizeof(em_ap_mld_t));
        ap_mld->ap_mld_mac_addr_valid = ap_mld_info.mac_addr_valid;

        ap_mld->ssid_len = static_cast<unsigned char>(sizeof(ssid_t));
        strncpy(ap_mld->ssid, ap_mld_info.ssid, sizeof(ap_mld->ssid) - 1);
        ap_mld->ssid[sizeof(ap_mld->ssid) - 1] = '\0';

        memcpy(ap_mld->ap_mld_mac_addr, ap_mld_info.mac_addr, sizeof(mac_address_t));
        ap_mld->str = ap_mld_info.str;
        ap_mld->nstr = ap_mld_info.nstr;
        ap_mld->emlsr = ap_mld_info.emlsr;
        ap_mld->emlmr = ap_mld_info.emlmr;

        ap_mld->num_affiliated_ap = ap_mld_info.num_affiliated_ap;
        affiliated_ap_mld = ap_mld->affiliated_ap_mld;
        affiliated_ap_len = 0;

        for (j = 0; j < ap_mld->num_affiliated_ap; j++) {
            const em_affiliated_ap_info_t& affiliated_ap_info = ap_mld_info.affiliated_ap[j];
            memset(affiliated_ap_mld, 0, sizeof(em_affiliated_ap_mld_t));
            affiliated_ap_mld->affiliated_mac_addr_valid = affiliated_ap_info.mac_addr_valid;
            affiliated_ap_mld->link_id_valid = affiliated_ap_info.link_id_valid;
            memcpy(affiliated_ap_mld->ruid, affiliated_ap_info.ruid.mac, sizeof(mac_address_t));
            memcpy(affiliated_ap_mld->affiliated_mac_addr, affiliated_ap_info.mac_addr, sizeof(mac_address_t));
            memcpy(&affiliated_ap_mld->link_id, &affiliated_ap_info.link_id, sizeof(unsigned char));

            affiliated_ap_mld = reinterpret_cast<em_affiliated_ap_mld_t *> (reinterpret_cast<unsigned char *> (affiliated_ap_mld) + sizeof(em_affiliated_ap_mld_t));
            affiliated_ap_len += static_cast<short unsigned int> (sizeof(em_affiliated_ap_mld_t));
        }

        ap_mld = reinterpret_cast<em_ap_mld_t *>(reinterpret_cast<unsigned char *> (ap_mld) + sizeof(em_ap_mld_t) + affiliated_ap_len);
        ap_mld_len += static_cast<short unsigned int> (sizeof(em_ap_mld_t) + affiliated_ap_len);

        num_ap_mld++;
    }

    ap_mld_conf->num_ap_mld = num_ap_mld;
    tlv_len += ap_mld_len;

    return tlv_len;
}

int em_configuration_t::create_ap_mld_config_tlv(unsigned char *buff)
{
    em_ap_mld_info_t ap_mld_info_list[em_haul_type_max];
    em_ap_mld_info_t *ap_mld_info;
    dm_easy_mesh_t *dm;
    unsigned int haul_type, num_info = 0;

    dm = get_data_model();
    if ((buff == NULL) || (dm == NULL)) {
        return -1;
    }

    // AP MLDs are keyed by AL MAC + haul type. Enumerate them in canonical haul order
    // because hash map iteration order is not stable.
    for (haul_type = 0; haul_type < em_haul_type_max; haul_type++) {
        ap_mld_info = dm->get_ap_mld_frm_haul_type(static_cast<em_haul_type_t>(haul_type));
        if (ap_mld_info == NULL) {
            continue;
        }
        memcpy(&ap_mld_info_list[num_info], ap_mld_info, sizeof(em_ap_mld_info_t));
        num_info++;
    }

    return create_ap_mld_config_tlv(buff, ap_mld_info_list, num_info);
}

int em_configuration_t::create_bsta_mld_config_tlv(unsigned char *buff, const em_bsta_mld_info_t *config)
{
    em_bsta_mld_t *bsta_mld;
    em_affiliated_bsta_mld_t *affiliated_bsta_mld;
    dm_easy_mesh_t  *dm;
    unsigned int i;
    unsigned short affiliated_bsta_len = 0;
    unsigned short tlv_len = 0;

    dm = get_data_model();

    if (config == nullptr && !dm->is_bsta_mld_present()) {
        em_printf("No Backhaul STA config present");
        return tlv_len;
    }

    bsta_mld =  reinterpret_cast<em_bsta_mld_t *> (buff);
    const em_bsta_mld_info_t& bsta_mld_info =
        config != nullptr ? *config : dm->get_bsta_mld_info();
    if (bsta_mld_info.num_affiliated_bsta > EM_MAX_BSTA_AFFILIATES) {
        em_printfout("Invalid BSTA MLD affiliate count: %u", bsta_mld_info.num_affiliated_bsta);
        return 0;
    }
    memset(bsta_mld, 0, sizeof(em_bsta_mld_t));

    bsta_mld->bsta_mld_mac_addr_valid = bsta_mld_info.mac_addr_valid;
    bsta_mld->ap_mld_mac_addr_valid = bsta_mld_info.ap_mld_mac_addr_valid;
    memcpy(bsta_mld->bsta_mld_mac_addr, bsta_mld_info.mac_addr, sizeof(mac_address_t));
    memcpy(bsta_mld->ap_mld_mac_addr, bsta_mld_info.ap_mld_mac_addr, sizeof(mac_address_t));
    bsta_mld->str = bsta_mld_info.str;
    bsta_mld->nstr = bsta_mld_info.nstr;
    bsta_mld->emlsr = bsta_mld_info.emlsr;
    bsta_mld->emlmr = bsta_mld_info.emlmr;

    bsta_mld->num_affiliated_bsta = bsta_mld_info.num_affiliated_bsta;
    affiliated_bsta_mld = bsta_mld->affiliated_bsta_mld;

    for (i = 0; i < bsta_mld->num_affiliated_bsta; i++) {
        const em_affiliated_bsta_info_t& affiliated_bsta_info = bsta_mld_info.affiliated_bsta[i];
        memset(affiliated_bsta_mld, 0, sizeof(em_affiliated_bsta_mld_t));
        affiliated_bsta_mld->affiliated_bsta_mac_addr_valid = affiliated_bsta_info.mac_addr_valid;
        memcpy(affiliated_bsta_mld->ruid, affiliated_bsta_info.ruid.mac, sizeof(mac_address_t));
        memcpy(affiliated_bsta_mld->affiliated_bsta_mac_addr, affiliated_bsta_info.mac_addr, sizeof(mac_address_t));

        affiliated_bsta_mld = reinterpret_cast<em_affiliated_bsta_mld_t *>(reinterpret_cast<unsigned char *> (affiliated_bsta_mld) + sizeof(em_affiliated_bsta_mld_t));
        affiliated_bsta_len += static_cast<short unsigned int> (sizeof(em_affiliated_bsta_mld_t));
    }

    tlv_len += static_cast<short unsigned int> (sizeof(em_bsta_mld_t) + affiliated_bsta_len);

    return tlv_len;
}

int em_configuration_t::create_assoc_sta_mld_config_report_tlv(unsigned char *buff)
{
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    em_assoc_sta_mld_t *assoc_sta_mld;
    em_affiliated_sta_mld_t *affiliated_sta_mld;
    dm_easy_mesh_t *dm;
    unsigned int j;
    unsigned short assoc_sta_mld_len;
    unsigned short affiliated_sta_len;
    unsigned short tlv_len = 0;

    dm = get_data_model();

    em_assoc_sta_mld_info_t assoc_sta_mld_snapshot[EM_MAX_ASSOC_STA_MLD];
    const unsigned int num_assoc_sta_mld = dm->copy_assoc_sta_mld_info(assoc_sta_mld_snapshot);
    for (unsigned int i = 0; i < num_assoc_sta_mld; i++) {
        const em_assoc_sta_mld_info_t &assoc_sta_mld_info = assoc_sta_mld_snapshot[i];
        assoc_sta_mld_len = 0;
        affiliated_sta_len = 0;

        tlv = reinterpret_cast<em_tlv_t *>(tmp);
        tlv->type = em_tlv_type_assoc_sta_mld_conf_rep;

        assoc_sta_mld = reinterpret_cast<em_assoc_sta_mld_t *>(tlv->value);
        memset(assoc_sta_mld, 0, sizeof(em_assoc_sta_mld_t));

        memcpy(assoc_sta_mld->sta_mld_mac_addr, assoc_sta_mld_info.mac_addr, sizeof(mac_address_t));
        memcpy(assoc_sta_mld->ap_mld_mac_addr, assoc_sta_mld_info.ap_mld_mac_addr, sizeof(mac_address_t));
        assoc_sta_mld->str = assoc_sta_mld_info.str;
        assoc_sta_mld->nstr = assoc_sta_mld_info.nstr;
        assoc_sta_mld->emlsr = assoc_sta_mld_info.emlsr;
        assoc_sta_mld->emlmr = assoc_sta_mld_info.emlmr;

        assoc_sta_mld->num_affiliated_sta = assoc_sta_mld_info.num_affiliated_sta;
        affiliated_sta_mld = assoc_sta_mld->affiliated_sta_mld;

        for (j = 0; j < assoc_sta_mld->num_affiliated_sta; j++) {
            const em_affiliated_sta_info_t &affiliated_sta_info = assoc_sta_mld_info.affiliated_sta[j];
            memset(affiliated_sta_mld, 0, sizeof(em_affiliated_sta_mld_t));
            memcpy(affiliated_sta_mld->bssid, affiliated_sta_info.bssid, sizeof(mac_address_t));
            memcpy(affiliated_sta_mld->affiliated_sta_mac_addr, affiliated_sta_info.link_addr, sizeof(mac_address_t));

            affiliated_sta_mld = reinterpret_cast<em_affiliated_sta_mld_t *>(reinterpret_cast<unsigned char *>(affiliated_sta_mld) + sizeof(em_affiliated_sta_mld_t));
            affiliated_sta_len += static_cast<short unsigned int>(sizeof(em_affiliated_sta_mld_t));
        }

        assoc_sta_mld_len += static_cast<short unsigned int>(sizeof(em_assoc_sta_mld_t) + affiliated_sta_len);

        tlv->len = htons(assoc_sta_mld_len);

        tmp += sizeof(em_tlv_t) + assoc_sta_mld_len;
        tlv_len += sizeof(em_tlv_t) + assoc_sta_mld_len;
    }

    return tlv_len;
}

short em_configuration_t::create_vendor_eth_interface_tlv(unsigned char *buff, size_t max_len)
{
    const size_t fixed_len = EM_VENDOR_OUI_SIZE + sizeof(uint16_t) + 1;
    em_vendor_specific_t *vendor = reinterpret_cast<em_vendor_specific_t *> (buff);
    std::vector<em_eth_port_t> ports;
    size_t total = fixed_len;

    for (const auto &cfg : em_eth_get_ports()) {
        em_eth_port_t p;
        memset(&p, 0, sizeof(p));
        if (!em_eth_get_info(cfg.first, p)) {
            em_printfout("Failed to get interface info for %s", cfg.first.c_str());
            continue;
        }
        p.port_id = cfg.second;
        /* port id + MAC + name length + name + two flag octets */
        size_t sz = 1 + sizeof(mac_address_t) + 1 + strlen(p.name) + 2;
        if ((ports.size() >= EM_MAX_ETH_PORTS) || ((total + sz) > max_len)) {
            break;
        }
        total += sz;
        ports.push_back(p);
    }
    if (ports.empty()) {
        return 0;
    }

    memcpy(vendor->vendor_oui, airties_vendor_oui, EM_VENDOR_OUI_SIZE);
    uint16_t tlv_id = htons(static_cast<uint16_t> (em_tlv_type_eth_interface));
    memcpy(vendor->data, &tlv_id, sizeof(tlv_id));

    unsigned char *ptr = vendor->data + sizeof(tlv_id);
    *ptr++ = static_cast<unsigned char> (ports.size());
    for (const auto &p : ports) {
        size_t name_len = strlen(p.name);
        *ptr++ = p.port_id;
        memcpy(ptr, p.mac, sizeof(mac_address_t));
        ptr += sizeof(mac_address_t);
        *ptr++ = static_cast<unsigned char> (name_len);
        memcpy(ptr, p.name, name_len);
        ptr += name_len;
        /* bit 7: admin state, bit 6: link state, bit 5: duplex (1 = full) */
        *ptr++ = static_cast<unsigned char> ((p.admin_up << 7) | (p.link_up << 6) | (p.full_duplex << 5));
        /* bits 7:4: supported link type, bits 3:0: current link type */
        *ptr++ = static_cast<unsigned char> ((p.max_link_type << 4) | (p.cur_link_type & 0x0f));
    }

    return static_cast<short> (total);
}

int em_configuration_t::handle_eth_interface_vendor_tlv(unsigned char *value, unsigned int len)
{
    em_device_info_t *di;
    em_eth_port_t ports[EM_MAX_ETH_PORTS];
    unsigned int num = 0;

    if (len < 1) {
        em_printfout("Invalid Ethernet Interface TLV");
        return -1;
    }
    unsigned int k = value[0];
    unsigned char *ptr = value + 1;
    unsigned int remaining = len - 1;

    memset(ports, 0, sizeof(ports));
    for (unsigned int i = 0; i < k; i++) {
        /* port id + MAC + name length */
        if (remaining < (1 + sizeof(mac_address_t) + 1)) {
            em_printfout("Truncated Ethernet Interface TLV");
            return -1;
        }
        unsigned int name_len = ptr[1 + sizeof(mac_address_t)];
        size_t entry_len = 1 + sizeof(mac_address_t) + 1 + name_len + 2;
        if ((name_len >= EM_ETH_IFNAME_LEN) || (remaining < entry_len)) {
            em_printfout("Invalid Ethernet Interface TLV entry, name_len=%u", name_len);
            return -1;
        }
        if (num >= EM_MAX_ETH_PORTS) {
            em_printfout("Too many Ethernet ports, dropping port %u", ptr[0]);
        } else {
            em_eth_port_t *p = &ports[num++];
            unsigned char *f = ptr + 1 + sizeof(mac_address_t) + 1 + name_len;
            p->port_id = ptr[0];
            memcpy(p->mac, ptr + 1, sizeof(mac_address_t));
            memcpy(p->name, ptr + 1 + sizeof(mac_address_t) + 1, name_len);
            p->admin_up = (f[0] >> 7) & 1;
            p->link_up = (f[0] >> 6) & 1;
            p->full_duplex = (f[0] >> 5) & 1;
            p->max_link_type = f[1] >> 4;
            p->cur_link_type = f[1] & 0x0f;
        }
        ptr += entry_len;
        remaining -= static_cast<unsigned int> (entry_len);
    }

    dm_easy_mesh_t *dm = get_data_model();
    di = (dm == NULL) ? NULL : dm->get_device_info();
    if (di == NULL) {
        return -1;
    }

    {
        std::lock_guard<std::mutex> lock(em_eth_data_mutex());
        di->num_eth_ports = static_cast<uint8_t> (num);
        memcpy(di->eth_ports, ports, sizeof(ports));
    }

    return 0;
}

short em_configuration_t::create_vendor_eth_neigh_tlv(unsigned char *buff, size_t max_len, bool is_1905, const std::vector<em_eth_port_neigh_t> &neighbors)
{
    const size_t fixed_len = EM_VENDOR_OUI_SIZE + sizeof(uint16_t) + 1;
    em_vendor_specific_t *vendor = reinterpret_cast<em_vendor_specific_t *> (buff);
    std::vector<em_eth_port_neigh_t> ports;
    size_t total = fixed_len;

    for (const auto &n : neighbors) {
        unsigned int num = is_1905 ? n.num_1905 : n.num_non1905;
        /* port id + neighbor count + neighbors */
        size_t sz = 2 + num * sizeof(mac_address_t);
        if (num == 0) {
            continue;
        }
        if ((ports.size() >= EM_MAX_ETH_PORTS) || ((total + sz) > max_len)) {
            em_printfout("Ethernet %s neighbors of port %u do not fit in the Topology Response, dropping", is_1905 ? "1905" : "non-1905", n.port_id);
            break;
        }
        total += sz;
        ports.push_back(n);
    }
    if (ports.empty()) {
        return 0;
    }

    memcpy(vendor->vendor_oui, airties_vendor_oui, EM_VENDOR_OUI_SIZE);
    uint16_t tlv_id = htons(static_cast<uint16_t> (is_1905 ? em_tlv_type_eth_1905_neigh : em_tlv_type_eth_non1905_neigh));
    memcpy(vendor->data, &tlv_id, sizeof(tlv_id));

    unsigned char *ptr = vendor->data + sizeof(tlv_id);
    *ptr++ = static_cast<unsigned char> (ports.size());
    for (const auto &p : ports) {
        unsigned int num = is_1905 ? p.num_1905 : p.num_non1905;
        const mac_address_t *macs = is_1905 ? p.neigh_1905 : p.neigh_non1905;
        *ptr++ = p.port_id;
        *ptr++ = static_cast<unsigned char> (num);
        memcpy(ptr, macs, num * sizeof(mac_address_t));
        ptr += num * sizeof(mac_address_t);
    }

    return static_cast<short> (total);
}

int em_configuration_t::handle_eth_neigh_vendor_tlv(unsigned char *value, unsigned int len, bool is_1905)
{
    em_device_info_t *di;
    dm_easy_mesh_t *dm = get_data_model();

    di = (dm == NULL) ? NULL : dm->get_device_info();
    if (di == NULL) {
        return -1;
    }

    /* The TLV lists every port with neighbors: rebuild this neighbor type aside so a malformed TLV keeps the old state */
    em_eth_port_neigh_t cur[EM_MAX_ETH_PORTS];
    unsigned int num_cur = 0;
    memset(cur, 0, sizeof(cur));

    /* Keep the other neighbor type */
    {
        std::lock_guard<std::mutex> lock(em_eth_data_mutex());
        unsigned int num_old = (di->num_eth_neigh < EM_MAX_ETH_PORTS) ? di->num_eth_neigh : EM_MAX_ETH_PORTS;
        for (unsigned int i = 0; i < num_old; i++) {
            em_eth_port_neigh_t *dst = &cur[num_cur];
            dst->port_id = di->eth_neigh[i].port_id;
            if (is_1905) {
                dst->num_non1905 = di->eth_neigh[i].num_non1905;
                memcpy(dst->neigh_non1905, di->eth_neigh[i].neigh_non1905, sizeof(dst->neigh_non1905));
            } else {
                dst->num_1905 = di->eth_neigh[i].num_1905;
                memcpy(dst->neigh_1905, di->eth_neigh[i].neigh_1905, sizeof(dst->neigh_1905));
            }
            if ((dst->num_1905 + dst->num_non1905) > 0) {
                num_cur++;
            }
        }
    }

    if (value == NULL) {
        std::lock_guard<std::mutex> lock(em_eth_data_mutex());
        memcpy(di->eth_neigh, cur, sizeof(cur));
        di->num_eth_neigh = static_cast<uint8_t> (num_cur);
        return 0;
    }
    if (len < 1) {
        em_printfout("Invalid Ethernet neighbor TLV");
        return -1;
    }

    unsigned int k = value[0];
    unsigned char *ptr = value + 1;
    unsigned int remaining = len - 1;
    for (unsigned int i = 0; i < k; i++) {
        if (remaining < 2) {
            em_printfout("Truncated Ethernet neighbor TLV");
            return -1;
        }
        uint8_t port_id = ptr[0];
        unsigned int l = ptr[1];
        if (remaining < (2 + l * sizeof(mac_address_t))) {
            em_printfout("Truncated Ethernet neighbor TLV, port %u", port_id);
            return -1;
        }

        em_eth_port_neigh_t *dst = NULL;
        for (unsigned int j = 0; j < num_cur; j++) {
            if (cur[j].port_id == port_id) {
                dst = &cur[j];
                break;
            }
        }
        if ((dst == NULL) && (num_cur < EM_MAX_ETH_PORTS)) {
            dst = &cur[num_cur++];
            dst->port_id = port_id;
        }
        if (dst != NULL) {
            unsigned int max = is_1905 ? EM_MAX_ETH_1905_NEIGH : EM_MAX_ETH_NON1905_NEIGH;
            uint8_t *num = is_1905 ? &dst->num_1905 : &dst->num_non1905;
            mac_address_t *macs = is_1905 ? dst->neigh_1905 : dst->neigh_non1905;
            *num = static_cast<uint8_t> ((l > max) ? max : l);
            memcpy(macs, ptr + 2, *num * sizeof(mac_address_t));
        }
        ptr += 2 + l * sizeof(mac_address_t);
        remaining -= static_cast<unsigned int> (2 + l * sizeof(mac_address_t));
    }

    {
        std::lock_guard<std::mutex> lock(em_eth_data_mutex());
        memcpy(di->eth_neigh, cur, sizeof(cur));
        di->num_eth_neigh = static_cast<uint8_t> (num_cur);
    }
    return 0;
}

int em_configuration_t::create_vendor_operational_bss_tlv(unsigned char *buff)
{
	em_tlv_t *tlv;
	unsigned char *tmp = buff;
	em_ap_vendor_op_bss_radio_t *radio;
	em_ap_vendor_operational_bss_t *bss;
	em_ap_vendor_op_bss_t *ap;
	dm_easy_mesh_t	*dm;
	unsigned int radio_index, bss_index, all_bss_len = 0;
	unsigned short tlv_len = 0;

	dm = get_data_model();

	tlv = reinterpret_cast<em_tlv_t *> (tmp);
	tlv->type = em_tlv_type_vendor_operational_bss;
	printf("first tlv_len in em_configuration_t::create_custom_operational_bss_tlv = %d\n",tlv_len);
	ap = reinterpret_cast<em_ap_vendor_op_bss_t *> (tlv->value);
	ap->radios_num = dm->get_num_radios();
    /* Include em_ap_vendor_op_bss_t header (radios_num) in TLV payload length. */
    tlv_len = static_cast<unsigned short>(sizeof(em_ap_vendor_op_bss_t));
	radio = ap->radios;
    for (radio_index = 0; radio_index < dm->get_num_radios(); radio_index++) {
        memcpy(radio->ruid, dm->get_radio_by_ref(radio_index).get_radio_interface_mac(), sizeof(mac_address_t));
        radio->bss_num = 0;
        bss = radio->bss;
        for (bss_index = 0; bss_index < dm->get_num_bss(); bss_index++) {
            if (memcmp(dm->m_bss[bss_index].m_bss_info.ruid.mac, radio->ruid, sizeof(mac_address_t)) != 0) {
                continue;
            }
            radio->bss_num++;
            memcpy(bss->bssid, dm->m_bss[bss_index].m_bss_info.bssid.mac, sizeof(mac_address_t));
            bss->haultype = static_cast<short unsigned int>(dm->m_bss[bss_index].m_bss_info.id.haul_type);
            bss->vap_mode = static_cast<short unsigned int>(dm->m_bss[bss_index].m_bss_info.vap_mode);
            bss = reinterpret_cast<em_ap_vendor_operational_bss_t *>(reinterpret_cast<unsigned char *>(bss) + sizeof(em_ap_vendor_operational_bss_t));
            all_bss_len += sizeof(em_ap_vendor_operational_bss_t);
        }
        radio = reinterpret_cast<em_ap_vendor_op_bss_radio_t *>(reinterpret_cast<unsigned char *>(radio) + sizeof(em_ap_vendor_op_bss_radio_t) + all_bss_len);
        tlv_len += static_cast<short unsigned int>(sizeof(em_ap_vendor_op_bss_radio_t) + all_bss_len);
        all_bss_len = 0;
    }
    tlv->len = htons(tlv_len);
	print_ap_vendor_operational_bss_tlv(tlv->value, tlv->len);
	return tlv_len;
}

void em_configuration_t::print_ap_vendor_operational_bss_tlv(unsigned char *value, unsigned int len)
{
	mac_addr_str_t	rd_mac_str, bss_mac_str;
	em_ap_vendor_op_bss_radio_t		   *radio;
	em_ap_vendor_operational_bss_t *bss;
	em_ap_vendor_op_bss_t *ap;
	unsigned int i, j, all_bss_len = 0;

	ap = reinterpret_cast<em_ap_vendor_op_bss_t *> (value);
	radio = ap->radios;
	em_printfout("Number of radios: %d", ap->radios_num);
	for (i = 0; i < ap->radios_num; i++) {
		dm_easy_mesh_t::macbytes_to_string(radio->ruid, rd_mac_str);
		em_printfout("Radio: %s", rd_mac_str);
		bss = radio->bss;
		em_printfout("Number of bss: %d", radio->bss_num);
		for (j = 0; j < radio->bss_num; j++) {
			dm_easy_mesh_t::macbytes_to_string(bss->bssid, bss_mac_str);
			em_printfout("BSSID=%s haul type=%d vap_mode:%d", bss_mac_str, bss->haultype, bss->vap_mode);
			bss = reinterpret_cast<em_ap_vendor_operational_bss_t *> (reinterpret_cast<unsigned char *> (bss) + sizeof(em_ap_vendor_operational_bss_t));
			all_bss_len += sizeof(em_ap_vendor_operational_bss_t);
		}
		radio = reinterpret_cast<em_ap_vendor_op_bss_radio_t *> (reinterpret_cast<unsigned char *> (radio) + sizeof(em_ap_vendor_op_bss_radio_t) + all_bss_len);
		all_bss_len = 0;
	}
}

void em_configuration_t::handle_ap_vendor_operational_bss(unsigned char *value, unsigned int len)
{
	mac_addr_str_t	rd_mac_str, bss_mac_str;
	em_ap_vendor_op_bss_radio_t		   *radio;
	em_ap_vendor_operational_bss_t *bss;
	em_ap_vendor_op_bss_t *ap;
	unsigned int i, j, all_bss_len = 0;
	dm_bss_t *dm_bss;
	dm_easy_mesh_t  *dm;
	dm = get_data_model();
	ap = reinterpret_cast<em_ap_vendor_op_bss_t *> (value);
	radio = ap->radios;
	em_printfout("Number of radios: %d", ap->radios_num);
	for (i = 0; i < ap->radios_num; i++) {
		dm_easy_mesh_t::macbytes_to_string(radio->ruid, rd_mac_str);
		em_printfout("Radio: %s", rd_mac_str);
		bss = radio->bss;
		em_printfout("Number of bss: %d", radio->bss_num);
		for (j = 0; j < radio->bss_num; j++) {
			dm_easy_mesh_t::macbytes_to_string(bss->bssid, bss_mac_str);
			em_printfout("BSSID=%s haul type=%d vap_mode:%d", bss_mac_str, bss->haultype, bss->vap_mode);
			dm_bss = dm->get_bss(radio->ruid, bss->bssid);
			if (dm_bss == NULL) {
				dm_bss = &dm->m_bss[dm->m_num_bss];
				dm_bss->init();
				dm->set_num_bss(dm->get_num_bss() + 1);
			}
			// fill up id first
			strncpy(dm_bss->m_bss_info.id.net_id, dm->m_device.m_device_info.id.net_id, sizeof(em_long_string_t));
			memcpy(dm_bss->m_bss_info.id.dev_mac, dm->m_device.m_device_info.intf.mac, sizeof(mac_address_t));
			memcpy(dm_bss->m_bss_info.id.ruid, radio->ruid, sizeof(mac_address_t));
			memcpy(dm_bss->m_bss_info.id.bssid, bss->bssid, sizeof(mac_address_t));
			memcpy(dm_bss->m_bss_info.ruid.mac, radio->ruid, sizeof(mac_address_t));
			memcpy(dm_bss->m_bss_info.bssid.mac, bss->bssid, sizeof(mac_address_t));
			dm_bss->m_bss_info.id.haul_type = static_cast<em_haul_type_t> (bss->haultype);
			dm_bss->m_bss_info.vap_mode = static_cast<em_vap_mode_t> (bss->vap_mode);

			bss = reinterpret_cast<em_ap_vendor_operational_bss_t *>(reinterpret_cast<unsigned char *> (bss) + sizeof(em_ap_vendor_operational_bss_t));
			all_bss_len += sizeof(em_ap_vendor_operational_bss_t);
		}

		radio = reinterpret_cast<em_ap_vendor_op_bss_radio_t *>(reinterpret_cast<unsigned char *> (radio) + sizeof(em_ap_vendor_op_bss_radio_t) + all_bss_len);
		all_bss_len = 0;
	}
}

int em_configuration_t::create_tid_to_link_map_policy_tlv(unsigned char *buff)
{
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    em_tid_to_link_map_policy_t *tid_to_link_map_policy;
    em_tid_to_link_mapping_t *tid_to_link_mapping;
    dm_easy_mesh_t  *dm;
    unsigned int i;
    unsigned short tid_to_link_map_len = 0;
    unsigned short tlv_len = 0;

    dm = get_data_model();

    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_tid_to_link_map_policy;

    tid_to_link_map_policy = reinterpret_cast<em_tid_to_link_map_policy_t *> (tlv->value);
    tlv_len = sizeof(em_tid_to_link_map_policy_t);

    em_tid_to_link_info_t& tid_to_link_info = dm->m_tid_to_link.m_tid_to_link_info;
    tid_to_link_map_policy->is_bsta_config = tid_to_link_info.is_bsta_config;
    memcpy(tid_to_link_map_policy->mld_mac_addr, tid_to_link_info.mld_mac_addr, sizeof(mac_address_t));
    tid_to_link_map_policy->tid_to_link_map_negotiation = tid_to_link_info.tid_to_link_map_neg;

    tid_to_link_map_policy->num_mapping = tid_to_link_info.num_mapping;
    tid_to_link_mapping = tid_to_link_map_policy->tid_to_link_mapping;

    for (i = 0; i < tid_to_link_map_policy->num_mapping; i++) {
        em_tid_to_link_map_info_t& tid_to_link_map_info = tid_to_link_info.tid_to_link_mapping[i];
        tid_to_link_mapping->add_remove = tid_to_link_map_info.add_remove;
        memcpy(tid_to_link_mapping->sta_mld_mac_addr, tid_to_link_map_info.sta_mld_mac_addr, sizeof(mac_address_t));
        tid_to_link_mapping->direction = tid_to_link_map_info.direction;
        tid_to_link_mapping->default_link_mapping = tid_to_link_map_info.default_link_map;
        tid_to_link_mapping->map_switch_time_present = tid_to_link_map_info.map_switch_time_present;
        tid_to_link_mapping->link_map_size = tid_to_link_map_info.link_map_size;
        tid_to_link_mapping->link_map_presence_ind = tid_to_link_map_info.link_map_presence_ind;
        memcpy(tid_to_link_mapping->expected_duration, tid_to_link_map_info.expected_dur, 3 * sizeof(unsigned char));
        //TODO: tid_to_link_map

        tid_to_link_mapping = reinterpret_cast<em_tid_to_link_mapping_t *> (reinterpret_cast<unsigned char *> (tid_to_link_mapping) + sizeof(em_tid_to_link_mapping_t));
        tid_to_link_map_len += sizeof(em_tid_to_link_mapping_t);
    }

    tlv_len += tid_to_link_map_len;
    tlv->len = htons(tlv_len);

    return tlv_len;
}

int em_configuration_t::send_topology_response_msg(unsigned char *dst, unsigned short msg_id)
{
    unsigned char buff[MAX_EM_BUFF_SZ + MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_topo_resp;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned short tlv_len;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    em_service_type_t   service_type = get_service_type();
    dm_easy_mesh_t  *dm;
    em_enum_type_t profile;

    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *> (dst);

    dm = get_data_model();
    printf("%s:%d: Number of radios: %d, bss: %d\n", __func__, __LINE__,
                        dm->get_num_radios(), dm->get_num_bss());

    memcpy(tmp, reinterpret_cast<unsigned char *> (hdr->src), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<unsigned int> (sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);
    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(msg_id);
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<unsigned int> (sizeof(em_cmdu_t));

    // Device Info type TLV 1905.1 6.4.5
    tlv_len = static_cast<short unsigned int> (create_device_info_type_tlv(tmp));

    tmp += (sizeof (em_tlv_t) + tlv_len);
    len += static_cast<unsigned int> (sizeof (em_tlv_t) + tlv_len);

    // supported service tlv 17.2.1
    {
        uint8_t is_emplus = 0;
        if (service_type == em_service_type_ctrl) {
            dm_easy_mesh_t *agent_dm = get_mgr()->get_data_model(GLOBAL_NET_ID, hdr->src);
            is_emplus = agent_dm && agent_dm->get_device_info()->is_emplus_agent;
        } else {
            is_emplus = dm->get_device_info()->is_emplus_agent;
        }
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_supported_service;
        if (is_emplus) {
            unsigned char emplus_svc = (service_type == em_service_type_ctrl)
                ? static_cast<unsigned char>(em_service_type_emplus_ctrl)
                : static_cast<unsigned char>(em_service_type_emplus_agent);
            tlv->len = htons(3);
            tlv->value[0] = 2;
            tlv->value[1] = static_cast<unsigned char>(service_type);
            tlv->value[2] = emplus_svc;
            tmp += (sizeof(em_tlv_t) + 3);
            len += static_cast<unsigned int>(sizeof(em_tlv_t) + 3);
        } else {
            tlv->len = htons(sizeof(em_enum_type_t) + 1);
            tlv->value[0] = 1;
            memcpy(&tlv->value[1], &service_type, sizeof(em_enum_type_t));
            tmp += (sizeof(em_tlv_t) + sizeof(em_enum_type_t) + 1);
            len += static_cast<unsigned int>(sizeof(em_tlv_t) + sizeof(em_enum_type_t) + 1);
        }
    }

    // AP operational BSS
    tlv_len = static_cast<short unsigned int> (create_operational_bss_tlv_topology(tmp));

    tmp += (sizeof(em_tlv_t) + tlv_len);
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);

    // One multiAP profile tlv 17.2.47
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_profile;
    tlv->len = htons(sizeof(em_enum_type_t));
    profile = em_profile_type_3;
    memcpy(tlv->value, &profile, sizeof(em_enum_type_t));

    tmp += (sizeof(em_tlv_t) + sizeof(em_enum_type_t));
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + sizeof(em_enum_type_t));

    // One BSS Configuration Report 17.2.75
    tlv_len = static_cast<short unsigned int> (create_bss_config_rprt_tlv(tmp));

    tmp += tlv_len;
    len += static_cast<unsigned int> (tlv_len);

    // Zero or One Backhaul STA Radio capabilities, 17.2.65 Backhaul STA Radio Capabilities TLV
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv_len = static_cast<short unsigned int> (create_bsta_radio_cap_tlv(tlv->value));
    if (tlv_len != 0) {
        tlv->type = em_tlv_type_bh_sta_radio_cap;
        tlv->len = htons(tlv_len);
        tmp += sizeof(em_tlv_t) + tlv_len;
        len += static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);
    } else {
        // No Backhaul STA Radio capabilities
        em_printfout("No Backhaul STA Radio capabilities", __func__, __LINE__);
    }

    // One AP MLD Configuration TLV
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_ap_mld_config;
    tlv_len = static_cast<short unsigned int> (create_ap_mld_config_tlv(tlv->value));
    tlv->len = htons(tlv_len);

    tmp += sizeof(em_tlv_t) + tlv_len;
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);

    // Zero or one Backhaul STA MLD Configuration TLV
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv_len = static_cast<short unsigned int> (create_bsta_mld_config_tlv(tlv->value));
    if (tlv_len != 0) {
        tlv->type = em_tlv_type_bsta_mld_config;
        tlv->len = htons(tlv_len);
        tmp += sizeof(em_tlv_t) + tlv_len;
        len += static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);
    } else {
        em_printfout("No Backhaul STA MLD configurations present");
    }

    // Zero or more Associated STA MLD Configuration Report TLV
    tlv_len = static_cast<short unsigned int> (create_assoc_sta_mld_config_report_tlv(tmp));

    tmp += tlv_len;
    len += static_cast<unsigned int> (tlv_len);

    // One TID-to-Link Mapping Policy TLV
    tlv_len = static_cast<short unsigned int> (create_tid_to_link_map_policy_tlv(tmp));

    tmp += (sizeof(em_tlv_t) + tlv_len);
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);

	// AP vendor operational BSS
	tlv_len = static_cast<short unsigned int> (create_vendor_operational_bss_tlv(tmp));
	tmp += (sizeof(em_tlv_t) + tlv_len);
	len += static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);

    // Airties Ethernet Interface vendor TLV; keep room for the TLV header and the EOM TLV
    const size_t frame_limit = std::min(sizeof(buff), static_cast<size_t> (EM_MAX_MSG_SZ));
    if ((len + 2 * sizeof(em_tlv_t)) < frame_limit) {
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_vendor_specific;
        short eth_sz = create_vendor_eth_interface_tlv(tlv->value, frame_limit - len - 2 * sizeof(em_tlv_t));
        if (eth_sz > 0) {
            tlv->len = htons(static_cast<unsigned short> (eth_sz));
            tmp += (sizeof(em_tlv_t) + static_cast<size_t> (eth_sz));
            len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<size_t> (eth_sz));
        }
    }

    // Airties Ethernet non-1905 / 1905 Neighbor Device List vendor TLVs, both from the same snapshot
    std::vector<em_eth_port_neigh_t> eth_neighbors = em_eth_get_neighbors();
    for (int is_1905 = 0; is_1905 < 2; is_1905++) {
        if ((len + 2 * sizeof(em_tlv_t)) >= frame_limit) {
            break;
        }
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_vendor_specific;
        short neigh_sz = create_vendor_eth_neigh_tlv(tlv->value, frame_limit - len - 2 * sizeof(em_tlv_t), is_1905 != 0, eth_neighbors);
        if (neigh_sz > 0) {
            tlv->len = htons(static_cast<unsigned short> (neigh_sz));
            tmp += (sizeof(em_tlv_t) + static_cast<size_t> (neigh_sz));
            len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<size_t> (neigh_sz));
        }
    }

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<unsigned int> (sizeof (em_tlv_t));

    // Validate the frame
    if (em_msg_t(em_msg_type_topo_resp, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("Topology Response msg failed validation in tnx end");

        return -1;
    }

    em_printfout("frame length: %d", len);
    if (send_frame(buff, len)  < 0) {
        em_printfout("Topology Response send failed, error:%d", errno);
        return -1;
    }
    // Never move an already configured agent node backwards; a refresh query leaves no follow-up messages to restore it
    if ((get_service_type() != em_service_type_agent) || (get_state() < em_state_agent_topo_synchronized)) {
        em_printfout("setting state to em_state_agent_topo_synchronized");
        set_state(em_state_agent_topo_synchronized);
    }
    return static_cast<int> (len);
}

int em_configuration_t::send_ap_mld_config_req_msg()
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_ap_mld_config_req;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned short tlv_len;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
	dm_easy_mesh_t *dm;

	dm = get_data_model();

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<unsigned int> (sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<unsigned int> (sizeof(em_cmdu_t));

    // One AP MLD Configuration TLV
    tlv_len = static_cast<short unsigned int> (create_ap_mld_config_tlv(tmp));

    tmp += (sizeof(em_tlv_t) + tlv_len);
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);

    // AP EHT Operations 17.2.103
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_eht_operations;
    tlv_len = create_eht_operations_tlv(tlv->value);
    tlv->len = htons(tlv_len);

    tmp += (sizeof(em_tlv_t) + tlv_len);
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<unsigned int> (sizeof (em_tlv_t));
    if (em_msg_t(em_msg_type_ap_mld_config_req, em_profile_type_3, buff, len).validate(errors) == 0) {
        printf("AP MLD config msg failed validation in tnx end\n");
        return -1;
    }

    if (send_frame(buff, len)  < 0) {
        printf("%s:%d: AP MLD config request send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }

    printf("%s:%d: AP MLD config request Send Successful\n", __func__, __LINE__);

    set_state(em_state_ctrl_ap_mld_configured);

	return static_cast<int> (len);
}

int em_configuration_t::send_1905_ack_message(mac_addr_t sta_mac, unsigned short msg_id)
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_1905_ack;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    unsigned short sz = 0;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm = get_data_model();

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<unsigned int> (sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(msg_id);
    cmdu->last_frag_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<unsigned int> (sizeof(em_cmdu_t));

    //17.2.36 Error Code TLV format
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_error_code;
    sz = create_error_code_tlv(tlv->value, 0, sta_mac);
    tlv->len = htons(sz);

    tmp += (sizeof(em_tlv_t) + sz);
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + sz);

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<unsigned int> (sizeof (em_tlv_t));

    if (em_msg_t(em_msg_type_1905_ack, em_profile_type_3, buff, len).validate(errors) == 0) {
        printf("%s:%d: 1905 ACK validation failed\n", __func__, __LINE__);
        return 0;
    }

    if (send_frame(buff, len)  < 0) {
        printf("%s:%d: 1905 ACK send failed, error:%d\n", __func__, __LINE__, errno);
        return 0;
    }
    printf("%s:%d: 1905 ACK send success\n", __func__, __LINE__);

    return static_cast<int> (len);
}

// Returns the AP MLD list a reply should report for a request whose model update is still queued
// to the manager thread: the request's entry for a haul type, else the model's entry.
unsigned int em_configuration_t::build_ap_mld_snapshot(const em_ap_mld_info_t *req_list,
    unsigned int num_req, em_ap_mld_info_t *out)
{
    dm_easy_mesh_t *dm = get_data_model();
    unsigned int num_out = 0;

    for (unsigned int haul = 0; haul < em_haul_type_max; haul++) {
        const em_ap_mld_info_t *src = NULL;
        for (unsigned int k = 0; (req_list != NULL) && (k < num_req); k++) {
            if (req_list[k].haul_type == static_cast<em_haul_type_t>(haul)) {
                src = &req_list[k];
                break;
            }
        }
        if (src == NULL) {
            src = dm->get_ap_mld_frm_haul_type(static_cast<em_haul_type_t>(haul));
        }
        if (src != NULL) {
            out[num_out++] = *src;
        }
    }

    return num_out;
}

int em_configuration_t::send_ap_mld_config_resp_msg(unsigned char *dst, unsigned short msg_id,
    const em_ap_mld_info_t *ap_mld_info_list, unsigned int num_ap_mld)
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_ap_mld_config_resp;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned short tlv_len;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
	dm_easy_mesh_t *dm;

	dm = get_data_model();

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<unsigned int> (sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(msg_id);
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<unsigned int> (sizeof(em_cmdu_t));

    // One AP MLD Configuration TLV
    em_ap_mld_info_t resp_ap_mld[em_haul_type_max];
    unsigned int num_resp_ap_mld = build_ap_mld_snapshot(ap_mld_info_list, num_ap_mld, resp_ap_mld);
    tlv_len = static_cast<short unsigned int> (create_ap_mld_config_tlv(tmp, resp_ap_mld, num_resp_ap_mld));

    tmp += (sizeof(em_tlv_t) + tlv_len);
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);

    // AP EHT Operations 17.2.103
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_eht_operations;
    tlv_len = create_eht_operations_tlv(tlv->value);
    tlv->len = htons(tlv_len);

    tmp += (sizeof(em_tlv_t) + tlv_len);
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<unsigned int> (sizeof (em_tlv_t));
    if (em_msg_t(em_msg_type_ap_mld_config_resp, em_profile_type_3, buff, len).validate(errors) == 0) {
        printf("AP MLD config response failed validation in tnx end\n");
        return -1;
    }

    if (send_frame(buff, len)  < 0) {
        printf("%s:%d: AP MLD config response send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }

    printf("%s:%d: AP MLD config response Send Successful\n", __func__, __LINE__);

	return static_cast<int> (len);
}

int em_configuration_t::send_bsta_mld_config_req_msg(unsigned char *buff)
{
    return 0;
}

int em_configuration_t::send_bsta_mld_config_resp_msg(unsigned char *buff)
{
    return 0;
}

void em_configuration_t::print_bss_configuration_report_tlv(unsigned char *value, unsigned int len)
{
	mac_addr_str_t	rd_mac_str, bss_mac_str;
	em_bss_config_rprt_t *rprt;
	em_radio_rprt_t *rd_rprt;
	em_bss_rprt_t *bss_rprt;
	unsigned int i, j;
	unsigned int all_bss_len = 0;

	rprt = reinterpret_cast<em_bss_config_rprt_t *> (value);
	rd_rprt = rprt->radio_rprt;

	printf("%s:%d: Number of radios: %d\n", __func__, __LINE__, rprt->num_radios);
	for (i = 0; i < rprt->num_radios; i++) {
		dm_easy_mesh_t::macbytes_to_string(rd_rprt->ruid, rd_mac_str);
		printf("%s:%d: Radio: %s Number of BSS: %d\n", __func__, __LINE__, rd_mac_str, rd_rprt->num_bss);
		bss_rprt = rd_rprt->bss_rprt;
		for (j = 0; j < rd_rprt->num_bss; j++) {
			dm_easy_mesh_t::macbytes_to_string(bss_rprt->bssid, bss_mac_str);
			printf("%s:%d: BSSID: %s SSID: %s\n", __func__, __LINE__, bss_mac_str, bss_rprt->ssid);
			
			all_bss_len = all_bss_len + static_cast<unsigned int> (sizeof(em_bss_rprt_t) + strlen(bss_rprt->ssid) + 1);
			bss_rprt = reinterpret_cast<em_bss_rprt_t *> (reinterpret_cast<unsigned char *> (bss_rprt) + sizeof(em_bss_rprt_t) + strlen(bss_rprt->ssid) + 1);
		}
		rd_rprt = reinterpret_cast<em_radio_rprt_t *> (reinterpret_cast<unsigned char *> (rd_rprt) + sizeof(em_radio_rprt_t) + all_bss_len);
		all_bss_len = 0;
		
	}		
}

void em_configuration_t::print_ap_operational_bss_tlv(unsigned char *value, unsigned int len)
{
	mac_addr_str_t	rd_mac_str, bss_mac_str;
	em_ap_op_bss_t	*ap;
	em_ap_op_bss_radio_t	*radio;
	em_ap_operational_bss_t	*bss;
	unsigned int i, j, all_bss_len = 0;
	
	ap = reinterpret_cast<em_ap_op_bss_t *> (value);
	radio = ap->radios;
	printf("%s:%d Number of radios: %d\n", __func__, __LINE__, ap->radios_num);
	for (i = 0; i < ap->radios_num; i++) {
		dm_easy_mesh_t::macbytes_to_string(radio->ruid, rd_mac_str);
		printf("%s:%d: Radio: %s\n", __func__, __LINE__, rd_mac_str);
		bss = radio->bss;
		all_bss_len = 0;
		printf("%s:%d Number of bss: %d\n", __func__, __LINE__, radio->bss_num);
		for (j = 0; j < radio->bss_num; j++) {
			dm_easy_mesh_t::macbytes_to_string(bss->bssid, bss_mac_str);
			printf("%s:%d: BSS:%s SSID:%s, SSID Length: %d\n", __func__, __LINE__, bss_mac_str, bss->ssid, bss->ssid_len);

			all_bss_len += static_cast<unsigned int> (sizeof(em_ap_operational_bss_t) + bss->ssid_len);
			//printf("%s:%d: All BSS Len: %d\n", __func__, __LINE__, all_bss_len);
			bss = reinterpret_cast<em_ap_operational_bss_t *> (reinterpret_cast<unsigned char *> (bss) + sizeof(em_ap_operational_bss_t) + bss->ssid_len);
		}		

		radio = reinterpret_cast<em_ap_op_bss_radio_t *> (reinterpret_cast<unsigned char *> (radio) + sizeof(em_ap_op_bss_radio_t) + all_bss_len);
	}
}

int em_configuration_t::handle_bss_configuration_report(unsigned char *buff, unsigned int len)
{
	return 0;
}

int em_configuration_t::handle_bsta_mld_config_req(unsigned char *buff, unsigned int len)
{
    // TODO: 
    // - send 1905 Ack message
    // - apply ml requested (real/dummy data are needed for actual ml structure)
    send_bsta_mld_config_resp_msg(buff);
	return 0;
}

int em_configuration_t::handle_bsta_mld_config_tlv(unsigned char *buff, unsigned int len)
{
    em_bsta_mld_t *bsta_mld;
    em_affiliated_bsta_mld_t *affiliated_bsta_mld;
    em_affiliated_bsta_info_t *affiliated_bsta_info;
    em_bus_event_type_bsta_mld_update_params_t update = {};
    em_bsta_mld_info_t &bsta_info = update.info;
    dm_easy_mesh_t *dm;
    size_t expected_tlv_len;
    unsigned int i;

    if (buff == NULL || len < sizeof(em_bsta_mld_t)) {
        em_printfout("Invalid Backhaul STA MLD TLV length=%u minimum=%zu", len,
            sizeof(em_bsta_mld_t));
        return -1;
    }

    bsta_mld = reinterpret_cast<em_bsta_mld_t *> (buff);
    if (bsta_mld->num_affiliated_bsta > EM_MAX_BSTA_AFFILIATES) {
        em_printfout("Backhaul STA MLD TLV affiliate count %u exceeds maximum %u",
            bsta_mld->num_affiliated_bsta, EM_MAX_BSTA_AFFILIATES);
        return -1;
    }
    expected_tlv_len = sizeof(em_bsta_mld_t) +
        static_cast<size_t> (bsta_mld->num_affiliated_bsta) *
        sizeof(em_affiliated_bsta_mld_t);
    if (expected_tlv_len > len) {
        em_printfout("Truncated Backhaul STA MLD TLV length=%u required=%zu affiliates=%u",
            len, expected_tlv_len, bsta_mld->num_affiliated_bsta);
        return -1;
    }

    bsta_info.mac_addr_valid = bsta_mld->bsta_mld_mac_addr_valid;
    bsta_info.ap_mld_mac_addr_valid = bsta_mld->ap_mld_mac_addr_valid;
    memcpy(bsta_info.mac_addr, bsta_mld->bsta_mld_mac_addr, sizeof(mac_address_t));
    memcpy(bsta_info.ap_mld_mac_addr, bsta_mld->ap_mld_mac_addr,
        sizeof(mac_address_t));
    bsta_info.str = bsta_mld->str;
    bsta_info.nstr = bsta_mld->nstr;
    bsta_info.emlsr = bsta_mld->emlsr;
    bsta_info.emlmr = bsta_mld->emlmr;
    bsta_info.num_affiliated_bsta = bsta_mld->num_affiliated_bsta;

    affiliated_bsta_mld = bsta_mld->affiliated_bsta_mld;
    for (i = 0; i < bsta_info.num_affiliated_bsta; i++) {
        affiliated_bsta_info = &bsta_info.affiliated_bsta[i];
        affiliated_bsta_info->mac_addr_valid = affiliated_bsta_mld->affiliated_bsta_mac_addr_valid;
        memcpy(affiliated_bsta_info->ruid.mac, affiliated_bsta_mld->ruid, sizeof(mac_address_t));
        memcpy(affiliated_bsta_info->mac_addr, affiliated_bsta_mld->affiliated_bsta_mac_addr,
            sizeof(mac_address_t));
        affiliated_bsta_mld = reinterpret_cast<em_affiliated_bsta_mld_t *> (
            reinterpret_cast<unsigned char *> (affiliated_bsta_mld) +
            sizeof(em_affiliated_bsta_mld_t));
    }

    dm = get_data_model();
    if (dm == NULL) {
        em_printfout("No data model available for Backhaul STA MLD TLV");
        return -1;
    }

    em_printfout("Decoded Backhaul STA MLD TLV length=%u affiliates=%u", len,
        bsta_info.num_affiliated_bsta);
    memcpy(update.dev, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    get_mgr()->io_process(em_bus_event_type_bsta_mld_update,
        reinterpret_cast<unsigned char *>(&update), static_cast<unsigned int>(sizeof(update)));

    return 0;

}

int em_configuration_t::handle_bsta_radio_cap(unsigned char *buff, unsigned int len)
{
    dm_easy_mesh_t *dm = get_data_model();
    em_bh_sta_radio_cap_t *bsta_radio_cap = reinterpret_cast<em_bh_sta_radio_cap_t*>(buff);
    bool is_colocated = dm->get_colocated();

    em_printfout("Backhaul STA Radio Capabilities received, sta mac: %s for radio: %s, mac present: %d",
        util::mac_to_string(bsta_radio_cap->bsta_addr).c_str(),
        util::mac_to_string(bsta_radio_cap->ruid).c_str(), bsta_radio_cap->bsta_mac_present);

    //find device based on this radio
    em_device_info_t *dev = dm->get_device_info();
    if (dev == NULL) {
        em_printfout("Could not find device in data model");
        return -1;
    }

    //memcpy(dm->m_device.m_device_info.backhaul_sta, bsta_radio_cap->bsta_addr, sizeof(mac_address_t));
    //also update the bss with the sta mac
    for (unsigned int i = 0; i < dm->get_num_bss(); i++) {
        if ( (memcmp(dm->m_bss[i].m_bss_info.ruid.mac, bsta_radio_cap->ruid, sizeof(mac_address_t)) == 0) &&
                (dm->m_bss[i].m_bss_info.vap_mode == em_vap_mode_sta) ) {
            memcpy(dm->m_bss[i].m_bss_info.sta_mac, bsta_radio_cap->bsta_addr, sizeof(mac_address_t));
            em_printfout("Topo Response: BSS updated with backhaul sta mac: %s for radio: %s",
                util::mac_to_string(bsta_radio_cap->bsta_addr).c_str(),
                util::mac_to_string(bsta_radio_cap->ruid).c_str());
            break;
        }
    }

    em_printfout("is_colocated val: %d for device id: %s, ctrl al_interface mac: %s, ctrl interface mac: %s",
        is_colocated, util::mac_to_string(dev->id.dev_mac).c_str(),
        util::mac_to_string(dm->get_ctrl_al_interface_mac()).c_str(),
        util::mac_to_string(dm->get_controller_interface_mac()).c_str());

    mac_addr_str_t rad_mac_str;
    dm_easy_mesh_t::macbytes_to_string(bsta_radio_cap->ruid, rad_mac_str);

    get_mgr()->io_process(em_bus_event_type_bsta_cap_req, reinterpret_cast<unsigned char *> (&rad_mac_str), sizeof(mac_addr_str_t));
    em_printfout("IO process for bcap query submitted with radio mac: %s", rad_mac_str);

    em_printfout("Update BSTA Cap for Device id: %s",
        util::mac_to_string(dev->id.dev_mac).c_str());

    if (is_colocated != true) {
        memcpy(dm->m_device.m_device_info.backhaul_sta, bsta_radio_cap->bsta_addr, sizeof(mac_address_t));
        dm->set_db_cfg_param(db_cfg_type_device_list_update, "");
    }
    return 0;
}

int em_configuration_t::handle_ap_operational_bss(unsigned char *buff, unsigned int len)
{
	dm_easy_mesh_t	*dm;
	em_ap_op_bss_t	*ap;
	em_ap_op_bss_radio_t	*radio;
	em_ap_operational_bss_t	*bss;
	dm_bss_t *dm_bss;
	bool updated_at_least_one_bss = false;;
	unsigned int i, j;
	unsigned int all_bss_len = 0;
	char time_date[EM_DATE_TIME_BUFF_SZ];

	dm = get_data_model();
            
    // first verify that dm has all the radios
    ap = reinterpret_cast<em_ap_op_bss_t *> (buff);
    radio = const_cast<em_ap_op_bss_radio_t *> (ap->radios);

	util::get_date_time_rfc3399(time_date, sizeof(time_date));

    for (i = 0; i < ap->radios_num; i++) {
        bss = radio->bss;
        all_bss_len = 0;
        for (j = 0; j < radio->bss_num; j++) {
            dm_bss = dm->get_bss(radio->ruid, bss->bssid);
		
			if (dm_bss == NULL) {
				dm_bss = &dm->m_bss[dm->m_num_bss];
				dm_bss->init();

				// fill up id first
				strncpy(dm_bss->m_bss_info.id.net_id, dm->m_device.m_device_info.id.net_id, sizeof(dm_bss->m_bss_info.id.net_id) - 1);
                                dm_bss->m_bss_info.id.net_id[sizeof(dm_bss->m_bss_info.id.net_id) - 1] = '\0';
				memcpy(dm_bss->m_bss_info.id.dev_mac, dm->m_device.m_device_info.intf.mac, sizeof(mac_address_t));
				memcpy(dm_bss->m_bss_info.id.ruid, radio->ruid, sizeof(mac_address_t));
				memcpy(dm_bss->m_bss_info.id.bssid, bss->bssid, sizeof(mac_address_t));
	
                memcpy(dm_bss->m_bss_info.bssid.mac, bss->bssid, sizeof(mac_address_t));
                memcpy(dm_bss->m_bss_info.ruid.mac, radio->ruid, sizeof(mac_address_t));
                dm->set_num_bss(dm->get_num_bss() + 1);
			}
            ssid_t ssid_buf;
            size_t ssid_len = bss->ssid_len;
            if (ssid_len >= sizeof(ssid_buf)) {
                ssid_len = sizeof(ssid_buf) - 1;
            }
            memcpy(ssid_buf, bss->ssid, ssid_len);
            ssid_buf[ssid_len] = '\0';
            if (em_get_ext_hooks()->accept_bss_ssid(dm->is_ssid_match(ssid_buf))) {
                strncpy(dm_bss->m_bss_info.ssid, ssid_buf, sizeof(dm_bss->m_bss_info.ssid) - 1);
                dm_bss->m_bss_info.ssid[sizeof(dm_bss->m_bss_info.ssid) - 1] = '\0';
            } else {
                // SSID mismatch, stop processing further.
                em_printfout("%s:%d:SSID mismatch. Stop proceeding. SSID=%s", __func__, __LINE__, bss->ssid);
                return -2;
            }
            dm_bss->m_bss_info.enabled = true;
            strncpy(dm_bss->m_bss_info.timestamp, time_date, sizeof(em_long_string_t));

			updated_at_least_one_bss = true;
			
			all_bss_len += static_cast<unsigned int> (sizeof(em_ap_operational_bss_t) + bss->ssid_len);
			bss = reinterpret_cast<em_ap_operational_bss_t *> (reinterpret_cast<unsigned char *> (bss) + sizeof(em_ap_operational_bss_t) + bss->ssid_len);
        }

        radio = reinterpret_cast<em_ap_op_bss_radio_t *> (reinterpret_cast<unsigned char *> (radio) + sizeof(em_ap_op_bss_radio_t) + all_bss_len);

    }

	if (updated_at_least_one_bss == true) {
		dm->set_db_cfg_param(db_cfg_type_bss_list_update, "");
	}

	return 0;

}

int em_configuration_t::handle_topology_notification(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv;
    unsigned int tmp_len;
    mac_address_t dev_mac;
    bool found_dev_mac = false;
    em_client_assoc_event_t *assoc_evt_tlv;
    em_bus_event_type_client_assoc_params_t    raw;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    bool client_event_found = false;
    dm_easy_mesh_t *dm = get_data_model();

	em_printfout("Topology Notification received, length: %u", len);

	if (em_msg_t(em_msg_type_topo_notif, get_peer_profile(reinterpret_cast<em_raw_hdr_t *>(buff)->src), buff, len).validate(errors) == 0) {
        em_printfout("Topology notification msg validation failed");
            
        //return -1;
    }       
        
    tlv =  reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tmp_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
        
    while ((tlv->type != em_tlv_type_eom) && (tmp_len > 0)) {
        if ((tlv->type == em_tlv_type_al_mac_address) && (htons(tlv->len) >= sizeof(mac_address_t))) {
			memcpy(dev_mac, tlv->value, sizeof(mac_address_t));
			found_dev_mac = true;
			break;
        }
            
		tmp_len -= static_cast<unsigned int> (sizeof(em_tlv_t) + htons(tlv->len));
		tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + htons(tlv->len));
    }

	if (found_dev_mac == false) {
		em_printfout("Could not find device al mac address");
		return -1;
	}

    while ((tlv->type != em_tlv_type_eom) && (tmp_len > 0)) {
        if (tlv->type == em_tlv_type_client_assoc_event) {
            client_event_found = true;
            assoc_evt_tlv = reinterpret_cast<em_client_assoc_event_t *> (tlv->value);
            memcpy(raw.dev, dev_mac, sizeof(mac_address_t));
            memcpy(reinterpret_cast<unsigned char *> (&raw.assoc), reinterpret_cast<unsigned char *> (assoc_evt_tlv), sizeof(em_client_assoc_event_t));
            if (assoc_evt_tlv->assoc_event == false) {
                em_printfout("topo notification disassoc: dispatch dev=%s sta=%s bssid=%s assoc=%d",
                        util::mac_to_string(dev_mac).c_str(),
                        util::mac_to_string(assoc_evt_tlv->cli_mac_address).c_str(),
                        util::mac_to_string(assoc_evt_tlv->bssid).c_str(), assoc_evt_tlv->assoc_event);
            }
            get_mgr()->io_process(em_bus_event_type_sta_assoc, reinterpret_cast<unsigned char *> (&raw), sizeof(em_bus_event_type_client_assoc_params_t));
            break;
        }
            
		tmp_len -= static_cast<unsigned int> (sizeof(em_tlv_t) + htons(tlv->len));
		tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + htons(tlv->len));
    }

    // A notification without a Client Association Event signals a local topology change, query the agent
    if ((client_event_found == false) && (dm != NULL) ) {
        em_printfout("Topology change notification from agent al mac:%s, sending Topology Query",
                util::mac_to_string(dev_mac).c_str());
        unsigned short query_id = 0;
        // Only a successful send replaces the pending query, a failed one must not invalidate its response
        if (send_topology_query_msg(&query_id) >= 0) {
            m_pending_topo_query = query_id;
        }
    }

	return 0;
}

dm_easy_mesh_t *em_configuration_t::get_peer_dm(const mac_address_t al_mac)
{
    em_mgr_t *mgr = get_mgr();
    dm_easy_mesh_t *dm = (mgr != nullptr) ? mgr->get_data_model(GLOBAL_NET_ID, al_mac) : nullptr;
    // The controller's own model must not hold a peer's profile; the peer model is created later by dm commit.
    return (dm != nullptr || get_service_type() == em_service_type_ctrl) ? dm : get_data_model();
}

em_profile_type_t em_configuration_t::get_peer_profile(const mac_address_t al_mac)
{
    dm_easy_mesh_t *dm = get_peer_dm(al_mac);
    em_profile_type_t profile = (dm != nullptr) ? dm->get_device()->get_peer_profile() : em_profile_type_reserved;
    return (profile == em_profile_type_reserved) ? em_profile_type_1 : profile;
}

void em_configuration_t::set_peer_profile(const mac_address_t al_mac, em_profile_type_t profile)
{
    if (dm_easy_mesh_t *dm = get_peer_dm(al_mac)) {
        dm->get_device()->set_peer_profile(profile);
    }
}

static unsigned long link_now_sec()
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<unsigned long>(ts.tv_sec);
}

int em_configuration_t::handle_link_metric_response(unsigned char *buff, unsigned int len)
{
    const unsigned int hdr_len = static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    const unsigned int tlv_hdr_len = 2 * static_cast<unsigned int>(sizeof(mac_address_t));
    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(buff);
    em_device_info_t *di = &get_data_model()->m_device.m_device_info;
    em_link_pair_t pairs[EM_MAX_LINK_PAIRS];
    unsigned int num_pairs = 0;
    unsigned int tmp_len;
    em_tlv_t *tlv;

    if (len <= hdr_len) {
        em_printfout("Link metric response too short, len:%u", len);
        return -1;
    }

    tlv = reinterpret_cast<em_tlv_t *>(buff + hdr_len);
    tmp_len = len - hdr_len;

    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        unsigned int tlv_len = ntohs(tlv->len);

        if (tlv_len + sizeof(em_tlv_t) > tmp_len) {
            em_printfout("Link metric response has a truncated TLV, type:%d len:%u", tlv->type, tlv_len);
            return -1;
        }

        if (tlv->type == em_tlv_type_transmitter_link_metric) {
            if ((tlv_len < tlv_hdr_len) || (((tlv_len - tlv_hdr_len) % sizeof(em_tx_link_metric_entry_t)) != 0)) {
                em_printfout("Invalid transmitter link metric TLV length:%u, skipping", tlv_len);
            } else {
                unsigned char *neigh_al = tlv->value + sizeof(mac_address_t);
                unsigned char *entry = tlv->value + tlv_hdr_len;
                unsigned int num_entries = (tlv_len - tlv_hdr_len) / static_cast<unsigned int>(sizeof(em_tx_link_metric_entry_t));

                for (unsigned int i = 0; (i < num_entries) && (num_pairs < EM_MAX_LINK_PAIRS); i++) {
                    em_tx_link_metric_entry_t e;
                    memcpy(&e, entry + i * sizeof(em_tx_link_metric_entry_t), sizeof(e));

                    memcpy(pairs[num_pairs].neigh_al_mac, neigh_al, sizeof(mac_address_t));
                    memcpy(pairs[num_pairs].local_if_mac, e.local_interface_addr, sizeof(mac_address_t));
                    memcpy(pairs[num_pairs].neigh_if_mac, e.neigh_interface_addr, sizeof(mac_address_t));
                    pairs[num_pairs].intf_type = ntohs(e.intf_type);

                    em_printfout("Link of %s: neigh_al:%s local_if:%s neigh_if:%s intf_type:0x%04x",
                        util::mac_to_string(hdr->src).c_str(), util::mac_to_string(pairs[num_pairs].neigh_al_mac).c_str(),
                        util::mac_to_string(pairs[num_pairs].local_if_mac).c_str(),
                        util::mac_to_string(pairs[num_pairs].neigh_if_mac).c_str(), pairs[num_pairs].intf_type);
                    num_pairs++;
                }
            }
        }

        tmp_len -= static_cast<unsigned int>(sizeof(em_tlv_t)) + tlv_len;
        tlv = reinterpret_cast<em_tlv_t *>(reinterpret_cast<unsigned char *>(tlv) + sizeof(em_tlv_t) + tlv_len);
    }

    {
        // A rebuild started by another agent reads these pairs
        std::lock_guard<std::mutex> lock(em_link_data_mutex());
        memcpy(di->link_pairs, pairs, num_pairs * sizeof(em_link_pair_t));
        di->num_link_pairs = static_cast<unsigned char>(num_pairs);
        di->link_pairs_time = link_now_sec();
    }

    build_link_topology(get_mgr());

    return 0;
}

void em_configuration_t::build_link_topology(em_mgr_t *mgr)
{
    // alias: the colocated agent's data model, same 1905 device as the controller
    struct node_t {
        dm_easy_mesh_t *dm;
        dm_easy_mesh_t *alias;
        int depth;
    };
    struct edge_t {
        int a;
        int b;
        mac_address_t a_al;
        mac_address_t b_al;
        mac_address_t a_if;
        mac_address_t b_if;
        unsigned short intf_type;
        int reporter;
        bool assoc;
    };
    std::vector<node_t> nodes;
    std::vector<edge_t> edges;
    std::vector<int> queue;
    dm_easy_mesh_t *colocated_dm = NULL;
    int root = -1;

    if (mgr == NULL) {
        return;
    }

    // Link metric responses of different agents are handled on different threads, and the
    // controller thread deletes data models: the rebuild keeps pointers to all of them
    std::lock_guard<std::mutex> lock(em_link_data_mutex());

    auto find_node = [&nodes](const unsigned char *al_mac) -> int {
        for (size_t i = 0; i < nodes.size(); i++) {
            if ((memcmp(nodes[i].dm->get_agent_al_interface_mac(), al_mac, sizeof(mac_address_t)) == 0) ||
                ((nodes[i].alias != NULL) && (memcmp(nodes[i].alias->get_agent_al_interface_mac(), al_mac, sizeof(mac_address_t)) == 0))) {
                return static_cast<int>(i);
            }
        }
        return -1;
    };
    // Edges and the queue keep node indexes as int
    auto node_at = [&nodes](int idx) -> node_t & {
        return nodes[static_cast<size_t>(idx)];
    };

    for (dm_easy_mesh_t *dm = mgr->get_first_dm(); dm != NULL; dm = mgr->get_next_dm(dm)) {
        if (dm->get_colocated()) {
            colocated_dm = dm;
            continue;
        }
        if (find_node(dm->get_agent_al_interface_mac()) >= 0) {
            continue;
        }
        if (dm->is_controller()) {
            root = static_cast<int>(nodes.size());
        }
        nodes.push_back({dm, NULL, -1});
    }

    if (root < 0) {
        em_printfout("Controller data model not found, skipping link topology");
        return;
    }
    node_at(root).alias = colocated_dm;

    // m_sta_assoc_map has the STA as soon as it associates, m_sta_map once the association
    // command has run
    auto sta_on_bss = [](dm_easy_mesh_t *dm, em_bss_info_t *bi, const unsigned char *sta_mac) -> bool {
        std::string key = util::mac_to_string(sta_mac) + "@" + util::mac_to_string(bi->bssid.mac) +
            "@" + util::mac_to_string(bi->ruid.mac);
        dm_sta_t *sta = static_cast<dm_sta_t *>(hash_map_get(dm->m_sta_map, key.c_str()));

        if ((sta == NULL) || (sta->m_sta_info.associated == false)) {
            sta = static_cast<dm_sta_t *>(hash_map_get(dm->m_sta_assoc_map, key.c_str()));
        }
        return (sta != NULL) && (sta->m_sta_info.associated == true);
    };

    // The node and the BSS a STA is associated to
    auto bss_of_sta = [&nodes, &sta_on_bss](const unsigned char *sta_mac, int *node) -> em_bss_info_t * {
        for (size_t n = 0; n < nodes.size(); n++) {
            dm_easy_mesh_t *dms[2] = {nodes[n].dm, nodes[n].alias};

            for (dm_easy_mesh_t *dm : dms) {
                for (unsigned int b = 0; (dm != NULL) && (b < dm->get_num_bss()); b++) {
                    em_bss_info_t *bi = dm->get_bss_info(b);

                    if ((bi->vap_mode == em_vap_mode_ap) && (sta_on_bss(dm, bi, sta_mac) == true)) {
                        *node = static_cast<int>(n);
                        return bi;
                    }
                }
            }
        }
        return NULL;
    };

    // The interfaces a node may be associated with: the backhaul STAs of its radios and what the
    // link pairs name as its end of a link
    auto sta_candidates = [&nodes, &find_node, &node_at](int j) -> std::vector<const unsigned char *> {
        std::vector<const unsigned char *> macs;
        dm_easy_mesh_t *node_dm = node_at(j).dm;

        for (unsigned int r = 0; r < node_dm->get_num_radios(); r++) {
            em_radio_info_t *ri = node_dm->get_radio_info(r);

            macs.push_back(ri->backhaul_sta);
            macs.push_back(ri->known_backhaul_sta);
        }
        for (size_t n = 0; n < nodes.size(); n++) {
            dm_easy_mesh_t *reporters[2] = {nodes[n].dm, nodes[n].alias};

            for (dm_easy_mesh_t *reporter : reporters) {
                em_device_info_t *di = (reporter != NULL) ? &reporter->m_device.m_device_info : NULL;

                for (unsigned int k = 0; (di != NULL) && (k < di->num_link_pairs); k++) {
                    if (static_cast<int>(n) == j) {
                        macs.push_back(di->link_pairs[k].local_if_mac);
                    } else if (find_node(di->link_pairs[k].neigh_al_mac) == j) {
                        macs.push_back(di->link_pairs[k].neigh_if_mac);
                    }
                }
            }
        }
        return macs;
    };

    // A Wi-Fi link has a BSS on one end and a STA associated to it on the other. A device also
    // reports a neighbor it only hears through a device that forwards the topology discovery,
    // on the interface the frame came in. Such a pair is not a link: reported on a BSS, an
    // interface of the neighbor is associated to another BSS and none to this one; reported on
    // a STA, the STA is associated to a BSS of another device.
    auto wifi_pair_is_relayed = [&nodes, &bss_of_sta, &sta_candidates](size_t i, int j, em_link_pair_t *p) -> bool {
        static const mac_address_t zero_mac = {0};
        dm_easy_mesh_t *own[2] = {nodes[i].dm, nodes[i].alias};
        int n = -1;

        if (p->intf_type <= 0x0001) {
            return false;
        }
        for (dm_easy_mesh_t *dm : own) {
            for (unsigned int b = 0; (dm != NULL) && (b < dm->get_num_bss()); b++) {
                em_bss_info_t *bi = dm->get_bss_info(b);
                bool elsewhere = false;

                if ((bi->vap_mode != em_vap_mode_ap) ||
                    (memcmp(bi->bssid.mac, p->local_if_mac, sizeof(mac_address_t)) != 0)) {
                    continue;
                }
                for (const unsigned char *mac : sta_candidates(j)) {
                    if (memcmp(mac, zero_mac, sizeof(mac_address_t)) == 0) {
                        continue;
                    }
                    em_bss_info_t *assoc_bss = bss_of_sta(mac, &n);
                    if (assoc_bss == bi) {
                        return false;
                    }
                    elsewhere |= (assoc_bss != NULL);
                }
                return elsewhere;
            }
        }
        return (bss_of_sta(p->local_if_mac, &n) != NULL) && (n != j);
    };

    unsigned long now = link_now_sec();
    for (size_t i = 0; i < nodes.size(); i++) {
        dm_easy_mesh_t *reporters[2] = {nodes[i].dm, nodes[i].alias};

        for (dm_easy_mesh_t *reporter : reporters) {
            if (reporter == NULL) {
                continue;
            }
            em_device_info_t *di = &reporter->m_device.m_device_info;

            // Drop link pairs of agents that stopped answering
            if ((di->num_link_pairs > 0) && (now - di->link_pairs_time > EM_LINK_PAIRS_MAX_AGE)) {
                em_printfout("Link pairs of %s are stale, dropping them",
                    util::mac_to_string(reporter->get_agent_al_interface_mac()).c_str());
                di->num_link_pairs = 0;
            }

            for (unsigned int k = 0; k < di->num_link_pairs; k++) {
                em_link_pair_t *p = &di->link_pairs[k];
                int j = find_node(p->neigh_al_mac);
                if ((j < 0) || (j == static_cast<int>(i))) {
                    continue;
                }
                if (wifi_pair_is_relayed(i, j, p) == true) {
                    em_printfout("Link of %s to %s on %s is not a direct link, skipping it",
                        util::mac_to_string(reporter->get_agent_al_interface_mac()).c_str(),
                        util::mac_to_string(p->neigh_al_mac).c_str(), util::mac_to_string(p->local_if_mac).c_str());
                    continue;
                }

                edge_t fwd = {static_cast<int>(i), j, {0}, {0}, {0}, {0}, p->intf_type, static_cast<int>(i), false};
                memcpy(fwd.a_al, reporter->get_agent_al_interface_mac(), sizeof(mac_address_t));
                memcpy(fwd.b_al, p->neigh_al_mac, sizeof(mac_address_t));
                memcpy(fwd.a_if, p->local_if_mac, sizeof(mac_address_t));
                memcpy(fwd.b_if, p->neigh_if_mac, sizeof(mac_address_t));
                edges.push_back(fwd);

                edge_t rev = {j, static_cast<int>(i), {0}, {0}, {0}, {0}, p->intf_type, static_cast<int>(i), false};
                memcpy(rev.a_al, p->neigh_al_mac, sizeof(mac_address_t));
                memcpy(rev.b_al, reporter->get_agent_al_interface_mac(), sizeof(mac_address_t));
                memcpy(rev.a_if, p->neigh_if_mac, sizeof(mac_address_t));
                memcpy(rev.b_if, p->local_if_mac, sizeof(mac_address_t));
                edges.push_back(rev);
            }
        }
    }

    // A backhaul STA associated to a BSS of another agent is a link too, and it is known when
    // the association is reported. The 1905 link metrics show a new link up to a minute later
    // and keep the link it replaced as long: an extender that moved from Ethernet to Wi-Fi was
    // published on Ethernet, then without a link, then on Wi-Fi.
    for (size_t c = 0; c < nodes.size(); c++) {
        dm_easy_mesh_t *child = nodes[c].dm;
        em_device_info_t *cdi = &child->m_device.m_device_info;

        if (static_cast<int>(c) == root) {
            continue;
        }
        for (unsigned int r = 0; r < child->get_num_radios(); r++) {
            static const mac_address_t zero_mac = {0};
            em_radio_info_t *cri = child->get_radio_info(r);
            const unsigned char *bsta = cri->backhaul_sta;
            bool reported = true;

            // An agent on Ethernet does not report its backhaul STA. The MAC it reported for
            // this radio before still tells whose backhaul STA an associating STA is.
            if (memcmp(bsta, zero_mac, sizeof(mac_address_t)) == 0) {
                bsta = cri->known_backhaul_sta;
                reported = false;
            }
            if (memcmp(bsta, zero_mac, sizeof(mac_address_t)) == 0) {
                continue;
            }

            // The media type the link metrics gave this agent's Wi-Fi link before, so that the
            // published link does not change when they report it again
            unsigned short intf_type = cdi->link_wifi_intf_type;
            if (intf_type <= 0x0001) {
                intf_type = em_media_type_ieee80211ac_5;
            }

            for (size_t p = 0; p < nodes.size(); p++) {
                dm_easy_mesh_t *parents[2] = {nodes[p].dm, nodes[p].alias};

                if (p == c) {
                    continue;
                }
                for (dm_easy_mesh_t *parent : parents) {
                    if (parent == NULL) {
                        continue;
                    }
                    for (unsigned int b = 0; b < parent->get_num_bss(); b++) {
                        em_bss_info_t *bi = parent->get_bss_info(b);
                        if (sta_on_bss(parent, bi, bsta) == false) {
                            continue;
                        }
                        if (reported == false) {
                            // The backhaul STA is in use again, publish it for the radio as
                            // the agent's own report will
                            memcpy(cri->backhaul_sta, bsta, sizeof(mac_address_t));
                            bsta = cri->backhaul_sta;
                            reported = true;
                            em_printfout("Backhaul STA %s of radio %s is associated to %s before its agent reported it",
                                util::mac_to_string(bsta).c_str(), util::mac_to_string(cri->id.ruid).c_str(),
                                util::mac_to_string(bi->bssid.mac).c_str());
                        }

                        edge_t fwd = {static_cast<int>(p), static_cast<int>(c), {0}, {0}, {0}, {0}, intf_type,
                            static_cast<int>(p), true};
                        memcpy(fwd.a_al, parent->get_agent_al_interface_mac(), sizeof(mac_address_t));
                        memcpy(fwd.b_al, child->get_agent_al_interface_mac(), sizeof(mac_address_t));
                        memcpy(fwd.a_if, bi->bssid.mac, sizeof(mac_address_t));
                        memcpy(fwd.b_if, bsta, sizeof(mac_address_t));
                        edges.push_back(fwd);

                        edge_t rev = {static_cast<int>(c), static_cast<int>(p), {0}, {0}, {0}, {0}, intf_type,
                            static_cast<int>(p), true};
                        memcpy(rev.a_al, child->get_agent_al_interface_mac(), sizeof(mac_address_t));
                        memcpy(rev.b_al, parent->get_agent_al_interface_mac(), sizeof(mac_address_t));
                        memcpy(rev.a_if, bsta, sizeof(mac_address_t));
                        memcpy(rev.b_if, bi->bssid.mac, sizeof(mac_address_t));
                        edges.push_back(rev);
                    }
                }
            }
        }
    }

    node_at(root).depth = 0;
    queue.push_back(root);
    for (size_t head = 0; head < queue.size(); head++) {
        int u = queue[head];
        for (const edge_t &e : edges) {
            if ((e.a == u) && (node_at(e.b).depth < 0)) {
                node_at(e.b).depth = node_at(u).depth + 1;
                queue.push_back(e.b);
            }
        }
    }

    for (node_t &n : nodes) {
        em_device_info_t *di = &n.dm->m_device.m_device_info;
        di->num_link_children = 0;
    }

    // Whether the link metrics, not only an association, connect the agent: remove_lost_devices()
    // goes by them, an association record outlives a powered-off agent by minutes
    std::vector<bool> metric_link(nodes.size(), false);

    for (size_t v = 0; v < nodes.size(); v++) {
        em_device_info_t *di = &nodes[v].dm->m_device.m_device_info;
        const edge_t *best = NULL;
        int best_score = -1;
        bool eth_present = false, assoc_present = false;

        for (const edge_t &e : edges) {
            if ((e.b != static_cast<int>(v)) || (node_at(e.a).depth < 0) || (node_at(e.a).depth != nodes[v].depth - 1)) {
                continue;
            }
            if (e.assoc == true) {
                assoc_present = true;
                continue;
            }
            metric_link[v] = true;
            if (e.intf_type <= 0x0001) {
                eth_present = true;
            } else {
                di->link_wifi_intf_type = e.intf_type;
            }
        }
        di->link_eth_since = (eth_present == false) ? 0 : ((di->link_eth_since != 0) ? di->link_eth_since : now);
        di->link_assoc_since = (assoc_present == false) ? 0 : ((di->link_assoc_since != 0) ? di->link_assoc_since : now);

        // An agent has one backhaul. With an Ethernet link and an association both present, the
        // one that appeared later is the one it moved to; the other is on its way out
        bool prefer_eth = !((eth_present == true) && (assoc_present == true) &&
            (di->link_assoc_since > di->link_eth_since));

        for (const edge_t &e : edges) {
            if ((e.b != static_cast<int>(v)) || (node_at(e.a).depth < 0) || (node_at(e.a).depth != nodes[v].depth - 1)) {
                continue;
            }

            int score = 0;
            if ((di->link_has_parent == true) && (memcmp(di->link_parent_alid, e.a_al, sizeof(mac_address_t)) == 0)) {
                score += 2;
            }
            // Prefer the current medium, then the previous parent
            if ((e.intf_type <= 0x0001) == prefer_eth) {
                score += 4;
            }
            if ((best == NULL) || (score > best_score) ||
                ((score == best_score) && (memcmp(e.a_al, best->a_al, sizeof(mac_address_t)) < 0))) {
                best = &e;
                best_score = score;
            }
        }

        if (best == NULL) {
            di->link_has_parent = false;
            continue;
        }

        em_device_info_t *parent_di = &node_at(best->a).dm->m_device.m_device_info;

        // A reporter only knows its own interface, the neighbor's is a guess: use each end's own report
        mac_address_t parent_if, child_if;
        memcpy(parent_if, best->a_if, sizeof(mac_address_t));
        memcpy(child_if, best->b_if, sizeof(mac_address_t));
        for (const edge_t &e : edges) {
            if ((e.a != best->a) || (e.b != static_cast<int>(v)) ||
                ((e.intf_type <= 0x0001) != (best->intf_type <= 0x0001))) {
                continue;
            }
            if (e.reporter == e.a) {
                memcpy(parent_if, e.a_if, sizeof(mac_address_t));
            } else if (e.reporter == e.b) {
                memcpy(child_if, e.b_if, sizeof(mac_address_t));
            }
        }
        // An association names both ends exactly: the BSS and the backhaul STA
        if (best->intf_type > 0x0001) {
            for (const edge_t &e : edges) {
                if ((e.assoc == true) && (e.a == best->a) && (e.b == static_cast<int>(v))) {
                    memcpy(parent_if, e.a_if, sizeof(mac_address_t));
                    memcpy(child_if, e.b_if, sizeof(mac_address_t));
                    break;
                }
            }
        }

        di->link_has_parent = true;
        memcpy(di->link_parent_alid, best->a_al, sizeof(mac_address_t));
        memcpy(di->link_parent_if, parent_if, sizeof(mac_address_t));
        memcpy(di->link_local_if, child_if, sizeof(mac_address_t));
        di->link_intf_type = best->intf_type;

        if (parent_di->num_link_children < EM_BACKHAUL_DOWNMAC_ADDR) {
            em_link_child_t *child = &parent_di->link_children[parent_di->num_link_children++];
            memcpy(child->alid, best->b_al, sizeof(mac_address_t));
            memcpy(child->if_mac, child_if, sizeof(mac_address_t));
        }

        em_printfout("Link topology: %s -> parent %s parent_if:%s local_if:%s intf_type:0x%04x depth:%d",
            util::mac_to_string(best->b_al).c_str(),
            util::mac_to_string(di->link_parent_alid).c_str(), util::mac_to_string(di->link_parent_if).c_str(),
            util::mac_to_string(di->link_local_if).c_str(), di->link_intf_type, nodes[v].depth);
    }

    // Children of the root are also exposed through the colocated agent
    if (node_at(root).alias != NULL) {
        em_device_info_t *root_di = &node_at(root).dm->m_device.m_device_info;
        em_device_info_t *alias_di = &node_at(root).alias->m_device.m_device_info;

        alias_di->num_link_children = root_di->num_link_children;
        memcpy(alias_di->link_children, root_di->link_children, sizeof(alias_di->link_children));
        alias_di->link_has_parent = false;
    }

    std::vector<dm_easy_mesh_t *> lost;
    for (size_t v = 0; v < nodes.size(); v++) {
        em_device_info_t *di = &nodes[v].dm->m_device.m_device_info;

        if (static_cast<int>(v) == root) {
            continue;
        }
        // An agent that still sends anything (AP metrics, topology notifications) is alive even
        // while its link pairs are missing, e.g. right after it re-onboards and before the 1905
        // stacks have re-learned the link; only an agent silent for longer than the link pairs
        // live is lost
        if ((metric_link[v] == true) ||
            ((di->last_rx_sec != 0) && ((now - di->last_rx_sec) <= EM_LINK_PAIRS_MAX_AGE))) {
            di->link_lost_since = 0;
            continue;
        }

        if (di->link_lost_since == 0) {
            em_printfout("Agent %s has no link to the controller and is silent, removing it in %d seconds",
                util::mac_to_string(nodes[v].dm->get_agent_al_interface_mac()).c_str(), EM_LINK_LOST_GRACE);
            di->link_lost_since = now;
            continue;
        }
        if ((now - di->link_lost_since) < EM_LINK_LOST_GRACE) {
            continue;
        }
        // Removing an agent takes three commands and one event has room for EM_MAX_CMD of
        // them: the agents beyond that are removed on a later pass
        if (lost.size() >= EM_MAX_LOST_PER_REMOVE) {
            continue;
        }
        di->link_lost_since = now;
        lost.push_back(nodes[v].dm);
    }

    if (lost.empty() == false) {
        remove_lost_devices(mgr, lost);
    }
}

void em_configuration_t::remove_lost_devices(em_mgr_t *mgr, const std::vector<dm_easy_mesh_t *> &lost)
{
    char buff[4096];
    size_t off = 0;
    unsigned int num_keep = 0;
    mac_addr_str_t mac_str;
    em_cmd_params_t params;

    memset(&params, 0, sizeof(params));
    off += static_cast<size_t>(snprintf(buff + off, sizeof(buff) - off,
        "{\"wfa-dataelements:RemoveDevice\":{\"Network\":{\"DeviceList\":["));

    // RemoveDevice takes the devices to keep, every other one is deleted
    for (dm_easy_mesh_t *dm = mgr->get_first_dm(); dm != NULL; dm = mgr->get_next_dm(dm)) {
        if (std::find(lost.begin(), lost.end(), dm) != lost.end()) {
            continue;
        }
        if (num_keep >= EM_MAX_KEEP_DEVICES) {
            em_printfout("Too many devices to keep (%u), not removing lost agents", num_keep);
            return;
        }
        dm_easy_mesh_t::macbytes_to_string(dm->m_device.m_device_info.intf.mac, mac_str);
        off += static_cast<size_t>(snprintf(buff + off, sizeof(buff) - off, "%s{\"ID\":\"%s\"}",
            (num_keep == 0) ? "" : ",", mac_str));
        num_keep++;
    }
    snprintf(buff + off, sizeof(buff) - off, "]}}}");

    for (dm_easy_mesh_t *dm : lost) {
        em_printfout("Agent %s has no link to the controller, removing it",
            util::mac_to_string(dm->get_agent_al_interface_mac()).c_str());
    }
    mgr->io_process(em_bus_event_type_remove_device, buff, static_cast<unsigned int>(strlen(buff) + 1), &params);
}

int em_configuration_t::handle_topology_response(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv;
    unsigned int tmp_len;
    int ret = 0;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    bool found_op_bss = false;
    bool found_profile = false;
    bool found_bss_config_rprt = false;
    bool found_ap_mld = false;
    bool found_bsta_mld = false;
    unsigned int assoc_sta_mld_count = 0;
    em_profile_type_t profile = em_profile_type_reserved;
	dm_easy_mesh_t *dm;
    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(buff);
    uint8_t *src_al_mac = hdr->src;
    unsigned int tlv_len = 0;
    
	dm = get_data_model();

    tlv =  reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tmp_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
        
    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        tlv_len = static_cast<unsigned int>(htons(tlv->len));
        if (!validate_tlv_length(tlv_len, tmp_len)) {
            return -1;
        }
        if (tlv->type != em_tlv_type_profile) {
            tmp_len -= static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);
            tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + tlv_len);

            continue;

        } else {
            // Validate length and value before assigning profile to avoid invalid enum data.
            if (em_msg_t::parse_profile_tlv(tlv->value, ntohs(tlv->len), &profile)) {
                found_profile = true;
            } else {
                em_printfout("Error: Invalid Profile TLV in topology response");
            }
            break;
        }
    }

    // For backward compatibility with earlier EasyMesh specifications.
    if (found_profile == true && profile != em_profile_type_reserved) {
        set_peer_profile(src_al_mac, profile);
        em_printfout("Topology response received from %s with profile: %d", util::mac_to_string(src_al_mac).c_str(), profile);
    } else {
        // MultiAP profile TLV is mandatory for profile >= em_profile_type_2.
        // FALL back to profile 1 for backward compatibility with earlier EasyMesh specifications.
        set_peer_profile(src_al_mac, em_profile_type_1);
        em_printfout("Topology response received from %s with no profile TLV, assuming profile: %d", util::mac_to_string(src_al_mac).c_str(), em_profile_type_1);
    }
    if (em_msg_t(em_msg_type_topo_resp, get_peer_profile(src_al_mac), buff, len).validate(errors) == 0) {
        em_printfout("topology response msg validation failed, ignoring message");
        return -1;
    }
        
    tlv =  reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tmp_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

	while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        tlv_len = static_cast<unsigned int>(htons(tlv->len));
        if (!validate_tlv_length(tlv_len, tmp_len)) {
            return -1;
        }
		if (tlv->type != em_tlv_type_vendor_operational_bss) {
			tmp_len -= static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);
			tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + tlv_len);
			continue;
		} else {
			handle_ap_vendor_operational_bss(tlv->value, tlv->len);
			break;
		}
	}
	tlv =  reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
	tmp_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)); 
    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        tlv_len = static_cast<unsigned int>(htons(tlv->len));
        if (!validate_tlv_length(tlv_len, tmp_len)) {
            return -1;
        }
        if (tlv->type != em_tlv_type_operational_bss) {
            tmp_len -= static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);
            tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + tlv_len);

            continue;

        } else {
            found_op_bss = true;
            break;
        }
    }

    if (found_op_bss == false) {
        em_printfout("Could not find operational bss, failing message");
        return -1;
    }

    int rc = handle_ap_operational_bss(tlv->value, tlv->len);
    if (rc != 0) {
        if (rc == -2) {
            em_printfout("Failed to handle operational BSS due to SSID misconfiguration.");
            static_cast<em_t*>(this)->set_ssid_mismatch(true);
        } else {
            em_printfout("Operational BSS handling failed rc=%d", rc);
        }
        return rc;
    }


    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        tlv_len = static_cast<unsigned int>(htons(tlv->len));
        if (!validate_tlv_length(tlv_len, tmp_len)) {
            return -1;
        }
        if (tlv->type != em_tlv_type_bss_conf_rep) {
            tmp_len -= static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);
            tlv = reinterpret_cast <em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + tlv_len);

            continue;
        } else {
            found_bss_config_rprt = true;
            break;
        }
    }

    if (found_bss_config_rprt) {
        if (handle_bss_configuration_report(tlv->value, tlv->len) != 0) {
            em_printfout("BSS Configuration Report handling failed");
            return -1;
        }
    }

    // optional TLVs are searched independently: always restart from the first TLV
    tlv = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tmp_len = len - static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        tlv_len = static_cast<unsigned int>(htons(tlv->len));
        if (!validate_tlv_length(tlv_len, tmp_len)) {
            return -1;
        }

        if (tlv->type != em_tlv_type_bh_sta_radio_cap) {
            tmp_len -= static_cast<unsigned int> (sizeof(em_tlv_t) + tlv_len);
            tlv = reinterpret_cast <em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + tlv_len);
            continue;
        } else {
            handle_bsta_radio_cap(tlv->value, tlv->len);
            break;
        }
    }

    // optional TLVs are searched independently: always restart from the first TLV
    tlv = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tmp_len = len - static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        tlv_len = static_cast<unsigned int>(htons(tlv->len));
        if (!validate_tlv_length(tlv_len, tmp_len)) {
            return -1;
        }
        if (tlv->type != em_tlv_type_ap_mld_config) {
            tmp_len -= static_cast<unsigned int> (sizeof(em_tlv_t) + htons(tlv->len));
            tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + tlv_len);

            continue;
        } else {
            found_ap_mld = true;
            break;
       }
    }

    if (found_ap_mld == true) {
        em_printfout("Found AP MLD details in topology response message");
        handle_ap_mld_config_tlv(tlv->value, ntohs(tlv->len));
    }
    em_printfout("No of AP MLDs: %d", dm->get_num_ap_mld());

    // Parse the optional Backhaul STA MLD Configuration TLV.
    tlv = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tmp_len = len - static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        tlv_len = static_cast<unsigned int>(ntohs(tlv->len));
        if (!validate_tlv_length(tlv_len, tmp_len)) {
            return -1;
        }
        if (tlv->type != em_tlv_type_bsta_mld_config) {
            tmp_len -= static_cast<unsigned int>(sizeof(em_tlv_t) + tlv_len);
            tlv = reinterpret_cast<em_tlv_t *>(
                reinterpret_cast<unsigned char *>(tlv) + sizeof(em_tlv_t) + tlv_len);
            continue;
        } else {
            found_bsta_mld = true;
            break;
        }
    }
    if (found_bsta_mld) {
        em_printfout("Found Backhaul STA MLD details in topology response message");
        if (handle_bsta_mld_config_tlv(tlv->value, tlv_len) != 0) {
            em_printfout("Topology response Backhaul STA MLD TLV processing failed, skipping TLV");
        } else {
            em_printfout("Topology response Backhaul STA MLD update queued");
        }
    } else {
        em_printfout("No Backhaul STA MLD Configuration TLV found in topology response");
    }

    // Parse Associated STA MLD Configuration Report TLVs.
    tlv = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tmp_len = len - static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    assoc_sta_mld_count = 0;
    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        tlv_len = static_cast<unsigned int>(htons(tlv->len));
        if (!validate_tlv_length(tlv_len, tmp_len)) {
            return -1;
        }
        if (tlv->type == em_tlv_type_assoc_sta_mld_conf_rep) {
            em_printfout("Found Assoc STA MLD Configuration Report TLV #%u", assoc_sta_mld_count);
            handle_assoc_sta_mld_conf_rep_tlv(tlv->value, tlv_len);
            assoc_sta_mld_count++;
        }
        tmp_len -= static_cast<unsigned int>(sizeof(em_tlv_t) + tlv_len);
        tlv = reinterpret_cast<em_tlv_t *>(reinterpret_cast<unsigned char *>(tlv) + sizeof(em_tlv_t) + tlv_len);
    }
    em_printfout("Total Assoc STA MLD TLVs parsed: %u", assoc_sta_mld_count);

    // Airties Ethernet Interface vendor TLV
    unsigned char *eth_if_value = NULL;
    unsigned int eth_if_len = 0;
    unsigned char *eth_1905_value = NULL, *eth_non1905_value = NULL;
    unsigned int eth_1905_len = 0, eth_non1905_len = 0;
    tlv = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tmp_len = len - static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    while ((tmp_len >= sizeof(em_tlv_t)) && (tlv->type != em_tlv_type_eom)) {
        unsigned int vlen = ntohs(tlv->len);
        if (tmp_len < (sizeof(em_tlv_t) + vlen)) {
            break;
        }
        if ((tlv->type == em_tlv_type_vendor_specific) &&
                (vlen >= (EM_VENDOR_OUI_SIZE + sizeof(uint16_t))) &&
                (memcmp(tlv->value, airties_vendor_oui, EM_VENDOR_OUI_SIZE) == 0)) {
            uint16_t tlv_id;
            memcpy(&tlv_id, tlv->value + EM_VENDOR_OUI_SIZE, sizeof(tlv_id));
            unsigned char *payload = tlv->value + EM_VENDOR_OUI_SIZE + sizeof(tlv_id);
            unsigned int payload_len = vlen - static_cast<unsigned int>(EM_VENDOR_OUI_SIZE + sizeof(uint16_t));
            if (ntohs(tlv_id) == em_tlv_type_eth_interface) {
                eth_if_value = payload;
                eth_if_len = payload_len;
            } else if (ntohs(tlv_id) == em_tlv_type_eth_1905_neigh) {
                eth_1905_value = payload;
                eth_1905_len = payload_len;
            } else if (ntohs(tlv_id) == em_tlv_type_eth_non1905_neigh) {
                eth_non1905_value = payload;
                eth_non1905_len = payload_len;
            }
        }
        tmp_len -= static_cast<unsigned int>(sizeof(em_tlv_t) + vlen);
        tlv = reinterpret_cast<em_tlv_t *>(reinterpret_cast<unsigned char *>(tlv) + sizeof(em_tlv_t) + vlen);
    }

    if (eth_if_value != NULL) {
        if (handle_eth_interface_vendor_tlv(eth_if_value, eth_if_len) != 0) {
            em_printfout("eth_interface_vendor_tlv failed, skipping TLV");
        }
    } else {
        // Agent omits the TLV when it has no Ethernet ports left
        em_printfout("Ethernet Interface TLV absent, dropping the Ethernet ports");
        em_device_info_t *di = dm->get_device_info();
        if (di != NULL) {
            std::lock_guard<std::mutex> lock(em_eth_data_mutex());
            di->num_eth_ports = 0;
            memset(di->eth_ports, 0, sizeof(di->eth_ports));
        }
    }

    // Agent omits the neighbor TLVs when no neighbor is connected to its Ethernet ports
    if (handle_eth_neigh_vendor_tlv(eth_1905_value, eth_1905_len, true) != 0) {
        em_printfout("eth_1905_neigh_vendor_tlv failed, skipping TLV");
    }
    if (handle_eth_neigh_vendor_tlv(eth_non1905_value, eth_non1905_len, false) != 0) {
        em_printfout("eth_non1905_neigh_vendor_tlv failed, skipping TLV");
    }

    em_printfout("Src al mac: " MACSTRFMT, MAC2STR(src_al_mac));

    if (dm->get_colocated() == true) {
        memset(dm->m_device.m_device_info.backhaul_alid.mac, 0, sizeof(mac_address_t));
    } else {
        //backhaul_alid is the alid of the Agent on the network that is providing the backhaul for this EasyMesh Agent.
        //This would be the colocated AL interface mac for extenders connected in star topology.
        //For daisy chain topology, this would be the AL interface mac of the agent that is providing backhaul connectivity.
        // Obtain the mesh_sta information of this dm.
	    em_bss_info_t *bss = dm->get_bsta_bss_info();
        dm_device_t *backhaul_dev = NULL;
        if (bss != NULL) {
            //TODO: Get backhaul_dev matching bss->id.bssid and al_mac not matching src_al_mac
            //from the list of dm.
            /*
            backhaul_dev = em_mgr()->get_dm_dev(src_al_mac, bss->id.bssid);
            dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
            if (dm_ctrl) {
                backhaul_dev = dm_ctrl->get_dm_dev(src_al_mac, bss->id.bssid);
            }*/
        } else {
            em_printfout("Backhaul STA not found in any bss for this device:%s",
                util::mac_to_string(src_al_mac).c_str());
        }
        if (backhaul_dev != NULL) {
            em_device_info_t *bhdi = backhaul_dev->get_device_info();
            memcpy(dm->m_device.m_device_info.backhaul_alid.mac, bhdi->id.dev_mac, sizeof(mac_address_t));
            em_printfout("Backhaul ALID mac address:%s updated from agent dm: %s",
                    util::mac_to_string(bhdi->id.dev_mac).c_str(), util::mac_to_string(src_al_mac).c_str());
        } else {
            memset(dm->m_device.m_device_info.backhaul_alid.mac, 0, sizeof(mac_address_t));
        }
    }

    em_printfout("updated dm dev_info's colocated: %d backhaul_mac: %s and backhaul_alid: %s", dm->get_colocated(),
        util::mac_to_string(dm->m_device.m_device_info.backhaul_mac.mac).c_str(),
        util::mac_to_string(dm->m_device.m_device_info.backhaul_alid.mac).c_str());

    if (!found_bsta_mld) {
        em_bus_event_type_bsta_mld_update_params_t update = {};
        memcpy(update.dev, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
        update.clear = true;
        get_mgr()->io_process(em_bus_event_type_bsta_mld_update,
            reinterpret_cast<unsigned char *>(&update), static_cast<unsigned int>(sizeof(update)));
        em_printfout("Topology response Backhaul STA MLD clear queued");
    }

	return ret;
}

int em_configuration_t::handle_ack_msg(unsigned char *buff, unsigned int len)
{
    set_state(em_state_ctrl_ap_mld_req_ack_rcvd);
    return 0;
}


int em_configuration_t::handle_assoc_sta_mld_conf_rep_tlv(unsigned char *buff, unsigned int len)
{
    em_assoc_sta_mld_t *assoc_sta_mld;
    em_affiliated_sta_mld_t *affiliated_sta_mld;
    em_assoc_sta_mld_info_t assoc_sta_mld_info;
    dm_easy_mesh_t *dm;
    unsigned int j;
    unsigned int affiliated_payload_len;
    unsigned int max_affiliated_in_tlv;
    unsigned int reported_affiliated_count;


    dm = get_data_model();

    if (buff == NULL || len < sizeof(em_assoc_sta_mld_t)) {
        em_printfout("Invalid assoc STA MLD TLV: buff=%p len=%u", buff, len);
        return -1;
    }

    assoc_sta_mld = reinterpret_cast<em_assoc_sta_mld_t *>(buff);

    memset(&assoc_sta_mld_info, 0, sizeof(em_assoc_sta_mld_info_t));

    memcpy(assoc_sta_mld_info.mac_addr, assoc_sta_mld->sta_mld_mac_addr, sizeof(mac_address_t));
    memcpy(assoc_sta_mld_info.ap_mld_mac_addr, assoc_sta_mld->ap_mld_mac_addr, sizeof(mac_address_t));
    assoc_sta_mld_info.str   = assoc_sta_mld->str;
    assoc_sta_mld_info.nstr  = assoc_sta_mld->nstr;
    assoc_sta_mld_info.emlsr = assoc_sta_mld->emlsr;
    assoc_sta_mld_info.emlmr = assoc_sta_mld->emlmr;

    affiliated_payload_len = len - static_cast<unsigned int>(sizeof(em_assoc_sta_mld_t));
    max_affiliated_in_tlv = affiliated_payload_len /
        static_cast<unsigned int>(sizeof(em_affiliated_sta_mld_t));
    reported_affiliated_count = assoc_sta_mld->num_affiliated_sta;

    if (reported_affiliated_count > max_affiliated_in_tlv) {
        em_printfout("Malformed assoc STA MLD TLV: num_affiliated_sta=%u exceeds payload capacity=%u (len=%u)",
            reported_affiliated_count, max_affiliated_in_tlv, len);
    }

    assoc_sta_mld_info.num_affiliated_sta = static_cast<unsigned char>(
        std::min(static_cast<unsigned int>(EM_MAX_AP_MLD),
                 std::min(reported_affiliated_count, max_affiliated_in_tlv)));

    affiliated_sta_mld = assoc_sta_mld->affiliated_sta_mld;
    for (j = 0; j < assoc_sta_mld_info.num_affiliated_sta; j++) {
        memcpy(assoc_sta_mld_info.affiliated_sta[j].bssid,
               affiliated_sta_mld->bssid, sizeof(mac_address_t));
        memcpy(assoc_sta_mld_info.affiliated_sta[j].link_addr,
               affiliated_sta_mld->affiliated_sta_mac_addr, sizeof(mac_address_t));
        affiliated_sta_mld = reinterpret_cast<em_affiliated_sta_mld_t *>(
            reinterpret_cast<unsigned char *>(affiliated_sta_mld) + sizeof(em_affiliated_sta_mld_t));
    }

    em_printfout("Parsed assoc STA MLD: sta_mld_mac=%s ap_mld_mac=%s str=%d nstr=%d emlsr=%d emlmr=%d num_affiliated_sta=%u",
        util::mac_to_string(assoc_sta_mld_info.mac_addr).c_str(),
        util::mac_to_string(assoc_sta_mld_info.ap_mld_mac_addr).c_str(),
        assoc_sta_mld_info.str, assoc_sta_mld_info.nstr,
        assoc_sta_mld_info.emlsr, assoc_sta_mld_info.emlmr,
        assoc_sta_mld_info.num_affiliated_sta);

    for (j = 0; j < assoc_sta_mld_info.num_affiliated_sta; j++) {
        em_printfout("affiliated_sta[%u]: bssid=%s link_addr=%s", j,
            util::mac_to_string(assoc_sta_mld_info.affiliated_sta[j].bssid).c_str(),
            util::mac_to_string(assoc_sta_mld_info.affiliated_sta[j].link_addr).c_str());
    }

    // Dbg purpose 
    /* // Detect link changes before replacing the entry.
    for (unsigned int k = 0; k < dm->get_num_assoc_sta_mld(); k++) {
        if (memcmp(dm->m_assoc_sta_mld[k].m_assoc_sta_mld_info.mac_addr,
                    assoc_sta_mld_info.mac_addr, sizeof(mac_address_t)) == 0) {
            existing = &dm->m_assoc_sta_mld[k].m_assoc_sta_mld_info;
            break;
        }
    }
    if (existing == nullptr) {
        em_printfout("STA-MLD %s: first-time entry, %u link(s)",
            util::mac_to_string(assoc_sta_mld_info.mac_addr).c_str(),
            assoc_sta_mld_info.num_affiliated_sta);
    } else {
        // Check for added links (in new but not in existing).
        for (unsigned char j = 0; j < assoc_sta_mld_info.num_affiliated_sta; j++) {
            bool found = false;
            for (unsigned char k = 0; k < existing->num_affiliated_sta; k++) {
                if (memcmp(assoc_sta_mld_info.affiliated_sta[j].bssid,
                            existing->affiliated_sta[k].bssid,
                            sizeof(mac_address_t)) == 0) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                em_printfout("STA-MLD %s: link ADDED   bssid=%s",
                    util::mac_to_string(assoc_sta_mld_info.mac_addr).c_str(),
                    util::mac_to_string(assoc_sta_mld_info.affiliated_sta[j].bssid).c_str());
            }
        }
        // Check for removed links (in existing but not in new).
        for (unsigned char j = 0; j < existing->num_affiliated_sta; j++) {
            bool found = false;
            for (unsigned char k = 0; k < assoc_sta_mld_info.num_affiliated_sta; k++) {
                if (memcmp(existing->affiliated_sta[j].bssid,
                            assoc_sta_mld_info.affiliated_sta[k].bssid,
                            sizeof(mac_address_t)) == 0) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                em_printfout("STA-MLD %s: link REMOVED bssid=%s",
                    util::mac_to_string(assoc_sta_mld_info.mac_addr).c_str(),
                    util::mac_to_string(existing->affiliated_sta[j].bssid).c_str());
            }
        }
        if (existing->num_affiliated_sta == assoc_sta_mld_info.num_affiliated_sta) {
            em_printfout("STA-MLD %s: link count unchanged (%u link(s))",
                util::mac_to_string(assoc_sta_mld_info.mac_addr).c_str(),
                assoc_sta_mld_info.num_affiliated_sta);
        } else {
            em_printfout("STA-MLD %s: link count changed %u -> %u",
                util::mac_to_string(assoc_sta_mld_info.mac_addr).c_str(),
                existing->num_affiliated_sta,
                assoc_sta_mld_info.num_affiliated_sta);
        }
    } */

    em_bus_event_type_sta_mld_update_params_t update = {};
    memcpy(update.dev, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    update.info = assoc_sta_mld_info;
    get_mgr()->io_process(em_bus_event_type_sta_mld_update,
        reinterpret_cast<unsigned char *>(&update), sizeof(update));

    em_printfout("Queued controller DM assoc STA MLD update for %s",
        util::mac_to_string(assoc_sta_mld_info.mac_addr).c_str());
    return 0;
}

int em_configuration_t::handle_ap_mld_config_tlv(unsigned char *buff, unsigned int len,
    em_ap_mld_info_t *parsed_list, unsigned int *num_parsed)
{
    em_ap_mld_config_t *ap_mld_conf;
    em_ap_mld_t *ap_mld;
    em_affiliated_ap_mld_t *affiliated_ap_mld;
    dm_easy_mesh_t  *dm;
    unsigned int i, j;
    unsigned int offset;
    unsigned int affiliated_ap_len;
    em_bus_event_type_ap_mld_update_params_t update;
    em_ap_mld_info_t ap_mld_info;
    em_affiliated_ap_info_t *affiliated_ap_info;

    if ((buff == NULL) || (len < sizeof(em_ap_mld_config_t))) {
        em_printfout("Invalid AP MLD TLV: buff=%p len=%u", buff, len);
        return -1;
    }

    ap_mld_conf = reinterpret_cast<em_ap_mld_config_t *>(buff);
    if (ap_mld_conf->num_ap_mld == 0) {
        em_printfout("Zero AP MLD data");
        return 0;
    }
    if (ap_mld_conf->num_ap_mld > EM_MAX_AP_MLD) {
        em_printfout("Malformed AP MLD TLV: count=%u exceeds maximum=%u",
            ap_mld_conf->num_ap_mld, EM_MAX_AP_MLD);
        return -1;
    }

    offset = sizeof(em_ap_mld_config_t);
    ap_mld = ap_mld_conf->ap_mld;
    for (i = 0; i < ap_mld_conf->num_ap_mld; i++) {
        if (len - offset < sizeof(em_ap_mld_t)) {
            em_printfout("Malformed AP MLD TLV: truncated AP MLD header index=%u", i);
            return -1;
        }
        if (ap_mld->ssid_len > sizeof(ssid_t)) {
            em_printfout("Malformed AP MLD TLV: invalid SSID length=%u index=%u",
                ap_mld->ssid_len, i);
            return -1;
        }
        if (ap_mld->num_affiliated_ap > EM_MAX_AP_MLD) {
            em_printfout("Malformed AP MLD TLV: affiliated count=%u index=%u",
                ap_mld->num_affiliated_ap, i);
            return -1;
        }
        affiliated_ap_len = static_cast<unsigned int>(ap_mld->num_affiliated_ap) *
            sizeof(em_affiliated_ap_mld_t);
        if (affiliated_ap_len > len - offset - sizeof(em_ap_mld_t)) {
            em_printfout("Malformed AP MLD TLV: truncated affiliated AP list index=%u", i);
            return -1;
        }
        offset += sizeof(em_ap_mld_t) + affiliated_ap_len;
        ap_mld = reinterpret_cast<em_ap_mld_t *>(buff + offset);
    }

    dm = get_data_model();
    if (dm == NULL) {
        return -1;
    }
    memset(&update, 0, sizeof(update));
    memcpy(update.dev, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    ap_mld = ap_mld_conf->ap_mld;

    for (i = 0; i < ap_mld_conf->num_ap_mld; i++) {
        memset(&ap_mld_info, 0, sizeof(ap_mld_info));

        ap_mld_info.mac_addr_valid = ap_mld->ap_mld_mac_addr_valid;
        memcpy(ap_mld_info.ssid, ap_mld->ssid, ap_mld->ssid_len);
        ap_mld_info.ssid[sizeof(ssid_t) - 1] = '\0';
        ap_mld_info.haul_type = em_haul_type_max;
        if (!dm->get_haul_type_from_ssid(ap_mld_info.ssid, &ap_mld_info.haul_type)) {
            ap_mld_info.haul_type = em_haul_type_max;
        }
        em_printfout("Parsed AP MLD SSID=\"%s\" haul=%d resolved=%d",
            ap_mld_info.ssid, ap_mld_info.haul_type,
            ap_mld_info.haul_type < em_haul_type_max);
        memcpy(ap_mld_info.mac_addr, ap_mld->ap_mld_mac_addr, sizeof(mac_address_t));
        ap_mld_info.str = ap_mld->str;
        ap_mld_info.nstr = ap_mld->nstr;
        ap_mld_info.emlsr = ap_mld->emlsr;
        ap_mld_info.emlmr = ap_mld->emlmr;
        ap_mld_info.num_affiliated_ap = ap_mld->num_affiliated_ap;

        affiliated_ap_mld = ap_mld->affiliated_ap_mld;
        affiliated_ap_len = 0;

        for (j = 0; j < ap_mld->num_affiliated_ap; j++) {
            affiliated_ap_info = &ap_mld_info.affiliated_ap[j];
            affiliated_ap_info->mac_addr_valid = affiliated_ap_mld->affiliated_mac_addr_valid;
            affiliated_ap_info->link_id_valid = affiliated_ap_mld->link_id_valid;
            memcpy(affiliated_ap_info->ruid.mac, affiliated_ap_mld->ruid, sizeof(mac_address_t));
            memcpy(affiliated_ap_info->mac_addr, affiliated_ap_mld->affiliated_mac_addr,
                   sizeof(mac_address_t));
            affiliated_ap_info->link_id = affiliated_ap_mld->link_id;

            affiliated_ap_mld = reinterpret_cast<em_affiliated_ap_mld_t *>(
                reinterpret_cast<unsigned char *>(affiliated_ap_mld) + sizeof(em_affiliated_ap_mld_t));
            affiliated_ap_len += sizeof(em_affiliated_ap_mld_t);
        }

	//Haul type must be filled in order
        if (update.num_ap_mld < em_haul_type_max) {
            update.info[update.num_ap_mld] = ap_mld_info;
            update.num_ap_mld++;
        } else {
            em_printfout("Dropping AP MLD index=%u: update holds at most %u entries", i,
                static_cast<unsigned int>(em_haul_type_max));
        }

        ap_mld = reinterpret_cast<em_ap_mld_t *> (reinterpret_cast<unsigned char *> (ap_mld) + sizeof(em_ap_mld_t) + affiliated_ap_len);
    }

    // The caller may need the parsed entries before the queued update is applied.
    if ((parsed_list != NULL) && (num_parsed != NULL)) {
        for (i = 0; i < update.num_ap_mld; i++) {
            parsed_list[i] = update.info[i];
        }
        *num_parsed = update.num_ap_mld;
    }

    // DM updates run on the manager thread (em_bus_event_type_ap_mld_update).
    if (update.num_ap_mld > 0) {
        get_mgr()->io_process(em_bus_event_type_ap_mld_update,
            reinterpret_cast<unsigned char *>(&update), static_cast<unsigned int>(sizeof(update)));
    }

    return 0;
}

int em_configuration_t::handle_ap_mld_config_req(unsigned char *buff, unsigned int len,
    em_ap_mld_info_t *parsed_list, unsigned int *num_parsed)
{
    em_tlv_t    *tlv;
    unsigned int tlv_len;
    em_cmdu_t *cmdu;

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tlv_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));

    while ((tlv->type != em_tlv_type_eom) && (len > 0)) {
        if (tlv->type == em_tlv_type_ap_mld_config) {
            handle_ap_mld_config_tlv(tlv->value, ntohs(tlv->len), parsed_list, num_parsed);
        }
        if (tlv->type == em_tlv_eht_operations) {
            handle_eht_operations_tlv(tlv->value, htons(tlv->len));
            break;
        }

        tlv_len -= static_cast<unsigned int> (sizeof(em_tlv_t) + htons(tlv->len));
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + htons(tlv->len));
    }

	printf("%s:%d Received AP MLD configuration request\n",__func__, __LINE__);

    send_1905_ack_message(0, ntohs(cmdu->id));

    return 0;
}

int em_configuration_t::handle_ap_mld_config_resp(unsigned char *buff, unsigned int len)
{
    printf("%s:%d Received AP MLD configuration response\n",__func__, __LINE__);
    return 0;
}

unsigned short em_configuration_t::create_m2_msg(unsigned char *buff, em_haul_type_t haul_type)
{
    data_elem_attr_t *attr;
    unsigned short size, len = 0;
    unsigned char *tmp;
    tmp = buff;
    em_freq_band_t rf_band;
    char *str;
    int current_band;
    bool isBandEnabled;
    em_network_ssid_info_t *net_ssid_info;
 
    if ((net_ssid_info = get_network_ssid_info_by_haul_type(haul_type)) == NULL) {
        em_printfout("Could not find network ssid information for haul type %d", haul_type);
        return 0;
    }

    // get the current band for m2 messgae create
    current_band = get_band();
    isBandEnabled = false;
    for (int index = 0; index < EM_MAX_BANDS; index++) {
        const char *band_val = net_ssid_info->band[index];
        if (!band_val) continue;

        if (current_band == em_freq_band_24) {
            if (strncmp(band_val, EM_BAND_2_4GHZ_STR, strlen(EM_BAND_2_4GHZ_STR)) == 0) {
                isBandEnabled = true;
                break;
            }
        } else if (current_band == em_freq_band_5) {
            if (strncmp(band_val, EM_BAND_5GHZ_STR, strlen(EM_BAND_5GHZ_STR)) == 0) {
                isBandEnabled = true;
                break;
            }
        } else if (current_band == em_freq_band_6) {
            if (strncmp(band_val, EM_BAND_6GHZ_STR, strlen(EM_BAND_6GHZ_STR)) == 0) {
                isBandEnabled = true;
                break;
            }
        }
    }

    // skipping the m2 msg if haultype if diabled or band is not selected
    if(net_ssid_info->enable == false || isBandEnabled == false) {
        return 0;
    }

    // version
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_version);
    size = 1;
    attr->len = htons(size);
    attr->val[0] = 0x10;
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // message type
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_msg_type);
    size = 1;
    attr->len = htons(size);
    attr->val[0] = em_wsc_msg_type_m2;
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // enrollee nonce
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_enrollee_nonce);
    size = sizeof(em_nonce_t);
    attr->len = htons(size);
    get_e_nonce(attr->val);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // registrar nonce
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_registrar_nonce);
    size = sizeof(em_nonce_t);
    attr->len = htons(size);
    get_r_nonce(attr->val);
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // uuid-r
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_uuid_r);
    size = sizeof(uuid_t);
    attr->len = htons(size);
    get_r_uuid(attr->val);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // registrar public key 
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_public_key);
    size = static_cast<short unsigned int> (get_r_public_len());
    attr->len = htons(size);
    memcpy(attr->val, get_r_public(), size);
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // auth type flags  
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_auth_type_flags);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    //memcpy(attr->val, &get_device_info()->sec_1905.auth_flags, size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // encryption type flags
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_encryption_type_flags);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    //memcpy(attr->val, &get_device_info()->sec_1905.encr_flags, size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // connection type flags    
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_conn_type_flags);
    size = EM_CONN_TYPE_FLAGS_LEN;
    attr->len = htons(size);
    memset(attr->val, 0, size);
    //memcpy(attr->val, &get_device_info()->sec_1905.conn_flags, size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // config methods   
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_cfg_methods);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    //memcpy(attr->val, &get_device_info()->sec_1905.cfg_methods, size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    
    // manufacturer 
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_manufacturer);
	str = get_manufacturer();
    size = static_cast<short unsigned int> (strlen(str));
    attr->len = htons(size);
    memcpy(attr->val, str, size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // model name
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_model_name);
	str = get_manufacturer_model();
    size = static_cast<short unsigned int> (strlen(str));
    attr->len = htons(size);
    memcpy(attr->val, str, size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // model_num
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_model_number);
	str = get_manufacturer_model();
    size = static_cast<short unsigned int> (strlen(str));
    attr->len = htons(size);
    memcpy(attr->val, str, size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // serial number    
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_serial_num);
	str = get_serial_number();
    size = static_cast<short unsigned int> (strlen(str));
    attr->len = htons(size);
    memcpy(attr->val, str, size);    

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // primary device type
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_primary_device_type);
    size = EM_PRIMARY_DEV_TYPE_LEN;
    attr->len = htons(size);
    memcpy(attr->val, get_primary_device_type(), size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // device name
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_device_name);
	str = get_manufacturer_model();
    size = static_cast<short unsigned int> (strlen(str));
    attr->len = htons(size);
    memcpy(attr->val, str, size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    
	// rf bands Table 6.1.3 - RF Band
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_rf_bands);
    size = 1;
    attr->len = htons(size);
    rf_band = static_cast<em_freq_band_t> (1 << get_band());
    memcpy(attr->val, &rf_band, size);
 
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // association state
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_assoc_state);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    memcpy(attr->val, &rf_band, sizeof(attr->val));
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // config error
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_cfg_error);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    memcpy(attr->val, &rf_band, sizeof(attr->val));
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // device password id
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_device_password_id);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    memcpy(attr->val, &rf_band, sizeof(attr->val));
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // os version   
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_os_version);
    size = EM_OS_VERSION_LEN;
    attr->len = htons(size);
    memset(attr->val, 0, size);
    //memcpy(attr->val, &rf_band, sizeof(attr->val));
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    // encrypted settings
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_encrypted_settings);
    size = static_cast<short unsigned int> (create_encrypted_settings(attr->val, haul_type));
    attr->len = htons(size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    m_m2_length = len;
    memcpy(m_m2_msg, buff, m_m2_length);
    // authenticator
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_authenticator);
    size = static_cast<short unsigned int> (create_authenticator(attr->val));
    attr->len = htons(size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);
    return len;
}

typedef enum
{
    wifi_security_mode_wps_none = 0x0001, /**< No security. */
    wifi_security_mode_wps_wpa_personal = 0x0002, /**< WPA Personal. */
    wifi_security_mode_wps_shared = 0x0004, /**< Shared. */
    wifi_security_mode_wps_wpa_enterprise = 0x0008, /**< WPA Enterprise. */
    wifi_security_mode_wps_wpa2_enterprise = 0x0010, /**< WPA2 Enterprise. */
    wifi_security_mode_wps_wpa2_personal = 0x0020, /**< WPA2 Personal. */
    wifi_security_mode_wps_sae_m8 = 0x0040, /**< SAE with AKM8. */
    wifi_security_mode_wps_dpp = 0x0080, /**< DPP AKM. */
    wifi_security_mode_wps_sae_24 = 0x0100, /**< SAE with AKM24. */
} wifi_security_modes_wps_t;

struct security_mapping_table_t {
    std::vector<std::string> keys;
    uint16_t mode;
};

static const std::vector<security_mapping_table_t> wps_security_map = {
    { { "wpa-psk" },                  wifi_security_mode_wps_wpa_personal },
    { { "wpa2-psk" },                 wifi_security_mode_wps_wpa2_personal },
    { { "wpa2-eap" },                 wifi_security_mode_wps_wpa2_enterprise },
    { { "sae" },                      wifi_security_mode_wps_sae_24 }, // WPA 3 - Personal
    { { "wpa-eap" },                  wifi_security_mode_wps_wpa_enterprise },
    { { "wpa-eap", "wpa2-eap" },      wifi_security_mode_wps_wpa2_enterprise },
    { { "wpa2-psk", "sae" },          wifi_security_mode_wps_wpa2_personal | wifi_security_mode_wps_sae_m8 },
    { { "wpa-psk", "wpa2-psk" },      wifi_security_mode_wps_wpa2_personal },
    { { "wpa2-psk", "sae", "rsno" },  wifi_security_mode_wps_wpa2_personal | wifi_security_mode_wps_sae_m8 },
    { { "dpp" },                      wifi_security_mode_wps_dpp },
    /* WPA3 Personal carries AKM8 alone; kept last so a lone "sae" still maps to AKM24. */
    { { "sae" },                      wifi_security_mode_wps_sae_m8 }
};

static const std::vector<security_mapping_table_t> ow_security_map = {
    { { "wpa-psk" },                  wifi_security_mode_wps_wpa_personal },
    { { "wpa2-psk" },                 wifi_security_mode_wpa2_personal },
    { { "wpa2-eap" },                 wifi_security_mode_wpa2_enterprise },
    { { "sae" },                      wifi_security_mode_wpa3_personal },
    { { "aes" },                      wifi_security_mode_wpa3_enterprise },
    { { "enhanced-open" },                      wifi_security_mode_enhanced_open },
    { { "wpa-eap" },                  wifi_security_mode_wpa_enterprise },
    { { "wpa-eap", "wpa2-eap" },      wifi_security_mode_wpa_wpa2_enterprise },
    { { "wpa2-psk", "sae" },          wifi_security_mode_wpa3_transition },
    { { "wpa-psk", "wpa2-psk" },      wifi_security_mode_wpa_wpa2_personal },
    { { "wpa2-psk", "sae", "rsno" },  wifi_security_mode_wpa3_compatibility }
};

std::optional<wifi_security_modes_t> ow_akm_strings_to_security_mode(const std::vector<std::string>& input_keys) {
    for (const auto& mapping : ow_security_map) {
        if (mapping.keys.size() != input_keys.size()) {
            continue;
        }
        
        // Check if sets are equal (order doesn't matter)
        auto sorted_mapping_keys = mapping.keys;
        auto sorted_input_keys = input_keys;
        std::sort(sorted_mapping_keys.begin(), sorted_mapping_keys.end());
        std::sort(sorted_input_keys.begin(), sorted_input_keys.end());
        
        if (sorted_mapping_keys == sorted_input_keys) {
            return static_cast<wifi_security_modes_t>(mapping.mode);
        }
    }
    return std::nullopt;
}

uint16_t convert_akm_strings_to_wps_authtype(const em_short_string_t akm_array[], size_t akm_count)
{
    if (akm_count == 0 || akm_array == nullptr) {
        return 0; // No AKM strings provided
    }
    
    // Both `akm_array` and `wps_security_map` keys are expected to have few elements so 
    // the actual complexity of this nested loop is not a concern.
    for (const auto& entry : wps_security_map) {
        // All AKMs in akm_array must be present in entry key
        // This assumes they are in order
        if (entry.keys.size() != akm_count) {
            continue;
        }
        size_t matching_akm_count = 0;
        for (size_t i = 0; i < akm_count; ++i) {
            if (strcmp(entry.keys[i].c_str(), akm_array[i]) == 0) {
                matching_akm_count++;
            }
        }
        if (matching_akm_count == akm_count) {
            return entry.mode;
        }
    }
    
    return 0;
}

uint16_t convert_akm_strings_to_wps_authtype(std::vector<std::string> akm_strings)

{
    em_short_string_t akms_array[akm_strings.size()];
    memset(akms_array, 0, sizeof(em_short_string_t)*akm_strings.size());
    for (size_t i = 0; i < akm_strings.size(); i++) {
        strncpy(akms_array[i], akm_strings[i].c_str(), sizeof(em_short_string_t)-1);
    }
    return convert_akm_strings_to_wps_authtype(akms_array, akm_strings.size());
}

std::vector<std::string> convert_wps_authtype_to_akm_strings(uint16_t authtype)
{
    std::set<std::string> result;
    
    // First try exact match for efficiency (handles common single combinations)
    for (const auto& entry : wps_security_map) {
        if (authtype == entry.mode) {
            for (const auto& key : entry.keys) {
                result.insert(key);
            }
            return std::vector<std::string>(result.begin(), result.end());
        }
    }
    
    // If no exact match, decompose into individual flags and collect all corresponding AKMs
    uint16_t remaining_flags = authtype;
    
    // Process each entry in wps_security_map to see if its mode is a subset of authtype
    for (const auto& entry : wps_security_map) {
        if (entry.mode != 0 && (remaining_flags & entry.mode) == entry.mode) {
            // This entry's mode is fully contained in authtype
            for (const auto& key : entry.keys) {
                result.insert(key);
            }
            // Remove these flags from remaining_flags to avoid double-counting
            remaining_flags &= ~entry.mode;
        }
    }
    
    return std::vector<std::string>(result.begin(), result.end());
}

unsigned short em_configuration_t::create_m1_msg(unsigned char *buff)
{
    data_elem_attr_t *attr;
    unsigned short size, len = 0;
    unsigned char *tmp;
    em_freq_band_t rf_band;
	char *str;

    tmp = buff;

    // version
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_version);
    size = 1;
    attr->len = htons(size);
    attr->val[0] = 0x11;

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // message type
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_msg_type);
    size = 1;
    attr->len = htons(size);
    attr->val[0] = em_wsc_msg_type_m1;

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // uuid-e
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_uuid_e);
    size = sizeof(uuid_t);
    attr->len = htons(size);
    get_e_uuid(attr->val);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // mac address
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_mac_address);
    size = sizeof(mac_address_t);
    attr->len = htons(size);
    memcpy(attr->val, get_radio_interface_mac(), size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    //enrollee nonce
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_enrollee_nonce);
    size = sizeof(em_nonce_t);
    attr->len = htons(size);
    get_e_nonce(attr->val);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // enrollee public key
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_public_key);
    size = static_cast<short unsigned int> (get_e_public_len());
    attr->len = htons(size);
    memcpy(attr->val, get_e_public(), size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // auth type flags

    // Add fronthaul and backhaul AKMs of all BSSs on a radio to
    // a set (to prevent duplicates)
    uint16_t auth_flags = 0;
/*
    dm_easy_mesh_t *dm = get_current_cmd()->get_data_model();
    for (unsigned int i = 0; i < dm->get_num_bss(); i++) {
        em_bss_info_t *bss_info = dm->get_bss_info(i);
        if (bss_info == NULL) continue;

        uint16_t fh_auth_flags = convert_akm_strings_to_wps_authtype(bss_info->fronthaul_akm, bss_info->num_fronthaul_akms);
        if (fh_auth_flags == 0) {
            em_printfout("Warning: Could not map fronthaul AKM strings to WPS auth type for BSS %s", bss_info->ssid);
            printf("Fronthaul AKM strings (%d):", bss_info->num_fronthaul_akms);
            for (int i = 0; i < bss_info->num_fronthaul_akms; i++) {
                printf(" %s", bss_info->fronthaul_akm[i]);
            }
            printf("\n");
        }

        uint16_t bh_auth_flags = convert_akm_strings_to_wps_authtype(bss_info->backhaul_akm, bss_info->num_backhaul_akms);
        if (bh_auth_flags == 0) {
            em_printfout("Warning: Could not map backhaul AKM strings to WPS auth type for BSS %s", bss_info->ssid);
            printf("Backhaul AKM strings (%d):", bss_info->num_backhaul_akms);
            for (int i = 0; i < bss_info->num_backhaul_akms; i++) {
                printf(" %s", bss_info->backhaul_akm[i]);
            }
            printf("\n");
        }
        auth_flags |= (fh_auth_flags | bh_auth_flags);
    }
*/
    em_printfout("WPS Auth Flags: 0x%04x", auth_flags);
    auth_flags = htons(auth_flags);

    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_auth_type_flags);
    size = sizeof(auth_flags);
    attr->len = htons(size);
    memcpy(attr->val, &auth_flags, size);
    
    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // encryption type flags
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_encryption_type_flags);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    memcpy(attr->val, &get_device_info()->sec_1905.encr_flags, size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // connection type flags    
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_conn_type_flags);
    size = EM_CONN_TYPE_FLAGS_LEN;
    attr->len = htons(size);
    memset(attr->val, 0, size);
    //memcpy(attr->val, &get_device_info()->sec_1905.conn_flags, size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // config methods   
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_cfg_methods);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    memcpy(attr->val, &get_device_info()->sec_1905.cfg_methods, size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // Wi-Fi Simple Configuration state 
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_wifi_wsc_state);
    size = 1;
    attr->len = htons(size);
    attr->val[0] = 0;

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // manufacturer 
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_manufacturer);
	str = get_current_cmd()->get_manufacturer();
    size = static_cast<short unsigned int> (strlen(str));
    attr->len = htons(size);
    memcpy(attr->val, str, size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // model name
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_model_name);
	str = get_current_cmd()->get_manufacturer_model();
    size = static_cast<short unsigned int> (strlen(str));
    attr->len = htons(size);
    memcpy(attr->val, str, size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // model_num
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_model_number);
	str = get_current_cmd()->get_manufacturer_model();
    size = static_cast<short unsigned int> (strlen(str));
    attr->len = htons(size);
    memcpy(attr->val, str, size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // serial number    
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_serial_num);
	str = get_current_cmd()->get_serial_number();
    size = static_cast<short unsigned int> (strlen(str));
    attr->len = htons(size);
    memcpy(attr->val, str, size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // primary device type
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_primary_device_type);
    size = EM_PRIMARY_DEV_TYPE_LEN;
    attr->len = htons(size);
    memcpy(attr->val, get_current_cmd()->get_primary_device_type(), size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // device name
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_device_name);
	str = get_current_cmd()->get_manufacturer_model();
    size = static_cast<short unsigned int> (strlen(str));
    attr->len = htons(size);
    memcpy(attr->val, str, size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // rf bands Table 6.1.3 - RF Band
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_rf_bands);
    size = 1;
    attr->len = htons(size);
    rf_band = static_cast<em_freq_band_t> (1 << get_band());
    memcpy(attr->val, &rf_band, size);

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // association state
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_assoc_state);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    memcpy(attr->val, &rf_band, sizeof(attr->val));

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // device password id
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_device_password_id);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    memcpy(attr->val, &rf_band, sizeof(attr->val));

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // config error
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_cfg_error);
    size = sizeof(unsigned short);
    attr->len = htons(size);
    memcpy(attr->val, &rf_band, sizeof(attr->val));

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // os version   
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_os_version);
    size = EM_OS_VERSION_LEN;
    attr->len = htons(size);
    memset(attr->val, 0, size);
    //memcpy(attr->val, &rf_band, sizeof(attr->val));

    len += static_cast<unsigned short int> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);


    return len;
}

bool em_configuration_t::send_bss_config_req_msg(uint8_t dest_al_mac[ETH_ALEN])
{
    uint8_t buff[UINT16_MAX] = {0};
    int msg_len = create_bss_config_req_msg(buff, dest_al_mac);
    EM_ASSERT_MSG_TRUE(msg_len > 0, false, "Failed to create BSS Config Request message");

    if (send_frame(buff, static_cast<unsigned int>(msg_len)) < 0) {
        em_printfout("Failed to send BSS Config Request message\n");
        return false;
    }
    return true;
}

int em_configuration_t::create_bss_config_req_msg(uint8_t *buff, uint8_t dest_al_mac[ETH_ALEN])
{
    unsigned int len = 0;
    uint8_t tlv_buff[4096] = {0};
    em_service_type_t service_type = get_service_type();
    em_profile_type_t profile_type = get_profile_type();
    int tlv_size = 0;

    uint8_t* tmp = em_msg_t::add_1905_header(buff, &len, dest_al_mac, get_al_interface_mac(), em_msg_type_bss_config_req,
                        get_mgr()->get_next_msg_id());

    // 5.3.8 Fronthaul BSS and Backhaul BSS configuration
    // If an Enrollee Multi-AP Agent has established a PMK and PTK with the Controller at 1905-layer using the procedures
    // described in section 5.3.7, it shall request configuration for its fronthaul BSSs and backhaul BSSs by sending a BSS
    // Configuration Request message to the Controller. The BSS Configuration Request message shall include at least

    // TODO: Commented out TLVs are commented out because of DM SEGFAULTs, likely because this is operating on the wrong `em_t`. Revisit...

    //  One Multi-AP Profile TLV.
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_profile, reinterpret_cast<uint8_t *> (&profile_type), sizeof(em_profile_type_t));

    //  One SupportedService TLV.
    if (get_data_model()->get_device_info()->is_emplus_agent) {
        uint8_t service_type_buff[3] = {2, static_cast<uint8_t>(service_type), static_cast<uint8_t>(em_service_type_emplus_agent)};
        tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_supported_service, service_type_buff, sizeof(service_type_buff));
    } else {
        uint8_t service_type_buff[2] = {1, static_cast<uint8_t>(service_type)};
        tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_supported_service, service_type_buff, sizeof(service_type_buff));
    }

    // Zero or One Backhaul STA Radio Capabilities TLV.
    tlv_size = create_bsta_radio_cap_tlv(tlv_buff); // Data
    if (tlv_size) {
        tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_bh_sta_radio_cap, tlv_buff, static_cast<unsigned int> (tlv_size));
    }

    // One AP capability TLV 
    // tlv_size = create_ap_cap_tlv(tlv_buff); //Data
    // tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_ap_cap, tlv_buff, static_cast<unsigned int> (tlv_size));

    // // One AP Radio Basic Capabilities TLV for each of the supported radios of the Multi-AP Agent.
    // tlv_size = create_ap_radio_basic_cap(tlv_buff); // Data
    // tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_ap_radio_basic_cap, tlv_buff, static_cast<unsigned int> (tlv_size));

    //  One AKM Suite Capabilities TLV
    tlv_size = create_akm_suite_cap_tlv(tlv_buff); // Data
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_akm_suite, tlv_buff, static_cast<unsigned int> (tlv_size));

    //  One Profile-2 AP Capability TLV.
    // tlv_size = create_prof_2_tlv(tlv_buff); // Data
    // tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_profile_2_ap_cap, tlv_buff, static_cast<unsigned int> (tlv_size));

    //  One BSS Configuration Request TLV with DPP attribute(s) for all supported radios of the Multi-AP Agent.
    tlv_size = create_bss_conf_req_tlv(tlv_buff); // Data
    EM_ASSERT_MSG_TRUE(tlv_size > 0, -1, "Failed to create BSS Configuration Request TLV");
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_bss_conf_req, tlv_buff, static_cast<unsigned int> (tlv_size));

    //  One AP HT Capabilities TLV for each radio that is capable of HT (Wi-Fi 4) operation.
    // tlv_size = create_ht_tlv(tlv_buff); // Data
    // tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_ht_cap, tlv_buff, static_cast<unsigned int> (tlv_size));

    // //  One AP VHT Capabilities TLV for each radio that is capable of VHT (Wi-Fi 5) operation.
    // tlv_size = create_vht_tlv(tlv_buff); // Data
    // tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_vht_cap, tlv_buff, static_cast<unsigned int> (tlv_size));

    // // NOTE: this CMDU is extended in R6 with additional TLVs for Wi-Fi 6/6E and Wi-Fi 7 capabilities.
    // //  One AP Wi-Fi 6 Capabilities TLV for each radio that is capable of HE (Wi-Fi 6) operation
    // tlv_size = create_wifi6_tlv(tlv_buff); // Data
    // tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_ap_wifi6_cap, tlv_buff, static_cast<unsigned int> (tlv_size));

    //  One AP Radio Advanced Capabilities TLV for each of the supported radios of the Multi-AP Agent
    std::vector<em_t *> em_radios;
    get_mgr()->get_all_em_for_al_mac(get_al_interface_mac(), em_radios);
    for (auto &em_radio : em_radios) {
        memset(tlv_buff, 0, sizeof(tlv_buff));
        tlv_size = em_radio->create_ap_radio_advanced_cap_tlv(tlv_buff);
        if (tlv_size > 0) {
            tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_ap_radio_advanced_cap, tlv_buff, static_cast<unsigned int>(tlv_size));
        }
    }
    em_radios.clear();

    //  If the Agent supports EHT (Wi-Fi 7) operation, one Wi-Fi 7 Agent Capabilities TLV.
    // tlv_size = create_wifi7_tlv(tlv_buff); // Data
    // tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_wifi7_agent_cap, tlv_buff, static_cast<unsigned int> (tlv_size));

    //  Zero or one EHT Operations TLV (see section 17.2.103)
    tlv_size = create_eht_operations_tlv(tlv_buff); // Data
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_eht_operations, tlv_buff, static_cast<unsigned int> (tlv_size));

    // End of message
    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    return static_cast<int> (len);
}

int em_configuration_t::create_bss_config_rsp_msg(uint8_t *buff, uint8_t dest_al_mac[ETH_ALEN], SSL_KEY* enrollee_nak, unsigned short msg_id)
{

    unsigned int len = 0;
    uint8_t tlv_buff[UINT16_MAX] = {0};
    int tlv_size = 0;

    memset(tlv_buff, 0, sizeof(tlv_buff));

    uint8_t *tmp = em_msg_t::add_1905_header(buff, &len, dest_al_mac, get_al_interface_mac(), em_msg_type_bss_config_rsp, msg_id);

    // One or more BSS config response tlv 17.2.85

    /* EasyMesh 5.3.8 Fronthaul BSS and Backhaul BSS configuration
    
    If a Multi-AP Controller receives a BSS Configuration Request message, it shall respond within one second with a BSS Configuration Response message including one or more BSS Configuration Response TLV(s), 
    each TLV containing one DPP Configuration Object with DPP Configuration Object attributes for the fronthaul BSS(s) and backhaul BSS(s) to be configured on the Enrollee Multi-AP Agent.
        
        - Each TLV has one DPP Configuration Object but there will be multiple TLVs in the BSS Configuration Response message.
    */
   
    em_mgr_t *em_mgr = get_mgr();
    EM_ASSERT_NOT_NULL(em_mgr, -1, "EM Manager is NULL, cannot create Agent List TLV");
    dm_easy_mesh_t *dm = em_mgr->get_first_dm();
    EM_ASSERT_NOT_NULL(dm, -1, "First DM is NULL, cannot create Agent List TLV");

    // Each DM in the list contains BSSs, not the current `get_data_model()` dm. 
    int dbg_dm_idx = 0;
    while (dm != NULL) {
        em_printfout("Creating BSS Config Response TLV for DM index: %d, Num BSS: %d", dbg_dm_idx++, dm->get_num_bss());
        for (unsigned int i = 0; i < dm->get_num_bss(); i++) {
            em_bss_info_t *bss_info = dm->get_bss_info(i);
            if (bss_info == nullptr) continue;
            em_printfout("-------------------------------------------------");
            std::string bssid_str = util::mac_to_string(bss_info->id.bssid);
            
            if (bss_info->id.haul_type == em_haul_type_max) {
                em_printfout("Skipping BSS ID: %s, haul type is max", bssid_str.c_str());
                continue;
            }

            if (bss_info->vap_mode == em_vap_mode_sta) {
                em_printfout("Skipping BSS (with RUID): %s, vap mode is STA", util::mac_to_string(bss_info->ruid.mac).c_str());
                continue;
            }
            
            em_printfout("Creating BSS Config Response TLV for BSS ID: %s", bssid_str.c_str());

            auto radio = dm->get_radio(bss_info->ruid.mac);
            if (!radio) continue;
            if (!radio->m_radio_info.enabled || !bss_info->enabled) {
                em_printfout("Skipping BSS ID: %s, radio or BSS is not enabled", bssid_str.c_str());
                continue;
            }

            tlv_size = create_bss_conf_resp_tlv(tlv_buff, bss_info, dest_al_mac, dm, enrollee_nak); // Data
            if (tlv_size < 0) {
                em_printfout("Failed to create BSS config response TLV for BSS ID: %s", bssid_str.c_str());
                continue;
            }
            em_printfout("BSS Config Response TLV created for BSS ID: %s, TLV size: %d", bssid_str.c_str(), tlv_size);
            tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_bss_conf_rsp, tlv_buff, static_cast<unsigned int> (tlv_size));
        }
        em_printfout("-------------------------------------------------");
        dm = em_mgr->get_next_dm(dm);
    }

    // Zero or One default 802.1Q settings tlv 17.2.49
    // Default 802.1Q settings TLV as used in Auto-Configuration right now
    memset(tlv_buff, 0, sizeof(em_8021q_settings_t));
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_dflt_8021q_settings, tlv_buff, sizeof(em_8021q_settings_t));

    // Zero or One traffic separation policy tlv 17.2.50
    tlv_size = create_traffic_separation_policy_tlv(tlv_buff); // Data
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_traffic_separation_policy, tlv_buff, static_cast<unsigned int> (tlv_size));

    // Zero or one Agent AP MLD Configuration TLV (see section 17.2.96)
    tlv_size = create_ap_mld_config_tlv(tlv_buff); // TLV
    tmp = em_msg_t::add_buff_element(tmp, &len, tlv_buff, static_cast<unsigned int> (tlv_size));

    // Zero or one Backhaul STA MLD Configuration TLV (see section 17.2.97)
    tlv_size = create_bsta_mld_config_tlv(tlv_buff); // TLV
    if (tlv_size > 0) {
        tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_bsta_mld_config, tlv_buff, static_cast<unsigned int> (tlv_size));
    }

    //Zero or one EHT Operations TLV (see section 17.2.103)
    tlv_size = create_eht_operations_tlv(tlv_buff); // Data
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_eht_operations, tlv_buff, static_cast<unsigned int> (tlv_size));

    // End of message
    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    return static_cast<int> (len);

}

int em_configuration_t::create_bss_config_res_msg(uint8_t *buff, uint8_t dest_al_mac[ETH_ALEN], unsigned short msg_id,
    const em_ap_mld_info_t *ap_mld_info_list, unsigned int num_ap_mld)
{
    unsigned int len = 0;
    uint8_t *tmp = buff;

    uint8_t tlv_buff[UINT16_MAX] = {0};
    int tlv_size = 0;

    tmp = em_msg_t::add_1905_header(tmp, &len, dest_al_mac, get_al_interface_mac(), em_msg_type_bss_config_res, msg_id);

    // One BSS Configuration Report TLV 17.2.75
    tlv_size = create_bss_config_rprt_tlv(tlv_buff); // TLV
    EM_ASSERT_MSG_TRUE(tlv_size > 0, -1, "Failed to create BSS Configuration Report TLV");
    tmp = em_msg_t::add_buff_element(tmp, &len, tlv_buff, static_cast<unsigned int> (tlv_size));

    // Zero or one Agent AP MLD Configuration TLV (see section 17.2.96)
    // The request's update may still be queued, so report the snapshot rather than the live model.
    em_ap_mld_info_t res_ap_mld[em_haul_type_max];
    unsigned int num_res_ap_mld = build_ap_mld_snapshot(ap_mld_info_list, num_ap_mld, res_ap_mld);
    tlv_size = create_ap_mld_config_tlv(tlv_buff, res_ap_mld, num_res_ap_mld); // TLV
    if (tlv_size > 0) {
        tmp = em_msg_t::add_buff_element(tmp, &len, tlv_buff, static_cast<unsigned int> (tlv_size));
    }
    // Zero or one Backhaul STA MLD Configuration TLV (see section 17.2.97)
    tlv_size = create_bsta_mld_config_tlv(tlv_buff); // TLV
    if (tlv_size > 0) {
        tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_bsta_mld_config, tlv_buff, static_cast<unsigned int> (tlv_size));
    }

    // Zero or one EHT Operations TLV (see section 17.2.103)
    tlv_size = create_eht_operations_tlv(tlv_buff); // Data
    if (tlv_size > 0) {
        tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_eht_operations, tlv_buff, static_cast<unsigned int> (tlv_size));
    }

    // End of message
    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    return static_cast<int> (len);

}

int em_configuration_t::create_agent_list_msg(uint8_t *buff, uint8_t dest_al_mac[ETH_ALEN])
{

    unsigned int len = 0;
    uint8_t *tmp = buff;
    uint8_t tlv_buff[UINT16_MAX] = {0};
    int tlv_size = 0;

    tmp = em_msg_t::add_1905_header(tmp, &len, dest_al_mac, get_al_interface_mac(), em_msg_type_agent_list,
                        get_mgr()->get_next_msg_id());

    // One Agent List TLV 17.2.77
    tlv_size = create_agent_list_tlv(tlv_buff); // Data
    EM_ASSERT_MSG_TRUE(tlv_size > 0, -1, "Failed to create Agent List TLV");
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_agent_list, tlv_buff, static_cast<unsigned int> (tlv_size));

    // End of message
    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    return static_cast<int> (len);
}

unsigned short em_configuration_t::create_error_code_tlv(unsigned char *buff, int val, mac_addr_t sta_mac)
{
    unsigned short len = 0;
    unsigned char *tmp = buff;

    //em_cmd_t *pcmd = get_current_cmd();
    //em_cmd_btm_report_params_t *btm_param = &pcmd->m_param.u.btm_report_params;

    memcpy(tmp, &val, sizeof(unsigned char));
    tmp += sizeof(unsigned char);
    len += static_cast<unsigned short int> (sizeof(unsigned char));

    if(sta_mac != NULL) {
        memcpy(tmp, sta_mac, sizeof(mac_address_t));
    } else {
        memset(tmp, 0, sizeof(mac_address_t));
    }
    
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned short int> (sizeof(mac_address_t));

    return len;
}

int em_configuration_t::create_bsta_radio_cap_tlv(uint8_t *buff)
{
    ASSERT_NOT_NULL(buff, -1, "%s:%d: Buffer is null\n", __func__, __LINE__);
    dm_easy_mesh_t *dm = get_data_model();
    ASSERT_NOT_NULL(dm, -1, "%s:%d: Data model is null\n", __func__, __LINE__);

    int len = 0;
    em_interface_name_t name;
    em_bh_sta_radio_cap_t *bsta_radio_cap = reinterpret_cast<em_bh_sta_radio_cap_t*>(buff);

    for (unsigned int j = 0; j < dm->get_num_bss(); j++) {
        auto* bss_info = dm->get_bss_info(j);
        if (!bss_info) continue;

        em_printfout("BSSID %s, vap_mode:%d, vap name: %s, haul type: %d",
            util::mac_to_string(bss_info->bssid.mac).c_str(), bss_info->vap_mode, bss_info->bssid.name,  bss_info->id.haul_type);

        if (bss_info->id.haul_type != em_haul_type_backhaul ||
            bss_info->vap_mode != em_vap_mode_sta) {
            continue;
        }
        memcpy(bsta_radio_cap->ruid, bss_info->ruid.mac, sizeof(mac_address_t));
        len = static_cast <int> (sizeof(mac_address_t) + sizeof(uint8_t)); // RUID + MAC present flag
        if (dm_easy_mesh_t::name_from_mac_address((reinterpret_cast<const mac_address_t*>(dm->get_ctl_mac())), name) == 0) {
            em_printfout("MAC address exists on this device.");
            memset(bsta_radio_cap->bsta_addr, 0, sizeof(mac_address_t));
        } else {
            em_printfout("MAC address not found on any interface.");
            memcpy(bsta_radio_cap->bsta_addr, bss_info->sta_mac, sizeof(mac_address_t));
        }
        bsta_radio_cap->bsta_mac_present = 1;
        len += static_cast <int> (sizeof(mac_address_t)); // BSTA MAC
        break;
    }
    if (len) {
        em_printfout("Backhaul STA Radio Capabilities TLV: BSTA: %s of rad: %s",
            util::mac_to_string(bsta_radio_cap->bsta_addr).c_str(),
            util::mac_to_string(bsta_radio_cap->ruid).c_str());
    }
    return len;
}

int em_configuration_t::create_bss_conf_req_tlv(uint8_t *buff)
{
    ASSERT_NOT_NULL(buff, -1, "%s:%d: Buffer is null\n", __func__, __LINE__);
    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "netRole", "mapAgent");
    cJSON_AddStringToObject(root, "wi-fi_tech", "map");
    std::string hostname;
    {
        constexpr size_t hostname_size = 256;
        char hostname_buffer[hostname_size];
        if (gethostname(hostname_buffer, hostname_size) == 0) {
            hostname = std::string(hostname_buffer);
        } else {
            em_printfout("Failed to get hostname: %s", strerror(errno));
            hostname = "EasyMeshAgentEnrollee";
        }
    }
    cJSON_AddStringToObject(root, "name", hostname.c_str());

    std::string dpp_config_req_obj_str = cjson_utils::stringify(root);
    cJSON_Delete(root);

    ec_connection_context_t* conn_ctx = get_ec_mgr().get_al_conn_ctx(NULL);
    ec_persistent_sec_ctx_t* sec_ctx = get_ec_mgr().get_sec_ctx();

    EM_ASSERT_NOT_NULL(conn_ctx, -1, "Connection context is NULL, cannot create BSS Configuration Request TLV");
    EM_ASSERT_NOT_NULL(sec_ctx, -1, "Security context is NULL, cannot create BSS Configuration Request TLV");

    uint16_t nak_len = static_cast<uint16_t>(BN_num_bytes(conn_ctx->prime) * 2);
    scoped_ec_point public_nak(em_crypto_t::get_pub_key_point(sec_ctx->net_access_key));
    EM_ASSERT_NOT_NULL(public_nak, -1, "Public NAK is NULL, cannot create BSS Configuration Request TLV");
    
    scoped_ec_group group(em_crypto_t::get_key_group(sec_ctx->net_access_key));
    EM_ASSERT_NOT_NULL(group.get(), -1,"Failed to get elliptic curve group from network access key");

    scoped_buff encoded_nak(ec_crypto::encode_ec_point(group.get(), public_nak.get()));
    EM_ASSERT_NOT_NULL(encoded_nak.get(), -1, "Failed to encode public NAK to buffer");

    uint16_t tls_group_id = ec_crypto::get_tls_group_id_from_ec_group(group.get());
    EM_ASSERT_MSG_TRUE(tls_group_id != UINT16_MAX, -1, "Failed to get TLS group ID from EC group");

    size_t attribs_len = 0;
    uint8_t* attribs = NULL;
    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_dpp_config_req_obj, dpp_config_req_obj_str);
    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_init_proto_key, nak_len, encoded_nak.get());
    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_finite_cyclic_group, SWAP_LITTLE_ENDIAN(tls_group_id));

    memcpy(buff, attribs, attribs_len);
    free(attribs); 

    return static_cast<int>(attribs_len);
}

int em_configuration_t::create_agent_list_tlv(uint8_t *buff) {


    em_mgr_t *em_mgr = get_mgr();
    EM_ASSERT_NOT_NULL(em_mgr, -1, "EM Manager is NULL, cannot create Agent List TLV");
    dm_easy_mesh_t *dm = em_mgr->get_first_dm();
    EM_ASSERT_NOT_NULL(dm, -1, "First DM is NULL, cannot create Agent List TLV");

    /* EasyMesh 17.2.77
    - Num_Agents: 
        - MAC Address
        - Multi-AP Profile
        - Security
    */

    em_agent_list_t *agent_list = reinterpret_cast<em_agent_list_t *>(buff);
    agent_list->num_agents = 0;

    uint8_t* agent_obj_buff = buff + sizeof(em_agent_list_t);

    size_t tlv_size = sizeof(em_agent_list_t);

    while (dm != NULL) {
        // 
        em_agent_list_agent_t *agent_obj = reinterpret_cast<em_agent_list_agent_t *>(agent_obj_buff);
        memset(agent_obj, 0, sizeof(em_agent_list_agent_t));

        em_profile_type_t profile = dm->get_device()->m_device_info.profile;
        uint8_t* al_mac = dm->get_agent_al_interface_mac();

        // Double check that all of these values are actually correct given that stuff can be set weird in UWM
        memcpy(agent_obj->agent_mac, al_mac, ETH_ALEN);
        agent_obj->multi_ap_profile = static_cast<uint8_t>(profile);
        agent_obj->security = 0x01; // ALl UWM agents support 1905-layer security

        agent_list->num_agents++;

        agent_obj_buff += sizeof(em_agent_list_agent_t);
        tlv_size += sizeof(em_agent_list_agent_t);
        dm = em_mgr->get_next_dm(dm);
    }

    return static_cast<int>(tlv_size);
}


int em_configuration_t::create_bss_conf_resp_tlv(uint8_t *buff, em_bss_info_t *bss_info, uint8_t dest_al_mac[ETH_ALEN], dm_easy_mesh_t *dm, SSL_KEY* enrollee_nak)
{

    EM_ASSERT_NOT_NULL(buff, -1, "Buffer is NULL, cannot create BSS Configuration Response TLV");
    EM_ASSERT_NOT_NULL(bss_info, -1, "BSS info is NULL, cannot create BSS Configuration Response TLV");

    /* EasyMesh 5.3.8 Fronthaul BSS and Backhaul BSS configuration
    
    If a Multi-AP Controller receives a BSS Configuration Request message, it shall respond within one second with a BSS Configuration Response message including one or more BSS Configuration Response TLV(s), 
    each TLV containing one DPP Configuration Object with DPP Configuration Object attributes for the fronthaul BSS(s) and backhaul BSS(s) to be configured on the Enrollee Multi-AP Agent.
        
        - Each TLV has one DPP Configuration Object but there will be multiple TLVs in the BSS Configuration Response message.
    */

    std::string bssid_mac = util::mac_to_string(bss_info->bssid.mac);

    ec_manager_t &ec_mgr = get_ec_mgr();
    ec_persistent_sec_ctx_t* sec_ctx = ec_mgr.get_sec_ctx();
    EM_ASSERT_NOT_NULL(sec_ctx, -1, "Security context is NULL, cannot create BSS Configuration Response objects");

    // false for is_sta_response, false for tear_down_bss
    scoped_cjson bss_config_obj(create_bss_dpp_response_obj(bss_info, false, false, dm));

    EM_ASSERT_NOT_NULL(bss_config_obj.get(), -1, "Failed to create BSS DPP Configuration Object for BSS ID: %s", bssid_mac.c_str());

    bool is_backhaul = bss_info->id.haul_type == em_haul_type_backhaul;

    /*
    The DPP connector created here is used for station onboarding to the BSS.
    */
    dpp_config_obj_type_e dpp_conf_obj_type = dpp_config_obj_type_e::dpp_config_obj_none;
    if (is_backhaul) {
        dpp_conf_obj_type = dpp_config_obj_type_e::dpp_config_obj_backhaul_bss;
    } else {
        // Assume all other haul types are fronthaul
        dpp_conf_obj_type = dpp_config_obj_type_e::dpp_config_obj_fbss_ap;
    }

    // finalize_dpp_config_obj modifies the object in-place and returns the same pointer
    // Use release() to transfer ownership and avoid double-free
    scoped_cjson final_config_obj(ec_ctrl_configurator_t::finalize_dpp_config_obj(bss_config_obj.release(), dpp_conf_obj_type, sec_ctx, enrollee_nak));

    // DEBUG
    em_printfout("Created BSS DPP Configuration Object for BSSID: %s, haul type: %s",
                 bssid_mac.c_str(),
                 is_backhaul ? "Backhaul" : "Fronthaul");
    em_printfout("%s", cjson_utils::stringify(final_config_obj.get(), false).c_str());

    std::string json_string = cjson_utils::stringify(final_config_obj.get(), true);

    EM_ASSERT_MSG_TRUE(json_string.length() > 0, -1, "Failed to stringify BSS DPP Configuration Object for BSS ID: %s", bssid_mac.c_str());

    memcpy(buff, json_string.c_str(), json_string.length());

    return static_cast<int>(json_string.length());
}

int em_configuration_t::compute_keys(unsigned char *remote_pub, unsigned short pub_len, unsigned char *local_priv, unsigned short priv_len)
{
    unsigned char *secret;
    unsigned short secret_len;
    unsigned char  *addr[3];
    size_t length[3];
    unsigned char  dhkey[SHA256_MAC_LEN];
    unsigned char  kdk  [SHA256_MAC_LEN];
    unsigned char keys[WPS_AUTHKEY_LEN + WPS_KEYWRAPKEY_LEN + WPS_EMSK_LEN];
    char str[] = "Wi-Fi Easy and Secure Key Derivation";

    // first compute keys
    if (compute_secret(&secret, &secret_len, remote_pub, pub_len, local_priv, priv_len) != 1) {
        printf("%s:%d: Shared secret computation failed\n", __func__, __LINE__);
        return -1;
    }

    //printf("%s:%d: Secret Key:\n", __func__, __LINE__);
    //util::print_hex_dump(secret_len, secret);

    addr[0] = secret;
    length[0] = static_cast<size_t> (secret_len);

    if (compute_digest(1, addr, length, dhkey) != 1) {
        OPENSSL_free(secret);
        printf("%s:%d: Hash key computation failed\n", __func__, __LINE__);
        return -1;
    }

    addr[0] = get_e_nonce();
    addr[1] = get_e_mac();
    addr[2] = get_r_nonce();
    length[0] = sizeof(em_nonce_t);
    length[1] = sizeof(mac_address_t);
    length[2] = sizeof(em_nonce_t);

    //printf("%s:%d: e-nonce:\n", __func__, __LINE__);
    //util::print_hex_dump(length[0], addr[0]);
    
    //printf("%s:%d: e-mac:\n", __func__, __LINE__);
    //util::print_hex_dump(length[1], addr[1]);
    
    //printf("%s:%d: r-nonce:\n", __func__, __LINE__);
    //util::print_hex_dump(length[2], addr[2]);
    
    if (compute_kdk(dhkey, SHA256_MAC_LEN, 3, addr, length, kdk) != 1) {
        OPENSSL_free(secret);
        printf("%s:%d: kdk computation failed\n", __func__, __LINE__);
        return -1;
    }

    //printf("%s:%d: kdk:\n", __func__, __LINE__);
    //util::print_hex_dump(SHA256_MAC_LEN, kdk);
    if (derive_key(kdk, NULL, 0, str, keys, sizeof(keys)) != 1) {
        OPENSSL_free(secret);
        printf("%s:%d: key derivation failed\n", __func__, __LINE__);
        return -1;
    }

    memcpy(m_auth_key, keys, WPS_AUTHKEY_LEN);
    memcpy(m_key_wrap_key, keys + WPS_AUTHKEY_LEN, WPS_KEYWRAPKEY_LEN);
    memcpy(m_emsk, keys + WPS_AUTHKEY_LEN + WPS_KEYWRAPKEY_LEN, WPS_EMSK_LEN);

    //printf("%s:%d: Encrypt/Decrypt Key:\n", __func__, __LINE__);
    //util::print_hex_dump(WPS_EMSK_LEN, m_emsk);

    OPENSSL_free(secret);
    return 1;
}

int em_configuration_t::create_autoconfig_wsc_m2_msg(unsigned char *buff, unsigned short msg_id)
{
    unsigned short  msg_type = em_msg_type_autoconf_wsc;
    int len = 0;
    bool is_m2_present = false;
    unsigned int i, num_hauls = em_haul_type_max;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    unsigned short sz = 0;
    unsigned short type = htons(ETH_P_1905);
    dm_radio_t *radio;
    dm_easy_mesh_t *dm;
    unsigned int ext_len = 0;
    em_ap_mld_info_t m2_ap_mld_info[em_haul_type_max];
    unsigned int num_m2_ap_mld = 0;
    bool add_bsta_mld_tlv = false;
    em_bsta_mld_info_t bsta_mld_config = {};

    radio = get_radio_from_dm();

    dm = get_data_model();

    // first compute keys
    if (compute_keys(get_e_public(), static_cast<short unsigned int> (get_e_public_len()), get_r_private(), static_cast<short unsigned int> (get_r_private_len())) != 1) {
        em_printfout("%s:%d: Keys computation failed\n", __func__, __LINE__);
        return 0;
    }

    memcpy(tmp, const_cast<unsigned char *> (get_peer_mac()), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<int> (sizeof(mac_address_t));
    
    memcpy(tmp, get_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<int> (sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(msg_id);
    cmdu->last_frag_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<int> (sizeof(em_cmdu_t));

    // One AP Radio Identifier tlv 17.2.3
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_radio_id;
    memcpy(tlv->value, get_radio_interface_mac(), sizeof(mac_address_t));
    tlv->len = htons(sizeof(mac_address_t));
    
    tmp += (sizeof(em_tlv_t) + sizeof(mac_address_t));
    len += static_cast<int> (sizeof(em_tlv_t) + sizeof(mac_address_t));

    // Add as many wsc tlv in M2 as number of BSS associated with this radio
    if (radio && radio->m_radio_info.number_of_bss < num_hauls) {
        num_hauls = radio->m_radio_info.number_of_bss;
        em_printfout("Adjusting number of hauls to: %d", num_hauls);
    } else if (!radio) {
        em_printfout("Radio is NULL for WSC haul type TLV creation");
        num_hauls = 0;
    }

    for (i = 0; i < num_hauls; i++) {
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_wsc;
        sz = create_m2_msg(tlv->value, static_cast<em_haul_type_t> (i));
        if (sz == 0) {
            em_printfout("skipping M2 for haul_type: %d as it's disable, Return value: %d", i, sz);
            continue;
        }
        // is_m2_present will be true only if atleast one M2 is created.
        is_m2_present = true;
        tlv->len = htons(sz);
        tmp += (sizeof(em_tlv_t) + sz);
        len += static_cast<int> (sizeof(em_tlv_t) + sz);
        // Build the AP MLD for this M2 only; the DM is updated from the agent's reply.
        if ((num_m2_ap_mld < em_haul_type_max) &&
            dm->build_ap_mld_for_haul(static_cast<em_haul_type_t>(i), &m2_ap_mld_info[num_m2_ap_mld])) {
            num_m2_ap_mld++;
        }
    }

    if(is_m2_present == false) {
        // M2 not present for corresponding M1, hence returning.
        em_printfout("Autoconfiguration skipped because no M2 is present. Return value: %d", sz);
        return 0;
    }

    add_bsta_mld_tlv = dm->update_bsta_mld_config(bsta_mld_config);

    // ap mld tlv 17.2.96
    // Add AP MLD Configuration TLV
    if (num_m2_ap_mld > 0) {
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
	    tlv->type = em_tlv_type_ap_mld_config;
	    sz = static_cast<short unsigned int> (create_ap_mld_config_tlv(tlv->value, m2_ap_mld_info, num_m2_ap_mld));
	    tlv->len = htons(sz);

	    tmp += (sizeof(em_tlv_t) + sz);
	    len += static_cast<int>(sizeof(em_tlv_t) + sz);
    }

    // Backhaul STA MLD Configuration TLV 17.2.97
    if (add_bsta_mld_tlv) {
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        sz = static_cast<short unsigned int> (create_bsta_mld_config_tlv(tlv->value, &bsta_mld_config));
        if (sz != 0) {
            tlv->type = em_tlv_type_bsta_mld_config;
            tlv->len = htons(sz);

            tmp += sizeof(em_tlv_t) + sz;
            len += static_cast<int> (sizeof(em_tlv_t) + sz);
        } else {
            em_printfout("Skipping empty Backhaul STA MLD Configuration TLV");
        }
    }

    // Extension may write up to EM_EXT_TLVS_MAX_LEN bytes; make sure that and EOM fit
    if ((static_cast<size_t> (len) + EM_EXT_TLVS_MAX_LEN + sizeof(em_tlv_t)) > MAX_EM_BUFF_SZ * em_haul_type_max) {
        em_printfout("No space for extension TLVs, len: %d", len);
        return -1;
    }
    ext_len = em_get_ext_hooks()->append_tlvs(em_msg_type_autoconf_wsc, tmp);
    if (ext_len > EM_EXT_TLVS_MAX_LEN) {
        em_printfout("Extension TLVs too long: %u", ext_len);
        return -1;
    }
    tmp += ext_len;
    len += static_cast<int> (ext_len);

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<int> (sizeof (em_tlv_t));

    return len;

}

int em_configuration_t::create_autoconfig_wsc_m1_msg(unsigned char *buff, size_t buff_sz, unsigned char *dst)
{
    unsigned short  msg_type = em_msg_type_autoconf_wsc;
    int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    unsigned short sz = 0;
    unsigned short type = htons(ETH_P_1905);

    memcpy(tmp, const_cast<unsigned char *> (dst), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<int> (sizeof(mac_address_t));

    memcpy(tmp, get_current_cmd()->get_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<int> (sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<int> (sizeof(em_cmdu_t));

    // AP radio basic capabilities 17.2.7
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_ap_radio_basic_cap;
    sz = static_cast<short unsigned int> (create_ap_radio_basic_cap(tlv->value));
    tlv->len = htons(sz);

    tmp += (sizeof(em_tlv_t) + sz);
    len += static_cast<int> (sizeof(em_tlv_t) + sz);

    // One wsc tlv containing M1
    tlv = reinterpret_cast<em_tlv_t *>(tmp);
    tlv->type = em_tlv_type_wsc;
    sz = static_cast<short unsigned int> (create_m1_msg(tlv->value));
    tlv->len = htons(sz);

    tmp += (sizeof(em_tlv_t) + sz);
    len += static_cast<int> (sizeof(em_tlv_t) + sz);

    m_m1_length = sz;
    memcpy(m_m1_msg, const_cast<unsigned char *> (tlv->value), m_m1_length);
    
    // One profile 2 AP capability tlv 17.2.48
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_profile_2_ap_cap;
    tlv->len = htons(sizeof(em_profile_2_ap_cap_t));

    tmp += (sizeof(em_tlv_t) + sizeof(em_profile_2_ap_cap_t));
    len += static_cast<int> (sizeof(em_tlv_t) + sizeof(em_profile_2_ap_cap_t)); 

    // One AP radio advanced capability tlv 17.2.52
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_ap_radio_advanced_cap;
    tlv->len = htons(sizeof(em_ap_radio_advanced_cap_t));

    tmp += (sizeof(em_tlv_t) + sizeof(em_ap_radio_advanced_cap_t));
    len += static_cast<int> (sizeof(em_tlv_t) + sizeof(em_ap_radio_advanced_cap_t));

    // One Vendor (Airties) Device Info TLV
    /* Two headers are reserved: this TLV's own and the end of message TLV below. */
    size_t reserved = static_cast<size_t> (len) + 2 * sizeof(em_tlv_t);
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    sz = (buff_sz > reserved) ? static_cast<short unsigned int> (
             create_airties_device_info_tlv(tlv->value, buff_sz - reserved)) : 0;
    /* Emit nothing when Airties Device Info TLV is dropped. */
    if (sz > 0) {
        tlv->type = em_tlv_type_vendor_specific;
        tlv->len = htons(sz);

        tmp += (sizeof(em_tlv_t) + sz);
        len += static_cast<int> (sizeof(em_tlv_t) + sz);
    }

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<int> (sizeof(em_tlv_t));

    return len;
}

int em_configuration_t::create_autoconfig_resp_msg(unsigned char* buff, em_freq_band_t band, unsigned char* dst, unsigned short msg_id, em_dpp_chirp_value_t* chirp, size_t hash_len, bool peer_is_emplus)
{
    unsigned short  msg_type = em_msg_type_autoconf_resp;
    int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    em_enum_type_t profile;
    em_ctrl_cap_t   ctrl_cap;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    em_service_type_t   service_type = get_service_type();
    unsigned char registrar = 0;
    unsigned int ext_len = 0;

    memcpy(tmp, const_cast<unsigned char *>(dst), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<int> (sizeof(mac_address_t));

    memcpy(tmp, const_cast<unsigned char *> (get_al_interface_mac()), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += static_cast<int> (sizeof(unsigned short));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(msg_id);
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<int> (sizeof(em_cmdu_t));

    //6-24—SupportedRole TLV
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_supported_role;
    tlv->len = htons(sizeof(unsigned char));
    memcpy(&tlv->value, &registrar, sizeof(unsigned char));

    tmp += (sizeof (em_tlv_t) + 1);
    len += static_cast<int> (sizeof (em_tlv_t) + 1);

    //6-25—supported freq_band TLV
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_supported_freq_band;
    tlv->len = htons(sizeof(unsigned char));
    memcpy(&tlv->value, &band, sizeof(unsigned char));

    tmp += (sizeof (em_tlv_t) + 1);
    len += static_cast<int> (sizeof (em_tlv_t) + 1);

    // supported service tlv 17.2.1
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_supported_service;
    if (peer_is_emplus) {
        tlv->len = htons(3);
        tlv->value[0] = 2;
        tlv->value[1] = static_cast<unsigned char>(em_service_type_ctrl);
        tlv->value[2] = static_cast<unsigned char>(em_service_type_emplus_ctrl);
        tmp += (sizeof(em_tlv_t) + 3);
        len += static_cast<int>(sizeof(em_tlv_t) + 3);
    } else {
        tlv->len = htons(sizeof(em_enum_type_t) + 1);
        tlv->value[0] = 1;
        memcpy(&tlv->value[1], &service_type, sizeof(em_enum_type_t));
        tmp += (sizeof(em_tlv_t) + sizeof(em_enum_type_t) + 1);
        len += static_cast<int>(sizeof(em_tlv_t) + sizeof(em_enum_type_t) + 1);
    }

    // 1905 layer security capability tlv 17.2.67
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_1905_layer_security_cap;
    tlv->len = htons(sizeof(em_ieee_1905_security_cap_t));
    memcpy(tlv->value, get_ieee_1905_security_cap(), sizeof(em_ieee_1905_security_cap_t));

    tmp += (sizeof(em_tlv_t) + sizeof(em_ieee_1905_security_cap_t));
    len += static_cast<int> (sizeof(em_tlv_t) + sizeof(em_ieee_1905_security_cap_t));

    // One multiAP profile tlv 17.2.47
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_profile;
    tlv->len = htons(sizeof(em_enum_type_t));
    profile = em_profile_type_3;
    memcpy(tlv->value, &profile, sizeof(em_enum_type_t));

    tmp += (sizeof(em_tlv_t) + sizeof(em_enum_type_t));
    len += static_cast<int> (sizeof(em_tlv_t) + sizeof(em_enum_type_t));

    // One controller capability tlv 17.2.94
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_ctrl_cap;
    tlv->len = htons(sizeof(em_ctrl_cap_t));
    memset(&ctrl_cap, 0, sizeof(em_ctrl_cap_t));;
    ctrl_cap.early_ap_capability = 1;
    memcpy(tlv->value, &ctrl_cap, sizeof(em_ctrl_cap_t));

    tmp += (sizeof(em_tlv_t) + sizeof(em_ctrl_cap_t));
    len += static_cast<int> (sizeof(em_tlv_t) + sizeof(em_ctrl_cap_t));

    // Zero or one DPP Chirp Value TLV (see section 17.2.83).
    if (chirp) {
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_dpp_chirp_value;
        tlv->len = htons(static_cast<unsigned short int>(sizeof(em_dpp_chirp_value_t) + hash_len));
        memcpy(tlv->value, chirp, sizeof(em_dpp_chirp_value_t) + hash_len);

        tmp += (sizeof(em_tlv_t) + sizeof(em_dpp_chirp_value_t) + hash_len);
        len += static_cast<int> (sizeof(em_tlv_t) + sizeof(em_dpp_chirp_value_t) + hash_len);
    }

    // Extension may write up to EM_EXT_TLVS_MAX_LEN bytes; make sure that and EOM fit
    if ((static_cast<size_t> (len) + EM_EXT_TLVS_MAX_LEN + sizeof(em_tlv_t)) > MAX_EM_BUFF_SZ) {
        em_printfout("No space for extension TLVs, len: %d", len);
        return -1;
    }
    ext_len = em_get_ext_hooks()->append_tlvs(em_msg_type_autoconf_resp, tmp);
    if (ext_len > EM_EXT_TLVS_MAX_LEN) {
        em_printfout("Extension TLVs too long: %u", ext_len);
        return -1;
    }
    tmp += ext_len;
    len += static_cast<int> (ext_len);

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<int> (sizeof (em_tlv_t));

    return len;

}

bool em_configuration_t::send_autoconf_search_resp_ext_chirp(em_dpp_chirp_value_t *chirp, size_t len, uint8_t dest_mac[ETH_ALEN], unsigned short msg_id, bool peer_is_emplus)
{
    uint8_t buff[4096] = {0};
    // `len` is the total allocation size of `chirp` (sizeof(em_dpp_chirp_value_t) + hash payload).
    // create_autoconfig_resp_msg expects only the hash payload length, so strip the header.
    size_t hash_len = (len > sizeof(em_dpp_chirp_value_t)) ? (len - sizeof(em_dpp_chirp_value_t)) : 0;
    int msg_len = create_autoconfig_resp_msg(buff, get_band(), dest_mac, msg_id, chirp, hash_len, peer_is_emplus);
    if (msg_len < 0) {
        em_printfout("Failed to create Autoconf Search Response (extended)");
        return false;
    }

    if (send_frame(buff, static_cast<unsigned int>(msg_len)) < 0) {
        em_printfout("Failed to send Autoconf Search Response (extended)");
        return false;
    }
    em_printfout("Sent Autoconf Search Response (extended)");
    return true;
}

bool em_configuration_t::send_autoconf_search_ext_chirp(em_dpp_chirp_value_t *chirp, size_t hash_len)
{
    unsigned char buff[4096] = {0};
    int len = 0;
    /* hash_len arg is actually the full chirp TLV-value size from ec_util::create_dpp_chirp_tlv */
    size_t chirp_hash_len = chirp ? ((hash_len > sizeof(em_dpp_chirp_value_t))
                                     ? (hash_len - sizeof(em_dpp_chirp_value_t)) : 0): 0;
    len = create_autoconfig_search_msg(buff, chirp, chirp_hash_len);
    if (len < 0) {
        em_printfout("Failed to create autoconf search ext chirp msg");
        return false;
    }

    // Send the message
    if (send_frame(buff, static_cast<unsigned int>(len)) < 0) {
        em_printfout("Failed to send autoconf search ext chirp msg");
        return false;
    }
    em_printfout("Sent Autoconf Search (extended chirp)");
    return true;
}

int em_configuration_t::create_autoconfig_search_msg(unsigned char *buff, em_dpp_chirp_value_t *chirp, size_t hash_len)
{
    unsigned int len = 0;
    uint8_t *tmp = buff;
    mac_address_t multi_addr = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x13};

    tmp = em_msg_t::add_1905_header(tmp, &len, multi_addr, get_al_interface_mac(), em_msg_type_autoconf_search,
                        get_mgr()->get_next_msg_id());

    // One 1905.1 AL MAC address type TLV (table 6-8)
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_al_mac_address, get_al_interface_mac(), sizeof(mac_address_t));

    // One SearchedRole TLV (see Table 6-22)
    // Registrar == 0x00, 0x01 - 0xFF reserved
    uint8_t role = 0;
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_searched_role, &role, sizeof(role));

    // One AutoconfigFreqBand TLV (see Table 6-23)
    uint8_t band = static_cast<uint8_t>(get_band());
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_autoconf_freq_band,
                        &band, sizeof(band));

    // Extended fields
    // Zero or one SupportedService TLV (see section 17.2.1).
    if (get_data_model()->get_device_info()->is_emplus_agent) {
        uint8_t service[3] = {2, static_cast<uint8_t>(get_service_type()), static_cast<uint8_t>(em_service_type_emplus_agent)};
        tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_supported_service, service, sizeof(service));
    } else {
        uint8_t service[2] = {1, static_cast<uint8_t>(get_service_type())};
        tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_supported_service, service, sizeof(service));
    }

    // Zero or one SearchedService TLV (see section 17.2.2).
    // 0x00: Controller, 0x01 - 0xFF reserved
    uint8_t searched_service[2] = {1, em_service_type_ctrl};
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_searched_service, searched_service, sizeof(searched_service));

    // One Multi-AP Profile TLV (see section 17.2.47).
    uint8_t profile = static_cast<uint8_t>(get_profile_type());
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_profile, &profile, sizeof(profile));

    // Zero or One DPP Chirp TLV (section 17.2.83)
    if (chirp) {
        tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_dpp_chirp_value, reinterpret_cast<uint8_t*>(chirp), static_cast<unsigned int>(sizeof(em_dpp_chirp_value_t) + hash_len));
    }

    // OEM
    tmp = em_msg_t::add_eom_tlv(tmp, &len);
    return static_cast<int>(len);
}

int em_configuration_t::handle_wsc_m2(unsigned char *buff, unsigned int len, unsigned int index)
{
    data_elem_attr_t    *attr;
    int ret = 0;
    unsigned int tmp_len;
    unsigned short id;

    em_printfout("Parsing m2 message, index: %d, len: %d", index, len);

    if (index >= em_haul_type_max) {
        em_printfout("Invalid haul index %u", index);
        return -1;
    }
    if (len < 12 || len - 12 > sizeof(m_m2_msg)) {
        em_printfout("Invalid M2 message length %u", len);
        return -1;
    }
    m_m2_length = len - 12;
    memcpy(m_m2_msg, buff, m_m2_length);
    
    attr = reinterpret_cast<data_elem_attr_t *> (buff); tmp_len = len;

    while (tmp_len > 0) {
        if (tmp_len < sizeof(data_elem_attr_t)) {
            em_printfout("Incomplete WSC attribute header");
            return -1;
        }
        unsigned int attr_len = static_cast<unsigned int>(htons(attr->len));
        if (attr_len > tmp_len - sizeof(data_elem_attr_t)) {
            em_printfout("Attribute length %u exceeds remaining payload %u",
                        attr_len, tmp_len - static_cast<unsigned int>(sizeof(data_elem_attr_t)));
            return -1;
        }

        id = htons(attr->id);
        if ((id == attr_id_msg_type && attr_len != 1) ||
             (id == attr_id_registrar_nonce && attr_len != sizeof(em_nonce_t)) ||
             (id == attr_id_public_key && attr_len != DH_KEY_SZ) ||
             (id == attr_id_authenticator && attr_len != AUTHENTICATOR_LEN)) {
             em_printfout("Invalid length %u for WSC attribute %u", attr_len, id);
             return -1;
        }

        if (id == attr_id_version) {
        } else if (id == attr_id_msg_type) {
            if (attr->val[0] != em_wsc_msg_type_m2) {
                return -1;
            }
        } else if (id == attr_id_registrar_nonce) {
            if(!set_r_nonce(attr->val, htons(attr->len))) {
                em_printfout("Invalid nonce:%d", htons(attr->len));
                return -1;
            }
        } else if (id == attr_id_public_key) {
            if(!set_r_public(attr->val, htons(attr->len))) {
                em_printfout("Invalid public key:%d", htons(attr->len));
                return -1;
            }
        } else if (id == attr_id_encrypted_settings) {
            if (attr_len < 2 * AES_BLOCK_SIZE ||
                attr_len > sizeof(m_m2_encrypted_settings[index]) ||
                (attr_len - AES_BLOCK_SIZE) % AES_BLOCK_SIZE != 0) {
                em_printfout("Invalid encrypted settings length %u", attr_len);
                return -1;
            }
            memcpy(&m_m2_encrypted_settings[index][0], attr->val, htons(attr->len));
            m_m2_encrypted_settings_len[index] = htons(attr->len);
            //em_printfout("Copied encrypted setting[%d] len:%d", index, htons(attr->len));
        } else if (id == attr_id_authenticator) {
            memcpy(m_m2_authenticator[index], attr->val, htons(attr->len));
        }

        tmp_len -= static_cast<unsigned int> (sizeof(data_elem_attr_t) + htons(attr->len));
        attr = reinterpret_cast<data_elem_attr_t *>(reinterpret_cast<unsigned char *> (attr) + sizeof(data_elem_attr_t) + htons(attr->len));
    }

    return ret;

}

int em_configuration_t::handle_wsc_m1(unsigned char *buff, unsigned int len)
{
    data_elem_attr_t    *attr;
    int ret = 0;
    unsigned int tmp_len;
    unsigned short id;
    mac_addr_str_t mac_str;
    em_device_info_t    dev_info = {};
    dm_easy_mesh_t *dm;
    em_freq_band_t  band;
    dm_radio_t *radio;
    unsigned int found = 0, i  = 0;
    uint16_t attr_len = 0;

	dm = get_data_model();
	memset(&dev_info, 0, sizeof(em_device_info_t));

	for (i = 0; i < dm->m_num_radios; i++) {
		radio = dm->get_radio(i);
		if (memcmp(radio->get_radio_interface_mac(), get_radio_interface_mac(), sizeof(mac_address_t)) != 0) {
			continue;
		}
		found++;
		break;
	}

	if (found == 0) {
		printf("%s:%d Failed to find the radio\n", __func__, __LINE__);
		return -1;
	}
    if (len > sizeof(m_m1_msg)) {
        em_printfout("Invalid M1 message length %u", len);
        return -1;
    }
    m_m1_length = len;
    memcpy(m_m1_msg, buff, m_m1_length);
    
    attr = reinterpret_cast<data_elem_attr_t *> (buff); tmp_len = len;

    while (tmp_len > 0) {

        id = htons(attr->id);
        if (id == attr_id_version) {
        } else if (id == attr_id_msg_type) {
            if (attr->val[0] != em_wsc_msg_type_m1) {
                return -1;
            }
        } else if (id == attr_id_uuid_e) {
            if(!set_e_uuid(attr->val, htons(attr->len))) {
                em_printfout("Invalid enrollee uuid:%d", htons(attr->len));
                return -1;
            }
            //printf("%s:%d: enrollee uuid length:%d\n", __func__, __LINE__, htons(attr->len));
        } else if (id == attr_id_mac_address) {
            set_e_mac(attr->val);
            dm_easy_mesh_t::macbytes_to_string(attr->val, mac_str);
            //printf("%s:%d: enrollee mac address:%s\n", __func__, __LINE__, mac_str);
        } else if (id == attr_id_enrollee_nonce) {
            if(!set_e_nonce(attr->val, htons(attr->len))) {
                em_printfout("Invalid enrollee nonce:%d", htons(attr->len));
                return -1;
            }
            //printf("%s:%d: enrollee nonce length:%d\n", __func__, __LINE__, htons(attr->len));
        } else if (id == attr_id_public_key) {
            if(!set_e_public(attr->val, htons(attr->len))) {
                em_printfout("Invalid enrollee public key:%d", htons(attr->len));
                return -1;
            }
            //printf("%s:%d: enrollee public key length:%d\n", __func__, __LINE__, htons(attr->len));
        } else if (id == attr_id_auth_type_flags) {
            uint16_t auth_flags = 0;
            memcpy(&auth_flags, attr->val, sizeof(uint16_t));
            auth_flags = ntohs(auth_flags);
            std::vector<std::string> akms = convert_wps_authtype_to_akm_strings(auth_flags);
            em_printfout("Recieved AKMs: (0x%04x)", auth_flags);
            for (auto &akm : akms) {
                printf(" %s", akm.c_str());
            }
            printf("\n");
            if (akms.size() > 0) {
                for (unsigned int i = 0; i < radio->get_radio_info()->number_of_bss; i++) {
                    em_bss_info_t* bss_info = dm->get_bss_info(i);
                    if (bss_info != NULL) {
                        bss_info->num_fronthaul_akms = static_cast<uint8_t>(akms.size());
                        bss_info->num_backhaul_akms = static_cast<uint8_t>(akms.size());
                        em_printfout("BSS %u, Set %zu FH AKMs, Set %zu BH AKMs", i, akms.size(), akms.size());
                        for (size_t i = 0; i < akms.size(); i++){
                            snprintf(bss_info->fronthaul_akm[i], sizeof(em_short_string_t), "%s", akms[i].c_str());
                            snprintf(bss_info->backhaul_akm[i], sizeof(em_short_string_t), "%s", akms[i].c_str());
                        }
                    }
                }
			    dm->set_db_cfg_param(db_cfg_type_bss_list_update, "");
            }
        } else if (id == attr_id_encryption_type_flags) {
        } else if (id == attr_id_conn_type_flags) {
        } else if (id == attr_id_cfg_methods) {
        } else if (id == attr_id_wifi_wsc_state) {
        } else if (id == attr_id_manufacturer) {
            attr_len = htons(attr->len);
            if (attr_len >= sizeof(dev_info.manufacturer)) {
                em_printfout("Invalid manufacturer length %u", attr_len);
                return -1;
            }
            memcpy(dev_info.manufacturer, attr->val, attr_len);
            dev_info.manufacturer[attr_len] = '\0';
            set_manufacturer(dev_info.manufacturer);
            //printf("%s:%d: Manufacturer:%s\n", __func__, __LINE__, dev_info.manufacturer);
            dm->set_db_cfg_param(db_cfg_type_device_list_update, "");
        } else if (id == attr_id_model_name) {
            attr_len = htons(attr->len);
            if (attr_len >= sizeof(dev_info.manufacturer_model)) {
                em_printfout("Invalid model name length %u", attr_len);
                return -1;
            }
            memcpy(dev_info.manufacturer_model, attr->val, attr_len);
            dev_info.manufacturer_model[attr_len] = '\0';
            set_manufacturer_model(dev_info.manufacturer_model);
            dm->set_db_cfg_param(db_cfg_type_device_list_update, "");
            //printf("%s:%d: Manufacturer Model:%s\n", __func__, __LINE__, dev_info.manufacturer_model);
        } else if (id == attr_id_model_number) {
        } else if (id == attr_id_serial_num) {
            attr_len = htons(attr->len);
            if (attr_len >= sizeof(dev_info.serial_number)) {
                em_printfout("Invalid serial number length %u", attr_len);
                return -1;
            }
            memcpy(dev_info.serial_number, attr->val, attr_len);
            dev_info.serial_number[attr_len] = '\0';
            set_serial_number(dev_info.serial_number);
            //printf("%s:%d: Manufacturer:%s\n", __func__, __LINE__, dev_info.serial_number);
            em_printfout("Updated dm dev_info's backhaul_mac: %s and backhaul_alid: %s",
                util::mac_to_string(dm->m_device.m_device_info.backhaul_mac.mac).c_str(),
                util::mac_to_string(dm->m_device.m_device_info.backhaul_alid.mac).c_str());

            dm->set_db_cfg_param(db_cfg_type_device_list_update, "");
        } else if (id == attr_id_primary_device_type) {
        } else if (id == attr_id_device_name) {
        } else if (id == attr_id_rf_bands) {
			band = static_cast<em_freq_band_t> (translate_from_rfband_to_band(attr->val[0]));
			printf("%s:%d Freq band = %d \n", __func__, __LINE__,band);
			set_band(band);
			radio->get_radio_info()->band = band;
			dm->set_db_cfg_param(db_cfg_type_radio_list_update, "");
        } else if (id == attr_id_assoc_state) {
        } else if (id == attr_id_device_password_id) {
        } else if (id == attr_id_cfg_error) {
        } else if (id == attr_id_os_version) {
        }

        tmp_len -= static_cast<unsigned int> (sizeof(data_elem_attr_t) + htons(attr->len));
        attr = reinterpret_cast<data_elem_attr_t *> (reinterpret_cast<unsigned char *> (attr) + sizeof(data_elem_attr_t) + htons(attr->len));
    }

    return ret;

}

int em_configuration_t::handle_autoconfig_wsc_m2(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv;
    int tmp_len;
    unsigned int wsc_tlv_count = 0;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned char hash[SHA256_MAC_LEN];
    dm_easy_mesh_t *dm;
    dm_network_t network;
    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *> (buff);
    em_tlv_t *ap_mld_tlv = NULL;
    em_tlv_t *bsta_mld_tlv = NULL;
    m2ctrl_radioconfig radioconfig;

    /* len must cover the fixed headers, or the subtraction below wraps and the TLV walk overruns. */
    if (len < static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))) {
        em_printfout("Error: Message too short for header, len:%u", len);
        return -1;
    }
    if (em_msg_t(em_msg_type_autoconf_wsc, get_peer_profile(hdr->src), buff, len).validate(errors) == 0) {
        em_printfout("Received wsc m2 msg failed validation");
        return -1;
    }

    tlv =  reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tmp_len = static_cast<int> (len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));

    while ((tmp_len >= static_cast<int> (sizeof(em_tlv_t))) && (tlv->type != em_tlv_type_eom)) {
        unsigned int val_len = ntohs(tlv->len);

        /* Never hand a peer-declared length to a parser before confirming it fits. */
        if (static_cast<unsigned int> (tmp_len) < static_cast<unsigned int> (sizeof(em_tlv_t)) + val_len) {
            em_printfout("Truncated TLV: type %d declares %u bytes, %d remaining", tlv->type, val_len, tmp_len);
            break;
        }

        if (tlv->type == em_tlv_type_ap_mld_config) {
            // Deferred until encrypted settings populate the SSID->haul map
            em_printfout("Found AP MLD details in message");
            ap_mld_tlv = tlv;
        } else if (tlv->type == em_tlv_type_bsta_mld_config) {
            em_printfout("Found Backhaul STA MLD details in WSC M2 length=%u", val_len);
            bsta_mld_tlv = tlv;
        } else if (tlv->type == em_tlv_type_wsc) {
            em_printfout("Handle wsc TLV, count: %d", wsc_tlv_count);
            //Storing m2 address and length in static variable;
            set_e_mac(get_radio_interface_mac());
            if (handle_wsc_m2(tlv->value, val_len, wsc_tlv_count) < 0) {
                return -1;
            }

            // first compute keys
            if (compute_keys(get_r_public(), static_cast<short unsigned int> (get_r_public_len()), get_e_private(), static_cast<short unsigned int> (get_e_private_len())) != 1) {
                em_printfout("Keys computation failed");
                return -1;
            }

            if (create_authenticator(hash) == -1) {
                em_printfout("Authenticator create failed");
                return -1;
            } else {
                em_printfout("Authenticator verification succeeded");
            }

            if (memcmp(m_m2_authenticator[wsc_tlv_count], hash, AUTHENTICATOR_LEN) != 0) {
                em_printfout("Authenticator validation failed");
                //return -1;
            }
            wsc_tlv_count++;
        } else if (tlv->type == em_tlv_type_vendor_specific) {
            em_get_ext_hooks()->handle_tlv(em_msg_type_autoconf_wsc, tlv->type, tlv->value, static_cast<unsigned short> (val_len));
        }
        tmp_len -= static_cast<int> (sizeof(em_tlv_t) + val_len);
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + val_len);
    }

    if (wsc_tlv_count == 0) {
        em_printfout("Could not find wsc, failing message");
        return -1;
    }

    if (handle_encrypted_settings(wsc_tlv_count, radioconfig) != 0) {
        em_printfout("Error in decrypting settings wsc_tlv_count:%d", wsc_tlv_count);
        return -1;
    }

    if (ap_mld_tlv != NULL) {
        handle_ap_mld_config_tlv(ap_mld_tlv->value, ntohs(ap_mld_tlv->len));
    }

    if (bsta_mld_tlv != NULL) {
        if (handle_bsta_mld_config_tlv(bsta_mld_tlv->value, ntohs(bsta_mld_tlv->len)) != 0) {
            em_printfout("WSC M2 Backhaul STA MLD TLV processing failed, skipping TLV");
        } else {
            em_printfout("WSC M2 Backhaul STA MLD update queued");
        }
    }

    if (em_get_ext_hooks()->intercept_agent_event(static_cast<em_t *> (this), em_bus_event_type_m2ctrl_configuration,
            reinterpret_cast<unsigned char *> (&radioconfig), sizeof(radioconfig)) == false) {
        get_mgr()->io_process(em_bus_event_type_m2ctrl_configuration, reinterpret_cast<unsigned char *> (&radioconfig), sizeof(radioconfig));
        set_state(em_state_agent_owconfig_pending);
    }

    dm = get_data_model();
    //Commit controller mac address
    if ((dm != NULL) && (hdr != NULL)) {
        memcpy(&network.m_net_info.ctrl_id.mac, &hdr->src, sizeof(mac_address_t));
        dm->set_network(network);
        em_t* al_node = get_mgr()->get_al_node();
        if (al_node != NULL) {
            get_ec_mgr().upgrade_to_onboarded_proxy_agent(hdr->src);
#ifdef ENABLE_COLOCATED_1905_SECURE
            if (al_node->get_peer_1905_security_status(hdr->src) == peer_1905_security_status::PEER_1905_SECURITY_NOT_STARTED) {
                al_node->set_peer_1905_security_status(hdr->src, peer_1905_security_status::PEER_1905_SECURITY_IN_PROGRESS);
                get_ec_mgr().start_secure_1905_layer(hdr->src);
            }
#endif
        }
    }
    return 0;
}

int em_configuration_t::handle_encrypted_settings(unsigned int wsc_tlv_count, m2ctrl_radioconfig& radioconfig)
{
    data_elem_attr_t    *attr;
    int tmp_len;
    unsigned short id;
    char pass[64] = {0};
    unsigned char *plain;
    unsigned short plain_len;
    unsigned short auth_type;
    dm_easy_mesh_t *dm;
    unsigned int num, i;
    em_haul_type_t haul;
    em_network_ssid_info_t *info;

    memset(&radioconfig, 0, sizeof(m2ctrl_radioconfig));
    radioconfig.noofbssconfig = 0;

    em_printfout("Total wsc_tlv_count:%d for radio:%s", wsc_tlv_count, util::mac_to_string(get_radio_interface_mac()).c_str());
    for(unsigned int wsc_index = 0;((wsc_index < wsc_tlv_count) && (wsc_index < EM_MAX_BSS_PER_RADIO)); wsc_index++) {
        plain = static_cast<unsigned char *> (m_m2_encrypted_settings[wsc_index]) + AES_BLOCK_SIZE;
        plain_len = static_cast<short unsigned int> (m_m2_encrypted_settings_len[wsc_index]) - AES_BLOCK_SIZE;
        em_printfout("##handle_encrypted_settings wsc_index:%d plain_len: %d", wsc_index, plain_len);

        // first decrypt the encrypted m2 data
        if ((plain_len = em_crypto_t::platform_aes_128_cbc_decrypt(m_key_wrap_key, &m_m2_encrypted_settings[wsc_index][0], plain, plain_len)) == 0) {
            em_printfout("Platform decrypt failed for wsc_tlv:%d", wsc_index);
            return -1;
        }

        attr = reinterpret_cast<data_elem_attr_t *> (plain);
        tmp_len = plain_len;

        // Set the haultype to the wsc index by default
        if (wsc_index >= em_haul_type_max) {
            em_printfout("wsc_index:%d exceeds max haul types:%d, not proceeding further", wsc_index, em_haul_type_max);
            return -1;
        }
        radioconfig.haultype[wsc_index] = static_cast<em_haul_type_t> (wsc_index);
        while (tmp_len > 0) {
            id = htons(attr->id);
            if (id == attr_id_vendor_ext) {
                // Handle only em_vendor_oui
                unsigned short attr_len = htons(attr->len);
                if ((attr_len > EM_VENDOR_OUI_SIZE) && (memcmp(attr->val, comcast_vendor_oui, EM_VENDOR_OUI_SIZE) == 0)) {
                    unsigned char vendor_attr_id = attr->val[EM_VENDOR_OUI_SIZE];
                    if (vendor_attr_id == vendor_ext_attr_id_haul_type) {
                        radioconfig.haultype[wsc_index] = static_cast<em_haul_type_t> (attr->val[EM_VENDOR_OUI_SIZE + 1]);
                        em_printfout("##vendor_ext haul_type attrib[%d]: %d", wsc_index, radioconfig.haultype[wsc_index]);
                    }
                }
            } else if (id == attr_id_ssid) {
                //If controller does not support no of haultype parameter
                memcpy(radioconfig.ssid[wsc_index], attr->val, sizeof(radioconfig.ssid[wsc_index]));
                radioconfig.enable[wsc_index] = true;
                em_printfout("##ssid attrib[%d]: %s", wsc_index, radioconfig.ssid[wsc_index]);
                memcpy(radioconfig.radio_mac[wsc_index], get_radio_interface_mac(), sizeof(mac_address_t));
            } else if (id == attr_id_auth_type) {
                if (tmp_len < static_cast<int>(sizeof(data_elem_attr_t) + sizeof(auth_type))) {
                    em_printfout("Truncated auth_type attribute, remaining length %u", tmp_len);
                    return -1;
                }
                unsigned int attr_len = static_cast<unsigned int>(ntohs(attr->len));
                if (attr_len != sizeof(auth_type)) {
                    em_printfout("Invalid auth_type length %u", attr_len);
                    return -1;
                }
                memcpy(reinterpret_cast<char *> (&auth_type), reinterpret_cast<unsigned char *> (attr->val), attr_len);
                auth_type = ntohs(auth_type);
                radioconfig.authtype[wsc_index] = static_cast<unsigned int>(auth_type);
                em_printfout("##authtype[%d]: %x", wsc_index, radioconfig.authtype[wsc_index]);
            } else if (id == attr_id_encryption_type) {
                em_printfout("##encr type attrib for wsc_index:%d", wsc_index);
            } else if (id == attr_id_network_key) {
                if (tmp_len < static_cast<int>(sizeof(data_elem_attr_t))) {
                    em_printfout("Truncated network key attribute header, remaining length %u", tmp_len);
                    return -1;
                }
                unsigned int attr_len = static_cast<unsigned int>(ntohs(attr->len));
                if (attr_len > static_cast<unsigned int>(tmp_len) - sizeof(data_elem_attr_t)) {
                    em_printfout("Truncated network key attribute: length %u, remaining %d", attr_len, tmp_len);
                    return -1;
                }
                if (attr_len > sizeof(pass)) {
                    em_printfout("Invalid network key length %u", attr_len);
                    return -1;
                }
                memcpy(pass, attr->val, attr_len);
                memcpy(radioconfig.password[wsc_index], attr->val, attr_len);
                em_printfout("##network key[%d]: %.*s",
                             wsc_index, static_cast<int>(attr_len), pass);
            } else if (id == attr_id_mac_address) {
                memcpy(radioconfig.radio_mac[wsc_index], attr->val, sizeof(mac_address_t));
                em_printfout("##mac address[%d]: %s", wsc_index, util::mac_to_string(radioconfig.radio_mac[wsc_index]).c_str());
            } else if (id == attr_id_key_wrap_authenticator) {
                radioconfig.key_wrap_authenticator[wsc_index] = attr->val[0];
                em_printfout("##key wrap auth[%d]: %u", wsc_index, radioconfig.key_wrap_authenticator[wsc_index]);
            }
            tmp_len -= static_cast<int> (sizeof(data_elem_attr_t) + htons(attr->len));
            attr = reinterpret_cast<data_elem_attr_t *> (reinterpret_cast<unsigned char *>(attr) + sizeof(data_elem_attr_t) + htons(attr->len));
        }
        radioconfig.noofbssconfig++;
    }

    em_printfout("##num bss configuration=%d", radioconfig.noofbssconfig);
    for (unsigned int i = 0; i < radioconfig.noofbssconfig; i++){
        radioconfig.freq[i] = get_band();
    }

    // Record SSID->haul mapping so AP MLD TLV SSIDs can be resolved via get_haul_type_from_ssid()
    if ((dm = get_data_model()) != NULL) {
        for (i = 0; i < radioconfig.noofbssconfig; i++) {
            haul = radioconfig.haultype[i];

            if (!radioconfig.enable[i] || (radioconfig.ssid[i][0] == '\0') ||
                (static_cast<unsigned int>(haul) >= static_cast<unsigned int>(em_haul_type_max))) {
                continue;
            }
            if ((info = dm->get_network_ssid_info_by_haul_type(haul)) == NULL) {
                num = dm->get_num_network_ssid();
                if (num >= EM_MAX_NET_SSIDS) {
                    em_printfout("Network SSID table full, cannot map ssid:%s haul:%d", radioconfig.ssid[i], haul);
                    continue;
                }
                info = dm->get_network_ssid(num)->get_network_ssid_info();
                memset(info, 0, sizeof(em_network_ssid_info_t));
                info->num_hauls = 1;
                info->haul_type[0] = haul;
                dm->set_num_network_ssid(num + 1);
            }
            snprintf(info->ssid, sizeof(ssid_t), "%.*s", static_cast<int>(sizeof(ssid_t) - 1), radioconfig.ssid[i]);
            info->enable = true;
            em_printfout("Mapped ssid:%s to haul:%d", info->ssid, haul);
        }
    }
    return 0;
}

void em_configuration_t::store_akm_suite_cap(dm_easy_mesh_t *dm, unsigned char *buff, unsigned int len, em_mgr_t *mgr)
{
    if ((dm == NULL) || (buff == NULL) || (len < 1)) {
        return;
    }

    unsigned char *pos = buff;
    const unsigned char *end = buff + len;

    /* Each suite is OUI[3] + type[1]; convert to the "OUIOUIOUITYPE" hex form used by util::oui_to_akm().
       Returns false when the TLV is truncated or the suite count does not fit the remaining length. */
    auto parse_suites = [&](std::vector<std::string> &out) -> bool {
        if (pos >= end) {
            return false;
        }
        uint8_t count = *pos++;
        if ((static_cast<size_t>(count) * 4) > static_cast<size_t>(end - pos)) {
            return false;
        }
        for (uint8_t i = 0; i < count; i++) {
            char hex[9];
            snprintf(hex, sizeof(hex), "%02X%02X%02X%02X", pos[0], pos[1], pos[2], pos[3]);
            std::string akm = util::oui_to_akm(hex);
            if (!akm.empty()) {
                out.push_back(akm);
            } else {
                em_printfout("Unknown AKM suite selector %s in AKM Suite Cap TLV", hex);
            }
            pos += 4;
        }
        return true;
    };

    /* Backhaul first, then fronthaul (matches em_t::create_akm_suite_cap_tlv()). */
    std::vector<std::string> bh_akms;
    std::vector<std::string> fh_akms;
    if (!parse_suites(bh_akms) || !parse_suites(fh_akms)) {
        em_printfout("Malformed AKM Suite Cap TLV (len %u), ignoring", len);
        return;
    }

    /* The TLV carries the agent wide AKM capability union, which cannot describe
       per-BSS values (one sae BSS would leak sae into every other BSS). Derive the
       per-BSS AKMs from the profile assigned to the haul type, mirroring the M2
       build's band/platform overrides; the union is only the no-profile fallback. */
    for (unsigned int i = 0; i < dm->get_num_bss(); i++) {
        em_bss_info_t *bss_info = dm->get_bss_info(i);
        if (bss_info == NULL) {
            continue;
        }

        /* A BSS has one haul type, its other side stays empty with or without a profile. */
        const bool is_backhaul = (bss_info->id.haul_type == em_haul_type_backhaul);
        const std::vector<std::string> no_akms;
        const std::vector<std::string> *fh = is_backhaul ? &no_akms : &fh_akms;
        const std::vector<std::string> *bh = is_backhaul ? &bh_akms : &no_akms;
        std::vector<std::string> profile_akms;

        em_network_ssid_info_t *profile =
            dm->get_network_ssid_info_by_haul_type(bss_info->id.haul_type);
        /* Profiles are network wide but not present in every agent's dm;
           scan the same network's other instances for a remote agent's BSS. */
        if ((profile == NULL) && (mgr != NULL)) {
            const char *net_id = dm->get_device_info()->id.net_id;
            dm_easy_mesh_t *pdm = mgr->get_first_dm();
            while (pdm != NULL) {
                if ((strncmp(pdm->get_device_info()->id.net_id, net_id, sizeof(em_long_string_t)) == 0) &&
                    ((profile = pdm->get_network_ssid_info_by_haul_type(bss_info->id.haul_type)) != NULL)) {
                    break;
                }
                pdm = mgr->get_next_dm(pdm);
            }
        }
        if (profile != NULL) {
            uint16_t auth_flags = 0;
            bool auth_known = false;
            for (size_t s = 0; s < sizeof(securityTypeMap)/sizeof(securityTypeMap[0]); s++) {
                if (strcmp(profile->auth_type, securityTypeMap[s].name) == 0) {
                    auth_flags = static_cast<uint16_t>(securityTypeMap[s].hex);
                    auth_known = true;
                    break;
                }
            }
            if (auth_known) {
                dm_radio_t *radio = dm->get_radio(bss_info->ruid.mac);
                if ((radio != NULL) && (radio->get_radio_info()->band == em_freq_band_6) &&
                    ((auth_flags == EM_AUTH_WPA2PSK) ||
                     (auth_flags == EM_AUTH_WPA2) ||
                     (auth_flags == EM_AUTH_OPEN) ||
                     (auth_flags == EM_AUTH_WPA3_TRANSITION))) {
                    auth_flags = EM_AUTH_WPA3_PERSONAL;
                }
#if defined(_PLATFORM_RASPBERRYPI_)
                if (auth_flags == EM_AUTH_WPA3_PERSONAL) {
                    auth_flags = EM_AUTH_WPA3_TRANSITION;
                }
#endif
                /* An open profile maps to the empty AKMsAllowed list. */
                profile_akms = convert_wps_authtype_to_akm_strings(auth_flags);
                if (is_backhaul) {
                    bh = &profile_akms;
                } else {
                    fh = &profile_akms;
                }
            }
        }

        /* Clear the entries past the new counts: readers such as fill_comma_sep()
           collect every non-empty entry, so stale AKMs must not linger. */
        bss_info->num_fronthaul_akms =
            static_cast<unsigned char>(std::min<size_t>(fh->size(), EM_MAX_AKMS));
        for (unsigned char j = 0; j < EM_MAX_AKMS; j++) {
            if (j < bss_info->num_fronthaul_akms) {
                snprintf(bss_info->fronthaul_akm[j], sizeof(em_short_string_t), "%s", (*fh)[j].c_str());
            } else {
                bss_info->fronthaul_akm[j][0] = '\0';
            }
        }

        bss_info->num_backhaul_akms =
            static_cast<unsigned char>(std::min<size_t>(bh->size(), EM_MAX_AKMS));
        for (unsigned char j = 0; j < EM_MAX_AKMS; j++) {
            if (j < bss_info->num_backhaul_akms) {
                snprintf(bss_info->backhaul_akm[j], sizeof(em_short_string_t), "%s", (*bh)[j].c_str());
            } else {
                bss_info->backhaul_akm[j][0] = '\0';
            }
        }
    }

    em_printfout("Stored AKM Suite Cap: %zu FH AKMs, %zu BH AKMs into %u BSS(es)",
        fh_akms.size(), bh_akms.size(), dm->get_num_bss());

    if (dm->get_num_bss() > 0) {
        dm->set_db_cfg_param(db_cfg_type_bss_list_update, "");
    }
}

int em_configuration_t::handle_bss_config_req_msg(uint8_t *buff, unsigned int len, uint8_t src_al_mac[ETH_ALEN]) {
    // Controller

    /* EasyMesh 5.3.8 
    If a Multi-AP Controller receives a BSS Configuration Request message, it shall respond within one second with a BSS
    Configuration Response message including one or more BSS Configuration Response TLV(s), each TLV containing one
    DPP Configuration Object with DPP Configuration Object attributes for the fronthaul BSS(s) and backhaul BSS(s) to be
    configured on the Enrollee Multi-AP Agent.
    */

    // Despite the amount of TLVs in the BSS Configuration Request message, we only need to respond with a BSS Configuration Response message

    em_printfout("Received BSS Configuration Request message from '" MACSTRFMT "'", MAC2STR(src_al_mac));

    //TODO:  Update DM
    if (buff == nullptr || len < sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)) {
        em_printfout("Invalid BSS Configuration Request length %u", len);
        return -1;
    }

    em_tlv_t *tlv_buff = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    unsigned int tlv_buff_len = static_cast<unsigned int>(len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));

    em_tlv_t *tlv = em_msg_t::get_first_tlv(tlv_buff, tlv_buff_len);
    EM_ASSERT_NOT_NULL(tlv, -1, "Failed to get first TLV from BSS Configuration Request message");

    /* EasyMesh 17.1.53
    • One Multi-AP Profile TLV.
    • One SupportedService TLV.
    • If the Agent supports a Backhaul STA, one Backhaul STA Radio Capabilities TLV.
    • One AP Capability TLV
    • One AP Radio Basic Capabilities TLV for each of the supported radios of the Multi-AP Agent.
    • One AKM Suite Capabilities TLV.
    • One Profile-2 AP Capability TLV.
    • One BSS Configuration Request TLV with DPP attribute(s) for all supported radios of the Multi-AP Agent.
    • One AP HT Capabilities TLV for each radio that is capable of HT (Wi-Fi 4) operation.
    • One AP VHT Capabilities TLV for each radio that is capable of VHT (Wi-Fi 5) operation.
    • One AP HE Capabilities TLV for each radio that is capable of HE (Wi-Fi 6) operation.
    • One AP Wi-Fi 6 Capabilities TLV for each radio that is capable of HE (Wi-Fi 6) operation.
    • One AP Radio Advanced Capabilities TLV for each of the supported radios of the Multi-AP Agent.
    • If the Agent supports EHT (Wi-Fi 7) operation, one Wi-Fi 7 Agent Capabilities TLV.
    • Zero or one EHT Operations TLV (see section 17.2.103)
    */

    em_profile_type_t profile = em_profile_type_reserved;
    em_service_type_t service_type = em_service_type_none;

    scoped_ssl_key enrollee_nak(nullptr); // Network Access Key

    while (tlv != NULL) {

        if (tlv->type == em_tlv_type_eom || tlv->len == 0) {
            break; // End of message or empty TLV
        }

        switch (tlv->type) {
            case em_tlv_type_profile:
                em_printfout("Processing Multi-AP Profile TLV");
                if (!em_msg_t::parse_profile_tlv(tlv->value, ntohs(tlv->len), &profile) ||
                    profile == em_profile_type_reserved) {
                    em_printfout("Invalid Profile TLV");
                    return -1;
                }
                break;
            case em_tlv_type_supported_service:
                em_printfout("Processing Supported Service TLV");
                memcpy(&service_type, &tlv->value[1], sizeof(em_service_type_t));
                break;
            case em_tlv_type_bh_sta_radio_cap:
                 // Not handled by UWM right now? 
                 em_printfout("Processing Backhaul STA Radio Capabilities TLV - Not handled");
                break;
            case em_tlv_type_ap_cap:
                 // Not handled by UWM right now?
                 em_printfout("Processing AP Capabilities TLV - Not handled");
                break;
            case em_tlv_type_ap_radio_basic_cap:
                em_printfout("Processing AP Radio Basic Capabilities TLV");
                handle_ap_radio_basic_cap(tlv->value, htons(tlv->len));
                break;
            case em_tlv_type_akm_suite:
                em_printfout("Processing AKM Suite Capabilities TLV");
                store_akm_suite_cap(get_data_model(), tlv->value, htons(tlv->len), get_mgr());
                break;
            case em_tlv_type_profile_2_ap_cap:
                // Not handled by UWM right now?
                em_printfout("Processing Profile-2 AP Capabilities TLV - Not handled");
                break;
            case em_tlv_type_bss_conf_req: {
                em_printfout("Processing BSS Configuration Request TLV");
                SSL_KEY* nak = handle_bss_config_req_tlv(tlv);
                enrollee_nak.reset(nak);
                EM_ASSERT_NOT_NULL(enrollee_nak.get(), -1, "Failed to handle BSS Configuration Request TLV, Enrollee Network Access Key is NULL");
                break;
            }
            case em_tlv_type_ht_cap:
                em_printfout("Processing HT Capabilities TLV - Not handled");
                // Not handled by UWM right now?
                break;
            case em_tlv_type_vht_cap:
                em_printfout("Processing VHT Capabilities TLV - Not handled");
                // Not handled by UWM right now?
                break;
            case em_tlv_type_he_cap:
                em_printfout("Processing HE Capabilities TLV - Not handled");
                // Not handled by UWM right now?
                break;
            case em_tlv_type_ap_wifi6_cap:
                em_printfout("Processing Wi-Fi 6 Capabilities TLV - Not handled");
                // Not handled by UWM right now?
                break;
            case em_tlv_type_ap_radio_advanced_cap:
                em_printfout("Processing AP Radio Advanced Capabilities TLV");
                handle_ap_radio_advanced_cap(tlv->value, htons(tlv->len));
                break;
            case em_tlv_type_wifi7_agent_cap:
                em_printfout("Processing Wi-Fi 7 Agent Capabilities TLV - Not handled");
                // Not handled by UWM right now?
                break;
            case em_tlv_eht_operations:
                em_printfout("Processing EHT Operations TLV");
                handle_eht_operations_tlv(tlv->value, htons(tlv->len));
                break;
            default:
                em_printfout("Unknown TLV type %d in BSS Configuration Request message", tlv->type);
                break;
        } 

        tlv = em_msg_t::get_next_tlv(tlv, tlv_buff, tlv_buff_len);
    }

    EM_ASSERT_NOT_NULL(enrollee_nak.get(), -1, "Enrollee Network Access Key was not recieved, cannot continue with BSS Configuration Response");


    uint8_t frame[UINT16_MAX] = {0};
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));

    int frame_len = create_bss_config_rsp_msg(frame, src_al_mac, enrollee_nak.get(), ntohs(cmdu->id));
    EM_ASSERT_MSG_TRUE(frame_len > 0, -1, "Failed to create BSS Configuration Response message");

    // Send the BSS Configuration Response message
    int ret = send_frame(frame, static_cast<unsigned int>(frame_len), src_al_mac);
    EM_ASSERT_MSG_TRUE(ret == 0, -1, "Failed to send BSS Configuration Response message to '" MACSTRFMT "'", MAC2STR(src_al_mac));

    em_printfout("Sent BSS Configuration Response message to '" MACSTRFMT "'", MAC2STR(src_al_mac));

    return 0;
}


SSL_KEY* em_configuration_t::handle_bss_config_req_tlv(em_tlv_t* tlv) {

    EM_ASSERT_NOT_NULL(tlv, NULL, "BSS Configuration Request TLV is NULL");
    
    em_printfout("Processing BSS Configuration Request TLV with DPP Configuration Object");

    uint8_t* attribs = tlv->value;
    size_t attribs_len = static_cast<size_t>(ntohs(tlv->len));

    /* NOTE
    Passing the Enrollee NAK and the finite cyclic group are not strictly inside the spec however there really is no spec compliant method 
    to get the enrollee NAK (for generating the following connector) without this. You can store the enrollee NAK but you also don't _really_ know which
    enrollee NAK corresponds to your newly onboarded device since you previously communicated via phy MAC addresses, and now you communicate via AL MACs.
    Since Wi-Fi DPP onboarding uses regular Auto-configuration and not Auto-conf + chirp, you also can't do a lookup by hash to find which AL MAC corresponds 
    you are **now** communicating on corresponds to your previous phy MAC. Either way these methods are not how DPP is intended to be set up and onboarding is intended to
    be done.

    This is a flaw in the spec that hopefully can be resolved soon. 

    The good news is that the use of attributes in this way is supported by the spec already. For example in EasyMesh 5.3.2:
    
    >The DPP Configuration Request object is a JSON (JavaScript Object Notation) encoded data structure as defined in [22], that is transmitted as a DPP attribute (see 8.1 in [18])
    >in the DPP Configuration Request frame (see 8.3.2 in [18]) and BSS Configuration Request TLV (see 17.2.84).

    This means that the BSS Configuration Request TLV (and later on the "BSS Configuration Response TLV") is intended to have EasyConnect Attributes inside it. So the addition
    of these two attributes to the existing attributes buffer is not outside of the realm of posibilities.
    */

    // This TLV contains DPP Configuration Request Object which does not appear to have any specific use with generating a response 
    // `ec_attrib_id_dpp_config_req_obj` does not seem to do anything here

    auto group_attrib = ec_util::get_attrib(attribs, attribs_len, ec_attrib_id_finite_cyclic_group);
    EM_ASSERT_OPT_HAS_VALUE(group_attrib, NULL, "BSS Configuration Request TLV does not contain finite cyclic group attribute");
    uint16_t fc_tls_group_id = SWAP_LITTLE_ENDIAN(*reinterpret_cast<uint16_t*>(group_attrib->data));
    int fc_nid = ec_crypto::get_nid_from_tls_group_id(fc_tls_group_id);
    EM_ASSERT_MSG_TRUE(fc_nid != NID_undef, NULL, "Received finite cyclic group is not a supported TLS Group ID: %d", fc_tls_group_id);

    scoped_ec_group group(EC_GROUP_new_by_curve_name(fc_nid));
    EM_ASSERT_NOT_NULL(group.get(), NULL, "Failed to create EC Group from TLS Group ID: %d", fc_tls_group_id);
    
    auto nak_attrib = ec_util::get_attrib(attribs, attribs_len, ec_attrib_id_init_proto_key);
    EM_ASSERT_OPT_HAS_VALUE(nak_attrib, NULL, "BSS Configuration Request TLV does not contain Enrollee protocol key attribute");

    scoped_ec_point enrollee_public_nak(ec_crypto::decode_ec_point(group.get(), nak_attrib->data));
    EM_ASSERT_NOT_NULL(enrollee_public_nak, NULL, "Failed to decode Enrollee protocol key from BSS Configuration Request TLV");

    return em_crypto_t::bundle_ec_key(group.get(), enrollee_public_nak.get());
}

int em_configuration_t::handle_bss_config_rsp_tlv(em_tlv_t* tlv, m2ctrl_radioconfig& radioconfig, size_t bss_count) {
    // Agent

    EM_ASSERT_NOT_NULL(tlv, -1, "BSS Configuration Response TLV is NULL");

    dm_easy_mesh_t *dm = get_data_model();
    EM_ASSERT_NOT_NULL(dm, -1, "Data model is NULL");


    std::string dpp_config_obj(reinterpret_cast<char*>(tlv->value));
    EM_ASSERT_MSG_TRUE(dpp_config_obj.length() > 0, -1, "DPP Configuration Object in BSS Configuration Response TLV is empty");
    scoped_cjson dpp_config_json(cJSON_ParseWithLength(dpp_config_obj.data(), dpp_config_obj.length()));

    EM_ASSERT_NOT_NULL(dpp_config_json.get(), -1, "Failed to parse DPP Configuration Object from BSS Configuration Response TLV");
    EM_ASSERT_MSG_TRUE(cJSON_IsObject(dpp_config_json.get()), -1, "DPP Configuration Object in BSS Configuration Response TLV is not a JSON object");


    cJSON* wifi_tech_json = cJSON_GetObjectItemCaseSensitive(dpp_config_json.get(), "wi-fi_tech");
    EM_ASSERT_NOT_NULL(wifi_tech_json, -1, "Failed to get 'wi-fi_tech' from DPP Configuration Object in BSS Configuration Response TLV");
    EM_ASSERT_MSG_TRUE(cJSON_IsString(wifi_tech_json), -1, "'wi-fi_tech' in DPP Configuration Object is not a string");

    std::string wifi_tech(cJSON_GetStringValue(wifi_tech_json));
    EM_ASSERT_MSG_TRUE(!wifi_tech.empty(), -1, "'wi-fi_tech' in DPP Configuration Object is empty");

    // Determine haul type based on 'wi-fi_tech' according to EasyMesh 5.3.8
    em_haul_type_t haul_type = em_haul_type_max;
    if (wifi_tech == "map") {
        haul_type = em_haul_type_backhaul;
    }
    if (wifi_tech == "inframap") {
        haul_type = em_haul_type_fronthaul;
    }

    EM_ASSERT_MSG_TRUE(haul_type != em_haul_type_max, -1, "Invalid 'wi-fi_tech' value in DPP Configuration Object: %s", wifi_tech.c_str());


    cJSON* discovery_obj = cJSON_GetObjectItem(dpp_config_json.get(), "discovery");
    EM_ASSERT_NOT_NULL(discovery_obj, -1, "Failed to get 'discovery' from DPP Configuration Object in BSS Configuration Response TLV");
    EM_ASSERT_MSG_TRUE(cJSON_IsObject(discovery_obj), -1, "'discovery' in DPP Configuration Object is not a JSON object");

    cJSON* ssid_obj = cJSON_GetObjectItemCaseSensitive(discovery_obj, "SSID");
    cJSON* bssid_obj = cJSON_GetObjectItemCaseSensitive(discovery_obj, "BSSID");
    cJSON* ruid_obj = cJSON_GetObjectItemCaseSensitive(discovery_obj, "RUID");

    // RUID must always be present and SSID can be "null" but always present so not NULL/nullptr
    EM_ASSERT_NOT_NULL(ssid_obj, -1, "Failed to get 'SSID' from 'discovery' in DPP Configuration Object in BSS Configuration Response TLV");
    EM_ASSERT_NOT_NULL(ruid_obj, -1, "Failed to get 'RUID' from 'discovery' in DPP Configuration Object in BSS Configuration Response TLV");


    EM_ASSERT_MSG_TRUE(cJSON_IsString(ruid_obj), -1, "'RUID' in 'discovery' is not a string");
    std::string ruid = cJSON_GetStringValue(ruid_obj);

    std::vector<uint8_t> ruid_mac = util::macstr_to_vector(ruid, "");

    // Begin setting bss configuration in data model

    // Get frequency from RDK freq band attribute if present
    cJSON* rdk_freq_obj = cJSON_GetObjectItemCaseSensitive(dpp_config_json.get(), "XRDK_BSS_Frequency");
    em_freq_band_t freq_band = em_freq_band_unknown;
    if (cJSON_IsNumber(rdk_freq_obj)) {
        int freq = rdk_freq_obj->valueint;
        if (freq >= 0 && freq < em_freq_band_unknown) {
            freq_band = static_cast<em_freq_band_t>(freq);
        }
    }
    if (freq_band == em_freq_band_unknown) {
        em_printfout("RDK frequency band attribute not present or invalid!");
    }
    radioconfig.freq[bss_count] = freq_band;

    if (cJSON_IsNull(ssid_obj)) {


        // "inframap"
        if (haul_type == em_haul_type_fronthaul && bssid_obj == NULL){
            /*
            If a Multi-AP Controller does not want to configure any BSS on a radio of a Multi-AP Agent, it shall include a BSS
            Configuration Response TLV in the BSS Configuration Response message and shall set the parameters in the DPP
            Configuration Object fields of the BSS Configuration Response TLV described in Table 6 as follows:
            • DPP Configuration Object
                ▪ wi-fi_tech = "inframap"
            • Discovery Object
                ▪ SSID: NULL
                ▪ Radio Unique Identifier of the radio
            */
            em_printfout("Received BSS Configuration Response TLV with 'SSID' as NULL for haul type 'inframap', not configuring radio %s", ruid.c_str());
            return -1;
        }
        // "inframap" or "map"
        if (bssid_obj != NULL) {
            /*
            If a Multi-AP Controller wants to tear down an existing BSS on a radio of a Multi-AP Agent, it shall include a BSS
            Configuration Response TLV in the BSS Configuration Response message and shall set the parameters in the DPP
            Configuration Object fields of the BSS Configuration Response TLV described in Table 6 as follows:
            • DPP Configuration Object
                ▪ wi-fi_tech = "inframap" or "map"
            • Discovery Object
                ▪ SSID: NULL
                ▪ Radio Unique Identifier of the radio
                ▪ BSSID
            */

            std::string bssid = cJSON_GetStringValue(bssid_obj);
            std::vector <uint8_t> bssid_mac = util::macstr_to_vector(bssid, "");
            std::string bssid_formatted = util::mac_to_string(bssid_mac.data());
           
            em_printfout("Received BSS Configuration Response TLV with 'SSID' as NULL, \"tearing down\" (disabling) BSS on radio %s with BSSID %s", 
                         ruid.c_str(), bssid_formatted);

            dm_bss_t* bss = dm->get_bss(ruid_mac.data(), bssid_mac.data());
            EM_ASSERT_NOT_NULL(bss, -1, "Failed to get BSS with RUID %s and BSSID %s", ruid.c_str(), bssid_formatted);
            
            // Disable BSS
            bss->m_bss_info.enabled = false;
            radioconfig.enable[bss_count] = false;
            return 0;
        }
        
        // SSID is NULL but not within spec paths, undefined error
        em_printfout("Received Invalid BSS Configuration Response TLV with 'SSID' as NULL. Failing...");
        return -1;
    }

    // Traditional configuration
    EM_ASSERT_NOT_NULL(bssid_obj, -1, "Failed to get 'BSSID' from 'discovery' in DPP Configuration Object in BSS Configuration Response TLV");

    std::string ssid = cJSON_GetStringValue(ssid_obj);
    EM_ASSERT_MSG_TRUE(!ssid.empty(), -1, "'SSID' in 'discovery' is empty");

    std::string bssid = cJSON_GetStringValue(bssid_obj);
    std::vector <uint8_t> bssid_mac = util::macstr_to_vector(bssid, "");
    std::string bssid_formatted = util::mac_to_string(bssid_mac.data());

    // em_network_ssid_info_t* ssid_info = dm->get_network_ssid_info_by_haul_type(haul_type);
    
    // // You're kind of out of luck here. The implementation of UWM assumes that the SSID info is always available for the haul type
    // // Even if BSS infos are not. 1905 Topology Responses creates BSS infos, OneWifi configurations (/nvram/InterfaceMap) which is hardcoded on the router
    // // creates DM SSID infos. Auto-config will return whatever SSIDs are on the DM which then updates OneWifi SSIDs, which then, when the 1905 topology response
    // // occurs, will create the BSS infos with those SSIDs. The SSIDs are not being created in UWM code (besides database sync) so I am not doing that here...
    // EM_ASSERT_NOT_NULL(ssid_info, -1, "Failed to get SSID info for haul type %d", haul_type);

    em_printfout("Received BSS Configuration Response TLV with SSID '%s', BSSID '%s' and haul type %d", ssid.c_str(), bssid_formatted.c_str(), haul_type);

    radioconfig.haultype[bss_count] = haul_type;
    memcpy(radioconfig.ssid[bss_count], ssid.c_str(), sizeof(radioconfig.ssid[bss_count]));
    memcpy(radioconfig.radio_mac[bss_count], bssid_mac.data(), sizeof(mac_address_t));
    radioconfig.enable[bss_count] = true;


    cJSON* cred_obj = cJSON_GetObjectItemCaseSensitive(dpp_config_json.get(), "cred");
    EM_ASSERT_NOT_NULL(cred_obj, -1, "Failed to get 'cred' from DPP Configuration Object in BSS Configuration Response TLV");
    EM_ASSERT_MSG_TRUE(cJSON_IsObject(cred_obj), -1, "'cred' in DPP Configuration Object is not a JSON object");


    cJSON* dpp_connector_obj = cJSON_GetObjectItemCaseSensitive(cred_obj, "signedConnector");
    EM_ASSERT_NOT_NULL(dpp_connector_obj, -1, "Failed to get 'signedConnector' from 'cred' in DPP Configuration Object in BSS Configuration Response TLV");
    EM_ASSERT_MSG_TRUE(cJSON_IsString(dpp_connector_obj), -1, "'signedConnector' in 'cred' is not a string");

    std::string dpp_connector = cJSON_GetStringValue(dpp_connector_obj);

    cJSON* csign_obj = cJSON_GetObjectItemCaseSensitive(cred_obj, "csign");
    EM_ASSERT_NOT_NULL(csign_obj, -1, "Failed to get 'csign' from 'cred' in DPP Configuration Object in BSS Configuration Response TLV");
    EM_ASSERT_MSG_TRUE(cJSON_IsObject(csign_obj), -1, "'csign' is not an object");


    cJSON* akm_str = cJSON_GetObjectItemCaseSensitive(cred_obj, "akm");
    EM_ASSERT_NOT_NULL(akm_str, -1, "Failed to get 'akm' from 'cred' in DPP Configuration Object in BSS Configuration Response TLV");
    EM_ASSERT_MSG_TRUE(cJSON_IsString(akm_str), -1, "'akm' in 'cred' in DPP Configuration Object is not a string");
    std::string akm = cJSON_GetStringValue(akm_str);

    cJSON* pass_str = cJSON_GetObjectItemCaseSensitive(cred_obj, "pass");
    EM_ASSERT_NOT_NULL(pass_str, -1, "Failed to get 'pass' from 'cred' in DPP Configuration Object in BSS Configuration Response TLV");
    EM_ASSERT_MSG_TRUE(cJSON_IsString(pass_str), -1, "'pass' in 'cred' in DPP Configuration Object is not a string");
    std::string pass = cJSON_GetStringValue(pass_str);

    /*
    Theoretically, the main point of this is to set a DPP Connector for STAs to join via non-EasyMesh DPP rather than using a PSK.
    While I am setting the DPP Connector here, I am also setting the PSK since OneWifi currently doesn't do anything with the DPP Connector
    and the PSK is needed.
    */
    

    // The AKM recieved "should" be valid, but it's not because the controller doesn't recieved information from the BSSes.
    // Since this information is initialized by OneWifi, we're just going to use it here, like how they do in other areas...
   
    std::vector<std::string> akm_ouis = util::split_by_delim(akm, '+');
    std::vector<std::string> ow_akm_strs;
    for (const auto& akm_oui : akm_ouis) {
        std::string akm_str = util::oui_to_akm(akm_oui);
        if (akm_str.empty()) {
            em_printfout("Received invalid AKM OUI in BSS Configuration Response TLV: %s", akm_oui.c_str());
            continue;
        }
        ow_akm_strs.push_back(akm_str);
    }
    EM_ASSERT_MSG_TRUE(!ow_akm_strs.empty(), -1, "No valid AKM OUIs received in BSS Configuration Response TLV");

    auto auth_type = ow_akm_strings_to_security_mode(ow_akm_strs);
    EM_ASSERT_OPT_HAS_VALUE(auth_type, -1, "Failed to convert AKM OUIs to auth type");

    em_printfout("Security Mode: %04x, AKMS: ", *auth_type);
    for (const auto& str : ow_akm_strs) {
        printf("\t- %s\n", str.c_str());
    }

    radioconfig.authtype[bss_count] = static_cast<unsigned int>(*auth_type);
    memcpy(radioconfig.password[bss_count], pass.c_str(), sizeof(radioconfig.password[bss_count]));

    auto [csign_group, csign_pub] = ec_crypto::decode_jwk(csign_obj);
    if (csign_group == NULL || csign_pub == NULL) {
        em_printfout("Failed to decode C-sign key");
        if (csign_group) EC_GROUP_free(csign_group);
        if (csign_pub) EC_POINT_free(csign_pub);
        return -1;
    }

    scoped_ssl_key csign_key(em_crypto_t::bundle_ec_key(csign_group, csign_pub));
    EM_ASSERT_NOT_NULL(csign_key.get(), -1, "Failed to bundle C-sign key");

    // Validate the DPP Connector
    auto parts = ec_crypto::split_decode_connector(dpp_connector.c_str(), csign_key.get());
    EM_ASSERT_OPT_HAS_VALUE(parts, -1, "Failed to decode or verify DPP Connector: %s", dpp_connector.c_str());

    if (dpp_connector.length() > sizeof(radioconfig.dpp_connector[bss_count])){
        em_printfout("Recieved DPP Connector is larger than can fit in buffer, ignoring it");
    } else {
        memcpy(radioconfig.dpp_connector[bss_count], dpp_connector.c_str(), sizeof(radioconfig.dpp_connector[bss_count]));
    }

    return 0;
}

int em_configuration_t::handle_bss_config_rsp_msg(uint8_t *buff, unsigned int len, uint8_t src_al_mac[ETH_ALEN]) {
    // Agent

    /*
    If an Enrollee Multi-AP Agent receives a BSS Configuration Response message from the
    Multi-AP Controller, it shall configure its fronthaul BSS(s) and backhaul BSS(s) accordingly and send a BSS Configuration
    Result message to the Multi-AP Controller.
    */

    // TODO: Update DM to configure fronthaul and backhaul BSSs

    /* EasyMesh 17.1.54
    • One or more BSS Configuration Response TLV (see section 17.2.85) [Profile-3].
    • Zero or one Default 802.1Q Settings TLV (see section 17.2.49).
    • Zero or one Traffic Separation Policy TLV (see section 17.2.50).
    • Zero or one Agent AP MLD Configuration TLV (see section 17.2.96)
    • Zero or one Backhaul STA MLD Configuration TLV (see section 17.2.97)
    • Zero or one EHT Operations TLV (see section 17.2.103)
    */

    em_tlv_t *tlv_buff = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    unsigned int tlv_buff_len = static_cast<unsigned int>(len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));

    em_printfout("Received BSS Configuration Response message from '" MACSTRFMT "'", MAC2STR(src_al_mac));

    em_tlv_t *tlv = em_msg_t::get_first_tlv(tlv_buff, tlv_buff_len);
    EM_ASSERT_NOT_NULL(tlv, -1, "Failed to get first TLV from BSS Configuration Response message");

    // Entries from the AP MLD Configuration TLV; the data model update is queued, so the
    // BSS Configuration Result is built from these rather than the live model.
    em_ap_mld_info_t bss_ap_mld[em_haul_type_max];
    unsigned int num_bss_ap_mld = 0;

    std::string bss_dpp_connector = "";
    m2ctrl_radioconfig radioconfig;

    unsigned int bss_count = 0;

    while (tlv != NULL) {

        if (tlv->type == em_tlv_type_eom || tlv->len == 0) {
            break; // End of message or empty TLV
        }

        switch (tlv->type) {
            case em_tlv_type_bss_conf_rsp: {
                // Process BSS Configuration Response TLV
                // Can be more than one for each BSS a classical DPP connector should be assigned to
                if (handle_bss_config_rsp_tlv(tlv, radioconfig, static_cast<size_t>(bss_count))) return -1;
                bss_count++;
                break;
            }
            case em_tlv_type_dflt_8021q_settings:
                // Not handled by UWM right now?
                break;
            case em_tlv_type_traffic_separation_policy:
                // Not handled by UWM right now?
                break;
            case em_tlv_type_ap_mld_config:
                handle_ap_mld_config_tlv(tlv->value, ntohs(tlv->len), bss_ap_mld, &num_bss_ap_mld);
                break;
            case em_tlv_type_bsta_mld_config:
                handle_bsta_mld_config_req(tlv->value, htons(tlv->len));
                break;
            case em_tlv_eht_operations:
                handle_eht_operations_tlv(tlv->value, htons(tlv->len));
                break;
            default:
                em_printfout("Unknown TLV type %d in BSS Configuration Response message", tlv->type);
                break;
        } 

        tlv = em_msg_t::get_next_tlv(tlv, tlv_buff, tlv_buff_len);
    }

    uint8_t frame[MAX_EM_BUFF_SZ] = {0};
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));

    int frame_len = create_bss_config_res_msg(frame, src_al_mac, ntohs(cmdu->id), bss_ap_mld, num_bss_ap_mld);
    EM_ASSERT_MSG_TRUE(frame_len > 0, -1, "Failed to create BSS Configuration Response message");

    // Send the BSS Configuration Result message
    int ret = send_frame(frame, static_cast<unsigned int>(frame_len), src_al_mac);
    EM_ASSERT_MSG_TRUE(ret == 0, -1, "Failed to send BSS Configuration Result message to '" MACSTRFMT "'", MAC2STR(src_al_mac));
    em_printfout("Sent BSS Configuration Result message to '" MACSTRFMT "'", MAC2STR(src_al_mac));

    radioconfig.noofbssconfig = bss_count;

    hash_map_t* em_map = get_mgr()->m_em_map;
    em_t* em = static_cast<em_t *>(hash_map_get_first(em_map));
    dm_network_t network;
    dm_easy_mesh_t* dm = NULL;

    // Organize the configurations by frequency band
    m2ctrl_radioconfig band_radioconfigs[em_freq_band_unknown];
    memset(band_radioconfigs, 0, sizeof(band_radioconfigs));

    for (unsigned int i = 0; i < radioconfig.noofbssconfig; i++) {
        m2ctrl_radioconfig* band_config = &band_radioconfigs[radioconfig.freq[i]];
        unsigned int idx = band_config->noofbssconfig;

        band_config->haultype[idx] = radioconfig.haultype[i];
        memcpy(band_config->ssid[idx], radioconfig.ssid[i], sizeof(radioconfig.ssid[i]));
        memcpy(band_config->password[idx], radioconfig.password[i], sizeof(radioconfig.password[i]));
        band_config->authtype[idx] = radioconfig.authtype[i];
        memcpy(band_config->radio_mac[idx], radioconfig.radio_mac[i], sizeof(radioconfig.radio_mac[i]));
        memcpy(band_config->bssid_mac[idx], radioconfig.bssid_mac[i], sizeof(radioconfig.bssid_mac[i]));
        memcpy(band_config->dpp_connector[idx], radioconfig.dpp_connector[i], sizeof(radioconfig.dpp_connector[i]));
        band_config->key_wrap_authenticator[idx] = radioconfig.key_wrap_authenticator[i];
        band_config->enable[idx] = radioconfig.enable[i];
        band_config->freq[idx] = radioconfig.freq[i];
        band_config->noofbssconfig++;
    }

    // DEBUG: Print the radio configuration
    em_printfout("Radio Config: ");
    for (em_freq_band_t band = em_freq_band_24; band < em_freq_band_unknown; band = static_cast<em_freq_band_t>(band + 1)) {
        m2ctrl_radioconfig& config = band_radioconfigs[band];
        printf("\tFrequency Band: %d\n", band);
        if (config.noofbssconfig == 0) {
            printf("\t\tNo BSS configurations\n");
            continue;
        }
        for (unsigned int i = 0; i < config.noofbssconfig; i++) {
            printf("\t\tBSS %u:\n", i);
            bool is_enabled = config.enable[i];
            printf("\t\t\tEnabled: %s\n", is_enabled ? "true" : "false");
            if (!is_enabled) continue;
            printf("\t\t\tHaul Type: %d\n", config.haultype[i]);
            printf("\t\t\tSSID: %s\n", config.ssid[i]);
            printf("\t\t\tPassword: %s\n", config.password[i]);
            printf("\t\t\tAuth Type: %u\n", config.authtype[i]);
            printf("\t\t\tRadio MAC: " MACSTRFMT "\n", MAC2STR(config.radio_mac[i]));
            printf("\t\t\tBSSID (expected empty): " MACSTRFMT "\n", MAC2STR(config.bssid_mac[i]));
            printf("\t\t\tDPP Connector: %s\n", config.dpp_connector[i]);
            printf("\t\t\tKey Wrap Authenticator (expected 0): %d\n", config.key_wrap_authenticator[i]);
        }
    }

    // For all the nodes, commit the configuration
    while (em != NULL) {
        // Skip AL EM
        if (em->is_al_interface_em()){
            em->set_is_dpp_onboarding(false);
            em = static_cast<em_t *>(hash_map_get_next(em_map, reinterpret_cast<void *>(em)));
            continue;
        }

        m2ctrl_radioconfig* band_radioconfig = &band_radioconfigs[em->get_band()];
        if (band_radioconfig == NULL) {
            em_printfout("No radio configuration for band %d, skipping configuration for node '" MACSTRFMT "'", em->get_band(), MAC2STR(em->get_radio_interface_mac()));
            em = static_cast<em_t *>(hash_map_get_next(em_map, reinterpret_cast<void *>(em)));
            continue;
        }
        
        //Commit controller mac address
        if ((dm = em->get_data_model()) != NULL) {
            memcpy(&network.m_net_info.ctrl_id.mac, src_al_mac, sizeof(mac_address_t));
            dm->set_network(network);
        }
        em->set_is_dpp_onboarding(false);
        if (band_radioconfig->noofbssconfig == 0) {
            em_printfout("No BSS configurations for band %d, skipping configuration for node '" MACSTRFMT "'", band_radioconfig->freq[0], MAC2STR(em->get_radio_interface_mac()));
            em = static_cast<em_t *>(hash_map_get_next(em_map, reinterpret_cast<void *>(em)));
            continue;
        }
        em_printfout("Committing radio configuration to node '" MACSTRFMT "' on band %d with %d BSS configurations", 
                     MAC2STR(em->get_radio_interface_mac()), band_radioconfig->freq[0], band_radioconfig->noofbssconfig);
        if (em_get_ext_hooks()->intercept_agent_event(em, em_bus_event_type_m2ctrl_configuration,
                reinterpret_cast<unsigned char *> (band_radioconfig), sizeof(m2ctrl_radioconfig)) == false) {
            em->get_mgr()->io_process(em_bus_event_type_m2ctrl_configuration, reinterpret_cast<unsigned char *> (band_radioconfig), sizeof(m2ctrl_radioconfig));
            em->set_state(em_state_agent_owconfig_pending);
        }

        em = static_cast<em_t *>(hash_map_get_next(em_map, reinterpret_cast<void *>(em)));
    }


    return 0;
}

int em_configuration_t::handle_bss_config_res_msg(uint8_t *buff, unsigned int len, uint8_t src_al_mac[ETH_ALEN]) {
    // Controller

    /*
    If the Multi-AP Controller receives a BSS Configuration Result message, it shall:
        • send an Agent List message to the newly onboarded Enrollee Multi-AP Agent and all the other existing Multi-AP
        Agents
        • include the Agent List TLV with the list of all the Multi-AP Agents that are part of the Multi-AP network (including the
        newly enrolled Multi-AP Agent itself)
        • set the Multi-AP Profile field in the Agent List TLV to the value of the Multi-AP Profile field of the Multi-AP Profile TLV
        received from each Multi-AP Agent (If the Multi-AP Profile field is not received, set to Profile-1)
        • set the Security field in the Agent List TLV to 1905 Security enabled for all Multi-AP Profile-3 devices onboarded with
        DPP Onboarding, and set the Security field to 1905 Security not enabled otherwise
    */

    /* EasyMesh 17.1.55
    • One BSS Configuration Report TLV (see section 17.2.75) [Profile-3].
    • Zero or one Agent AP MLD Configuration TLV (see section 17.2.96)
    • Zero or one Backhaul STA MLD Configuration TLV (see section 17.2.97)
    • Zero or one EHT Operations TLV (see section 17.2.103)
    */

    em_tlv_t *tlv_buff = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    unsigned int tlv_buff_len = static_cast<unsigned int>(len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));

    em_printfout("Received BSS Configuration Result message from '" MACSTRFMT "'", MAC2STR(src_al_mac));

    em_tlv_t *tlv = em_msg_t::get_first_tlv(tlv_buff, tlv_buff_len);
    EM_ASSERT_NOT_NULL(tlv, -1, "Failed to get first TLV from BSS Configuration Result message");

    while (tlv != NULL) {

        if (tlv->type == em_tlv_type_eom || tlv->len == 0) {
            break; // End of message or empty TLV
        }

        switch (tlv->type) {
            case em_tlv_type_bss_conf_rep:
                // Process BSS Configuration Report TLV
                handle_bss_configuration_report(tlv->value, htons(tlv->len));
                break;
            case em_tlv_type_ap_mld_config:
                handle_ap_mld_config_tlv(tlv->value, ntohs(tlv->len));
                break;
            case em_tlv_type_bsta_mld_config:
                // Not handled by UWM right now?
                break;
            case em_tlv_eht_operations:
                handle_eht_operations_tlv(tlv->value, htons(tlv->len));
                break;
            default:
                em_printfout("Unknown TLV type %d in BSS Configuration Result message", tlv->type);
                break;
        } 

        tlv = em_msg_t::get_next_tlv(tlv, tlv_buff, tlv_buff_len);
    }

    uint8_t frame[MAX_EM_BUFF_SZ] = {0};

    int frame_len = create_agent_list_msg(frame, src_al_mac);
    EM_ASSERT_MSG_TRUE(frame_len > 0, -1, "Failed to create Agent List message");

    // Send the Agent List message
    int ret = send_frame(frame, static_cast<unsigned int>(frame_len), src_al_mac);
    EM_ASSERT_MSG_TRUE(ret == 0, -1, "Failed to send Agent List message to '" MACSTRFMT "'", MAC2STR(src_al_mac));
    em_printfout("Sent Agent List message to '" MACSTRFMT "'", MAC2STR(src_al_mac));

    // Set to WSC M2 Sent state, which can be used to kick off the rest
    em_bus_event_type_m2_tx_params_t   raw;

    set_state(em_state_ctrl_wsc_m2_sent);
    memcpy(raw.al, src_al_mac, sizeof(mac_address_t));
    memcpy(raw.radio, get_radio_interface_mac(), sizeof(mac_address_t));

	get_mgr()->io_process(em_bus_event_type_m2_tx, reinterpret_cast<unsigned char *> (&raw), sizeof(em_bus_event_type_m2_tx_params_t));

    return 0;
}

int em_configuration_t::handle_agent_list_msg(uint8_t *buff, unsigned int len, uint8_t src_al_mac[ETH_ALEN]) {
    // Agent

    em_tlv_t *tlv_buff = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    unsigned int tlv_buff_len = static_cast<unsigned int>(len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));

    em_printfout("Received Agent List message from '" MACSTRFMT "'", MAC2STR(src_al_mac));

    em_tlv_t *tlv = em_msg_t::get_tlv(tlv_buff, tlv_buff_len, em_tlv_type_agent_list);
    EM_ASSERT_NOT_NULL(tlv, -1, "Failed to get Agent List TLV from Agent List message");


    em_agent_list_t* agent_list_tlv = reinterpret_cast<em_agent_list_t *>(tlv->value);

    em_agent_list_agent_t* agent_list = reinterpret_cast<em_agent_list_agent_t *>(agent_list_tlv->agents);
    for (size_t i = 0; i < agent_list_tlv->num_agents; i++) {

        em_agent_list_agent_t* agent = &agent_list[i];

        em_printfout("Agent %zu: MAC: " MACSTRFMT ", Profile: %d, Security: %s", i + 1, MAC2STR(agent->agent_mac), agent->multi_ap_profile,
                     agent->security ? "Enabled" : "Not Enabled");

        // TODO: DM? I don't think so?
        // This message is recieved on the agent side so theres no DM agent list to update here, just the DM for this agent
    }

    dm_network_t network;
    dm_easy_mesh_t *dm = get_data_model();
    //Commit controller mac address and upgrade to onboarded proxy agent
    if ((dm != NULL)) {
        memcpy(&network.m_net_info.ctrl_id.mac, src_al_mac, sizeof(mac_address_t));
        dm->set_network(network);
        if (get_mgr()->get_al_node() != NULL) {
            get_ec_mgr().upgrade_to_onboarded_proxy_agent(src_al_mac);
            set_is_dpp_onboarding(false);
            get_mgr()->get_al_node()->set_is_dpp_onboarding(false); // Just in case
        }
    }
    return 0;
}

int em_configuration_t::create_encrypted_settings(unsigned char *buff, em_haul_type_t haul_type)
{
    data_elem_attr_t *attr;
    short len = 0;
    unsigned char *tmp;
    unsigned int size = 0, cipher_len, plain_len;
    unsigned char iv[AES_BLOCK_SIZE];
    unsigned char plain[MAX_EM_BUFF_SZ];
    unsigned short auth_type, encr_type;
    unsigned char hash[SHA256_MAC_LEN];
    unsigned char *keywrap_data_addr[1];
    size_t keywrap_data_length[1];
    const unsigned char wfa_vendor_oui_local[EM_VENDOR_OUI_SIZE] = {0x00, 0x37, 0x2a};
    em_network_ssid_info_t *net_ssid_info;
    memset(plain, 0, MAX_EM_BUFF_SZ);
    tmp = plain;
    len = 0;

    dm_easy_mesh_t *dm = get_data_model();
    unsigned int radio_exists, i;
    dm_radio_t * radio = NULL;

    for (i = 0; i < dm->get_num_radios(); i++) {
        radio = dm->get_radio(i);
        if (memcmp(radio->m_radio_info.id.ruid, get_radio_interface_mac(), sizeof(mac_address_t)) == 0) {
            radio_exists = true;
            break;
        }
    }
    if (radio_exists == false) {
        em_printfout("Radio does not exist, return len as 0.");
        return len;
    }
    em_printfout("radio:%s haul_type=%d radio no of bss=%d",
        util::mac_to_string(get_radio_interface_mac()).c_str(), haul_type, radio->m_radio_info.number_of_bss);

    if ((net_ssid_info = get_network_ssid_info_by_haul_type(haul_type)) == NULL) {
        em_printfout("Could not find network ssid information for haul type %d", haul_type);
        return 0;
    }
    em_printfout("ssid: %s, passphrase: %s, Auth Type: %s\n", net_ssid_info->ssid, net_ssid_info->pass_phrase, net_ssid_info->auth_type);

    auth_type = get_Auth_type_hex(net_ssid_info->auth_type);

    if((get_band() == em_freq_band_6) && ((auth_type == EM_AUTH_WPA2PSK) ||
                                         (auth_type == EM_AUTH_WPA2) ||
                                         (auth_type == EM_AUTH_OPEN) ||
                                         (auth_type == EM_AUTH_WPA3_TRANSITION))) {
        // WPA2 Personal and open and WPA3 personal transition authentication type does not
        // support for 6Ghz, Hence settings default authentication type.
        auth_type = EM_AUTH_WPA3_PERSONAL;
    }

#if defined(_PLATFORM_RASPBERRYPI_)
    // For Raspberry Pi, we need to use WPA3 Transition mode instead of WPA3 Personal
    // as Raspberry Pi supplicant version does not have full support of WPA3 Personal.
    if (auth_type == EM_AUTH_WPA3_PERSONAL) {
        auth_type = EM_AUTH_WPA3_TRANSITION;
    }
#endif

    // Add vendor extension for haul type with Multi-AP Extension subelement identifier
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_vendor_ext);
    // WFA Vendor OUI + Multi-AP Extension subelement identifier + subelement length + bsstype
    size = EM_VENDOR_OUI_SIZE + 3;
    attr->len = htons(static_cast<short unsigned int> (size));
    memcpy(reinterpret_cast<char *> (attr->val), wfa_vendor_oui_local, EM_VENDOR_OUI_SIZE);
    attr->val[EM_VENDOR_OUI_SIZE] = static_cast<unsigned char> (EM_MULTI_AP_EXT_SUBELEM_ID); // Multi-AP subelement id
    attr->val[EM_VENDOR_OUI_SIZE + 1] = static_cast<unsigned char> (EM_MULTI_AP_EXT_SUBELEM_LEN);
    attr->val[EM_VENDOR_OUI_SIZE + 2] = static_cast<unsigned char> (get_bss_type_for_haul(haul_type));

    len += static_cast<short> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // Add vendor extension for comcast haul type
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_vendor_ext);
    size = EM_VENDOR_OUI_SIZE + sizeof(vendor_ext_attr_id_t) + sizeof(em_haul_type_t);
    attr->len = htons(static_cast<short unsigned int> (size));
    memcpy(reinterpret_cast<char *> (attr->val), comcast_vendor_oui, EM_VENDOR_OUI_SIZE);
    attr->val[EM_VENDOR_OUI_SIZE] = static_cast<unsigned char> (vendor_ext_attr_id_haul_type);
    attr->val[EM_VENDOR_OUI_SIZE + 1] = static_cast<unsigned char> (haul_type);

    len += static_cast<short> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // ssid
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_ssid);
    size = static_cast<unsigned int> (strlen(net_ssid_info->ssid) + 1);
    attr->len = htons(static_cast<short unsigned int> (size));
    snprintf(reinterpret_cast<char *> (attr->val), size, "%s", net_ssid_info->ssid);

    len += static_cast<short> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // auth type
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_auth_type);
    size = sizeof(auth_type);
    attr->len = htons(static_cast<short unsigned int> (size));
    auth_type = htons(auth_type);
    memcpy(reinterpret_cast<char *> (attr->val), reinterpret_cast<unsigned char *> (&auth_type), size);

    len += static_cast<short> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // encr type
    encr_type = EM_ENCR_AES;
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_encryption_type);
    size = sizeof(encr_type);
    attr->len = htons(static_cast<short unsigned int> (size));
    encr_type = htons(encr_type);
    memcpy(reinterpret_cast<char *> (attr->val), reinterpret_cast<unsigned char *> (&encr_type), size);

    len += static_cast<short> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // network key
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_network_key);
    size = static_cast<unsigned int> (strlen(net_ssid_info->pass_phrase) + 1);
    attr->len = htons(static_cast<short unsigned int> (size));
    snprintf(reinterpret_cast<char *> (attr->val), size, "%s", net_ssid_info->pass_phrase);

    len += static_cast<short> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // mac address
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_mac_address);
    size = sizeof(mac_address_t);
    attr->len = htons(static_cast<short unsigned int> (size));
    memcpy(reinterpret_cast<char *> (attr->val), const_cast<unsigned char *> (get_radio_interface_mac()), size);

    len += static_cast<short> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    // key wrap
    keywrap_data_addr[0] = plain;
    keywrap_data_length[0] = static_cast<size_t> (len);
    if (em_crypto_t::platform_hmac_SHA256(m_auth_key, WPS_AUTHKEY_LEN, 1, keywrap_data_addr, keywrap_data_length, hash) != 1) {
	    printf("%s:%d: Authenticator create failed\n", __func__, __LINE__);
	    return 0;
    }
    attr = reinterpret_cast<data_elem_attr_t *> (tmp);
    attr->id = htons(attr_id_key_wrap_authenticator);
    size = EM_KEY_WRAP_TLV_LEN;
    attr->len = htons(static_cast<short unsigned int> (size));
    memcpy(reinterpret_cast<char *> (attr->val), const_cast<unsigned char *> (hash), EM_KEY_WRAP_TLV_LEN);

    len += static_cast<short> (sizeof(data_elem_attr_t) + size);
    tmp += (sizeof(data_elem_attr_t) + size);

    if (em_crypto_t::generate_iv(iv, AES_BLOCK_SIZE) != 1) {
	    printf("%s:%d: iv generate failed\n", __func__, __LINE__);
	    return 0;
    }

    memcpy(buff, iv, AES_BLOCK_SIZE);

    plain_len = static_cast<unsigned int> (len);

    // encrypt the m2 data
    if (em_crypto_t::platform_aes_128_cbc_encrypt(m_key_wrap_key, iv, plain, plain_len, buff + AES_BLOCK_SIZE, &cipher_len) != 1) {
	    printf("%s:%d: platform encrypt failed\n", __func__, __LINE__);
	    return 0;
    }

    em_printfout("Encrypted for radio:%s haul_type:%d length:%u plain_len:%u",
        util::mac_to_string(get_radio_interface_mac()).c_str(), haul_type, cipher_len + AES_BLOCK_SIZE, plain_len);
    return static_cast<int> (cipher_len) + AES_BLOCK_SIZE;
}

uint32_t em_configuration_t::get_Auth_type_hex(const char *security_mode) {
    for (size_t i = 0; i < sizeof(securityTypeMap)/sizeof(securityTypeMap[0]); i++) {
        if (strcmp(security_mode, securityTypeMap[i].name) == 0) {
            return securityTypeMap[i].hex;
        }
    }
    // Return the default value.
    return EM_AUTH_WPA3_PERSONAL;
}

int em_configuration_t::create_authenticator(unsigned char *buff)
{
    unsigned char *addr[2];
    size_t length[2];
    unsigned char hash[SHA256_MAC_LEN];

    addr[0] = m_m1_msg;
    addr[1] = m_m2_msg;
    length[0] = m_m1_length;
    length[1] = m_m2_length;

    //printf( "%s:%d m1 addr:%s::length:%d,\n", __func__, __LINE__, addr[0], length[0]);
    //util::print_hex_dump(length[0], addr[0]);
    //printf( "%s:%d m2 addr:%s::length:%d,\n", __func__, __LINE__, addr[1], length[1]);
    //util::print_hex_dump(length[1], addr[1]);

    if (em_crypto_t::platform_hmac_SHA256(m_auth_key, WPS_AUTHKEY_LEN, 2, addr, length, hash) != 1) {
        printf("%s:%d: Authenticator create failed\n", __func__, __LINE__);
        return -1;
    }
    memcpy(buff, hash, AUTHENTICATOR_LEN);

    return AUTHENTICATOR_LEN;
}

em_wsc_msg_type_t em_configuration_t::get_wsc_msg_type(unsigned char *buff, unsigned int len)
{
    em_tlv_t    *tlv;
    data_elem_attr_t    *attr;
    unsigned int tmp_len_tlvs, tmp_len_attribs;

    tlv = reinterpret_cast<em_tlv_t *> (buff); tmp_len_tlvs = len;

    /* Both walks check a declared length against what's remaining before trusting it. */
    while ((tmp_len_tlvs >= static_cast<unsigned int> (sizeof(em_tlv_t))) && (tlv->type != em_tlv_type_eom)) {
        unsigned int tlv_val_len = ntohs(tlv->len);
        if (tmp_len_tlvs < static_cast<unsigned int> (sizeof(em_tlv_t)) + tlv_val_len) {
            break;
        }

        if (tlv->type == em_tlv_type_wsc) {
            tmp_len_attribs = tlv_val_len;
            attr = reinterpret_cast<data_elem_attr_t *> (tlv->value);

            while (tmp_len_attribs >= static_cast<unsigned int> (sizeof(data_elem_attr_t))) {
                unsigned int attr_val_len = ntohs(attr->len);
                if (tmp_len_attribs < static_cast<unsigned int> (sizeof(data_elem_attr_t)) + attr_val_len) {
                    break;
                }

                if (ntohs(attr->id) == attr_id_msg_type && attr_val_len >= 1) {
                    return static_cast<em_wsc_msg_type_t> (attr->val[0]);
                }

                tmp_len_attribs -= static_cast<unsigned int> (sizeof(data_elem_attr_t)) + attr_val_len;
                attr = reinterpret_cast<data_elem_attr_t *> (reinterpret_cast<unsigned char *> (attr) + sizeof(data_elem_attr_t) + attr_val_len);
            }
        }

        tmp_len_tlvs -= static_cast<unsigned int> (sizeof(em_tlv_t)) + tlv_val_len;
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + tlv_val_len);
    }

    return em_wsc_msg_type_none;
}

int em_configuration_t::handle_ap_radio_advanced_cap(unsigned char *buff, unsigned int len)
{
    //dm_easy_mesh_t *dm;
    //dm = get_data_model();

    return 0;
}

int em_configuration_t::handle_ap_radio_basic_cap(unsigned char *buff, unsigned int len)
{
	dm_radio_t * radio;
	mac_address_t	ruid;
	unsigned int i, j;
	em_radio_info_t *radio_info;
	bool radio_exists = false;
	bool op_class_exists = false;
	mac_addr_str_t mac_str;
	em_ap_radio_basic_cap_t		*radio_basic_cap = reinterpret_cast<em_ap_radio_basic_cap_t *> (buff);
	em_op_class_t *basic_cap_op_class;
	em_op_class_info_t	op_class_info;
	dm_op_class_t *op_class_obj;

	dm_easy_mesh_t *dm = get_data_model();

	memcpy(ruid, radio_basic_cap->ruid, sizeof(mac_address_t));
	dm_easy_mesh_t::macbytes_to_string(ruid, mac_str);
	for (i = 0; i < dm->get_num_radios(); i++) {
		radio = dm->get_radio(i);
		if (memcmp(radio->m_radio_info.intf.mac, ruid, sizeof(mac_address_t)) == 0) {
			radio_exists = true;
			break;
		}
	}
    if (radio_exists == false) {
        unsigned int radio_index = dm->get_num_radios();
        if (radio_index >= EM_MAX_BANDS) {
            em_printfout("Error: Cannot add radio %s: maximum radios limit reached (%d)", mac_str, EM_MAX_BANDS);
            return -1;
        }
        em_printfout("Radio does not exist, getting radio at index: %d", radio_index);
        radio = dm->get_radio(radio_index);
        memset(&radio->m_radio_info, 0, sizeof(em_radio_info_t));
        dm->set_num_radios(radio_index + 1);
    }

	radio_info = &radio->m_radio_info;
	memcpy(radio_info->intf.mac, ruid, sizeof(mac_address_t));
	radio_info->enabled = true;
	radio_info->number_of_bss = radio_basic_cap->num_bss;
	dm->set_db_cfg_param(db_cfg_type_radio_list_update, "");

	basic_cap_op_class = radio_basic_cap->op_classes;
	if (basic_cap_op_class != NULL) {
		for (i = 0; i < radio_basic_cap->op_class_num; i++) {
			memset(&op_class_info, 0, sizeof(em_op_class_info_t));
			memcpy(op_class_info.id.ruid, ruid, sizeof(mac_address_t));
			op_class_info.id.type = em_op_class_type_capability;
			op_class_info.op_class = static_cast<unsigned int> (basic_cap_op_class->op_class);
			op_class_info.id.op_class = op_class_info.op_class;
			op_class_info.max_tx_power = static_cast<int8_t> (basic_cap_op_class->max_tx_eirp);
			op_class_info.num_channels = static_cast<unsigned int> (basic_cap_op_class->num);
			for (j = 0; j < op_class_info.num_channels; j++) {
				op_class_info.channels[j] = static_cast<unsigned int> (basic_cap_op_class->channels.channel[j]);
			}
			basic_cap_op_class = reinterpret_cast<em_op_class_t *>(reinterpret_cast<unsigned char *> (basic_cap_op_class) + sizeof(em_op_class_t) + op_class_info.num_channels);
 			op_class_obj = &dm->m_op_class[0];
			op_class_obj = &dm->m_op_class[0];
			// now check if the op_class already exists
			for (j = 0; j < dm->get_num_op_class(); j++) {
				op_class_obj = &dm->m_op_class[j];
				if ((memcmp(op_class_obj->m_op_class_info.id.ruid, op_class_info.id.ruid, sizeof(mac_address_t)) == 0) &&
					(op_class_obj->m_op_class_info.id.type == op_class_info.id.type) &&
					(op_class_obj->m_op_class_info.id.op_class == op_class_info.id.op_class)) {
					op_class_exists = true;
					break;
				}
			}

			if (op_class_exists == true) {
				op_class_exists = false;
			} else {
				if (dm->get_num_op_class() >= EM_MAX_OPCLASS) {
					em_printfout("Max limit reached for op class entries in datamodel, cannot add more entries");
					continue;
				}
				op_class_obj = &dm->m_op_class[dm->get_num_op_class()];
				dm->set_num_op_class(dm->get_num_op_class() + 1);
			}
			memcpy(&op_class_obj->m_op_class_info, &op_class_info, sizeof(em_op_class_info_t));
			dm->set_db_cfg_param(db_cfg_type_op_class_list_update, "");
		}
	} else {
		printf("%s:%d basic_cap_op_class is NULL \n", __func__, __LINE__);
	}

	return 0;
}

int em_configuration_t::handle_autoconfig_wsc_m1(unsigned char *buff, unsigned int len)
{
    unsigned char msg[MAX_EM_BUFF_SZ*em_haul_type_max] = {0};
    unsigned int sz = 0;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    em_tlv_t    *tlv;
    unsigned int tlv_len;
    em_bus_event_type_m2_tx_params_t   raw;

    const em_profile_type_t peer_profile = get_peer_profile(reinterpret_cast<em_raw_hdr_t *>(buff)->src);
    em_printfout("Received autoconfig wsc m1 msg len:%u AL MAC: %s radio id %s peer profile %d", len,
        util::mac_to_string(get_peer_mac()).c_str(), util::mac_to_string(get_radio_interface_mac()).c_str(), peer_profile);

    /* len must cover the fixed headers, or the subtraction below wraps and the TLV walk overruns. */
    if (len < static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))) {
        em_printfout("Error: Message too short for header, len:%u", len);
        return -1;
    }

    if (em_msg_t(em_msg_type_autoconf_wsc, peer_profile, buff, len).validate(errors) == 0) {
        em_printfout("Received autoconfig wsc m1 msg failed validation");
        return -1;
    }

    tlv = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tlv_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));

    /* Refreshed from every M1: drop the old value so a stopped agent doesn't look stuck on it. */
    dm_easy_mesh_t *ext_dm = get_data_model();
    if (ext_dm != NULL) {
        em_ext_device_info_t *edi = &ext_dm->get_device()->get_device_info()->extended_info;
        memset(edi, 0, sizeof(*edi));
    }

    while ((tlv_len >= static_cast<unsigned int> (sizeof(em_tlv_t))) && (tlv->type != em_tlv_type_eom)) {
        unsigned int val_len = ntohs(tlv->len);

        /* Never hand a peer-declared length to a parser before confirming it fits. */
        if (tlv_len < static_cast<unsigned int> (sizeof(em_tlv_t)) + val_len) {
            em_printfout("Truncated TLV: type %d declares %u bytes, %u remaining", tlv->type, val_len, tlv_len);
            break;
        }

        if (tlv->type == em_tlv_type_ap_radio_basic_cap) {
            handle_ap_radio_basic_cap(tlv->value, val_len);
        } else if (tlv->type == em_tlv_type_wsc) {
            if (handle_wsc_m1(tlv->value, val_len) != 0) {
                em_printfout("handle_wsc_m1 message failed");
                return -1;
            }
        } else if (tlv->type == em_tlv_type_profile_2_ap_cap) {
        } else if (tlv->type == em_tlv_type_ap_radio_advanced_cap) {
            handle_ap_radio_advanced_cap(tlv->value, val_len);
        } else if (tlv->type == em_tlv_type_vendor_specific) {
            handle_vendor_specific_tlv(tlv->value, val_len);
        }

        tlv_len -= static_cast<unsigned int> (sizeof(em_tlv_t)) + val_len;
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + val_len);
    }

    int ret = create_autoconfig_wsc_m2_msg(msg, ntohs(cmdu->id));
    if (ret <= 0) {
        return -1;
    }
    sz = static_cast<unsigned int> (ret);

    if (em_msg_t(em_msg_type_autoconf_wsc, em_profile_type_3, msg, sz).validate(errors) == 0) {
        em_printfout("Autoconfig wsc m2 msg failed validation in tx end");

        return -1;
    }

    if (send_frame(msg, sz)  < 0) {
        em_printfout("autoconfig wsc m2 send failed, error:%d", errno);
        return -1;
    }

    em_printfout("Removing previous em_config command for radio " MACSTRFMT, MAC2STR(get_radio_interface_mac()));
    if (em_orch_t *orch = get_mgr()->get_orch()) {
	 orch->remove_em_config_cmd_for_em(get_radio_interface_mac());
    }

	set_state(em_state_ctrl_wsc_m2_sent);
	em_printfout("autoconfig wsc m2 send, len:%u", sz);
    memcpy(raw.al, const_cast<unsigned char *> (get_peer_mac()), sizeof(mac_address_t));
    memcpy(raw.radio, get_radio_interface_mac(), sizeof(mac_address_t));

	get_mgr()->io_process(em_bus_event_type_m2_tx, reinterpret_cast<unsigned char *> (&raw), sizeof(em_bus_event_type_m2_tx_params_t));


    return 0;
}

int em_configuration_t::handle_autoconfig_resp(unsigned char *buff, unsigned int len)
{
    unsigned char msg[MAX_EM_BUFF_SZ*2];
    unsigned int sz;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    bool early_ap_cap_requested = false;
    em_tlv_t *ctrl_cap_tlv;
    const em_ctrl_cap_t *ctrl_cap;
    int early_cap_len = 0;
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));

    /* len must cover the fixed headers, or the subtraction/pointer math below overruns. */
    if (len < static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))) {
        em_printfout("Error: Message too short for header, len:%u", len);
        return -1;
    }

    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *> (buff);
    em_printfout("Received autoconfig resp from " MACSTRFMT, MAC2STR(hdr->src));

    em_profile_type_t parsed_profile = em_profile_type_reserved;
    if (em_msg_t(buff + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)),
                len - static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_profile_type(&parsed_profile) == false ||
        parsed_profile == em_profile_type_reserved) {
        // For backward compatibility with earlier EasyMesh specifications.
        set_peer_profile(hdr->src, em_profile_type_1);
    } else {
        set_peer_profile(hdr->src, parsed_profile);
    }

    if (em_msg_t(em_msg_type_autoconf_resp, get_peer_profile(hdr->src), buff, len).validate(errors) == 0) {
        printf("received autoconfig resp msg failed validation\n");

        return -1;
    }

    // If this contains a DPP Chirp TLV, forward to EC manager for handling.
    em_tlv_t *dpp_chirp_tlv = em_msg_t(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t), len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_tlv(em_tlv_type_dpp_chirp_value);
    if (dpp_chirp_tlv) {
        em_printfout("Found DPP Chirp in Autoconfig Response, forwarding to EC");
        return get_ec_mgr().handle_autoconf_resp_chirp(reinterpret_cast<em_dpp_chirp_value_t*>(dpp_chirp_tlv->value), SWAP_LITTLE_ENDIAN(dpp_chirp_tlv->len), hdr->src);
    }

    // Offer every TLV to the extension after validating its bounds.
    em_tlv_t *tlv = reinterpret_cast<em_tlv_t *>(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    int tlv_remaining = static_cast<int>(len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));
    while (tlv_remaining >= static_cast<int> (sizeof(em_tlv_t))) {
        unsigned int val_len = ntohs(tlv->len);
        if ((tlv->type == em_tlv_type_eom) ||
                (static_cast<unsigned int> (tlv_remaining) < sizeof(em_tlv_t) + val_len)) {
            break;
        }
        em_get_ext_hooks()->handle_tlv(em_msg_type_autoconf_resp, tlv->type, tlv->value, static_cast<unsigned short> (val_len));
        tlv_remaining -= static_cast<int> (sizeof(em_tlv_t) + val_len);
        tlv = reinterpret_cast<em_tlv_t *>(reinterpret_cast<unsigned char *>(tlv) + sizeof(em_tlv_t) + val_len);
    }

    if (get_is_dpp_onboarding()) {
        // If DPP onboarding is enabled, we end here and start securing the 1905 layer
        set_state(em_state_agent_1905_securing); // Set state to avoid follow-on autoconf messages
        ec_manager_t &ec_mgr = get_ec_mgr();
        em_printfout("DPP Onboarding - starting 1905 security with controller " MACSTRFMT, MAC2STR(hdr->src));
        // Set peer AL MAC to controller AL MAC
        memcpy(ec_mgr.get_al_conn_ctx(NULL)->peer_al_mac, hdr->src, sizeof(mac_address_t));
        return get_ec_mgr().start_secure_1905_layer(hdr->src) ? 0 : -1;
    }

    ctrl_cap_tlv = em_msg_t(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t),
            len - static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_tlv(em_tlv_type_ctrl_cap);
    if ((ctrl_cap_tlv != nullptr) && (ntohs(ctrl_cap_tlv->len) >= sizeof(em_ctrl_cap_t))) {
        ctrl_cap = reinterpret_cast<const em_ctrl_cap_t *>(ctrl_cap_tlv->value);
        early_ap_cap_requested = (ctrl_cap->early_ap_capability != 0);
    }

    dm_easy_mesh_t *dm = get_data_model();
    if (early_ap_cap_requested && (dm != NULL)) {
        early_cap_len = static_cast<em_t *>(this)->send_early_ap_cap_report_msg(buff, ntohs(cmdu->id));
        if (early_cap_len < 0) {
            em_printfout("Error: Failed to send Early AP Capability Report message");
            return -1;
        }
    }


    printf("Received resp and validated...creating M1 msg\n");
    int msg_len = create_autoconfig_wsc_m1_msg(msg, sizeof(msg), hdr->src);
    if (msg_len < 0) {
        em_printfout("Error: Failed to create autoconfig wsc m1 msg");
        return -1;
    }
    sz = static_cast<unsigned int>(msg_len);

    if (em_msg_t(em_msg_type_autoconf_wsc, em_profile_type_3, msg, sz).validate(errors) == 0) {
        em_printfout("Error: autoconfig wsc m1 validation failed");

        return -1;
    }

    if (send_frame(msg, sz)  < 0) {
        em_printfout("Error: autoconfig wsc m1 send failed, error:%d", errno);

        return -1;
    }
    em_printfout("autoconfig wsc m1 send success, len:%d", sz);
    set_state(em_state_agent_wsc_m2_pending);

    return 0;   
}

int em_configuration_t::handle_autoconfig_search(unsigned char *buff, unsigned int len)
{
    unsigned char msg[MAX_EM_BUFF_SZ];
    unsigned int sz = 0;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    em_freq_band_t  band;
    mac_address_t al_mac;
    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *> (buff);

    /* len must cover the fixed headers, or the subtraction/pointer math below overruns. */
    if (len < static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))) {
        em_printfout("Error: Message too short for header, len:%u", len);
        return -1;
    }

    em_profile_type_t parsed_search_profile = em_profile_type_reserved;
    if (em_msg_t(buff + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)),
               len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_profile_type(&parsed_search_profile) == false ||
        parsed_search_profile == em_profile_type_reserved) {
        em_printfout("Could not get peer profile type, fallback to profile type 1");
        set_peer_profile(hdr->src, em_profile_type_1);
    } else {
        set_peer_profile(hdr->src, parsed_search_profile);
    }
    const em_profile_type_t search_profile = (parsed_search_profile == em_profile_type_reserved) ? em_profile_type_1 : parsed_search_profile;
    em_printfout("Received autoconfig search with profile type %d", search_profile);
    if (em_msg_t(em_msg_type_autoconf_search, search_profile, buff, len).validate(errors) == 0) {
        em_printfout("received autoconfig search msg failed validation");
        return -1;
    }

    if (em_msg_t(buff + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)), len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_freq_band(&band) == false) {
        em_printfout("Could not get freq band");
        return -1;
    }

    if (em_msg_t(buff + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)), len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_al_mac_address(al_mac) == false) {
        em_printfout("Could not get al mac address");
        return -1;
    }

    // stop sending autoconfig response until the agent DM is available
    if (get_service_type() == em_service_type_ctrl && get_mgr()->get_data_model(GLOBAL_NET_ID, al_mac) == NULL) {
        em_printfout("AutoConfig Response suppressed: agent DM unavailable for "
                     MACSTRFMT, MAC2STR(al_mac));
        return -1;
    }

    bool peer_is_emplus = false;
    {
        em_supported_service_t svc = {};
        if (em_msg_t(buff + (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)), len - static_cast<unsigned int>(sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_supported_service(&svc)) {
            for (unsigned int i = 0; i < svc.num && i < EM_MAX_SERVICE; i++) {
                if (svc.service[i] == em_service_type_emplus_agent) {
                    peer_is_emplus = true;
                    break;
                }
            }
        }
    }

    ec_manager_t &ec_mgr = get_ec_mgr();

    // Autoconf Search (extended) optionally contains a DPP chirp
    // If we find a chirp, forward to the EC manager for handling
    em_tlv_t *dpp_chirp_tlv = em_msg_t(buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t), len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t))).get_tlv(em_tlv_type_dpp_chirp_value);
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));
    if (dpp_chirp_tlv) {
        em_printfout("Found DPP Chirp in Autoconfig Search (extended), forwarding to EC");
        return ec_mgr.handle_autoconf_chirp(reinterpret_cast<em_dpp_chirp_value_t*>(dpp_chirp_tlv->value), SWAP_LITTLE_ENDIAN(dpp_chirp_tlv->len), al_mac, ntohs(cmdu->id), peer_is_emplus);
    }
    
    int msg_len = create_autoconfig_resp_msg(msg, band, al_mac, ntohs(cmdu->id), nullptr, 0, peer_is_emplus);
    if (msg_len < 0) {
        em_printfout("Error: Failed to create autoconfig response msg");
        return -1;
    }
    sz = static_cast<unsigned int>(msg_len);
    if (em_msg_t(em_msg_type_autoconf_resp, em_profile_type_3, msg, sz).validate(errors) == 0) {
        em_printfout("Error: autoconfig rsp validation failed");

        //return -1;
    }

    if (send_frame(msg, sz)  < 0) {
        em_printfout("Error: autoconfig rsp send failed, error:%d", errno);

        return -1;
    }
    em_printfout("autoconfig rsp send success");

    if (!get_is_dpp_onboarding()) {
        set_state(em_state_ctrl_wsc_m1_pending);
    }

    return 0;

}

int em_configuration_t::handle_autoconfig_renew(unsigned char *buff, unsigned int len)
{
    em_raw_hdr_t *hdr;
    char* errors[EM_MAX_TLV_MEMBERS];
    em_bus_event_type_cfg_renew_params_t raw;

    if (em_msg_t(em_msg_type_autoconf_renew, em_profile_type_2, buff, len).validate(errors) == 0) {

        printf("autoconfig renew validation failed\n");
        return -1;

    }

    hdr = reinterpret_cast<em_raw_hdr_t *> (buff);

    memcpy(raw.radio, get_radio_interface_mac(), sizeof(mac_address_t));
    memcpy(raw.ctrl_src, hdr->src, sizeof(mac_address_t));
    
	get_mgr()->io_process(em_bus_event_type_cfg_renew, reinterpret_cast<unsigned char *> (&raw), sizeof(em_bus_event_type_cfg_renew_params_t));

    return 0;
}

void em_configuration_t::process_msg(unsigned char *data, unsigned int len)
{
    unsigned char *tlvs;
    unsigned int tlvs_len;
    std::vector<em_t *> em_radios;
    bool any_al_topo_sync_pending = false;
    em_t *refresh_topo_em = NULL;

    if (len < sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)) {
        em_printfout("Error: Message too short for header, len:%u", len);
        return;
    }

    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *>(data + sizeof(em_raw_hdr_t));
            
    tlvs = data + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t);
    tlvs_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(data);
    uint8_t *src_al_mac = hdr->src;

    switch (htons(cmdu->type)) {
        case em_msg_type_autoconf_search:
            if (get_service_type() == em_service_type_ctrl) {
                handle_autoconfig_search(data, len);

            } else if (get_service_type() == em_service_type_agent) {
                printf("%s:%d: received em_msg_type_autoconf_search message in agent ... dropping\n", __func__, __LINE__);
            }

            break;

        case em_msg_type_autoconf_resp:
            if (((get_service_type() == em_service_type_agent &&
                    get_state() == em_state_agent_autoconfig_rsp_pending) ||
                (get_service_type() == em_service_type_agent && get_is_dpp_onboarding())) && get_state() != em_state_agent_1905_securing) {
                handle_autoconfig_resp(data, len);
            }
            break;

        case em_msg_type_autoconf_wsc:
            if ((get_wsc_msg_type(tlvs, tlvs_len) == em_wsc_msg_type_m2) &&
                    (get_service_type() == em_service_type_agent) && (get_state() == em_state_agent_wsc_m2_pending)) {
                        printf("%s:%d: received wsc_m2 len:%d\n", __func__, __LINE__, len);
                        handle_autoconfig_wsc_m2(data, len);
            } else if ((get_wsc_msg_type(tlvs, tlvs_len) == em_wsc_msg_type_m1) &&
                    (get_service_type() == em_service_type_ctrl) && (get_state() == em_state_ctrl_wsc_m1_pending))  {
                        printf("%s:%d: received wsc_m1 len:%d\n", __func__, __LINE__, len);
                        handle_autoconfig_wsc_m1(data, len);
            }

            break;

        case em_msg_type_autoconf_renew:
            if (get_service_type() == em_service_type_agent) {
                handle_autoconfig_renew(data, len);
            }
            break;

        case em_msg_type_topo_query:
            {
                int len = 0;
                std::vector<em_t*> em_radios;
                get_mgr()->get_all_em_for_al_mac(hdr->dst, em_radios);
                for (auto &em : em_radios) {
                    em_state_t state = em->get_state();
                    if ((em->get_service_type() == em_service_type_agent) &&
                        (state < em_state_agent_onewifi_bssconfig_ind) &&
                        (state != em_state_agent_wsc_m2_processed)) {
                        em_printfout("radio %s is not ready for topology query, ignoring, em state is: [%s]", util::mac_to_string(em->get_radio_interface_mac()).c_str(), em_t::state_2_str(state));
                        em_radios.clear();
                        return;
                    }
                }
                em_printfout("All radios are ready for topology query for al_mac:%s, sending topology response", util::mac_to_string(hdr->dst).c_str());
                len = send_topology_response_msg(data, ntohs(cmdu->id));
                if(len) {
                    for(auto &em : em_radios) {
                        if ((em->get_service_type() != em_service_type_agent) || (em->get_state() < em_state_agent_topo_synchronized)) {
                            em->set_state(em_state_agent_topo_synchronized);
                        }
                    }
                    em_printfout("Sent topology response message");
                }
                em_radios.clear();
            }
			break;

        case em_msg_type_topo_resp:
            // Accept topo_resp if this radio is in topo_sync_pending, OR if any
            // AL radio for sta_assoc (sta_assoc dispatches only one radio so the response
            // may land on a different radio than the one that sent the query).
            get_mgr()->get_all_em_for_al_mac(get_data_model()->get_agent_al_interface_mac(), em_radios);
            any_al_topo_sync_pending = false;
            refresh_topo_em = NULL;
            for (auto *radio : em_radios) {
                if (radio->get_state() == em_state_ctrl_topo_sync_pending) {
                    any_al_topo_sync_pending = true;
                }
                // The refresh query may have been sent by another radio of the same AL than the one that gets the response
                if (radio->m_pending_topo_query == static_cast<int32_t> (ntohs(cmdu->id))) {
                    refresh_topo_em = radio;
                }
            }
            if ((get_service_type() == em_service_type_ctrl) &&
                (get_state() == em_state_ctrl_topo_sync_pending || any_al_topo_sync_pending)) {
                for (auto *radio : em_radios) {
                    radio->m_pending_topo_query = -1;
                }
                m_pending_topo_query = -1;
                if (handle_topology_response(data, len) == 0) {
                    set_state(em_state_ctrl_topo_synchronized);
                    static_cast<em_t*>(this)->set_ssid_mismatch(false);
                    std::vector<em_t *> em_radios;
                    dm_easy_mesh_t *dm = get_data_model();
                    em_printfout("Topology response handled successfully by em radio:%s agent al_mac:%s src_mac:%s",
                        util::mac_to_string(get_radio_interface_mac()).c_str(), util::mac_to_string(dm->get_agent_al_interface_mac()).c_str(),
                        util::mac_to_string(hdr->src).c_str());
                    get_mgr()->get_all_em_for_al_mac(hdr->src, em_radios);
                    for (auto &em : em_radios) {
                        em->set_state(em_state_ctrl_topo_synchronized);
                        em->set_ssid_mismatch(false);
                        printf("%s:%d em_msg_type_topo_resp handle success, state: %s\n", __func__, __LINE__, em_t::state_2_str(em->get_state()));
                    }
                    em_radios.clear();
                    //Reset the mismatch and topo_query_last sent values
                    dm->set_ssid_mismatch_check_time(0);
                    dm->set_last_topo_query_sent_time(0);
                    // update network topology here
                    get_mgr()->update_network_topology();
                    dm->set_topo_state(true);
                    dm->set_db_cfg_param(db_cfg_type_device_list_update, "");
                } else {
                    em_printfout("%s:%d em_msg_type_topo_resp handle failed", __func__, __LINE__);
                }
            } else if ((get_service_type() == em_service_type_ctrl) && (refresh_topo_em != NULL)) {
                // The 1905 stack also answers on its own, those responses carry another message id
                // Clear only the query this response answers, a newer one queued meanwhile must stay pending
                int32_t answered_query = static_cast<int32_t> (ntohs(cmdu->id));
                refresh_topo_em->m_pending_topo_query.compare_exchange_strong(answered_query, -1);
                if (handle_topology_response(data, len) != 0) {
                    em_printfout("Refresh Topology Response handle failed");
                }
            } else if (get_service_type() == em_service_type_ctrl) {
                em_printfout("Topology Response ignored, state:%s", em_t::state_2_str(get_state()));
            }
            break;

        case em_msg_type_topo_notif:
            em_radios.clear();
            get_mgr()->get_all_em_for_al_mac(hdr->src, em_radios);
            for (auto *get_em : em_radios) {
                if ((get_service_type() == em_service_type_ctrl) && (get_em->get_state() >= em_state_ctrl_topo_synchronized)) {
                    get_em->handle_topology_notification(data, len);
                    break;
                }
            }
            break;

        case em_msg_type_link_metric_resp:
            if (get_service_type() == em_service_type_ctrl) {
                handle_link_metric_response(data, len);
            }
            break;

        case em_msg_type_ap_mld_config_req:
            if ((get_service_type() == em_service_type_agent)) {
                em_ap_mld_info_t req_ap_mld[em_haul_type_max];
                unsigned int num_req_ap_mld = 0;
                handle_ap_mld_config_req(data, len, req_ap_mld, &num_req_ap_mld);
                em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (data + sizeof(em_raw_hdr_t));
                send_ap_mld_config_resp_msg(data, ntohs(cmdu->id), req_ap_mld, num_req_ap_mld);
            }
            break;
        
        case em_msg_type_bsta_mld_config_req:
            if ((get_service_type() == em_service_type_ctrl) && (get_state() == em_state_ctrl_bsta_mld_config_pending)) {
                handle_bsta_mld_config_req(data, len);
            }
            break;
            
        case em_msg_type_ap_mld_config_resp:
            if ((get_service_type() == em_service_type_ctrl)) {
                handle_ap_mld_config_resp(data, len);
            }
            break;

        case em_msg_type_1905_ack:
            handle_ack_msg(data, len);
            break;
        case em_msg_type_bss_config_req:
            if ((get_service_type() == em_service_type_ctrl)) {
                handle_bss_config_req_msg(data, len, src_al_mac);
            }
            break;
        case em_msg_type_bss_config_rsp:
            if ((get_service_type() == em_service_type_agent)){
                handle_bss_config_rsp_msg(data, len, src_al_mac);
            }
            break;
        case em_msg_type_bss_config_res:
            if ((get_service_type() == em_service_type_ctrl)) {
                handle_bss_config_res_msg(data, len, src_al_mac);
            }
            break;
        case em_msg_type_agent_list:
            if ((get_service_type() == em_service_type_agent)){
                handle_agent_list_msg(data, len, src_al_mac);
            }
            break;
        default:
            break;
    }
}

void em_configuration_t::handle_state_config_none()
{
    if (get_is_dpp_onboarding()) {
        // Enrollee is in onboarding state, so we should not send autoconfig search message
        em_t* al_node = get_mgr()->get_al_node();
        if (al_node == NULL) {
            return;
        }
        // TODO: Currently ethernet DPP never sets `m_is_onboarding` to false so this will work as expected.
        // but it should at some point so that needs to be addressed
        if (al_node->m_ec_manager->is_enrollee_onboarding()){
            // If the enrollee is DPP onboarding, we should not send autoconfig search
            return;
        }
        // Enrollee is not actively onboarding via EasyConnect DPP so we should procede with autoconfig search
    }
    unsigned char buff[MAX_EM_BUFF_SZ];
    unsigned int sz;
    char* errors[EM_MAX_TLV_MEMBERS] = {0};
    int len = create_autoconfig_search_msg(buff);
    if (len < 0) {
        em_printfout("Error: Failed to create autoconfig_search msg");
        return;
    }
    sz = static_cast<unsigned int>(len);
    if (em_msg_t(em_msg_type_autoconf_search, em_profile_type_3, buff, sz).validate(errors) == 0) {
        em_printfout("Error: Autoconfig_search validation failed");

        return;
    }

    if (send_frame(buff, sz, true)  < 0) {
        em_printfout("Error: failed, err:%d\n", errno);
        return;
    }
    em_printf("autoconfig_search send successful");
    em_printfout("autoconfig_search send successful");

    set_state(em_state_agent_autoconfig_rsp_pending);

    return;

}

void em_configuration_t::handle_state_autoconfig_renew()
{
    unsigned char msg[MAX_EM_BUFF_SZ*2];
    unsigned int sz;
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    mac_address_t ctrl_src;


    memcpy(ctrl_src, get_current_cmd()->get_data_model()->get_controller_interface_mac(), sizeof(mac_address_t));
    int msg_len = create_autoconfig_wsc_m1_msg(msg, sizeof(msg), ctrl_src);
    if (msg_len < 0) {
        em_printfout("Error: Failed to create autoconfig wsc m1 msg");
        return ;
    }
    sz = static_cast<unsigned int>(msg_len);

    if (em_msg_t(em_msg_type_autoconf_wsc, em_profile_type_3, msg, sz).validate(errors) == 0) {
        em_printfout("Error: autoconfig wsc m1 validation failed");
        return ;
    }

    if (send_frame(msg, sz)  < 0) {
        em_printfout("Error: autoconfig wsc m1 send failed, error:%d", errno);
        return ;
    }
    em_printfout("autoconfig wsc m1 send success");
    set_state(em_state_agent_wsc_m2_pending);

    return ;
}

void em_configuration_t::handle_state_autoconfig_rsp_pending()
{
    assert(get_service_type() == em_service_type_agent);
    handle_state_config_none();
}

void em_configuration_t::handle_state_wsc_m1_pending()
{
    assert(get_service_type() == em_service_type_ctrl);
}

void em_configuration_t::handle_state_wsc_m2_pending()
{
    assert(get_service_type() == em_service_type_agent);
}

void em_configuration_t::fill_media_data(em_media_spec_data_t *spec, dm_bss_t *bss)
{
    em_bss_info_t *bss_info = bss->get_bss_info();
    dm_easy_mesh_t  *dm = get_data_model();
    dm_radio_t      *radio;

    //update the media_type to 11ax
    spec->media_type = EM_MEDIA_WIFI_80211ax_6;
    spec->media_spec_size = 10;
    /* Update the media specific information here which includes
       1. role : AP or STA
       2. Band: 1 - 20Mhz, 2 - 40Mhz, 3 - 80Mhz, 4 - 160Mhz
    */
    if (bss_info->vap_mode == em_vap_mode_ap) {
        memcpy(spec->network_memb, bss_info->bssid.mac, sizeof(mac_address_t));
        spec->role = EM_MEDIA_WIFI_ROLE_AP;
    } else {
        memcpy(spec->network_memb, bss_info->sta_mac, sizeof(mac_address_t));
        spec->role = EM_MEDIA_WIFI_ROLE_STA;
    }
    radio = dm->get_radio(bss_info->ruid.mac);
    switch (radio->get_radio_info()->band) {
        case em_freq_band_24:
            spec->band = 0x01;
            break;

        case em_freq_band_5:
            spec->band = 0x03;
            break;

        case em_freq_band_6:
            spec->band = 0x04;
            break;

        default:
            spec->band = 0x01;
            break;
    }
    spec->center_freq_index_1 = 0;
    spec->center_freq_index_2 = 0;
}

void em_configuration_t::process_agent_state()
{
    switch (get_state()) {
        case em_state_agent_unconfigured:
        case em_state_agent_1905_unconfigured:
            handle_state_config_none();
            break;

        case em_state_agent_autoconfig_rsp_pending:
            handle_state_autoconfig_rsp_pending();
            break;

        case em_state_agent_wsc_m2_pending:
            handle_state_wsc_m2_pending();
            break;

        case em_state_agent_topology_notify:
            handle_state_topology_notify();
            break;

        case em_state_agent_autoconfig_renew_pending:
            handle_state_autoconfig_renew();
            break;

        default:
            break;
    }
}

void em_configuration_t::process_ctrl_state()
{
    dm_easy_mesh_t *dm = get_data_model();
    std::vector<em_t *> em_radios;
    bool allow_single_radio_topo_query = false;
    bool ssid_mismatch_present = false;

    switch (get_state()) {
        case em_state_ctrl_misconfigured:
            send_autoconfig_renew_msg();
            break;

        case em_state_ctrl_topo_sync_pending:
            /* This is needed as for cases like sta_assoc where we send out topo query and client cap query which is per device
            and not per radio. So we need to allow single radio topo query for sta_assoc case */
            allow_single_radio_topo_query = (get_current_cmd() != NULL &&
                get_current_cmd()->m_type == em_cmd_type_sta_assoc);
            get_mgr()->get_all_em_for_al_mac(dm->get_agent_al_interface_mac(), em_radios);

            // Evaluate SSID mismatch across this AL's radios only.
            ssid_mismatch_present = std::any_of(em_radios.begin(), em_radios.end(), [](em_t *radio) {
                return radio->get_ssid_mismatch();
            });

            if (ssid_mismatch_present == false)
            {
                if (allow_single_radio_topo_query == false) {
                    for (auto &em : em_radios) {
                        if (em->get_state() != em_state_ctrl_topo_sync_pending) {
                            em_printfout("radio %s is in state:%s, not in topo sync pending state, ignoring",
                                util::mac_to_string(em->get_radio_interface_mac()).c_str(), em_t::state_2_str(em->get_state()));
                            em_radios.clear();
                            return;
                        }
                    }
                } else {
                    em_printfout("sta_assoc single-radio topo query: skipping all-radios check for radio %s",
                        util::mac_to_string(get_radio_interface_mac()).c_str());
                }
                // Reset the mismatch and topo_query_last sent values before sending topo query
                dm->set_ssid_mismatch_check_time(0);
                dm->set_last_topo_query_sent_time(0);
                // If all radios are in topo sync pending state, send topo query on one of them, 
                // ignore sending topo query on other radios
                if (this == em_radios.front()){
                    em_printfout("Sending the Topology query message to agent al_mac:%s on radio: %s",
                        util::mac_to_string(dm->get_agent_al_interface_mac()).c_str(),
                        util::mac_to_string(get_radio_interface_mac()).c_str());
                    em_t *al_em = get_mgr()->get_al_node();
                    al_em->set_state(em_state_ctrl_topo_sync_pending);
                    send_topology_query_msg();
                } else {
                    em_printfout("topo_sync_pending: radio %s is not front radio %s, skipping topo query",
                        util::mac_to_string(get_radio_interface_mac()).c_str(),
                        util::mac_to_string(em_radios.front()->get_radio_interface_mac()).c_str());
                }
                em_radios.clear();
            }
            break;

        case em_state_ctrl_ap_mld_config_pending:
            send_ap_mld_config_req_msg();
            break;

        case em_state_ctrl_topo_publish_pending:
            if (dm->get_topo_state() == true) {
                em_printfout("Topology has changed for device: %s", util::mac_to_string(dm->get_agent_al_interface_mac()).c_str());
                dm->set_topo_state(false);
                get_mgr()->publish_network_topology();
            }

            set_state(em_state_ctrl_configured);
            break;

        default:
            em_printfout("unhandled state:%s in config state machine.", em_t::state_2_str(get_state()));
            break;
    }

}

em_configuration_t::em_configuration_t() :
    m_m1_msg{},
    m_m2_msg{},
    m_m1_length(0),
    m_m2_length(0),
    m_m2_authenticator{},
    m_m2_authenticator_len{},
    m_m2_encrypted_settings{},
    m_m2_encrypted_settings_len{},
    m_crypto{},
    m_auth_key{},
    m_key_wrap_key{},
    m_emsk{},
    m_renew_tx_cnt(0),
    m_topo_query_tx_cnt(0),
    m_pending_topo_query(-1)
{
}

em_configuration_t::~em_configuration_t()
{

}
