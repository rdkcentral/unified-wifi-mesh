			/**
 * Copyright 2025 Comcast Cable Communications Management, LLC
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
#include <assert.h>
#include <vector>
#include "em.h"
#include "em_cmd.h"
#include "em_msg.h"
#include "cjson/cJSON.h"
#include "util.h"
#include "ec_util.h"
#include "cjson_util.h"
#include "em_provisioning.h"
#include "ec_ctrl_configurator.h"
#include "em_mgr.h"

int em_provisioning_t::create_cce_ind_msg(uint8_t *buff, bool enable, const uint8_t *dst_al_mac)
{
    unsigned int len = 0;
    const uint8_t *dst = dst_al_mac;

    if (buff == NULL) {
        return -1;
    }

    /*
     * EasyMesh 5.3.4: send DPP CCE Indication to one or more Multi-AP Agents.
     * Table 21 (v6.0) / Table 22 (v6.1): DPP CCE Indication is unicast.
     */
    if (dst == NULL) {
        dst = get_peer_mac();
    }
    if ((dst == NULL) || (memcmp(dst, ZERO_MAC_ADDR, ETH_ALEN) == 0)) {
        em_printfout("Destination AL MAC is missing for DPP CCE Indication");
        return -1;
    }

    mac_address_t dest_mac;
    memcpy(dest_mac, dst, sizeof(mac_address_t));
    uint8_t* tmp = em_msg_t::add_1905_header(buff, &len, dest_mac, get_al_interface_mac(),
                        em_msg_type_dpp_cce_ind, get_mgr()->get_next_msg_id());

    // One DPP CCE Indication tlv 17.2.82
    uint8_t cce_enable = (enable ? 1 : 0);
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_dpp_cce_indication, &cce_enable, sizeof(uint8_t));

    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    return static_cast<int> (len);
}

int em_provisioning_t::send_cce_ind_to_agents(bool enable)
{
    em_mgr_t *mgr = get_mgr();
    unsigned int sent = 0;
    uint8_t *ctrl_mac = get_al_interface_mac();

    if (mgr == NULL) {
        em_printfout("Cannot send DPP CCE Indication: manager is NULL");
        return -1;
    }

    uint8_t buff[MAX_EM_BUFF_SZ] = {0};
    int msg_size = 0;

    for (dm_easy_mesh_t *dm = mgr->get_first_dm(); dm != NULL; dm = mgr->get_next_dm(dm)) {
        uint8_t *agent_mac = dm->get_agent_al_interface_mac();

        if (dm->is_controller() || (agent_mac == NULL)) {
            continue;
        }
        if ((ctrl_mac != NULL) && (memcmp(agent_mac, ctrl_mac, ETH_ALEN) == 0)) {
            continue;
        }

        // 5.3.4: send to Agents that indicate DPP Onboarding. Presence of the
        // AP Capability Report is tracked by controller radio state, not by
        // Profile-2 field values such as max_vid_count.
        bool cap_reported = false;
        bool indicated_dpp = false;
        std::vector<em_t *> agent_radios;
        mgr->get_all_em_for_al_mac(agent_mac, agent_radios);
        for (em_t *em : agent_radios) {
            if ((em != NULL) && (em->get_state() >= em_state_ctrl_ap_cap_report_received)) {
                cap_reported = true;
                break;
            }
        }
        if (cap_reported) {
            for (unsigned int i = 0; i < dm->get_num_radios(); i++) {
                em_radio_cap_info_t *cap = dm->get_radio_cap_info(i);
                if ((cap != NULL) && cap->prof_2_ap_cap.dpp_onboarding) {
                    indicated_dpp = true;
                    break;
                }
            }
            if (!indicated_dpp) {
                em_printfout("Skipping Agent " MACSTRFMT " for CCE Indication: DPP Onboarding not indicated",
                             MAC2STR(agent_mac));
                continue;
            }
        }

        if (msg_size == 0) {
            msg_size = create_cce_ind_msg(buff, enable, agent_mac);
            if (msg_size <= 0) {
                em_printfout("Failed to create DPP CCE Indication");
                return -1;
            }
        } else {
            memcpy(reinterpret_cast<em_raw_hdr_t *>(buff)->dst, agent_mac, ETH_ALEN);
            em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *>(buff + sizeof(em_raw_hdr_t));
            cmdu->id = htons(get_mgr()->get_next_msg_id());
        }

        if (send_frame(buff, static_cast<unsigned int>(msg_size)) < 0) {
            em_printfout("Failed to unicast DPP CCE Indication to Agent " MACSTRFMT, MAC2STR(agent_mac));
            continue;
        }
        em_printfout("Unicast DPP CCE Indication (Advertise CCE=%d) to Agent " MACSTRFMT,
                     enable ? 1 : 0, MAC2STR(agent_mac));
        sent++;
    }

    if (sent == 0) {
        em_printfout("No Multi-AP Agent received a DPP CCE Indication");
        return -1;
    }
    return static_cast<int>(sent);
}

int em_provisioning_t::send_profile2_error_rsp(uint8_t *dst_al_mac, unsigned char reason_code, unsigned short msg_id)
{
    uint8_t buff[MAX_EM_BUFF_SZ] = {0};
    unsigned int len = 0;

    if ((dst_al_mac == NULL) || (memcmp(dst_al_mac, ZERO_MAC_ADDR, ETH_ALEN) == 0)) {
        em_printfout("Cannot send Error Response: destination AL MAC is missing");
        return -1;
    }

    uint8_t *tmp = em_msg_t::add_1905_header(buff, &len, dst_al_mac, get_al_interface_mac(),
                        em_msg_type_err_rsp, msg_id);

    // 17.2.51: Reason_Code 0x0D uses BSSID length 0, so tlvLength is 1.
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_profile_2_error_code, &reason_code, sizeof(reason_code));
    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    if (send_frame(buff, len) < 0) {
        em_printfout("Failed to send Error Response with Profile-2 reason 0x%02x", reason_code);
        return -1;
    }

    em_printfout("Sent Error Response with Profile-2 reason 0x%02x to " MACSTRFMT,
                 reason_code, MAC2STR(dst_al_mac));
    return static_cast<int>(len);
}

int em_provisioning_t::send_prox_encap_dpp_msg(em_encap_dpp_t* encap_dpp_tlv, size_t encap_dpp_len, em_dpp_chirp_value_t *chirp, size_t chirp_len, uint8_t dest_al_mac[ETH_ALEN])
{
    if (encap_dpp_len == 0 || encap_dpp_tlv == NULL) {
        em_printfout("Encap DPP TLV is empty");
        return -1;
    }

    if (dest_al_mac == NULL) {
        em_printfout("Destination AL MAC address is NULL");
        return -1;
    }

    if (memcmp(dest_al_mac, ZERO_MAC_ADDR, ETH_ALEN) == 0) {
        em_printfout("Destination AL MAC address is zero");
        return -1;
    }

    // Make sure there is enough room for the TLV, the 1905 layer will deal with fragmentation.
    uint8_t buff[MAX_EM_BUFF_SZ+encap_dpp_len];
    unsigned int len = 0;
    uint8_t *tmp = buff;

    tmp = em_msg_t::add_1905_header(tmp, &len, dest_al_mac, get_al_interface_mac(), em_msg_type_proxied_encap_dpp,
                        get_mgr()->get_next_msg_id());

    // One 1905 Encap DPP TLV 17.2.79
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_1905_encap_dpp, reinterpret_cast<uint8_t *> (encap_dpp_tlv), static_cast<unsigned int> (encap_dpp_len));

    // Zero or One DPP Chirp value tlv 17.2.83
    if (chirp != NULL && chirp_len > 0) {
        tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_dpp_chirp_value, reinterpret_cast<uint8_t *> (chirp), static_cast<unsigned int> (chirp_len));
    }


    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    if (em_msg_t(em_msg_type_proxied_encap_dpp, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("Proxied Encap DPP msg failed validation in tnx end");
        //return -1;
    }

    {
        em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(buff);
        em_printfout("Sending Proxied Encap DPP msg from '" MACSTRFMT "' to '" MACSTRFMT "'", MAC2STR(hdr->src), MAC2STR(hdr->dst));
    }

    em_printfout("Sending Proxied Encap DPP msg of length %d", len);
    if (send_frame(buff, len)  < 0) {
        em_printfout("Proxied Encap DPP msg failed");
        perror("send_frame");
        return -1;
    }

    return static_cast<int> (len);
}

int em_provisioning_t::send_direct_encap_dpp_msg(uint8_t* dpp_frame, size_t dpp_frame_len, uint8_t dest_al_mac[ETH_ALEN])
{
    if (dpp_frame_len == 0 || dpp_frame == NULL) {
        em_printfout("Direct DPP Frame is empty");
        return -1;
    }

    if (dest_al_mac == NULL) {
        em_printfout("Destination AL MAC address is NULL");
        return -1;
    }
    if (memcmp(dest_al_mac, ZERO_MAC_ADDR, ETH_ALEN) == 0) {
        em_printfout("Destination AL MAC address is zero");
        return -1;
    }

    // Make sure there is enough room for the TLV, the 1905 layer will deal with fragmentation.
    uint8_t buff[MAX_EM_BUFF_SZ+dpp_frame_len];
    unsigned int len = 0;
    uint8_t *tmp = buff;

    tmp = em_msg_t::add_1905_header(tmp, &len, dest_al_mac, get_al_interface_mac(), em_msg_type_direct_encap_dpp,
                        get_mgr()->get_next_msg_id());

    // One 1905 Encap DPP TLV 17.2.86
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_dpp_msg, dpp_frame, static_cast<unsigned int> (dpp_frame_len));

    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    if (em_msg_t(em_msg_type_direct_encap_dpp, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("Direct Encap DPP msg failed validation in tnx end");
        //return -1;
    }

    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(buff);
    em_printfout("Sending Direct Encap DPP msg from '" MACSTRFMT "' to '" MACSTRFMT "' of length %d", MAC2STR(hdr->src), MAC2STR(hdr->dst), len);

    if (send_frame(buff, len)  < 0) {
        em_printfout("Direct Encap DPP msg failed");
        perror("send_frame");
        return -1;
    }

    return static_cast<int> (len);
}

int em_provisioning_t::send_1905_eapol_encap_msg(uint8_t* eapol_frame, size_t eapol_frame_len, uint8_t dest_al_mac[ETH_ALEN])
{
    if (eapol_frame_len == 0 || eapol_frame == NULL) {
        em_printfout("Direct DPP Frame is empty");
        return -1;
    }
    if (dest_al_mac == NULL) {
        em_printfout("Destination AL MAC address is NULL");
        return -1;
    }
    if (memcmp(dest_al_mac, ZERO_MAC_ADDR, ETH_ALEN) == 0) {
        em_printfout("Destination AL MAC address is zero");
        return -1;
    }

    // Make sure there is enough room for the TLV, the 1905 layer will deal with fragmentation.
    uint8_t buff[MAX_EM_BUFF_SZ+eapol_frame_len];
    unsigned int len = 0;
    uint8_t *tmp = buff;

    tmp = em_msg_t::add_1905_header(tmp, &len, dest_al_mac, get_al_interface_mac(), em_msg_type_1905_encap_eapol,
                        get_mgr()->get_next_msg_id());

    // One 1905 Encap DPP TLV 17.2.86
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_1905_encap_eapol, eapol_frame, static_cast<unsigned int> (eapol_frame_len));

    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    if (em_msg_t(em_msg_type_1905_encap_eapol, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("EAPOL Encap DPP msg failed validation in tnx end");
        //return -1;
    }

    em_printfout("Sending EAPOL Encap DPP msg of length %d", len);
    if (send_frame(buff, len)  < 0) {
        em_printfout("EAPOL Encap DPP msg failed");
        perror("send_frame");
        return -1;
    }

    return static_cast<int> (len);
}

int em_provisioning_t::send_1905_rekey_msg(uint8_t dest_al_mac[ETH_ALEN])
{
    if (dest_al_mac == NULL) {
        em_printfout("Destination AL MAC address is NULL");
        return -1;
    }
    if (memcmp(dest_al_mac, ZERO_MAC_ADDR, ETH_ALEN) == 0) {
        em_printfout("Destination AL MAC address is zero");
        return -1;
    }

    // Make sure there is enough room for the TLV, the 1905 layer will deal with fragmentation.
    uint8_t buff[MAX_EM_BUFF_SZ];
    unsigned int len = 0;
    uint8_t *tmp = buff;

    tmp = em_msg_t::add_1905_header(tmp, &len, dest_al_mac, get_al_interface_mac(), em_msg_type_1905_rekey_req,
                        get_mgr()->get_next_msg_id());
    // No TLVs
    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    if (em_msg_t(em_msg_type_1905_rekey_req, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("1905 Rekey msg failed validation in tnx end");
        //return -1;
    }

    {
        em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(buff);
        em_printfout("Sending 1905 Rekey msg from '" MACSTRFMT "' to '" MACSTRFMT "'\n", MAC2STR(hdr->src), MAC2STR(hdr->dst));
    }

    em_printfout("Sending 1905 Rekey msg of length %d", len);
    if (send_frame(buff, len)  < 0) {
        em_printfout("1905 Rekey msg failed");
        perror("send_frame");
        return -1;
    }

    return static_cast<int> (len);
}

int em_provisioning_t::send_chirp_notif_msg(em_dpp_chirp_value_t *chirp, size_t chirp_len, uint8_t dest_al_mac[ETH_ALEN])
{

    if (chirp_len == 0 || chirp == NULL) {
        printf("Chirp value is empty\n");
        return -1;
    }

    if (dest_al_mac == NULL) {
        printf("Destination AL MAC address is NULL\n");
        return -1;
    }

    if (memcmp(dest_al_mac, ZERO_MAC_ADDR, ETH_ALEN) == 0) {
        printf("Destination AL MAC address is zero\n");
        return -1;
    }


    uint8_t buff[MAX_EM_BUFF_SZ];
    unsigned int len = 0;
    uint8_t *tmp = buff;

    tmp = em_msg_t::add_1905_header(tmp, &len, dest_al_mac, get_al_interface_mac(), em_msg_type_chirp_notif,
                        get_mgr()->get_next_msg_id());
    if (len > MAX_EM_BUFF_SZ) {
        return -1;
    }
    // One DPP Chirp value tlv 17.2.83
    if (chirp_len > (MAX_EM_BUFF_SZ - len - (2 * sizeof(em_tlv_t)))) {
        em_printfout("Invalid chirp length %zu", chirp_len);
        return -1;
    }
    tmp = em_msg_t::add_tlv(tmp, &len, em_tlv_type_dpp_chirp_value, reinterpret_cast<uint8_t *> (chirp), static_cast<unsigned int> (chirp_len));

    tmp = em_msg_t::add_eom_tlv(tmp, &len);

    char *errors[EM_MAX_TLV_MEMBERS] = {0};

    if (em_msg_t(em_msg_type_chirp_notif, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("Chirp Notification msg failed validation in tnx end");
        //return -1;
    }

    em_printfout("Sending CHIRP NOTIFICATION to '" MACSTRFMT "' from '" MACSTRFMT "'",
                 MAC2STR(dest_al_mac), MAC2STR(get_al_interface_mac()));
    if (send_frame(buff, len)  < 0) {
        em_printfout("Chirp Notification msg failed, error:%d", errno);
        return -1;
    }

    return static_cast<int> (len);

}

int em_provisioning_t::create_dpp_direct_encap_msg(uint8_t *buff, uint8_t *frame, uint16_t frame_len)
{
    uint16_t  msg_type = em_msg_type_direct_encap_dpp;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    uint8_t *tmp = buff;
    uint16_t type = htons(ETH_P_1905);

    memcpy(tmp, reinterpret_cast<uint8_t *> (get_peer_mac()), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, get_current_cmd()->get_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += static_cast<unsigned int> (sizeof(mac_address_t));

    memcpy(tmp, reinterpret_cast<uint8_t *> (&type), sizeof(uint16_t));
    tmp += sizeof(uint16_t);
    len += static_cast<unsigned int> (sizeof(uint16_t));

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += static_cast<unsigned int> (sizeof(em_cmdu_t));

    // One DPP Message tlv 17.2.86
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_dpp_msg;
    tlv->len = htons(frame_len);
    memcpy(tlv->value, frame, frame_len);

    tmp += (sizeof(em_tlv_t) + frame_len);
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + frame_len);

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += static_cast<unsigned int> (sizeof (em_tlv_t));

    return static_cast<int> (len);
}

int em_provisioning_t::handle_1905_rekey_msg(uint8_t *buff, unsigned int len){
    // No TLVs, just a notification to rekey the 1905 layer.
    EM_ASSERT_NOT_NULL(m_ec_manager, -1, "EC Manager is NULL, cannot handle 1905 Rekey message");
    if (!m_ec_manager->rekey_1905_layer_ptk()){
        em_printfout("Failed to rekey 1905 layer PTK");
        return -1;
    }
    em_printfout("Successfully rekeyed 1905 layer PTK");
    return 0;
}

int em_provisioning_t::handle_1905_encap_eapol_msg(uint8_t *buff, unsigned int len, uint8_t src_al_mac[ETH_ALEN]){

    EM_ASSERT_NOT_NULL(m_ec_manager, -1, "EC Manager is NULL, cannot handle 1905 Encap EAPOL message");
    EM_ASSERT_NOT_NULL(buff, -1, "Buffer is NULL, cannot handle 1905 Encap EAPOL message");

    em_tlv_t    *tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    unsigned int tlv_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    em_tlv_t* eapol_tlv = em_msg_t::get_tlv(tlv, tlv_len, em_tlv_type_1905_encap_eapol);
    EM_ASSERT_NOT_NULL(eapol_tlv, -1, "EAPOL Encap TLV not found in 1905 Encap EAPOL message");

    uint16_t eapol_frame_len = ntohs(eapol_tlv->len);
    if (eapol_frame_len == 0) {
        em_printfout("Received a 1905 EAPOL Encap message but did not contain EAPOL frame!");
        return -1;
    }

    if (!m_ec_manager->process_1905_eapol_encap_msg(eapol_tlv->value, eapol_frame_len, src_al_mac)){
        em_printfout("Failed to handle 1905 EAPOL Encap message");
        return -1;
    }
    return 0;
}


int em_provisioning_t::handle_cce_ind_msg(uint8_t *buff, unsigned int len)
{
    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(buff);
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *>(buff + sizeof(em_raw_hdr_t));
    em_tlv_t *tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    unsigned int tlvs_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    
    em_tlv_t* cce_ind_tlv = em_msg_t::get_tlv(tlv, tlvs_len, em_tlv_type_dpp_cce_indication);
    EM_ASSERT_NOT_NULL(cce_ind_tlv, -1, "DPP CCE Indication TLV not found in CCE Indication message");
    EM_ASSERT_NOT_NULL(cce_ind_tlv->value, -1, "DPP CCE Indication TLV value is NULL in CCE Indication message");

    // EasyMesh 17.2.82: tlvLength is 1. Reject a short TLV before reading Advertise CCE.
    if (ntohs(cce_ind_tlv->len) < sizeof(em_cce_indication_t)) {
        em_printfout("DPP CCE Indication TLV length %u is too short", ntohs(cce_ind_tlv->len));
        return -1;
    }

    em_cce_indication_t* cce_indication = reinterpret_cast<em_cce_indication_t*>(cce_ind_tlv->value);

    // EasyMesh 17.2.82 / 5.3.4: Advertise CCE 1 => include CCE on fronthaul BSSs;
    // Advertise CCE 0 => stop advertising CCE. Other values are undefined.
    if ((cce_indication->advertise_cce != 0) && (cce_indication->advertise_cce != 1)) {
        em_printfout("Received DPP CCE Indication with invalid Advertise CCE value %u",
                     cce_indication->advertise_cce);
        return -1;
    }
    bool do_enable_cce = (cce_indication->advertise_cce == 1);
    bool cce_toggled = (m_ec_manager != nullptr) && m_ec_manager->pa_cfg_toggle_cce(do_enable_cce);
    if (!cce_toggled) {
        em_printfout("Could not toggle CCE to %d", static_cast<int>(do_enable_cce));
        // 5.3.4: no DPP Onboarding support, or Advertise CCE=1 with CCE missing on FH BSSs => 0x0D.
        if ((m_ec_manager == nullptr) || do_enable_cce) {
            send_profile2_error_rsp(hdr->src, em_prof2_error_code_reason_code_agent_not_onboard_other,
                                    ntohs(cmdu->id));
        }
        return -1;
    }

    em_printfout("Successfully %s CCE in Beacons and Probe Responses", (do_enable_cce ? "enabled" : "disabled"));
    return 0;
}

void em_provisioning_t::process_msg(uint8_t *data, unsigned int len)
{
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (data + sizeof(em_raw_hdr_t));

    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(data);
    uint8_t *src_al_mac = hdr->src;

    switch (htons(cmdu->type)) {
        case em_msg_type_dpp_cce_ind:
            handle_cce_ind_msg(data, len);
            break;

        case em_msg_type_proxied_encap_dpp:
            handle_proxy_encap_dpp(data, len, src_al_mac);
            break;

        case em_msg_type_direct_encap_dpp:
            handle_direct_encap_dpp(data, len, src_al_mac);
            break;

        case em_msg_type_reconfig_trigger:
            break;

        case em_msg_type_chirp_notif:
            handle_dpp_chirp_notif(data, len, src_al_mac);
            break;
        case em_msg_type_dpp_bootstrap_uri_notif:
            break;
        case em_msg_type_1905_rekey_req:
            handle_1905_rekey_msg(data, len);
            break;
        case em_msg_type_1905_encap_eapol:
            handle_1905_encap_eapol_msg(data, len, src_al_mac);
            break;
        default:
            em_printfout("unhandled message type %u", htons(cmdu->type));
            break;
    }
}

int em_provisioning_t::handle_dpp_chirp_notif(uint8_t *buff, unsigned int len, uint8_t src_al_mac[ETH_ALEN])
{
    em_tlv_t    *tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    unsigned int tlv_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    em_tlv_t* chirp_tlv = em_msg_t::get_tlv(tlv, tlv_len, em_tlv_type_dpp_chirp_value);
    EM_ASSERT_NOT_NULL(chirp_tlv, -1, "DPP Chirp Value TLV not found in DPP Chirp Notification message");
    EM_ASSERT_NOT_NULL(chirp_tlv->value, -1, "DPP Chirp Value TLV value is NULL in DPP Chirp Notification message");

    uint16_t chirp_val_len = ntohs(chirp_tlv->len);
    em_dpp_chirp_value_t* chirp = reinterpret_cast<em_dpp_chirp_value_t*> (chirp_tlv->value);

    if (!m_ec_manager->process_chirp_notification(chirp, chirp_val_len, src_al_mac)) {
        em_printfout("Failed to process chirp notification");
        return -1;
    }
    set_is_dpp_onboarding(true);

    return 0;
}

int em_provisioning_t::handle_proxy_encap_dpp(uint8_t *buff, unsigned int len, uint8_t src_al_mac[ETH_ALEN])
{
    em_tlv_t    *tlv;
    unsigned int tlv_len;

    EM_ASSERT_MSG_TRUE(buff != nullptr && len >= sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t),
                       -1, "Invalid Proxy Encap DPP message length");
    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tlv_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    // em_encap_dpp_t* encap_tlv = NULL;
    // em_dpp_chirp_value_t* chirp_tlv = NULL;

    em_tlv_t* encap_tlv = em_msg_t::get_tlv(tlv, tlv_len, em_tlv_type_1905_encap_dpp);
    em_tlv_t* chirp_tlv = em_msg_t::get_tlv(tlv, tlv_len, em_tlv_type_dpp_chirp_value);
    EM_ASSERT_NOT_NULL(encap_tlv, -1, "1905 Encap DPP TLV not found in Proxy Encap DPP message");

    size_t encap_offset = reinterpret_cast<uint8_t*>(encap_tlv) - reinterpret_cast<uint8_t*>(tlv);
    em_encap_dpp_t* encap = reinterpret_cast<em_encap_dpp_t*> (encap_tlv->value);
    uint16_t encap_tlv_len = ntohs(encap_tlv->len);
    EM_ASSERT_MSG_TRUE(encap_offset <= tlv_len && offsetof(em_tlv_t, value) <= tlv_len - encap_offset,
                       -1, "1905 Encap DPP TLV header exceeds available buffer");
    EM_ASSERT_MSG_TRUE(encap_tlv_len > 0 && encap_tlv_len <= tlv_len - encap_offset - offsetof(em_tlv_t, value),
                       -1, "1905 Encap DPP TLV length invalid");

    em_dpp_chirp_value_t* chirp = NULL;
    uint16_t chirp_tlv_len = 0;

    if (chirp_tlv != nullptr) {
        chirp = reinterpret_cast<em_dpp_chirp_value_t*> (chirp_tlv->value);
        size_t chirp_offset =  reinterpret_cast<uint8_t*>(chirp_tlv) - reinterpret_cast<uint8_t*>(tlv);
        chirp_tlv_len = ntohs(chirp_tlv->len);
        EM_ASSERT_MSG_TRUE(chirp_offset <= tlv_len && offsetof(em_tlv_t, value) <= tlv_len - chirp_offset,
                           -1, "1905 Encap DPP TLV header exceeds available buffer");
        EM_ASSERT_MSG_TRUE(chirp_tlv_len > 0, -1, "DPP TLV length is zero");
        EM_ASSERT_MSG_TRUE(chirp_tlv_len <= tlv_len - chirp_offset - offsetof(em_tlv_t, value),
                           -1, "DPP Chirp TLV length exceeds available buffer");
    }

    if (m_ec_manager->process_proxy_encap_dpp_msg(encap, encap_tlv_len, chirp, chirp_tlv_len, src_al_mac) != 0){
        //TODO: Fail
        return -1;
    }

	return 0;
}

int em_provisioning_t::handle_direct_encap_dpp(uint8_t *buff, unsigned int len, uint8_t src_al_mac[ETH_ALEN])
{
    em_tlv_t    *tlv;
    unsigned int tlv_len;

    EM_ASSERT_MSG_TRUE(buff != nullptr && len >= sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t),
                       -1, "Invalid Proxy Encap DPP message length");

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tlv_len = len - static_cast<unsigned int> (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));

    em_printfout("Received Direct Encap DPP message of length %d", len);

    em_tlv_t* direct_tlv = em_msg_t::get_tlv(tlv, tlv_len, em_tlv_type_dpp_msg);
    EM_ASSERT_NOT_NULL(direct_tlv, -1, "Direct Encap DPP TLV not found in Direct Encap DPP message");

    size_t dpp_offset = reinterpret_cast<uint8_t*>(direct_tlv) - reinterpret_cast<uint8_t*>(tlv);
    uint16_t direct_frame_len = ntohs(direct_tlv->len);
    EM_ASSERT_MSG_TRUE(dpp_offset <= tlv_len && offsetof(em_tlv_t, value) <= tlv_len - dpp_offset,
                       -1, "1905 Encap DPP TLV header exceeds available buffer");
    EM_ASSERT_MSG_TRUE(direct_frame_len > 0, -1, "Direct Encap DPP TLV length is zero in Direct Encap DPP message");
    EM_ASSERT_MSG_TRUE(direct_frame_len <= tlv_len - dpp_offset - offsetof(em_tlv_t, value),
                       -1, "DPP-Message TLV length exceeds available buffer");
    if (m_ec_manager->process_direct_encap_dpp_msg(direct_tlv->value, direct_frame_len, src_al_mac) != 0){
        //TODO: Fail
        return -1;
    }

	return 0;
}

void em_provisioning_t::handle_state_prov_none()
{
    em_printfout("Waiting for CCE indication interface: %s", const_cast<char *> (get_radio_interface_name()));
}

void em_provisioning_t::handle_state_prov()
{

    assert(get_service_type() == em_service_type_ctrl);
}

void em_provisioning_t::handle_state_auth_req_pending()
{
    assert(get_service_type() == em_service_type_agent);
}

void em_provisioning_t::handle_state_auth_rsp_pending()
{
    assert(get_service_type() == em_service_type_ctrl);
}

void em_provisioning_t::handle_state_auth_cnf_pending()
{
    assert(get_service_type() == em_service_type_agent);
}

void em_provisioning_t::handle_state_config_req_pending()
{
    assert(get_service_type() == em_service_type_ctrl);
}

void em_provisioning_t::handle_state_config_rsp_pending()
{
    assert(get_service_type() == em_service_type_agent);
}

void em_provisioning_t::handle_state_config_res_pending()
{
    assert(get_service_type() == em_service_type_ctrl);
}

void em_provisioning_t::process_agent_state()
{
    switch (get_state()) {
/* To be implemented
		case em_state_agent_prov_none:
            handle_state_prov_none();
            break;

        case em_state_agent_prov:
            handle_state_prov();
            break;

        case em_state_agent_auth_req_pending:
            handle_state_auth_req_pending();
            break;

        case em_state_agent_auth_rsp_pending:
            handle_state_auth_rsp_pending();
            break;

        case em_state_agent_auth_cnf_pending:
            handle_state_auth_cnf_pending();
            break;

        case em_state_agent_config_req_pending:
            handle_state_config_req_pending();
            break;

        case em_state_agent_config_rsp_pending:
            handle_state_config_rsp_pending();
            break;

        case em_state_agent_config_res_pending:
            handle_state_config_res_pending();
            break;
*/
        default:
            break; 
    }
}

void em_provisioning_t::process_ctrl_state()
{

}

em_provisioning_t::em_provisioning_t()
{
}

em_provisioning_t::~em_provisioning_t()
{

}

