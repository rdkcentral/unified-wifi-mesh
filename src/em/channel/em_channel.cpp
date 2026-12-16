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
#include <algorithm>
#include <map>
#include <vector>
#include <set>
#include <string>
#include <openssl/rand.h>
#include "em.h"
#include "em_msg.h"
#include "em_cmd_exec.h"
#include "util.h"
#include "em_ext_hooks.h"

/*
 * Bit mask for BSS Color + BSS Load Present field in Channel Scan Report Message.
 * Defined as constexpr for type safety and limited to this file as it is an
 * internal implementation detail.
 */
constexpr unsigned char BSS_COLOR_BSS_LOAD_PRESENT = 0x80;
constexpr unsigned char CHANNEL_SCAN_RESERVED_BITS_MASK = 0x7F;
constexpr unsigned char CHANNEL_SCAN_FRESH_SCAN_MASK = 0x80;
constexpr unsigned char CHANNEL_SCAN_SUPPORTED_RADIO_COUNT = 1;

short em_channel_t::create_channel_pref_tlv_agent(unsigned char *buff, unsigned int index)
{
    short len = 0;
    unsigned int i, j;
    em_channel_pref_t	*pref;
    em_channel_pref_op_class_t	*pref_op_class;
    dm_easy_mesh_t *dm;
    dm_op_class_t	*op_class;
    unsigned char *tmp;
    unsigned char pref_bits = EM_CH_PREF_NON_OPERABLE | em_channel_pref_reason_t::em_channel_pref_reason_operation_disallowed_regulatory_restriction;
    unsigned int num_of_channel = 0;
    em_channels_list_t *channel_list;

    dm = get_data_model();
    pref = reinterpret_cast<em_channel_pref_t *> (buff);
    memcpy(pref->ruid, dm->get_radio_by_ref(index).get_radio_interface_mac(), sizeof(mac_address_t));
    pref_op_class = pref->op_classes;
    pref->op_classes_num = 0;

    tmp = reinterpret_cast<unsigned char *> (pref_op_class);
    len += static_cast<short unsigned int> (sizeof(em_channel_pref_t));

    for (i = 0; i < dm->m_num_opclass; i++) {
	op_class = &dm->m_op_class[i];
    if (((memcmp(op_class->m_op_class_info.id.ruid, pref->ruid, sizeof(mac_address_t)) == 0) &&
         (op_class->m_op_class_info.id.type == em_op_class_type_preference)) == false) {
        continue;
    }

    pref_op_class->op_class = static_cast<unsigned char> (op_class->m_op_class_info.op_class);
	num_of_channel = op_class->m_op_class_info.num_channels;
	channel_list = &pref_op_class->channels;
	len += static_cast<short unsigned int> (sizeof(em_channel_pref_op_class_t));
	pref_op_class->num = static_cast<unsigned char> (num_of_channel);
	for (j = 0; j < num_of_channel; j++) {
	    memcpy(channel_list->channel, reinterpret_cast<unsigned char *> (&op_class->m_op_class_info.channels[j]), sizeof(unsigned char));
	    channel_list = reinterpret_cast<em_channels_list_t *> (reinterpret_cast<unsigned char *> (channel_list) + sizeof(unsigned char));
	    len += static_cast<short unsigned int> (sizeof(unsigned char));
	}

	tmp += sizeof(em_channel_pref_op_class_t) + pref_op_class->num;
	memcpy(tmp, &pref_bits, sizeof(unsigned char));
	len += static_cast<short unsigned int> (sizeof(unsigned char));
	tmp += sizeof(unsigned char);
        pref_op_class = reinterpret_cast<em_channel_pref_op_class_t *> (tmp);
        pref->op_classes_num++;
		
    }
    return len;
}

int em_channel_t::send_1905_ack_message(unsigned short msg_id, bool ack_from)
{
    unsigned char buff[MAX_EM_BUFF_SZ] = {0};
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_1905_ack;
    size_t len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm = get_data_model();

    if (ack_from == ACK_FROM_CTRL) {
	    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
	    tmp += sizeof(mac_address_t);
	    len += sizeof(mac_address_t);
            
	    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
	    tmp += sizeof(mac_address_t);
	    len += sizeof(mac_address_t);

	    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
	    tmp += sizeof(unsigned short);
	    len += sizeof(unsigned short);
    } else {
	    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
	    tmp += sizeof(mac_address_t);
	    len += static_cast<unsigned int> (sizeof(mac_address_t));
            
	    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
	    tmp += sizeof(mac_address_t);
	    len += static_cast<unsigned int> (sizeof(mac_address_t));

	    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
	    tmp += sizeof(unsigned short);
	    len += static_cast<unsigned int> (sizeof(unsigned short));
    }

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);
    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(msg_id);
    cmdu->last_frag_ind = 1;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof(em_tlv_t));
    len += (sizeof(em_tlv_t));

    if (em_msg_t(em_msg_type_1905_ack, em_profile_type_3, buff, static_cast<unsigned int> (len)).validate(errors) == 0) {
        em_printfout("1905 ACK validation failed\n");
        return 0;
    }

    if (send_frame(buff, static_cast<unsigned int> (len))  < 0) {
        em_printfout("1905 ACK send failed, error:%d\n", errno);
        return 0;
    }
    em_printfout("1905 ACK send success\n");

    return static_cast<int> (len);
}

short em_channel_t::create_channel_scan_req_tlv(unsigned char *buff)
{
    short len = 0;
	em_channel_scan_req_t *req;
	em_channel_scan_req_op_class_t *req_op_class;
	dm_op_class_t *opclass;
	dm_easy_mesh_t *dm;
	unsigned int i, j;

	dm = get_data_model();

	req = reinterpret_cast<em_channel_scan_req_t *> (buff);
	req->reserved = 0;
	req->perform_fresh_scan = 0;

	req->num_radios = 1;
	req->num_op_classes = 0;
	memcpy(req->ruid, get_radio_interface_mac(), sizeof(mac_address_t));
	len += static_cast<short unsigned int> (sizeof(em_channel_scan_req_t));

	req_op_class = req->op_class;
	for (i = 0; i < dm->get_num_op_class(); i++) {
		opclass = &dm->m_op_class[i];
		if (opclass->m_op_class_info.id.type != em_op_class_type_scan_param) {
			continue;
		}

		req_op_class->op_class = static_cast<unsigned char> (opclass->m_op_class_info.op_class);
		req_op_class->num_channels = static_cast<unsigned char> (opclass->m_op_class_info.num_channels);
		em_freq_band_t band = dm_easy_mesh_t::get_freq_band_by_op_class(static_cast<int>(opclass->m_op_class_info.op_class));
		em_freq_band_t cur_band = get_band();

		if (cur_band == band) {
		    req_op_class->op_class = static_cast<unsigned char> (opclass->m_op_class_info.op_class);
		    req_op_class->num_channels = static_cast<unsigned char> (opclass->m_op_class_info.num_channels);
		} else {
		    continue;
		}

		for (j = 0; j < req_op_class->num_channels; j++) {
			req_op_class->channel_list[j] = static_cast<unsigned char> (opclass->m_op_class_info.channels[j]);
		}
	
		len += static_cast<short> (sizeof(em_channel_scan_req_op_class_t) + static_cast<size_t> (req_op_class->num_channels*sizeof(unsigned char)));
		
		req->num_op_classes++;
		req_op_class = reinterpret_cast<em_channel_scan_req_op_class_t *> (reinterpret_cast<unsigned char *> (req_op_class) + sizeof(em_channel_scan_req_op_class_t) + req_op_class->num_channels*sizeof(unsigned char));
		//Do not loop if we get the current radio
		break;
	}

        if (req->num_op_classes > 0) {
            req->perform_fresh_scan = 1;
        }

	return len;
}

short em_channel_t::create_channel_pref_tlv(unsigned char *buff, em_t *target)
{
    short len = 0;
    em_channel_pref_t *pref;
    em_channel_pref_op_class_t *pref_op_class;
    unsigned char *tmp;
    unsigned char pref_bits = 0xee;
    unsigned int num_of_channel = 0;
    em_channels_list_t *channel_list;

    // When no explicit target is passed, default to "this" - preserves the
    // per-EM call site semantics the single radio flow relied on.
    const unsigned char *target_ruid = (target != NULL) ? target->get_radio_interface_mac()
                                                        : get_radio_interface_mac();
    em_freq_band_t target_band = (target != NULL) ? target->get_band() : get_band();

    pref = reinterpret_cast<em_channel_pref_t *> (buff);
    memcpy(pref->ruid, target_ruid, sizeof(mac_address_t));
    pref_op_class = pref->op_classes;
    pref->op_classes_num = 0;

    tmp = reinterpret_cast<unsigned char *> (pref_op_class);
    len += static_cast<short unsigned int> (sizeof(em_channel_pref_t));

    em_printfout("[CHANNEL_SEL] radio %s Creating channel preference TLV",
                 util::mac_to_string(pref->ruid).c_str());

    // Map for opclass with list of channels and their preference
    std::map<unsigned char, std::map<unsigned char, unsigned char>> opclass_channel_prefs;

    // Fill the map with OPCLASS/Channels in E4 table with default preference
    fill_map_with_opclass_channel_prefs(opclass_channel_prefs);

    // Update the map to remove non-operable opclass/channels reported by the Agent
    update_map_with_agent_capability_preference(pref->ruid, opclass_channel_prefs);

    // Update map with the anticipated preferences in data model
    bool anticipated_configured = update_map_with_ctrl_anticipated(pref->ruid, opclass_channel_prefs);
    if (!anticipated_configured) {
        em_printfout("[CHANNEL_SEL] no anticipated preferences found for radio %s, sending empty TLV",
                     util::mac_to_string(pref->ruid).c_str());

        // No anticipated opclasses configured
        // Send empty TLV with no opclasses
        return len;
    }

    /*
     * Add Channel preference TLV for each opclass from the map opclass_channel_prefs:
     * - Consider opclass applicable for the band
     * - Group channels by pref_byte
     */
    for (const auto &oc_pair : opclass_channel_prefs) {
        unsigned char opclass = oc_pair.first;
        em_freq_band_t oc_band = dm_easy_mesh_t::get_freq_band_by_op_class(static_cast<int>(opclass));
        if (oc_band != target_band)
            continue;

        /* Group channels by preference */
        std::map<unsigned char, std::vector<unsigned char>> channels_per_pref;
        for (const auto &ch_pair : oc_pair.second) {
            channels_per_pref[ch_pair.second].push_back(ch_pair.first);
        }

        // Create TLV entries for each group of channels with the same preference bits
        for (auto& pair : channels_per_pref) {
            pref_bits = pair.first;
            auto& channels = pair.second;

            if (channels.empty())
                continue;

            if ((static_cast<unsigned char>(pref_bits) >> EM_CH_PREF_SHIFT) >= EM_CH_PREF_MAX) {
                em_printfout("Preference bits 0x%02x exceed max allowed value, skipping channels in Op-Class %d",
                             pref_bits, opclass);
                continue; // Skip if preference bits exceed max allowed value
            }

            pref_op_class->op_class = static_cast<unsigned char>(opclass);
            num_of_channel = channels.size();
            channel_list = &pref_op_class->channels;

            pref_op_class->num = static_cast<unsigned char>(num_of_channel);
            for (size_t k = 0; k < channels.size(); ++k) {
                memcpy(channel_list->channel + k, &channels[k], sizeof(unsigned char));
            }
            len += static_cast<short unsigned int>(sizeof(em_channel_pref_op_class_t) +
                                                  num_of_channel * sizeof(unsigned char));
            tmp += sizeof(em_channel_pref_op_class_t) + num_of_channel * sizeof(unsigned char);

            memcpy(tmp, &pref_bits, sizeof(unsigned char));
            len += static_cast<short unsigned int>(sizeof(unsigned char));
            tmp += sizeof(unsigned char);

            pref_op_class = reinterpret_cast<em_channel_pref_op_class_t *>(tmp);
            pref->op_classes_num++;
        }
    }
    return len;
}

// Fill the map with opclass/channel from m_e4_table with default preference
void em_channel_t::fill_map_with_opclass_channel_prefs(std::map<unsigned char, std::map<unsigned char, unsigned char>> &opclass_channel_prefs)
{
    em_service_type_t service_type = get_service_type();
    unsigned char default_pref = ((service_type == em_service_type_ctrl) ? CTRL_DEFAULT_CH_PREF : AGENT_DEFAULT_CH_PREF) << EM_CH_PREF_SHIFT;

    opclass_channel_prefs.clear();

    size_t table_sz = dm_easy_mesh_t::m_e4_table_size;
    for (size_t idx = 0; idx < table_sz; ++idx) {
        em_e4_table_t *entry = &dm_easy_mesh_t::m_e4_table[idx];
        unsigned char opclass = static_cast<unsigned char>(entry->op_class);
        for (int ch = 0; ch < entry->num_channels; ++ch) {
            unsigned char channel = static_cast<unsigned char>(entry->channels[ch]);
            // Assign default preference
            opclass_channel_prefs[opclass][channel] = default_pref;
        }
    }
}

void em_channel_t::update_map_with_agent_capability_preference(const unsigned char *ruid, std::map<unsigned char, std::map<unsigned char, unsigned char>> &opclass_channel_prefs)
{
    dm_easy_mesh_t *dm = get_data_model();
    unsigned int i, j;

    // Mark non-operable channels and add supported operating classes from Agent's Capability Report
    std::set<unsigned int> supported_opclasses;
    for (i = 0; i < dm->get_num_op_class(); i++) {
        dm_op_class_t *op_class = &dm->m_op_class[i];
        em_op_class_info_t *info = &op_class->m_op_class_info;

        if ((info->id.type == em_op_class_type_capability) &&
            (memcmp(info->id.ruid, ruid, sizeof(mac_address_t)) == 0)) {
            unsigned int opclass = info->op_class;
            supported_opclasses.insert(opclass);

            // Mark non-operable channels in the supported opclass with preference 0
            for (j = 0; j < info->num_channels; j++) {
                unsigned int channel = info->channels[j];
                if (opclass_channel_prefs.find(opclass) != opclass_channel_prefs.end()) {
                    opclass_channel_prefs[opclass][channel] = EM_CH_PREF_NON_OPERABLE;
                }
            }
        }
    }

    // Update non-operable/operable preference from Agent's Preference Report
    for (i = 0; i < dm->get_num_op_class(); i++) {

        dm_op_class_t *op_class = &dm->m_op_class[i];
        em_op_class_info_t *info = &op_class->m_op_class_info;
        if ((info->id.type == em_op_class_type_preference) &&
            (info->pref_valid == EM_CH_PREF_ENTRY_VALID) &&
            (memcmp(info->id.ruid, ruid, sizeof(mac_address_t)) == 0)) {

            for (j = 0; j < info->num_channels; j++) {
                unsigned char channel = static_cast<unsigned char>(info->channels[j]);
                unsigned char pref = static_cast<unsigned char> (info->channel_pref[j]);
                unsigned char pref_value = pref >> EM_CH_PREF_SHIFT;

                // Update preference, it overrides operable/non-operable pref from Capability report
                pref = pref_value ? (CTRL_DEFAULT_CH_PREF << EM_CH_PREF_SHIFT) : pref;
                opclass_channel_prefs[static_cast<unsigned char>(info->op_class)][channel] = pref;
            }
        }
    }

    // Drop opclasses not in the AP Capability Report. Collect keys first, then
    // erase, to remove all of them without invalidating the iterator mid-loop.
    std::vector<unsigned char> unsupported_opclasses;
    for (const auto& oc_pair : opclass_channel_prefs) {
        if (supported_opclasses.find(oc_pair.first) == supported_opclasses.end()) {
            unsupported_opclasses.push_back(oc_pair.first);
        }
    }
    for (unsigned char opclass : unsupported_opclasses) {
        opclass_channel_prefs.erase(opclass);
    }
}

bool em_channel_t::update_map_with_ctrl_anticipated(const unsigned char *ruid, std::map<unsigned char, std::map<unsigned char, unsigned char>> &opclass_channel_prefs)
{
    unsigned int i, j;
    bool anticipated_config_updated = false;

    if (ruid == NULL)
        return false;

    dm_easy_mesh_t *dm = get_data_model();
    if (!dm)
        return false;

    // Band of the radio the preferences are built for; it is not always this one.
    dm_radio_t *pref_radio = dm->get_radio(ruid);
    em_freq_band_t pref_band = (pref_radio != NULL) ? pref_radio->get_radio_info()->band : get_band();

    // Create a merged list of indexes of Anticipated entries for Global/Device or Radio ID
    unsigned int merged_anticipated_opclass_idx[EM_MAX_OPCLASS] = {0};
    bool merged_anticipated_is_ruid_based[EM_MAX_OPCLASS] = {0};
    unsigned int merged_anticipated_opclass_count = 0;

    for (i = 0; i < dm->m_num_opclass; ++i) {
        dm_op_class_t *dm_opclass = &dm->m_op_class[i];
        em_op_class_info_t &info = dm_opclass->m_op_class_info;

        // Only handle anticipated entries for RUID, Device or for Global address for the Radio band
        // Checking pref_valid flag to determine if the entry is valid for anticipated preference
        if (((info.id.type == em_op_class_type_anticipated && info.pref_valid == EM_CH_PREF_ENTRY_VALID) &&
             ((memcmp(info.id.ruid, ruid, sizeof(mac_address_t)) == 0) ||
             (((memcmp(info.id.ruid, EM_GLOBAL_MAC_ADDRESS, sizeof(mac_address_t)) == 0) ||
             (memcmp(info.id.ruid, dm->get_device()->get_dev_interface_mac(), sizeof(mac_address_t)) == 0)) &&
             (pref_band == dm_easy_mesh_t::get_freq_band_by_op_class(static_cast<int>(info.op_class)))))) == false) {
             continue;
        }

        // Create a merged list of anticipated entries for Global, Device and RUID
        // Assumes, only one entry for an OPCLASS for Global, Device or RUID
        // If entry for same OPCLASS exists for both Global/Device and RUID, RUID is stored in the merged list
        unsigned char class_num = info.op_class;
        bool is_current_entry_ruid_based =
            (memcmp(info.id.ruid, ruid, sizeof(mac_address_t)) == 0);

        // Find current op_class entry in the merged array
        int merged_idx = -1;
        for (j = 0; j < merged_anticipated_opclass_count; j++) {
            if (dm->m_op_class[merged_anticipated_opclass_idx[j]].m_op_class_info.op_class == class_num) {
                merged_idx = static_cast<int>(j);
                break;
            }
        }

        if (merged_idx == -1) {
            // New op-class entry
            if (merged_anticipated_opclass_count >= EM_MAX_OPCLASS) {
                em_printfout("Merged op-classes exceeded limit");
                continue;
            }
            merged_anticipated_opclass_idx[merged_anticipated_opclass_count] = i;
            merged_anticipated_is_ruid_based[merged_anticipated_opclass_count] = is_current_entry_ruid_based;
            merged_anticipated_opclass_count++;
            em_printfout("Adding op-class %d (RUID-based: %d) to merged list",
                        class_num, is_current_entry_ruid_based);
        } else {
            // Op-class already exists
            bool existing_is_ruid_based = merged_anticipated_is_ruid_based[merged_idx];

            // Existing is Global MAC-based or Device-based, new is RUID-based so REPLACE existing
            if (!existing_is_ruid_based && is_current_entry_ruid_based) {
                em_printfout("Op-class %d: Replacing Global MAC-based with RUID-based entry",
                            class_num);
                merged_anticipated_opclass_idx[merged_idx] = i;
                merged_anticipated_is_ruid_based[merged_idx] = true;
                continue;
            }
        }
    }

    // Update the map with preferences from merged list
    for (i = 0; i < merged_anticipated_opclass_count; i++) {

        dm_op_class_t *dm_opclass = &dm->m_op_class[merged_anticipated_opclass_idx[i]];
        em_op_class_info_t &info = dm_opclass->m_op_class_info;

        // Opclass shall be present in map if supported by agent
        unsigned char opclass = static_cast<unsigned char>(info.op_class);
        if (opclass_channel_prefs.find(opclass) == opclass_channel_prefs.end()) {
            em_printfout("Unsupported anticipated entry for opclass %u", opclass);
            continue;
        }

        for (unsigned int ch_idx = 0; ch_idx < info.num_channels; ++ch_idx) {
            unsigned char channel = static_cast<unsigned char>(info.channels[ch_idx]);
            unsigned char pref_byte = info.channel_pref[ch_idx];

            // Update if channel entry exists and pref is non-zero
            if (opclass_channel_prefs[opclass].find(channel) == opclass_channel_prefs[opclass].end()) {
                em_printfout("Unsupported anticipated entry for opclass %u ch %u", opclass, channel);
                continue;
            }

            if ((opclass_channel_prefs[opclass][channel] >> EM_CH_PREF_SHIFT) != 0) {
                unsigned char before = opclass_channel_prefs[opclass][channel];
                opclass_channel_prefs[opclass][channel] = pref_byte;
                em_printfout("Updated anticipated preference for opclass %u ch %u pref: 0x%02x -> 0x%02x",
                            opclass, channel, before, pref_byte);
                anticipated_config_updated = true;
            }
        }
    }
    return anticipated_config_updated;
}

std::vector<unsigned char> em_channel_t::get_non_operable_channels(unsigned char op_class, const unsigned char *ruid)
{
    std::vector<unsigned char> result;
    dm_easy_mesh_t *dm = get_data_model();

    if (dm == NULL || ruid == NULL) {
        return result; // return empty vector
    }

    // Add non-operable channels for RUID in capability and preference list
    for (unsigned int i = 0; i < dm->m_num_opclass; i++) {
        dm_op_class_t *dm_op_class = &dm->m_op_class[i];
        if (dm_op_class->m_op_class_info.op_class != op_class ||
            memcmp(dm_op_class->m_op_class_info.id.ruid, ruid, sizeof(mac_address_t)) != 0) {
            continue; // skip unrelated records
        }

        if (dm_op_class->m_op_class_info.id.type == em_op_class_type_capability) {
            for (unsigned int j = 0; j < dm_op_class->m_op_class_info.num_channels; j++) {
                result.push_back(dm_op_class->m_op_class_info.channels[j]);
            }
        } else if (dm_op_class->m_op_class_info.id.type == em_op_class_type_preference &&
                   dm_op_class->m_op_class_info.pref_valid == EM_CH_PREF_ENTRY_VALID) {

            for (unsigned int j = 0; j < dm_op_class->m_op_class_info.num_channels; j++) {
                unsigned char pref_byte = dm_op_class->m_op_class_info.channel_pref[j];

                //Add non-operable channels
                if ((pref_byte & 0xF0) == 0x00) {
                    unsigned int ch = dm_op_class->m_op_class_info.channels[j];
                    result.push_back(ch);
                }
            }
        }
        // other types ignored
    }

    return result;
}

short em_channel_t::create_transmit_power_limit_tlv(unsigned char *buff, em_t *target)
{
    short len = 0;
    em_tx_power_limit_t	*tx_power_limit;

    // When no explicit target is passed, default to "this" - preserves the
    // per-EM call site semantics the single radio flow relied on.
    const unsigned char *target_ruid = (target != NULL) ? target->get_radio_interface_mac()
                                                        : get_radio_interface_mac();

    tx_power_limit = reinterpret_cast<em_tx_power_limit_t *> (buff);
    memcpy(tx_power_limit->ruid, target_ruid, sizeof(mac_address_t));

    dm_radio_t* radio = get_data_model()->get_radio(target_ruid);
    em_radio_info_t* radio_info = radio->get_radio_info();
    tx_power_limit->tx_power_eirp = static_cast<unsigned char> (radio_info->transmit_power_limit);

    len += static_cast<short unsigned int> (sizeof(em_tx_power_limit_t));

    return len;
}

int em_channel_t::send_channel_scan_request_msg()
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_channel_scan_req;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    short sz = 0;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm;

    dm = get_data_model();

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

	// One Channel Scan Request TLV (see section 17.2.39).
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_channel_scan_req;
    sz = create_channel_scan_req_tlv(tlv->value);
    tlv->len = htons(static_cast<short unsigned int> (sz));

    tmp += (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += (sizeof (em_tlv_t));
    if (em_msg_t(em_msg_type_channel_scan_req, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("Channel Scan Request msg failed validation in tnx end");
        //return -1;
    }

    if (send_frame(buff, len)  < 0) {
        em_printfout("Channel Scan Request msg failed, error:%d", errno);
        return -1;
    }

    m_chan_req_msg_id = ntohs(cmdu->id);
    em_printfout("Channel Scan Request message sent (msg_id: 0x%04x)\n", m_chan_req_msg_id);

    return  static_cast<int> (len);

}

short em_channel_t::create_channel_scan_res_tlv(unsigned char *buff, unsigned int index)
{
	unsigned char *tmp = buff, ssid_len, bw_len, i;
    short len = 0;
	char date_time[EM_DATE_TIME_BUFF_SZ];
    dm_easy_mesh_t *dm;
	dm_scan_result_t *scan_res;
	em_neighbor_t *nbr;
	unsigned short param;
	em_channel_scan_result_t *res = reinterpret_cast<em_channel_scan_result_t *> (buff);

    dm = get_data_model();
	scan_res = dm->get_scan_result(index);

	memcpy(res->ruid, scan_res->m_scan_result.id.scanner_mac, sizeof(mac_address_t));
	memcpy(&res->op_class, &scan_res->m_scan_result.id.op_class, sizeof(unsigned char));
	memcpy(&res->channel, &scan_res->m_scan_result.id.channel, sizeof(unsigned char));
	res->scan_status = scan_res->m_scan_result.scan_status;
	util::get_date_time_rfc3399(date_time, sizeof(date_time));
	memcpy(res->timestamp, date_time, strlen(date_time) + 1);
	res->timestamp_len = static_cast<unsigned char> (strlen(date_time));
	
	len += static_cast<short> (sizeof(em_channel_scan_result_t) + static_cast<size_t> (strlen(date_time)));
	tmp += sizeof(em_channel_scan_result_t) + strlen(date_time);
	
	memcpy(tmp, &scan_res->m_scan_result.util, sizeof(unsigned char));
	len += static_cast<short unsigned int> (sizeof(unsigned char));
	tmp += sizeof(unsigned char);

	memcpy(tmp, &scan_res->m_scan_result.noise, sizeof(unsigned char));
	len += static_cast<short unsigned int> (sizeof(unsigned char));
	tmp += sizeof(unsigned char);

	param = htons(scan_res->m_scan_result.num_neighbors);
	memcpy(tmp, reinterpret_cast<unsigned char *> (&param), sizeof(unsigned short));
	len += static_cast<short unsigned int> (sizeof(unsigned short));
	tmp += sizeof(unsigned short);

	if (scan_res->m_scan_result.num_neighbors > EM_MAX_NEIGHBORS) {
		scan_res->m_scan_result.num_neighbors = EM_MAX_NEIGHBORS;
	}

	for (i = 0; i < scan_res->m_scan_result.num_neighbors; i++) {
		nbr = &scan_res->m_scan_result.neighbor[i];

		memcpy(tmp, nbr->bssid, sizeof(mac_address_t));
		len += static_cast<short unsigned int> (sizeof(mac_address_t));
		tmp += sizeof(mac_address_t);

		ssid_len = static_cast<unsigned char> (strlen(nbr->ssid));
		memcpy(tmp, &ssid_len, sizeof(unsigned char));
		len += static_cast<short unsigned int> (sizeof(unsigned char));
		tmp += sizeof(unsigned char);

		memcpy(tmp, nbr->ssid, ssid_len);
		len += ssid_len;
		tmp += ssid_len;

		memcpy(tmp, &nbr->signal_strength, sizeof(unsigned char));
		len += static_cast<short unsigned int> (sizeof(unsigned char));
		tmp += sizeof(unsigned char);
	
		switch (nbr->bandwidth) {
			case WIFI_CHANNELBANDWIDTH_20MHZ:
				bw_len = strlen("20");
				memcpy(tmp, &bw_len, sizeof(unsigned char));

				len += static_cast<short unsigned int> (sizeof(unsigned char));
				tmp += sizeof(unsigned char);

				memcpy(tmp, "20", strlen("20"));
				len += static_cast<short unsigned int> (strlen("20"));
				tmp += strlen("20");
				break;

			case WIFI_CHANNELBANDWIDTH_40MHZ:
				bw_len = strlen("40");
				memcpy(tmp, &bw_len, sizeof(unsigned char));

				len += static_cast<short unsigned int> (sizeof(unsigned char));
				tmp += sizeof(unsigned char);

				memcpy(tmp, "40", strlen("40"));
				len += static_cast<short unsigned int> (strlen("40"));
				tmp += strlen("40");
				break;

			case WIFI_CHANNELBANDWIDTH_80MHZ:
				bw_len = strlen("80");
				memcpy(tmp, &bw_len, sizeof(unsigned char));

				len += static_cast<short unsigned int> (sizeof(unsigned char));
				tmp += sizeof(unsigned char);

				memcpy(tmp, "80", strlen("80"));
				len += static_cast<short unsigned int> (strlen("80"));
				tmp += strlen("80");
				break;

			case WIFI_CHANNELBANDWIDTH_160MHZ:
				bw_len = strlen("160");
				memcpy(tmp, &bw_len, sizeof(unsigned char));

				len += static_cast<short unsigned int> (sizeof(unsigned char));
				tmp += sizeof(unsigned char);

				memcpy(tmp, "160", strlen("160"));
				len += static_cast<short unsigned int> (strlen("160"));
				tmp += strlen("160");
				break;

			case WIFI_CHANNELBANDWIDTH_320MHZ:
				bw_len = strlen("320");
				memcpy(tmp, &bw_len, sizeof(unsigned char));

				len += static_cast<short unsigned int> (sizeof(unsigned char));
				tmp += sizeof(unsigned char);

				memcpy(tmp, "320", strlen("320"));
				len += static_cast<short unsigned int> (strlen("320"));
				tmp += strlen("320");
				break;
            default:
                break;

		}
		
            unsigned char bss_color_byte = 0;
            /* bits 0-5: actual BSS color */
            bss_color_byte = (nbr->bss_color & 0x3F);

            /* bit 7: BSS Load presence */
            if (nbr->bss_load_element_present) {
                bss_color_byte |= BSS_COLOR_BSS_LOAD_PRESENT;
            }
		
            memcpy(tmp, &bss_color_byte, sizeof(unsigned char));
            len += static_cast<short unsigned int> (sizeof(unsigned char));
            tmp += sizeof(unsigned char);
	    
            if (nbr->bss_load_element_present) {
                memcpy(tmp, &nbr->channel_util, sizeof(unsigned char));
                len += static_cast<short unsigned int> (sizeof(unsigned char));
                tmp += sizeof(unsigned char);

                param = htons(nbr->sta_count);
                memcpy(tmp, &param, sizeof(unsigned short));
                len += static_cast<short unsigned int> (sizeof(unsigned short));
                tmp += sizeof(unsigned short);
            }
	}
   
        unsigned int duration = htonl(scan_res->m_scan_result.aggr_scan_duration);
        memcpy(tmp, &duration, sizeof(duration));
        len += static_cast<short unsigned int> (sizeof(unsigned int));
        tmp += sizeof(unsigned int);


        unsigned char encoded_scan_type = 0;
        if (scan_res->m_scan_result.scan_type == EM_SCAN_TYPE_ACTIVE) {
            encoded_scan_type |= EM_SCAN_TYPE_BIT;
        }
        memcpy(tmp, &encoded_scan_type, sizeof(unsigned char));
	len += static_cast<short unsigned int> (sizeof(unsigned char));
	tmp += sizeof(unsigned char);

        return len;
}

bool em_channel_t::is_requested_scan_result(const dm_scan_result_t *scan_res) const
{
    if (scan_res == NULL)
        return false;

    if (!m_last_scan_req_valid || !m_last_scan_req)
        return true;    // No cached request

    unsigned char scan_op_class = scan_res->m_scan_result.id.op_class;
    unsigned char scan_channel = scan_res->m_scan_result.id.channel;

    for (unsigned int i = 0; i < m_last_scan_req->num_op_classes; i++) {
        if (m_last_scan_req->op_class[i].op_class != scan_op_class)
            continue;

        /* Empty channel list => all channels in this op class */
        if (m_last_scan_req->op_class[i].num_channels == 0)
            return true;

        for (unsigned int j = 0; j < m_last_scan_req->op_class[i].num_channels; j++) {
            if (m_last_scan_req->op_class[i].channels[j] == scan_channel)
                return true;
        }
    }
    return false;
}

int em_channel_t::send_channel_scan_report_msg(unsigned int *last_index)
{
    unsigned char buff[MAX_EM_BUFF_SZ + MAX_EM_BUFF_SZ];
    unsigned short  msg_type = em_msg_type_channel_scan_rprt;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    short sz = 0;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    char date_time[EM_DATE_TIME_BUFF_SZ];
    dm_easy_mesh_t *dm;
    unsigned int i, start_idx = *last_index;
    unsigned char time_len;
    dm_scan_result_t *scan_res;

    dm = get_data_model();

    memcpy(tmp, dm->get_ctl_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // One Timestamp TLV (see section 17.2.41).
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_timestamp;
	util::get_date_time_rfc3399(date_time, sizeof(date_time));
	sz = static_cast<short> (strlen(date_time) + 1);
	time_len = static_cast<unsigned char> (strlen(date_time));
	memcpy(tlv->value, &time_len, sizeof(unsigned char));
	memcpy(tlv->value + 1, date_time, static_cast<size_t> (sz));
    tlv->len = htons(static_cast<short unsigned int> (sz));

    tmp += (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));

    // One or more Channel Scan Result TLVs (see section 17.2.40).
    for (i = start_idx; i < dm->get_num_scan_results(); i++) {
        scan_res = dm->get_scan_result(i);
        if(memcmp(get_radio_interface_mac(), scan_res->m_scan_result.id.scanner_mac, sizeof(mac_address_t)) != 0) {
	        continue;
        }	
        if (!is_requested_scan_result(scan_res)) {
            continue;
        }
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_channel_scan_rslt;
        sz = create_channel_scan_res_tlv(tlv->value, i);
        tlv->len = htons(static_cast<short unsigned int> (sz));

        tmp += (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));
        len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));
    }

    *last_index = i + 1;

    // Zero or more MLD Structure TLV (see section 17.2.99)

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += (sizeof (em_tlv_t));
    //if (em_msg_t(em_msg_type_channel_scan_req, em_profile_type_3, buff, len).validate(errors) == 0) {
        //printf("Channel Selection Request msg failed validation in tnx end\n");
        //return -1;
    //}

    if (send_frame(buff, len)  < 0) {
        em_printfout("Channel Scan Report  msg failed, error:%d\n", errno);
        return -1;
    }

    set_state(em_state_ctrl_configured);
    if (*last_index >= dm->get_num_scan_results()) {
        m_last_scan_req.reset();
        m_last_scan_req_valid = false;
    }

    return static_cast<int> (len);

}

short em_channel_t::create_spatial_reuse_req_tlv(unsigned char *buff)
{
    short len = 0;
    em_spatial_reuse_req_t *spatial_reuse_req;

    spatial_reuse_req = reinterpret_cast<em_spatial_reuse_req_t *> (buff);
    memcpy(spatial_reuse_req->ruid, get_radio_interface_mac(), sizeof(mac_address_t));

    dm_radio_t *radio = get_data_model()->get_radio(get_radio_interface_mac());
    em_radio_info_t *radio_info = radio->get_radio_info();
    spatial_reuse_req->bss_color = static_cast<unsigned char>(radio_info->bss_color) & 0x3F;
    spatial_reuse_req->hesiga_spatial_reuse_value15_allowed = radio_info->hesiga_spatial_reuse_value15_allowed;
    spatial_reuse_req->srg_info_valid = radio_info->srg_information_valid;
    spatial_reuse_req->non_srg_offset_valid = static_cast<unsigned char> (radio_info->non_srg_offset_valid);
    spatial_reuse_req->psr_disallowed = static_cast<unsigned char> (radio_info->psr_disallowed);
    spatial_reuse_req->non_srg_obsspd_max_offset = static_cast<unsigned char> (radio_info->non_srg_obsspd_max_offset);
    spatial_reuse_req->srg_obsspd_min_offset = static_cast<unsigned char> (radio_info->srg_obsspd_min_offset);
    spatial_reuse_req->srg_obsspd_max_offset = static_cast<unsigned char> (radio_info->srg_obsspd_max_offset);
    memcpy(spatial_reuse_req->srg_bss_color_bitmap, radio_info->srg_bss_color_bitmap, sizeof(spatial_reuse_req->srg_bss_color_bitmap));
    memcpy(spatial_reuse_req->srg_partial_bssid_bitmap, radio_info->srg_partial_bssid_bitmap, sizeof(spatial_reuse_req->srg_partial_bssid_bitmap));

    len += static_cast<short unsigned int> (sizeof(em_spatial_reuse_req_t));

    return len;
}

int em_channel_t::send_channel_sel_request_msg(const std::vector<em_t *> *targets)
{
    // The request carries the TLVs of every target radio.
    unsigned char buff[MAX_EM_BUFF_SZ * EM_MAX_RADIO_PER_AGENT];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_channel_sel_req;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    short sz = 0;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm;

    dm = get_data_model();

    // Build the target list. When caller passes no targets, fall back to
    // the single radio behaviour of emitting TLVs for "this" EM - same
    // bytes on the wire as the pre-bundling code path.
    std::vector<em_t *> default_targets;
    if (targets == NULL || targets->empty()) {
        default_targets.push_back(static_cast<em_t *>(this));
        targets = &default_targets;
    }

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // Emit one Channel Preference TLV + one Transmit Power Limit TLV per
    // target radio, all bundled in a single Channel Selection Request
    // message (IEEE 1905 / EasyMesh 8.2 permits multiple such TLVs).
    for (em_t *target : *targets) {
        // Channel Preference TLV (see section 17.2.13)
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_channel_pref;
        sz = create_channel_pref_tlv(tlv->value, target);
        tlv->len = htons(static_cast<short unsigned int> (sz));

        tmp += (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));
        len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));

        // Transmit Power Limit TLV (see section 17.2.15)
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_tx_power;
        sz = create_transmit_power_limit_tlv(tlv->value, target);
        tlv->len = htons(static_cast<short unsigned int> (sz));

        tmp += (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));
        len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));
    }

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += (sizeof (em_tlv_t));

    // Validate message against IEEE spec compliance
    em_printfout("Validating Channel Selection Request message (total length: %u bytes, %zu radio(s))...",
                 len, targets->size());
    if (em_msg_t(em_msg_type_channel_sel_req, em_profile_type_3, buff, len).validate(errors) == 0) {
        em_printfout("Channel Selection Request msg failed validation in txn end\n");
        return -1;
    }

    if (send_frame(buff, len)  < 0) {
        em_printfout("Failed to send Channel Selection Request message (errno: %d)\n", errno);
        return -1;
    }

    // All targeted EMs share the same msg_id so each can match its own
    // Channel Selection Response TLV when the single bundled response arrives.
    unsigned short msg_id = ntohs(cmdu->id);
    for (em_t *target : *targets) {
        em_channel_t *chan = static_cast<em_channel_t *>(target);
        chan->m_chan_req_msg_id = msg_id;
        chan->m_channel_sel_ocr_received = false;
    }
    m_chan_req_msg_id = msg_id;
    m_channel_sel_ocr_received = false;
    em_printfout("Channel Selection Request message sent (msg_id: 0x%04x, radios: %zu)",
                 msg_id, targets->size());

    return static_cast<int> (len);

}

int em_channel_t::send_channel_sel_response_msg(em_chan_sel_resp_code_type_t code, unsigned short msg_id)
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_channel_sel_rsp;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    em_channel_sel_rsp_t *resp;
    unsigned char *tmp = buff;
    dm_easy_mesh_t *dm;
    unsigned short type = htons(ETH_P_1905);

    dm = get_data_model();

    memcpy(tmp, dm->get_ctl_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
	tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(msg_id);
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // Every radio the request named gets a Channel Selection Response TLV,
    // whatever state its EM has reached in the meantime.
    std::vector<std::array<unsigned char, sizeof(mac_address_t)>> ack_ruids;
    ack_ruids.swap(m_chan_sel_req_ruids);
    if (ack_ruids.empty()) {
        std::array<unsigned char, sizeof(mac_address_t)> own;
        memcpy(own.data(), get_radio_interface_mac(), sizeof(mac_address_t));
        ack_ruids.push_back(own);
    }

    // one or more Channel selection Response TLVs (see section 17.2.16).
    for (const auto &ack_ruid : ack_ruids) {
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_channel_sel_resp;
        tlv->len = htons(sizeof(em_channel_sel_rsp_t));
        resp = reinterpret_cast<em_channel_sel_rsp_t *> (tlv->value);
        memcpy(resp->ruid, ack_ruid.data(), sizeof(mac_address_t));
        memcpy(&resp->response_code, reinterpret_cast<unsigned char *> (&code), sizeof(unsigned char));

        tmp += (sizeof(em_tlv_t) + sizeof(em_channel_sel_rsp_t));
        len += (sizeof(em_tlv_t) + sizeof(em_channel_sel_rsp_t));
    }

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += (sizeof (em_tlv_t));
    if (em_msg_t(em_msg_type_channel_sel_rsp, em_profile_type_3, buff, len).validate(errors) == 0) {
        printf("Channel Selection Response msg failed validation in tnx end\n");
        return -1;
    }

    if (send_frame(buff, len)  < 0) {
        printf("%s:%d: Channel Selection Response msg failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }

    return static_cast<int> (len);

}

short em_channel_t::create_operating_channel_report_tlv(unsigned char *buff)
{
	short len = 0;
	unsigned int i;
	dm_easy_mesh_t *dm;
	em_op_channel_rprt_t *rprt_op_class;
	em_op_class_ch_rprt_t *rprt_channel;
	dm_op_class_t	*op_class;	
	unsigned char *tmp;
	int8_t curr_txpwr_dbm = 0;

	dm = get_data_model();

	rprt_op_class = reinterpret_cast<em_op_channel_rprt_t *> (buff);
	memcpy(rprt_op_class->ruid, get_radio_interface_mac(), sizeof(mac_address_t));
	rprt_op_class->op_classes_num = 0;
	rprt_channel = rprt_op_class->op_classes;
	len += static_cast<short unsigned int> (sizeof(em_op_channel_rprt_t));

	for (i = 0; i < dm->m_num_opclass; i++) {
		op_class = &dm->m_op_class[i];
		if ((memcmp(op_class->m_op_class_info.id.ruid, rprt_op_class->ruid, sizeof(mac_address_t)) == 0)	&&
			(op_class->m_op_class_info.id.type == em_op_class_type_current)) {
		
			tmp = reinterpret_cast<unsigned char *> (rprt_channel);
			rprt_channel->op_class = static_cast<unsigned char> (op_class->m_op_class_info.op_class);
			rprt_channel->channel = static_cast<unsigned char> (op_class->m_op_class_info.channel);
			len += static_cast<short unsigned int> (sizeof(em_op_class_ch_rprt_t));
			tmp += sizeof(em_op_class_ch_rprt_t);

			rprt_channel = reinterpret_cast<em_op_class_ch_rprt_t *> (tmp);

			rprt_op_class->op_classes_num++;

			curr_txpwr_dbm = static_cast<int8_t>(op_class->m_op_class_info.tx_power);
		}
	}
	memcpy(buff + len, &curr_txpwr_dbm, sizeof(curr_txpwr_dbm));
	len += static_cast<short>(sizeof(curr_txpwr_dbm));

	return len;
}

short em_channel_t::create_spatial_reuse_report_tlv(unsigned char *buff)
{
    short len = 0;
    dm_easy_mesh_t *dm;
    em_spatial_reuse_rprt_t *rprt_spatial_reuse;

    dm = get_data_model();

    rprt_spatial_reuse = reinterpret_cast<em_spatial_reuse_rprt_t *> (buff);
    memcpy(rprt_spatial_reuse->ruid, get_radio_interface_mac(), sizeof(mac_address_t));

    dm_radio_t *radio = dm->get_radio(get_radio_interface_mac());
    em_radio_info_t *radio_info = radio->get_radio_info();
    rprt_spatial_reuse->partial_bss_color = static_cast<unsigned char>(radio_info->partial_bss_color) & 0x01;
    rprt_spatial_reuse->bss_color = static_cast<unsigned char>(radio_info->bss_color) & 0x3F;
    rprt_spatial_reuse->hesiga_spatial_reuse_value15_allowed = radio_info->hesiga_spatial_reuse_value15_allowed;
    rprt_spatial_reuse->srg_info_valid = radio_info->srg_information_valid;
    rprt_spatial_reuse->non_srg_offset_valid = static_cast<unsigned char> (radio_info->non_srg_offset_valid);
    rprt_spatial_reuse->psr_disallowed = static_cast<unsigned char> (radio_info->psr_disallowed);
    rprt_spatial_reuse->non_srg_obsspd_max_offset = static_cast<unsigned char> (radio_info->non_srg_obsspd_max_offset);
    rprt_spatial_reuse->srg_obsspd_min_offset = static_cast<unsigned char>(radio_info->srg_obsspd_min_offset);
    rprt_spatial_reuse->srg_obsspd_max_offset = static_cast<unsigned char> (radio_info->srg_obsspd_max_offset);
    memcpy(rprt_spatial_reuse->srg_bss_color_bitmap, radio_info->srg_bss_color_bitmap, sizeof(rprt_spatial_reuse->srg_bss_color_bitmap));
    memcpy(rprt_spatial_reuse->srg_partial_bssid_bitmap, radio_info->srg_partial_bssid_bitmap, sizeof(rprt_spatial_reuse->srg_partial_bssid_bitmap));
    memcpy(rprt_spatial_reuse->neigh_bss_color_in_use_bitmap, radio_info->neigh_bss_color_in_use_bitmap, sizeof(rprt_spatial_reuse->neigh_bss_color_in_use_bitmap));

    len += static_cast<short unsigned int> (sizeof(em_spatial_reuse_rprt_t));
    return len;
}


int em_channel_t::send_operating_channel_report_msg()
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_op_channel_rprt;
    short sz;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    dm_easy_mesh_t *dm;
    unsigned short type = htons(ETH_P_1905);
    mac_addr_str_t mac_str;

    dm = get_data_model();
    if (dm == nullptr) {
        em_printfout("data model unavailable; skipping operating channel report");
        return -1;
    }

    em_mgr_t *mgr = get_mgr();

    int tx_power = 0;
    bool tx_power_refreshed = false;
    if (mgr != nullptr) {
        tx_power_refreshed = mgr->request_runtime_tx_power(get_radio_interface_mac(), &tx_power);
    }
    if (!tx_power_refreshed) {
        em_printfout("runtime transmit power refresh failed; using cached value if available");
    }

    bool updated_tx_power = false;
    for (unsigned int i = 0; i < dm->m_num_opclass; i++) {
        dm_op_class_t *op_class = &dm->m_op_class[i];
        if (memcmp(op_class->m_op_class_info.id.ruid, get_radio_interface_mac(), sizeof(mac_address_t)) == 0 &&
            op_class->m_op_class_info.id.type == em_op_class_type_current) {
            if (tx_power_refreshed) {
                op_class->m_op_class_info.tx_power = tx_power;
            } else {
                tx_power = op_class->m_op_class_info.tx_power;
            }
            updated_tx_power = true;
        }
    }
    if (!updated_tx_power) {
        em_printfout("no current operating class found for runtime transmit power");
        return -1;
    }

    memcpy(tmp, dm->get_ctl_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

	// One or more Operating Channel Report TLVs (see section 17.2.17)
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_op_channel_report;
    sz = create_operating_channel_report_tlv(tlv->value);
    if (tx_power_refreshed) {
        int8_t curr_txpwr_dbm = static_cast<int8_t>(tx_power);
        // Transmit power is the final field in the Operating Channel Report TLV.
        memcpy(tlv->value + static_cast<size_t>(sz) - sizeof(curr_txpwr_dbm),
            &curr_txpwr_dbm, sizeof(curr_txpwr_dbm));
    }
    tlv->len = htons(static_cast<short unsigned int> (sz));

    tmp += sizeof(em_tlv_t) + static_cast<short unsigned int> (sz);
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<short unsigned int> (sz));

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += (sizeof (em_tlv_t));
    if (em_msg_t(em_msg_type_op_channel_rprt, em_profile_type_3, buff, len).validate(errors) == 0) {
        printf("Operating Channel Report msg failed validation in tnx end\n");   
        return -1;
    }

    if (send_frame(buff, len)  < 0) {
        printf("%s:%d:  Operating Channel Report msg failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }
    dm_easy_mesh_t::macbytes_to_string(get_radio_interface_mac(), mac_str);
    printf("%s:%d Operating Channel Report msg send for %s \n", __func__, __LINE__,mac_str);
    return static_cast<int> (len);

}

int em_channel_t::send_channel_pref_query_msg()
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_channel_pref_query;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm;

    dm = get_data_model();

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_ctrl_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += (sizeof (em_tlv_t));

    if (em_msg_t(em_msg_type_channel_pref_query, em_profile_type_3, buff, len).validate(errors) == 0) {
        printf("Channel Preference Query msg failed validation in tnx end\n");
        return -1;
    }

    if (send_frame(buff, len)  < 0) {
        printf("%s:%d: Channel Preference Query send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }

    m_channel_pref_query_tx_cnt++;
    printf("%s:%d: Channel Pref Query (%d) Send Successful\n", __func__, __LINE__, m_channel_pref_query_tx_cnt);

    return static_cast<int> (len);
}

short em_channel_t::create_cac_status_report_tlv(unsigned char *buff)
{
	short len = 0;
	unsigned int i, radio_index;
	dm_easy_mesh_t *dm;
	dm_op_class_t	*op_class;
	em_cac_status_rprt_avail_t *rprt_avail;
	em_cac_avail_t *avail;
	em_cac_status_rprt_non_occ_t	*rprt_non_occ;
	em_cac_non_occ_t *non_occ;
	em_cac_status_rprt_active_t *rprt_active;
	em_cac_active_t *active;
	unsigned char *tmp = buff;

	dm = get_data_model();

	rprt_avail = reinterpret_cast<em_cac_status_rprt_avail_t *> (tmp);
	rprt_avail->avail_num = 0;
	avail = rprt_avail->avail;	
	len += static_cast<short unsigned int> (sizeof(em_cac_status_rprt_avail_t));
	tmp += sizeof(em_cac_status_rprt_avail_t);

    for(radio_index = 0; radio_index < dm->get_num_radios(); radio_index++){
        for (i = 0; i < dm->m_num_opclass; i++){
            op_class = &dm->m_op_class[i];
            if ((memcmp(op_class->m_op_class_info.id.ruid, dm->get_radio_by_ref(radio_index).get_radio_interface_mac(), sizeof(mac_address_t)) == 0) &&
                (op_class->m_op_class_info.id.type == em_op_class_type_cac_available)){

                avail->op_class = static_cast<unsigned char>(op_class->m_op_class_info.op_class);
                avail->channel = static_cast<unsigned char>(op_class->m_op_class_info.channel);
                avail->mins_since_cac_comp = htons(op_class->m_op_class_info.mins_since_cac_comp);

                len += static_cast<short unsigned int>(sizeof(em_cac_avail_t));
                tmp += sizeof(em_cac_avail_t);

                avail = reinterpret_cast<em_cac_avail_t *>(tmp);

                rprt_avail->avail_num++;
            }
        }
    }

    rprt_non_occ = reinterpret_cast<em_cac_status_rprt_non_occ_t *> (tmp);
	rprt_non_occ->non_occ_num = 0;
	non_occ = rprt_non_occ->non_occ;	
	len += static_cast<short unsigned int> (sizeof(em_cac_status_rprt_non_occ_t)); 
	tmp += sizeof(em_cac_status_rprt_non_occ_t);

    for(radio_index = 0; radio_index < dm->get_num_radios(); radio_index++){
        for (i = 0; i < dm->m_num_opclass; i++){
            op_class = &dm->m_op_class[i];
            if ((memcmp(op_class->m_op_class_info.id.ruid, dm->get_radio_by_ref(radio_index).get_radio_interface_mac(), sizeof(mac_address_t)) == 0) &&
                (op_class->m_op_class_info.id.type == em_op_class_type_cac_non_occ)){

                non_occ->op_class = static_cast<unsigned char>(op_class->m_op_class_info.op_class);
                non_occ->channel = static_cast<unsigned char>(op_class->m_op_class_info.channel);
                non_occ->sec_remain_non_occ_dur = htons(op_class->m_op_class_info.sec_remain_non_occ_dur);

                len += static_cast<short unsigned int>(sizeof(em_cac_non_occ_t));
                tmp += sizeof(em_cac_non_occ_t);

                non_occ = reinterpret_cast<em_cac_non_occ_t *>(tmp);

                rprt_non_occ->non_occ_num++;
            }
        }
    }

    rprt_active = reinterpret_cast<em_cac_status_rprt_active_t *> (tmp);
	rprt_active->active_num = 0;
	active = rprt_active->active;	
	len += static_cast<short unsigned int> (sizeof(em_cac_status_rprt_active_t));
	tmp += sizeof(em_cac_status_rprt_active_t);

    for(radio_index = 0; radio_index < dm->get_num_radios(); radio_index++){
        for (i = 0; i < dm->m_num_opclass; i++){
            op_class = &dm->m_op_class[i];
            if ((memcmp(op_class->m_op_class_info.id.ruid, dm->get_radio_by_ref(radio_index).get_radio_interface_mac(), sizeof(mac_address_t)) == 0) &&
                (op_class->m_op_class_info.id.type == em_op_class_type_cac_active)){

                active->op_class = static_cast<unsigned char>(op_class->m_op_class_info.op_class);
                active->channel = static_cast<unsigned char>(op_class->m_op_class_info.channel);
                active->countdown_cac_comp[2] = static_cast<unsigned char>(op_class->m_op_class_info.countdown_cac_comp) & 0xFF;
                active->countdown_cac_comp[1] = static_cast<unsigned char>((op_class->m_op_class_info.countdown_cac_comp & 0x0000FF00) >> 8);
                active->countdown_cac_comp[0] = static_cast<unsigned char>((op_class->m_op_class_info.countdown_cac_comp & 0x00FF0000) >> 16);

                len += static_cast<short unsigned int>(sizeof(em_cac_active_t));
                tmp += sizeof(em_cac_active_t);

                active = reinterpret_cast<em_cac_active_t *>(tmp);

                rprt_active->active_num++;
            }
        }
    }

    return len;
}

short em_channel_t::create_cac_complete_report_tlv(unsigned char *buff)
{
    short len = 0;
    unsigned int radio_index, pair_index;
    dm_easy_mesh_t *dm = get_data_model();
    unsigned char *tmp = buff;

    em_cac_comp_rprt_t *cac_comp = reinterpret_cast<em_cac_comp_rprt_t *>(tmp);
    cac_comp->radios_num = 0;
    tmp += sizeof(em_cac_comp_rprt_t);
    len += static_cast<short>(sizeof(em_cac_comp_rprt_t));

    dm_cac_comp_t *comp = &dm->m_cac_comp;
    unsigned int num_radios = static_cast<unsigned int>(dm->get_num_radios());

    for (radio_index = 0; radio_index < num_radios; radio_index++) {
        em_cac_comp_rprt_radio_t *cac_comp_radio = reinterpret_cast<em_cac_comp_rprt_radio_t *>(tmp);
        memcpy(cac_comp_radio->ruid, dm->get_radio_by_ref(radio_index).get_radio_interface_mac() , sizeof(mac_address_t));
        cac_comp_radio->op_class = comp->m_cac_comp_info.op_class;
        cac_comp_radio->channel = comp->m_cac_comp_info.channel;
        cac_comp_radio->status = comp->m_cac_comp_info.status;
        cac_comp_radio->detected_pairs_num = comp->m_cac_comp_info.detected_pairs_num;

        tmp += sizeof(em_cac_comp_rprt_radio_t);
        len += static_cast<short>(sizeof(em_cac_comp_rprt_radio_t));

        em_cac_comp_rprt_pair_t *cac_comp_pair = reinterpret_cast<em_cac_comp_rprt_pair_t *>(tmp);

        for (pair_index = 0; pair_index < comp->m_cac_comp_info.detected_pairs_num; pair_index++) {
            cac_comp_pair->op_class = comp->m_cac_comp_info.detected_pairs[pair_index].op_class;
            cac_comp_pair->channel = comp->m_cac_comp_info.detected_pairs[pair_index].channel;

            tmp += sizeof(em_cac_comp_rprt_pair_t);
            len += static_cast<short>(sizeof(em_cac_comp_rprt_pair_t));
            cac_comp_pair = reinterpret_cast<em_cac_comp_rprt_pair_t *>(tmp);
        }

        cac_comp->radios_num++;
    }

    return len;
}

int em_channel_t::send_channel_pref_report_msg()
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    unsigned short msg_id = get_current_cmd()->get_data_model()->get_msg_id();
    unsigned short  msg_type = em_msg_type_channel_pref_rprt;
    unsigned int len = 0, radio_index = 0;
    short sz;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm;

    dm = get_data_model();

    memcpy(tmp, dm->get_ctl_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(msg_id);
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // Zero or more Channel Preference TLVs (see section 17.2.13).
    for (radio_index = 0; radio_index < dm->get_num_radios(); radio_index++) {
        tlv = reinterpret_cast<em_tlv_t *> (tmp);
        tlv->type = em_tlv_type_channel_pref;
        sz = create_channel_pref_tlv_agent(tlv->value, radio_index);
        tlv->len = htons(static_cast<uint16_t> (sz));

        tmp += sizeof(em_tlv_t) + static_cast<long unsigned int> (sz);
        len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<long unsigned int> (sz));
    }

    // Zero or one CAC Completion Report TLV (see section 17.2.44) [Profile-2].
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_cac_cmpltn_rprt;
    sz = create_cac_complete_report_tlv(tlv->value);
    tlv->len = htons(static_cast<uint16_t> (sz));

    tmp += (sizeof(em_tlv_t) + static_cast<long unsigned int> (sz));
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<long unsigned int> (sz));

    // One CAC Status Report TLV (see section 17.2.45) [Profile-2].
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_cac_sts_rprt;
    sz = create_cac_status_report_tlv(tlv->value);
    tlv->len = htons(static_cast<uint16_t> (sz));

    tmp += (sizeof(em_tlv_t) + static_cast<long unsigned int> (sz));
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<long unsigned int> (sz));

    // Zero or one EHT Operations TLV (see section 17.2.103)
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_eht_operations;
    sz = static_cast<short> (create_eht_operations_tlv(tlv->value));
    tlv->len = htons(static_cast<uint16_t> (sz));

    tmp += (sizeof(em_tlv_t) + static_cast<long unsigned int> (sz));
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<long unsigned int> (sz));

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += (sizeof (em_tlv_t));

    if (send_frame(buff, len)  < 0) {
        printf("%s:%d: Channel Preference Report send failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }
        
    printf("%s:%d: Channel Preference Report send success\n", __func__, __LINE__);
    return static_cast<int> (len);
}

int em_channel_t::send_available_spectrum_inquiry_msg()
{
    unsigned char buff[MAX_EM_BUFF_SZ];
    char *errors[EM_MAX_TLV_MEMBERS] = {0};
    unsigned short  msg_type = em_msg_type_avail_spectrum_inquiry;
    unsigned int len = 0;
    em_cmdu_t *cmdu;
    em_tlv_t *tlv;
    short sz = 0;
    unsigned char *tmp = buff;
    unsigned short type = htons(ETH_P_1905);
    dm_easy_mesh_t *dm;

    dm = get_data_model();

    memcpy(tmp, dm->get_ctl_mac(), sizeof(mac_address_t));
    tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, dm->get_agent_al_interface_mac(), sizeof(mac_address_t));
	tmp += sizeof(mac_address_t);
    len += sizeof(mac_address_t);

    memcpy(tmp, reinterpret_cast<unsigned char *> (&type), sizeof(unsigned short));
    tmp += sizeof(unsigned short);
    len += sizeof(unsigned short);

    cmdu = reinterpret_cast<em_cmdu_t *> (tmp);

    memset(tmp, 0, sizeof(em_cmdu_t));
    cmdu->type = htons(msg_type);
    cmdu->id = htons(get_mgr()->get_next_msg_id());
    cmdu->last_frag_ind = 1;
    cmdu->relay_ind = 0;

    tmp += sizeof(em_cmdu_t);
    len += sizeof(em_cmdu_t);

    // Zero or more Channel Preference TLVs (see section 17.2.13).
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_channel_pref;
    sz = create_channel_pref_tlv(tlv->value);
    tlv->len = htons(static_cast<uint16_t> (sz));

    tmp += (sizeof(em_tlv_t) + static_cast<long unsigned int> (sz));
    len += static_cast<unsigned int> (sizeof(em_tlv_t) + static_cast<long unsigned int> (sz));

	// One Available Spectrum Inquiry Request TLV (see section 17.2.104)
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_avail_spectrum_inquiry_reg;
    tlv->len = htons(sizeof(em_avail_spectrum_inquiry_req_t));

    tmp += (sizeof(em_tlv_t) + sizeof(em_avail_spectrum_inquiry_req_t));
    len += (sizeof(em_tlv_t) + sizeof(em_avail_spectrum_inquiry_req_t));

    // One Available Spectrum Inquiry Response TLV (see section 17.2.105)
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_avail_spectrum_inquiry_rsp;
    tlv->len = htons(sizeof(em_avail_spectrum_inquiry_rsp_t));

    tmp += (sizeof(em_tlv_t) + sizeof(em_avail_spectrum_inquiry_rsp_t));
    len += (sizeof(em_tlv_t) + sizeof(em_avail_spectrum_inquiry_rsp_t));

    // End of message
    tlv = reinterpret_cast<em_tlv_t *> (tmp);
    tlv->type = em_tlv_type_eom;
    tlv->len = 0;

    tmp += (sizeof (em_tlv_t));
    len += (sizeof (em_tlv_t));
    if (em_msg_t(em_msg_type_avail_spectrum_inquiry, em_profile_type_3, buff, len).validate(errors) == 0) {
        printf("Available Spectrum Inquiry msg failed validation in tnx end\n");
        return -1;
    }

    if (send_frame(buff, len)  < 0) {
        printf("%s:%d: Available Spectrum Inquiry msg failed, error:%d\n", __func__, __LINE__, errno);
        return -1;
    }

    return static_cast<int> (len);

}

int em_channel_t::handle_op_channel_report(unsigned char *buff, unsigned int len)
{
    dm_easy_mesh_t *dm;
    unsigned int i = 0, found = 0;
    em_op_class_info_t  *op_class_info;
    em_op_channel_rprt_t *rpt = reinterpret_cast<em_op_channel_rprt_t *> (buff);
    mac_address_t ruid;
    mac_addr_str_t ruid_str;
    int tx_power = 0;
    unsigned int tx_power_off;
    dm = get_data_model();

    if (len < sizeof(em_op_channel_rprt_t) || rpt->op_classes_num == 0) {
        return -1;
    }
    /* the Current Transmit Power EIRP byte follows the operating class list */
    tx_power_off = sizeof(em_op_channel_rprt_t) + rpt->op_classes_num * sizeof(em_op_class_ch_rprt_t);
    if (len <= tx_power_off) {
        return -1;
    }
    tx_power = static_cast<int8_t> (buff[tx_power_off]);

    //Update current Operating Channel for RUID
    for (i = 0; i < dm->m_num_opclass; i++) {
        op_class_info = &dm->m_op_class[i].m_op_class_info;
        if (((memcmp(op_class_info->id.ruid, rpt->ruid, sizeof(mac_address_t)) == 0) &&
                    (op_class_info->id.type == em_op_class_type_current)) == true) {
            op_class_info->op_class = static_cast<unsigned int> (rpt->op_classes[0].op_class);
            op_class_info->channel = static_cast<unsigned int> (rpt->op_classes[0].channel);
            op_class_info->tx_power = tx_power;
            found++;
        }
    }
    if ((found == 0) && (dm->get_num_op_class() >= EM_MAX_OPCLASS)) {
        em_printfout("Max limit reached for op class entries in datamodel, cannot add more entries");
    } else if (found == 0) {
        op_class_info = &dm->m_op_class[dm->get_num_op_class()].m_op_class_info;
        op_class_info->id.type = em_op_class_type_current;
        memcpy(op_class_info->id.ruid, rpt->ruid, sizeof(mac_address_t));
        op_class_info->op_class = static_cast<unsigned int> (rpt->op_classes[0].op_class);
        op_class_info->id.op_class = op_class_info->op_class;
        op_class_info->channel = static_cast<unsigned int> (rpt->op_classes[0].channel);
        op_class_info->tx_power = tx_power;
        dm->set_num_op_class(dm->get_num_op_class() + 1);
        dm->set_db_cfg_param(db_cfg_type_op_class_list_update, "");
        dm->set_db_cfg_param(db_cfg_type_radio_list_update, "");
    }

    // Find the per-radio EM instance by RUID and set its state
    memcpy(ruid, rpt->ruid, sizeof(mac_address_t));
    dm_easy_mesh_t::macbytes_to_string(ruid, ruid_str);
    em_t *radio_em = reinterpret_cast<em_t *>(hash_map_get(get_mgr()->m_em_map, ruid_str));
    if (radio_em) {
        if (radio_em->get_state() == em_state_ctrl_channel_select_pending) {
            radio_em->m_channel_sel_ocr_received = true;
        } else if (radio_em->get_state() == em_state_ctrl_channel_selected) {
            radio_em->set_state(em_state_ctrl_configured);
            em_printfout("Set em_state_ctrl_configured for radio %s", ruid_str);
        }
    } else {
        em_printfout("No EM instance found for radio %s", ruid_str);
    }

    return 0;
}

int em_channel_t::handle_spatial_reuse_report(unsigned char *buff, unsigned int len)
{
    dm_easy_mesh_t *dm;
    em_spatial_reuse_rprt_t *rpt = reinterpret_cast<em_spatial_reuse_rprt_t *> (buff);
    dm = get_data_model();

    dm_radio_t *radio = dm->get_radio(get_radio_interface_mac());
    em_radio_info_t *radio_info = radio->get_radio_info();
    radio_info->partial_bss_color = rpt->partial_bss_color;
    radio_info->bss_color = rpt->bss_color;
    radio_info->hesiga_spatial_reuse_value15_allowed = rpt->hesiga_spatial_reuse_value15_allowed;
    radio_info->srg_information_valid = rpt->srg_info_valid;
    radio_info->non_srg_offset_valid = static_cast<unsigned char> (rpt->non_srg_offset_valid);
    radio_info->psr_disallowed = static_cast<unsigned char> (rpt->psr_disallowed);
    radio_info->non_srg_obsspd_max_offset = static_cast<unsigned char> (rpt->non_srg_obsspd_max_offset);
    radio_info->srg_obsspd_min_offset = static_cast<unsigned char> (rpt->srg_obsspd_min_offset);
    radio_info->srg_obsspd_max_offset = static_cast<unsigned char> (rpt->srg_obsspd_max_offset);
    memcpy(radio_info->srg_bss_color_bitmap, rpt->srg_bss_color_bitmap, sizeof(radio_info->srg_bss_color_bitmap));
    memcpy(radio_info->srg_partial_bssid_bitmap, rpt->srg_partial_bssid_bitmap, sizeof(radio_info->srg_partial_bssid_bitmap));
    memcpy(radio_info->neigh_bss_color_in_use_bitmap, rpt->neigh_bss_color_in_use_bitmap, sizeof(radio_info->neigh_bss_color_in_use_bitmap));

    return 0;
}

int em_channel_t::handle_channel_pref_tlv_ctrl(unsigned char *buff, unsigned int len)
{
    em_channel_pref_t *pref = reinterpret_cast<em_channel_pref_t *>(buff);
    unsigned int i = 0, j = 0;
    bool match_found = false;
    em_op_class_info_t op_class_info[EM_MAX_OP_CLASS];
    em_op_class_info_t *pop_class_info;
    dm_easy_mesh_t *dm;

    dm = get_data_model();

    // Parse the received TLV
    if (len < sizeof(em_channel_pref_t)) {
        em_printfout("Channel Preference header exceeds TLV boundary");
        return -1;
    }
    if (pref->op_classes_num > EM_MAX_OP_CLASS) {
        em_printfout("Op class count %u exceeds maximum %u", pref->op_classes_num, EM_MAX_OP_CLASS);
    }
    unsigned char *ptr = reinterpret_cast<unsigned char *>(pref->op_classes);
    for (i = 0; i < pref->op_classes_num && (i < EM_MAX_OP_CLASS); i++) {
        if (static_cast<unsigned int>((buff + len) - ptr) < sizeof(em_channel_pref_op_class_t)) {
            em_printfout("Operating class header exceeds TLV boundary");
            break;
        }
        em_channel_pref_op_class_t *op_class_hdr = reinterpret_cast<em_channel_pref_op_class_t *>(ptr);
        if (op_class_hdr->num > EM_MAX_CHANNELS_IN_LIST) {
            em_printfout("Channel count %u exceeds maximum %u", op_class_hdr->num, EM_MAX_CHANNELS_IN_LIST);
            break;
        }
        if (static_cast<unsigned int>((buff + len) - ptr) < sizeof(em_channel_pref_op_class_t) + op_class_hdr->num + 1) {
            em_printfout("Channel Preference entry exceeds TLV boundary");
            break;
        }
        memset(&op_class_info[i], 0, sizeof(em_op_class_info_t));
        memcpy(op_class_info[i].id.ruid, pref->ruid, sizeof(mac_address_t));
        op_class_info[i].id.type = em_op_class_type_preference;
        op_class_info[i].op_class = static_cast<unsigned int>(op_class_hdr->op_class);
        op_class_info[i].id.op_class = op_class_info[i].op_class;
        op_class_info[i].num_channels = static_cast<unsigned int>(op_class_hdr->num);

        unsigned char *chan_ptr = ptr + sizeof(em_channel_pref_op_class_t);
        unsigned char *pref_bits_ptr = ptr + sizeof(em_channel_pref_op_class_t) + op_class_info[i].num_channels;

        for (j = 0; j < op_class_info[i].num_channels; j++) {
            op_class_info[i].channels[j] = *chan_ptr;
            op_class_info[i].channel_pref[j] = *pref_bits_ptr;
            chan_ptr++;
        }

        op_class_info[i].pref_valid = EM_CH_PREF_ENTRY_VALID;
        // Advance pointer: header + channels + preference bits
        ptr = pref_bits_ptr + 1;
    }
    unsigned int parsed_op_classes = i;

    //Update the parsed data to datamodel
    for (i = 0; i < parsed_op_classes; i++) {
        match_found = false; //Flag if a valid preference entry for the RUID@OPCLASS is found
        int first_invalid_idx = -1; //Stores the index of the first invalid entry in the datamodel

        //Find the data model entry to update
        for (j = 0; j < dm->get_num_op_class(); j++) {
            pop_class_info = &dm->m_op_class[j].m_op_class_info;

            // Check for existing valid entry with same RUID, preference and op class value
            // then append the channel and preference information parsed.
            if (pop_class_info->pref_valid == EM_CH_PREF_ENTRY_VALID &&
                pop_class_info->id.type == op_class_info[i].id.type &&
                pop_class_info->id.op_class == op_class_info[i].id.op_class &&
                memcmp(pop_class_info->id.ruid, op_class_info[i].id.ruid, sizeof(mac_address_t)) == 0) {

                unsigned int added_channels_count = 0;
                for (added_channels_count = 0; (added_channels_count < op_class_info[i].num_channels) &&
                            ((pop_class_info->num_channels + added_channels_count) < EM_MAX_CHANNELS_IN_LIST); added_channels_count++) {
                    pop_class_info->channels[pop_class_info->num_channels + added_channels_count] = op_class_info[i].channels[added_channels_count];
                    pop_class_info->channel_pref[pop_class_info->num_channels + added_channels_count] = op_class_info[i].channel_pref[added_channels_count];
                }

                // only increment by appended count, if exceeds max channels in list then remaining channels are dropped.
                pop_class_info->num_channels += added_channels_count;
                match_found = true;

                break;
            }
            else if (first_invalid_idx == -1 && pop_class_info->pref_valid == EM_CH_PREF_ENTRY_INVALID && pop_class_info->id.type == em_op_class_type_preference) {
                // Store the index of first invalid preference entry in the datamodel
                first_invalid_idx = static_cast<int>(j);
            }
        }
        if (!match_found && first_invalid_idx != -1)
        {
            // Existing valid entry for the RUID@OPCLASS not found.
            // Update the first invalid index with new valid data.
            memcpy(&dm->m_op_class[first_invalid_idx].m_op_class_info, &op_class_info[i], sizeof(em_op_class_info_t));
            continue;
        }
        else if (!match_found)
        {
            // Existing valid entry for the RUID@OPCLASS not found. No invalid preference row present
            // Add new entry to the datamodel
            if (dm->get_num_op_class() >= EM_MAX_OPCLASS) {
                em_printfout("Max limit reached for op class entries in datamodel, cannot add more entries\n");
                break;
            }
            pop_class_info = &dm->m_op_class[dm->get_num_op_class()].m_op_class_info;
            memcpy(pop_class_info, &op_class_info[i], sizeof(em_op_class_info_t));
            dm->set_num_op_class(dm->get_num_op_class() + 1);
        }
    }

    //Update the database with the latest datamodel
    dm->set_db_cfg_param(db_cfg_type_op_class_list_update, "");
    dm->set_db_cfg_param(db_cfg_type_radio_list_update, "");

    return 0;
}


int em_channel_t::handle_channel_pref_rprt(unsigned char *buff, unsigned int len)
{
    em_tlv_t    *tlv;
    int tlv_len;
    em_op_class_info_t *pop_class_info;
    std::vector<em_t*> em_radios;

    dm_easy_mesh_t *dm = get_data_model();

    //Invalidate all exisiting preference entries
    get_mgr()->get_all_em_for_al_mac(dm->get_agent_al_interface_mac(), em_radios);
    for (auto &em : em_radios)
    {
        for (unsigned int i = 0; i < dm->get_num_op_class(); i++)
        {
            pop_class_info = &dm->m_op_class[i].m_op_class_info;
            // Check if entry belongs to this ruid and is a preference type
            if ((memcmp(pop_class_info->id.ruid, em->get_radio_interface_mac(), sizeof(mac_address_t)) == 0) &&
                (pop_class_info->id.type == em_op_class_type_preference))
            {
                // Mark as invalid by setting pref_valid to 0 for all radios
                pop_class_info->pref_valid = EM_CH_PREF_ENTRY_INVALID;
            }
        }
    }

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tlv_len = static_cast<int> (len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));

    while ((tlv->type != em_tlv_type_eom) && (len > 0)) {
        if (tlv->type == em_tlv_type_channel_pref) {
            handle_channel_pref_tlv_ctrl(tlv->value, htons(tlv->len));
        }
        if (tlv->type == em_tlv_eht_operations) {
            handle_eht_operations_tlv(tlv->value, htons(tlv->len));
            break;
        }

        tlv_len -= static_cast<int> (sizeof(em_tlv_t) + htons(tlv->len));
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + htons(tlv->len));
    }
	set_state(em_state_ctrl_channel_queried);
	return 0;
}

int em_channel_t::handle_channel_pref_tlv(unsigned char *buff, op_class_channel_sel *op_class, em_freq_band_t ruid_band)
{
    em_channel_pref_t *pref = reinterpret_cast<em_channel_pref_t *> (buff);
    em_channel_pref_op_class_t *channel_pref;
    unsigned int i = 0, j = 0, k = 0;
    em_op_class_info_t curr_op_class_info;
    unsigned char pref_bits;
    bool entry_found = false;

    if (pref != NULL) {
        channel_pref = pref->op_classes;
        for (i = 0; i < pref->op_classes_num; i++) {

            // Extract preference bits that follow channel list
            unsigned char *pref_bits_ptr;
            pref_bits_ptr = reinterpret_cast<unsigned char *> (channel_pref) + sizeof(em_channel_pref_op_class_t) + channel_pref->num;
            memcpy(&pref_bits, pref_bits_ptr, sizeof(unsigned char));

            // Skip entries not applicable for this TLV's target radio band.
            // In a bundled request the TLVs may span multiple radios, so we
            // filter against the RUID's band rather than the dispatching EM.
            if (ruid_band != (dm_easy_mesh_t::get_freq_band_by_op_class(static_cast<int> (channel_pref->op_class)))) {
                channel_pref = reinterpret_cast<em_channel_pref_op_class_t *> (pref_bits_ptr + sizeof(unsigned char));
                continue;
            }

            // Check for any earlier entries with same OPCLASS
            entry_found = false;
            for (j = 0; j < op_class->num; j++) {
                if (op_class->op_class_info[j].op_class == static_cast<unsigned int> (channel_pref->op_class)) {

                    // Append the channels and preferences to the existing entry.
                    unsigned int added_channels_count = 0;
                    unsigned int existing_channels_count = op_class->op_class_info[j].num_channels;
                    for (added_channels_count = 0; (added_channels_count < static_cast<unsigned int> (channel_pref->num)) &&
          ((existing_channels_count + added_channels_count) < EM_MAX_CHANNELS_IN_LIST); added_channels_count++) {

                        op_class->op_class_info[j].channels[existing_channels_count + added_channels_count] =
              static_cast<unsigned int > (channel_pref->channels.channel[added_channels_count]);

                        op_class->op_class_info[j].channel_pref[existing_channels_count + added_channels_count] = pref_bits;
                    }

                    // Only increment by appended count
                    // If count exceeds max channels then remaining channels are dropped.
                    op_class->op_class_info[j].num_channels += added_channels_count;
                    entry_found = true;
                    break;
                }
            }

            //Existing row is updated, move to next opclass in the list
            if (entry_found) {
                channel_pref = reinterpret_cast<em_channel_pref_op_class_t *> (pref_bits_ptr + sizeof(unsigned char));
                continue;
            }

            // Existing row is not found. Add new entry
            memset(&curr_op_class_info, 0, sizeof(em_op_class_info_t));
            memcpy(curr_op_class_info.id.ruid, pref->ruid, sizeof(mac_address_t));

            // This function is only called by handle_channel_sel_req. Hence store preferences received from controller as type anticipated
            curr_op_class_info.id.type = em_op_class_type_anticipated;
            curr_op_class_info.op_class = static_cast<unsigned int> (channel_pref->op_class);
            curr_op_class_info.id.op_class = curr_op_class_info.op_class;
            curr_op_class_info.num_channels = static_cast<unsigned int> (channel_pref->num);

            for (k = 0; k < curr_op_class_info.num_channels; k++) {
                curr_op_class_info.channels[k] = static_cast<unsigned int > (channel_pref->channels.channel[k]);
                curr_op_class_info.channel_pref[k] = pref_bits;
            }
            curr_op_class_info.pref_valid = EM_CH_PREF_ENTRY_VALID;

            //Add the current opclass entry to the list
            memcpy(&op_class->op_class_info[op_class->num], &curr_op_class_info, sizeof(em_op_class_info_t));
            op_class->num++;

            //If MAX entries are added, skip further processing
            if (op_class->num >= EM_MAX_OP_CLASS)
                break;

            // Move to next opclass
            channel_pref = reinterpret_cast<em_channel_pref_op_class_t *> (pref_bits_ptr + sizeof(unsigned char));
        }
    }
    return 0;
}

int em_channel_t::handle_channel_pref_query(unsigned char *buff, unsigned int len)
{
    em_bus_event_type_channel_pref_query_params_t params;
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));

    params.msg_id = ntohs(cmdu->id);
   
	get_mgr()->io_process(em_bus_event_type_channel_pref_query, reinterpret_cast<unsigned char *> (&params), sizeof(em_bus_event_type_channel_pref_query_params_t)); 

	return 0;
}

int em_channel_t::handle_channel_sel_req(unsigned char *buff, unsigned int len)
{
    em_tlv_t    *tlv;
    int tlv_len;

    dm_easy_mesh_t *dm = get_data_model();
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *>(buff + sizeof(em_raw_hdr_t));
    unsigned short req_msg_id = ntohs(cmdu->id);

    // The request may carry TLVs for multiple radios bundled into a single
    // 1905 message. Group TLVs by RUID so each target radio gets its own
    // op_class_channel_sel event with the correct freq_band.
    std::map<std::string, op_class_channel_sel> per_ruid;
    m_chan_sel_req_ruids.clear();

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tlv_len = static_cast<int> (len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));

    while ((tlv->type != em_tlv_type_eom) && (tlv_len > 0)) {
        if (tlv->type == em_tlv_type_channel_pref) {
            em_channel_pref_t *pref = reinterpret_cast<em_channel_pref_t *>(tlv->value);
            mac_addr_str_t ruid_key;
            dm_easy_mesh_t::macbytes_to_string(pref->ruid, ruid_key);

            op_class_channel_sel &entry = per_ruid[std::string(ruid_key)];
            if (entry.num == 0) {
                // A Transmit Power Limit TLV of the radio may have come first.
                em_tx_power_limit_t tx_power = entry.tx_power;
                memset(&entry, 0, sizeof(op_class_channel_sel));
                entry.tx_power = tx_power;
                dm_radio_t *target_radio = dm->get_radio(pref->ruid);
                entry.freq_band = (target_radio != NULL)
                                      ? target_radio->get_radio_info()->band
                                      : get_band();
            }
            handle_channel_pref_tlv(tlv->value, &entry, entry.freq_band);

            std::array<unsigned char, sizeof(mac_address_t)> ruid;
            memcpy(ruid.data(), pref->ruid, sizeof(mac_address_t));
            // An agent has at most EM_MAX_RADIO_PER_AGENT radios; the response is built for no more.
            if (m_chan_sel_req_ruids.size() < EM_MAX_RADIO_PER_AGENT &&
                std::find(m_chan_sel_req_ruids.begin(), m_chan_sel_req_ruids.end(), ruid) == m_chan_sel_req_ruids.end()) {
                m_chan_sel_req_ruids.push_back(ruid);
            }
        }
        if (tlv->type == em_tlv_type_tx_power) {
            em_tx_power_limit_t *tx = reinterpret_cast<em_tx_power_limit_t *>(tlv->value);
            mac_addr_str_t ruid_key;
            dm_easy_mesh_t::macbytes_to_string(tx->ruid, ruid_key);
            op_class_channel_sel &entry = per_ruid[std::string(ruid_key)];
            memcpy(&entry.tx_power, tx, sizeof(em_tx_power_limit_t));
        }

        tlv_len -= static_cast<int> (sizeof(em_tlv_t) + ntohs(tlv->len));
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + ntohs(tlv->len));
    }

    // Dispatch one event per RUID so analyze_channel_sel_req processes each
    // radio independently and each corresponding EM reaches the
    // channel_select_configuration_pending state used by the message gate.
    for (auto &kv : per_ruid) {
        op_class_channel_sel &entry = kv.second;
        if (entry.num == 0) {
            continue;
        }
        em_t *radio_em = reinterpret_cast<em_t *>(
            hash_map_get(get_mgr()->m_em_map, const_cast<char *>(kv.first.c_str())));

        if (em_get_ext_hooks()->intercept_agent_event((radio_em != NULL) ? radio_em : static_cast<em_t *>(this),
                em_bus_event_type_channel_sel_req, reinterpret_cast<unsigned char *>(&entry),
                sizeof(op_class_channel_sel))) {
            continue;
        }

        get_mgr()->io_process(em_bus_event_type_channel_sel_req,
                              reinterpret_cast<unsigned char *>(&entry),
                              sizeof(op_class_channel_sel));

        // Flip the matching per-radio EM into configuration-pending so
        // subsequent gate checks behave the same for every bundled radio,
        // not just the one 1905 dispatch happened to land on. Remember the
        // request msg_id too. send_channel_sel_response_msg uses it to pick
        // every EM that needs a Channel Selection Response TLV in the reply.
        if (radio_em != NULL) {
            em_channel_t *chan = static_cast<em_channel_t *>(radio_em);
            chan->set_state(em_state_agent_channel_select_configuration_pending);
            chan->m_chan_req_msg_id = req_msg_id;
        }
    }

    em_printfout("Received channel selection request (radios=%zu)", per_ruid.size());
    return 0;
}

int em_channel_t::handle_channel_sel_rsp(unsigned char *buff, unsigned int len)
{
    em_printfout("Received channel selection response");

    em_tlv_t    *tlv;
    int tlv_len;
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));
    unsigned short response_msg_id = ntohs(cmdu->id);

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tlv_len = static_cast<int> (len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));

    while ((tlv->type != em_tlv_type_eom) && (len > 0)) {
        if (tlv->type == em_tlv_type_channel_sel_resp) {
            em_channel_sel_rsp_t *rsp = reinterpret_cast<em_channel_sel_rsp_t *> (tlv->value);
            mac_address_t ruid;
            mac_addr_str_t mac_str;

            memcpy(ruid, rsp->ruid, sizeof(mac_address_t));
            dm_easy_mesh_t::macbytes_to_string(ruid, mac_str);
            em_t *radio_em = reinterpret_cast<em_t *>(hash_map_get(get_mgr()->m_em_map, mac_str));
            if (radio_em) {
                if ((radio_em->get_state() == em_state_ctrl_channel_select_pending) &&
                    (response_msg_id == radio_em->m_chan_req_msg_id)) {
                    radio_em->set_state(radio_em->m_channel_sel_ocr_received ?
                        em_state_ctrl_configured : em_state_ctrl_channel_selected);
                    radio_em->m_chan_req_msg_id = 0;
                    radio_em->m_channel_sel_ocr_received = false;
                    em_printfout("Set channel selection response state for radio %s", mac_str);
                }
            } else {
                em_printfout("No EM instance found for radio %s", mac_str);
            }
        }

        tlv_len -= static_cast<int> (sizeof(em_tlv_t) + htons(tlv->len));
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + htons(tlv->len));
    }

    return 0;
}

int em_channel_t::handle_operating_channel_rprt(unsigned char *buff, unsigned int len)
{
    em_tlv_t    *tlv;
    int tlv_len;

    if (len < sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)) {
        return -1;
    }

    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tlv_len = static_cast<int> (len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));

    while ((tlv_len > 0) && (tlv_len >= static_cast<int>(sizeof(em_tlv_t)))) {
        int current_tlv_size = sizeof(em_tlv_t) + ntohs(tlv->len);
        if (tlv_len < current_tlv_size) {
            break;
        }

        if (tlv->type == em_tlv_type_eom) {
            break;
        }

        if (tlv->type == em_tlv_type_op_channel_report) {
            handle_op_channel_report(tlv->value, ntohs(tlv->len));
        }

        tlv_len -= current_tlv_size;
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + current_tlv_size);
    }
    em_printfout("Operating channel report recv\n");
    send_1905_ack_message(ntohs(cmdu->id), ACK_FROM_CTRL);
    return 0;
}

int em_channel_t::handle_1905_ack(unsigned char *buff, unsigned int len)
{
    std::vector<em_t *> em_radios;
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (buff + sizeof(em_raw_hdr_t));
    unsigned short response_msg_id = ntohs(cmdu->id);
    em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(buff);
    get_mgr()->get_all_em_for_al_mac(hdr->src, em_radios);

    for (auto &em : em_radios)
    {
        //check for null em pointer in vector
        if (em == NULL) {
            em_printfout("Warning: Null em pointer in vector, skipping");
            continue;
        }

        if((em->get_state() == em_state_ctrl_channel_scan_pending) && (response_msg_id == em->m_chan_req_msg_id)) {
            em->set_state(em_state_ctrl_configured);
            em->m_chan_req_msg_id = 0;
            em_printfout("Channel scan ACK handled for radio %s", util::mac_to_string(em->get_radio_interface_mac()).c_str());
        }
    }
    em_radios.clear();
    return 0;
}

int em_channel_t::handle_channel_scan_req(unsigned char *buff, unsigned int len)
{
    em_tlv_t *tlv;
    int tlv_len;
    em_channel_scan_req_t *req;
    em_channel_scan_req_op_class_t *op_class;
    em_scan_params_t params;
    unsigned int i;

    memset(&params, 0, sizeof(params));
    unsigned int header_len = sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t);

    if (len < header_len + sizeof(em_tlv_t)) {
        em_printfout("%s:%d Invalid Channel Scan Request (len=%u)",__func__, __LINE__, len);
        return -1;
    }

    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *>(buff + sizeof(em_raw_hdr_t));
    tlv = reinterpret_cast<em_tlv_t *>(buff + header_len);
    tlv_len = static_cast<int>(len - header_len);

    while (tlv_len >= static_cast<int>(sizeof(em_tlv_t)) && tlv->type != em_tlv_type_eom) {
        unsigned int cur_tlv_len = ntohs(tlv->len);

        if (tlv_len < static_cast<int>(sizeof(em_tlv_t) + cur_tlv_len)) {
            em_printfout("%s:%d Truncated TLV in Channel Scan Request",__func__, __LINE__);
            return -1;
        }	    
        
        if (tlv->type == em_tlv_type_channel_scan_req) {

            unsigned char *payload = tlv->value;
            unsigned char *payload_end = payload + cur_tlv_len;

            /* Validate fixed request header */
            if (payload + sizeof(em_channel_scan_req_t) > payload_end) {
                em_printfout("%s:%d Invalid Channel Scan Request TLV",__func__, __LINE__);
                return -1;
            }

            req = reinterpret_cast<em_channel_scan_req_t *>(payload);

            if (payload[0] & CHANNEL_SCAN_RESERVED_BITS_MASK) {
                em_printfout("%s:%d Invalid reserved bits in Channel Scan Request",__func__, __LINE__);
                return -1;
            }

            if (!(payload[0] & CHANNEL_SCAN_FRESH_SCAN_MASK) && req->num_op_classes != 0) {
                em_printfout("%s:%d Invalid Channel Scan Request:" "num_op_classes=%u when Fresh Scan is 0",
                             __func__, __LINE__, req->num_op_classes);
                return -1;
            }

            if (req->num_radios != CHANNEL_SCAN_SUPPORTED_RADIO_COUNT) {
                em_printfout("%s:%d Unsupported number of radios=%u", __func__, __LINE__, req->num_radios);
                return -1;
            }

            memcpy(params.ruid, get_radio_interface_mac(), sizeof(mac_address_t));
            params.num_op_classes = req->num_op_classes;

            if (params.num_op_classes > EM_MAX_OP_CLASS) {
                em_printfout("%s:%d Invalid num_op_classes=%u", __func__, __LINE__, params.num_op_classes);
                return -1;
            }

            op_class = req->op_class;

            for (i = 0; i < params.num_op_classes; i++) {

                /* Validate fixed op-class entry */
                if (reinterpret_cast<unsigned char *>(op_class) + sizeof(em_channel_scan_req_op_class_t) > payload_end) {
                    em_printfout("%s:%d Truncated operating class entry", __func__, __LINE__);
                    return -1;
                }

                if (op_class->num_channels > EM_MAX_CHANNELS_IN_LIST) {
                    em_printfout("%s:%d Invalid num_channels=%u", __func__, __LINE__, op_class->num_channels);
                    return -1;
                }

                /* Validate variable-length channel list */
                if (reinterpret_cast<unsigned char *>(op_class) + sizeof(em_channel_scan_req_op_class_t) +
                                                                             op_class->num_channels > payload_end) {
                    em_printfout("%s:%d Truncated channel list", __func__, __LINE__);
                    return -1;
                }

                params.op_class[i].op_class = op_class->op_class;
                params.op_class[i].num_channels = op_class->num_channels;

                memcpy(params.op_class[i].channels, op_class->channel_list, op_class->num_channels);

                op_class = reinterpret_cast<em_channel_scan_req_op_class_t *>(reinterpret_cast<unsigned char *>(op_class) +
                                                 sizeof(em_channel_scan_req_op_class_t) + op_class->num_channels);
            }

            unsigned int parsed_len = static_cast<unsigned int>(reinterpret_cast<unsigned char *>(op_class) - payload);

            if (parsed_len != cur_tlv_len) {
                em_printfout("%s:%d Invalid Channel Scan Request TLV: "  "parsed_len=%u, tlv_len=%u", __func__, __LINE__,
                             parsed_len, cur_tlv_len);
                return -1;
            }

        }
	
	tlv_len -= static_cast<int>(sizeof(em_tlv_t) + cur_tlv_len);

        tlv = reinterpret_cast<em_tlv_t *>(reinterpret_cast<unsigned char *>(tlv) + sizeof(em_tlv_t) + cur_tlv_len);
    }

    if (tlv_len < static_cast<int>(sizeof(em_tlv_t)) || tlv->type != em_tlv_type_eom || ntohs(tlv->len) != 0) {
        em_printfout("%s:%d Invalid or incomplete EOM TLV in Channel Scan Request", __func__, __LINE__);
        return -1;
    }

    if (params.num_op_classes > 0) {
        if (!m_last_scan_req) {
	        m_last_scan_req = std::make_unique<em_scan_params_t>();
	    }
	    memcpy(m_last_scan_req.get(), &params, sizeof(em_scan_params_t));
        m_last_scan_req_valid = true;
	    get_mgr()->io_process(em_bus_event_type_channel_scan_params,  reinterpret_cast<unsigned char *> (&params), sizeof(em_scan_params_t));
    } else {
        m_last_scan_req.reset();
        m_last_scan_req_valid = false;
    }
    send_1905_ack_message(ntohs(cmdu->id), ACK_FROM_AGENT);
    return 0;
}

void em_channel_t::fill_scan_result(dm_scan_result_t *scan_res, em_channel_scan_result_t *res)
{
	unsigned char *tmp;
	em_neighbor_t *nbr;
	unsigned char ssid_len, bw_len;
	char bandwidth[32] = {0};
	unsigned int i;
	mac_addr_str_t bssid_str;

	scan_res->m_scan_result.scan_status = res->scan_status;
	if (res->scan_status != 0) {
            em_printfout("%s:%d scan failed with status=%u", __func__, __LINE__, res->scan_status);
            scan_res->m_scan_result.timestamp[0] = '\0';
            scan_res->m_scan_result.util = 0;
            scan_res->m_scan_result.noise = 0;
            scan_res->m_scan_result.num_neighbors = 0;
            scan_res->m_scan_result.aggr_scan_duration = 0;
            scan_res->m_scan_result.scan_type = 0;
	    return;
	}

	/* the timestamp in the TLV has no terminator, the byte after it is the utilization */
	size_t ts_len = res->timestamp_len;
	if (ts_len > sizeof(scan_res->m_scan_result.timestamp) - 1) {
		ts_len = sizeof(scan_res->m_scan_result.timestamp) - 1;
	}
	memcpy(scan_res->m_scan_result.timestamp, res->timestamp, ts_len);
	scan_res->m_scan_result.timestamp[ts_len] = '\0';
	tmp = reinterpret_cast<unsigned char *> (res) + sizeof(em_channel_scan_result_t) + res->timestamp_len;

	memcpy(&scan_res->m_scan_result.util, tmp, sizeof(unsigned char));
	tmp += sizeof(unsigned char);

	memcpy(&scan_res->m_scan_result.noise, tmp, sizeof(unsigned char));
	tmp += sizeof(unsigned char);

	memcpy(&scan_res->m_scan_result.num_neighbors, tmp, sizeof(unsigned short));
	scan_res->m_scan_result.num_neighbors = htons(scan_res->m_scan_result.num_neighbors);	
	tmp += sizeof(unsigned short);		

	if (scan_res->m_scan_result.num_neighbors > EM_MAX_NEIGHBORS) {
		scan_res->m_scan_result.num_neighbors = EM_MAX_NEIGHBORS;
	}

    for (i = 0; i < scan_res->m_scan_result.num_neighbors; i++) {
        nbr = &scan_res->m_scan_result.neighbor[i];

        memcpy(nbr->bssid, tmp, sizeof(mac_address_t));
        tmp += sizeof(mac_address_t);

        unsigned char original_ssid_len;

        memcpy(&ssid_len, tmp, sizeof(unsigned char));
        tmp += sizeof(unsigned char);
        original_ssid_len = ssid_len;

        if (ssid_len > static_cast<unsigned char>(sizeof(ssid_t) - 1)) {
            ssid_len = static_cast<unsigned char>(sizeof(ssid_t) - 1);
        }
        strncpy(nbr->ssid, reinterpret_cast<char *> (tmp), static_cast<size_t>(ssid_len));
        nbr->ssid[ssid_len] = '\0';
        tmp += original_ssid_len;

        memcpy(&nbr->signal_strength, tmp, sizeof(unsigned char));
        tmp += sizeof(unsigned char);

        memcpy(&bw_len, tmp, sizeof(unsigned char));
        tmp += sizeof(unsigned char);

        unsigned char original_bw_len = bw_len;
        if (bw_len > static_cast<unsigned char>(sizeof(bandwidth) - 1)) {
            bw_len = static_cast<unsigned char>(sizeof(bandwidth) - 1);
        }
        memset(bandwidth, 0, sizeof(bandwidth));
        memcpy(bandwidth, tmp, bw_len);
        tmp += original_bw_len;

        if (strncmp(bandwidth, "20", strlen("20")) == 0) {
            nbr->bandwidth = WIFI_CHANNELBANDWIDTH_20MHZ;
        } else if (strncmp(bandwidth, "40", strlen("40")) == 0) {
            nbr->bandwidth = WIFI_CHANNELBANDWIDTH_40MHZ;
        } else if (bw_len == strlen("80+80") && strncmp(bandwidth, "80+80", strlen("80+80")) == 0) {
            nbr->bandwidth = WIFI_CHANNELBANDWIDTH_80_80MHZ;
        } else if (strncmp(bandwidth, "80", strlen("80")) == 0) {
            nbr->bandwidth = WIFI_CHANNELBANDWIDTH_80MHZ;
        } else if (strncmp(bandwidth, "160", strlen("160")) == 0) {
            nbr->bandwidth = WIFI_CHANNELBANDWIDTH_160MHZ;
        } else if (strncmp(bandwidth, "320", strlen("320")) == 0) {
            nbr->bandwidth = WIFI_CHANNELBANDWIDTH_320MHZ;
        }

        unsigned char bss_color_byte;
        memcpy(&bss_color_byte, tmp, sizeof(unsigned char));
        tmp += sizeof(unsigned char);
     
        /* Extract only actual BSS color (bits 0-5) */
        nbr->bss_color = bss_color_byte & 0x3F;

	if (bss_color_byte & BSS_COLOR_BSS_LOAD_PRESENT) {
            nbr->bss_load_element_present = true;
            memcpy(&nbr->channel_util, tmp, sizeof(unsigned char));
            tmp += sizeof(unsigned char);
	    
	    memcpy(&nbr->sta_count, tmp, sizeof(unsigned short));
            nbr->sta_count = ntohs(nbr->sta_count);
	    tmp += sizeof(unsigned short);
	} else {
            nbr->bss_load_element_present = false;
            nbr->channel_util = 0;
            nbr->sta_count = 0;
        }

	dm_easy_mesh_t::macbytes_to_string(nbr->bssid, bssid_str);
    }

    unsigned int val;
    memcpy(&val, tmp, sizeof(unsigned int));
    scan_res->m_scan_result.aggr_scan_duration = ntohl(val);
    tmp += sizeof(unsigned int);

    unsigned char encoded_scan_type;
    memcpy(&encoded_scan_type, tmp, sizeof(unsigned char));
    scan_res->m_scan_result.scan_type = (encoded_scan_type & EM_SCAN_TYPE_BIT) ? EM_SCAN_TYPE_ACTIVE : EM_SCAN_TYPE_PASSIVE;
    tmp += sizeof(unsigned char);

}

int em_channel_t::handle_channel_scan_rprt(unsigned char *buff, unsigned int len)
{
	em_tlv_t    *tlv;
    int tlv_len;
	em_channel_scan_result_t *res;
	dm_easy_mesh_t *dm;
	em_scan_result_id_t id;
	dm_scan_result_t *scan_res;

	dm = get_data_model();

    tlv = reinterpret_cast<em_tlv_t *> (buff + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
    tlv_len = static_cast<int> (len - (sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t)));

    while ((tlv->type != em_tlv_type_eom) && (tlv_len > 0)) {
        uint16_t value_len = ntohs(tlv->len);

        if (tlv_len < static_cast<int>(sizeof(em_tlv_t) + value_len)) {
            break; // malformed TLV, stop parsing
        }
	    
        if (tlv->type == em_tlv_type_channel_scan_rslt) {
            res = reinterpret_cast<em_channel_scan_result_t *> (tlv->value);

            strncpy(id.net_id, dm->m_network.m_net_info.id, sizeof(em_long_string_t));	
            memcpy(id.dev_mac, dm->m_device.m_device_info.intf.mac, sizeof(mac_address_t));
            memcpy(id.scanner_mac, res->ruid, sizeof(mac_address_t));
            id.op_class = res->op_class;
            id.channel = res->channel;
            id.scanner_type = em_scanner_type_radio;

            if ((scan_res = dm->find_matching_scan_result(&id)) == NULL) {
                scan_res = dm->create_new_scan_result(&id);
            }
            fill_scan_result(scan_res, res);
        }

	if (tlv->type == em_tlv_type_timestamp) {
            ; 
        }

        tlv_len -= static_cast<int> (sizeof(em_tlv_t) + value_len);
        tlv = reinterpret_cast<em_tlv_t *> (reinterpret_cast<unsigned char *> (tlv) + sizeof(em_tlv_t) + value_len);
    }
        
    dm->set_db_cfg_param(db_cfg_type_scan_result_list_update, "");
  
    return 0;
}

void em_channel_t::process_msg(unsigned char *data, unsigned int len)
{
    em_cmdu_t *cmdu = reinterpret_cast<em_cmdu_t *> (data + sizeof(em_raw_hdr_t));
    switch (htons(cmdu->type)) {
        case em_msg_type_channel_pref_query:
		if (get_service_type() == em_service_type_agent) {
		        handle_channel_pref_query(data, len);
	        }
            break; 
    
        case em_msg_type_channel_pref_rprt:
		if (get_service_type() == em_service_type_ctrl) {
			handle_channel_pref_rprt(data, len);
            std::vector<em_t*> em_radios;
            em_raw_hdr_t *hdr = reinterpret_cast<em_raw_hdr_t *>(data);
            get_mgr()->get_all_em_for_al_mac(hdr->src, em_radios);
            for (auto &em : em_radios) {
                em->set_state(em_state_ctrl_channel_queried);
                printf("%s:%d em_msg_type_channel_pref_rprt handle success, state: %s\n", __func__, __LINE__, em_t::state_2_str(em->get_state()));
            }
            em_radios.clear();
		}
            break;

        case em_msg_type_channel_sel_rsp:
		if (get_service_type() == em_service_type_ctrl) {
	            handle_channel_sel_rsp(data, len);	
		}
            break;

        case em_msg_type_op_channel_rprt:
			if (get_service_type() == em_service_type_ctrl) {
           		handle_operating_channel_rprt(data, len);
			}
            break;
    
	    break;

        case em_msg_type_channel_sel_req:
            if ((get_service_type() == em_service_type_agent)  && ((get_state() < em_state_agent_channel_select_configuration_pending) || (get_state() >= em_state_agent_configured))) {
                handle_channel_sel_req(data, len);
                send_channel_sel_response_msg(em_chan_sel_resp_code_type_accept, ntohs(cmdu->id));
            }
            break;

        case em_msg_type_avail_spectrum_inquiry:
            if (get_service_type() == em_service_type_agent) {
                send_available_spectrum_inquiry_msg();
            }
            break;

		case em_msg_type_channel_scan_req:
            if (get_service_type() == em_service_type_agent) {
                handle_channel_scan_req(data, len);
            }
			break;

		case em_msg_type_channel_scan_rprt:
			if (get_service_type() == em_service_type_ctrl) {
           		handle_channel_scan_rprt(data, len);
			}
            break;

	        case em_msg_type_1905_ack:
	    		handle_1905_ack(data, len);
			break;     

        default:
            break;
    }
}

void em_channel_t::process_state()
{
	unsigned int last_index = 0;
	dm_easy_mesh_t *dm;

    switch (get_state()) {
		case em_state_agent_channel_pref_query:
            {
                int len = 0;
                std::vector<em_t *> em_radios;
                get_mgr()->get_all_em_for_al_mac(get_data_model()->get_device()->get_dev_interface_mac(), em_radios);
                for (auto &em : em_radios){
                    if ((em->get_service_type() == em_service_type_agent) && (em->get_state() >= em_state_agent_channel_selection_pending)){
                        em_printfout("radio %s is not in the right state, State = %d, ignoring", util::mac_to_string(em->get_radio_interface_mac()).c_str(), em->get_state());
                        em_radios.clear();
                        return;
                    }
                }
                em_radios.clear();
                em_printfout("All radios are configured for al_mac:%s, sending channel preference report",
                             util::mac_to_string(get_data_model()->get_agent_al_interface_mac()).c_str());

                len = send_channel_pref_report_msg();
                set_state(em_state_agent_channel_selection_pending);
                if (len){
                    for (auto &em : em_radios){
                        em->set_state(em_state_agent_channel_selection_pending);
                    }
                }
                em_printfout("Sent channel preference report, set state to em_state_agent_channel_selection_pending");
                em_radios.clear();
            }
            break;
        		
        case em_state_agent_channel_report_pending:
            if (get_service_type() == em_service_type_agent) {
                if (send_operating_channel_report_msg() > 0) {
                    em_printfout("operating_channel_report_msg send");
                    set_state(em_state_agent_configured);
                } else {
                    em_printfout("operating_channel_report_msg was not sent");
                    return;
                }
            }
            break;

		case em_state_agent_channel_scan_result_pending:
            if (get_service_type() == em_service_type_agent) {
				dm = get_data_model();
				while (last_index < dm->get_num_scan_results()) {
                	send_channel_scan_report_msg(&last_index);
				}
                set_state(em_state_agent_configured);
            }
			break;
        default:
            printf("%s:%d: unhandled case %s\n", __func__, __LINE__, em_t::state_2_str(get_state()));
            break;

    }
}

void em_channel_t::process_ctrl_state()
{
    switch (get_state()) {
        case em_state_ctrl_channel_query_pending:
            if(get_service_type() == em_service_type_ctrl) {
                std::vector<em_t *> em_radios;
                dm_easy_mesh_t *dm = get_data_model();
                get_mgr()->get_all_em_for_al_mac(dm->get_agent_al_interface_mac(), em_radios);
                for (auto &em : em_radios) {
                    if (em->get_state() != em_state_ctrl_channel_query_pending) {
                        em_printfout("radio %s is not in channel query pending state, ignoring",
                            util::mac_to_string(em->get_radio_interface_mac()).c_str());
                        em_radios.clear();
                        return;
                    }
                }
                // If all radios are in Channel pref query pending state, send channel pref query on one of them, 
                // ignore sending channel query query on other radios
                if (this == em_radios.front()){
                    em_printfout("Sending the Channel pref query message to agent al_mac:%s on radio: %s",
                        util::mac_to_string(dm->get_agent_al_interface_mac()).c_str(),
                        util::mac_to_string(get_radio_interface_mac()).c_str());
				    send_channel_pref_query_msg();
                }
                em_radios.clear();
            }
            break;

        case em_state_ctrl_channel_select_pending:
            if (get_service_type() == em_service_type_ctrl) {
                // Collect every EM that is currently pending a channel selection and
                // bundle their TLVs into a single 1905 Channel Selection Request.
                // Only the first pending EM emits the message; the rest fall through
                // this case as no-ops since the message (and their state) has already
                // been handled.
                std::vector<em_t *> em_radios;
                std::vector<em_t *> pending;
                get_mgr()->get_all_em_for_al_mac(get_data_model()->get_agent_al_interface_mac(), em_radios);
                for (auto &em : em_radios) {
                    if (em->is_al_interface_em()) {
                        continue;
                    }
                    if (em->get_state() == em_state_ctrl_channel_select_pending) {
                        pending.push_back(em);
                    }
                }
                em_radios.clear();

                if (!pending.empty() && this == static_cast<em_channel_t *>(pending.front())) {
                    send_channel_sel_request_msg(&pending);
                }
            }
            break;

        case em_state_ctrl_avail_spectrum_inquiry_pending:
            if (get_service_type() == em_service_type_ctrl) {
                send_channel_sel_request_msg();
            }
            break;

        case em_state_ctrl_channel_scan_pending:
			send_channel_scan_request_msg();
            break;

        case em_state_ctrl_topo_sync_pending:
            // No channel action required; topology sync handled in configuration state machine.
            break;
        default:
            em_printfout("unhandled state:%s in channel state machine.", em_t::state_2_str(get_state()));
            break;
    }
}

em_channel_t::em_channel_t()
{
    m_channel_pref_query_tx_cnt = 0;
    m_channel_sel_req_tx_cnt = 0;
    m_last_scan_req_valid = false;
}

em_channel_t::~em_channel_t()
{
}
