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
#include <ctype.h>
#include <stdlib.h>
#include <errno.h>
#include <assert.h>
#include <signal.h>
#include <unistd.h>
#include <math.h>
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
#include <sys/types.h>
#include <ifaddrs.h>
#include <fstream>
#include <stdexcept>
#include "dm_easy_mesh.h"
#include "em_cmd_dev_init.h"
#include <cjson/cJSON.h>
#include "em_cmd_sta_list.h"
#include "em_cmd_ap_cap.h"
#include "em_cmd_client_cap.h"

std::atomic<int> dm_easy_mesh_t::s_counter{0};

void dm_easy_mesh_t::set_num_op_class(unsigned int num)
{
    if (num > EM_MAX_OPCLASS) {
        em_printfout("Op class count %u exceeds maximum %u", num, EM_MAX_OPCLASS);
        return;
    }
    m_num_opclass = num;
}

dm_easy_mesh_t& dm_easy_mesh_t::operator = (dm_easy_mesh_t const& obj)
{
    dm_sta_t *sta;
    em_long_string_t key;
    mac_addr_str_t radio_mac_str, bss_mac_str, sta_mac_str;

    // Self-assignment check
    if (this == &obj) {
        return *this;
    }

    m_device = obj.m_device;
    m_network = obj.m_network;
    m_ieee_1905_security = obj.m_ieee_1905_security;

    this->m_num_radios = (obj.m_num_radios > EM_MAX_BANDS) ? EM_MAX_BANDS : obj.m_num_radios;
    for (unsigned int i = 0; i < this->m_num_radios; i++) {
        m_radio[i] = obj.m_radio[i];
    }

    for(unsigned int i = 0; i < EM_MAX_BANDS; i++) {
        m_radio_cap[i] = obj.m_radio_cap[i];
    }

    this->m_num_bss = obj.m_num_bss;
    for (unsigned int i = 0; i < EM_MAX_BSSS; i++) {
        m_bss[i] = obj.m_bss[i];
    }
    m_dpp = obj.m_dpp;

    if (obj.m_num_opclass > EM_MAX_OPCLASS) {
        em_printfout("Op class count %u exceeds maximum %u during data model copy",
            obj.m_num_opclass, EM_MAX_OPCLASS);
    }
    m_num_opclass = (obj.m_num_opclass > EM_MAX_OPCLASS) ? EM_MAX_OPCLASS : obj.m_num_opclass;
    for (unsigned int i = 0; i < EM_MAX_OPCLASS; i++) {
        m_op_class[i] = obj.m_op_class[i];
    }

    this->m_num_net_ssids = obj.m_num_net_ssids;
    for (unsigned int i = 0; i < EM_MAX_NET_SSIDS; i++) {
        m_network_ssid[i] = obj.m_network_ssid[i];
    }

    m_db_cfg_param = obj.m_db_cfg_param;

    // Replace policy map contents with a deep copy from obj
    if (m_policy_map == NULL) {
        m_policy_map = hash_map_create();
    } else {
        dm_policy_t *p = static_cast<dm_policy_t *>(hash_map_get_first(m_policy_map));
        while (p != NULL) {
            dm_policy_t *next = static_cast<dm_policy_t *>(hash_map_get_next(m_policy_map, p));
            em_2xlong_string_t k;
            dm_easy_mesh_t::get_policy_key(p->m_policy.id, k, sizeof(k));
            delete static_cast<dm_policy_t *>(hash_map_remove(m_policy_map, k));
            p = next;
        }
    }


    if (obj.m_policy_map != NULL && m_policy_map != NULL) {
        dm_policy_t *policy = static_cast<dm_policy_t *> (hash_map_get_first(obj.m_policy_map));
        while (policy != NULL) {
            set_policy(*policy);
	    policy = static_cast<dm_policy_t *> (hash_map_get_next(obj.m_policy_map, policy));
        }
    }

    // Replace AP MLD map contents with a deep copy from obj
    if (m_ap_mld_map == NULL) {
        m_ap_mld_map = hash_map_create();
    } else {
        dm_ap_mld_t *ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_first(m_ap_mld_map));
        while (ap_mld != NULL) {
            dm_ap_mld_t *next = static_cast<dm_ap_mld_t *> (hash_map_get_next(m_ap_mld_map, ap_mld));
            em_long_string_t key;
            dm_easy_mesh_t::get_ap_mld_key(get_agent_al_interface_mac(), ap_mld->m_ap_mld_info.haul_type, key, sizeof(key));
            delete static_cast<dm_ap_mld_t *> (hash_map_remove(m_ap_mld_map, key));
            ap_mld = next;
        }
    }

    if (obj.m_ap_mld_map != NULL && m_ap_mld_map != NULL) {
        dm_ap_mld_t *ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_first(obj.m_ap_mld_map));
        em_long_string_t key;
        while (ap_mld != NULL) {
            dm_ap_mld_t *copy = new dm_ap_mld_t(*ap_mld);
            dm_easy_mesh_t::get_ap_mld_key(get_agent_al_interface_mac(),
                copy->m_ap_mld_info.haul_type, key, sizeof(key));
            hash_map_put(m_ap_mld_map, strdup(key), copy);
            ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_next(obj.m_ap_mld_map, ap_mld));
        }
    }

    m_num_assoc_sta_mld = obj.m_num_assoc_sta_mld;
    for (unsigned int i = 0; i < EM_MAX_ASSOC_STA_MLD; i++) {
        m_assoc_sta_mld[i] = obj.m_assoc_sta_mld[i];
    }

    m_bsta_mld_present = obj.m_bsta_mld_present;
    m_bsta_mld.m_bsta_mld_info = obj.m_bsta_mld.m_bsta_mld_info;

    for (unsigned int i = 0; i < EM_MLO_POLICY_HAUL_COUNT; i++) {
        m_mlo_policy[i] = obj.m_mlo_policy[i];
    }

    if (m_sta_map == NULL) {
        m_sta_map = hash_map_create();
    }

    if (obj.m_sta_map != NULL && m_sta_map != NULL) {
        sta = static_cast<dm_sta_t *> (hash_map_get_first(obj.m_sta_map));
        while (sta != NULL) {
            dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.id, sta_mac_str);
            dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.bssid, bss_mac_str);
            dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.radiomac, radio_mac_str);
            snprintf(key, sizeof(em_long_string_t), "%s@%s@%s", sta_mac_str, bss_mac_str, radio_mac_str);
            hash_map_put(m_sta_map, strdup(key), new dm_sta_t(*sta));
            sta = static_cast<dm_sta_t *> (hash_map_get_next(obj.m_sta_map, sta));
        }
    }

    m_em = obj.m_em;
    m_instance_num = obj.m_instance_num;

    return *this;
}

void dm_easy_mesh_t::get_policy_key(const em_policy_id_t& id,
                                    char *key,
                                    size_t sz)
{
    mac_addr_str_t dev_mac_str, radio_mac_str;

    dm_easy_mesh_t::macbytes_to_string(
        const_cast<unsigned char *>(id.dev_mac), dev_mac_str);

    dm_easy_mesh_t::macbytes_to_string(
        const_cast<unsigned char *>(id.radio_mac), radio_mac_str);

    snprintf(key, sz, "%s@%s@%s@%d",
             id.net_id,
             dev_mac_str,
             radio_mac_str,
             id.type);
}

bool dm_easy_mesh_t::has_policy_type(em_policy_id_type_t type) const
{
    if (m_policy_map == NULL) {
        return false;
    }

    dm_policy_t *policy =
        static_cast<dm_policy_t *>(hash_map_get_first(m_policy_map));

    while (policy != NULL) {
        if (policy->m_policy.id.type == type) {
            return true;
        }

        policy = static_cast<dm_policy_t *>(
            hash_map_get_next(m_policy_map, policy));
    }

    return false;
}

int dm_easy_mesh_t::commit_config(dm_easy_mesh_t& dm, em_commit_target_t target)
{
    unsigned int i, j = 0, found = 0;
    dm_radio_t *radio;
    dm_radio_cap_t *radio_cap;
    mac_address_t mac;
    mac_addr_str_t mac_str;

    if (target.type == em_commit_target_sta_hash_map ) {
    } else if (target.type == em_commit_target_al) {
        m_network = dm.m_network;
        uint8_t saved_emplus = m_device.m_device_info.is_emplus_agent;
        em_ext_device_info_t saved_edi = m_device.m_device_info.extended_info;
        m_device = dm.m_device;
        m_device.m_device_info.is_emplus_agent = saved_emplus;
        m_device.m_device_info.extended_info = saved_edi;
    } else if (target.type == em_commit_target_radio) {
        string_to_macbytes(reinterpret_cast<char *> (target.params),mac);
        radio = dm.get_radio(mac);
        if (radio != NULL) {
            for (i = 0;i < m_num_radios; i++) {
                if (memcmp(radio->get_radio_info()->intf.mac, get_radio(i)->get_radio_info()->intf.mac, sizeof(mac_address_t)) == 0) {
                    m_radio[i] = *(radio);
                    em_printfout("Radio %s configuration updated", target.params);
                    break;
                }
            }
            if (i == m_num_radios) { //New Radio
                if (m_num_radios >= EM_MAX_BANDS) {
                    em_printfout("Error: Cannot add radio %s: maximum radios limit reached (%d)", target.params, EM_MAX_BANDS);
                    return -1;
                }
                m_radio[m_num_radios] = *(radio);
                radio_cap = dm.get_radio_cap(mac);
                if (radio_cap != NULL) {
                    m_radio_cap[m_num_radios] = *(radio_cap);
                } else {
                    /* Capabilities not yet available for this radio; use default/empty caps */
                    m_radio_cap[m_num_radios].init();
                    em_printfout("Radio capabilities for %s not available; using default capabilities", target.params);
                }

                set_num_radios(m_num_radios + 1);
                em_printfout("New Radio %s configuration created no of radios=%d", target.params, m_num_radios);
            }
			//Commit op class
			for (i = 0; i < dm.m_num_opclass && i < EM_MAX_OPCLASS; i++) {
				if (memcmp(radio->get_radio_info()->intf.mac, dm.m_op_class[i].m_op_class_info.id.ruid, sizeof(mac_address_t)) == 0) {
					found = 0;
					for (j = 0; j < m_num_opclass && j < EM_MAX_OPCLASS; j++) {
						if ((dm.m_op_class[i].m_op_class_info.op_class == m_op_class[j].m_op_class_info.op_class) &&
							(dm.m_op_class[i].m_op_class_info.id.type == m_op_class[j].m_op_class_info.id.type)) {
							m_op_class[j].m_op_class_info = dm.m_op_class[i].m_op_class_info;
							em_printfout("op class=%d already exists, so updated",
								dm.m_op_class[i].m_op_class_info.op_class);
							found++;
							break;
						} else if ((dm.m_op_class[i].m_op_class_info.id.type == m_op_class[j].m_op_class_info.id.type) && 
							(dm.m_op_class[i].m_op_class_info.id.type == 1) &&
							(memcmp(dm.m_op_class[i].m_op_class_info.id.ruid, m_op_class[j].m_op_class_info.id.ruid, sizeof(mac_address_t)) == 0)) {
							m_op_class[j].m_op_class_info = dm.m_op_class[i].m_op_class_info;
							em_printfout("op class=%d already exists, so updated ID = 1",
								dm.m_op_class[i].m_op_class_info.op_class);
                           	found++;
                           	break;
						}
					}
					if ((found == 0) && (m_num_opclass >= EM_MAX_OPCLASS)) {
						em_printfout("Max limit reached for op class entries in datamodel, cannot add more entries");
					} else if (found == 0) {
						//New Op class
						em_printfout("New op class=%d committing it", dm.m_op_class[i].m_op_class_info.op_class);
						m_op_class[m_num_opclass].m_op_class_info = dm.m_op_class[i].m_op_class_info;
						m_num_opclass++;
					}
				}
        	}
		}
    } else if (target.type == em_commit_target_bss) {
		em_printfout("Commit radio=%s", target.params);
		string_to_macbytes(reinterpret_cast<char *> (target.params),mac);
		for (i = 0; i < dm.m_num_bss; i++) {
			if (memcmp(mac, dm.get_bss(i)->get_bss_info()->ruid.mac, sizeof(mac_address_t)) == 0) {
				for (j = 0; j < m_num_bss; j++) {
					if ((memcmp(get_bss(j)->get_bss_info()->bssid.mac, dm.get_bss(i)->get_bss_info()->bssid.mac, sizeof(mac_address_t)) == 0)){
						m_bss[j] = dm.m_bss[i];
						macbytes_to_string(dm.get_bss(i)->get_bss_info()->bssid.mac,mac_str);
						em_printfout("BSS %s configuration updated", mac_str);
						break;
					}
				}
            
				if (j == m_num_bss) { //New bss Configuration
					m_bss[m_num_bss] = dm.m_bss[i];
					m_num_bss = m_num_bss + 1;
					macbytes_to_string(dm.get_bss(i)->get_bss_info()->bssid.mac,mac_str);
					em_printfout("New BSS %s configuration updated  no of bss=%d vapname=%s",
						mac_str, m_num_bss, dm.get_bss(i)->get_bss_info()->bssid.name);
				}
			}
		}

		em_printfout("Number of AP MLDs to commit : %d", dm.get_num_ap_mld());
		if (dm.m_ap_mld_map != NULL) {
			unsigned int mld_idx = 0;
			dm_ap_mld_t *src_ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_first(dm.m_ap_mld_map));
			while (src_ap_mld != NULL) {
				em_ap_mld_info_t *src_mld_info = src_ap_mld->get_ap_mld_info();
				if (src_mld_info->num_affiliated_ap > 0) {
					update_ap_mld_info(src_mld_info);
				} else {
					em_printfout("Skipping MLD[%d] as no affiliated APs found", mld_idx);
				}
				mld_idx++;
				src_ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_next(dm.m_ap_mld_map, src_ap_mld));
			}
		}

        em_printfout("BSTA MLD present: %d", dm.m_bsta_mld_present);
        if (dm.m_bsta_mld_present) {
            update_bsta_mld_info(&dm.m_bsta_mld.m_bsta_mld_info);
        } else {
            em_printfout("No BSTA MLD info present");
        }
	}
    return false;
}

int dm_easy_mesh_t::commit_config(em_tlv_type_t tlv, unsigned char *data, unsigned int len, bssid_t id, em_commit_target_t target)
{
	return 0;
}

int dm_easy_mesh_t::commit_bss_config(dm_easy_mesh_t& dm, unsigned int vap_index)
{
    unsigned int i = 0;
    if (vap_index >= EM_MAX_BSS_PER_RADIO) {
        printf("%s:%d Invalid index vap_index=%d\n", __func__, __LINE__,vap_index);
        return false;
    }
    for (i = 0; i < m_num_bss; i++) {
           if (memcmp(get_bss(i)->get_bss_info()->ruid.mac, dm.get_bss(vap_index)->get_bss_info()->ruid.mac, sizeof(mac_address_t)) == 0) {
               if (memcmp(get_bss(i)->get_bss_info()->bssid.mac, dm.get_bss(vap_index)->get_bss_info()->bssid.mac, sizeof(mac_address_t)) == 0) {
                   m_bss[i] = dm.m_bss[vap_index];
                    return true;
               }
           }
       }
    return false;
}

int dm_easy_mesh_t::commit_config(em_attrib_id_t attrib, unsigned char *data, unsigned int len, bssid_t id, em_commit_target_t target)
{
    return 0;
}

int dm_easy_mesh_t::commit_config(em_cmd_t  *cmd)
{
    if (cmd == nullptr) {
        return -1;
    }
    switch (cmd->m_type) {
        case em_cmd_type_set_ssid:
            //To be Implemented
            break;
        case em_cmd_type_start_dpp:
            //To be Implemented
            printf("COMMIT DPP\n");
            break;
        case em_cmd_type_dev_init: {
                switch (cmd->get_orch_op()) {
                    case dm_orch_type_al_insert: {
                        uint8_t saved_emplus = m_device.m_device_info.is_emplus_agent;
                        em_ext_device_info_t saved_edi = m_device.m_device_info.extended_info;
                        m_device = cmd->m_data_model.m_device;
                        m_device.m_device_info.is_emplus_agent = saved_emplus;
                        m_device.m_device_info.extended_info = saved_edi;
                        break;
                    }
                    case dm_orch_type_em_insert:
                        if (m_num_radios >= EM_MAX_BANDS) {
                            em_printfout("Error: maximum radios limit reached (%d)", EM_MAX_BANDS);
                            return -1;
                        }
                        m_radio[m_num_radios] = cmd->m_data_model.m_radio[0];
                        set_num_radios(m_num_radios + 1);

                        break;
                    default:
                        printf("%s:%d: unhandled case %d\n", __func__, __LINE__, cmd->get_orch_op());
                        break;
                }
            }
            break;
        default:
            break;
    }
    return 0;
}

int dm_easy_mesh_t::analyze_radio_config(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
	int num = 0;
	
	printf("%s:%d: Enter\n", __func__, __LINE__);

	return num;
}

int dm_easy_mesh_t::analyze_vap_config(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
	int num = 0;

	printf("%s:%d: Enter\n", __func__, __LINE__);
	return num;
}

int dm_easy_mesh_t::analyze_ap_cap_query(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    if (evt == nullptr || pcmd == nullptr) {
        return -1;
    }
    dm_easy_mesh_t  dm;
    em_orch_desc_t desc;
    em_subdoc_info_t *subdoc;
    subdoc = &evt->u.subdoc;

    desc.op = dm_orch_type_ap_cap_report;
    desc.submit = true;    

    dm.decode_ap_cap_config(subdoc, "CapReport");
    pcmd[0] = new em_cmd_ap_cap_report_t(evt->params,dm);
    pcmd[0]->override_op(0, &desc);

    return 1;
}

int analyze_client_cap_query(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    return 0;
}

int dm_easy_mesh_t::analyze_sta_list(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    return 0;
}

int dm_easy_mesh_t::analyze_dev_init(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    return 0;
}

int dm_easy_mesh_t::encode_config(em_subdoc_info_t *subdoc, const char *str)
{
	em_long_string_t key;

	if (subdoc == NULL || str == NULL || str[0] == '\0') {
        printf("%s:%d: invalid null or empty argument\n", __func__, __LINE__);
        return -1;
    }

	if (strncmp(str, "Reset", strlen("Reset")) == 0) {
    	snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
		return encode_config_reset(subdoc, key);
	} else if (strncmp(str, "Test", strlen("Test")) == 0) {
        snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
        return encode_config_test(subdoc, key);
    } else if (strncmp(str, "dm_cache", strlen("dm_cache")) == 0) {
        snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
        return encode_config_test(subdoc, key);
    }

	return -1;

}

int dm_easy_mesh_t::encode_config_reset(em_subdoc_info_t *subdoc, const char *key)
{
    cJSON *parent_obj, *net_obj, *interfaces_obj, *interface_obj, *interface_arr_obj, *ssid_obj, *ssid_arr_objs;
	char *formatted_json;
	mac_addr_str_t	mac_str;
	em_long_string_t	interface_str;
	const char *preference[] = {"First Preference", "Second Preference", "Third Preference", "Fourth Preference", "Fifth Preference", "Sixth Preference", "Seventh Preference", "Eighth Preference"};
	unsigned int i, preference_arraysz = sizeof(preference)/sizeof(*preference);

    if (subdoc == NULL || key == NULL || key[0] == '\0') {
        printf("%s:%d: invalid null or empty argument\n", __func__, __LINE__);
        return -1;
    }

    if ((parent_obj = cJSON_CreateObject()) == NULL) {
        printf("%s:%d: Could not create parent object\n", __func__, __LINE__);
        return -1;
    }
	
    if ((net_obj = cJSON_CreateObject()) == NULL) {
        printf("%s:%d: Could not create net object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }
    if (cJSON_AddItemToObject(parent_obj, key, net_obj) == false) {
        printf("%s:%d: Could not create net object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }

    if ((interfaces_obj = cJSON_AddObjectToObject(net_obj, "Interfaces")) == NULL) {
        em_printfout("%s:%d: Could not create interface object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }

    if ((interface_arr_obj = cJSON_AddArrayToObject(interfaces_obj, "List")) == NULL) {
        em_printfout("Could not create interface array object");
        cJSON_Delete(parent_obj);
        return -1;
    }

	for (i = 0; i < m_num_interfaces && i < preference_arraysz; i++) {
		interface_obj = cJSON_CreateObject();
		cJSON_AddItemToArray(interface_arr_obj, interface_obj);
		dm_easy_mesh_t::macbytes_to_string(m_interfaces[i].mac, mac_str);
		snprintf(interface_str, sizeof(em_long_string_t), "%s (%.*s)", mac_str, static_cast<int>(sizeof(m_interfaces[i].name)), m_interfaces[i].name);
		cJSON_AddStringToObject(interface_obj, preference[i], interface_str);
	}

	m_network.encode(net_obj);

    if ((ssid_arr_objs = cJSON_CreateArray()) == NULL) {
        printf("%s:%d: Could not create NetworkSSIDList array object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }
    if (cJSON_AddItemToObject(net_obj, "NetworkSSIDList", ssid_arr_objs) == false) {
        printf("%s:%d: Could not create net object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }

        unsigned int num_net_ssids = m_num_net_ssids > EM_MAX_NET_SSIDS ? EM_MAX_NET_SSIDS : m_num_net_ssids;
	for (i = 0; i < num_net_ssids; i++) {
		if ((ssid_obj = cJSON_CreateObject()) == NULL) {	
        	printf("%s:%d: Could not create ssid object\n", __func__, __LINE__);
        	cJSON_Delete(parent_obj);
        	return -1;
		}
			
		m_network_ssid[i].encode(ssid_obj);
        if (cJSON_AddItemToArray(ssid_arr_objs, ssid_obj) == false) {
            cJSON_Delete(parent_obj);
            printf("%s:%d: Could not create net object\n", __func__, __LINE__);
            return -1;
        }
	}
	
	formatted_json = cJSON_Print(parent_obj);

    //printf("%s:%d: %s\n", __func__, __LINE__, formatted_json);
    snprintf(subdoc->buff, EM_IO_BUFF_SZ, "%s", formatted_json);
    cJSON_free(formatted_json);
    cJSON_Delete(parent_obj);

    return 0;
}

int dm_easy_mesh_t::encode_config_op_class_array(cJSON *arr_obj, em_op_class_type_t type, unsigned char *mac)
{
	unsigned int i;
	cJSON *op_obj;
	mac_addr_str_t	mac_str;
	
	dm_easy_mesh_t::macbytes_to_string(mac, mac_str);

	for (i = 0; i < m_num_opclass; i++) {
		if ((memcmp(m_op_class[i].m_op_class_info.id.ruid, mac, sizeof(mac_address_t)) != 0) ||
					(m_op_class[i].m_op_class_info.id.type != type)) {
			continue;
		}
		if ((op_obj = cJSON_CreateObject()) == NULL) {
        	printf("%s:%d: Could not create op object\n", __func__, __LINE__);
            return -1;
		}

		m_op_class[i].encode(op_obj);
        if (cJSON_AddItemToArray(arr_obj, op_obj) == false) {
            printf("%s:%d: Could not create net object\n", __func__, __LINE__);
            return -1;
        }
	}

	return 0;
}

int dm_easy_mesh_t::encode_config_test(em_subdoc_info_t *subdoc, const char *key)
{
    cJSON *parent_obj, *net_obj, *dev_arr_objs,  *dev_obj, *radio_arr_objs, *radio_obj;
	cJSON *cap_obj, *op_arr_objs, *bss_obj, *bss_arr_objs;
	char *formatted_json;
	unsigned int i, j;

    if (subdoc == NULL || key == NULL || key[0] == '\0' || subdoc->name[0] == '\0') {
        printf("%s:%d: invalid null or empty argument\n", __func__, __LINE__);
        return -1;
    }

    if ((parent_obj = cJSON_CreateObject()) == NULL) {
        printf("%s:%d: Could not create parent object\n", __func__, __LINE__);
        return -1;
    }
    if ((net_obj = cJSON_CreateObject()) == NULL) {
        printf("%s:%d: Could not create net object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }
    if (cJSON_AddItemToObject(parent_obj, key, net_obj) == false) {
        printf("%s:%d: Could not create net object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }
    
    m_network.encode(net_obj);

	if ((dev_arr_objs = cJSON_CreateArray()) == NULL) {
        printf("%s:%d: Could not create dev array object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }
    if (cJSON_AddItemToObject(net_obj, "DeviceList", dev_arr_objs) == false) {
        printf("%s:%d: Could not create net object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }
    if ((dev_obj = cJSON_CreateObject()) == NULL) {
        printf("%s:%d: Could not create dev object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }
    m_device.encode(dev_obj);
    if (cJSON_AddItemToArray(dev_arr_objs, dev_obj) == false) {
        cJSON_Delete(parent_obj);
        printf("%s:%d: Could not create net object\n", __func__, __LINE__);
        return -1;
    }
    
    if ((radio_arr_objs = cJSON_CreateArray()) == NULL) {
        printf("%s:%d: Could not create dev array object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }
    if (cJSON_AddItemToObject(dev_obj, "RadioList", radio_arr_objs) == false) {
        printf("%s:%d: Could not create Radio object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }

    for (i = 0; i < m_num_radios; i++) {
        if ((radio_obj = cJSON_CreateObject()) == NULL) {
            printf("%s:%d: Could not create dev object\n", __func__, __LINE__);
            cJSON_Delete(parent_obj);
            return -1;
        }
        m_radio[i].encode(radio_obj);
        if (cJSON_AddItemToArray(radio_arr_objs, radio_obj) == false) {
            cJSON_Delete(parent_obj);
            printf("%s:%d: Could not create net object\n", __func__, __LINE__);
            return -1;
        }

        if ((op_arr_objs = cJSON_CreateArray()) == NULL) {
            printf("%s:%d: Could not create op array object\n", __func__, __LINE__);
            cJSON_Delete(parent_obj);
            return -1;
        }
        if (cJSON_AddItemToObject(radio_obj, "CurrentOperatingClasses", op_arr_objs) == false) {
            printf("%s:%d: Could not create op object\n", __func__, __LINE__);
            cJSON_Delete(parent_obj);
            return -1;
        }

        if (encode_config_op_class_array(op_arr_objs, em_op_class_type_current, m_radio[i].m_radio_info.intf.mac) != 0) {
            printf("%s:%d: CurrentOperatingClasses Encoding failed \n", __func__, __LINE__);
            cJSON_Delete(parent_obj);
            return -1;
		}         

        if ((bss_arr_objs = cJSON_CreateArray()) == NULL) {
            printf("%s:%d: Could not create bss array object\n", __func__, __LINE__);
            cJSON_Delete(parent_obj);
            return -1;
        }
		if (cJSON_AddItemToObject(radio_obj, "BSSList", bss_arr_objs) == false) {
            printf("%s:%d: Could not create Radio object\n", __func__, __LINE__);
            cJSON_Delete(parent_obj);
            return -1;
        }
        //printf("%s:%d: VAP object num of bss=%d\n", __func__, __LINE__,m_num_bss);

        for (j = 0; j < m_num_bss; j++) {
			if (memcmp(m_bss[j].m_bss_info.ruid.mac, m_radio[i].m_radio_info.intf.mac, sizeof(mac_address_t)) != 0) {
				continue;
			}

            if ((bss_obj = cJSON_CreateObject()) == NULL) {
                printf("%s:%d: Could not create net object\n", __func__, __LINE__);
                cJSON_Delete(parent_obj);
                return -1;
            }
            m_bss[j].encode(bss_obj);
            if (cJSON_AddItemToArray(bss_arr_objs, bss_obj) == false) {
                if (cJSON_AddItemToArray(bss_arr_objs, bss_obj) == false) {
                    printf("%s:%d: Could not create net object\n", __func__, __LINE__);
                    cJSON_Delete(parent_obj);
                    return -1;
                }

            }
        }

    // Capabilities
    	if ((cap_obj = cJSON_CreateObject()) == NULL) {
        	printf("%s:%d: Could not create capability object\n", __func__, __LINE__);
        	cJSON_Delete(parent_obj);
        	return -1;
    	}

		if (cJSON_AddItemToObject(radio_obj, "Capabilities", cap_obj) == false) {
            printf("%s:%d: Could not add capability object\n", __func__, __LINE__);
            cJSON_Delete(parent_obj);
            return -1;
        }  

		if ((op_arr_objs = cJSON_CreateArray()) == NULL) {
            printf("%s:%d: Could not create op array object\n", __func__, __LINE__);
            cJSON_Delete(parent_obj);
            return -1;
        }

        if (cJSON_AddItemToObject(cap_obj, "OperatingClasses", op_arr_objs) == false) {
            printf("%s:%d: Could not create op object\n", __func__, __LINE__);
            cJSON_Delete(parent_obj);
            return -1;
        }

        if (encode_config_op_class_array(op_arr_objs, em_op_class_type_capability, m_radio[i].m_radio_info.intf.mac) != 0) {
            printf("%s:%d: CurrentOperatingClasses Encoding failed \n", __func__, __LINE__);
            cJSON_Delete(parent_obj);
            return -1;
        }
    }

	// CACStatus
   	if ((cap_obj = cJSON_CreateObject()) == NULL) {
       	printf("%s:%d: Could not create capability object\n", __func__, __LINE__);
       	cJSON_Delete(parent_obj);
       	return -1;
   	}

	if (cJSON_AddItemToObject(dev_obj, "CACStatus", cap_obj) == false) {
		printf("%s:%d: Could not add cac status object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }  

	if ((op_arr_objs = cJSON_CreateArray()) == NULL) {
        printf("%s:%d: Could not create op array object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }

    if (cJSON_AddItemToObject(cap_obj, "AvailableChannelList", op_arr_objs) == false) {
       	printf("%s:%d: Could not create op object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
       	return -1;
	}

  	if (encode_config_op_class_array(op_arr_objs, em_op_class_type_cac_available, m_device.m_device_info.intf.mac) != 0) {
        printf("%s:%d: AvailableChannelList Encoding failed \n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }

	if ((op_arr_objs = cJSON_CreateArray()) == NULL) {
        printf("%s:%d: Could not create op array object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }

    if (cJSON_AddItemToObject(cap_obj, "NonOccupancyChannelList", op_arr_objs) == false) {
       	printf("%s:%d: Could not create op object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
       	return -1;
	}

  	if (encode_config_op_class_array(op_arr_objs, em_op_class_type_cac_non_occ, m_device.m_device_info.intf.mac) != 0) {
        printf("%s:%d: NonOccupancyChannelList Encoding failed \n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }

	if ((op_arr_objs = cJSON_CreateArray()) == NULL) {
        printf("%s:%d: Could not create op array object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }

    if (cJSON_AddItemToObject(cap_obj, "ActiveChannelList", op_arr_objs) == false) {
       	printf("%s:%d: Could not create op object\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
       	return -1;
	}

  	if (encode_config_op_class_array(op_arr_objs, em_op_class_type_cac_active, m_device.m_device_info.intf.mac) != 0) {
        printf("%s:%d: ActiveChannelList Encoding failed \n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return -1;
    }

	formatted_json = cJSON_Print(parent_obj);
    snprintf(subdoc->buff, EM_IO_BUFF_SZ, "%s", formatted_json);
    cJSON_free(formatted_json);

    cJSON_Delete(parent_obj);
    return 0;
}


int dm_easy_mesh_t::decode_num_devices(em_subdoc_info_t *subdoc)
{
    cJSON *parent_obj, *net_obj, *dev_arr_objs;
    int size;

    if ((parent_obj = cJSON_Parse(subdoc->buff)) == NULL) {
        printf("%s:%d: Failed to initialize device data model\n", __func__, __LINE__);
        return -1;
    }

    if (((net_obj = cJSON_GetObjectItem(parent_obj, "wfa-dataelements:Network")) == NULL) && 
			((net_obj = cJSON_GetObjectItem(parent_obj, "wfa-dataelements:Init")) == NULL) &&
			((net_obj = cJSON_GetObjectItem(parent_obj, "wfa-dataelements:StaList")) == NULL)) {	    
        cJSON_Delete(parent_obj);
        printf("%s:%d: wfa-dataelements:Network not present\n", __func__, __LINE__);
        return -1;
    }

    m_network.decode(net_obj, NULL);
    if ((dev_arr_objs = cJSON_GetObjectItem(net_obj, "DeviceList")) == NULL) {
        cJSON_Delete(parent_obj);
        printf("%s:%d: DeviceList not present\n", __func__, __LINE__);
        return -1;
    }
   
    size = cJSON_GetArraySize(dev_arr_objs);
    cJSON_Delete(parent_obj);

    return size;

}


int dm_easy_mesh_t::decode_config(em_subdoc_info_t *subdoc, const char *str, unsigned int index, unsigned int *num)
{
	em_long_string_t key;

	if (subdoc == NULL || str == NULL || str[0] == '\0') {
        printf("%s:%d: invalid null or empty argument\n", __func__, __LINE__);
        return -1;
    }

	if (strncmp(str, "Reset", strlen("Reset")) == 0) {
    	snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
		return decode_config_reset(subdoc, key);
	} else if (strncmp(str, "SetSSID", strlen("SetSSID")) == 0) {
        snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
        return decode_config_set_ssid(subdoc, key);
    } else if (strncmp(str, "SetAnticipatedChannelPreference", strlen("SetAnticipatedChannelPreference")) == 0) {
        snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
        return decode_config_set_channel(subdoc, key, index, num);
    } else if (strncmp(str, "ChannelSelectionRequest", strlen("ChannelSelectionRequest")) == 0) {
        snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
        return decode_config_set_channel(subdoc, key, index, num);
    } else if (strncmp(str, "ChannelScanRequest", strlen("ChannelScanRequest")) == 0) {
        snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
        return decode_config_set_channel(subdoc, key, index, num);
    } else if (strncmp(str, "SetPolicy", strlen("SetPolicy")) == 0) {
        snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
        return decode_config_set_policy(subdoc, key, index, num);
    } else if (strncmp(str, "RadioEnable", strlen("RadioEnable")) == 0) {
        snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
        return decode_config_set_radio(subdoc, key, index, num);
    } else if (strncmp(str, "Test", strlen("Test")) == 0) {
        snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
        return decode_config_test(subdoc, key); 
	} else if (strncmp(str, "dm_cache", strlen("dm_cache")) == 0) {
         snprintf(key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);
         return decode_config_test(subdoc, key);
    }

	return -1;
}

int dm_easy_mesh_t::decode_config_reset(em_subdoc_info_t *subdoc, const char *key)
{
    cJSON *parent_obj, *net_obj, *ssid_obj, *ssid_arr_obj, *interfaces_obj, *preference_list_obj, *preference_obj, *obj;
    unsigned int i;
	unsigned int num_interfaces = EM_MAX_INTERFACES;

	get_interfaces_list(m_interfaces, &num_interfaces);
	m_num_interfaces = num_interfaces;

    //printf("%s\n", subdoc->buff);
    if ((parent_obj = cJSON_Parse(subdoc->buff)) == NULL) {
        printf("%s:%d: Failed to initialize device data model\n", __func__, __LINE__);
        return -1;
    }

    if ((net_obj = cJSON_GetObjectItem(parent_obj, key)) == NULL) {
        cJSON_Delete(parent_obj);
        return -1;
    }

	if ((interfaces_obj = cJSON_GetObjectItem(net_obj, "Interfaces")) == NULL) {
        cJSON_Delete(parent_obj);
        return -1;
	}

	if ((preference_list_obj = cJSON_GetObjectItem(interfaces_obj, "Preference")) != NULL) {
		for (i = 0; i < static_cast<unsigned int> (cJSON_GetArraySize(preference_list_obj)); i++) {
			preference_obj = cJSON_GetArrayItem(preference_list_obj, static_cast<int> (i));

			if ((m_num_preferences < EM_MAX_PLATFORMS) &&
					((obj = cJSON_GetObjectItem(preference_obj, "rpi")) != NULL)) {
				strncpy(m_preference[m_num_preferences].platform, "rpi", strlen("rpi") + 1);
				if (strncmp(cJSON_GetStringValue(obj), "eth", strlen("eth")) == 0) {
					m_preference[m_num_preferences].media = em_media_type_ieee8023ab;
				} else if (strncmp(cJSON_GetStringValue(obj), "wlan", strlen("wlan")) == 0) {
					m_preference[m_num_preferences].media = em_media_type_ieee80211b_24;
				}
				m_num_preferences++;
			} 

			if ((m_num_preferences < EM_MAX_PLATFORMS) &&
					((obj = cJSON_GetObjectItem(preference_obj, "sim")) != NULL)) {
				strncpy(m_preference[m_num_preferences].platform, "sim", strlen("sim") + 1);
				if (strncmp(cJSON_GetStringValue(obj), "ens", strlen("ens")) == 0) {
					m_preference[m_num_preferences].media = em_media_type_ieee8023ab;
				}
				m_num_preferences++;
			}

			if ((m_num_preferences < EM_MAX_PLATFORMS) &&
					((obj = cJSON_GetObjectItem(preference_obj, "bpi")) != NULL)) {
                                strncpy(m_preference[m_num_preferences].platform, "bpi", strlen("bpi") + 1);
                                if (strncmp(cJSON_GetStringValue(obj), "erouter", strlen("erouter")) == 0) {
                                        m_preference[m_num_preferences].media = em_media_type_ieee8023ab;
                                }
                                m_num_preferences++;
                        }
		}
	}

	m_network.decode(net_obj, NULL);

	if ((ssid_arr_obj = cJSON_GetObjectItem(net_obj, "NetworkSSIDList")) == NULL) {
        cJSON_Delete(parent_obj);
        printf("%s:%d: NetworkSSID List not present\n", __func__, __LINE__);
        return -1;
    }

	m_num_net_ssids = static_cast<unsigned int> (cJSON_GetArraySize(ssid_arr_obj));
    if (m_num_net_ssids == 0) {
        cJSON_Delete(parent_obj);
        printf("%s:%d: NetworkSSIDList has no memebers not present\n", __func__, __LINE__);
        return -1;
    }

	for (i = 0; i < m_num_net_ssids; i++) {
        if((ssid_obj = cJSON_GetArrayItem(ssid_arr_obj, static_cast<int> (i))) == NULL) {
            cJSON_Delete(parent_obj);
            printf("%s:%d: NetworkSSIDList has no members present\n", __func__, __LINE__);
            return -1;
        }
			
        m_network_ssid[i].decode(ssid_obj, m_network.m_net_info.id);
	}
	m_num_radios = 0;
    cJSON_Delete(parent_obj);
    //printf("%s:%d: End\n", __func__, __LINE__);
    return 0;
}

int dm_easy_mesh_t::decode_config_set_radio(em_subdoc_info_t *subdoc, const char *key, unsigned int index, unsigned int *num)
{
    cJSON *parent_obj, *net_obj, *net_obj_id, *dev_arr_obj, *dev_obj, *dev_obj_id;
	cJSON *radio_obj, *radio_arr_obj;
    unsigned int num_devices = 0, i;
    char *dev_mac_str, *net_id;
    em_long_string_t parent;

    parent_obj = cJSON_Parse(subdoc->buff);
    if (parent_obj == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        return EM_PARSE_ERR_GEN;
    }

    if ((net_obj = cJSON_GetObjectItem(parent_obj, key)) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

    if ((net_obj = cJSON_GetObjectItem(net_obj, "Network")) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

    if ((net_obj_id = cJSON_GetObjectItem(net_obj, "ID")) == NULL) {
        printf("%s:%d: Network ID not present\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_NET_ID;
    }

    if ((net_id = cJSON_GetStringValue(net_obj_id)) == NULL) {
        printf("%s:%d: Network ID not present\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_NET_ID;
    }

    snprintf(m_network.m_net_info.id, sizeof(em_long_string_t), "%s", net_id);

    if ((dev_arr_obj = cJSON_GetObjectItem(net_obj, "DeviceList")) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

    num_devices = static_cast<unsigned int> (cJSON_GetArraySize(dev_arr_obj));
    *num = num_devices;

    // check if the index passed is within range
    if (index >= num_devices) {
        printf("%s:%d: Invalid input index: %d\n", __func__, __LINE__, index);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

    if ((dev_obj = cJSON_GetArrayItem(dev_arr_obj, static_cast<int> (index))) == NULL) {
        printf("%s:%d: Invalid input index: %d\n", __func__, __LINE__, index);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

    if ((dev_obj_id = cJSON_GetObjectItem(dev_obj, "ID")) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

    if ((dev_mac_str = cJSON_GetStringValue(dev_obj_id)) == NULL) {
        printf("%s:%d: Dev Obj ID not present\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_NET_ID;
    }

    dm_easy_mesh_t::string_to_macbytes(dev_mac_str, m_device.m_device_info.intf.mac);

	if ((radio_arr_obj = cJSON_GetObjectItem(dev_obj, "RadioList")) == NULL) {
       	printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
       	cJSON_Delete(parent_obj);
       	return EM_PARSE_ERR_GEN;
   	}

	for (i = 0; i < static_cast<unsigned int> (cJSON_GetArraySize(radio_arr_obj)); i++) {
		if ((radio_obj = cJSON_GetArrayItem(radio_arr_obj, static_cast<int> (i))) == NULL) {
       		printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
       		cJSON_Delete(parent_obj);
       		return EM_PARSE_ERR_GEN;
		}

        snprintf(parent, sizeof(em_long_string_t), "%s@%s", dev_mac_str, net_id);	
        if (m_num_radios >= EM_MAX_BANDS) {
            em_printfout("Error: maximum radios limit reached (%d)", EM_MAX_BANDS);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
        m_radio[m_num_radios].decode(radio_obj, parent);
        set_num_radios(m_num_radios + 1);

	}
    cJSON_Delete(parent_obj);
    return 0;
}

int dm_easy_mesh_t::decode_config_set_policy(em_subdoc_info_t *subdoc, const char *key, unsigned int index, unsigned int *num)
{
	cJSON *parent_obj, *net_obj, *net_obj_id, *dev_arr_obj, *dev_obj, *dev_obj_id, *policy_obj; 
	cJSON *ap_metrics_obj, *scan_obj, *radio_metrics_arr_obj, *radio_steer_arr_obj, *local_steer_obj, *btm_steer_obj;
	cJSON *backhaul_obj, *radio_id_obj, *radio_metrics_obj, *radio_steer_obj;
	cJSON *traffic_sep_obj, *unsuccess_assoc_obj, *qos_mgt_obj, *def_8021q_obj;
	unsigned int num_devices = 0;
	int i;
	char *dev_mac_str, *net_id;
	em_long_string_t parent;
    cJSON *alarm_obj, *client_obj;

    parent_obj = cJSON_Parse(subdoc->buff);
    if (parent_obj == NULL) {
        em_printfout("Failed to parse: %s",subdoc->buff);
        return EM_PARSE_ERR_GEN;
    }

    /* Look for 'Network' either under provided wrapper key or at top-level */
    cJSON *wrapper_obj = NULL;
    if (key != NULL && (wrapper_obj = cJSON_GetObjectItem(parent_obj, key)) != NULL) {
        char *tmp = cJSON_PrintUnformatted(wrapper_obj);
        //em_printfout("Found wrapper key '%s'. Wrapper: %s",key, tmp ? tmp : "<null>");
        if (tmp) free(tmp);
        net_obj = cJSON_GetObjectItem(wrapper_obj, "Network");
        if (net_obj == NULL) {
            char *tmp2 = cJSON_PrintUnformatted(wrapper_obj);
            em_printfout("Wrapper '%s' present but no 'Network' child. Wrapper JSON: %s",key, tmp2 ? tmp2 : "<null>");
            if (tmp2) free(tmp2);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
    } else if ((net_obj = cJSON_GetObjectItem(parent_obj, "Network")) != NULL) {
        char *tmp = cJSON_PrintUnformatted(net_obj);
        //em_printfout("Found top-level 'Network'. Network: %s",tmp ? tmp : "<null>");
        if (tmp) free(tmp);
    } else {
        char *tmp = cJSON_PrintUnformatted(parent_obj);
        em_printfout("Neither wrapper key '%s' nor top-level 'Network' found. Payload: %s",key ? key : "<null>", tmp ? tmp : "<null>");
        if (tmp) free(tmp);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

    if ((net_obj_id = cJSON_GetObjectItem(net_obj, "ID")) == NULL) {
        em_printfout("Network ID not present", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_NET_ID;
    }

    if ((net_id = cJSON_GetStringValue(net_obj_id)) == NULL) {
        em_printfout("Network ID not present", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_NET_ID;
    }

    snprintf(m_network.m_net_info.id, sizeof(em_long_string_t), "%s", net_id);

    /* Accept either an array 'DeviceList' or a single object 'Device' for backward compatibility */
    if ((dev_arr_obj = cJSON_GetObjectItem(net_obj, "DeviceList")) != NULL) {

        num_devices = static_cast<unsigned int> (cJSON_GetArraySize(dev_arr_obj));
        *num = num_devices;

        // check if the index passed is within range
        if (index >= num_devices) {
            em_printfout("Invalid input index: %d",index);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }

        if ((dev_obj = cJSON_GetArrayItem(dev_arr_obj, static_cast<int> (index))) == NULL) {
            em_printfout("Invalid input index: %d",index);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
    } else if ((dev_obj = cJSON_GetObjectItem(net_obj, "Device")) != NULL) {
        /* single Device object provided; only valid for index == 0 */
        num_devices = 1;
        *num = num_devices;
        if (index != 0) {
            em_printfout("Invalid input index for single 'Device' object: %d",index);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
        /* dev_obj is already set */
    } else {
        char *tmp = cJSON_PrintUnformatted(net_obj);
        em_printfout("Failed to parse: no 'DeviceList' or 'Device' found. Network JSON: %s",tmp ? tmp : "<null>");
        if (tmp) free(tmp);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

    if ((dev_obj_id = cJSON_GetObjectItem(dev_obj, "ID")) == NULL) {
        em_printfout("Failed to parse: %s",subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

    if ((dev_mac_str = cJSON_GetStringValue(dev_obj_id)) == NULL) {
        em_printfout("Dev Obj ID not present", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_NET_ID;
    }

    dm_easy_mesh_t::string_to_macbytes(dev_mac_str, m_device.m_device_info.intf.mac);

    if ((policy_obj = cJSON_GetObjectItem(dev_obj, "Policy")) == NULL) {
        em_printfout("Failed to parse: %s", subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

    if ((alarm_obj = cJSON_GetObjectItem(policy_obj, "Algorithm Run Policy")) != NULL) {
        snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
                    em_policy_id_type_alarm_threshold);
        dm_policy_t pol;
        pol.decode(alarm_obj, parent, em_policy_id_type_alarm_threshold);
        set_policy(pol);
    }

    if ((client_obj = cJSON_GetObjectItem(policy_obj, "Client Filters")) != NULL) {
        snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
            em_policy_id_type_client_filters);
        dm_policy_t pol;
        pol.decode(client_obj, parent, em_policy_id_type_client_filters);
        set_policy(pol);
    }

    if ((ap_metrics_obj = cJSON_GetObjectItem(policy_obj, "AP Metrics Reporting Policy")) != NULL) {
        snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
                    em_policy_id_type_ap_metrics_rep);
        dm_policy_t pol;
        pol.decode(ap_metrics_obj, parent, em_policy_id_type_ap_metrics_rep);
        set_policy(pol);
    }

    // "Steering Policies" wrapper (groups local/BTM disallowed + radio steering params)
    cJSON *steer_policies_obj = cJSON_GetObjectItem(policy_obj, "Steering Policies");
    cJSON *steer_local_parent = steer_policies_obj ? steer_policies_obj : policy_obj;
    cJSON *steer_btm_parent   = steer_policies_obj ? steer_policies_obj : policy_obj;
    cJSON *steer_param_parent = steer_policies_obj ? steer_policies_obj : policy_obj;

    if ((local_steer_obj = cJSON_GetObjectItem(steer_local_parent, "Local Steering Disallowed Policy")) != NULL) {
        snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
                    em_policy_id_type_steering_local);
        dm_policy_t pol;
        pol.decode(local_steer_obj, parent, em_policy_id_type_steering_local);
        set_policy(pol); // This will update the entries in the policy hash map
    }

    if ((btm_steer_obj = cJSON_GetObjectItem(steer_btm_parent, "BTM Steering Disallowed Policy")) != NULL) {
        snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
                    em_policy_id_type_steering_btm);
        dm_policy_t pol;
        pol.decode(btm_steer_obj, parent, em_policy_id_type_steering_btm);
        set_policy(pol);
    }

    if ((backhaul_obj = cJSON_GetObjectItem(policy_obj, "Backhaul BSS Configuration Policy")) != NULL) {
        dm_policy_t agg_pol;
        bool has_entry = false;
        for (i = 0; i < cJSON_GetArraySize(backhaul_obj); i++) {
            cJSON *backhaul_item_obj = cJSON_GetArrayItem(backhaul_obj, i);
            snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
                        em_policy_id_type_backhaul_bss_config);
            dm_policy_t pol;
            pol.decode(backhaul_item_obj, parent, em_policy_id_type_backhaul_bss_config);
            // decode() resets the whole struct each call, so merge this item's single
            // entry into the aggregate instead of overwriting it via repeated set_policy()
            if (!has_entry) {
                agg_pol = pol;
                has_entry = true;
            } else {
                for (unsigned int b = 0; b < pol.m_policy.num_backhaul_bss_config; b++) {
                    if (agg_pol.m_policy.num_backhaul_bss_config < EM_MAX_BSSS) {
                        unsigned int slot = agg_pol.m_policy.num_backhaul_bss_config;
                        agg_pol.m_policy.backhaul_bss_config[slot] = pol.m_policy.backhaul_bss_config[b];
                        agg_pol.m_policy.num_backhaul_bss_config++;
                    } else {
                        em_printfout("decode_config_set_policy: backhaul BSS config overflow, dropping entry beyond %u", static_cast<unsigned int>(EM_MAX_BSSS));
                    }
                }
            }
        }
        if (has_entry) {
            set_policy(agg_pol);
        }
    }

    if ((scan_obj = cJSON_GetObjectItem(policy_obj, "Channel Scan Reporting Policy")) != NULL) {
        snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
                    em_policy_id_type_channel_scan);
        dm_policy_t pol;
        pol.decode(scan_obj, parent, em_policy_id_type_channel_scan);
        set_policy(pol);
    }

    if ((unsuccess_assoc_obj = cJSON_GetObjectItem(policy_obj, "Unsuccessful Association Policy")) != NULL) {
        snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
                    em_policy_id_type_unsuccess_assoc);
        dm_policy_t pol;
        pol.decode(unsuccess_assoc_obj, parent, em_policy_id_type_unsuccess_assoc);
        set_policy(pol);
    }

    if ((qos_mgt_obj = cJSON_GetObjectItem(policy_obj, "QoS Management Policy")) != NULL) {
        snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
                    em_policy_id_type_qos_mgt);
        dm_policy_t pol;
        pol.decode(qos_mgt_obj, parent, em_policy_id_type_qos_mgt);
        set_policy(pol);
    }

    if ((def_8021q_obj = cJSON_GetObjectItem(policy_obj, "Default 802.1Q Settings Policy")) != NULL) {
        snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
                    em_policy_id_type_default_8021q_settings);
        dm_policy_t pol;
        pol.decode(def_8021q_obj, parent, em_policy_id_type_default_8021q_settings);
        set_policy(pol);
    }

    if ((traffic_sep_obj = cJSON_GetObjectItem(policy_obj, "Traffic Separation Policy")) != NULL) {
        snprintf(parent, sizeof(em_long_string_t), "%s@%s@00:00:00:00:00:00@%d", net_id, dev_mac_str,
                    em_policy_id_type_traffic_separation);
        dm_policy_t pol;
        pol.decode(traffic_sep_obj, parent, em_policy_id_type_traffic_separation);
        set_policy(pol);
    }

    if ((radio_metrics_arr_obj = cJSON_GetObjectItem(policy_obj, "Radio Specific Metrics Policy")) != NULL) {
        for (i = 0; i < cJSON_GetArraySize(radio_metrics_arr_obj); i++) {
            radio_metrics_obj = cJSON_GetArrayItem(radio_metrics_arr_obj, i);
            radio_id_obj = cJSON_GetObjectItem(radio_metrics_obj, "ID");
            const char *radio_id_str = cJSON_GetStringValue(radio_id_obj);
            if (radio_id_str == NULL || strcmp(radio_id_str, "00:00:00:00:00:00") == 0) {
                continue; // skip null entries
            }
            snprintf(parent, sizeof(em_long_string_t), "%s@%s@%s@%d", net_id, dev_mac_str, radio_id_str,
                        em_policy_id_type_radio_metrics_rep);
            dm_policy_t pol;
            pol.decode(radio_metrics_obj, parent, em_policy_id_type_radio_metrics_rep);
            set_policy(pol);
        }
    }

    if ((radio_steer_arr_obj = cJSON_GetObjectItem(steer_param_parent, "Radio Steering Parameters")) != NULL) {
        for (i = 0; i < cJSON_GetArraySize(radio_steer_arr_obj); i++) {
            radio_steer_obj = cJSON_GetArrayItem(radio_steer_arr_obj, i);
            radio_id_obj = cJSON_GetObjectItem(radio_steer_obj, "ID");
            const char *id_str = cJSON_GetStringValue(radio_id_obj);
            if (id_str == NULL || strcmp(id_str, "00:00:00:00:00:00") == 0) {
                continue; // skip null entries
            }
            snprintf(parent, sizeof(em_long_string_t), "%s@%s@%s@%d", net_id, dev_mac_str, id_str,
                        em_policy_id_type_steering_param);
            dm_policy_t pol;
            pol.decode(radio_steer_obj, parent, em_policy_id_type_steering_param);
            set_policy(pol);
        }
    }

    cJSON_Delete(parent_obj);

    return 0;
}

int dm_easy_mesh_t::decode_config_set_channel(em_subdoc_info_t *subdoc, const char *key, unsigned int index, unsigned int *num)
{
#define KEY_CHANNEL_ANTICIPATED "wfa-dataelements:SetAnticipatedChannelPreference"
#define KEY_CHANNEL_SCANREQUEST "wfa-dataelements:ChannelScanRequest"
#define KEY_CHANNEL_SELECTION "wfa-dataelements:ChannelSelectionRequest"
    cJSON *parent_obj = NULL;
    cJSON *wrapper_obj, *net_obj, *net_id_obj;
    cJSON *dev_arr_obj, *dev_obj, *dev_id_obj;
    cJSON *radio_arr_obj, *radio_obj, *radio_id_obj;
    cJSON *target_arr_obj, *target_obj;
    cJSON *channel_arr_obj, *channel_pref_arry_obj;
    int i, j, arr_size;
    char *net_id, *dev_id, *radio_id;
    em_long_string_t target_key;
    em_op_class_type_t type = em_op_class_type_none;

    if (key == NULL) {
        em_printfout("Wrapper key is missing");
        return EM_PARSE_ERR_GEN;
    }
    /* This function aims to collect op_classes and channel list for those op_classes for
     * different type of requests. That data will be used later to fill TLV values for those
     * requests. In addition to "Channel Scan" and "Anticipated Channel Preference", "Set
     * Channel" is also handled here. But there is no em_op_class_type to represent "Set
     * Channel", and this causes an error while parsing "ChanPrefList" later. Furthermore,
     * "Anticipated Channel Preference" request is not handled later in the code, only "Set
     * Channel" and "Channel Scan" are handled. */
    if (strncmp(key, KEY_CHANNEL_ANTICIPATED, strlen(KEY_CHANNEL_ANTICIPATED)) == 0) {
        snprintf(target_key, sizeof(em_long_string_t), "AnticipatedChannelPreference");
        type = em_op_class_type_anticipated;
    } else if (strncmp(key, KEY_CHANNEL_SCANREQUEST, strlen(KEY_CHANNEL_SCANREQUEST)) == 0) {
        snprintf(target_key, sizeof(em_long_string_t), "ChannelScanParameters");
        type = em_op_class_type_scan_param;
    } else if (strncmp(key, KEY_CHANNEL_SELECTION, strlen(KEY_CHANNEL_SELECTION)) == 0) {
        snprintf(target_key, sizeof(em_long_string_t), "ChannelSelectionRequest");
        type = em_op_class_type_selection;
    } else {
        em_printfout("Invalid wrapper key: '%s'", key);
        return EM_PARSE_ERR_GEN;
    }

    parent_obj = cJSON_Parse(subdoc->buff);
    if (parent_obj == NULL) {
        em_printfout("Failed to parse: %s", subdoc->buff);
        return EM_PARSE_ERR_GEN;
    }

    /* Get 'Network' under provided wrapper and extract Network ID */
    if ((wrapper_obj = cJSON_GetObjectItem(parent_obj, key)) == NULL) {
        em_printfout("Key '%s' not found in buffer: %s", key, subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }
    if ((net_obj = cJSON_GetObjectItem(wrapper_obj, "Network")) == NULL) {
        em_printfout("'Network' not found in wrapper: %s", subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }
    if ((net_id_obj = cJSON_GetObjectItem(net_obj, "ID")) == NULL) {
        em_printfout("'ID' not found in Network: %s", subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_NET_ID;
    }
    if ((net_id = cJSON_GetStringValue(net_id_obj)) == NULL) {
        em_printfout("Network ID is invalid: %s", subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_NET_ID;
    }
    snprintf(m_network.m_net_info.id, sizeof(em_long_string_t), "%s", net_id);

    /* Get 'DeviceList' under 'Network' and extract Device ID (MAC) */
    if ((dev_arr_obj = cJSON_GetObjectItem(net_obj, "DeviceList")) == NULL) {
        em_printfout("'DeviceList' not found in Network: %s", subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }
    *num = static_cast<unsigned int> (cJSON_GetArraySize(dev_arr_obj));
    if (index >= *num) {
        em_printfout("Invalid input index: %d, number of devices: %d", index, *num);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }
    if ((dev_obj = cJSON_GetArrayItem(dev_arr_obj, static_cast<int> (index))) == NULL) {
        em_printfout("Invalid input index: %d", index);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }
    if ((dev_id_obj = cJSON_GetObjectItem(dev_obj, "ID")) == NULL) {
        em_printfout("'ID' not found in Device: %s", subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }
    if ((dev_id = cJSON_GetStringValue(dev_id_obj)) == NULL) {
        em_printfout("Device ID is invalid: %s", subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }
    dm_easy_mesh_t::string_to_macbytes(dev_id, m_device.m_device_info.intf.mac);

    /* "Channel Scan" is for radio, so is "Set Channel". "Set Anticipated Channel Preference"
     * is for device. There is also a clash here. */
    if (type == em_op_class_type_scan_param || type == em_op_class_type_selection) {
        /* Get 'RadioList' under 'Device' and extract Radio ID (MAC) */
        if ((radio_arr_obj = cJSON_GetObjectItem(dev_obj, "RadioList")) == NULL) {
            em_printfout("'RadioList' not found in Device: %s", subdoc->buff);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
        if ((radio_obj = cJSON_GetArrayItem(radio_arr_obj, 0)) == NULL) {
            em_printfout("Invalid input index: %d", index);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
        if ((radio_id_obj = cJSON_GetObjectItem(radio_obj, "ID")) == NULL) {
            em_printfout("'ID' not found in Radio: %s", subdoc->buff);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
        if ((radio_id = cJSON_GetStringValue(radio_id_obj)) == NULL) {
            em_printfout("Radio ID is invalid: %s", subdoc->buff);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
        m_num_radios = 1;
        dm_easy_mesh_t::string_to_macbytes(radio_id, m_radio[0].m_radio_info.intf.mac);

        if ((target_arr_obj = cJSON_GetObjectItem(radio_obj, target_key)) == NULL) {
            em_printfout("'%s' not found in Radio", target_key);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
    } else {
        // Anticipated preference is carried at Network scope; Set/Scan at device scope
        cJSON *src_obj = (type == em_op_class_type_anticipated) ? net_obj : dev_obj;
        if ((target_arr_obj = cJSON_GetObjectItem(src_obj, target_key)) == NULL) {
            em_printfout("'%s' not found in %s", target_key,
                         (type == em_op_class_type_anticipated) ? "Network" : "Device");
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
    }

    m_num_opclass = 0;
    arr_size = cJSON_GetArraySize(target_arr_obj); // may be 0 for scan
    for (i = 0; i < arr_size && m_num_opclass < EM_MAX_OPCLASS; i++) {
        if ((target_obj = cJSON_GetArrayItem(target_arr_obj, i)) == NULL) {
            em_printfout("Invalid input index: %d", i);
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }

        memset(&m_op_class[m_num_opclass].m_op_class_info, 0, sizeof(em_op_class_info_t));

        // Presently only Anticipated opclass is being used as valid.
        // Support of type selection will be used in upcoming updates
        m_op_class[m_num_opclass].m_op_class_info.id.type =
            (type == em_op_class_type_selection) ? em_op_class_type_anticipated : type;

        cJSON *class_num_obj = cJSON_GetObjectItem(target_obj, "Class");
        if (!cJSON_IsNumber(class_num_obj)) {
            em_printfout("Class not present");
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }
        m_op_class[m_num_opclass].m_op_class_info.op_class =
            static_cast<unsigned int>(cJSON_GetNumberValue(class_num_obj));
        m_op_class[m_num_opclass].m_op_class_info.id.op_class =
            m_op_class[m_num_opclass].m_op_class_info.op_class;

        if ((channel_arr_obj = cJSON_GetObjectItem(target_obj, "ChannelList")) == NULL) {
            em_printfout("ChannelList not present");
            cJSON_Delete(parent_obj);
            return EM_PARSE_ERR_GEN;
        }

        m_op_class[m_num_opclass].m_op_class_info.num_channels = 0;
        if (type != em_op_class_type_scan_param) {

            // For TR181 request belongs to only one radio, so copying same for all opclass entries as ID
            if (type == em_op_class_type_selection) {
                memcpy(m_op_class[m_num_opclass].m_op_class_info.id.ruid, m_radio[0].m_radio_info.intf.mac, sizeof(mac_address_t));
            }

            if ((channel_pref_arry_obj = cJSON_GetObjectItem(target_obj, "ChannelPrefList")) == NULL) {
                em_printfout("ChannelPrefList not present");
                cJSON_Delete(parent_obj);
                return EM_PARSE_ERR_GEN;
            }
            if (cJSON_GetArraySize(channel_pref_arry_obj) != cJSON_GetArraySize(channel_arr_obj)) {
                em_printfout("ChannelPrefList size is not equal to ChannelList");
                cJSON_Delete(parent_obj);
                return EM_PARSE_ERR_GEN;
            }
            for (j = 0; j < cJSON_GetArraySize(channel_arr_obj) &&
                        m_op_class[m_num_opclass].m_op_class_info.num_channels < EM_MAX_CHANNELS_IN_LIST; j++) {
                m_op_class[m_num_opclass].m_op_class_info.channels[m_op_class[m_num_opclass].m_op_class_info.num_channels] = static_cast<unsigned int> (cJSON_GetNumberValue(cJSON_GetArrayItem(channel_arr_obj, j)));
                m_op_class[m_num_opclass].m_op_class_info.channel_pref[m_op_class[m_num_opclass].m_op_class_info.num_channels] = static_cast<unsigned int> (cJSON_GetNumberValue(cJSON_GetArrayItem(channel_pref_arry_obj, j)));
                m_op_class[m_num_opclass].m_op_class_info.num_channels++;
            }
        } else {
            for (j = 0; j < cJSON_GetArraySize(channel_arr_obj) &&
                        m_op_class[m_num_opclass].m_op_class_info.num_channels < EM_MAX_CHANNELS_IN_LIST; j++) {
                m_op_class[m_num_opclass].m_op_class_info.channels[m_op_class[m_num_opclass].m_op_class_info.num_channels] = static_cast<unsigned int> (cJSON_GetNumberValue(cJSON_GetArrayItem(channel_arr_obj, j)));
                m_op_class[m_num_opclass].m_op_class_info.num_channels++;
            }
        }

        m_num_opclass++;
    }

    if ((type == em_op_class_type_anticipated || type == em_op_class_type_selection) && m_num_opclass == 0) {
        em_printfout("OpClass list is empty");
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_NO_CHANGE;
    }

    cJSON_Delete(parent_obj);

    return 0;
}

int dm_easy_mesh_t::decode_config_set_ssid(em_subdoc_info_t *subdoc, const char *key)
{
	cJSON *parent_obj, *net_obj, *net_obj_id, *netssid_list_obj;
	unsigned int i, arr_size;
	char *parent;
	int ret = 0;
	int haul_bit_mask = 0;

    parent_obj = cJSON_Parse(subdoc->buff);
    if (parent_obj == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        return EM_PARSE_ERR_GEN;
    }

    if ((net_obj = cJSON_GetObjectItem(parent_obj, key)) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_GEN;
    }

	if ((net_obj_id = cJSON_GetObjectItem(net_obj, "ID")) == NULL) {
        printf("%s:%d: Network ID not present\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
		return EM_PARSE_ERR_NET_ID;
	}

	if ((parent = cJSON_GetStringValue(net_obj_id)) == NULL) {
        printf("%s:%d: Network ID not present\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
		return EM_PARSE_ERR_NET_ID;
	}

    netssid_list_obj = cJSON_GetObjectItem(net_obj, "NetworkSSIDList");
    if (netssid_list_obj == NULL) {
        printf("%s:%d: NetworkSSIDList not present\n", __func__, __LINE__);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_CONFIG;
    }

	arr_size = static_cast<unsigned int> (cJSON_GetArraySize(netssid_list_obj));
	if (arr_size != EM_MAX_NET_SSIDS) {
		printf("%s:%d: Invalid configuration: %s\n", __func__, __LINE__, key);
        cJSON_Delete(parent_obj);
        return EM_PARSE_ERR_CONFIG;
	}

	for (i = 0; i < arr_size; i++) {
		m_network_ssid[i].decode(cJSON_GetArrayItem(netssid_list_obj, static_cast<int> (i)), parent);
	}

	m_num_net_ssids = arr_size;

    cJSON_Delete(parent_obj);
	
	// now validate
	for (i = 0; i < arr_size; i++) {
		if (m_network_ssid[i].m_network_ssid_info.num_hauls != 1) {
			printf("%s:%d: Invalid haul configuration\n", __func__, __LINE__);
			return EM_PARSE_ERR_CONFIG;
		}

		haul_bit_mask |= (1 << m_network_ssid[i].m_network_ssid_info.haul_type[0]);

	}

	if (haul_bit_mask != (pow(2, static_cast<double> (em_haul_type_max)) - 1)) {
		printf("%s:%d: Invalid haul configuration, bit mask: %x\n", __func__, __LINE__, haul_bit_mask);
		return EM_PARSE_ERR_CONFIG;
	}


	return ret;
}

int dm_easy_mesh_t::decode_config_op_class_array(cJSON *arr_obj, em_op_class_type_t type, unsigned char *mac)
{
	cJSON *op_obj;
	int i, num_objs;
	mac_addr_str_t	mac_str;
	em_long_string_t key;

	num_objs = cJSON_GetArraySize(arr_obj);
	if ((m_num_opclass > EM_MAX_OPCLASS) ||
			(static_cast<unsigned int>(num_objs) > EM_MAX_OPCLASS - m_num_opclass)) {
		em_printfout("Op class array exceeds remaining datamodel capacity");
		return -1;
	}
	//printf("%s:%d: Operating Classes for type: %d are: %d\n", __func__, __LINE__, type, num_objs);

	for (i = 0; i < num_objs; i++) {
		if ((op_obj = cJSON_GetArrayItem(arr_obj, i)) == NULL) {
			printf("%s:%d: Type: %d has no memebers\n", __func__, __LINE__, type);
			return -1;
		}

		dm_easy_mesh_t::macbytes_to_string(mac, mac_str);
		snprintf(key, sizeof(em_long_string_t), "%s@%d@%d", mac_str, type, i);

		//printf("%s:%d: Data at m_op_class[%d]\n", __func__, __LINE__, i + m_num_opclass);
		if (m_op_class[static_cast<unsigned int> (i) + m_num_opclass].decode(op_obj, key) != 0) {
			return -1;
		}
	}

	m_num_opclass += static_cast<unsigned int> (num_objs);

	return 0;
}

void dm_easy_mesh_t::update_cac_status_id(mac_address_t al_mac)
{
	unsigned int i;
	mac_addr_str_t	mac_str;
	em_long_string_t	key;

	for (i = 0; i < m_num_opclass; i++) {
		if (m_op_class[i].m_op_class_info.id.type > em_op_class_type_capability) {
			memcpy(m_op_class[i].m_op_class_info.id.ruid, al_mac, sizeof(mac_address_t));
		}
	}

    for (i = 0; i < m_num_opclass; i++) {
        dm_easy_mesh_t::macbytes_to_string(m_op_class[i].m_op_class_info.id.ruid, mac_str);
        snprintf(key, sizeof(em_long_string_t), "%s@%d@%d", mac_str,
                m_op_class[i].m_op_class_info.id.type, m_op_class[i].m_op_class_info.id.op_class);
        printf("%s:%d: ID: %s: OpClass: %d Channel: %d\n", __func__, __LINE__,
                key, m_op_class[i].m_op_class_info.op_class, m_op_class[i].m_op_class_info.channel);
    }
}

int dm_easy_mesh_t::decode_config_test(em_subdoc_info_t *subdoc, const char *key)
{
    cJSON *parent_obj, *net_obj, *dev_arr_objs,  *dev_obj, *radio_arr_objs, *radio_obj , *cap_obj;
	cJSON *op_arr_objs, *cac_status_obj;
    cJSON *bss_arr_objs,*bss_obj, *tmp;
    unsigned int i, j, num_objs;
    int size;
	mac_addr_str_t mac_str;
	em_2xlong_string_t parent_key;

    if ((parent_obj = cJSON_Parse(subdoc->buff)) == NULL) {
        em_printfout("Error: Failed to initialize device data model");
        return -1;
    }

    if ((net_obj = cJSON_GetObjectItem(parent_obj, key)) == NULL) {
        em_printfout("Error: Network object not present");
        cJSON_Delete(parent_obj);
        return -1;
    }

    m_network.decode(net_obj, NULL);

    if ((dev_arr_objs = cJSON_GetObjectItem(net_obj, "DeviceList")) == NULL) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: DeviceList not present");
        return -1;
    }

    size = cJSON_GetArraySize(dev_arr_objs);
    if (size == 0) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: DeviceList has no members present");
        return -1;
    }

    if ((dev_obj = cJSON_GetArrayItem(dev_arr_objs, 0)) != NULL) {
        m_device.decode(dev_obj, m_network.get_network_id());
    }

    if ((radio_arr_objs = cJSON_GetObjectItem(dev_obj, "RadioList")) == NULL) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: RadioList not present");
        return -1;

    }

    unsigned int num_radios = static_cast<unsigned int> (cJSON_GetArraySize(radio_arr_objs));
    if (num_radios == 0) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: RadioList has no members");
        return -1;
    }
    if (num_radios > EM_MAX_BANDS) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: RadioList exceeds maximum supported radios: %d (%d)", num_radios, EM_MAX_BANDS);
        return -1;
    }
    set_num_radios(num_radios);
    for (i = 0; i < m_num_radios; i++) {
        if((radio_obj = cJSON_GetArrayItem(radio_arr_objs, static_cast<int> (i))) == NULL) {
            cJSON_Delete(parent_obj);
            em_printfout("Error: RadioList member read failed");
            return -1;
        }
			
		dm_easy_mesh_t::macbytes_to_string(m_device.get_dev_interface_mac(), mac_str);	
		snprintf(parent_key, sizeof(parent_key), "%s@%s", m_device.m_device_info.id.net_id, mac_str);

        m_radio[i].decode(radio_obj, parent_key);

        if ((op_arr_objs = cJSON_GetObjectItem(radio_obj, "CurrentOperatingClasses")) == NULL) {
            cJSON_Delete(parent_obj);
            em_printfout("Error: CurrentOperatingClasses not present");
            return -1;
        }

        if (decode_config_op_class_array(op_arr_objs, em_op_class_type_current, m_radio[i].m_radio_info.intf.mac) != 0) {
            cJSON_Delete(parent_obj);
            em_printfout("Error: CurrentOperatingClasses decode failed");
            return -1;
		}

		// Capabilities
		if ((cap_obj = cJSON_GetObjectItem(radio_obj, "Capabilities")) == NULL) {
            cJSON_Delete(parent_obj);
            em_printfout("Error: Capabilities not present");
            return -1;
        }

		if ((op_arr_objs = cJSON_GetObjectItem(cap_obj, "OperatingClasses")) == NULL) {
            cJSON_Delete(parent_obj);
            em_printfout("Error: OperatingClasses not present");
            return -1;
		}

		if (decode_config_op_class_array(op_arr_objs, em_op_class_type_capability, m_radio[i].m_radio_info.intf.mac) != 0) {
            cJSON_Delete(parent_obj);
            em_printfout("Error: OperatingClasses decode failed");
            return -1;
		}

        if ((bss_arr_objs = cJSON_GetObjectItem(radio_obj, "BSSList")) == NULL) {
            cJSON_Delete(parent_obj);
            em_printfout("Error: BssList not present");
            return -1;
        }

        num_objs = static_cast<unsigned int> (cJSON_GetArraySize(bss_arr_objs));
        
		for (j = 0; j < num_objs; j++) {

            if((bss_obj = cJSON_GetArrayItem(bss_arr_objs, static_cast<int> (j))) == NULL) {
                cJSON_Delete(parent_obj);
                em_printfout("Error: BSSObj member read failed");
                return -1;
            }

            if ((tmp = cJSON_GetObjectItem(bss_obj, "BSSID")) == NULL) {
                cJSON_Delete(parent_obj);
                em_printfout("Error: BSSID not found");
                return -1;
            }
            em_printfout("BSSID: %s", cJSON_GetStringValue(tmp));
            dm_easy_mesh_t::macbytes_to_string(m_radio[i].m_radio_info.intf.mac, mac_str);
            m_bss[j + m_num_bss].decode(bss_obj, mac_str);
        }

		m_num_bss += num_objs;

    }
    
    if ((cac_status_obj = cJSON_GetObjectItem(dev_obj, "CACStatus")) == NULL) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: CACStatus not present");
        return -1;

    }

	if ((op_arr_objs = cJSON_GetObjectItem(cac_status_obj, "AvailableChannelList")) == NULL) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: AvailableChannelList not present");
        return -1;
	}	
		
	if (decode_config_op_class_array(op_arr_objs, em_op_class_type_cac_available, m_device.m_device_info.intf.mac) != 0) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: AvailableChannelList decode failed");
        return -1;
	}
        
	if ((op_arr_objs = cJSON_GetObjectItem(cac_status_obj, "NonOccupancyChannelList")) == NULL) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: NonOccupancyChannelList not present");
        return -1;
	}	

	if (decode_config_op_class_array(op_arr_objs, em_op_class_type_cac_non_occ, m_device.m_device_info.intf.mac) != 0) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: NonOccupancyChannelList decode failed");
        return -1;
	}
        
	if ((op_arr_objs = cJSON_GetObjectItem(cac_status_obj, "ActiveChannelList")) == NULL) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: ActiveChannelList not present");
        return -1;
	}	

	if (decode_config_op_class_array(op_arr_objs, em_op_class_type_cac_active, m_device.m_device_info.intf.mac) != 0) {
        cJSON_Delete(parent_obj);
        em_printfout("Error: ActiveChannelList decode failed");
        return -1;
	}

    cJSON_Delete(parent_obj);
    //em_printfout("End of decode_cac_status");
    return 0;
}

int dm_easy_mesh_t::decode_ap_cap_config(em_subdoc_info_t *subdoc, const char *str)
{
    cJSON *parent_obj, *net_obj, *dev_arr_objs, *dev_obj;
    em_long_string_t parent_key;
    cJSON *id;
    int size;

    if (subdoc == NULL || str == NULL) {
        return -1;
    }

    printf("%s:%d: test Received Subdoc\n", __func__, __LINE__);
    printf("%s\n", subdoc->buff);

    snprintf(parent_key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);

    if ((parent_obj = cJSON_Parse(subdoc->buff)) == NULL) {
        printf("%s:%d: Failed to initialize device data model\n", __func__, __LINE__);
        return -1;
    }
    if ((net_obj = cJSON_GetObjectItem(parent_obj, parent_key)) == NULL) {
        cJSON_Delete(parent_obj);
        printf("%s:%d: wfa-dataelements:%s not present\n", __func__, __LINE__, str);
        return -1;
    }
    if ((dev_arr_objs = cJSON_GetObjectItem(net_obj, "DeviceList")) == NULL) {
        cJSON_Delete(parent_obj);
        printf("%s:%d: DeviceList not present\n", __func__, __LINE__);
        return -1;
    }
    size = cJSON_GetArraySize(dev_arr_objs);
    if (size == 0) {
        cJSON_Delete(parent_obj);
        printf("%s:%d: DeviceList has no memebers not present\n", __func__, __LINE__);
        return -1;
    }

    if ((dev_obj = cJSON_GetArrayItem(dev_arr_objs, 0)) != NULL) {
        id = cJSON_GetObjectItem(dev_obj, "MsgID");
	if ( id == NULL) {
            printf("%s:%d: cannot find msg id\n", __func__, __LINE__);
        }
        if (id != NULL)
             msg_id = static_cast<short unsigned int> (id->valuedouble);
        printf("%s:%d: msg id %d\n", __func__, __LINE__,msg_id);
    }
    cJSON_Delete(parent_obj);
    return 0;
}

int dm_easy_mesh_t::decode_client_cap_config(em_subdoc_info_t *subdoc, const char *str, char *clientmac, char *radiomac)
{
    cJSON *parent_obj, *net_obj, *dev_arr_objs, *dev_obj;
    em_long_string_t parent_key;
    cJSON *id, *cltmac, *rmac;
    int size;

    if (subdoc == NULL || str == NULL || clientmac == NULL || radiomac == NULL) {
        printf("%s:%d: invalid null argument\n", __func__, __LINE__);
        return -1;
    }

    printf("%s:%d: test Received Subdoc\n", __func__, __LINE__);
    printf("%s\n", subdoc->buff);

    snprintf(parent_key, sizeof(em_long_string_t), "wfa-dataelements:%s", str);

    if ((parent_obj = cJSON_Parse(subdoc->buff)) == NULL) {
        printf("%s:%d: Failed to initialize device data model\n", __func__, __LINE__);
        return -1;
     }
     if ((net_obj = cJSON_GetObjectItem(parent_obj, parent_key)) == NULL) {
         cJSON_Delete(parent_obj);
	 printf("%s:%d: wfa-dataelements:%s not present\n", __func__, __LINE__, str);
	 return -1;
     }
	
     if ((dev_arr_objs = cJSON_GetObjectItem(net_obj, "DeviceList")) == NULL) {
        cJSON_Delete(parent_obj);
        printf("%s:%d: DeviceList not present\n", __func__, __LINE__);
	return -1;
    }
    size = cJSON_GetArraySize(dev_arr_objs);
    if (size == 0) {
        cJSON_Delete(parent_obj);
        printf("%s:%d: DeviceList has no memebers not present\n", __func__, __LINE__);
        return -1;
    }
    if ((dev_obj = cJSON_GetArrayItem(dev_arr_objs, 0)) != NULL) {
        id = cJSON_GetObjectItem(dev_obj, "MsgID");
        cltmac = cJSON_GetObjectItem(dev_obj, "ClientMac");
	rmac = cJSON_GetObjectItem(dev_obj, "RadioMac");
        if (( id == NULL) || (cltmac == NULL)) {
           printf("%s:%d: cannot find msg id\n", __func__, __LINE__);
        }
        if (id != NULL)
	msg_id = static_cast<short unsigned int> (id->valuedouble);
        if (cltmac != NULL) {
            snprintf(const_cast<char *> (clientmac), sizeof(mac_addr_str_t), "%s", cJSON_GetStringValue(cltmac));
        }
        if (rmac != NULL) {
	        snprintf(const_cast<char *> (radiomac), sizeof(mac_addr_str_t), "%s", cJSON_GetStringValue(rmac));
        }
	//printf("%s:%d: msg id %d rmac=%s\n", __func__, __LINE__,msg_id,radiomac);

    }
    cJSON_Delete(parent_obj);
    return 0;
}


char *dm_easy_mesh_t::hex(unsigned int in_len, unsigned char *in, unsigned int out_len, char *out)
{
    unsigned int i;
    unsigned char tmp;

    if (out_len < 2*in_len + 1) {
        return NULL;
    }

    memset(out, 0, out_len);

    for (i = 0; i < in_len; i++) {
        tmp = in[i] >> 4;
        if (tmp < 0xa) {
            out[2*i] = static_cast<char> (tmp + 0x30);
        } else {
            out[2*i] = static_cast<char> (tmp - 0xa + 0x61);
        }

        tmp = in[i] & 0xf;
        if (tmp < 0xa) {
            out[2*i + 1] = static_cast<char> (tmp + 0x30);
        } else {
            out[2*i + 1] = static_cast<char> (tmp - 0xa + 0x61);
        }
    }

    return out;
}

unsigned char *dm_easy_mesh_t::unhex(unsigned int in_len, char *in, unsigned int out_len, unsigned char *out)
{
    unsigned int i;
    unsigned char tmp1, tmp2;

    if (out_len < in_len/2) {
        return NULL;
    }

    for (i = 0; i < in_len/2; i++) {
        if (in[2*i] <= '9') {
            tmp1 = static_cast<unsigned char> (in[2*i]) - 0x30;
        } else {
            tmp1 = static_cast<unsigned char> (in[2*i]) - 0x61 + 0xa;
        }

        tmp1 = static_cast<unsigned char> (tmp1 << 4);

        if (in[2*i + 1] <= '9') {
            tmp2 = static_cast<unsigned char> (in[2*i + 1]) - 0x30;
        } else {
            tmp2 = static_cast<unsigned char> (in[2*i + 1]) - 0x61 + 0xa;
        }

        tmp2 &= 0xf;

        out[i] = tmp1 | tmp2;
    }

    return out;
}

char *dm_easy_mesh_t::macbytes_to_string(mac_address_t mac, char* string)
{
    if( mac != NULL) {
        sprintf(const_cast<char *> (string), "%02x:%02x:%02x:%02x:%02x:%02x",
            mac[0] & 0xff,
            mac[1] & 0xff,
            mac[2] & 0xff,
            mac[3] & 0xff,
            mac[4] & 0xff,
            mac[5] & 0xff);
    }
    return const_cast<char *> (string);
}

void dm_easy_mesh_t::string_to_macbytes(char *key, mac_address_t bmac)
{
    unsigned char mac[6];
    if (key == NULL || bmac == NULL) {
        return;
    }
    if(strlen(key) > MIN_MAC_LEN)
        sscanf(key, "%02hhx:%02hhx:%02hhx:%02hhx:%02hhx:%02hhx",
                &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]);
    else
        sscanf(key, "%02hhx%02hhx%02hhx%02hhx%02hhx%02hhx",
                &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]);
    bmac[0] = mac[0]; bmac[1] = mac[1]; bmac[2] = mac[2];
    bmac[3] = mac[3]; bmac[4] = mac[4]; bmac[5] = mac[5];

}

void dm_easy_mesh_t::maclist_to_string(mac_address_t mac_list[], size_t mac_count, char *string, uint16_t str_len)
{
    uint8_t idx = 0;

    if (mac_list == NULL) {
        return;
    }

    while (str_len >= sizeof(mac_addr_str_t) && idx < mac_count) {
        dm_easy_mesh_t::macbytes_to_string(mac_list[idx], string);
        string += (sizeof(mac_addr_str_t) - 1);
        str_len -= sizeof(mac_addr_str_t);
        if (++idx >= mac_count || str_len == 0) {
            break;
        }
        *string = ',';
        ++string;
    }
}

void dm_easy_mesh_t::securitymode_to_str(unsigned short mode, char *sec_mode_str, size_t len)
{
    if (mode == EM_AUTH_OPEN)
        snprintf(sec_mode_str, len, "%s", "OPEN");
    else if (mode == EM_AUTH_WPAPSK)
        snprintf(sec_mode_str, len, "%s", "WEP_64");
    else if (mode == EM_AUTH_SHARED)
        snprintf(sec_mode_str, len, "%s", "WEP_128");
    else if (mode == EM_AUTH_SAE)
        snprintf(sec_mode_str, len, "%s", "WPA-WPA2-Personal"); //TODO Need to check what SAE
    else if (mode == EM_AUTH_WPA2PSK)
        snprintf(sec_mode_str, len, "%s", "WPA-Personal");
    else if (mode == EM_AUTH_WPA2)
        snprintf(sec_mode_str, len, "%s", "WPA2-Personal");
    else if (mode == EM_AUTH_WPA2PSK)
        snprintf(sec_mode_str, len, "%s", "WPA-WPA2-Personal");
    else if (mode == EM_AUTH_SAE_AKM8)
        snprintf(sec_mode_str, len, "%s", "WPA-WPA3-Personal_AKM8"); //TODO Need to check what SAE_AKM8
    else if (mode == EM_AUTH_DPP_AKM)
        snprintf(sec_mode_str, len, "%s", "WPA-WPA3-Personal_DPP"); //TODO Need to check what DPP
    else if (mode == EM_AUTH_SAE_AKM24)
        snprintf(sec_mode_str, len, "%s", "WPA-WPA3-Personal_AKM24"); //TODO Need to check what SAE_AKM24
}

void dm_easy_mesh_t::str_to_securitymode(unsigned short *mode, char *sec_mode_str, size_t len)
{
    if (strncmp(sec_mode_str,"OPEN", len) == 0)
        *mode = EM_AUTH_OPEN;
    else if (strncmp(sec_mode_str,"WEP_64", len) == 0)
        *mode = EM_AUTH_WPAPSK;
    else if (strncmp(sec_mode_str,"WEP_128", len) == 0)
        *mode = EM_AUTH_SHARED;
    else if (strncmp(sec_mode_str,"WPA-WPA2-Personal", len) == 0)
        *mode = EM_AUTH_WPA2PSK;
    else if (strncmp(sec_mode_str,"WPA-Personal", len) == 0)
        *mode = EM_AUTH_WPA;
    else if (strncmp(sec_mode_str,"WPA2-Personal", len) == 0)
        *mode = EM_AUTH_WPA2;
    else if (strncmp(sec_mode_str,"WPA-WPA2-Personal",len) == 0) 
        *mode = EM_AUTH_SAE;
    else if (strncmp(sec_mode_str,"WPA-WPA3-Personal",len) == 0) 
        *mode = EM_AUTH_SAE_AKM8;
    else if (strncmp(sec_mode_str,"WPA-WPA3-Personal_DPP",len) == 0) 
        *mode = EM_AUTH_DPP_AKM;
    else if (strncmp(sec_mode_str,"WPA-WPA3-Personal_AKM24",len) == 0) 
        *mode = EM_AUTH_SAE_AKM24;
}

const char* dm_easy_mesh_t::get_platform()
{
    std::ifstream platformName("/sys/firmware/devicetree/base/model");
    std::string line;
    while (std::getline(platformName, line)) {
        if (line.find("Raspberry Pi") != std::string::npos) return "rpi";
        if (line.find("Bananapi BPI") != std::string::npos) return "bpi";
    }

    return NULL;

}

void dm_easy_mesh_t::set_ctrl_al_interface_mac(unsigned char *mac)
{
    m_device.set_dev_interface_mac(mac);
    m_network.set_controller_id(mac);
}

void dm_easy_mesh_t::set_ctrl_al_interface_name(char *name)
{
    snprintf(m_device.get_dev_interface()->name, sizeof(em_interface_name_t), "%s", name);
    snprintf(m_network.get_controller_interface()->name, sizeof(em_interface_name_t), "%s", name);
}

em_interface_t *dm_easy_mesh_t::get_prioritized_interface(const char *platform)
{
	unsigned int i;
	bool found_match = false;

	for (i = 0; i < m_num_preferences; i++) {
		if (strncmp(platform, m_preference[i].platform, strlen(platform)) == 0) {
			found_match = true;
			break;
		}
	}	

	if (found_match == false) {
		return NULL;
	}

	found_match = false;

	if (m_preference[i].media == em_media_type_ieee8023ab) {
		for (i = 0; i < m_num_interfaces; i++) {
			if ((strstr(m_interfaces[i].name, "eth") != NULL) || (strstr(m_interfaces[i].name, "ens") != NULL) || (strstr(m_interfaces[i].name, "erouter") != NULL)) {
				found_match = true;
				break;
			}
		}
	} else if (m_preference[i].media == em_media_type_ieee80211b_24) {
		for (i = 0; i < m_num_interfaces; i++) {
			if (strstr(m_interfaces[i].name, "wlan") != NULL) {
				found_match = true;
				break;
			}
		}

	}

	if (found_match == false) {
		return NULL;
	}

	return &m_interfaces[i];	
}

int dm_easy_mesh_t::get_interfaces_list(em_interface_t interfaces[], unsigned int *num_interfaces)
{
    struct ifaddrs *ifaddr = NULL, *tmp = NULL;
    struct sockaddr *addr;
	struct sockaddr_ll *ll_addr;	
	unsigned int num = 0;
	mac_address_t null_mac = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    if (getifaddrs(&ifaddr) != 0) {
        printf("%s:%d: Failed to get interfae information\n", __func__, __LINE__);
        return -1;
    }

    tmp = ifaddr;
    while (tmp != NULL) {
        addr = tmp->ifa_addr;
		ll_addr = reinterpret_cast<struct sockaddr_ll*> (tmp->ifa_addr);
        if ((addr != NULL) && (addr->sa_family == AF_PACKET) && 
				(memcmp(ll_addr->sll_addr, null_mac, sizeof(mac_address_t)) != 0) &&
				(strncmp(tmp->ifa_name, "lo", strlen("lo")) != 0) &&
				(strncmp(tmp->ifa_name, "dummy", strlen("dummy")) != 0) &&
				(strncmp(tmp->ifa_name, "lan", strlen("lan")) != 0) &&
				(strncmp(tmp->ifa_name, "eth2", strlen("eth2")) != 0) &&
				(strncmp(tmp->ifa_name, "eth3", strlen("eth3")) != 0) &&
				((!strncmp(tmp->ifa_name, "brlan0", strlen("brlan0"))) ||
				(strncmp(tmp->ifa_name, "br", strlen("br")) != 0))){
            strncpy(interfaces[num].name, tmp->ifa_name, strlen(tmp->ifa_name) + 1);
			if (strstr(tmp->ifa_name, "eth") != NULL) {
				interfaces[num].media = em_media_type_ieee8023ab;
			} else if (strstr(tmp->ifa_name, "erouter") != NULL) {
                                interfaces[num].media = em_media_type_ieee8023ab;	
			} else if (strstr(tmp->ifa_name, "ens") != NULL) {
				interfaces[num].media = em_media_type_ieee8023ab;
			} else if (strstr(tmp->ifa_name, "wlan") != NULL) {
				interfaces[num].media = em_media_type_ieee80211b_24;
			} else {
				// Bridges and other unclassified interfaces (e.g. brlan0) are treated as wired.
				interfaces[num].media = em_media_type_ieee8023ab;
			}
			memcpy(interfaces[num].mac, ll_addr->sll_addr, sizeof(mac_address_t));	
			num++;
			if (num >= *num_interfaces) {
				break;
			}
        }

        tmp = tmp->ifa_next;
    }

    freeifaddrs(ifaddr);

	*num_interfaces = num;

    return 0;
}

int dm_easy_mesh_t::mac_address_from_name(const char *ifname, mac_address_t mac)
{
    int sock;
    struct ifreq ifr;

    if ((sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP)) < 0) {
        printf("%s:%d: Failed to create socket\n", __func__, __LINE__);
        return -1;
    }

    memset(&ifr, 0, sizeof(struct ifreq));
    ifr.ifr_addr.sa_family = AF_INET;
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    if (ioctl(sock, SIOCGIFHWADDR, &ifr) != 0) {
        close(sock);
        printf("%s:%d: ioctl failed to get hardware address for interface:%s\n", __func__, __LINE__, ifname);
        return -1;
    }

    memcpy(mac, reinterpret_cast<unsigned char *> (ifr.ifr_hwaddr.sa_data), sizeof(mac_address_t));

    close(sock);

    return 0;
}

int dm_easy_mesh_t::name_from_mac_address(const mac_address_t *mac, char *ifname)
{
    struct ifaddrs *ifaddr = NULL, *tmp = NULL;
    struct sockaddr *addr;
    struct sockaddr_ll *ll_addr;
    bool found = false;

    if (getifaddrs(&ifaddr) != 0) {
        printf("%s:%d: Failed to get interfae information\n", __func__, __LINE__);
        return -1;
    }

    tmp = ifaddr;
    while (tmp != NULL) {
        addr = tmp->ifa_addr;
        ll_addr = reinterpret_cast<struct sockaddr_ll*> (tmp->ifa_addr);
        if ((addr != NULL) && (addr->sa_family == AF_PACKET) && (memcmp(ll_addr->sll_addr, mac, sizeof(mac_address_t)) == 0)) {
            snprintf(ifname, IFNAMSIZ, "%s", tmp->ifa_name);
            found = true;
            break;
        }

        tmp = tmp->ifa_next;
    }

    freeifaddrs(ifaddr);

    return (found == true) ? 0:-1;
}

webconfig_subdoc_data_t *dm_easy_mesh_t::alloc_wifi_data()
{
    if (m_wifi_data == nullptr) {
        m_wifi_data = static_cast<webconfig_subdoc_data_t*>(calloc(1, sizeof(webconfig_subdoc_data_t)));
        if (m_wifi_data == nullptr) {
            em_printfout("Error: Failed to allocate %zu bytes for webconfig data", sizeof(webconfig_subdoc_data_t));
        }
    }

    return m_wifi_data;
}

rdk_wifi_radio_t *dm_easy_mesh_t::get_radio_data(em_interface_t *interface)
{
	unsigned int i;
	rdk_wifi_radio_t *radio;

	if (interface == nullptr) {
		em_printfout("Error: interface is not initialized");
		return nullptr;
	}

	if ( m_wifi_data == nullptr )
	{
		em_printfout("Error: m_wifi_data is not initialized");
		return nullptr;
	}

	for (i = 0; i < m_wifi_data->u.decoded.num_radios; i++) {
		radio = &m_wifi_data->u.decoded.radios[i];

		if (strncmp(radio->name, interface->name, strlen(radio->name)) == 0) {
			return radio;
		}
			
	}

	return NULL;
}

dm_radio_t *dm_easy_mesh_t::get_radio(unsigned int index)
{
	if (index < EM_MAX_BANDS) {
		return &m_radio[index];
	} else {
		return NULL;
	}
}

dm_radio_t *dm_easy_mesh_t::get_radio(const mac_address_t mac)
{
    unsigned int i = 0;
    for (i = 0; i < m_num_radios; i++) {
        if (memcmp(m_radio[i].m_radio_info.intf.mac, mac, sizeof(mac_address_t)) == 0) {
            return &m_radio[i];
        }
    }
    return NULL;
}

dm_radio_cap_t *dm_easy_mesh_t::get_radio_cap(mac_address_t mac)
{
    unsigned int i = 0;

    for (i = 0; i < get_num_radios(); i++) {
        if (memcmp(m_radio_cap[i].m_radio_cap_info.ruid.mac, mac, sizeof(mac_address_t)) == 0) {
            return &m_radio_cap[i];
        }
    }
    return NULL;
}

dm_radio_cap_t *dm_easy_mesh_t::get_radio_cap(unsigned int index)
{
    if (index >= EM_MAX_BANDS) {
        return nullptr;
    }

    return &m_radio_cap[index];
}

em_radio_cap_info_t *dm_easy_mesh_t::get_radio_cap_info(unsigned int index)
{
    dm_radio_cap_t *cap = get_radio_cap(index);
    return cap ? cap->get_radio_cap_info() : nullptr;
}

dm_radio_t *dm_easy_mesh_t::find_matching_radio(dm_radio_t *radio)
{
    unsigned int i = 0;
    for (i = 0; i < m_num_radios; i++) {
        if (memcmp(m_radio[i].m_radio_info.intf.mac, radio->m_radio_info.intf.mac, sizeof(mac_address_t)) == 0) {
            return &m_radio[i];
        }
    }
    return NULL;
}

dm_op_class_t *dm_easy_mesh_t::get_curr_op_class(unsigned int index)
{
    if (index >= EM_MAX_OPCLASS) {
        return nullptr;
    }
    return &m_op_class[index];
}

dm_device_t *dm_easy_mesh_t::find_matching_device(dm_device_t *dev)
{
    if (memcmp(m_device.m_device_info.intf.mac, dev->m_device_info.intf.mac, sizeof(mac_address_t)) == 0) {
        return &m_device;
    }

    return NULL;
}

void dm_easy_mesh_t::print_config()
{
    unsigned int i;
    int transmit_power_limit;

	em_printfout("Network:%s", m_network.m_net_info.id);
    em_printfout("Controller MAC:%s\tController AL MAC:%s\tAgent AL MAC:%s\n",
            util::mac_to_string(get_controller_interface_mac()).c_str(),
            util::mac_to_string(get_ctrl_al_interface_mac()).c_str(),
            util::mac_to_string(get_agent_al_interface_mac()).c_str());
    em_printfout("Manufacturer:%s\tManufacturere Model:%s\tSoftwareVersion:%s\n",
            get_manufacturer(), get_manufacturer_model(), get_software_version());

    for (i = 0; i < get_num_network_ssid(); i++) {
        em_printfout("Data Model SSID[%d]: %s\n", i, m_network_ssid[i].m_network_ssid_info.ssid);
    }

    for (i = 0; i < m_num_opclass; i++) {
        //em_printfout("OpClass[%d] id.ruid: %s id.type: %d id.index: %d Channel : %d Op_class : %d num_channel : %d Max tx_p : %d\n\n", 
		//		i, util::mac_to_string(m_op_class[i].m_op_class_info.id.ruid).c_str(), m_op_class[i].m_op_class_info.id.type, 
		//		m_op_class[i].m_op_class_info.id.op_class, m_op_class[i].m_op_class_info.channel, 
		//		m_op_class[i].m_op_class_info.op_class, m_op_class[i].m_op_class_info.num_channels, m_op_class[i].m_op_class_info.max_tx_power);
    }

    em_printfout("No of BSS=%d No of Radios=%d", m_num_bss, m_num_radios);
    for (i = 0; i < get_num_bss(); i++) {
        em_printfout("Radio Mac : %s and BSSID : %s", util::mac_to_string(get_bss(i)->get_bss_info()->ruid.mac).c_str(),
            util::mac_to_string(get_bss(i)->get_bss_info()->bssid.mac).c_str());
    }

    for (i = 0; i < get_num_radios(); i++) {
        transmit_power_limit = m_radio[i].get_radio_info()->transmit_power_limit;
        em_printfout("Radio Mac: %s, Band: %d, TransmitPowerLimit: %d", util::mac_to_string(m_radio[i].get_radio_info()->intf.mac).c_str(),
            m_radio[i].get_radio_info()->band, transmit_power_limit);
    }

    for (i = 0; i < get_num_radios(); i++) {
        em_printfout("Cap Radio[%d]: %s, num_role:%d and su_beam:%d",  i, util::mac_to_string(m_radio_cap[i].get_radio_cap_info()->ruid.mac).c_str(),
            m_radio_cap[i].get_radio_cap_info()->wifi6_cap.num_role,
            m_radio_cap[i].get_radio_cap_info()->wifi6_cap.roles[0].role_tail.su_beam_former);
        em_printfout(
            "HE Cap: RUID:%s MCS_LEN:%u "
            "TXRX_MCS:[TX:0x%04x RX:0x%04x | TX:0x%04x RX:0x%04x | TX:0x%04x RX:0x%04x] "
            "80+80:%u 160:%u RX_SS:%u TX_SS:%u "
            "DL_OFDMA:%u UL_OFDMA:%u DL_MIMO_OFDMA:%u UL_MIMO_OFDMA:%u "
            "UL_MIMO:%u MU_BF:%u SU_BF:%u",
            
            util::mac_to_string(m_radio_cap[i].get_radio_cap_info()->ruid.mac).c_str(),
            m_radio_cap[i].get_radio_cap_info()->he_cap.sprt_mcs_len,

            m_radio_cap[i].get_radio_cap_info()->he_cap.sprt_tx_rx_mcs[0].tx_he_mcs,
            m_radio_cap[i].get_radio_cap_info()->he_cap.sprt_tx_rx_mcs[0].rx_he_mcs,
            m_radio_cap[i].get_radio_cap_info()->he_cap.sprt_tx_rx_mcs[1].tx_he_mcs,
            m_radio_cap[i].get_radio_cap_info()->he_cap.sprt_tx_rx_mcs[1].rx_he_mcs,
            m_radio_cap[i].get_radio_cap_info()->he_cap.sprt_tx_rx_mcs[2].tx_he_mcs,
            m_radio_cap[i].get_radio_cap_info()->he_cap.sprt_tx_rx_mcs[2].rx_he_mcs,

            m_radio_cap[i].get_radio_cap_info()->he_cap.sprt_80_80_mhz,
            m_radio_cap[i].get_radio_cap_info()->he_cap.sprt_160mhz,
            m_radio_cap[i].get_radio_cap_info()->he_cap.max_sprt_rx_streams,
            m_radio_cap[i].get_radio_cap_info()->he_cap.max_sprt_tx_streams,

            m_radio_cap[i].get_radio_cap_info()->he_cap.dl_ofdma_cap,
            m_radio_cap[i].get_radio_cap_info()->he_cap.ul_ofdma_cap,
            m_radio_cap[i].get_radio_cap_info()->he_cap.dl_mimo_ofdma_cap,
            m_radio_cap[i].get_radio_cap_info()->he_cap.ul_mimo_ofdma_cap,

            m_radio_cap[i].get_radio_cap_info()->he_cap.ul_mimo_cap,
            m_radio_cap[i].get_radio_cap_info()->he_cap.mu_beamformer_cap,
            m_radio_cap[i].get_radio_cap_info()->he_cap.su_beamformer_cap
        );
        em_printfout("VHT Cap: RUID:%s TXRX_MCS:[0x%04x 0x%04x] "
            "GI support: 160MHz:%d 80MHz:%d Max RX streams:%d Max TX streams:%d "
            "MU Beamformer:%d SU Beamformer:%d 160MHz:%d 80+80MHz:%d",
            util::mac_to_string(m_radio_cap[i].get_radio_cap_info()->ruid.mac).c_str(),
            m_radio_cap[i].get_radio_cap_info()->vht_cap.sprt_tx_mcs,
            m_radio_cap[i].get_radio_cap_info()->vht_cap.sprt_rx_mcs,
            m_radio_cap[i].get_radio_cap_info()->vht_cap.gi_sprt_160mhz,
            m_radio_cap[i].get_radio_cap_info()->vht_cap.gi_sprt_80mhz,
            m_radio_cap[i].get_radio_cap_info()->vht_cap.max_sprt_rx_streams,
            m_radio_cap[i].get_radio_cap_info()->vht_cap.max_sprt_tx_streams,
            m_radio_cap[i].get_radio_cap_info()->vht_cap.mu_beamformer_cap,
            m_radio_cap[i].get_radio_cap_info()->vht_cap.su_beamformer_cap,
            m_radio_cap[i].get_radio_cap_info()->vht_cap.sprt_160mhz,
            m_radio_cap[i].get_radio_cap_info()->vht_cap.sprt_80_80_mhz
        );
        em_printfout("HT Cap: RUID:%s 40MHz:%d GI 40MHz:%d GI 20MHz:%d Max RX streams:%d Max TX streams:%d",
            util::mac_to_string(m_radio_cap[i].get_radio_cap_info()->ruid.mac).c_str(),
            m_radio_cap[i].get_radio_cap_info()->ht_cap.ht_sprt_40mhz,
            m_radio_cap[i].get_radio_cap_info()->ht_cap.gi_sprt_40mhz,
            m_radio_cap[i].get_radio_cap_info()->ht_cap.gi_sprt_20mhz,
            m_radio_cap[i].get_radio_cap_info()->ht_cap.max_sprt_rx_streams,
            m_radio_cap[i].get_radio_cap_info()->ht_cap.max_sprt_tx_streams
        );
        em_printfout("Channel scan cap: RUID:%s boot only:%d min scan interval:%u scan impact:%u",
            util::mac_to_string(m_radio_cap[i].get_radio_cap_info()->ruid.mac).c_str(),
            m_radio_cap[i].get_radio_cap_info()->ch_scan.boot_only,
            m_radio_cap[i].get_radio_cap_info()->ch_scan.min_scan_interval,
            m_radio_cap[i].get_radio_cap_info()->ch_scan.scan_impact
        );
        for (size_t k = 0; k < m_radio_cap[i].get_radio_cap_info()->ch_scan.op_classes_num && (k < EM_MAX_OPCLASS); k++) {
            const em_scan_cap_op_class_info_t *oc = &m_radio_cap[i].get_radio_cap_info()->ch_scan.op_classes[k];
            char ch_buf[256] = {0};
            int  ch_buf_pos  = 0;
            for (unsigned char ci = 0; ci < oc->num && (ci < EM_MAX_CHANNELS_IN_LIST) && ch_buf_pos < static_cast<int>(sizeof(ch_buf)) - 5; ci++) {
                ch_buf_pos += snprintf(ch_buf + ch_buf_pos, sizeof(ch_buf) - static_cast<size_t>(ch_buf_pos),
                                       "%d ", oc->channels.channel[ci]);
            }
            em_printfout("ch_scan op_class[%zu]: op_class=%d num_channels=%d channels=[%s]",
                k, oc->op_class, oc->num, oc->num > 0 ? ch_buf : "all");
        }
    }
}


bool dm_easy_mesh_t::operator==(dm_easy_mesh_t const& obj)
{
    int ret = 0;
    ret += (memcmp(&this->m_device,&obj.m_device,sizeof(dm_device_t)) != 0);
    ret += (memcmp(&this->m_network,&obj.m_network,sizeof(dm_network_t)) != 0);
    ret += (memcmp(&this->m_ieee_1905_security,&obj.m_ieee_1905_security,sizeof(dm_ieee_1905_security_t)) != 0);
    for (unsigned int i = 0; i < m_num_radios; i++) {
        ret += memcmp(&this->m_radio, &obj.m_radio, sizeof(dm_radio_t));
    }
    ret += this->m_num_radios == obj.m_num_radios;
    ret += this->m_num_opclass == obj.m_num_opclass;
    {
        unsigned int this_num = (this->m_ap_mld_map != NULL) ? hash_map_count(this->m_ap_mld_map) : 0;
        unsigned int obj_num = (obj.m_ap_mld_map != NULL) ? hash_map_count(obj.m_ap_mld_map) : 0;
        ret += this_num != obj_num;
        if ((this_num == obj_num) && (this_num > 0)) {
            em_long_string_t key;
            dm_ap_mld_t *ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_first(this->m_ap_mld_map));
            while (ap_mld != NULL) {
                dm_easy_mesh_t::get_ap_mld_key(get_agent_al_interface_mac(), ap_mld->m_ap_mld_info.haul_type, key, sizeof(key));
                dm_ap_mld_t *obj_ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get(obj.m_ap_mld_map, key));
                ret += (obj_ap_mld == NULL) || !(*ap_mld == *obj_ap_mld);
                ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_next(this->m_ap_mld_map, ap_mld));
            }
        }
    }
    for (unsigned int i = 0; i < EM_MAX_BSSS; i++) {
        ret += memcmp(&this->m_bss[i], &obj.m_bss[i], sizeof(dm_bss_t));
    }
    ret += (memcmp(&this->m_dpp,&obj.m_dpp,sizeof(dm_dpp_t)) != 0);
    for (unsigned int i = 0; i < EM_MAX_OPCLASS; i++) {
        ret += (memcmp(&this->m_op_class[i], &obj.m_op_class, sizeof(dm_op_class_t)) != 0);
    }
    ret += (memcmp(&this->m_network_ssid,&obj.m_network_ssid,sizeof(dm_network_ssid_t)) != 0);

    ret += (memcmp(&m_instance_num, &obj.m_instance_num ,sizeof(m_instance_num)) != 0);

    if (ret > 0)
        return false;
    else
        return true;
}

em_e4_table_t dm_easy_mesh_t::m_e4_table[] = {
	{ 81, em_freq_band_24, 25, true, 13, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13} },
	{ 82, em_freq_band_24, 25, true, 1, {14} },
	{ 83, em_freq_band_24, 40, true, 9, {1, 2, 3, 4, 5, 6, 7, 8, 9} },
	{ 84, em_freq_band_24, 40, true, 9, {5, 6, 7, 8, 9, 10, 11, 12, 13} },
	{ 115, em_freq_band_5, 20, true, 4, {36, 40, 44, 48} },
	{ 116, em_freq_band_5, 40, true, 2, {36, 44} },
	{ 117, em_freq_band_5, 40, true, 2, {40, 48} },
	{ 118, em_freq_band_5, 20, true, 4, {52, 56, 60, 64} },
	{ 119, em_freq_band_5, 40, true, 2, {52, 60} },
	{ 120, em_freq_band_5, 40, true, 2, {56, 64} },
	{ 121, em_freq_band_5, 20, true, 12, {100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144} },
	{ 122, em_freq_band_5, 40, true, 6, {100, 108, 116, 124, 132, 140} },
	{ 123, em_freq_band_5, 40, true, 6, {104, 112, 120, 128, 136, 144} },
	{ 124, em_freq_band_5, 20, true, 4, {149, 153, 157, 161} },
	{ 125, em_freq_band_5, 20, true, 8, {149, 153, 157, 161, 165, 169, 173, 177} },
	{ 126, em_freq_band_5, 40, true, 4, {149, 157, 165, 173} },
	{ 127, em_freq_band_5, 40, true, 4, {153, 161, 169, 177} },
	//Row with center channels
	{ 128, em_freq_band_5, 80, false, 7, {42, 58, 106, 122, 138, 155, 171} },
	//Row with center channels
	{ 129, em_freq_band_5, 160, false, 3, {50, 114, 163} },
	//Row with center channels
	{ 130, em_freq_band_5, 80, false , 7, {42, 58, 106, 122, 138, 155, 171} },
	{ 131, em_freq_band_6, 20, true, 59, {1, 5, 9, 13, 17, 21, 25, 29, 33, 37,
				41, 45, 49, 53, 57, 61, 65, 69, 73, 77,
				81, 85, 89, 93, 97, 101, 105, 109, 113, 117,
				121, 125, 129, 133, 137, 141, 145, 149, 153, 157,
				161, 165, 169, 173, 177, 181, 185, 189, 193, 197,
				201, 205, 209, 213, 217, 221, 225, 229, 233} },
	//Row with center channels
	{ 132, em_freq_band_6, 40, false, 29, {3, 11, 19, 27, 35, 43, 51, 59, 67, 75,
				83, 91, 99, 107, 115, 123, 131, 139, 147, 155,
				163, 171, 179, 187, 195, 203, 211, 219, 227} },
	//Row with center channels
	{ 133, em_freq_band_6, 80, false, 14, {7, 23, 39, 55, 71, 87, 103, 119, 135, 151,
				167, 183, 199, 215} },
	//Row with center channels
	{ 134, em_freq_band_6, 160, false, 7, {15, 47, 79, 111, 143, 175, 207} },
	//Row with center channels
	{ 135, em_freq_band_6, 80, false, 14, {7, 23, 39, 55, 71, 87, 103, 119, 135, 151,
				167, 183, 199, 215} },
	//Row with center channels
	{ 136, em_freq_band_6, 20, false, 1, {2} },
	//Row with center channels
	{ 137, em_freq_band_6, 320, false, 6, {31, 63, 95, 127, 159, 191} }
};

const size_t dm_easy_mesh_t::m_e4_table_size = sizeof(dm_easy_mesh_t::m_e4_table) / sizeof(dm_easy_mesh_t::m_e4_table[0]);

int dm_easy_mesh_t::get_beaconchannel_by_bandwidth(int center_channel, int bandwidth)
{
    switch(bandwidth) {
        case BANDWIDTH_20MHZ:
            return center_channel;
        case BANDWIDTH_40MHZ:
            return center_channel - 2;
        case BANDWIDTH_80MHZ:
            return center_channel - 6;
        case BANDWIDTH_160MHZ:
            return center_channel - 14;
        case BANDWIDTH_320MHZ:
            return center_channel - 30;
        default:
            return center_channel; // Return as is for unsupported bandwidth
    }
}

int dm_easy_mesh_t::get_centerchannel_by_bandwidth(int beacon_channel, int bandwidth)
{
    switch (bandwidth) {
        case BANDWIDTH_20MHZ:
            return beacon_channel;
        case BANDWIDTH_40MHZ:
            return beacon_channel + 2;
        case BANDWIDTH_80MHZ:
            return beacon_channel + 6;
        case BANDWIDTH_160MHZ:
            return beacon_channel + 14;
        case BANDWIDTH_320MHZ:
            return beacon_channel + 30;
        default:
            return beacon_channel; // Return as is for unsupported bandwidth
    }
}

int dm_easy_mesh_t::get_centerchannel_by_opclass(int op_class, int channel)
{
    em_printfout("Get centerchannel for opclass:%d,channel:%d\n", op_class, channel);

    // Check if opclass has beacon channel or center channel in e4 table
    // Need to get center channel for opclass rows
    size_t table_size = sizeof(m_e4_table) / sizeof(em_e4_table_t);
    for (size_t i = 0; i < table_size; i++) {
        if (m_e4_table[i].op_class == op_class) {
            if(m_e4_table[i].has_beaconchannel == false)
                return dm_easy_mesh_t::get_centerchannel_by_bandwidth(channel, m_e4_table[i].channel_spacing);
            else
                return channel;//For this OPCLASS, channel is the beacon channel
        }
    }

    em_printfout("No matching op class found for channel %d, returning channel as center channel\n", channel);
    return channel;
}

int dm_easy_mesh_t::get_beaconchannel_by_opclass(int op_class, int channel)
{
    em_printfout("Get beacon channel for opclass:%d,channel:%d\n", op_class, channel);

    // Check if opclass row has beacon channel or center channel in e4 table
    // Get beacon channel for opclass rows with center channel
    size_t table_size = sizeof(m_e4_table) / sizeof(em_e4_table_t);
    for (size_t i = 0; i < table_size; i++) {
        if (m_e4_table[i].op_class == op_class) {
            if (m_e4_table[i].has_beaconchannel == false)
                return dm_easy_mesh_t::get_beaconchannel_by_bandwidth(channel, m_e4_table[i].channel_spacing);
            else
                return channel; //For this OPCLASS, channel is the beacon channel
        }
    }

    em_printfout("No matching op class/channel found for OPCLASS: %d channel: %d\n", op_class, channel);
    // Op class not found, return channel
    return channel;
}

// Function to get frequency band by operating class
em_freq_band_t  dm_easy_mesh_t::get_freq_band_by_op_class(int op_class)
{
	size_t i = 0;
	for (i = 0; i < sizeof(m_e4_table) / sizeof(m_e4_table[0]); ++i) {
		if (m_e4_table[i].op_class == op_class) {
			return m_e4_table[i].band;
		}
	}
    
	return em_freq_band_unknown; // Return invalid if op_class not found
}

std::vector<int>  dm_easy_mesh_t::get_channel_list_by_op_class(int op_class)
{
    size_t i = 0;
    std::vector<int> channels;
    for (i = 0; i < sizeof(m_e4_table) / sizeof(m_e4_table[0]); ++i) {
        if (m_e4_table[i].op_class == op_class) {
            for(int j=0; j < m_e4_table[i].num_channels; j++) {
                channels.push_back(m_e4_table[i].channels[j]);
            }
            return channels;
        }
    }
    return channels;
}

em_bss_info_t *dm_easy_mesh_t::get_bss_info_with_mac(mac_address_t mac)
{
	unsigned int i = 0;

	for (i = 0; i < m_num_bss; i++) {
		if (memcmp(m_bss[i].m_bss_info.bssid.mac, mac, sizeof(mac_address_t)) == 0) {
			return &m_bss[i].m_bss_info;
		}
	}
	return NULL;
}

void dm_easy_mesh_t::create_autoconfig_renew_json_cmd(char* src_mac_addr, char* agent_al_mac, em_freq_band_t freq_band, char* autoconfig_renew_json)
{
    if (src_mac_addr == NULL || agent_al_mac == NULL || autoconfig_renew_json == NULL) {
        throw std::invalid_argument("create_autoconfig_renew_json_cmd: null argument");
    }
    cJSON *root, *renew, *device_list, *radio_list, *current_operating_classes, *class_item;
    int op_class = em_freq_band_24;
    root = cJSON_CreateObject();
    renew = cJSON_CreateObject();
    device_list = cJSON_CreateArray();
    radio_list = cJSON_CreateArray();
    current_operating_classes = cJSON_CreateArray();
    class_item = cJSON_CreateObject();
    cJSON_AddStringToObject(renew, "ID", "OneWifiMesh");
    cJSON_AddNumberToObject(renew, "NumberOfDevices", 1);
    cJSON_AddStringToObject(renew, "TimeStamp", "2019-02-11T06:23:43.743847-08:00");
    cJSON_AddStringToObject(renew, "ControllerID", src_mac_addr);
    switch (freq_band) {
        case em_freq_band_24:
            op_class = EM_MIN_OP_CLASS_24;
            break;
        case em_freq_band_5:
            op_class =  EM_MIN_OP_CLASS_5;
            break;
        case em_freq_band_6:
            op_class = EM_MIN_OP_CLASS_6;
            break;
        default:
            break;
    }
    cJSON_AddNumberToObject(class_item, "Class", op_class);
    cJSON_AddItemToArray(current_operating_classes, class_item);
    cJSON *radio = cJSON_CreateObject();
    cJSON_AddItemToArray(radio_list, radio);
    cJSON_AddItemToObject(radio, "CurrentOperatingClasses", current_operating_classes);
    cJSON *device = cJSON_CreateObject();
    cJSON_AddStringToObject(device, "ID", agent_al_mac);
    cJSON_AddItemToObject(device, "RadioList", radio_list);
    cJSON_AddItemToArray(device_list, device);
    cJSON_AddItemToObject(renew, "DeviceList", device_list);
    cJSON_AddItemToObject(root, "wfa-dataelements:Renew", renew);
    char* tmp = cJSON_Print(root);
    size_t tmp_length = strlen(tmp) + 1;
    snprintf(autoconfig_renew_json, tmp_length, "%s", tmp);
    cJSON_Delete(root);
}

void dm_easy_mesh_t::create_ap_cap_query_json_cmd(char* src_mac_addr, char* agent_al_mac, char* ap_query_json, short msg_id)
{
    if (src_mac_addr == NULL || agent_al_mac == NULL || ap_query_json == NULL) {
        throw std::invalid_argument("create_ap_cap_query_json_cmd: null argument");
    }
    cJSON *root, *query_info, *device_list;
    root = cJSON_CreateObject();
    query_info = cJSON_CreateObject();
    device_list = cJSON_CreateArray();
    cJSON_AddStringToObject(query_info, "ID", "OneWifiMesh");
    cJSON_AddNumberToObject(query_info, "NumberOfDevices", 1);
    cJSON_AddStringToObject(query_info, "TimeStamp", "2019-02-11T06:23:43.743847-08:00");
    cJSON_AddStringToObject(query_info, "ControllerID", src_mac_addr);
    cJSON_AddNumberToObject(query_info, "MsgID", msg_id);
    cJSON *device = cJSON_CreateObject();
    cJSON_AddStringToObject(device, "ID", agent_al_mac);
    cJSON_AddItemToArray(device_list, device);
    cJSON_AddItemToObject(query_info, "DeviceList", device_list);
    cJSON_AddItemToObject(root, "wfa-dataelements:Radiocap", query_info);
    char* tmp = cJSON_Print(root);
    size_t tmp_length = strlen(tmp) + 1;
    snprintf(ap_query_json, tmp_length, "%s", tmp);
    cJSON_Delete(root);
}

void dm_easy_mesh_t::create_client_cap_query_json_cmd(char* src_mac_addr, char* agent_al_mac, char* ap_query_json, short msg_id, char *mac)
{
    if (src_mac_addr == NULL || agent_al_mac == NULL || ap_query_json == NULL || mac == NULL) {
        throw std::invalid_argument("create_client_cap_query_json_cmd: null argument");
    }
    cJSON *root, *query_info, *device_list;
    root = cJSON_CreateObject();
    query_info = cJSON_CreateObject();
    device_list = cJSON_CreateArray();
    cJSON_AddStringToObject(query_info, "ID", "OneWifiMesh");
    cJSON_AddNumberToObject(query_info, "NumberOfDevices", 1);
    cJSON_AddStringToObject(query_info, "TimeStamp", "2019-02-11T06:23:43.743847-08:00");
    cJSON_AddStringToObject(query_info, "ControllerID", src_mac_addr);
    cJSON_AddNumberToObject(query_info, "MsgID", msg_id);
    cJSON_AddStringToObject(query_info, "ClientMac", mac);
    cJSON *device = cJSON_CreateObject();
    cJSON_AddStringToObject(device, "ID", agent_al_mac);
    cJSON_AddItemToArray(device_list, device);
    cJSON_AddItemToObject(query_info, "DeviceList", device_list);
    cJSON_AddItemToObject(root, "wfa-dataelements:Clientcap", query_info);
    char* tmp = cJSON_Print(root);
    size_t tmp_length = strlen(tmp) + 1;
    snprintf(ap_query_json, tmp_length, "%s", tmp);
    cJSON_Delete(root);
}

bool dm_easy_mesh_t::is_ssid_match(const ssid_t &ssid)
{
    em_network_ssid_info_t *info;
    for (unsigned int i = 0; i < m_num_net_ssids; i++) {
        info = &m_network_ssid[i].m_network_ssid_info;
        if (strncmp(info->ssid, ssid, sizeof(info->ssid)) == 0) {
            return true;
        }
    }
    return false;
}

em_network_ssid_info_t *dm_easy_mesh_t::get_network_ssid_info_by_haul_type(em_haul_type_t haul_type)
{
    em_network_ssid_info_t *info;
    unsigned int i, j;
    bool found = false;

    for (i = 0; i < m_num_net_ssids; i++) {
        info = &m_network_ssid[i].m_network_ssid_info;
        //printf("%s:%d: ssid: %s, Number of Hauls: %d Haul Type: %s\n", __func__, __LINE__, info->ssid, info->num_hauls, info->haul_type[0]);
        for (j = 0; j < info->num_hauls; j++) {
            if (info->haul_type[j] == haul_type) {
                found = true;
                break;
            }
        }
        if (found == true) {
            break;
        }
    }

    return (found == true) ? info:NULL;
}

bool dm_easy_mesh_t::get_haul_type_from_ssid(const ssid_t ssid, em_haul_type_t *haul_type)
{
    em_network_ssid_info_t *info;
    unsigned int i;

    if ((ssid == NULL) || (ssid[0] == '\0') || (haul_type == NULL)) {
        return false;
    }

    for (i = 0; i < m_num_net_ssids; i++) {
        info = &m_network_ssid[i].m_network_ssid_info;
        if ((strncmp(info->ssid, ssid, sizeof(ssid_t)) == 0) && (info->num_hauls > 0)) {
            *haul_type = info->haul_type[0];
            return true;
        }
    }

    return false;
}

dm_bss_t *dm_easy_mesh_t::get_bss(mac_address_t radio_mac, mac_address_t bss_mac)
{
    unsigned int i;
    dm_bss_t *bss;

    for (i = 0; i < m_num_bss; i++) {
        bss = &m_bss[i];
        if ((memcmp(bss->m_bss_info.bssid.mac, bss_mac, sizeof(mac_address_t)) == 0) &&
                (memcmp(bss->m_bss_info.ruid.mac, radio_mac, sizeof(mac_address_t)) == 0)) {
			return &m_bss[i];
        }
    }

    return NULL;
}

em_bss_info_t* dm_easy_mesh_t::get_bsta_bss_info()
{
    std::string dev_mac_str = util::mac_to_string(m_device.m_device_info.intf.mac);
    em_printfout("dev_mac:%s, num_bss:%d", dev_mac_str.c_str(), m_num_bss);

    for (unsigned int i = 0; i < m_num_bss; i++) {
        em_bss_info_t *bsta_info = this->get_bss_info(i);
        if (!bsta_info) continue;
        // Skip if not backhaul
        if (bsta_info->id.haul_type != em_haul_type_backhaul) {
            continue;
        }

        if (bsta_info->vap_mode != em_vap_mode_sta) {
            continue;
        }
        auto radio = this->get_radio(bsta_info->ruid.mac);
        if (!radio) continue;
        em_printfout("radio_mac:%s backhaul bss_mac:%s radio enabled:%d sta_info enabled:%d",
            util::mac_to_string(bsta_info->ruid.mac).c_str(),
            util::mac_to_string(bsta_info->id.bssid).c_str(),
            radio->m_radio_info.enabled, bsta_info->enabled);
        if (!radio->m_radio_info.enabled || !bsta_info->enabled) {
            continue;
        }
        return bsta_info;
    }
    return NULL;
}

em_bss_info_t* dm_easy_mesh_t::get_associated_bsta_bss_info()
{
    for (unsigned int i = 0; i < m_num_bss; i++) {
        em_bss_info_t *bsta_info = this->get_bss_info(i);
        if (!bsta_info) continue;
        if (bsta_info->id.haul_type != em_haul_type_backhaul || bsta_info->vap_mode != em_vap_mode_sta) {
            continue;
        }
        if (memcmp(bsta_info->bssid.mac, ZERO_MAC_ADDR, sizeof(mac_address_t)) == 0) {
            continue;
        }
        auto radio = this->get_radio(bsta_info->ruid.mac);
        if (!radio || !radio->m_radio_info.enabled || !bsta_info->enabled) {
            continue;
        }
        return bsta_info;
    }
    return get_bsta_bss_info();
}

em_bss_info_t* dm_easy_mesh_t::get_backhaul_bss_info()
{
    for (unsigned int i = 0; i < m_num_bss; i++) {
        em_bss_info_t *bss = this->get_bss_info(i);
        if (!bss) continue;
        if (bss->id.haul_type != em_haul_type_backhaul){
            continue;
        }
        if (bss->vap_mode != em_vap_mode_ap) {
            continue;
        }
        auto radio = this->get_radio(bss->ruid.mac);
        if (!radio) continue;
        if (!radio->m_radio_info.enabled || !bss->enabled) {
            continue;
        }
        return bss;
    }
    return NULL;
}


em_op_class_info_t* dm_easy_mesh_t::get_opclass_info_for_bss(mac_address_t bssid, unsigned int* op_class) {
    for (unsigned int opclass_idx = 0; opclass_idx < m_num_opclass; opclass_idx++) {
        em_op_class_info_t* op_class_info = &m_op_class[opclass_idx].m_op_class_info;

        if (memcmp(bssid, op_class_info->id.ruid, ETH_ALEN) != 0) {
            // Didn't find the RUID in the op classes, so skip this BSS
            continue;
        }
        if (op_class != NULL) {
            if (op_class_info->op_class != *op_class) {
                // The op class doesn't match the one we want
                continue;
            }
        }
        // `m_op_class_info.channel` is almost always 0 for some reason so it's not used here
        
        // Found a matching bss_info for frequency
        return op_class_info;
    }
    return NULL;
}

em_sta_info_t *dm_easy_mesh_t::get_first_sta_info(em_target_sta_map_t target)
{
    hash_map_t *map;
    dm_sta_t *sta = NULL;

    if (target == em_target_sta_map_assoc) {
        map = m_sta_assoc_map;
    } else if (target == em_target_sta_map_disassoc) {
        map = m_sta_dassoc_map;
    } else {
        map = m_sta_map;
    }

    sta = static_cast<dm_sta_t *> (hash_map_get_first(map));
    if (sta == NULL) {
        return NULL;
    }

    return &sta->m_sta_info;
}

em_sta_info_t *dm_easy_mesh_t::get_next_sta_info(em_sta_info_t *info, em_target_sta_map_t target)
{
    hash_map_t *map;
    dm_sta_t *sta = NULL;
    bool match_found = false;

    if (target == em_target_sta_map_assoc) {
        map = m_sta_assoc_map;
    } else if (target == em_target_sta_map_disassoc) {
        map = m_sta_dassoc_map;
    } else {
        map = m_sta_map;
    }

    sta = static_cast<dm_sta_t *> (hash_map_get_first(map));
    while ((sta != NULL) && (match_found == false)) {
        if (&sta->m_sta_info == info) {
            match_found = true;
        }

        sta = static_cast<dm_sta_t *> (hash_map_get_next(map, sta));
    }

    if (match_found == false) {
        return NULL;
    }

    if (sta == NULL) {
        return NULL;
    }

    return &sta->m_sta_info;
}

bool dm_easy_mesh_t::has_at_least_one_associated_sta()
{
    dm_sta_t *sta;

    sta = static_cast<dm_sta_t *> (hash_map_get_first(m_sta_map));
    while (sta != NULL) {
        if (sta->m_sta_info.associated == true) {
            return true;
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(m_sta_map, sta));
    }

    return false;
}

bool dm_easy_mesh_t::has_capable_op_class(const mac_address_t ruid, unsigned char op_class)
{
    for (unsigned int i = 0; i < m_num_opclass; i++) {
        em_op_class_info_t *oci = &m_op_class[i].m_op_class_info;
        if ((oci->id.type == em_op_class_type_capability) && (oci->op_class == op_class) &&
                (memcmp(oci->id.ruid, ruid, sizeof(mac_address_t)) == 0)) {
            return true;
        }
    }
    return false;
}

unsigned int dm_easy_mesh_t::get_unassoc_sta_metrics(const mac_address_t ruid, em_unassoc_sta_metric_entry_t *entries[], unsigned int max)
{
    unsigned int count = 0;

    for (unsigned int i = 0; (i < m_num_unassoc_sta_metrics) && (count < max); i++) {
        if (has_capable_op_class(ruid, m_unassoc_sta_metrics[i].op_class)) {
            entries[count++] = &m_unassoc_sta_metrics[i];
        }
    }
    return count;
}

bool dm_easy_mesh_t::is_sta_associated(bssid_t bssid, mac_address_t sta_mac)
{
    dm_sta_t *sta = find_sta(sta_mac, bssid);
    return (sta != NULL) && sta->m_sta_info.associated;
}

dm_sta_t *dm_easy_mesh_t::find_sta(const mac_address_t sta_mac, const bssid_t bssid, em_target_sta_map_t target)
{
    dm_sta_t *sta;
    hash_map_t *map = target == em_target_sta_map_assoc ? m_sta_assoc_map :
        (target == em_target_sta_map_disassoc ? m_sta_dassoc_map : m_sta_map);

    sta = static_cast<dm_sta_t *> (hash_map_get_first(map));
    while (sta != NULL) {
        if ((memcmp(sta->m_sta_info.id, sta_mac, sizeof(mac_address_t)) == 0) &&
                        (memcmp(sta->m_sta_info.bssid, bssid, sizeof(mac_address_t)) == 0)) {
            return sta;
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(map, sta));
    }

    return NULL;
}

dm_sta_t *dm_easy_mesh_t::find_sta_by_reported_mac(mac_address_t sta_mac, bssid_t bssid)
{
    dm_sta_t *sta = find_sta(sta_mac, bssid);
    mac_address_t mld_mac;
    bool found = false;

    if (sta != NULL) {
        return sta;
    }

    /* sta_mac may be the Affiliated STA MAC of an MLD client: resolve it to the Client MLD MAC.
     * The MLD table is replaced by handle_sta_mld_update() on another thread. */
    {
        std::lock_guard<std::mutex> lock(m_sta_map_mutex);
        for (unsigned int i = 0; !found && i < m_num_assoc_sta_mld && i < EM_MAX_ASSOC_STA_MLD; i++) {
            em_assoc_sta_mld_info_t *info = m_assoc_sta_mld[i].get_assoc_sta_mld_info();
            for (unsigned int j = 0; j < info->num_affiliated_sta && j < EM_MAX_AP_MLD; j++) {
                if ((memcmp(info->affiliated_sta[j].link_addr, sta_mac, sizeof(mac_address_t)) == 0) &&
                        (memcmp(info->affiliated_sta[j].bssid, bssid, sizeof(mac_address_t)) == 0)) {
                    memcpy(mld_mac, info->mac_addr, sizeof(mac_address_t));
                    found = true;
                    break;
                }
            }
        }
    }

    return found ? find_sta(mld_mac, bssid) : NULL;
}

dm_sta_t *dm_easy_mesh_t::find_sta(mac_address_t sta_mac)
{
    for (unsigned int i = 0; i < get_num_bss(); i++) {
        auto *bss = get_bss_info(i);
        if (bss == NULL) {
            continue;
        }

        auto *sta = find_sta(sta_mac, bss->bssid.mac);
        if (sta != NULL) {
            return sta;
        }
    }
    return NULL;
}

dm_sta_t *dm_easy_mesh_t::find_affiliated_sta(em_assoc_sta_mld_info_t *assoc_sta_mld_info, em_affiliated_sta_info_t *affiliated_sta)
{
    if (assoc_sta_mld_info == NULL || affiliated_sta == NULL) {
        return NULL;
    }

    // OneWifi keys per-link STA rows by the Client MLD MAC and the link BSSID.
    return find_sta(assoc_sta_mld_info->mac_addr, affiliated_sta->bssid);
}

bool dm_easy_mesh_t::copy_affiliated_sta(em_assoc_sta_mld_info_t *assoc_sta_mld_info, em_affiliated_sta_info_t *affiliated_sta, dm_sta_t *snapshot)
{
    dm_sta_t *sta = NULL;
    std::lock_guard<std::mutex> lock(m_sta_map_mutex);

    if (snapshot == NULL) {
        return false;
    }

    sta = find_affiliated_sta(assoc_sta_mld_info, affiliated_sta);
    if (sta == NULL) {
        return false;
    }

    dm_sta_t::copy_sta_info(&snapshot->m_sta_info, &sta->m_sta_info);

    return true;
}

dm_sta_t *dm_easy_mesh_t::find_affiliated_sta_by_link_addr(const mac_address_t link_addr, const bssid_t *bssid,
    em_target_sta_map_t target)
{
    dm_sta_t *sta = NULL;
    em_assoc_sta_mld_info_t *assoc_sta_mld = NULL;
    em_affiliated_sta_info_t *affiliated_sta = NULL;
    unsigned int i, j;

    // A Client MLD reports its Affiliated STAs by link MAC; the row is keyed by the Client MLD MAC
    for (i = 0; sta == NULL && i < m_num_assoc_sta_mld; i++) {
        assoc_sta_mld = &m_assoc_sta_mld[i].m_assoc_sta_mld_info;
        for (j = 0; j < assoc_sta_mld->num_affiliated_sta; j++) {
            affiliated_sta = &assoc_sta_mld->affiliated_sta[j];
            if (memcmp(affiliated_sta->link_addr, link_addr, sizeof(mac_address_t)) != 0 ||
                    (bssid != NULL && memcmp(affiliated_sta->bssid, *bssid, sizeof(bssid_t)) != 0)) {
                continue;
            }

            sta = find_sta(assoc_sta_mld->mac_addr, affiliated_sta->bssid, target);
            if (sta != NULL) {
                break;
            }
        }
    }

    return sta;
}

bool dm_easy_mesh_t::apply_sta_link_metrics(mac_address_t link_addr,
    const em_assoc_link_metrics_t &metrics, dm_sta_t *snapshot)
{
    bssid_t bssid;
    dm_sta_t *sta = NULL;
    bool updated = false;
    em_target_sta_map_t targets[] = {em_target_sta_map_consolidated, em_target_sta_map_assoc};
    std::lock_guard<std::mutex> lock(m_sta_map_mutex);

    memcpy(bssid, metrics.bssid, sizeof(bssid));
    for (auto target : targets) {
        sta = find_sta(link_addr, bssid, target);
        if (sta == NULL) {
            sta = find_affiliated_sta_by_link_addr(link_addr, &bssid, target);
        }
        if (sta == NULL) {
            continue;
        }

        sta->m_sta_info.est_dl_rate = ntohl(metrics.est_mac_data_rate_dl);
        sta->m_sta_info.est_ul_rate = ntohl(metrics.est_mac_data_rate_ul);
        sta->m_sta_info.rcpi = metrics.rcpi;
        if (!updated && snapshot != NULL) {
            dm_sta_t::copy_sta_info(&snapshot->m_sta_info, &sta->m_sta_info);
        }
        updated = true;
    }

    return updated;
}

bool dm_easy_mesh_t::apply_sta_link_metrics(mac_address_t link_addr,
    const em_assoc_ext_link_metrics_t &metrics)
{
    bssid_t bssid;
    dm_sta_t *sta = NULL;
    bool updated = false;
    em_target_sta_map_t targets[] = {em_target_sta_map_consolidated, em_target_sta_map_assoc};
    std::lock_guard<std::mutex> lock(m_sta_map_mutex);

    memcpy(bssid, metrics.bssid, sizeof(bssid));
    for (auto target : targets) {
        sta = find_sta(link_addr, bssid, target);
        if (sta == NULL) {
            sta = find_affiliated_sta_by_link_addr(link_addr, &bssid, target);
        }
        if (sta == NULL) {
            continue;
        }

        sta->m_sta_info.last_dl_rate = ntohl(metrics.last_data_dl_rate);
        sta->m_sta_info.last_ul_rate = ntohl(metrics.last_data_ul_rate);
        sta->m_sta_info.util_rx = ntohl(metrics.util_receive);
        sta->m_sta_info.util_tx = ntohl(metrics.util_transmit);
        updated = true;
    }

    return updated;
}

dm_sta_t *dm_easy_mesh_t::get_first_sta(mac_address_t sta_mac)
{
    dm_sta_t *sta;

    sta = static_cast<dm_sta_t *> (hash_map_get_first(m_sta_map));
    while (sta != NULL) {
        if (memcmp(sta->m_sta_info.id, sta_mac, sizeof(mac_address_t)) == 0) {
            return sta;
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(m_sta_map, sta));
    }

    return NULL;
}

dm_sta_t *dm_easy_mesh_t::get_next_sta(mac_address_t sta_mac, dm_sta_t *psta)
{
    dm_sta_t *sta;
    bool return_next = false;

    sta = static_cast<dm_sta_t *> (hash_map_get_first(m_sta_map));
    while (sta != NULL) {
        if ((return_next == true) && (memcmp(sta->m_sta_info.id, sta_mac, sizeof(mac_address_t)) == 0)) {
            return sta;
        }
        if (sta == psta) {
            return_next = true;
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(m_sta_map, sta));
    }

    return NULL;
}

em_sta_info_t *dm_easy_mesh_t::get_sta_info(mac_address_t sta_mac, bssid_t bssid, mac_address_t ruid, em_target_sta_map_t target)
{
    hash_map_t *map;
    dm_sta_t *sta = NULL;
    const char	*map_str;
    mac_addr_str_t radio_str, bss_str, sta_str;
    em_long_string_t key = {0};

    if (target == em_target_sta_map_assoc) {
        map = m_sta_assoc_map;
        map_str = "Assoc Map";
    } else if (target == em_target_sta_map_disassoc) {
        map = m_sta_dassoc_map;
        map_str = "Disssoc Map";
    } else {
        map = m_sta_map;
        map_str = "Consolidated Map";
    }

    dm_easy_mesh_t::macbytes_to_string(sta_mac, sta_str);
    dm_easy_mesh_t::macbytes_to_string(bssid, bss_str);
    dm_easy_mesh_t::macbytes_to_string(ruid, radio_str);

    snprintf(key, sizeof(em_long_string_t), "%s@%s@%s", sta_str, bss_str, radio_str);
    printf("%s:%d: key=%s\n", __func__, __LINE__,key);
    sta = static_cast<dm_sta_t *> (hash_map_get(map, key));
    if (sta == NULL) {
        printf("%s:%d: sta: %s not found in %s\n", __func__, __LINE__, sta_str, map_str);
        return NULL;
    }

    printf("%s:%d: sta: %s found in %s\n", __func__, __LINE__, sta_str, map_str);
    return &sta->m_sta_info;
}

em_sta_info_t *dm_easy_mesh_t::get_sta_info_on_radio(const mac_address_t sta_mac, const mac_address_t ruid, em_target_sta_map_t target)
{
    hash_map_t *map;
    dm_sta_t *sta;

    if (target == em_target_sta_map_assoc) {
        map = m_sta_assoc_map;
    } else if (target == em_target_sta_map_disassoc) {
        map = m_sta_dassoc_map;
    } else {
        map = m_sta_map;
    }

    sta = static_cast<dm_sta_t *> (hash_map_get_first(map));
    while (sta != NULL) {
        if ((memcmp(sta->m_sta_info.id, sta_mac, sizeof(mac_address_t)) == 0) &&
            (memcmp(sta->m_sta_info.radiomac, ruid, sizeof(mac_address_t)) == 0)) {
            return &sta->m_sta_info;
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(map, sta));
    }

    return NULL;
}

void dm_easy_mesh_t::put_sta_info(em_sta_info_t *sta_info, em_target_sta_map_t target)
{
    hash_map_t *map;
    const char	*map_str;
    mac_addr_str_t radio_str, bss_str, sta_str;
    em_2xlong_string_t key;

    if (target == em_target_sta_map_assoc) {
        map = m_sta_assoc_map;
        map_str = "Assoc Map";
    } else if (target == em_target_sta_map_disassoc) {
        map = m_sta_dassoc_map;
        map_str = "Disssoc Map";
    } else {
        map = m_sta_map;
        map_str = "Consolidated Map";
    }

    dm_easy_mesh_t::macbytes_to_string(sta_info->id, sta_str);
    if (get_sta_info(sta_info->id, sta_info->bssid, sta_info->radiomac, target) != NULL) {
        printf("%s:%d: sta: %s already exists in %s\n", __func__, __LINE__, sta_str, map_str);
        return;
    }

    dm_easy_mesh_t::macbytes_to_string(sta_info->bssid, bss_str);
    dm_easy_mesh_t::macbytes_to_string(sta_info->radiomac, radio_str);

    snprintf(key, sizeof(em_2xlong_string_t), "%s@%s@%s", sta_str, bss_str, radio_str);
    printf("%s:%d: Put sta key=%s\n", __func__, __LINE__,key);

    hash_map_put(map, strdup(key), new dm_sta_t(sta_info));
}

int dm_easy_mesh_t::get_num_bss_for_associated_sta(mac_address_t sta_mac)
{
    std::lock_guard<std::mutex> lock(m_sta_map_mutex);
    dm_sta_t *sta;
    int num_bssids = 0;

    sta = static_cast<dm_sta_t *> (hash_map_get_first(m_sta_map));
    while (sta != NULL) {
        if (memcmp(sta->m_sta_info.id, sta_mac, sizeof(mac_address_t)) == 0) {
            num_bssids++;
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(m_sta_map, sta));
    }

    return num_bssids;
}

bool dm_easy_mesh_t::is_sta_mld(mac_address_t sta_mac)
{
    return (find_assoc_sta_mld_info(sta_mac) != NULL);
}

em_assoc_sta_mld_info_t *dm_easy_mesh_t::find_assoc_sta_mld_info(const mac_address_t sta_mld_mac)
{
    for (unsigned int i = 0; i < m_num_assoc_sta_mld; i++) {
        if (memcmp(sta_mld_mac, m_assoc_sta_mld[i].m_assoc_sta_mld_info.mac_addr, sizeof(mac_address_t)) == 0) {
            return &m_assoc_sta_mld[i].m_assoc_sta_mld_info;
        }
    }

    return NULL;
}

void dm_easy_mesh_t::clone_hash_maps(dm_easy_mesh_t& obj)
{
    mac_addr_str_t  sta_mac_str, bss_mac_str, radio_mac_str;
    dm_sta_t *sta;
    em_long_string_t key;

    sta = static_cast<dm_sta_t *> (hash_map_get_first(m_sta_map));
    while (sta != NULL) {
        macbytes_to_string(sta->m_sta_info.id, sta_mac_str);
        macbytes_to_string(sta->m_sta_info.bssid, bss_mac_str);
        macbytes_to_string(sta->m_sta_info.radiomac, radio_mac_str);
        snprintf(key, sizeof(em_long_string_t), "%s@%s@%s", sta_mac_str, bss_mac_str, radio_mac_str);
        // deep copy: each data model's deinit() deletes its own values
        delete static_cast<dm_sta_t *> (hash_map_remove(obj.m_sta_map, key));
        hash_map_put(obj.m_sta_map, strdup(key), new dm_sta_t(*sta));
        sta = static_cast<dm_sta_t *> (hash_map_get_next(m_sta_map, sta));
    }

    sta = static_cast<dm_sta_t *> (hash_map_get_first(m_sta_assoc_map));
    while (sta != NULL) {
        macbytes_to_string(sta->m_sta_info.id, sta_mac_str);
        macbytes_to_string(sta->m_sta_info.bssid, bss_mac_str);
        macbytes_to_string(sta->m_sta_info.radiomac, radio_mac_str);
        snprintf(key, sizeof(em_long_string_t), "%s@%s@%s", sta_mac_str, bss_mac_str, radio_mac_str);
        delete static_cast<dm_sta_t *> (hash_map_remove(obj.m_sta_assoc_map, key));
        hash_map_put(obj.m_sta_assoc_map, strdup(key), new dm_sta_t(*sta));
        sta = static_cast<dm_sta_t *> (hash_map_get_next(m_sta_assoc_map, sta));
    }

    sta = static_cast<dm_sta_t *> (hash_map_get_first(m_sta_dassoc_map));
    while (sta != NULL) {
        macbytes_to_string(sta->m_sta_info.id, sta_mac_str);
        macbytes_to_string(sta->m_sta_info.bssid, bss_mac_str);
        macbytes_to_string(sta->m_sta_info.radiomac, radio_mac_str);
        snprintf(key, sizeof(em_long_string_t), "%s@%s@%s", sta_mac_str, bss_mac_str, radio_mac_str);
        delete static_cast<dm_sta_t *> (hash_map_remove(obj.m_sta_dassoc_map, key));
        hash_map_put(obj.m_sta_dassoc_map, strdup(key), new dm_sta_t(*sta));
        sta = static_cast<dm_sta_t *> (hash_map_get_next(m_sta_dassoc_map, sta));
    }
}

void dm_easy_mesh_t::deinit()
{
    dm_sta_t *sta = NULL;
    dm_sta_t *tmp_sta = NULL;
    dm_policy_t	*policy = NULL;
    dm_policy_t	*tmp_policy = NULL;
    dm_scan_result_t	*res = NULL;
    dm_scan_result_t	*tmp_res = NULL;
    em_2xlong_string_t key;
    mac_addr_str_t dev_mac_str, radio_mac_str, bss_mac_str, sta_mac_str, scanner_mac_str;

    //destroy elements of m_scan_result_map
    if (m_scan_result_map != NULL) {
        res = static_cast<dm_scan_result_t *> (hash_map_get_first(m_scan_result_map));
        while (res != NULL) {
            tmp_res = res;
            res = static_cast<dm_scan_result_t *> (hash_map_get_next(m_scan_result_map, res));

            dm_easy_mesh_t::macbytes_to_string(tmp_res->m_scan_result.id.dev_mac, dev_mac_str);
            dm_easy_mesh_t::macbytes_to_string(tmp_res->m_scan_result.id.scanner_mac, scanner_mac_str);

            snprintf(key, sizeof(em_2xlong_string_t), "%s@%s@%s@%d@%d@%d", tmp_res->m_scan_result.id.net_id, dev_mac_str, scanner_mac_str,
                tmp_res->m_scan_result.id.op_class, tmp_res->m_scan_result.id.channel, tmp_res->m_scan_result.id.scanner_type);
            // hash_map_remove frees only the map node and returns the value
            delete static_cast<dm_scan_result_t *> (hash_map_remove(m_scan_result_map, key));
        }

        hash_map_destroy(m_scan_result_map);
        m_scan_result_map = NULL;
    }

    //destroy elements of m_sta_map
    if (m_sta_map != NULL) {
        sta = static_cast<dm_sta_t *> (hash_map_get_first(m_sta_map));
        while (sta != NULL) {
            tmp_sta = sta;
            sta = static_cast<dm_sta_t *> (hash_map_get_next(m_sta_map, sta));

            dm_easy_mesh_t::macbytes_to_string(tmp_sta->m_sta_info.id, sta_mac_str);
            dm_easy_mesh_t::macbytes_to_string(tmp_sta->m_sta_info.bssid, bss_mac_str);
            dm_easy_mesh_t::macbytes_to_string(tmp_sta->m_sta_info.radiomac, radio_mac_str);
            snprintf(key, sizeof(em_long_string_t), "%s@%s@%s", sta_mac_str, bss_mac_str, radio_mac_str);

            delete static_cast<dm_sta_t *> (hash_map_remove(m_sta_map, key));
        }
        hash_map_destroy(m_sta_map);
        m_sta_map = NULL;
    }
    sta = NULL;

    //destroy elements of m_policy_map
    if (m_policy_map != NULL) {
	    policy = static_cast<dm_policy_t *>(hash_map_get_first(m_policy_map));
	    while (policy != NULL) {
		    tmp_policy = policy;
		    policy = static_cast<dm_policy_t *>(hash_map_get_next(m_policy_map, policy));

		    dm_easy_mesh_t::get_policy_key(tmp_policy->m_policy.id, key, sizeof(key));
		    if ((tmp_policy = static_cast<dm_policy_t *>(hash_map_remove(m_policy_map, key))) != NULL) {
			    delete tmp_policy;
		    }
	    }
	    hash_map_destroy(m_policy_map);
	    m_policy_map = NULL;
    }

    //destroy elements of m_ap_mld_map
    if (m_ap_mld_map != NULL) {
        dm_ap_mld_t *ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_first(m_ap_mld_map));
        while (ap_mld != NULL) {
            dm_ap_mld_t *tmp_ap_mld = ap_mld;
            ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_next(m_ap_mld_map, ap_mld));

            dm_easy_mesh_t::get_ap_mld_key(get_agent_al_interface_mac(), tmp_ap_mld->m_ap_mld_info.haul_type, key, sizeof(key));
            delete static_cast<dm_ap_mld_t *> (hash_map_remove(m_ap_mld_map, key));
        }
        hash_map_destroy(m_ap_mld_map);
        m_ap_mld_map = NULL;
    }

    if (m_sta_assoc_map != NULL) {
        sta = static_cast<dm_sta_t *> (hash_map_get_first(m_sta_assoc_map));
        while (sta != NULL)
        {
            tmp_sta = sta;
            sta = static_cast<dm_sta_t *> (hash_map_get_next(m_sta_assoc_map, sta));
            dm_easy_mesh_t::macbytes_to_string(tmp_sta->m_sta_info.id, sta_mac_str);
            dm_easy_mesh_t::macbytes_to_string(tmp_sta->m_sta_info.bssid, bss_mac_str);
            dm_easy_mesh_t::macbytes_to_string(tmp_sta->m_sta_info.radiomac, radio_mac_str);
            snprintf(key, sizeof(em_long_string_t), "%s@%s@%s", sta_mac_str, bss_mac_str, radio_mac_str);
            delete static_cast<dm_sta_t *> (hash_map_remove(m_sta_assoc_map, key));
        }
        hash_map_destroy(m_sta_assoc_map);
        m_sta_assoc_map = NULL;
    }
    sta = NULL;

    if (m_sta_dassoc_map != NULL) {
        sta = static_cast<dm_sta_t *> (hash_map_get_first(m_sta_dassoc_map));
        while (sta != NULL)
        {
            tmp_sta = sta;
            sta = static_cast<dm_sta_t *> (hash_map_get_next(m_sta_dassoc_map, sta));

            dm_easy_mesh_t::macbytes_to_string(tmp_sta->m_sta_info.id, sta_mac_str);
            dm_easy_mesh_t::macbytes_to_string(tmp_sta->m_sta_info.bssid, bss_mac_str);
            dm_easy_mesh_t::macbytes_to_string(tmp_sta->m_sta_info.radiomac, radio_mac_str);
            snprintf(key, sizeof(em_long_string_t), "%s@%s@%s", sta_mac_str, bss_mac_str, radio_mac_str);

            delete static_cast<dm_sta_t *> (hash_map_remove(m_sta_dassoc_map, key));
        }
        hash_map_destroy(m_sta_dassoc_map);
        m_sta_dassoc_map = NULL;
    }
    sta = NULL;
    if (m_wifi_data != nullptr) {
        free(m_wifi_data);
        m_wifi_data = nullptr;
    }
}


void dm_easy_mesh_t::set_policy(dm_policy_t policy)
{
	dm_policy_t *ppolicy;
	em_2xlong_string_t key;

	if (m_policy_map == NULL) {
		m_policy_map = hash_map_create();
		if (m_policy_map == NULL) {
			em_printfout("Failed to create policy map\n");
			return;
		}
	}

	memcpy(policy.m_policy.id.dev_mac, m_device.m_device_info.intf.mac,sizeof(mac_address_t));
	//Fetch the key from the incoming policy
	dm_easy_mesh_t::get_policy_key(policy.m_policy.id, key, sizeof(key));

	ppolicy = static_cast<dm_policy_t *> (hash_map_get(m_policy_map, key));

	if (ppolicy == NULL) {
		if (hash_map_count(m_policy_map) >= EM_MAX_POLICIES) {
			em_printfout("set_policy: maximum policy count (%u) reached, rejecting key=%s type=%d", static_cast<unsigned int>(EM_MAX_POLICIES), key, policy.m_policy.id.type);
			return;
		}
		em_printfout("set_policy: inserting NEW policy key=%s type=%d", key, policy.m_policy.id.type);
		ppolicy = new dm_policy_t(); //Heap allocation
		hash_map_put(m_policy_map, strdup(key), ppolicy); //Load the address into the hashmap
	} else {
		em_printfout("set_policy: updating EXISTING policy key=%s type=%d", key, policy.m_policy.id.type);
	}

	//Filling the values in the memory which is present in hash_map. Need to remove the memory once the node gets deleted
	memcpy(&ppolicy->m_policy, &policy.m_policy, sizeof(em_policy_t));
}

void dm_easy_mesh_t::set_channels_list(dm_op_class_t op_class[], unsigned int num)
{
	unsigned int i, j;
	bool match_found = false;
	dm_op_class_t *oclass, *poclass;
	mac_address_t null_mac = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

	for (i = 0; i < num; i++) {
		oclass = &op_class[i];
		// first check if the op class types have the right ruid
		if (((oclass->m_op_class_info.id.type == em_op_class_type_anticipated) || 
				((oclass->m_op_class_info.id.type == em_op_class_type_scan_param))) && 
				(memcmp(oclass->m_op_class_info.id.ruid, null_mac, sizeof(mac_address_t)) == 0)) {
			memcpy(oclass->m_op_class_info.id.ruid, m_device.m_device_info.intf.mac, sizeof(mac_address_t));
		}

		dm_op_class_t *first_invalid = nullptr;
		for (j = 0; j < m_num_opclass; j++) {
			poclass = &m_op_class[j];

			if ((memcmp(oclass->m_op_class_info.id.ruid, poclass->m_op_class_info.id.ruid, sizeof(mac_address_t)) == 0) &&
					(oclass->m_op_class_info.id.type == poclass->m_op_class_info.id.type) &&
					(oclass->m_op_class_info.id.op_class == poclass->m_op_class_info.id.op_class)) {
				match_found = true;
				break;
			}

			/* Track first reusable invalid slot */
			if (!poclass->m_op_class_info.pref_valid && !first_invalid &&
					(oclass->m_op_class_info.id.type == poclass->m_op_class_info.id.type) &&
					(memcmp(oclass->m_op_class_info.id.ruid, poclass->m_op_class_info.id.ruid, sizeof(mac_address_t)) == 0)) {
				first_invalid = poclass;
			}
		}

		if (match_found == true) {
			match_found = false;
			oclass->m_op_class_info.pref_valid = true;
			memcpy(&poclass->m_op_class_info, &oclass->m_op_class_info, sizeof(em_op_class_info_t));
		} else if (first_invalid) {
			oclass->m_op_class_info.pref_valid = true;
			memcpy(&first_invalid->m_op_class_info, &oclass->m_op_class_info, sizeof(em_op_class_info_t));
		} else {
			if (m_num_opclass >= EM_MAX_OPCLASS) {
				em_printfout("Max limit reached for op class entries in datamodel, cannot add more entries\n");
				continue;
			}

			/* Append new entry */
			poclass = &m_op_class[m_num_opclass];
			m_num_opclass++;
			oclass->m_op_class_info.pref_valid = true;
			memcpy(&poclass->m_op_class_info, &oclass->m_op_class_info, sizeof(em_op_class_info_t));
		}
	}
}

void dm_easy_mesh_t::print_op_class_list(dm_easy_mesh_t *dm)
{
	unsigned int i;
	mac_addr_str_t mac_str;

	printf("\n\n");
	for (i = 0; i < dm->m_num_opclass; i++) {
		dm_easy_mesh_t::macbytes_to_string(dm->m_op_class[i].m_op_class_info.id.ruid, mac_str);	
		printf("%s:%d: Index: %d\tMAC: %s\tType: %d\tOp Class:%d\tClass: %d\tChannel:%d\n", __func__, __LINE__, i, mac_str, 
						dm->m_op_class[i].m_op_class_info.id.type, dm->m_op_class[i].m_op_class_info.id.op_class,
						dm->m_op_class[i].m_op_class_info.op_class, dm->m_op_class[i].m_op_class_info.channels[0]);

	}
	printf("\n\n");
}

void dm_easy_mesh_t::remove_bss_by_index(unsigned int index)
{
	unsigned int i;
    
    if (index >= m_num_bss) {
        printf("%s:%d: Invalid Index: %d\n", __func__, __LINE__, index);
        return;
    }
    
    for (i = index; i < m_num_bss - 1; i++) {
		m_bss[i] = m_bss[i + 1];
    }
    
    m_num_bss--;
}

dm_bss_t *dm_easy_mesh_t::find_matching_bss(em_bss_id_t *id)
{
	unsigned int i;
	dm_bss_t *bss;

	for (i = 0; i < m_num_bss; i++) {
		bss = &m_bss[i];

		if ((strncmp(bss->m_bss_info.id.net_id, id->net_id, strlen(id->net_id)) == 0) &&
				(memcmp(bss->m_bss_info.id.dev_mac, id->dev_mac, sizeof(mac_address_t)) == 0) &&
				(memcmp(bss->m_bss_info.id.ruid, id->ruid, sizeof(mac_address_t)) == 0) &&
			    (memcmp(bss->m_bss_info.id.bssid, id->bssid, sizeof(mac_address_t)) == 0) &&
                (memcmp(&(bss->m_bss_info.id.haul_type), &(id->haul_type), sizeof(em_haul_type_t)) == 0)) {
            return bss;
		}
	}	

	return NULL;
}

dm_scan_result_t *dm_easy_mesh_t::create_new_scan_result(em_scan_result_id_t *id)
{
	dm_scan_result_t *res, scan_result;
	em_2xlong_string_t key;
	mac_addr_str_t  dev_mac_str, scanner_mac_str;

	if (id == nullptr) {
		return nullptr;
	}

	memcpy(&scan_result.m_scan_result.id, id, sizeof(em_scan_result_id_t));

	res = new dm_scan_result_t(scan_result);

    dm_easy_mesh_t::macbytes_to_string(id->dev_mac, dev_mac_str);
    dm_easy_mesh_t::macbytes_to_string(id->scanner_mac, scanner_mac_str);

	snprintf(key, sizeof(em_2xlong_string_t), "%s@%s@%s@%d@%d@%d", res->m_scan_result.id.net_id, dev_mac_str, scanner_mac_str,
                    res->m_scan_result.id.op_class, res->m_scan_result.id.channel, res->m_scan_result.id.scanner_type);

	hash_map_put(m_scan_result_map, strdup(key), res);

	return res;
}

dm_scan_result_t *dm_easy_mesh_t::get_scan_result(unsigned int index)
{
	dm_scan_result_t *res;
	unsigned int i = 0;

	res = static_cast<dm_scan_result_t *> (hash_map_get_first(m_scan_result_map));
	while (res != NULL) {
		if (i == index) {
			return res;
		}
		i++;
		res = static_cast<dm_scan_result_t *> (hash_map_get_next(m_scan_result_map, res));
	}

	return NULL;
}

dm_scan_result_t *dm_easy_mesh_t::find_matching_scan_result(em_scan_result_id_t *id)
{
    	dm_scan_result_t *res;
	res = static_cast<dm_scan_result_t *> (hash_map_get_first(m_scan_result_map));
	while (res != NULL) {
        if ((strncmp(res->m_scan_result.id.net_id, id->net_id, strlen(id->net_id)) == 0) &&
                (memcmp(res->m_scan_result.id.dev_mac, id->dev_mac, sizeof(mac_address_t)) == 0) &&
                (memcmp(res->m_scan_result.id.scanner_mac, id->scanner_mac, sizeof(mac_address_t)) == 0) &&
                (res->m_scan_result.id.op_class == id->op_class) &&
                (res->m_scan_result.id.channel == id->channel) &&
                (res->m_scan_result.id.scanner_type == id->scanner_type)) {
            return res;
        }

		res = static_cast<dm_scan_result_t *> (hash_map_get_next(m_scan_result_map, res));
	}    

    return NULL;
}

void dm_easy_mesh_t::update_scan_results(em_scan_result_t *scan_result)
{
    const char *netid = "OneWifiMesh";

    em_scan_result_id_t *id = &scan_result->id;

    strncpy(id->net_id, netid, strlen(netid) + 1);
	memcpy(id->dev_mac, get_agent_al_interface_mac(), sizeof(mac_address_t));
    id->scanner_type = em_scanner_type_radio;

    dm_scan_result_t *res = find_matching_scan_result(id);

    if (res) {
        *res->get_scan_result() = *scan_result;
    } else {
        printf("%s:%d creating new scan result\n", __func__, __LINE__);
        res = create_new_scan_result(id);
        *res->get_scan_result() = *scan_result;
    }
}

const em_mlo_policy_t *dm_easy_mesh_t::get_mlo_policy(em_haul_type_t haul) const
{
    if ((haul != em_haul_type_fronthaul) && (haul != em_haul_type_backhaul)) {
        return NULL;
    }

    return &m_mlo_policy[haul];
}

em_ap_mld_info_t *dm_easy_mesh_t::get_ap_mld_frm_haul_type(em_haul_type_t haul_type)
{
    dm_ap_mld_t *dm_ap_mld;

    if (haul_type >= em_haul_type_max) {
        return NULL;
    }

    // AP MLD map is keyed by AL MAC + haul type
    dm_ap_mld = get_ap_mld(get_agent_al_interface_mac(), haul_type);

    return (dm_ap_mld != NULL) ? &dm_ap_mld->m_ap_mld_info : NULL;
}

unsigned int dm_easy_mesh_t::get_num_ap_mld(void *dm)
{
    if (dm == NULL) {
        return 0;
    }

    return static_cast<dm_easy_mesh_t *>(dm)->get_num_ap_mld();
}

void dm_easy_mesh_t::get_ap_mld_key(mac_address_t al_mac, em_haul_type_t haul_type, char *key, size_t sz)
{
    if (key == NULL || sz == 0) {
        return;
    }

    mac_addr_str_t al_mac_str;
    em_string_t haul_str;
    if (al_mac == NULL || haul_type < em_haul_type_fronthaul || haul_type >= em_haul_type_max) {
        key[0] = '\0';
        return;
    }
    dm_easy_mesh_t::macbytes_to_string(al_mac, al_mac_str);
    dm_network_ssid_t::haul_type_to_string(haul_type, haul_str);
    snprintf(key, sz, "%s@%s", al_mac_str, haul_str);
}

dm_ap_mld_t *dm_easy_mesh_t::get_ap_mld(mac_address_t al_mac, em_haul_type_t haul_type)
{
    em_long_string_t key;

    if (m_ap_mld_map == NULL || al_mac == NULL) {
        return NULL;
    }

    get_ap_mld_key(al_mac, haul_type, key, sizeof(key));
    return static_cast<dm_ap_mld_t *>(hash_map_get(m_ap_mld_map, key));
}

void dm_easy_mesh_t::update_ap_mld_info(void *dm, em_ap_mld_info_t *ap_mld_info)
{
    if (dm == NULL || ap_mld_info == NULL) {
        em_printfout("Invalid argument: dm or ap_mld_info is NULL");
        return;
    }

    static_cast<dm_easy_mesh_t *>(dm)->update_ap_mld_info(ap_mld_info);
}

bool dm_easy_mesh_t::is_ap_mld_mac(const mac_address_t mac)
{
    dm_ap_mld_t *dm_ap_mld;
    const em_ap_mld_info_t *ap_mld_info;

    if ((mac == NULL) || (m_ap_mld_map == NULL)) {
        return false;
    }

    dm_ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_first(m_ap_mld_map));
    while (dm_ap_mld != NULL) {
        ap_mld_info = &dm_ap_mld->m_ap_mld_info;
        if (ap_mld_info->mac_addr_valid && (memcmp(ap_mld_info->mac_addr, mac, sizeof(mac_address_t)) == 0)) {
            return true;
        }
        dm_ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_next(m_ap_mld_map, dm_ap_mld));
    }

    return false;
}

bool dm_easy_mesh_t::is_mlo_link_enabled_for_haul(em_haul_type_t haul_type, unsigned int radio_index)
{
    dm_radio_t *radio;
    const em_mlo_policy_t *policy;
    uint8_t band;
    bool link_enabled;

    if (radio_index >= EM_MAX_BANDS) {
        return false;
    }

    if ((haul_type != em_haul_type_fronthaul) && (haul_type != em_haul_type_backhaul)) {
        return false;
    }

    radio = get_radio(radio_index);
    if (radio == NULL) {
        return false;
    }

    band = 0;
    if (radio->m_radio_info.band == em_freq_band_24) {
        band = EM_RF_24GHZ;
    } else if (radio->m_radio_info.band == em_freq_band_5) {
        band = EM_RF_50GHZ;
    } else if (radio->m_radio_info.band == em_freq_band_6) {
        band = EM_RF_6GHZ;
    }

    if (band == 0) {
        return false;
    }

    policy = get_mlo_policy(haul_type);
    if (policy == NULL) {
        return false;
    }
    link_enabled = ((policy->band_bitmap & band) != 0);

    em_printfout("MLO link policy for haul=%d radio=%u is %s",
                 haul_type, radio_index, link_enabled ? "enabled" : "disabled");
    return link_enabled;
}

uint8_t dm_easy_mesh_t::get_supported_mlo_modes(em_haul_type_t haul, bool bsta)
{
    uint8_t common_modes = EM_MLO_MODE_STR | EM_MLO_MODE_NSTR | EM_MLO_MODE_EMLSR | EM_MLO_MODE_EMLMR;
    unsigned int num_checked = 0;
    em_radio_cap_info_t *radio_cap_info;
    const em_wifi7_mlo_cap_support_tlv_t *mlo_cap;
    const mac_address_t zero_mac = {0};

    for (unsigned int i = 0; i < get_num_radios(); i++) {
        if (!is_mlo_link_enabled_for_haul(haul, i)) {
            continue;
        }

        radio_cap_info = get_radio_cap_info(i);
        if (radio_cap_info == NULL ||
            memcmp(radio_cap_info->ruid.mac, zero_mac, sizeof(mac_address_t)) == 0) {
            em_printfout("MLO capability missing for haul=%d radio=%u; no common modes", haul, i);
            return 0;
        }

        mlo_cap = &radio_cap_info->wifi7_cap.mlo_cap_support;
        uint8_t radio_modes = 0;
        if (bsta) {
            radio_modes |= mlo_cap->bsta_str_support ? EM_MLO_MODE_STR : 0;
            radio_modes |= mlo_cap->bsta_nstr_support ? EM_MLO_MODE_NSTR : 0;
            radio_modes |= mlo_cap->bsta_emlsr_support ? EM_MLO_MODE_EMLSR : 0;
            radio_modes |= mlo_cap->bsta_emlmr_support ? EM_MLO_MODE_EMLMR : 0;
        } else {
            radio_modes |= mlo_cap->ap_str_support ? EM_MLO_MODE_STR : 0;
            radio_modes |= mlo_cap->ap_nstr_support ? EM_MLO_MODE_NSTR : 0;
            radio_modes |= mlo_cap->ap_emlsr_support ? EM_MLO_MODE_EMLSR : 0;
            radio_modes |= mlo_cap->ap_emlmr_support ? EM_MLO_MODE_EMLMR : 0;
        }
        common_modes &= radio_modes;
        num_checked++;
    }

    return (num_checked == 0) ? 0 : common_modes;
}

bool dm_easy_mesh_t::build_ap_mld_for_haul(em_haul_type_t haul, em_ap_mld_info_t *out_ap_mld_info)
{
    const em_mlo_policy_t *policy;
    const em_network_ssid_info_t *net_ssid_info;
    em_ap_mld_info_t ap_mld_info;
    em_ap_mld_info_t *existing_ap_mld;
    unsigned int i, k;
    uint8_t supported_modes = 0;
    bool found;
    dm_radio_t *dm_radio;
    em_affiliated_ap_info_t *aff_ap;

    if ((out_ap_mld_info == NULL) || (get_num_radios() == 0)) {
        return false;
    }

    if ((haul != em_haul_type_fronthaul) && (haul != em_haul_type_backhaul)) {
        return false;
    }

    policy = get_mlo_policy(haul);
    net_ssid_info = get_network_ssid_info_by_haul_type(haul);
    if ((net_ssid_info == NULL) || (strlen(net_ssid_info->ssid) == 0)) {
        em_printfout("Skipping AP MLD policy for haul=%d due to missing SSID", haul);
        return false;
    }

    if (policy == NULL) {
        em_printfout("No MLO policy found for haul=%d; skipping AP MLD TLV participation", haul);
        return false;
    }

    if (!policy->use_mld_tlv) {
        em_printfout("AP MLD disabled for haul=%d", haul);
        return false;
    }

    existing_ap_mld = get_ap_mld_frm_haul_type(haul);
    if (existing_ap_mld != NULL) {
        memcpy(&ap_mld_info, existing_ap_mld, sizeof(em_ap_mld_info_t));
    } else {
        supported_modes = get_supported_mlo_modes(haul, false);
        if (supported_modes == 0) {
            em_printfout("haul=%d No MLO mode common to all affiliated radios; skipping AP MLD entry", haul);
            return false;
        }
        memset(&ap_mld_info, 0, sizeof(em_ap_mld_info_t));
        ap_mld_info.haul_type = haul;
        ap_mld_info.str = (supported_modes & EM_MLO_MODE_STR) != 0;
        ap_mld_info.nstr = (supported_modes & EM_MLO_MODE_NSTR) != 0;
        ap_mld_info.emlsr = (supported_modes & EM_MLO_MODE_EMLSR) != 0;
        ap_mld_info.emlmr = (supported_modes & EM_MLO_MODE_EMLMR) != 0;
    }

    strncpy(ap_mld_info.ssid, net_ssid_info->ssid, sizeof(ssid_t) - 1);
    ap_mld_info.ssid[sizeof(ssid_t) - 1] = '\0';

    for (i = 0; i < get_num_radios(); i++) {
        if (!is_mlo_link_enabled_for_haul(haul, i)) {
            em_printfout("Skipping affiliated link for haul=%d radio=%u due to link policy disable", haul, i);
            continue;
        }

        dm_radio = get_radio(i);
        if (dm_radio == NULL) {
            continue;
        }

        found = false;
        for (k = 0; k < ap_mld_info.num_affiliated_ap; k++) {
            if (memcmp(ap_mld_info.affiliated_ap[k].ruid.mac, dm_radio->m_radio_info.intf.mac,
                    sizeof(mac_address_t)) == 0) {
                found = true;
                break;
            }
        }
        if (found) {
            continue;
        }
        if (ap_mld_info.num_affiliated_ap >= EM_MAX_AP_MLD) {
            em_printfout("haul=%d AP MLD affiliated list full; cannot add radio %s", haul,
                util::mac_to_string(dm_radio->m_radio_info.intf.mac).c_str());
            break;
        }

        aff_ap = &ap_mld_info.affiliated_ap[ap_mld_info.num_affiliated_ap];
        memset(aff_ap, 0, sizeof(em_affiliated_ap_info_t));
        memcpy(aff_ap->ruid.mac, dm_radio->m_radio_info.intf.mac, sizeof(mac_address_t));
        ap_mld_info.num_affiliated_ap++;
        em_printfout("AP MLD haul=%d new link ruid=%s", haul,
            util::mac_to_string(aff_ap->ruid.mac).c_str());
    }

    if (ap_mld_info.num_affiliated_ap == 0) {
        em_printfout("haul=%d No links are enabled; skipping AP MLD entry", haul);
        return false;
    }

    em_printfout("AP MLD policy haul=%d STR=%d NSTR=%d EMLSR=%d EMLMR=%d links=%u ssid=\"%s\"",
        haul, ap_mld_info.str, ap_mld_info.nstr, ap_mld_info.emlsr, ap_mld_info.emlmr,
        ap_mld_info.num_affiliated_ap, net_ssid_info->ssid);

    memcpy(out_ap_mld_info, &ap_mld_info, sizeof(em_ap_mld_info_t));
    return true;
}

bool dm_easy_mesh_t::update_bsta_mld_config(em_bsta_mld_info_t& config)
{
    const em_bsta_mld_info_t *bsta_mld_info = NULL;
    const em_device_info_t *device;
    dm_radio_t *radio;
    dm_radio_cap_t *radio_cap;
    const em_wifi7_mlo_cap_support_tlv_t *mlo_cap_support;
    em_affiliated_bsta_info_t *affiliated_bsta;
    em_bsta_mld_info_t candidate = {};
    uint8_t supported_modes = EM_MLO_MODE_STR | EM_MLO_MODE_NSTR |
        EM_MLO_MODE_EMLSR | EM_MLO_MODE_EMLMR;
    uint8_t radio_modes;
    const mac_address_t zero_mac = {0};
    unsigned int i, j;

    if (get_colocated()) {
        em_printfout("Skipping BSTA MLD configuration for colocated device");
        return false;
    }

    if (is_bsta_mld_present() && get_bsta_mld_info().num_affiliated_bsta > 0) {
        bsta_mld_info = &get_bsta_mld_info();
        if (bsta_mld_info->num_affiliated_bsta > EM_MAX_BSTA_AFFILIATES) {
            em_printfout("Invalid reported BSTA MLD affiliate count: %u",
                bsta_mld_info->num_affiliated_bsta);
            return false;
        }
        candidate = *bsta_mld_info;
        candidate.num_affiliated_bsta = 0;
        memset(candidate.affiliated_bsta, 0, sizeof(candidate.affiliated_bsta));
    }

    device = get_device_info();
    if (device->max_nummlds == 0 || device->bstamld_maxlinks == 0) {
        em_printfout("Device has no reported BSTA MLD/link capacity");
        return false;
    }

    for (i = 0; i < get_num_radios() &&
            candidate.num_affiliated_bsta < EM_MAX_BSTA_AFFILIATES &&
            candidate.num_affiliated_bsta < device->bstamld_maxlinks; i++) {
        if (!is_mlo_link_enabled_for_haul(em_haul_type_backhaul, i)) {
            continue;
        }
        radio = get_radio(i);
        if (radio == NULL ||
            memcmp(radio->m_radio_info.intf.mac, zero_mac, sizeof(mac_address_t)) == 0) {
            continue;
        }
        radio_cap = get_radio_cap(radio->m_radio_info.intf.mac);
        if (radio_cap == NULL) {
            em_printfout("No BSTA capability for radio %u; skipping", i);
            continue;
        }
        mlo_cap_support = &radio_cap->get_radio_cap_info()->wifi7_cap.mlo_cap_support;
        radio_modes = (mlo_cap_support->bsta_str_support ? EM_MLO_MODE_STR : 0) |
            (mlo_cap_support->bsta_nstr_support ? EM_MLO_MODE_NSTR : 0) |
            (mlo_cap_support->bsta_emlsr_support ? EM_MLO_MODE_EMLSR : 0) |
            (mlo_cap_support->bsta_emlmr_support ? EM_MLO_MODE_EMLMR : 0);
        if (radio_modes == 0) {
            continue;
        }
        affiliated_bsta = &candidate.affiliated_bsta[candidate.num_affiliated_bsta++];
        memcpy(affiliated_bsta->ruid.mac, radio->m_radio_info.intf.mac,
            sizeof(mac_address_t));
        for (j = 0; bsta_mld_info != NULL && j < bsta_mld_info->num_affiliated_bsta; j++) {
            if (memcmp(bsta_mld_info->affiliated_bsta[j].ruid.mac,
                    radio->m_radio_info.intf.mac, sizeof(mac_address_t)) == 0) {
                *affiliated_bsta = bsta_mld_info->affiliated_bsta[j];
                break;
            }
        }
        supported_modes &= radio_modes;
    }

    if (candidate.num_affiliated_bsta == 0 || supported_modes == 0) {
        em_printfout("No BSTA-capable affiliates with common MLO modes");
        return false;
    }

    candidate.str = (supported_modes & EM_MLO_MODE_STR) != 0;
    candidate.nstr = (supported_modes & EM_MLO_MODE_NSTR) != 0;
    candidate.emlsr = (supported_modes & EM_MLO_MODE_EMLSR) != 0;
    candidate.emlmr = (supported_modes & EM_MLO_MODE_EMLMR) != 0;

    config = candidate;

    return true;
}

bool dm_easy_mesh_t::resolve_ap_mld_to_fallback_ruid(const mac_address_t ap_mld_mac, mac_address_t fallback_ruid)
{
    dm_ap_mld_t *dm_ap_mld;
    em_ap_mld_info_t *ap_mld_info;
    unsigned int j;

    if ((ap_mld_mac == NULL) || (fallback_ruid == NULL) || (m_ap_mld_map == NULL)) {
        return false;
    }

    dm_ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_first(m_ap_mld_map));
    while (dm_ap_mld != NULL) {
        ap_mld_info = &dm_ap_mld->m_ap_mld_info;
        if (ap_mld_info->mac_addr_valid && (memcmp(ap_mld_info->mac_addr, ap_mld_mac, sizeof(mac_address_t)) == 0)) {
            // Use the first valid affiliated AP's RUID as fallback.
            for (j = 0; j < ap_mld_info->num_affiliated_ap; j++) {
                if (!ap_mld_info->affiliated_ap[j].mac_addr_valid) {
                    continue;
                }
                memcpy(fallback_ruid, ap_mld_info->affiliated_ap[j].ruid.mac, sizeof(mac_address_t));
                return true;
            }
            return false;
        }
        dm_ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_next(m_ap_mld_map, dm_ap_mld));
    }

    return false;
}

void dm_easy_mesh_t::copy_ap_mld_info(std::vector<em_ap_mld_info_t> &info)
{
    dm_ap_mld_t *ap_mld = NULL;
    std::lock_guard<std::mutex> lock(m_ap_mld_mutex);

    info.clear();
    for (ap_mld = get_first_ap_mld(); ap_mld != NULL; ap_mld = get_next_ap_mld(ap_mld)) {
        info.push_back(ap_mld->m_ap_mld_info);
    }
}

void dm_easy_mesh_t::update_ap_mld_info(em_ap_mld_info_t *ap_mld_info)
{
    dm_ap_mld_t *dm_ap_mld;
    em_ap_mld_info_t *target_mld;
    em_affiliated_ap_info_t *input_ap;
    em_affiliated_ap_info_t *target_aff_ap;
    em_long_string_t key;
    bool aff_ap_found;
    unsigned int j, k;

    if (ap_mld_info == NULL) {
        em_printfout("Null ap_mld_info");
        return;
    }

    if (ap_mld_info->haul_type >= em_haul_type_max) {
        em_printfout("Invalid AP MLD haul type=%d", ap_mld_info->haul_type);
        return;
    }

    if (m_ap_mld_map == NULL) {
        em_printfout("AP-mld map is null");
        return;
    }

    std::lock_guard<std::mutex> lock(m_ap_mld_mutex);

    // AP MLD entries are identified by haul type, keyed per owning agent (AL MAC + haul type).
    dm_easy_mesh_t::get_ap_mld_key(get_agent_al_interface_mac(), ap_mld_info->haul_type, key, sizeof(key));
    em_printfout("AP MLD hashmap key=%s", key);
    dm_ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get(m_ap_mld_map, key));
    if (dm_ap_mld != NULL) {
        em_printfout("Found existing MLD for key %s", key);
    } else {
        if (hash_map_count(m_ap_mld_map) >= EM_MAX_AP_MLD) {
            em_printfout("Max MLD entries reached");
            return;
        }

        dm_ap_mld = new dm_ap_mld_t();
        hash_map_put(m_ap_mld_map, strdup(key), dm_ap_mld);
        em_printfout("Created new MLD for key %s", key);
    }

    target_mld = &dm_ap_mld->m_ap_mld_info;

    if (memcmp(target_mld, ap_mld_info, sizeof(*target_mld)) == 0) {
        em_printfout("AP-MLD information is unchanged for key %s", key);
        return;
    }

    // Update MLD fields — only overwrite a field when the incoming value is valid;
    // preserve existing good data when the incoming placeholder has invalid/zero values.
    if (ap_mld_info->mac_addr_valid) {
        target_mld->mac_addr_valid = true;
        memcpy(target_mld->mac_addr, ap_mld_info->mac_addr, sizeof(mac_address_t));
        em_printfout("Updating AP-MLD MAC to %s",
                     util::mac_to_string(ap_mld_info->mac_addr).c_str());
    }
    if (ap_mld_info->ssid[0] != '\0') {
        strncpy(target_mld->ssid, ap_mld_info->ssid, sizeof(ssid_t) - 1);
        target_mld->ssid[sizeof(ssid_t) - 1] = '\0';
    }
    target_mld->haul_type = ap_mld_info->haul_type;

    target_mld->str = ap_mld_info->str;
    target_mld->nstr = ap_mld_info->nstr;
    target_mld->emlsr = ap_mld_info->emlsr;
    target_mld->emlmr = ap_mld_info->emlmr;

    em_printfout("Processing %d affiliated APs for MLD key=%s (existing count=%d)",
        ap_mld_info->num_affiliated_ap, key, target_mld->num_affiliated_ap);

    // Loop through all affiliated APs
    for (j = 0; j < ap_mld_info->num_affiliated_ap; j++) {
        input_ap = &ap_mld_info->affiliated_ap[j];
        target_aff_ap = NULL;
        aff_ap_found = false;

        for (k = 0; k < target_mld->num_affiliated_ap; k++) {
            // First try to match by link MAC when both sides have a valid one.
            if (input_ap->mac_addr_valid && target_mld->affiliated_ap[k].mac_addr_valid) {
                if (memcmp(target_mld->affiliated_ap[k].mac_addr, input_ap->mac_addr, sizeof(mac_address_t)) == 0) {
                    target_aff_ap = &target_mld->affiliated_ap[k];
                    aff_ap_found = true;
                    em_printfout("Found existing affiliated AP by link MAC: input index=%u existing index=%u", j, k);
                    break;
                }
            } else {
                // If either side has an invalid link MAC, fall back to matching by RUID.
                // During initial onboarding AP MAC may not be available
                if (memcmp(target_mld->affiliated_ap[k].ruid.mac, input_ap->ruid.mac, sizeof(mac_address_t)) == 0) {
                    target_aff_ap = &target_mld->affiliated_ap[k];
                    aff_ap_found = true;
                    em_printfout("Found existing affiliated AP by RUID: input index=%u existing index=%u", j, k);
                    break;
                }
            }
        }

        if (!aff_ap_found) {
            if (target_mld->num_affiliated_ap >= EM_MAX_AP_MLD) {
                em_printfout("Max affiliated APs reached for MLD key=%s; dropping input index=%u", key, j);
                continue;
            }

            target_aff_ap = &target_mld->affiliated_ap[target_mld->num_affiliated_ap];
            memset(target_aff_ap, 0, sizeof(em_affiliated_ap_info_t));
            em_printfout("Added new affiliated AP: input index=%u target index=%d", j, target_mld->num_affiliated_ap);
            target_mld->num_affiliated_ap++;
        }

        // Update affiliated AP fields — only overwrite link MAC / link-id when the
        // incoming data marks them valid; preserve existing values otherwise.
        target_aff_ap->ruid = input_ap->ruid;
        if (input_ap->mac_addr_valid) {
            target_aff_ap->mac_addr_valid = true;
            memcpy(target_aff_ap->mac_addr, input_ap->mac_addr, sizeof(mac_address_t));
            em_printfout("Updating aff link MAC to %s",
                         util::mac_to_string(input_ap->mac_addr).c_str());
        }
        if (input_ap->link_id_valid) {
            target_aff_ap->link_id_valid = true;
            target_aff_ap->link_id = input_ap->link_id;
        }
    }

    em_printfout("Updated MLD key=%s (haul_type=%d ssid=%s) with %d affiliated APs", key,
         target_mld->haul_type, target_mld->ssid, target_mld->num_affiliated_ap);
}


void dm_easy_mesh_t::update_bsta_mld_info(em_bsta_mld_info_t *bsta_mld_info)
{
    em_bsta_mld_info_t *current;
    const em_affiliated_bsta_info_t *affiliated;
    unsigned int i;

    if (bsta_mld_info == NULL) {
        em_printfout("[update_bsta_mld_info] incoming data is NULL");
        return;
    }

    if (bsta_mld_info->num_affiliated_bsta > EM_MAX_BSTA_AFFILIATES) {
        em_printfout("[update_bsta_mld_info] invalid affiliated BSTA count: %u",
            bsta_mld_info->num_affiliated_bsta);
        return;
    }

    current = &m_bsta_mld.m_bsta_mld_info;
    *current = *bsta_mld_info;
    m_bsta_mld_present = true;

    em_printfout("BSTA MLD updated: MAC=%s (valid=%d) AP_MLD_MAC=%s (valid=%d) "
        "STR=%d NSTR=%d EMLSR=%d EMLMR=%d affiliates=%u",
        util::mac_to_string(current->mac_addr).c_str(), current->mac_addr_valid,
        util::mac_to_string(current->ap_mld_mac_addr).c_str(), current->ap_mld_mac_addr_valid,
        current->str, current->nstr, current->emlsr, current->emlmr,
        current->num_affiliated_bsta);
    for (i = 0; i < current->num_affiliated_bsta; i++) {
        affiliated = &current->affiliated_bsta[i];
        em_printfout("BSTA MLD affiliate[%u]: RUID=%s MAC=%s (valid=%d)", i,
            util::mac_to_string(affiliated->ruid.mac).c_str(),
            util::mac_to_string(affiliated->mac_addr).c_str(), affiliated->mac_addr_valid);
    }
}

void dm_easy_mesh_t::clear_bsta_mld_info()
{
    m_bsta_mld.m_bsta_mld_info = {};
    m_bsta_mld_present = false;
}

int dm_easy_mesh_t::update_sta_traffic_stats(const em_assoc_sta_traffic_stats_t &stats, const bssid_t *bssid)
{
    dm_sta_t *sta = NULL;
    dm_sta_t *associated_sta = NULL;
    dm_sta_t *row = NULL;
    hash_map_t *maps[] = {m_sta_map, m_sta_assoc_map};
    bool is_mld = false;
    bool updated = false;
    std::lock_guard<std::mutex> lock(m_sta_map_mutex);

    for (unsigned int i = 0; i < m_num_assoc_sta_mld; i++) {
        if (memcmp(m_assoc_sta_mld[i].m_assoc_sta_mld_info.mac_addr, stats.sta_mac, sizeof(mac_address_t)) == 0) {
            if (bssid == NULL) {
                m_assoc_sta_mld[i].m_client_traffic_stats = stats;
                return 0;
            }
            is_mld = true;
            break;
        }
    }

    // Update the consolidated and pending rows independently so a later flush keeps the reported values
    for (hash_map_t *map : maps) {
        sta = NULL;
        associated_sta = NULL;
        if (map == NULL) {
            continue;
        }

        row = static_cast<dm_sta_t *> (hash_map_get_first(map));
        while (row != NULL) {
            if (memcmp(row->m_sta_info.id, stats.sta_mac, sizeof(mac_address_t)) == 0) {
                if (sta == NULL && (bssid == NULL || memcmp(row->m_sta_info.bssid, *bssid, sizeof(bssid_t)) == 0)) {
                    sta = row;
                }
                if (associated_sta == NULL && row->m_sta_info.associated) {
                    associated_sta = row;
                }
            }
            row = static_cast<dm_sta_t *> (hash_map_get_next(map, row));
        }

        // Do not fall back across links for a known MLD; ordinary STAs may use their active row.
        if (!is_mld && associated_sta != NULL &&
                (bssid == NULL || sta == NULL || !sta->m_sta_info.associated)) {
            sta = associated_sta;
        }
        if (sta == NULL) {
            continue;
        }

        sta->m_sta_info.bytes_tx = stats.tx_bytes;
        sta->m_sta_info.bytes_rx = stats.rx_bytes;
        sta->m_sta_info.pkts_tx = stats.tx_pkts;
        sta->m_sta_info.pkts_rx = stats.rx_pkts;
        sta->m_sta_info.errors_tx = stats.tx_pkt_errors;
        sta->m_sta_info.errors_rx = stats.rx_pkt_errors;
        sta->m_sta_info.retrans_count = stats.retx_cnt;
        updated = true;
    }

    if (!updated) {
        em_printfout("Associated STA Traffic Stats: no row for client %s BSSID %s",
            util::mac_to_string(stats.sta_mac).c_str(),
            bssid == NULL ? "any" : util::mac_to_string(*bssid).c_str());
        return -1;
    }

    return 0;
}

int dm_easy_mesh_t::update_affiliated_sta_metrics(const em_affiliated_sta_metrics_t &metrics)
{
    em_assoc_sta_mld_info_t *assoc_sta_mld = NULL;
    em_affiliated_sta_info_t *affiliated_sta = NULL;
    dm_sta_t *sta = NULL;
    unsigned int i, j;

    {
        std::lock_guard<std::mutex> lock(m_sta_map_mutex);
        for (i = 0; i < m_num_assoc_sta_mld; i++) {
            assoc_sta_mld = &m_assoc_sta_mld[i].m_assoc_sta_mld_info;
            for (j = 0; j < assoc_sta_mld->num_affiliated_sta; j++) {
                affiliated_sta = &assoc_sta_mld->affiliated_sta[j];
                if (memcmp(affiliated_sta->link_addr, metrics.sta_mac_addr, sizeof(mac_address_t)) != 0) {
                    continue;
                }

                sta = find_affiliated_sta(assoc_sta_mld, affiliated_sta);
                dm_sta_t *pending = find_sta(assoc_sta_mld->mac_addr, affiliated_sta->bssid,
                    em_target_sta_map_assoc);
                if (sta == NULL && pending == NULL) {
                    continue;
                }

                em_sta_info_t *rows[] = {
                    sta != NULL ? &sta->m_sta_info : NULL,
                    pending != NULL ? &pending->m_sta_info : NULL
                };
                for (em_sta_info_t *row : rows) {
                    if (row == NULL) {
                        continue;
                    }
                    row->bytes_tx = metrics.bytes_sent;
                    row->bytes_rx = metrics.bytes_recv;
                    row->pkts_tx = metrics.packets_sent;
                    row->pkts_rx = metrics.packets_recv;
                    row->errors_tx = metrics.tx_packets_errors;
                }
                return 0;
            }
        }
    }

    em_printfout("Affiliated STA Metrics link address not found: %s",
        util::mac_to_string(metrics.sta_mac_addr).c_str());
    return -1;
}

void dm_easy_mesh_t::update_assoc_sta_mld_info(em_assoc_sta_mld_info_t *assoc_sta_mld_info)
{
    std::lock_guard<std::mutex> lock(m_sta_map_mutex);
    em_assoc_sta_mld_info_t *target_mld = NULL;
    em_affiliated_sta_info_t *input_sta = NULL;                             
    em_affiliated_sta_info_t *target_aff_sta = NULL;                        
    unsigned int j, k;

    // Find existing assoc STA MLD entry by STA MLD MAC address
    target_mld = find_assoc_sta_mld_info(assoc_sta_mld_info->mac_addr);

    // If not found, create a new entry
    if (!target_mld) {
        if (m_num_assoc_sta_mld >= EM_MAX_ASSOC_STA_MLD) {
            em_printfout("Max assoc STA MLD entries reached");
            return;
        }

        m_assoc_sta_mld[m_num_assoc_sta_mld].init();
        target_mld = &m_assoc_sta_mld[m_num_assoc_sta_mld].m_assoc_sta_mld_info;
        m_num_assoc_sta_mld++;
    }

    // Update top-level MLD fields
    memcpy(target_mld->mac_addr, assoc_sta_mld_info->mac_addr, sizeof(mac_address_t));
    memcpy(target_mld->ap_mld_mac_addr, assoc_sta_mld_info->ap_mld_mac_addr, sizeof(mac_address_t));
    target_mld->str   = assoc_sta_mld_info->str;
    target_mld->nstr  = assoc_sta_mld_info->nstr;
    target_mld->emlsr = assoc_sta_mld_info->emlsr;
    target_mld->emlmr = assoc_sta_mld_info->emlmr;

    // Update affiliated STA entries, keyed by BSSID.
    // Keep this incremental because some callers may feed one affiliated link per update.
    for (j = 0; j < assoc_sta_mld_info->num_affiliated_sta; j++) {
        input_sta = &assoc_sta_mld_info->affiliated_sta[j];
        target_aff_sta = NULL;
        bool aff_sta_found = false;

        for (k = 0; k < target_mld->num_affiliated_sta; k++) {
            if (memcmp(target_mld->affiliated_sta[k].bssid, input_sta->bssid,
                    sizeof(mac_address_t)) == 0) {
                target_aff_sta = &target_mld->affiliated_sta[k];
                aff_sta_found = true;
                break;
            }
        }

        if (!aff_sta_found) {
            if (target_mld->num_affiliated_sta >= EM_MAX_AP_MLD) {
                em_printfout("Max affiliated STAs reached for assoc STA MLD");
                continue;
            }

            target_aff_sta = &target_mld->affiliated_sta[target_mld->num_affiliated_sta];
            memset(target_aff_sta, 0, sizeof(em_affiliated_sta_info_t));
            target_mld->num_affiliated_sta++;
        }

        memcpy(target_aff_sta->bssid, input_sta->bssid, sizeof(mac_address_t));
        memcpy(target_aff_sta->link_addr, input_sta->link_addr, sizeof(mac_address_t));
    }
}

void dm_easy_mesh_t::apply_ap_mld_update(em_ap_mld_info_t *ap_mld_info)
{
    em_affiliated_ap_info_t *affiliated_ap_info;
    dm_bss_t *dm_bss;
    unsigned int j;

    if (ap_mld_info == NULL) {
        return;
    }

    update_ap_mld_info(ap_mld_info);

    for (j = 0; j < ap_mld_info->num_affiliated_ap; j++) {
        affiliated_ap_info = &ap_mld_info->affiliated_ap[j];
        dm_bss = get_bss(affiliated_ap_info->ruid.mac, affiliated_ap_info->mac_addr);
        if (dm_bss == NULL) {
            continue;
        }

        if ((ap_mld_info->str == 0) && (ap_mld_info->nstr == 0) &&
            (ap_mld_info->emlsr == 0) && (ap_mld_info->emlmr == 0)) {
            em_printfout("AP-MLD STR, NSTR, EMLSR, EMLMR are zero, updating MLD MAC to zero");
            memset(dm_bss->m_bss_info.mld_mac, 0, sizeof(mac_address_t));
        } else if (ap_mld_info->mac_addr_valid) {
            memcpy(dm_bss->m_bss_info.mld_mac, ap_mld_info->mac_addr, sizeof(mac_address_t));
        }
    }
}

void dm_easy_mesh_t::replace_assoc_sta_mld_info(const em_assoc_sta_mld_info_t &assoc_sta_mld_info)
{
    em_assoc_sta_mld_info_t updated_info = assoc_sta_mld_info;
    if (updated_info.num_affiliated_sta > EM_MAX_AP_MLD) {
        em_printfout("Affiliated STA count %u exceeds max %u, clamping",
            updated_info.num_affiliated_sta, EM_MAX_AP_MLD);
        updated_info.num_affiliated_sta = EM_MAX_AP_MLD;
    }

    std::lock_guard<std::mutex> lock(m_sta_map_mutex);
    unsigned int i;

    for (i = 0; i < m_num_assoc_sta_mld; i++) {
        if (memcmp(m_assoc_sta_mld[i].m_assoc_sta_mld_info.mac_addr, updated_info.mac_addr,
                sizeof(mac_address_t)) == 0) {
            m_assoc_sta_mld[i].m_assoc_sta_mld_info = updated_info;
            return;
        }
    }

    if (m_num_assoc_sta_mld >= EM_MAX_ASSOC_STA_MLD) {
        em_printfout("Max assoc STA MLD entries reached");
        return;
    }

    m_assoc_sta_mld[m_num_assoc_sta_mld].init();
    m_assoc_sta_mld[m_num_assoc_sta_mld].m_assoc_sta_mld_info = updated_info;
    m_num_assoc_sta_mld++;
}

unsigned int dm_easy_mesh_t::copy_assoc_sta_mld_info(
    em_assoc_sta_mld_info_t (&info)[EM_MAX_ASSOC_STA_MLD])
{
    std::lock_guard<std::mutex> lock(m_sta_map_mutex);

    for (unsigned int i = 0; i < m_num_assoc_sta_mld; i++) {
        info[i] = m_assoc_sta_mld[i].m_assoc_sta_mld_info;
    }
    return m_num_assoc_sta_mld;
}

bool dm_easy_mesh_t::copy_assoc_sta_mld(const mac_address_t mac, dm_assoc_sta_mld_t &snapshot)
{
    unsigned int i;
    std::lock_guard<std::mutex> lock(m_sta_map_mutex);
    for (i = 0; i < m_num_assoc_sta_mld; i++) {
        if (memcmp(m_assoc_sta_mld[i].m_assoc_sta_mld_info.mac_addr, mac, sizeof(mac_address_t)) == 0) {
            snapshot = m_assoc_sta_mld[i];
            return true;
        }
    }
    em_printfout("Associated STA MLD not found: %s", util::mac_to_string(mac).c_str());
    return false;
}

static void apply_sta_association_row(dm_easy_mesh_t *dm, em_sta_info_t info)
{
    mac_addr_str_t sta, bssid, radio;
    em_long_string_t key;
    dm_easy_mesh_t::macbytes_to_string(info.id, sta);
    dm_easy_mesh_t::macbytes_to_string(info.bssid, bssid);
    dm_easy_mesh_t::macbytes_to_string(info.radiomac, radio);
    snprintf(key, sizeof(key), "%s@%s@%s", sta, bssid, radio);

    dm_sta_t *existing = static_cast<dm_sta_t *>(hash_map_get(dm->m_sta_map, key));
    if (existing != NULL) {
        existing->m_sta_info.associated = info.associated;
        info = existing->m_sta_info;
    }
    dm_sta_t *pending = static_cast<dm_sta_t *>(hash_map_get(dm->m_sta_assoc_map, key));
    if (pending == NULL) {
        hash_map_put(dm->m_sta_assoc_map, strdup(key), new dm_sta_t(&info));
    } else if (existing == NULL) {
        pending->m_sta_info.associated = info.associated;
    } else {
        dm_sta_t::copy_sta_info(&pending->m_sta_info, &info);
    }
}

void dm_easy_mesh_t::apply_sta_mld_association(const em_assoc_sta_mld_info_t &info)
{
    bool updated = false;
    dm_sta_t cached;
    hash_map_t *maps[] = {m_sta_assoc_map, m_sta_map};
    for (unsigned int i = 0; i < sizeof(maps) / sizeof(maps[0]) &&
            cached.m_sta_info.frame_body_len == 0; i++) {
        dm_sta_t *entry = static_cast<dm_sta_t *>(hash_map_get_first(maps[i]));
        while (entry != NULL) {
            if (memcmp(entry->m_sta_info.id, info.mac_addr, sizeof(mac_address_t)) == 0 &&
                    entry->m_sta_info.frame_body != NULL && entry->m_sta_info.frame_body_len > 0) {
                dm_sta_t::set_frame_body(&cached.m_sta_info,
                    entry->m_sta_info.frame_body, entry->m_sta_info.frame_body_len);
                break;
            }
            entry = static_cast<dm_sta_t *>(hash_map_get_next(maps[i], entry));
        }
    }

    dm_sta_t *sta = static_cast<dm_sta_t *>(hash_map_get_first(m_sta_map));
    while (sta != NULL) {
        if (memcmp(sta->m_sta_info.id, info.mac_addr, sizeof(mac_address_t)) == 0 &&
                sta->m_sta_info.associated) {
            em_sta_info_t row = sta->m_sta_info;
            row.associated = false;
            apply_sta_association_row(this, row);
            updated = true;
        }
        sta = static_cast<dm_sta_t *>(hash_map_get_next(m_sta_map, sta));
    }
    for (unsigned int j = 0; j < info.num_affiliated_sta; j++) {
        em_sta_info_t row = {};
        memcpy(row.id, info.mac_addr, sizeof(mac_address_t));
        memcpy(row.bssid, info.affiliated_sta[j].bssid, sizeof(mac_address_t));
        for (unsigned int r = 0; r < get_num_radios(); r++) {
            dm_bss_t *bss = get_bss(get_radio_info(r)->id.ruid, row.bssid);
            if (bss == NULL) {
                continue;
            }
            memcpy(row.radiomac, bss->m_bss_info.ruid.mac, sizeof(mac_address_t));
            row.associated = true;
            mac_addr_str_t sta_mac, bssid, radio;
            em_long_string_t key;
            macbytes_to_string(row.id, sta_mac);
            macbytes_to_string(row.bssid, bssid);
            macbytes_to_string(row.radiomac, radio);
            snprintf(key, sizeof(key), "%s@%s@%s", sta_mac, bssid, radio);
            apply_sta_association_row(this, row);
            dm_sta_t *pending = static_cast<dm_sta_t *>(hash_map_get(m_sta_assoc_map, key));
            if (pending != NULL && pending->m_sta_info.frame_body_len == 0 &&
                    cached.m_sta_info.frame_body_len > 0) {
                dm_sta_t::set_frame_body(&pending->m_sta_info,
                    cached.m_sta_info.frame_body, cached.m_sta_info.frame_body_len);
            }
            updated = true;
            break;
        }
    }
    if (updated) {
        set_db_cfg_param(db_cfg_type_sta_list_update, "");
    }
}

void dm_easy_mesh_t::apply_sta_disassociation(const em_client_assoc_event_t &event)
{
    bool updated = false;
    em_assoc_sta_mld_info_t rows[EM_MAX_ASSOC_STA_MLD];
    const unsigned int count = copy_assoc_sta_mld_info(rows);
    unsigned int i;
    for (i = 0; i < count; i++) {
        if (memcmp(rows[i].mac_addr, event.cli_mac_address, sizeof(mac_address_t)) == 0) {
            break;
        }
    }
    if (i < count) {
        const em_assoc_sta_mld_info_t &info = rows[i];
        for (unsigned int j = 0; j < info.num_affiliated_sta; j++) {
            bool resolved = false;
            em_sta_info_t row = {};
            memcpy(row.id, event.cli_mac_address, sizeof(mac_address_t));
            memcpy(row.bssid, info.affiliated_sta[j].bssid, sizeof(mac_address_t));
            for (unsigned int r = 0; r < get_num_radios(); r++) {
                dm_bss_t *bss = get_bss(get_radio_info(r)->id.ruid, row.bssid);
                if (bss == NULL) {
                    continue;
                }
                memcpy(row.radiomac, bss->m_bss_info.ruid.mac, sizeof(mac_address_t));
                apply_sta_association_row(this, row);
                resolved = true;
                updated = true;
                break;
            }
            if (!resolved) {
                em_printfout("Disassociation: unresolved affiliated BSSID %s",
                    util::mac_to_string(info.affiliated_sta[j].bssid).c_str());
            }
        }
    }
    if (!updated) {
        em_sta_info_t row = {};
        memcpy(row.id, event.cli_mac_address, sizeof(mac_address_t));
        memcpy(row.bssid, event.bssid, sizeof(mac_address_t));
        em_bss_info_t *bss = get_bss_info_with_mac(row.bssid);
        if (bss != NULL) {
            memcpy(row.radiomac, bss->ruid.mac, sizeof(mac_address_t));
        } else if (is_ap_mld_mac(event.bssid)) {
            resolve_ap_mld_to_fallback_ruid(event.bssid, row.radiomac);
        }
        apply_sta_association_row(this, row);
    }
    set_db_cfg_param(db_cfg_type_sta_list_update, "");
}

void dm_easy_mesh_t::apply_sta_cap_to_maps(const char *key, em_sta_info_t *info)
{
    // Write to m_sta_assoc_map for DB persistence on the next update_tables() flush.
    dm_sta_t *entry = static_cast<dm_sta_t *>(hash_map_get(m_sta_assoc_map, key));
    if (entry == NULL) {
        hash_map_put(m_sta_assoc_map, strdup(key), new dm_sta_t(info));
        em_printfout("Client cap assoc_map new: %s len=%u assoc=%d", key, info->frame_body_len, info->associated);
    } else {
        dm_sta_t::copy_sta_info(&entry->m_sta_info, info);
        em_printfout("Client cap assoc_map update: %s len=%u assoc=%d", key, info->frame_body_len, info->associated);
    }

    // Also update m_sta_map immediately so the topology reflects decoded
    // caps in the current session without waiting for a DB sync.
    dm_sta_t *map_sta = static_cast<dm_sta_t *>(hash_map_get(m_sta_map, key));
    if (map_sta != NULL) {
        dm_sta_t::set_frame_body(&map_sta->m_sta_info, info->frame_body, info->frame_body_len);
        dm_sta_t::decode_sta_capability(map_sta);
    }
}

void dm_easy_mesh_t::reset_db_cfg_type(db_cfg_type_t type) 
{
    unsigned int num = type;
    unsigned int index = 0;

    while (num % 2 == 0) {
        num /= 2;
        index++;
    }

    if (num != 1) {
        return;
    }
    memset(m_db_cfg_param.db_cfg_criteria[num], 0, sizeof(em_long_string_t));
    m_db_cfg_param.db_cfg_type &= ~static_cast<unsigned int> (type); 
}   

void dm_easy_mesh_t::set_db_cfg_param(db_cfg_type_t cfg_type, const char *criteria)
{
	unsigned int num = cfg_type;
	unsigned int index = 0;

	while (num % 2 == 0) {
		num /= 2;
		index++;
	}

	if (num != 1) {
		return;
	}

	m_db_cfg_param.db_cfg_type |= static_cast<unsigned int> (cfg_type);
	strncpy(m_db_cfg_param.db_cfg_criteria[index], criteria, strlen(criteria));
}

char *dm_easy_mesh_t::db_cfg_type_get_criteria(db_cfg_type_t cfg_type)
{
	unsigned int num = 0;
	unsigned int type = static_cast<unsigned int> (cfg_type);

	while (type != 1) {
		type = type >> 1;
		num++;
	}

	return m_db_cfg_param.db_cfg_criteria[num];
}

void dm_easy_mesh_t::merge_assoc_sta_updates(dm_easy_mesh_t &src)
{
    dm_sta_t *sta;
    em_long_string_t key;
    mac_addr_str_t sta_mac_str, bss_mac_str, radio_mac_str;

    std::lock_guard<std::mutex> lock(m_sta_map_mutex);

    sta = static_cast<dm_sta_t *> (hash_map_get_first(src.m_sta_assoc_map));
    while (sta != NULL) {
        dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.id, sta_mac_str);
        dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.bssid, bss_mac_str);
        dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.radiomac, radio_mac_str);
        snprintf(key, sizeof(em_long_string_t), "%s@%s@%s", sta_mac_str, bss_mac_str, radio_mac_str);

        em_sta_info_t *em_sta = get_sta_info(sta->m_sta_info.id, sta->m_sta_info.bssid, sta->m_sta_info.radiomac, em_target_sta_map_consolidated);
        if (em_sta != NULL) {
            em_printfout("Consolidated Map, sta exists; updating with key: %s", key);
            dm_sta_t::copy_sta_info(em_sta, &sta->m_sta_info);
        } else {
            em_printfout("Consolidated map new addition with key: %s", key);
            hash_map_put(m_sta_map, strdup(key), new dm_sta_t(*sta));
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(src.m_sta_assoc_map, sta));
    }

    sta = static_cast<dm_sta_t *> (hash_map_get_first(src.m_sta_dassoc_map));
    while (sta != NULL) {
        dm_sta_t *next_sta = static_cast<dm_sta_t *> (hash_map_get_next(src.m_sta_dassoc_map, sta));
        dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.id, sta_mac_str);
        dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.bssid, bss_mac_str);
        dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.radiomac, radio_mac_str);
        snprintf(key, sizeof(em_long_string_t), "%s@%s@%s", sta_mac_str, bss_mac_str, radio_mac_str);

        if (get_sta_info(sta->m_sta_info.id, sta->m_sta_info.bssid, sta->m_sta_info.radiomac, em_target_sta_map_consolidated) != NULL) {
            em_printfout("Consolidated Map removed with key: %s, updating em_target_sta_map_disassoc entry", key);
            delete static_cast<dm_sta_t *> (hash_map_remove(m_sta_map, key));
        }
        sta = next_sta;
    }
}

void dm_easy_mesh_t::merge_sta_link_metrics(dm_easy_mesh_t &src)
{
    std::lock_guard<std::mutex> lock(m_sta_map_mutex);

    dm_sta_t *sta = static_cast<dm_sta_t *> (hash_map_get_first(src.m_sta_assoc_map));
    while (sta != NULL) {
        em_sta_info_t *em_sta = get_sta_info(sta->m_sta_info.id, sta->m_sta_info.bssid, sta->m_sta_info.radiomac, em_target_sta_map_consolidated);
        if (em_sta != NULL) {
            dm_sta_t::copy_sta_info(em_sta, &sta->m_sta_info);
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(src.m_sta_assoc_map, sta));
    }
}

void dm_easy_mesh_t::copy_sta_snapshot(std::vector<dm_sta_t> &stations)
{
    std::lock_guard<std::mutex> lock(m_sta_map_mutex);

    stations.clear();
    dm_sta_t *sta = static_cast<dm_sta_t *>(hash_map_get_first(m_sta_map));
    while (sta != NULL) {
        stations.emplace_back(*sta);
        sta = static_cast<dm_sta_t *>(hash_map_get_next(m_sta_map, sta));
    }
}

int dm_easy_mesh_t::init()
{
    unsigned int i;
    m_num_assoc_sta_mld = 0;
    m_num_unassoc_sta_metrics = 0;
    m_bsta_mld_present = false;
    m_network.init();
    m_device.init();
    m_ieee_1905_security.init();

    for (i = 0; i < EM_MAX_BANDS; i++) {
        m_radio[i].init();
    }
    
    for (i = 0; i < EM_MAX_NET_SSIDS; i++) {
        m_network_ssid[i].init();
    }

    for (i = 0; i < EM_MAX_ASSOC_STA_MLD; i++) {
        m_assoc_sta_mld[i].init();
    }

    m_policy_map = hash_map_create();
    m_scan_result_map = hash_map_create();
    m_sta_map = hash_map_create();
    m_sta_assoc_map = hash_map_create();
    m_sta_dassoc_map = hash_map_create();
    m_ap_mld_map = hash_map_create();
    memset(&m_db_cfg_param, 0, sizeof(em_db_cfg_param_t));

    // Initialize MLO policy for both fronthaul and backhaul
    m_mlo_policy[em_haul_type_fronthaul].use_mld_tlv = true;
    m_mlo_policy[em_haul_type_fronthaul].band_bitmap = EM_MLO_DEFAULT_BAND_BITMAP;

    m_mlo_policy[em_haul_type_backhaul].use_mld_tlv = true;
    m_mlo_policy[em_haul_type_backhaul].band_bitmap = EM_MLO_DEFAULT_BAND_BITMAP;

    return 0;
}

void dm_easy_mesh_t::reset()
{
    m_num_preferences = 0;
    m_num_interfaces = 0;
    m_num_radios = 0;
    m_num_opclass = 0;
    if (m_policy_map != NULL) {
        dm_policy_t *policy = static_cast<dm_policy_t *> (hash_map_get_first(m_policy_map));
        while (policy != NULL) {
            dm_policy_t *tmp_policy = policy;
            policy = static_cast<dm_policy_t *> (hash_map_get_next(m_policy_map, policy));
            em_2xlong_string_t rkey;
            dm_easy_mesh_t::get_policy_key(tmp_policy->m_policy.id, rkey, sizeof(rkey));
            if ((tmp_policy = static_cast<dm_policy_t *> (hash_map_remove(m_policy_map, rkey))) != NULL) {
                delete tmp_policy;
            }
        }
    }
    m_num_bss = 0;
    if (m_ap_mld_map != NULL) {
        dm_ap_mld_t *ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_first(m_ap_mld_map));
        while (ap_mld != NULL) {
            dm_ap_mld_t *tmp_ap_mld = ap_mld;
            ap_mld = static_cast<dm_ap_mld_t *> (hash_map_get_next(m_ap_mld_map, ap_mld));
            em_long_string_t ap_mld_key;
            dm_easy_mesh_t::get_ap_mld_key(get_agent_al_interface_mac(), tmp_ap_mld->m_ap_mld_info.haul_type, ap_mld_key, sizeof(ap_mld_key));
            delete static_cast<dm_ap_mld_t *> (hash_map_remove(m_ap_mld_map, ap_mld_key));
        }
    }
    m_num_assoc_sta_mld = 0;
    m_num_unassoc_sta_metrics = 0;
    m_bsta_mld_present = false;
    m_db_cfg_param.db_cfg_type = db_cfg_type_none;
    m_colocated = false;
    m_is_ctlr = false;

    memset(&m_network.m_net_info, 0, sizeof(em_network_info_t));
    memset(&m_device.m_device_info, 0, sizeof(em_device_info_t));
    memset(&m_db_cfg_param, 0, sizeof(em_db_cfg_param_t));
    for (unsigned int i = 0; i < EM_MAX_ASSOC_STA_MLD; i++) {
        m_assoc_sta_mld[i].init();
    }

    m_mlo_policy[em_haul_type_fronthaul].use_mld_tlv = true;
    m_mlo_policy[em_haul_type_fronthaul].band_bitmap = EM_MLO_DEFAULT_BAND_BITMAP;

    m_mlo_policy[em_haul_type_backhaul].use_mld_tlv = true;
    m_mlo_policy[em_haul_type_backhaul].band_bitmap = EM_MLO_DEFAULT_BAND_BITMAP;
}

dm_easy_mesh_t::dm_easy_mesh_t(const dm_network_t& net)
    : m_wifi_data(nullptr)
{
    memcpy(&m_device.m_device_info.id, &net.m_net_info.ctrl_id, sizeof(em_interface_t));
    memcpy(&m_device.m_device_info.backhaul_alid, &net.m_net_info.ctrl_id, sizeof(em_interface_t));
    memcpy(&m_device.m_device_info.backhaul_mac, &net.m_net_info.ctrl_id, sizeof(em_interface_t));

    name_from_mac_address(&m_device.m_device_info.intf.mac, m_device.m_device_info.intf.name);  
    name_from_mac_address(&m_device.m_device_info.backhaul_alid.mac, m_device.m_device_info.backhaul_alid.name);    
    name_from_mac_address(&m_device.m_device_info.backhaul_mac.mac, m_device.m_device_info.backhaul_mac.name);  
}

dm_easy_mesh_t::dm_easy_mesh_t()
    : m_wifi_data(nullptr)
{
    m_num_preferences = 0;
    m_num_interfaces = 0;
    m_num_radios = 0;
    m_num_opclass = 0;
    m_num_bss = 0;
    m_num_net_ssids = 0;
    m_num_assoc_sta_mld = 0;
    m_num_unassoc_sta_metrics = 0;
    m_db_cfg_param.db_cfg_type = db_cfg_type_none;
    m_colocated = false;
    m_is_ctlr = false;
}

dm_easy_mesh_t::~dm_easy_mesh_t()
{
    deinit();
}
