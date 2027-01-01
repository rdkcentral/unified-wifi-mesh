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

#include <math.h>
#include <assert.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/filter.h>
#include <netinet/ether.h>
#include <netpacket/packet.h>
#include <ctype.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/time.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h>
#include <vector>
#include <array>
#include <map>
#include "em_eth.h"
#include "dm_easy_mesh_ctrl.h"
#include "dm_easy_mesh.h"
#include "em_ctrl.h"
#include "tr_181.h"
#include "util.h"
#include "em_crypto.h"
#include "em_base.h"
#include <cjson/cJSON.h>
#include "em_cmd_exec.h"
#include "em_cmd_reset.h"
#include "em_cmd_dev_test.h"
#include "em_cmd_remove_device.h"
#include "em_cmd_set_ssid.h"
#include "em_cmd_set_channel.h"
#include "em_cmd_scan_channel.h"
#include "em_cmd_set_radio.h"
#include "em_cmd_set_policy.h"
#include "em_cmd_topo_sync.h"
#include "em_cmd_em_config.h"
#include "em_cmd_cfg_renew.h"
#include "em_cmd_sta_assoc.h"
#include "em_cmd_sta_link_metrics.h"
#include "em_cmd_sta_steer.h"
#include "em_cmd_sta_disassoc.h"
#include "em_cmd_get_mld_config.h"
#include "em_cmd_mld_reconfig.h"
#include "em_cmd_bsta_cap.h"
#include "em_cmd_unassoc_sta_query.h"
#include "em_cmd_client_assoc_ctrl_req.h"
#include "em_cmd_beacon_query.h"
#include "em_cmd_backhaul_steer.h"

/* Number of Ethernet ports, read under the Ethernet data lock */
static uint32_t eth_num_ports(const em_device_info_t *di)
{
    std::lock_guard<std::mutex> lock(em_eth_data_mutex());
    return di->num_eth_ports;
}

/* Consistent copy of the Ethernet snapshots (ports, statistics and neighbors), taken under the Ethernet data lock */
typedef struct {
    uint8_t num_ports;
    em_eth_port_t ports[EM_MAX_ETH_PORTS];
    uint8_t num_stats;
    em_eth_stats_t stats[EM_MAX_ETH_PORTS];
    uint8_t num_neigh;
    em_eth_port_neigh_t neigh[EM_MAX_ETH_PORTS];
} eth_snapshot_t;

static void eth_take_snapshot(const em_device_info_t *di, eth_snapshot_t *snap)
{
    std::lock_guard<std::mutex> lock(em_eth_data_mutex());

    snap->num_ports = (di->num_eth_ports < EM_MAX_ETH_PORTS) ? di->num_eth_ports : EM_MAX_ETH_PORTS;
    memcpy(snap->ports, di->eth_ports, sizeof(snap->ports));
    snap->num_stats = (di->num_eth_stats < EM_MAX_ETH_PORTS) ? di->num_eth_stats : EM_MAX_ETH_PORTS;
    memcpy(snap->stats, di->eth_stats, sizeof(snap->stats));
    snap->num_neigh = (di->num_eth_neigh < EM_MAX_ETH_PORTS) ? di->num_eth_neigh : EM_MAX_ETH_PORTS;
    memcpy(snap->neigh, di->eth_neigh, sizeof(snap->neigh));
}

static em_eth_stats_t eth_find_stats(const eth_snapshot_t *snap, uint8_t port_id)
{
    em_eth_stats_t none;

    memset(&none, 0, sizeof(none));
    for (unsigned int i = 0; i < snap->num_stats; i++) {
        if (snap->stats[i].port_id == port_id) {
            return snap->stats[i];
        }
    }
    return none;
}

/* Neighbors of a port, NULL if it has none. The result points into the snapshot. */
static const em_eth_port_neigh_t *eth_find_neigh(const eth_snapshot_t *snap, uint8_t port_id)
{
    for (unsigned int i = 0; i < snap->num_neigh; i++) {
        if (snap->neigh[i].port_id == port_id) {
            return &snap->neigh[i];
        }
    }
    return NULL;
}

typedef std::array<unsigned char, 6> ethif_mac_t;
typedef std::map<ethif_mac_t, unsigned int> ethif_depth_t;

static ethif_depth_t ethif_build_depths()
{
    typedef ethif_mac_t mac_t;
    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    std::map<mac_t, std::vector<mac_t> > edges;
    ethif_depth_t depth;
    mac_t root = {};
    bool have_root = false;

    for (dm_easy_mesh_t *dm = ctrl->get_first_dm(); dm != NULL; dm = ctrl->get_next_dm(dm)) {
        mac_t self;
        memcpy(self.data(), dm->get_agent_al_interface_mac(), self.size());
        if (!have_root) {
            memcpy(root.data(), dm->get_ctrl_al_interface_mac(), root.size());
            have_root = true;
        }
        if (dm->get_colocated() && (self != root)) {
            edges[root].push_back(self);
            edges[self].push_back(root);
        }
        em_device_info_t *di = dm->get_device()->get_device_info();
        eth_snapshot_t dev_snap;
        eth_take_snapshot(di, &dev_snap);
        for (unsigned int i = 0; i < dev_snap.num_neigh; i++) {
            for (unsigned int j = 0; j < dev_snap.neigh[i].num_1905; j++) {
                mac_t n;
                memcpy(n.data(), dev_snap.neigh[i].neigh_1905[j], n.size());
                edges[self].push_back(n);
                edges[n].push_back(self);
            }
        }
        if ((di->backhaul_mac.media != em_media_type_ieee8023ab) &&
            (memcmp(di->backhaul_mac.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) != 0)) {
            dm_device_t *bhdev = ctrl->get_dm_ctrl()->get_dm_dev(di->id.dev_mac, di->backhaul_mac.mac);
            if (bhdev != NULL) {
                mac_t bh;
                memcpy(bh.data(), bhdev->get_device_info()->id.dev_mac, bh.size());
                edges[self].push_back(bh);
                edges[bh].push_back(self);
            }
        }
    }
    if (!have_root) {
        return depth;
    }

    std::vector<mac_t> queue(1, root);
    depth[root] = 0;
    for (size_t head = 0; head < queue.size(); head++) {
        for (const auto &next : edges[queue[head]]) {
            if (depth.find(next) == depth.end()) {
                depth[next] = depth[queue[head]] + 1;
                queue.push_back(next);
            }
        }
    }

    return depth;
}

struct ethif_depth_cache_t {
    bool built = false;
    ethif_depth_t depth;
    const ethif_depth_t &get()
    {
        if (!built) {
            depth = ethif_build_depths();
            built = true;
        }
        return depth;
    }
};

static bool ethif_is_upstream(const ethif_depth_t &depth, const unsigned char *dev_al_mac, const unsigned char *neigh_al_mac)
{
    ethif_mac_t dev, neigh;

    memcpy(dev.data(), dev_al_mac, dev.size());
    memcpy(neigh.data(), neigh_al_mac, neigh.size());

    ethif_depth_t::const_iterator d = depth.find(dev), n = depth.find(neigh);
    return (d != depth.end()) && (n != depth.end()) && (n->second < d->second);
}

/* Appends the Interface rows (and the Device./APDevice. neighbor sub-tables selected by sub: 0 all,
 * 1 Device, 2 APDevice) of an already taken snapshot, so the caller can derive the entry count from the same one */
static bus_error_t eth_append_rows(const char *root, const eth_snapshot_t *snap, const unsigned char *agent_al_mac,
    unsigned int if_idx, int sub, unsigned int nb_idx, bus_data_prop_t **property, ethif_depth_cache_t &depth_cache)
{
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    unsigned int num = snap->num_ports;

    for (unsigned int idx = 1; idx <= num; idx++) {
        em_eth_port_t port = snap->ports[idx - 1];
        em_eth_port_t *st = &port;
        char sub_root[sizeof(bus_name_string_t)] = { 0 };
        em_eth_stats_t stats = eth_find_stats(snap, st->port_id);

        if ((if_idx != 0) && (idx != if_idx)) {
            continue;
        }
        const em_eth_port_neigh_t *nb = eth_find_neigh(snap, st->port_id);
        if (nb_idx != 0) {
            unsigned int cnt = (nb == NULL) ? 0 : ((sub == 2) ? nb->num_1905 : nb->num_non1905);
            if (nb_idx > cnt) {
                return bus_error_invalid_namespace;
            }
        }

        if (sub == 0) {
            dm_ctrl->property_append_tail(property, root, idx, "PortID", st->port_id);
            dm_ctrl->property_append_tail(property, root, idx, "Name", static_cast<const char *>(st->name));
            dm_ctrl->property_append_tail(property, root, idx, "MACAddress", st->mac);
            dm_ctrl->property_append_tail(property, root, idx, "Enable", static_cast<bool>(st->admin_up));
            dm_ctrl->property_append_tail(property, root, idx, "Status", st->link_up ? "Up" : "Down");
            dm_ctrl->property_append_tail(property, root, idx, "DuplexMode", st->full_duplex ? "Full" : "Half");
            dm_ctrl->property_append_tail(property, root, idx, "MaxBitRate", static_cast<uint32_t>(em_eth_link_type_to_mbps(st->max_link_type)));
            dm_ctrl->property_append_tail(property, root, idx, "CurrentBitRate", static_cast<uint32_t>(em_eth_link_type_to_mbps(st->cur_link_type)));
            dm_ctrl->property_append_tail(property, root, idx, "Stats.BytesSent", static_cast<uint64_t>(stats.bytes_sent));
            dm_ctrl->property_append_tail(property, root, idx, "Stats.BytesReceived", static_cast<uint64_t>(stats.bytes_recv));
            dm_ctrl->property_append_tail(property, root, idx, "Stats.PacketsSent", static_cast<uint64_t>(stats.packets_sent));
            dm_ctrl->property_append_tail(property, root, idx, "Stats.PacketsReceived", static_cast<uint64_t>(stats.packets_recv));
            dm_ctrl->property_append_tail(property, root, idx, "Stats.ErrorsSent", static_cast<uint64_t>(stats.tx_errors));
            dm_ctrl->property_append_tail(property, root, idx, "Stats.ErrorsReceived", static_cast<uint64_t>(stats.rx_errors));
            dm_ctrl->property_append_tail(property, root, idx, "Stats.MulticastPacketsReceived", static_cast<uint64_t>(stats.mcast_packets_recv));
            dm_ctrl->property_append_tail(property, root, idx, "DeviceNumberOfEntries", static_cast<uint32_t>(nb == NULL ? 0 : nb->num_non1905));
            dm_ctrl->property_append_tail(property, root, idx, "APDeviceNumberOfEntries", static_cast<uint32_t>(nb == NULL ? 0 : nb->num_1905));
        }
        if (nb == NULL) {
            continue;
        }

        if ((sub == 0) || (sub == 1)) {
            snprintf(sub_root, sizeof(sub_root) - 1, "%s%u.Device.", root, idx);
            for (unsigned int j = 0; j < nb->num_non1905; j++) {
                if ((nb_idx != 0) && (j + 1 != nb_idx)) {
                    continue;
                }
                dm_ctrl->property_append_tail(property, sub_root, j + 1, "MACAddress", const_cast<unsigned char *>(nb->neigh_non1905[j]));
            }
        }
        if ((sub == 0) || (sub == 2)) {
            snprintf(sub_root, sizeof(sub_root) - 1, "%s%u.APDevice.", root, idx);
            for (unsigned int j = 0; j < nb->num_1905; j++) {
                if ((nb_idx != 0) && (j + 1 != nb_idx)) {
                    continue;
                }
                dm_ctrl->property_append_tail(property, sub_root, j + 1, "MACAddress", const_cast<unsigned char *>(nb->neigh_1905[j]));
                dm_ctrl->property_append_tail(property, sub_root, j + 1, "Upstream",
                    ethif_is_upstream(depth_cache.get(), agent_al_mac, nb->neigh_1905[j]));
            }
        }
    }

    return bus_error_success;
}

extern em_network_topo_t *g_network_topology;

bus_error_t em_ctrl_t::cmd_setssid(const char *method_name, const bus_data_prop_t *input_params, bus_data_prop_t **output_params, void *async_handle)
{
    em_subdoc_info_t *subdoc = NULL;
    unsigned char buff[sizeof(em_subdoc_info_t) + EM_IO_BUFF_SZ];
    cJSON *json = NULL, *root = NULL, *new_json = NULL, *ssid_list = NULL, *target = NULL, *item = NULL, *ssid_item = NULL, *child = NULL, *next = NULL, *band_arr = NULL;
    char *updated_json = NULL;
    const bus_data_prop_t *prop = NULL;
    char ssid[TR181_SSID_MAX_LEN + 1] = {0};
    char passphrase[TR181_PASSPHRASE_MAX_LEN + 1] = {0};
    char band[TR181_BAND_MAX_LEN + 1] = {0};
    char addremove[TR181_ADDREMOVE_MAX_LEN + 1] = {0};
    char HaulType[TR181_HAULTYPE_MAX_LEN + 1] = {0};
    char AKMsAllowed[TR181_AKMS_MAX_LEN + 1] = {0};
    bool akms_given = false;
    size_t json_len = 0;

    (void)method_name;
    (void)async_handle;

    if (!input_params) {
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_invalid_input;
    }

    // Parse input parameters
    for (prop = input_params; prop; prop = prop->next_data) {
        if (strcmp(prop->name, "SSID") == 0) {
            tr_181_t::tr181_copy_prop_string(prop, ssid, sizeof(ssid));
        } else if (strcmp(prop->name, "AddRemoveChange") == 0) {
            tr_181_t::tr181_copy_prop_string(prop, addremove, sizeof(addremove));
        } else if (strcmp(prop->name, "PassPhrase") == 0) {
            tr_181_t::tr181_copy_prop_string(prop, passphrase, sizeof(passphrase));
        } else if (strcmp(prop->name, "Band") == 0) {
            tr_181_t::tr181_copy_prop_string(prop, band, sizeof(band));
        } else if (strcmp(prop->name, "HaulType") == 0) {
            tr_181_t::tr181_copy_prop_string(prop, HaulType, sizeof(HaulType));
        } else if (strcmp(prop->name, "AKMsAllowed") == 0) {
            /* An empty string is Open, a failed copy is not: both leave the buffer empty. */
            if (tr_181_t::tr181_copy_prop_string(prop, AKMsAllowed, sizeof(AKMsAllowed)) == false) {
                if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                return bus_error_invalid_input;
            }
            akms_given = true;
            /* Full buffer = truncated input, longer than any valid akm_t value. */
            if (strnlen(AKMsAllowed, sizeof(AKMsAllowed)) >= TR181_AKMS_MAX_LEN) {
                if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                return bus_error_invalid_input;
            }
        }
    }

    //Mandatory parameters: SSID and AddRemoveChange.
    if (!ssid[0] || !addremove[0]) {
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_invalid_input;
    }

    // Initialize subdoc with NetworkSSIDList template.
    subdoc = reinterpret_cast<em_subdoc_info_t *>(buff);
    memset(subdoc, 0, sizeof(em_subdoc_info_t));
    strncpy(subdoc->name, "NetworkSSIDList", sizeof(subdoc->name) - 1);

    // get current config for NetworkSSIDList and parse as JSON.
    em_ctrl_t *em_ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!em_ctrl) {
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_invalid_input;
    }
    em_ctrl->get_dm_ctrl()->get_config(const_cast<char *>(GLOBAL_NET_ID), subdoc);
    json = cJSON_Parse(subdoc->buff);
    if (!json) {
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_invalid_input;
    }

    // Create new JSON with root "wfa-dataelements:SetSSID" and move existing items under it.
    root = cJSON_CreateObject();
    new_json = cJSON_CreateObject();
    if (!root || !new_json) {
        cJSON_Delete(root);
        cJSON_Delete(new_json);
        cJSON_Delete(json);
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_out_of_resources;
    }
    if (!cJSON_AddStringToObject(new_json, "ID", GLOBAL_NET_ID)) {
        cJSON_Delete(root);
        cJSON_Delete(new_json);
        cJSON_Delete(json);
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_out_of_resources;
    }

    // Move all items from original JSON to new JSON under "wfa-dataelements:SetSSID".
    child = json->child;
    while (child) {
        next = child->next;
        cJSON_DetachItemViaPointer(json, child);
        cJSON_AddItemToObject(new_json, child->string, child);
        child = next;
    }
    cJSON_Delete(json);

    // Add new JSON as child of root and update subdoc buffer.
    json = new_json;
    new_json = NULL;
    cJSON_AddItemToObject(root, "wfa-dataelements:SetSSID", json);

    ssid_list = cJSON_GetObjectItem(json, "NetworkSSIDList");
    if (!ssid_list || !cJSON_IsArray(ssid_list)) {
        cJSON_Delete(root);
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_invalid_input;
    }

    // Validate AddRemoveChange value and determine operation type.
    bool is_add = (strcmp(addremove, "Add") == 0);
    bool is_remove = (strcmp(addremove, "Remove") == 0);
    bool is_change = (strcmp(addremove, "Change") == 0);
    if (!is_add && !is_remove && !is_change) {
        cJSON_Delete(root);
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_invalid_input;
    }

    // If HaulType provided, create array for comparison/assignment (only for Add or Change).
    cJSON *haul_arr = NULL;
    if ((is_add || is_change) && HaulType[0]) {
    haul_arr = tr_181_t::create_haultype_array(HaulType);
        if (!haul_arr) {
            cJSON_Delete(root);
            if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            return bus_error_invalid_input;
        }
    }

    // Search for existing item to change/remove (match by HaulType if provided, otherwise by SSID).
    int target_index = -1, ssid_idx = 0;
    bool match_by_haul = (is_change && HaulType[0]);
    cJSON_ArrayForEach(item, ssid_list) {
        if (match_by_haul) {
            if (tr_181_t::item_matches_haultype(item, HaulType)) {
                target = item;
                target_index = ssid_idx;
                break;
            }
        } else {
            ssid_item = cJSON_GetObjectItem(item, "SSID");
            if (cJSON_IsString(ssid_item) && ssid_item->valuestring && strcmp(ssid_item->valuestring, ssid) == 0) {
                target = item;
                target_index = ssid_idx;
                break;
            }
        }
        ssid_idx++;
    }

    // Perform requested operation on target item.
    // For Add, create new item. For Change/Remove, modify/delete existing item.
    if (target) {
        if (is_remove) {
            if (target_index >= 0) cJSON_DeleteItemFromArray(ssid_list, target_index);
        } else {
            if (ssid[0]) {
                cJSON *ssid_item_new = cJSON_CreateString(ssid);
                if (!ssid_item_new) {
                    if (haul_arr) cJSON_Delete(haul_arr);
                    cJSON_Delete(root);
                    if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                    return bus_error_out_of_resources;
                }
                cJSON_ReplaceItemInObject(target, "SSID", ssid_item_new);
            }
            if (passphrase[0]) {
                cJSON *passphrase_item = cJSON_CreateString(passphrase);
                if (!passphrase_item) {
                    if (haul_arr) cJSON_Delete(haul_arr);
                    cJSON_Delete(root);
                    if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                    return bus_error_out_of_resources;
                }
                cJSON_ReplaceItemInObject(target, "PassPhrase", passphrase_item);
            }
            if (band[0]) {
                band_arr = cJSON_CreateArray();
                if (!band_arr) {
                    if (haul_arr) cJSON_Delete(haul_arr);
                    cJSON_Delete(root);
                    if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                    return bus_error_out_of_resources;
                }
                cJSON *band_item = cJSON_CreateString(band);
                if (!band_item) {
                    cJSON_Delete(band_arr);
                    if (haul_arr) cJSON_Delete(haul_arr);
                    cJSON_Delete(root);
                    if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                    return bus_error_out_of_resources;
                }
                cJSON_AddItemToArray(band_arr, band_item);
                cJSON_ReplaceItemInObject(target, "Band", band_arr);
            }
            if (haul_arr) {
                cJSON_ReplaceItemInObject(target, "HaulType", haul_arr);
                haul_arr = NULL;
            }
            if (akms_given) {
                /* BBF TR-181 SetSSID() input AKMsAllowed (since 2.17): update the
                 * entry's AKMsAllowed and derive the internal AuthType used to
                 * build the WSC M2 auth type. An empty value is an empty list,
                 * which selects an open BSS. */
                cJSON *akms_arr = tr_181_t::create_akms_array(AKMsAllowed);
                if (!akms_arr) {
                    cJSON_Delete(root);
                    if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                    return bus_error_invalid_input;
                }
                const char *auth_str = tr_181_t::akms_array_to_auth_type(akms_arr);
                cJSON *auth_item = (auth_str != NULL) ? cJSON_CreateString(auth_str) : NULL;
                if (!auth_item) {
                    cJSON_Delete(akms_arr);
                    cJSON_Delete(root);
                    if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                    return bus_error_out_of_resources;
                }
                cJSON_ReplaceItemInObject(target, "AKMsAllowed", akms_arr);
                cJSON_ReplaceItemInObject(target, "AuthType", auth_item);
            }
        }
    } else if (is_add) {
        target = cJSON_CreateObject();
        if (!target) {
            if (haul_arr) cJSON_Delete(haul_arr);
            cJSON_Delete(root);
            if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            return bus_error_out_of_resources;
        }
        cJSON_AddItemToArray(ssid_list, target);
        if (ssid[0] && !cJSON_AddStringToObject(target, "SSID", ssid)) {
            if (haul_arr) cJSON_Delete(haul_arr);
            cJSON_Delete(root);
            if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            return bus_error_out_of_resources;
        }
        if (passphrase[0] && !cJSON_AddStringToObject(target, "PassPhrase", passphrase)) {
            if (haul_arr) cJSON_Delete(haul_arr);
            cJSON_Delete(root);
            if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            return bus_error_out_of_resources;
        }
        if (band[0]) {
            band_arr = cJSON_CreateArray();
            if (!band_arr) {
                if (haul_arr) cJSON_Delete(haul_arr);
                cJSON_Delete(root);
                if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                return bus_error_out_of_resources;
            }
            cJSON *band_item = cJSON_CreateString(band);
            if (!band_item) {
                cJSON_Delete(band_arr);
                if (haul_arr) cJSON_Delete(haul_arr);
                cJSON_Delete(root);
                if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                return bus_error_out_of_resources;
            }
            cJSON_AddItemToArray(band_arr, band_item);
            cJSON_AddItemToObject(target, "Band", band_arr);
        }
        if (haul_arr) {
            cJSON_AddItemToObject(target, "HaulType", haul_arr);
            haul_arr = NULL;
        }
        if (akms_given) {
            cJSON *akms_arr = tr_181_t::create_akms_array(AKMsAllowed);
            if (!akms_arr) {
                cJSON_Delete(root);
                if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                return bus_error_invalid_input;
            }
            const char *auth_str = tr_181_t::akms_array_to_auth_type(akms_arr);
            cJSON *auth_item = (auth_str != NULL) ? cJSON_CreateString(auth_str) : NULL;
            if (!auth_item) {
                cJSON_Delete(akms_arr);
                cJSON_Delete(root);
                if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                return bus_error_out_of_resources;
            }
            cJSON_AddItemToObject(target, "AKMsAllowed", akms_arr);
            cJSON_AddItemToObject(target, "AuthType", auth_item);
        }
    } else {
        if (haul_arr) cJSON_Delete(haul_arr);
        cJSON_Delete(root);
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_invalid_input;
    }

    // Convert updated JSON back to string and store in subdoc buffer.
    updated_json = cJSON_PrintUnformatted(root);
    if (!updated_json) {
        cJSON_Delete(root);
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_out_of_resources;
    }

    // Ensure updated JSON fits in buffer.
    json_len = strlen(updated_json);
    if (json_len >= EM_IO_BUFF_SZ) {
        free(updated_json);
        cJSON_Delete(root);
        if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        return bus_error_invalid_input;
    }

    memcpy(subdoc->buff, updated_json, json_len);
    subdoc->buff[json_len] = '\0';

    // uncomment below line to log the updated JSON before sending to DM; can be helpful for debugging.
    /*
    cJSON *json_obj;
    json_obj = cJSON_Parse(subdoc->buff);
    if (json_obj) {
        char *new_json = cJSON_Print(json_obj);
        em_printfout("Updated and formatted JSON:\n%s", new_json);
        free(new_json);
        cJSON_Delete(json_obj);
    } else {
        em_printfout("Invalid JSON in subdoc->buff");
    }
    */

    em_ctrl->io_process(em_bus_event_type_set_ssid, subdoc->buff, json_len);
    free(updated_json);
    cJSON_Delete(root);

    if (output_params) *output_params = tr_181_t::tr181_set_status_output_prop("Success");
    return bus_error_success;
}

bus_error_t em_ctrl_t::cmd_unassocstalinkmetricsquery(const char *method_name, const bus_data_prop_t *input_params, bus_data_prop_t **output_params, void *async_handle)
{
    (void)async_handle;
    const char *name = method_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    const bus_data_prop_t *prop = NULL;
    int op_class = -1;
    int ch_idx;
    unsigned int ch_cnt = 0;
    tr181_unassoc_ch_item_t ch_items[TR181_CHITEM_MAX_CNT] = {};
    em_subdoc_info_t *subdoc = NULL;
    alignas(em_subdoc_info_t) unsigned char buff[sizeof(em_subdoc_info_t) + EM_IO_BUFF_SZ];
    cJSON *root = NULL, *json = NULL;
    cJSON *unassoc_arr = NULL, *unassoc_obj = NULL;
    cJSON *ch_arr = NULL, *ch_obj = NULL;
    cJSON *sta_mac_arr = NULL, *sta_mac_obj = NULL;
    mac_addr_str_t mac_str;
    char *json_buff = NULL;
    size_t json_len = 0;
    bus_error_t rc;

    param = (name ? strrchr(name, '.') : NULL);
    if (param == NULL) {
        em_printfout("Invalid method name");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    ++param;
    if (strcmp("X_AIRTIES_UnassociatedStaLinkMetricsQuery()", param) != 0) {
        em_printfout("Invalid method");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_method;
    }

    em_ctrl_t *em_ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!em_ctrl) {
        em_printfout("Controller not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_general;
    }
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_device_info_t *di = dm->get_device()->get_device_info();

    /* Most of the parameters are mandatory, parse them */
    for (prop = input_params; prop; prop = prop->next_data) {
        if (strcmp(prop->name, "OpClass") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &op_class)) {
                goto invalid;
            }
        } else if (strncmp(prop->name, "Channel.", sizeof("Channel.") - 1) == 0) {
            if (!tr_181_t::parse_object_index(prop->name, &ch_idx)) {
                em_printfout("Parse unassoc index failed");
                goto invalid;
            }
            if (ch_idx < 1 || ch_idx > TR181_CHITEM_MAX_CNT) {
                em_printfout("Invalid ch_idx: %d", ch_idx);
                goto invalid;
            }
            if (ch_idx > static_cast<int> (ch_cnt)) {
                ch_cnt = static_cast<unsigned int> (ch_idx);
            }
            --ch_idx;
            if (!tr_181_t::parse_unassoc_ch_obj(prop, &ch_items[ch_idx])) {
                em_printfout("Parse unassoc ch_item failed");
                goto invalid;
            }
        } else {
invalid:
            em_printfout("Invalid parameter: %s", prop->name);
            if (output_params) {
                *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            }
            return bus_error_invalid_input;
        }
    }

    /* Mandatory parameters: OpClass and a valid Channel object list */
    if (op_class < 0 || ch_cnt == 0) {
        em_printfout("Mandatory parameters missing");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    for (unsigned int c = 0; c < ch_cnt; c++) {
        tr181_unassoc_ch_item_t *ch_item = &ch_items[c];
        if (ch_item->channel <= 0 || ch_item->sta_cnt == 0) {
            em_printfout("Invalid Channel[%d] parameter", c);
            if (output_params) {
                *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            }
            return bus_error_invalid_input;
        }
        for (unsigned int s = 0; s < ch_item->sta_cnt; s++) {
            if (!ch_item->sta_macs[s][0]) {
                em_printfout("Invalid Channel[%d].STA[%d] parameter", c, s);
                if (output_params) {
                    *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
                }
                return bus_error_invalid_input;
            }
        }
    }

    /* Prepare subdoc to be processed with command */
    subdoc = reinterpret_cast<em_subdoc_info_t *>(buff);
    memset(subdoc, 0, sizeof(em_subdoc_info_t));
    strncpy(subdoc->name, "UnassocSTAQuery", sizeof(subdoc->name) - 1);

    /* Create json with root "wfa-dataelements:UnassocSTAQuery" and fill
     * with necessary parameters we extract from path */
    rc = bus_error_out_of_resources;
    root = cJSON_CreateObject();
    json = cJSON_CreateObject();
    if (!root || !json) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(root, "wfa-dataelements:UnassocSTAQuery", json)) {
        em_printfout("Add item failed");
        cJSON_Delete(json);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(di->intf.mac, mac_str);
    if (!cJSON_AddStringToObject(json, "AlMac", mac_str)) {
        em_printfout("Add Device ID failed");
        goto cleanup;
    }
    /* Add method parameters */
    unassoc_arr = cJSON_AddArrayToObject(json, "UnassocStaQueryList");
    if (!unassoc_arr) {
        em_printfout("Add UnassocStaQueryList failed");
        goto cleanup;
    }
    unassoc_obj = cJSON_CreateObject();
    if (!unassoc_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(unassoc_arr, unassoc_obj)) {
        em_printfout("Add UnassocStaQuery failed");
        cJSON_Delete(unassoc_obj);
        goto cleanup;
    }
    if (!cJSON_AddNumberToObject(unassoc_obj, "opclass", op_class)) {
        em_printfout("Add opclass failed");
        goto cleanup;
    }
    ch_arr = cJSON_AddArrayToObject(unassoc_obj, "channels");
    if (!ch_arr) {
        em_printfout("Add channels array failed");
        goto cleanup;
    }
    for (unsigned int c = 0; c < ch_cnt; c++) {
        ch_obj = cJSON_CreateObject();
        if (!ch_obj) {
            em_printfout("Create object failed");
            goto cleanup;
        }
        if (!cJSON_AddItemToArray(ch_arr, ch_obj)) {
            em_printfout("Add Channel failed");
            cJSON_Delete(ch_obj);
            goto cleanup;
        }
        tr181_unassoc_ch_item_t *ch_item = &ch_items[c];
        if (!cJSON_AddNumberToObject(ch_obj, "channel", ch_item->channel)) {
            em_printfout("Add channel failed");
            goto cleanup;
        }
        sta_mac_arr = cJSON_AddArrayToObject(ch_obj, "sta_macs");
        if (!sta_mac_arr) {
            em_printfout("Add sta_macs array failed");
            goto cleanup;
        }
        for (unsigned int s = 0; s < ch_item->sta_cnt; s++) {
            sta_mac_obj = cJSON_CreateString(ch_item->sta_macs[s]);
            if (!sta_mac_obj) {
                em_printfout("Create string failed");
                goto cleanup;
            }
            if (!cJSON_AddItemToArray(sta_mac_arr, sta_mac_obj)) {
                em_printfout("Add item failed");
                cJSON_Delete(sta_mac_obj);
                goto cleanup;
            }
        }
    }

    /* Convert JSON back to string and store in subdoc buffer. */
    json_buff = cJSON_PrintUnformatted(root);
    if (!json_buff) {
        em_printfout("Create output buffer failed");
        rc = bus_error_out_of_resources;
        goto cleanup;
    }
    /* Ensure updated JSON fits in buffer. */
    json_len = strlen(json_buff);
    if (json_len >= EM_IO_BUFF_SZ) {
        em_printfout("Buffer too big for subdoc");
        free(json_buff);
        rc = bus_error_invalid_input;
        goto cleanup;
    }
    memcpy(subdoc->buff, json_buff, json_len);
    subdoc->buff[json_len] = '\0';

    // uncomment below lines to log the updated JSON before sending to DM; can be helpful for debugging.
    /*
    cJSON *json_obj;
    json_obj = cJSON_Parse(subdoc->buff);
    if (json_obj) {
        char *new_json = cJSON_Print(json_obj);
        em_printfout("Updated and formatted JSON:\n%s", new_json);
        free(new_json);
        cJSON_Delete(json_obj);
    } else {
        em_printfout("Invalid JSON in subdoc->buff");
    }
    */

    em_ctrl->io_process(em_bus_event_type_unassoc_sta_query, subdoc->buff, json_len);
    free(json_buff);
    cJSON_Delete(root);

    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Success");
    }

    return bus_error_success;

cleanup:
    cJSON_Delete(root);
    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
    }
    return rc;
}

bool dm_easy_mesh_ctrl_t::is_valid_instance_token(const char *instance, bool is_num)
{
    if (!is_num) {
        return true;    /* alias token: looked up by MAC string */
    }
    if (instance == NULL || *instance == '\0') {
        return false;
    }
    for (const char *p = instance; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
    }
    errno = 0;
    long v = strtol(instance, NULL, 10);
    return errno != ERANGE && v >= 1 && v <= INT_MAX;
}

bus_error_t em_ctrl_t::cmd_steerwifibh(const char *method_name, const bus_data_prop_t *input_params, bus_data_prop_t **output_params, void *async_handle)
{
    (void)async_handle;
    const char *name = method_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    const bus_data_prop_t *prop = NULL;
    char target[TR181_BSSID_MAX_LEN + 1] = { 0 };
    int channel = -1;
    int timeout = -1;
    em_subdoc_info_t *subdoc = NULL;
    unsigned char buff[sizeof(em_subdoc_info_t) + EM_IO_BUFF_SZ];
    cJSON *root = NULL, *json = NULL, *net_obj = NULL;
    cJSON *dev_list = NULL, *dev_obj = NULL;
    cJSON *steer_obj = NULL;
    mac_addr_str_t mac_str;
    char *json_buff = NULL;
    size_t json_len = 0;
    bus_error_t rc;

    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        em_printfout("Invalid method name");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    ++param;
    if (strcmp("SteerWiFiBackhaul()", param) != 0) {
        em_printfout("Invalid method");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_method;
    }

    em_ctrl_t *em_ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!em_ctrl) {
        em_printfout("Controller not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_general;
    }
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    if (strlen(name) < sizeof(DATAELEMS_NETWORK) ||
        strchr(name + sizeof(DATAELEMS_NETWORK), '.') == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL || (is_num && name[-1] != '.') ||
        !dm_easy_mesh_ctrl_t::is_valid_instance_token(instance, is_num)) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_device_info_t *di = dm->get_device()->get_device_info();

    /* Most of the parameters are mandatory, parse them */
    for (prop = input_params; prop; prop = prop->next_data) {
        if (strcmp(prop->name, "TargetBSS") == 0) {
            if (!tr_181_t::tr181_copy_prop_string(prop, target, sizeof(target))) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "Channel") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &channel)) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "TimeOut") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &timeout)) {
                goto invalid;
            }
        } else {
invalid:
            em_printfout("Invalid parameter: %s", prop->name);
            if (output_params) {
                *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            }
            return bus_error_invalid_input;
        }
    }
    /* Mandatory parameters: TargetBSS and TimeOut */
    if (!target[0] || timeout < 0) {
        em_printfout("Mandatory parameters missing");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    /* Prepare subdoc to be processed with command */
    subdoc = reinterpret_cast<em_subdoc_info_t *>(buff);
    memset(subdoc, 0, sizeof(em_subdoc_info_t));
    strncpy(subdoc->name, "SteerWiFiBackhaul", sizeof(subdoc->name) - 1);

    /* Create json with root "wfa-dataelements:SteerWiFiBackhaul" and fill
     * with necessary parameters we extract from path */
    rc = bus_error_out_of_resources;
    root = cJSON_CreateObject();
    json = cJSON_CreateObject();
    if (!root || !json) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(root, "wfa-dataelements:SteerWiFiBackhaul", json)) {
        em_printfout("Add item failed");
        cJSON_Delete(json);
        goto cleanup;
    }
    /* Add Network parameters */
    net_obj = cJSON_AddObjectToObject(json, "Network");
    if (!net_obj) {
        em_printfout("Add Network failed");
        goto cleanup;
    }
    if (!cJSON_AddStringToObject(net_obj, "ID", GLOBAL_NET_ID)) {
        em_printfout("Add Network ID failed");
        goto cleanup;
    }
    /* Add Device parameters */
    dev_list = cJSON_AddArrayToObject(net_obj, "DeviceList");
    if (!dev_list) {
        em_printfout("Add DeviceList failed");
        goto cleanup;
    }
    dev_obj = cJSON_CreateObject();
    if (!dev_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(dev_list, dev_obj)) {
        em_printfout("Add Device failed");
        cJSON_Delete(dev_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(di->intf.mac, mac_str);
    if (!cJSON_AddStringToObject(dev_obj, "ID", mac_str)) {
        em_printfout("Add Device ID failed");
        goto cleanup;
    }
    /* Add method parameters */
    steer_obj = cJSON_CreateObject();
    if (!steer_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(dev_obj, "SteerWiFiBackhaul", steer_obj)) {
        em_printfout("Add SteerWiFiBackhaul failed");
        cJSON_Delete(steer_obj);
        goto cleanup;
    }
    /* TODO: Validity check of parameters? */
    if (!cJSON_AddStringToObject(steer_obj, "TargetBSS", target)) {
        em_printfout("Add TargetBSS failed");
        goto cleanup;
    }
    if (channel > 0) {
        if (!cJSON_AddNumberToObject(steer_obj, "Channel", channel)) {
            em_printfout("Add Channel failed");
            goto cleanup;
        }
    }
    if (!cJSON_AddNumberToObject(steer_obj, "TimeOut", timeout)) {
        em_printfout("Add TimeOut failed");
        goto cleanup;
    }

    /* Convert JSON back to string and store in subdoc buffer. */
    json_buff = cJSON_PrintUnformatted(root);
    if (!json_buff) {
        em_printfout("Create output buffer failed");
        rc = bus_error_out_of_resources;
        goto cleanup;
    }
    /* Ensure updated JSON fits in buffer. */
    json_len = strlen(json_buff);
    if (json_len >= EM_IO_BUFF_SZ) {
        em_printfout("Buffer too big for subdoc");
        free(json_buff);
        rc = bus_error_invalid_input;
        goto cleanup;
    }
    memcpy(subdoc->buff, json_buff, json_len);
    subdoc->buff[json_len] = '\0';

    // uncomment below line to log the updated JSON before sending to DM; can be helpful for debugging.
    /*
    cJSON *json_obj;
    json_obj = cJSON_Parse(subdoc->buff);
    if (json_obj) {
        char *new_json = cJSON_Print(json_obj);
        em_printfout("Updated and formatted JSON:\n%s", new_json);
        free(new_json);
        cJSON_Delete(json_obj);
    } else {
        em_printfout("Invalid JSON in subdoc->buff");
    }
    */

    /* The terminating NUL is copied too, the event buffer is parsed as a string. */
    em_ctrl->io_process(em_bus_event_type_backhaul_steer, subdoc->buff,
        static_cast<unsigned int>(json_len + 1));
    free(json_buff);
    cJSON_Delete(root);

    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Success");
    }

    return bus_error_success;

cleanup:
    cJSON_Delete(root);
    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
    }
    return rc;
}

bus_error_t em_ctrl_t::cmd_channelscan(const char *method_name, const bus_data_prop_t *input_params, bus_data_prop_t **output_params, void *async_handle)
{
    (void)async_handle;
    const char *name = method_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    const bus_data_prop_t *prop = NULL;
    char ch_list[TR181_CHLIST_MAX_LEN + 1] = { 0 };
    int op_class = -1;
    em_subdoc_info_t *subdoc = NULL;
    unsigned char buff[sizeof(em_subdoc_info_t) + EM_IO_BUFF_SZ];
    cJSON *root = NULL, *json = NULL, *net_obj = NULL;
    cJSON *dev_list = NULL, *dev_obj = NULL;
    cJSON *radio_list = NULL, *radio_obj = NULL;
    cJSON *chscan_arr = NULL, *chscan_obj = NULL;
    cJSON *chlist_arr = NULL, *chlist_obj = NULL;
    mac_addr_str_t mac_str;
    char *json_buff = NULL;
    size_t json_len = 0;
    bus_error_t rc;

    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        em_printfout("Invalid method name");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    ++param;
    if (strcmp("ChannelScanRequest()", param) != 0) {
        em_printfout("Invalid method");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_method;
    }

    em_ctrl_t *em_ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!em_ctrl) {
        em_printfout("Controller not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_general;
    }
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    if (strlen(name) < sizeof(DATAELEMS_NETWORK)) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_device_info_t *di = dm->get_device()->get_device_info();

    /* Extract radio instance (numeric or alias), find the radio dm object
     * for that instance, and finally get info struct for radio dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    
    dm_radio_t *radio = dm_ctrl->get_dm_radio(dm, instance, is_num);

    if (radio == NULL) {
        em_printfout("Radio not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    /* Input parameters are optional, parse if any */
    for (prop = input_params; prop; prop = prop->next_data) {
        if (strcmp(prop->name, "OpClass") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &op_class)) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "ChannelList") == 0) {
            if (!tr_181_t::tr181_copy_prop_string(prop, ch_list, sizeof(ch_list))) {
                goto invalid;
            }
        } else if ((strcmp(prop->name, "ScanType") == 0) ||
                   (strcmp(prop->name, "DwellTime") == 0) ||
                   (strcmp(prop->name, "DFSDwellTime") == 0) ||
                   (strcmp(prop->name, "HomeTime") == 0)) {
            continue;
        } else {
invalid:
            em_printfout("Invalid parameter: %s", prop->name);
            if (output_params) {
                *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            }
            return bus_error_invalid_input;
        }
    }
    /* Mandatory parameters: OpClass and ChannelList if any one of them is provided */
    if ((op_class > 0 && !ch_list[0]) || (ch_list[0] && op_class < 0)) {
        em_printfout("Mandatory parameters missing");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    /* Prepare subdoc to be processed with command */
    subdoc = reinterpret_cast<em_subdoc_info_t *>(buff);
    memset(subdoc, 0, sizeof(em_subdoc_info_t));
    strncpy(subdoc->name, "ChannelScanRequest", sizeof(subdoc->name) - 1);

    /* Create json with root "wfa-dataelements:ChannelScanRequest" and fill
     * with necessary parameters we extract from path */
    rc = bus_error_out_of_resources;
    root = cJSON_CreateObject();
    json = cJSON_CreateObject();
    if (!root || !json) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(root, "wfa-dataelements:ChannelScanRequest", json)) {
        em_printfout("Add item failed");
        cJSON_Delete(json);
        goto cleanup;
    }
    /* Add Network parameters */
    net_obj = cJSON_AddObjectToObject(json, "Network");
    if (!net_obj) {
        em_printfout("Add Network failed");
        goto cleanup;
    }
    if (!cJSON_AddStringToObject(net_obj, "ID", GLOBAL_NET_ID)) {
        em_printfout("Add Network ID failed");
        goto cleanup;
    }
    /* Add Device parameters */
    dev_list = cJSON_AddArrayToObject(net_obj, "DeviceList");
    if (!dev_list) {
        em_printfout("Add DeviceList failed");
        goto cleanup;
    }
    dev_obj = cJSON_CreateObject();
    if (!dev_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(dev_list, dev_obj)) {
        em_printfout("Add Device failed");
        cJSON_Delete(dev_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(di->intf.mac, mac_str);
    if (!cJSON_AddStringToObject(dev_obj, "ID", mac_str)) {
        em_printfout("Add Device ID failed");
        goto cleanup;
    }
    /* Add Radio parameters */
    radio_list = cJSON_AddArrayToObject(dev_obj, "RadioList");
    if (!radio_list) {
        em_printfout("Add RadioList failed");
        goto cleanup;
    }
    radio_obj = cJSON_CreateObject();
    if (!radio_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(radio_list, radio_obj)) {
        em_printfout("Add Radio failed");
        cJSON_Delete(radio_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(ri->id.ruid, mac_str);
    if (!cJSON_AddStringToObject(radio_obj, "ID", mac_str)) {
        em_printfout("Add Radio ID failed");
        goto cleanup;
    }
    /* Add method parameters */
    chscan_arr = cJSON_AddArrayToObject(radio_obj, "ChannelScanParameters");
    if (!chscan_arr) {
        em_printfout("Add ChannelScanParameters failed");
        goto cleanup;
    }
    chscan_obj = cJSON_CreateObject();
    if (!chscan_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(chscan_arr, chscan_obj)) {
        em_printfout("Add item failed");
        cJSON_Delete(chscan_obj);
        goto cleanup;
    }
    if (op_class > 0) {
        /* TODO: Validity check of parameters? */
        if (!cJSON_AddNumberToObject(chscan_obj, "Class", op_class)) {
            em_printfout("Add OpClass failed");
            goto cleanup;
        }
        chlist_arr = cJSON_AddArrayToObject(chscan_obj, "ChannelList");
        if (!chlist_arr) {
            em_printfout("Add ChannelList failed");
            goto cleanup;
        }
        std::string chlist_str = ch_list;
        std::vector<std::string> channels = util::split_by_delim(chlist_str, ',');
        for (unsigned int i = 0; i < channels.size(); i++) {
            char *ep = NULL;
            int channel = static_cast<int> (std::strtol(channels[i].c_str(), &ep, 10));
            if (ep == channels[i].c_str() || *ep != '\0') {
                em_printfout("Invalid channel");
                rc = bus_error_invalid_input;
                goto cleanup;
            }
            chlist_obj = cJSON_CreateNumber(channel);
            if (!chlist_obj) {
                em_printfout("Create number failed");
                goto cleanup;
            }
            if (!cJSON_AddItemToArray(chlist_arr, chlist_obj)) {
                em_printfout("Add item failed");
                cJSON_Delete(chlist_obj);
                goto cleanup;
            }
        }
    }

    /* Convert JSON back to string and store in subdoc buffer. */
    json_buff = cJSON_PrintUnformatted(root);
    if (!json_buff) {
        em_printfout("Create output buffer failed");
        rc = bus_error_out_of_resources;
        goto cleanup;
    }
    /* Ensure updated JSON fits in buffer. */
    json_len = strlen(json_buff);
    if (json_len >= EM_IO_BUFF_SZ) {
        em_printfout("Buffer too big for subdoc");
        free(json_buff);
        rc = bus_error_invalid_input;
        goto cleanup;
    }
    memcpy(subdoc->buff, json_buff, json_len);
    subdoc->buff[json_len] = '\0';

    // uncomment below line to log the updated JSON before sending to DM; can be helpful for debugging.
    /*
    cJSON *json_obj;
    json_obj = cJSON_Parse(subdoc->buff);
    if (json_obj) {
        char *new_json = cJSON_Print(json_obj);
        em_printfout("Updated and formatted JSON:\n%s", new_json);
        free(new_json);
        cJSON_Delete(json_obj);
    } else {
        em_printfout("Invalid JSON in subdoc->buff");
    }
    */

    em_ctrl->io_process(em_bus_event_type_scan_channel, subdoc->buff, json_len);
    free(json_buff);
    cJSON_Delete(root);

    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Success");
    }

    return bus_error_success;

cleanup:
    cJSON_Delete(root);
    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
    }
    return rc;
}

bus_error_t em_ctrl_t::cmd_channelselect(const char *method_name, const bus_data_prop_t *input_params, bus_data_prop_t **output_params, void *async_handle)
{
    (void)async_handle;
    const char *name = method_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    const bus_data_prop_t *prop = NULL;
    em_subdoc_info_t *subdoc = NULL;
    unsigned char buff[sizeof(em_subdoc_info_t) + EM_IO_BUFF_SZ];
    cJSON *root = NULL, *json = NULL, *net_obj = NULL;
    cJSON *dev_list = NULL, *dev_obj = NULL, *radio_list = NULL, *radio_obj = NULL;
    cJSON *class_arr = NULL, *class_obj = NULL;
    cJSON *channel_list_obj = NULL, *channel_pref_obj = NULL;
    mac_addr_str_t mac_str;
    char *json_buff = NULL;
    size_t json_len = 0;
    bus_error_t rc = bus_error_success;
    if (name == NULL) {
        em_printfout("Invalid method name");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    param = strrchr(name, '.');
    if (param == NULL) {
        em_printfout("Invalid method name");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    ++param;
    if (strcmp("ChannelSelectionRequest()", param) != 0) {
        em_printfout("Invalid method");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_method;
    }

    // Lookup controller and get the DM instance for this device/radio path
    em_ctrl_t *em_ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!em_ctrl) {
        em_printfout("Controller not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_general;
    }
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl->get_dm_ctrl();
    if (strlen(name) < sizeof(DATAELEMS_NETWORK)) {
        em_printfout("Invalid method path");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }

    // Skip the static network prefix and parse the device instance from the TR-181 path
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        em_printfout("Invalid method path");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        em_printfout("Radio not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    dm_radio_t *radio = dm_ctrl->get_dm_radio(dm, instance, is_num);
    if (radio == NULL) {
        em_printfout("Radio not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }

    em_device_info_t *di = dm->get_device()->get_device_info();
    em_radio_info_t *ri = radio->get_radio_info();

    // Data structures used to collect nested Class.N.* channel preference input.
    // The instance number is represented by the array slot itself, so the
    // incoming values must be contiguous and start at 1.
    // Each Channel.M entry is a group of channel numbers sharing one preference.
    struct channel_info {
        std::vector<int> channels;
        int preference;
    };

    // Track one parsed Class.N instance and all of its Channel.M children.
    struct class_info {
        int op_class;
        int num_channels;
        int highest_channel_instance;
        channel_info channels[MAX_CHANSEL_CHANNELS];
    };

    // Parsed classes keyed by their 1-based instance number; heap-allocated,
    // the channel group vectors are too heavy for the stack.
    std::vector<class_info> classes(MAX_CHANSEL_CLASSES);
    int highest_class_instance = 0;

    // Reset a class slot so it can be reused for a newly parsed instance.
    auto clear_class = [&](class_info &cls) {
        cls.op_class = -1;
        cls.num_channels = 0;
        cls.highest_channel_instance = 0;
        for (int i = 0; i < MAX_CHANSEL_CHANNELS; i++) {
            cls.channels[i].channels.clear();
            cls.channels[i].preference = -1;
        }
    };

    // Initialize every slot so the emptiness checks are always well-defined.
    for (class_info &cls : classes) {
        clear_class(cls);
    }

    // Locate the storage slot for a given Class.N instance, creating it when needed.
    auto find_or_create_class_by_instance = [&](int instance_index) -> class_info* {
        if (instance_index < 1 || instance_index > MAX_CHANSEL_CLASSES) {
            return NULL;
        }

        size_t slot = static_cast<size_t>(instance_index - 1);
        if (classes[slot].op_class == -1 && classes[slot].num_channels == 0 && classes[slot].highest_channel_instance == 0) {
            clear_class(classes[slot]);
            if (instance_index > highest_class_instance) {
                highest_class_instance = instance_index;
            }
        }
        return &classes[slot];
    };

    // Locate the storage slot for a given Channel.M entry inside a class instance.
    auto find_or_create_channel_slot = [&](class_info *cls, int channel_instance) -> int {
        if (channel_instance < 1 || channel_instance > MAX_CHANSEL_CHANNELS) {
            return -1;
        }

        int slot = channel_instance - 1;
        bool slot_is_empty = (cls->channels[slot].channels.empty() && cls->channels[slot].preference == -1);
        if (cls->num_channels == 0 || slot_is_empty) {
            cls->num_channels++;
            if (channel_instance > cls->highest_channel_instance) {
                cls->highest_channel_instance = channel_instance;
            }
            cls->channels[slot].channels.clear();
            cls->channels[slot].preference = -1;
        }
        return slot;
    };

    // Parse incoming TR-181 parameters and populate the temporary class/channel structures.
    // Maximum number of tokens in a TR-181 parameter
    static const int TR181_MAX_TOKENS = 6;
    // Token indexes for Class.N.Channel.M.* "Class" string and "N" index
    static const int TR181_CLASS_STR_TOKEN = 0;
    static const int TR181_CLASS_INDEX_TOKEN = 1;

    // Token indexes for Class.N.Channel.M.* "Channel" string and "M" index
    static const int TR181_PARAM_TOKEN = 2;
    static const int TR181_CHANNEL_INSTANCE_TOKEN = 3;

    // Token index for Class.N.Channel.M.* "Channel" or "Preference" string
    static const int TR181_CHANNEL_ATTR_TOKEN = 4;

    // Number of tokens in Class.N.* parameters and Class.N.Channel.M.* parameters
    static const int TR181_NUM_OF_TOKENS_IN_CLASS = 3;
    static const int TR181_NUM_OF_TOKENS_IN_CHANNEL = 5;

    // TR-181 strings used in parsing
    static const char TR181_CLASS_STR[] = "Class";
    static const char TR181_OPCLASS_STR[] = "OpClass";
    static const char TR181_CHANNEL_STR[] = "Channel";
    static const char TR181_PREFERENCE_STR[] = "Preference";

    for (prop = input_params; prop; prop = prop->next_data) {
        char prop_name[BUS_MAX_NAME_LENGTH];
        snprintf(prop_name, sizeof(prop_name), "%s", prop->name);

        char *tokens[TR181_MAX_TOKENS] = { NULL };
        char *saveptr = NULL;
        int token_count = 0;
        char *tok = strtok_r(prop_name, ".", &saveptr);
        while (tok != NULL && token_count < TR181_MAX_TOKENS) {
            tokens[token_count++] = tok;
            tok = strtok_r(NULL, ".", &saveptr);
        }

        // Only nested Class.N.* properties are valid for ChannelSelectionRequest()
        if (token_count >= 2 && strcmp(tokens[TR181_CLASS_STR_TOKEN], TR181_CLASS_STR) == 0) {
            char *end = NULL;
            errno = 0;
            long class_index_l = strtol(tokens[TR181_CLASS_INDEX_TOKEN], &end, 10);
            if (end == tokens[TR181_CLASS_INDEX_TOKEN] || *end != '\0' || errno == ERANGE || class_index_l < 1 || class_index_l > INT_MAX) {
                em_printfout("Invalid class index in '%s'", prop->name);
                rc = bus_error_invalid_input;
                goto finish;
            }
            int class_index = static_cast<int>(class_index_l);
            class_info *cls = find_or_create_class_by_instance(class_index);
            if (!cls) {
                em_printfout("Too many classes");
                rc = bus_error_invalid_input;
                goto finish;
            }

            if (token_count == TR181_NUM_OF_TOKENS_IN_CLASS && strcmp(tokens[TR181_PARAM_TOKEN], TR181_OPCLASS_STR) == 0) {
                // Parse Class.N.OpClass
                if (!tr_181_t::tr181_get_prop_int(prop, &cls->op_class)) {
                    rc = bus_error_invalid_input;
                    goto finish;
                }
            } else if (token_count == TR181_NUM_OF_TOKENS_IN_CHANNEL && strcmp(tokens[TR181_PARAM_TOKEN], TR181_CHANNEL_STR) == 0) {
                // Parse Class.N.Channel.M.Channel or Class.N.Channel.M.Preference
                char *end = NULL;
                errno = 0;
                long channel_instance_l = strtol(tokens[TR181_CHANNEL_INSTANCE_TOKEN], &end, 10);
                if (end == tokens[TR181_CHANNEL_INSTANCE_TOKEN] || *end != '\0' || errno == ERANGE || channel_instance_l < 1 || channel_instance_l > INT_MAX) {
                    em_printfout("Invalid channel index in '%s'", prop->name);
                    rc = bus_error_invalid_input;
                    goto finish;
                }
                int channel_instance = static_cast<int>(channel_instance_l);
                int channel_slot = find_or_create_channel_slot(cls, channel_instance);
                if (channel_slot < 0) {
                    em_printfout("Too many Channel entries in '%s'", prop->name);
                    rc = bus_error_invalid_input;
                    goto finish;
                }
                if (strcmp(tokens[TR181_CHANNEL_ATTR_TOKEN], TR181_CHANNEL_STR) == 0) {
                    // TR-181 models Channel as a list of unsignedInt, carried
                    // as a comma-separated string per TR-106 list syntax.
                    char list_str[MAX_CHANSEL_LIST_LEN + 1] = { 0 };
                    if (!tr_181_t::tr181_copy_prop_string(prop, list_str, sizeof(list_str))) {
                        em_printfout("Channel in '%s' must be a comma-separated list string", prop->name);
                        rc = bus_error_invalid_input;
                        goto finish;
                    }
                    // tr181_copy_prop_string() truncates silently and stops at an
                    // embedded NUL; the copy must be the whole property value.
                    const char *list_src = static_cast<const char *>(prop->value.raw_data.bytes);
                    size_t list_len = prop->value.raw_data_len;
                    if (list_len > 0 && list_src[list_len - 1] == '\0') {
                        list_len--;
                    } else if (list_len == 0) {
                        list_len = strnlen(list_src, sizeof(list_str));
                    }
                    if (strlen(list_str) != list_len) {
                        em_printfout("Channel list in '%s' is too long or not a plain string", prop->name);
                        rc = bus_error_invalid_input;
                        goto finish;
                    }
                    cls->channels[channel_slot].channels.clear();
                    const char *cursor = list_str;
                    while (*cursor != '\0') {
                        char *chan_end = NULL;
                        errno = 0;
                        long channel_l = strtol(cursor, &chan_end, 10);
                        while (isspace(static_cast<unsigned char>(*chan_end))) {
                            ++chan_end;
                        }
                        if (chan_end == cursor || errno == ERANGE ||
                            channel_l < 1 || channel_l > 255 ||
                            (*chan_end != ',' && *chan_end != '\0') ||
                            (*chan_end == ',' && *(chan_end + 1) == '\0')) {
                            em_printfout("Invalid channel list '%s' in '%s'", list_str, prop->name);
                            rc = bus_error_invalid_input;
                            goto finish;
                        }
                        cls->channels[channel_slot].channels.push_back(static_cast<int>(channel_l));
                        cursor = (*chan_end == ',') ? chan_end + 1 : chan_end;
                    }
                    if (cls->channels[channel_slot].channels.empty()) {
                        em_printfout("Empty channel list in '%s'", prop->name);
                        rc = bus_error_invalid_input;
                        goto finish;
                    }
                } else if (strcmp(tokens[TR181_CHANNEL_ATTR_TOKEN], TR181_PREFERENCE_STR) == 0) {
                    if (!tr_181_t::tr181_get_prop_int(prop, &cls->channels[channel_slot].preference)) {
                        rc = bus_error_invalid_input;
                        goto finish;
                    }
                    if (cls->channels[channel_slot].preference < 0 || cls->channels[channel_slot].preference >= EM_CH_PREF_MAX) {
                        em_printfout("Invalid preference value in '%s'", prop->name);
                        rc = bus_error_invalid_input;
                        goto finish;
                    }
                } else {
                    em_printfout("Invalid parameter: %s", prop->name);
                    rc = bus_error_invalid_input;
                    goto finish;
                }
            } else {
                em_printfout("Invalid parameter: %s", prop->name);
                rc = bus_error_invalid_input;
                goto finish;
            }
        } else {
            em_printfout("Invalid parameter: %s", prop->name);
            rc = bus_error_invalid_input;
            goto finish;
        }
    }

    // Fail fast if the request does not contain any class instances at all.
    if (highest_class_instance == 0) {
        em_printfout("Mandatory parameters missing: expected nested Class.N.* entries");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    // Validate that all requested class instances have an OpClass and at least one channel entry.
    for (int class_index = 1; class_index <= highest_class_instance; class_index++) {
        const class_info &cls = classes[static_cast<size_t>(class_index - 1)];
        if (cls.op_class == -1 && cls.num_channels == 0 && cls.highest_channel_instance == 0) {
            em_printfout("Missing Class.%d instance", class_index);
            rc = bus_error_invalid_input;
            goto finish;
        }
    }

    // Validate each parsed class entry against the radio band and operating-class rules.
    for (int class_index = 1; class_index <= highest_class_instance; class_index++) {
        class_info &cls = classes[static_cast<size_t>(class_index - 1)];
        if (cls.op_class == -1) {
            em_printfout("Missing OpClass for Class.%d", class_index);
            rc = bus_error_invalid_input;
            goto finish;
        }
        if (cls.op_class < 1) {
            em_printfout("Invalid OpClass %d for Class.%d", cls.op_class, class_index);
            rc = bus_error_invalid_input;
            goto finish;
        }
        
        // Reject numbering gaps and entries missing one of Channel/Preference.
        for (int channel_index = 1; channel_index <= cls.highest_channel_instance; channel_index++) {
            int channel_slot = channel_index - 1;
            bool has_channel = !cls.channels[channel_slot].channels.empty();
            bool has_preference = (cls.channels[channel_slot].preference != -1);
            if (!has_channel && !has_preference) {
                em_printfout("Missing Channel.%d instance for Class.%d", channel_index, class_index);
                rc = bus_error_invalid_input;
                goto finish;
            }
            if (has_channel != has_preference) {
                em_printfout("Class.%d.Channel.%d must set both Channel and Preference",
                              class_index, channel_index);
                rc = bus_error_invalid_input;
                goto finish;
            }
        }

        std::vector<int> valid_channels = dm_easy_mesh_t::get_channel_list_by_op_class(cls.op_class);
        if (valid_channels.empty()) {
            em_printfout("Unknown OpClass %d for Class.%d", cls.op_class, class_index);
            rc = bus_error_invalid_input;
            goto finish;
        }

        em_freq_band_t opclass_band = dm_easy_mesh_t::get_freq_band_by_op_class(cls.op_class);
        if (opclass_band == em_freq_band_unknown) {
            em_printfout("Unknown band for OpClass %d in Class.%d", cls.op_class, class_index);
            rc = bus_error_invalid_input;
            goto finish;
        }
        if (opclass_band != ri->band) {
            em_printfout("OpClass %d in Class.%d does not match radio band %d", cls.op_class, class_index, ri->band);
            rc = bus_error_invalid_input;
            goto finish;
        }

        std::vector<int> seen_channels;
        for (int channel_index = 1; channel_index <= cls.highest_channel_instance; channel_index++) {
            int channel_slot = channel_index - 1;
            channel_info &group = cls.channels[channel_slot];
            if (group.channels.empty()) {
                continue;
            }

            for (int channel : group.channels) {
                // Reject duplicate channel values within the same Class
                for (int prev : seen_channels) {
                    if (prev == channel) {
                        em_printfout("Duplicate Channel %d in Class.%d", channel, class_index);
                        rc = bus_error_invalid_input;
                        goto finish;
                    }
                }
                seen_channels.push_back(channel);

                bool channel_matches_opclass = false;
                for (int valid_channel : valid_channels) {
                    if (valid_channel == channel) {
                        channel_matches_opclass = true;
                        break;
                    }
                }
                if (!channel_matches_opclass) {
                    em_printfout("Channel %d not allowed for OpClass %d in Class.%d",
                                  channel, cls.op_class, class_index);
                    rc = bus_error_invalid_input;
                    goto finish;
                }
            }
        }
        // The decoded ChannelList holds EM_MAX_CHANNELS_IN_LIST entries; reject
        // a class that would be truncated silently.
        if (seen_channels.size() > EM_MAX_CHANNELS_IN_LIST) {
            em_printfout("Class.%d lists %zu channels, at most %d allowed",
                          class_index, seen_channels.size(), EM_MAX_CHANNELS_IN_LIST);
            rc = bus_error_invalid_input;
            goto finish;
        }
    }

    // Build the EM control subdocument and JSON payload for ChannelSelectionRequest.
    subdoc = reinterpret_cast<em_subdoc_info_t *>(buff);
    memset(subdoc, 0, sizeof(em_subdoc_info_t));
    strncpy(subdoc->name, "ChannelSelectionRequest", sizeof(subdoc->name) - 1);

    root = cJSON_CreateObject();
    json = cJSON_CreateObject();
    if (!root || !json) {
        em_printfout("Create object failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }
    if (!cJSON_AddItemToObject(root, "wfa-dataelements:ChannelSelectionRequest", json)) {
        em_printfout("Add item failed");
        cJSON_Delete(json);
        rc = bus_error_out_of_resources;
        goto finish;
    }

    // Create the Network/Device/Radio container structure used by the EM payload.
    net_obj = cJSON_AddObjectToObject(json, "Network");
    if (!net_obj) {
        em_printfout("Add Network failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }
    if (!cJSON_AddStringToObject(net_obj, "ID", GLOBAL_NET_ID)) {
        em_printfout("Add Network ID failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }

    dev_list = cJSON_AddArrayToObject(net_obj, "DeviceList");
    if (!dev_list) {
        em_printfout("Add DeviceList failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }

    dev_obj = cJSON_CreateObject();
    if (!dev_obj) {
        em_printfout("Create device object failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }
    if (!cJSON_AddItemToArray(dev_list, dev_obj)) {
        em_printfout("Add Device failed");
        cJSON_Delete(dev_obj);
        rc = bus_error_out_of_resources;
        goto finish;
    }
    dm_easy_mesh_t::macbytes_to_string(di->intf.mac, mac_str);
    if (!cJSON_AddStringToObject(dev_obj, "ID", mac_str)) {
        em_printfout("Add Device ID failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }

    radio_list = cJSON_AddArrayToObject(dev_obj, "RadioList");
    if (!radio_list) {
        em_printfout("Add RadioList failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }

    radio_obj = cJSON_CreateObject();
    if (!radio_obj) {
        em_printfout("Create radio object failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }
    if (!cJSON_AddItemToArray(radio_list, radio_obj)) {
        em_printfout("Add Radio failed");
        cJSON_Delete(radio_obj);
        rc = bus_error_out_of_resources;
        goto finish;
    }
    dm_easy_mesh_t::macbytes_to_string(ri->id.ruid, mac_str);
    if (!cJSON_AddStringToObject(radio_obj, "ID", mac_str)) {
        em_printfout("Add Radio ID failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }

    // Add the radio-level ChannelSelectionRequest array that will carry the parsed classes.
    class_arr = cJSON_AddArrayToObject(radio_obj, "ChannelSelectionRequest");
    if (!class_arr) {
        em_printfout("Add ChannelSelectionRequest failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }

    if (highest_class_instance > 0) {
        // Convert each validated class entry into JSON with ChannelList and ChannelPrefList.
        for (int class_index = 1; class_index <= highest_class_instance; class_index++) {
            class_info &cls = classes[static_cast<size_t>(class_index - 1)];
            if (cls.op_class == -1 || cls.num_channels == 0) {
                em_printfout("Incomplete class entry");
                rc = bus_error_invalid_input;
                goto finish;
            }

            class_obj = cJSON_CreateObject();
            if (!class_obj) {
                em_printfout("Create class object failed");
                rc = bus_error_out_of_resources;
                goto finish;
            }
            if (!cJSON_AddItemToArray(class_arr, class_obj)) {
                em_printfout("Add class object failed");
                cJSON_Delete(class_obj);
                rc = bus_error_out_of_resources;
                goto finish;
            }
            if (!cJSON_AddNumberToObject(class_obj, "Class", cls.op_class)) {
                em_printfout("Add Class failed");
                rc = bus_error_out_of_resources;
                goto finish;
            }

            channel_list_obj = cJSON_AddArrayToObject(class_obj, "ChannelList");
            channel_pref_obj = cJSON_AddArrayToObject(class_obj, "ChannelPrefList");
            if (!channel_list_obj || !channel_pref_obj) {
                em_printfout("Add ChannelList or ChannelPrefList failed");
                rc = bus_error_out_of_resources;
                goto finish;
            }

            for (int channel_index = 1; channel_index <= cls.highest_channel_instance; channel_index++) {
                int channel_slot = channel_index - 1;
                channel_info &group = cls.channels[channel_slot];
                if (group.channels.empty() || group.preference == -1) {
                    em_printfout("Missing Channel or Preference for channel instance %d", channel_index);
                    rc = bus_error_invalid_input;
                    goto finish;
                }
                for (int channel : group.channels) {
                    if (!cJSON_AddItemToArray(channel_list_obj, cJSON_CreateNumber(channel)) ||
                        !cJSON_AddItemToArray(channel_pref_obj, cJSON_CreateNumber(group.preference))) {
                        em_printfout("Add channel entry failed");
                        rc = bus_error_out_of_resources;
                        goto finish;
                    }
                }
            }
        }
    }

    // Serialize the final JSON payload and send it to the EM control bus.
    json_buff = cJSON_PrintUnformatted(root);
    if (!json_buff) {
        em_printfout("Print JSON failed");
        rc = bus_error_out_of_resources;
        goto finish;
    }

    json_len = strlen(json_buff) + 1;
    if (json_len > EM_IO_BUFF_SZ) {
        em_printfout("JSON payload too large");
        rc = bus_error_invalid_input;
        goto finish;
    }
    memcpy(subdoc->buff, json_buff, json_len);

    em_printfout("Sending ChannelSelectionRequest with JSON payload len %zu:", json_len - 1);
    em_ctrl->io_process(em_bus_event_type_channel_select, subdoc->buff, json_len);
    free(json_buff);
    cJSON_Delete(root);

    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Success");
    }

    // Request processed successfully
    return bus_error_success;

finish:
    // Common cleanup for failure paths
    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
    }
    if (json_buff) free(json_buff);
    if (root) cJSON_Delete(root);
    return rc;
}

bus_error_t em_ctrl_t::cmd_clientassocctrlrequest(const char *method_name, const bus_data_prop_t *input_params, bus_data_prop_t **output_params, void *async_handle)
{
    (void)async_handle;
    const char *name = method_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    const bus_data_prop_t *prop = NULL;
    char stalist[TR181_STALIST_MAX_LEN + 1] = { 0 };
    bool block = false, block_set = false;
    int period = -1;
    em_subdoc_info_t *subdoc = NULL;
    unsigned char buff[sizeof(em_subdoc_info_t) + EM_IO_BUFF_SZ];
    cJSON *root = NULL, *json = NULL;
    cJSON *stalist_arr = NULL, *stalist_obj = NULL;
    mac_addr_str_t mac_str;
    char *json_buff = NULL;
    size_t json_len = 0;
    bus_error_t rc;

    param = (name ? strrchr(name, '.') : NULL);
    if (param == NULL) {
        em_printfout("Invalid method name");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    ++param;
    if (strcmp("X_AIRTIES_ClientAssocControl()", param) != 0) {
        em_printfout("Invalid method");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_method;
    }

    em_ctrl_t *em_ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!em_ctrl) {
        em_printfout("Controller not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_general;
    }
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }

    /* Extract radio instance (numeric or alias), find the radio dm object
     * for that instance, and finally get info struct for radio dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_radio_t *radio = dm_ctrl->get_dm_radio(dm, instance, is_num);
    if (radio == NULL) {
        em_printfout("Radio not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    /* Extract bss instance (numeric or alias), find the bss dm object
     * for that instance, and finally get info struct for bss dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_bss_t *bss = dm_ctrl->get_dm_bss(dm, ri, instance, is_num);
    if (bss == NULL) {
        em_printfout("BSS not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_bss_info_t *bi = bss->get_bss_info();

    /* Most of the parameters are mandatory, parse them */
    for (prop = input_params; prop; prop = prop->next_data) {
        if (strcmp(prop->name, "StationsList") == 0) {
            if (prop->value.raw_data_len > sizeof(stalist) ||
                !tr_181_t::tr181_copy_prop_string(prop, stalist, sizeof(stalist))) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "Block") == 0) {
            if (!tr_181_t::tr181_get_prop_bool(prop, &block)) {
                goto invalid;
            }
            block_set = true;
        } else if (strcmp(prop->name, "Period") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &period)) {
                goto invalid;
            }
        } else {
invalid:
            em_printfout("Invalid parameter: %s", prop->name);
            if (output_params) {
                *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            }
            return bus_error_invalid_input;
        }
    }
    /* Mandatory parameters: StationsList, Block, Period */
    if (!stalist[0] || !block_set || period < 0) {
        em_printfout("Mandatory parameters missing");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    if (static_cast<unsigned int>(period) > USHRT_MAX) {
        em_printfout("Period is out of bounds");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    /* Prepare subdoc to be processed with command */
    subdoc = reinterpret_cast<em_subdoc_info_t *>(buff);
    memset(subdoc, 0, sizeof(em_subdoc_info_t));
    strncpy(subdoc->name, "ClientAssocCtrlRequest", sizeof(subdoc->name) - 1);

    /* Create json with root "wfa-dataelements:ClientAssocCtrlRequest" and fill
     * with necessary parameters we extract from path */
    rc = bus_error_out_of_resources;
    root = cJSON_CreateObject();
    json = cJSON_CreateObject();
    if (!root || !json) {
        em_printfout("Create object failed");
        cJSON_Delete(json);
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(root, "wfa-dataelements:ClientAssocCtrlRequest", json)) {
        em_printfout("Add item failed");
        cJSON_Delete(json);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(bi->bssid.mac, mac_str);
    if (!cJSON_AddStringToObject(json, "BSSID", mac_str)) {
        em_printfout("Add BSSID failed");
        goto cleanup;
    }
    stalist_arr = cJSON_AddArrayToObject(json, "StaMacList");
    if (!stalist_arr) {
        em_printfout("Add StationsList failed");
        goto cleanup;
    }
    do {
        std::string stalist_str = stalist;
        std::vector<std::string> stas = util::split_by_delim(stalist_str, ',');
        for (unsigned int i = 0; i < stas.size(); i++) {
            stalist_obj = cJSON_CreateString(stas[i].c_str());
            if (!stalist_obj) {
                em_printfout("Create string failed");
                goto cleanup;
            }
            if (!cJSON_AddItemToArray(stalist_arr, stalist_obj)) {
                em_printfout("Add item failed");
                cJSON_Delete(stalist_obj);
                goto cleanup;
            }
        }
    } while (0);
    if (!cJSON_AddNumberToObject(json, "AssocControl", block ? 0 : 1)) {
        em_printfout("Add Block failed");
        goto cleanup;
    }
    if (!cJSON_AddNumberToObject(json, "ValidityPeriod", period)) {
        em_printfout("Add Period failed");
        goto cleanup;
    }

    /* Convert JSON back to string and store in subdoc buffer. */
    json_buff = cJSON_PrintUnformatted(root);
    if (!json_buff) {
        em_printfout("Create output buffer failed");
        rc = bus_error_out_of_resources;
        goto cleanup;
    }
    /* Ensure updated JSON fits in buffer. */
    json_len = strlen(json_buff) + 1;
    if (json_len > EM_IO_BUFF_SZ) {
        em_printfout("Buffer too big for subdoc");
        free(json_buff);
        rc = bus_error_invalid_input;
        goto cleanup;
    }
    memcpy(subdoc->buff, json_buff, json_len);

    // uncomment below lines to log the updated JSON before sending to DM; can be helpful for debugging.
    /*
    cJSON *json_obj;
    json_obj = cJSON_Parse(subdoc->buff);
    if (json_obj) {
        char *new_json = cJSON_Print(json_obj);
        em_printfout("Updated and formatted JSON:\n%s", new_json);
        free(new_json);
        cJSON_Delete(json_obj);
    } else {
        em_printfout("Invalid JSON in subdoc->buff");
    }
    */

    em_ctrl->io_process(em_bus_event_type_client_assoc_ctrl_req, subdoc->buff, static_cast<unsigned int>(json_len));
    free(json_buff);
    cJSON_Delete(root);

    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Success");
    }

    return bus_error_success;

cleanup:
    cJSON_Delete(root);
    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
    }
    return rc;
}

bus_error_t em_ctrl_t::cmd_clientsteer(const char *method_name, const bus_data_prop_t *input_params, bus_data_prop_t **output_params, void *async_handle)
{
    (void)async_handle;
    const char *name = method_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    const bus_data_prop_t *prop = NULL;
    char target[TR181_BSSID_MAX_LEN + 1] = { 0 };
    char requestmode[TR181_REQMODE_MAX_LEN + 1] = { 0 };
    bool imminent = false, imminent_set = false;
    bool bridged = false, bridged_set = false;
    bool link = false, link_set = false;
    int opportunity = -1;
    int timer = -1;
    int op_class = -1;
    int channel = -1;
    em_subdoc_info_t *subdoc = NULL;
    unsigned char buff[sizeof(em_subdoc_info_t) + EM_IO_BUFF_SZ];
    cJSON *root = NULL, *json = NULL, *net_obj = NULL;
    cJSON *dev_list = NULL, *dev_obj = NULL;
    cJSON *radio_list = NULL, *radio_obj = NULL;
    cJSON *bss_list = NULL, *bss_obj = NULL;
    cJSON *sta_list = NULL, *sta_obj = NULL;
    cJSON *steer_obj = NULL, *request_obj = NULL;
    mac_addr_str_t mac_str;
    char *json_buff = NULL;
    size_t json_len = 0;
    bus_error_t rc;

    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        em_printfout("Invalid method name");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    ++param;
    if (strcmp("ClientSteer()", param) != 0) {
        em_printfout("Invalid method");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_method;
    }

    em_ctrl_t *em_ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!em_ctrl) {
        em_printfout("Controller not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_general;
    }
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    if (strlen(name) < sizeof(DATAELEMS_NETWORK)) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_device_info_t *di = dm->get_device()->get_device_info();

    /* Extract radio instance (numeric or alias), find the radio dm object
     * for that instance, and finally get info struct for radio dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    dm_radio_t *radio = dm_ctrl->get_dm_radio(dm, instance, is_num);
    if (radio == NULL) {
        em_printfout("Radio not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    /* Extract bss instance (numeric or alias), find the bss dm object
     * for that instance, and finally get info struct for bss dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    dm_bss_t *bss = dm_ctrl->get_dm_bss(dm, ri, instance, is_num);
    if (bss == NULL) {
        em_printfout("BSS not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_bss_info_t *bi = bss->get_bss_info();

    /* Extract sta instance (numeric or alias), find the sta dm object
     * for that instance, and finally get info struct for sta dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    dm_sta_t *sta = dm_ctrl->get_dm_sta(dm, bi, instance, is_num);
    if (sta == NULL) {
        em_printfout("STA not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_sta_info_t *si = sta->get_sta_info();

    /* Most of the parameters are mandatory, parse them */
    for (prop = input_params; prop; prop = prop->next_data) {
        if (strcmp(prop->name, "TargetBSSID") == 0) {
            if (!tr_181_t::tr181_copy_prop_string(prop, target, sizeof(target))) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "RequestMode") == 0) {
            if (!tr_181_t::tr181_copy_prop_string(prop, requestmode, sizeof(requestmode))) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "BTMDisassociationImminent") == 0) {
            if (!tr_181_t::tr181_get_prop_bool(prop, &imminent)) {
                goto invalid;
            }
            imminent_set = true;
        } else if (strcmp(prop->name, "BTMAbridged") == 0) {
            if (!tr_181_t::tr181_get_prop_bool(prop, &bridged)) {
                goto invalid;
            }
            bridged_set = true;
        } else if (strcmp(prop->name, "LinkRemovalImminent") == 0) {
            if (!tr_181_t::tr181_get_prop_bool(prop, &link)) {
                goto invalid;
            }
            link_set = true;
        } else if (strcmp(prop->name, "SteeringOpportunityWindow") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &opportunity)) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "BTMDisassociationTimer") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &timer)) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "TargetBSSOperatingClass") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &op_class)) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "TargetBSSChannel") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &channel)) {
                goto invalid;
            }
        } else {
invalid:
            em_printfout("Invalid parameter: %s", prop->name);
            if (output_params) {
                *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            }
            return bus_error_invalid_input;
        }
    }
    /* Mandatory parameters: TargetBSSID, RequestMode, BTMDisassociationImminent, BTMAbridged,
     *   BTMDisassociationTimer, TargetBSSOperatingClass, TargetBSSChannel and
     *   SteeringOpportunityWindow if RequestMode is Steering_Opportunity */
    if (!target[0] || !requestmode[0] || !imminent_set || !bridged_set ||
        timer < 0  || op_class < 0    || channel < 0   ||
        (strcasecmp(requestmode, "Steering_Opportunity") == 0 && opportunity < 0)) {
        em_printfout("Mandatory parameters missing");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    /* Prepare subdoc to be processed with command */
    subdoc = reinterpret_cast<em_subdoc_info_t *>(buff);
    memset(subdoc, 0, sizeof(em_subdoc_info_t));
    strncpy(subdoc->name, "ClientSteer", sizeof(subdoc->name) - 1);

    /* Create json with root "wfa-dataelements:ClientSteer" and fill
     * with necessary parameters we extract from path */
    rc = bus_error_out_of_resources;
    root = cJSON_CreateObject();
    json = cJSON_CreateObject();
    if (!root || !json) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(root, "wfa-dataelements:ClientSteer", json)) {
        em_printfout("Add item failed");
        cJSON_Delete(json);
        goto cleanup;
    }
    /* Add Network parameters */
    net_obj = cJSON_AddObjectToObject(json, "Network");
    if (!net_obj) {
        em_printfout("Add Network failed");
        goto cleanup;
    }
    if (!cJSON_AddStringToObject(net_obj, "ID", GLOBAL_NET_ID)) {
        em_printfout("Add Network ID failed");
        goto cleanup;
    }
    /* Add Device parameters */
    dev_list = cJSON_AddArrayToObject(net_obj, "DeviceList");
    if (!dev_list) {
        em_printfout("Add DeviceList failed");
        goto cleanup;
    }
    dev_obj = cJSON_CreateObject();
    if (!dev_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(dev_list, dev_obj)) {
        em_printfout("Add Device failed");
        cJSON_Delete(dev_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(di->intf.mac, mac_str);
    if (!cJSON_AddStringToObject(dev_obj, "ID", mac_str)) {
        em_printfout("Add Device ID failed");
        goto cleanup;
    }
    /* Add Radio parameters */
    radio_list = cJSON_AddArrayToObject(dev_obj, "RadioList");
    if (!radio_list) {
        em_printfout("Add RadioList failed");
        goto cleanup;
    }
    radio_obj = cJSON_CreateObject();
    if (!radio_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(radio_list, radio_obj)) {
        em_printfout("Add Radio failed");
        cJSON_Delete(radio_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(ri->id.ruid, mac_str);
    if (!cJSON_AddStringToObject(radio_obj, "ID", mac_str)) {
        em_printfout("Add Radio ID failed");
        goto cleanup;
    }
    /* Add BSS parameters */
    bss_list = cJSON_AddArrayToObject(radio_obj, "BSSList");
    if (!bss_list) {
        em_printfout("Add BSSList failed");
        goto cleanup;
    }
    bss_obj = cJSON_CreateObject();
    if (!bss_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(bss_list, bss_obj)) {
        em_printfout("Add BSS failed");
        cJSON_Delete(bss_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(bi->bssid.mac, mac_str);
    if (!cJSON_AddStringToObject(bss_obj, "BSSID", mac_str)) {
        em_printfout("Add BSSID failed");
        goto cleanup;
    }
    /* Add STA parameters */
    sta_list = cJSON_AddArrayToObject(bss_obj, "STAList");
    if (!sta_list) {
        em_printfout("Add STAList failed");
        goto cleanup;
    }
    sta_obj = cJSON_CreateObject();
    if (!sta_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(sta_list, sta_obj)) {
        em_printfout("Add STA failed");
        cJSON_Delete(sta_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(si->id, mac_str);
    if (!cJSON_AddStringToObject(sta_obj, "MACAddress", mac_str)) {
        em_printfout("Add MACAddress failed");
        goto cleanup;
    }
    /* Currently not used, but let's add it anyway */
    if (!cJSON_AddBoolToObject(sta_obj, "Associated", si->associated)) {
        em_printfout("Add Associated failed");
        goto cleanup;
    }
    /* Add method parameters */
    steer_obj = cJSON_CreateObject();
    if (!steer_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(sta_obj, "ClientSteer", steer_obj)) {
        em_printfout("Add ClientSteer failed");
        cJSON_Delete(steer_obj);
        goto cleanup;
    }
    /* TODO: Validity check of parameters? */
    if (!cJSON_AddStringToObject(steer_obj, "TargetBSSID", target)) {
        em_printfout("Add TargetBSSID failed");
        goto cleanup;
    }
    request_obj = cJSON_AddObjectToObject(steer_obj, "RequestMode");
    if (!request_obj) {
        em_printfout("Add RequestMode failed");
        goto cleanup;
    }
    /* Analyze command steer, later, checks for extra object in RequestMode,
       request_mode of em_cmd_steer_params_t expects 0 or 1. So why using
       an extra object, instead of adding the number value? */
    em_steering_req_mode_t mode;
    if (strcasecmp(requestmode, "Steering_Opportunity") == 0) {
        mode = em_steering_req_mode_opportunity;
    } else if (strcasecmp(requestmode, "Steering_Mandate") == 0) {
        mode = em_steering_req_mode_mandate;
    } else {
        em_printfout("Invalid request mode");
        goto cleanup;
    }
    if (!cJSON_AddNumberToObject(request_obj, requestmode, mode)) {
        em_printfout("Add number failed");
        goto cleanup;
    }
    if (!cJSON_AddBoolToObject(steer_obj, "BTMDisassociationImminent", imminent)) {
        em_printfout("Add BTMDisassociationImminent failed");
        goto cleanup;
    }
    if (!cJSON_AddBoolToObject(steer_obj, "BTMAbridged", bridged)) {
        em_printfout("Add BTMAbridged failed");
        goto cleanup;
    }
    if (link_set) {
        if (!cJSON_AddBoolToObject(steer_obj, "LinkRemovalImminent", link)) {
            em_printfout("Add LinkRemovalImminent failed");
            goto cleanup;
        }
    }
    if (opportunity > 0) {
        if (!cJSON_AddNumberToObject(steer_obj, "SteeringOpportunityWindow", opportunity)) {
            em_printfout("Add SteeringOpportunityWindow failed");
            goto cleanup;
        }
    }
    if (!cJSON_AddNumberToObject(steer_obj, "BTMDisassociationTimer", timer)) {
        em_printfout("Add BTMDisassociationTimer failed");
        goto cleanup;
    }
    if (!cJSON_AddNumberToObject(steer_obj, "TargetBSSOperatingClass", op_class)) {
        em_printfout("Add TargetBSSOperatingClass failed");
        goto cleanup;
    }
    if (!cJSON_AddNumberToObject(steer_obj, "TargetBSSChannel", channel)) {
        em_printfout("Add TargetBSSChannel failed");
        goto cleanup;
    }

    /* Convert JSON back to string and store in subdoc buffer. */
    json_buff = cJSON_PrintUnformatted(root);
    if (!json_buff) {
        em_printfout("Create output buffer failed");
        rc = bus_error_out_of_resources;
        goto cleanup;
    }
    /* Ensure updated JSON fits in buffer. */
    json_len = strlen(json_buff);
    if (json_len >= EM_IO_BUFF_SZ) {
        em_printfout("Buffer too big for subdoc");
        free(json_buff);
        rc = bus_error_invalid_input;
        goto cleanup;
    }
    memcpy(subdoc->buff, json_buff, json_len);
    subdoc->buff[json_len] = '\0';

    // uncomment below line to log the updated JSON before sending to DM; can be helpful for debugging.
    /*
    cJSON *json_obj;
    json_obj = cJSON_Parse(subdoc->buff);
    if (json_obj) {
        char *new_json = cJSON_Print(json_obj);
        em_printfout("Updated and formatted JSON:\n%s", new_json);
        free(new_json);
        cJSON_Delete(json_obj);
    } else {
        em_printfout("Invalid JSON in subdoc->buff");
    }
    */

    em_ctrl->io_process(em_bus_event_type_steer_sta, subdoc->buff, json_len);
    free(json_buff);
    cJSON_Delete(root);

    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Success");
    }

    return bus_error_success;

cleanup:
    cJSON_Delete(root);
    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
    }
    return rc;
}

bus_error_t em_ctrl_t::cmd_beaconmetricsquery(const char *method_name, const bus_data_prop_t *input_params, bus_data_prop_t **output_params, void *async_handle)
{
    (void)async_handle;
    const char *name = method_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    const bus_data_prop_t *prop = NULL;
    int op_class = -1;
    int channel_num = -1;
    int rep_detail = -1;
    int ch_rep_idx;
    unsigned int ch_rep_cnt = 0;
    const char *wildcard_mac = "FF:FF:FF:FF:FF:FF";
    char bssid[TR181_BSSID_MAX_LEN + 1] = { 0 };
    char ssid[TR181_SSID_MAX_LEN + 1] = { 0 };
    char elem_list[TR181_ELEMLIST_MAX_LEN + 1] = { 0 };
    tr181_bmq_ch_rep_item_t ch_rep_items[TR181_CHANREP_MAX_CNT] = { 0, 0, 0 };
    em_subdoc_info_t *subdoc = NULL;
    alignas(em_subdoc_info_t) unsigned char buff[sizeof(em_subdoc_info_t) + EM_IO_BUFF_SZ];
    cJSON *root = NULL, *json = NULL, *net_obj = NULL;
    cJSON *dev_arr = NULL, *dev_obj = NULL;
    cJSON *radio_arr = NULL, *radio_obj = NULL;
    cJSON *bss_arr = NULL, *bss_obj = NULL;
    cJSON *sta_arr = NULL, *sta_obj = NULL;
    cJSON *bmquery_obj = NULL;
    cJSON *chrep_arr = NULL, *chrep_obj = NULL;
    cJSON *chlist_arr = NULL, *chlist_obj = NULL;
    cJSON *elemlist_arr = NULL, *elemlist_obj = NULL;
    mac_addr_str_t mac_str;
    char *json_buff = NULL;
    size_t json_len = 0;
    bus_error_t rc;

    param = (name ? strrchr(name, '.') : NULL);
    if (param == NULL) {
        em_printfout("Invalid method name");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    ++param;
    if (strcmp("X_AIRTIES_BeaconMetricsQuery()", param) != 0) {
        em_printfout("Invalid method");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_method;
    }

    em_ctrl_t *em_ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!em_ctrl) {
        em_printfout("Controller not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_general;
    }
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_device_info_t *di = dm->get_device()->get_device_info();

    /* Extract radio instance (numeric or alias), find the radio dm object
     * for that instance, and finally get info struct for radio dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_radio_t *radio = dm_ctrl->get_dm_radio(dm, instance, is_num);
    if (radio == NULL) {
        em_printfout("Radio not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    /* Extract bss instance (numeric or alias), find the bss dm object
     * for that instance, and finally get info struct for bss dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_bss_t *bss = dm_ctrl->get_dm_bss(dm, ri, instance, is_num);
    if (bss == NULL) {
        em_printfout("BSS not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_bss_info_t *bi = bss->get_bss_info();

    /* Extract sta instance (numeric or alias), find the sta dm object
     * for that instance, and finally get info struct for sta dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_sta_t *sta = dm_ctrl->get_dm_sta(dm, bi, instance, is_num);
    if (sta == NULL) {
        em_printfout("STA not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_sta_info_t *si = sta->get_sta_info();

    /* Most of the parameters are mandatory, parse them */
    for (prop = input_params; prop; prop = prop->next_data) {
        if (strcmp(prop->name, "OperatingClass") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &op_class)) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "Channel") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &channel_num)) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "BSSID") == 0) {
            if (!tr_181_t::tr181_copy_prop_string(prop, bssid, sizeof(bssid))) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "ReportingDetail") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &rep_detail)) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "SSID") == 0) {
            if (!tr_181_t::tr181_copy_prop_string(prop, ssid, sizeof(ssid))) {
                goto invalid;
            }
        } else if (strncmp(prop->name, "APChannelReport.", sizeof("APChannelReport.") - 1) == 0) {
            if (!tr_181_t::parse_object_index(prop->name, &ch_rep_idx)) {
                em_printfout("Parse channel report index failed");
                goto invalid;
            }
            if (ch_rep_idx < 1 || ch_rep_idx > TR181_CHANREP_MAX_CNT) {
                em_printfout("Invalid channel report index: %d", ch_rep_idx);
                goto invalid;
            }
            if (ch_rep_idx > static_cast<int> (ch_rep_cnt)) {
                ch_rep_cnt = static_cast<unsigned int> (ch_rep_idx);
            }
            --ch_rep_idx;
            if (!tr_181_t::parse_bmq_ch_rep_obj(prop, &ch_rep_items[ch_rep_idx])) {
                em_printfout("Parse channel report object failed");
                goto invalid;
            }
        } else if (strcmp(prop->name, "ElementIDList") == 0) {
            if (!tr_181_t::tr181_copy_prop_string(prop, elem_list, sizeof(elem_list))) {
                goto invalid;
            }
        } else {
invalid:
            em_printfout("Invalid parameter: %s", prop->name);
            if (output_params) {
                *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            }
            return bus_error_invalid_input;
        }
    }
    /* Mandatory parameters: OperatingClass, Channel,
     *                       APChannelReport if Channel is 255 and
     *                       ElementIDList if ReportingDetail is 1.
     * SSID is optional: an empty SSID goes out as SSID Length 0 (Wi-Fi EasyMesh 17.2.27),
     * so no SSID subelement is put in the Beacon request (wildcard SSID). */
    if (op_class < 0 || channel_num < 0 ||
        (channel_num == 255 && !ch_rep_cnt) || (rep_detail == 1 && !elem_list[0])) {
        em_printfout("Mandatory parameters missing");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    for (unsigned int c = 0; c < ch_rep_cnt; c++) {
        tr181_bmq_ch_rep_item_t *ch_rep_item = &ch_rep_items[c];
        if (ch_rep_item->op_class <= 0 || !ch_rep_item->ch_list[0]) {
            em_printfout("Invalid APChannelReport[%d] parameter", c);
            if (output_params) {
                *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            }
            return bus_error_invalid_input;
        }
        /* Root cause: OneWifi's wifi_BeaconRequest_t::channelReport carries a single
         * opClass for the whole flattened channel list -- em_agent.cpp's
         * send_beacon_query() assigns beacon_req->channelReport.opClass only from the
         * first AP Channel Report and merges every report's channels under it. Multiple
         * reports with different Operating Class values therefore can't be represented
         * on the wire today, so reject rather than silently send channels under the
         * wrong operating class. Remove this check once OneWifi's HAL struct supports a
         * per-report operating class. */
        if (c > 0 && ch_rep_item->op_class != ch_rep_items[0].op_class) {
            em_printfout("APChannelReport[%d] op_class %d differs from APChannelReport[0] op_class %d; "
                "multiple operating classes are not supported by the HAL channel report today",
                c, ch_rep_item->op_class, ch_rep_items[0].op_class);
            if (output_params) {
                *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            }
            return bus_error_invalid_input;
        }
    }
    if (!bssid[0]) {
        /* If BSSID is not provided, use wildcard BBSID */
        strncpy(bssid, wildcard_mac, sizeof(bssid) - 1);
    }
    if (rep_detail == -1) {
        /* Reporting detail not provided; default to 0 (not needed) */
        rep_detail = 0;
    } else if (rep_detail < 0 || rep_detail > 2) {
        em_printfout("Invalid ReportingDetail: %d", rep_detail);
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    /* Prepare subdoc to be processed with command */
    subdoc = reinterpret_cast<em_subdoc_info_t *>(buff);
    memset(subdoc, 0, sizeof(em_subdoc_info_t));
    strncpy(subdoc->name, "BeaconMetricsQuery", sizeof(subdoc->name) - 1);

    /* Create json with root "wfa-dataelements:BeaconMetricsQuery" and fill
     * with necessary parameters we extract from path */
    rc = bus_error_out_of_resources;
    root = cJSON_CreateObject();
    json = cJSON_CreateObject();
    if (!root || !json) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(root, "wfa-dataelements:BeaconMetricsQuery", json)) {
        em_printfout("Add item failed");
        cJSON_Delete(json);
        goto cleanup;
    }
    /* Add Network parameters */
    net_obj = cJSON_AddObjectToObject(json, "Network");
    if (!net_obj) {
        em_printfout("Add Network failed");
        goto cleanup;
    }
    if (!cJSON_AddStringToObject(net_obj, "ID", GLOBAL_NET_ID)) {
        em_printfout("Add Network ID failed");
        goto cleanup;
    }
    /* Add Device parameters */
    dev_arr = cJSON_AddArrayToObject(net_obj, "DeviceList");
    if (!dev_arr) {
        em_printfout("Add DeviceList failed");
        goto cleanup;
    }
    dev_obj = cJSON_CreateObject();
    if (!dev_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(dev_arr, dev_obj)) {
        em_printfout("Add Device failed");
        cJSON_Delete(dev_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(di->intf.mac, mac_str);
    if (!cJSON_AddStringToObject(dev_obj, "ID", mac_str)) {
        em_printfout("Add Device ID failed");
        goto cleanup;
    }
    /* Add Radio parameters */
    radio_arr = cJSON_AddArrayToObject(dev_obj, "RadioList");
    if (!radio_arr) {
        em_printfout("Add RadioList failed");
        goto cleanup;
    }
    radio_obj = cJSON_CreateObject();
    if (!radio_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(radio_arr, radio_obj)) {
        em_printfout("Add Radio failed");
        cJSON_Delete(radio_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(ri->id.ruid, mac_str);
    if (!cJSON_AddStringToObject(radio_obj, "ID", mac_str)) {
        em_printfout("Add Radio ID failed");
        goto cleanup;
    }
    /* Add BSS parameters */
    bss_arr = cJSON_AddArrayToObject(radio_obj, "BSSList");
    if (!bss_arr) {
        em_printfout("Add BSSList failed");
        goto cleanup;
    }
    bss_obj = cJSON_CreateObject();
    if (!bss_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(bss_arr, bss_obj)) {
        em_printfout("Add BSS failed");
        cJSON_Delete(bss_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(bi->bssid.mac, mac_str);
    if (!cJSON_AddStringToObject(bss_obj, "BSSID", mac_str)) {
        em_printfout("Add BSSID failed");
        goto cleanup;
    }
    /* Add STA parameters */
    sta_arr = cJSON_AddArrayToObject(bss_obj, "STAList");
    if (!sta_arr) {
        em_printfout("Add STAList failed");
        goto cleanup;
    }
    sta_obj = cJSON_CreateObject();
    if (!sta_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(sta_arr, sta_obj)) {
        em_printfout("Add STA failed");
        cJSON_Delete(sta_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(si->id, mac_str);
    if (!cJSON_AddStringToObject(sta_obj, "MACAddress", mac_str)) {
        em_printfout("Add MACAddress failed");
        goto cleanup;
    }
    /* Add method parameters */
    bmquery_obj = cJSON_CreateObject();
    if (!bmquery_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(sta_obj, "BeaconMetricsQuery", bmquery_obj)) {
        em_printfout("Add BeaconMetricsQuery failed");
        cJSON_Delete(bmquery_obj);
        goto cleanup;
    }
    /* TODO: Validity check of parameters? */
    if (!cJSON_AddNumberToObject(bmquery_obj, "OperatingClass", op_class)) {
        em_printfout("Add OperatingClass failed");
        goto cleanup;
    }
    if (!cJSON_AddNumberToObject(bmquery_obj, "Channel", channel_num)) {
        em_printfout("Add Channel failed");
        goto cleanup;
    }
    if (!cJSON_AddNumberToObject(bmquery_obj, "ReportingDetail", rep_detail)) {
        em_printfout("Add ReportingDetail failed");
        goto cleanup;
    }
    if (!cJSON_AddStringToObject(bmquery_obj, "BSSID", bssid)) {
        em_printfout("Add BSSID failed");
        goto cleanup;
    }
    if (!cJSON_AddStringToObject(bmquery_obj, "SSID", ssid)) {
        em_printfout("Add SSID failed");
        goto cleanup;
    }
    if (channel_num == 255) {
        chrep_arr = cJSON_AddArrayToObject(bmquery_obj, "APChReportList");
        if (!chrep_arr) {
            em_printfout("Add APChReportList array failed");
            goto cleanup;
        }
        for (unsigned int c = 0; c < ch_rep_cnt; c++) {
            tr181_bmq_ch_rep_item_t *ch_rep_item = &ch_rep_items[c];
            chrep_obj = cJSON_CreateObject();
            if (!chrep_obj) {
                em_printfout("Create object failed");
                goto cleanup;
            }
            if (!cJSON_AddItemToArray(chrep_arr, chrep_obj)) {
                em_printfout("Add APChReport failed");
                cJSON_Delete(chrep_obj);
                goto cleanup;
            }
            if (!cJSON_AddNumberToObject(chrep_obj, "OpClass", ch_rep_item->op_class)) {
                em_printfout("Add OpClass failed");
                goto cleanup;
            }
            chlist_arr = cJSON_AddArrayToObject(chrep_obj, "ChannelList");
            if (!chlist_arr) {
                em_printfout("Add ChannelList array failed");
                goto cleanup;
            }
            std::string chlist_str = ch_rep_item->ch_list;
            std::vector<std::string> channels = util::split_by_delim(chlist_str, ',');
            for (unsigned int i = 0; i < channels.size(); i++) {
                char *ep = NULL;
                int channel = static_cast<int> (std::strtol(channels[i].c_str(), &ep, 10));
                if (ep == channels[i].c_str() || *ep != '\0') {
                    em_printfout("Invalid channel");
                    rc = bus_error_invalid_input;
                    goto cleanup;
                }
                chlist_obj = cJSON_CreateNumber(channel);
                if (!chlist_obj) {
                    em_printfout("Create number failed");
                    goto cleanup;
                }
                if (!cJSON_AddItemToArray(chlist_arr, chlist_obj)) {
                    em_printfout("Add item failed");
                    cJSON_Delete(chlist_obj);
                    goto cleanup;
                }
            }
        }
    }
    if (rep_detail == 1) {
        elemlist_arr = cJSON_AddArrayToObject(bmquery_obj, "ElementList");
        if (!elemlist_arr) {
            em_printfout("Add ElementList array failed");
            goto cleanup;
        }
        std::string elemlist_str = elem_list;
        std::vector<std::string> elements = util::split_by_delim(elemlist_str, ',');
        for (unsigned int i = 0; i < elements.size(); i++) {
            char *ep = NULL;
            int element = static_cast<int> (std::strtol(elements[i].c_str(), &ep, 10));
            if (ep == elements[i].c_str() || *ep != '\0') {
                em_printfout("Invalid element");
                rc = bus_error_invalid_input;
                goto cleanup;
            }
            elemlist_obj = cJSON_CreateNumber(element);
            if (!elemlist_obj) {
                em_printfout("Create number failed");
                goto cleanup;
            }
            if (!cJSON_AddItemToArray(elemlist_arr, elemlist_obj)) {
                em_printfout("Add item failed");
                cJSON_Delete(elemlist_obj);
                goto cleanup;
            }
        }
    }

    /* Convert JSON back to string and store in subdoc buffer. */
    json_buff = cJSON_PrintUnformatted(root);
    if (!json_buff) {
        em_printfout("Create output buffer failed");
        rc = bus_error_out_of_resources;
        goto cleanup;
    }
    /* Ensure updated JSON fits in buffer. */
    json_len = strlen(json_buff);
    if (json_len >= EM_IO_BUFF_SZ) {
        em_printfout("Buffer too big for subdoc");
        free(json_buff);
        rc = bus_error_invalid_input;
        goto cleanup;
    }
    memcpy(subdoc->buff, json_buff, json_len);
    subdoc->buff[json_len] = '\0';

    // uncomment below lines to log the updated JSON before sending to DM; can be helpful for debugging.
    /*
    cJSON *json_obj;
    json_obj = cJSON_Parse(subdoc->buff);
    if (json_obj) {
        char *new_json = cJSON_Print(json_obj);
        em_printfout("Updated and formatted JSON:\n%s", new_json);
        free(new_json);
        cJSON_Delete(json_obj);
    } else {
        em_printfout("Invalid JSON in subdoc->buff");
    }
    */

    em_ctrl->io_process(em_bus_event_type_beacon_query, subdoc->buff, static_cast<unsigned int>(json_len + 1U));
    free(json_buff);
    cJSON_Delete(root);

    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Success");
    }

    return bus_error_success;

cleanup:
    cJSON_Delete(root);
    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
    }
    return rc;
}

bus_error_t em_ctrl_t::cmd_disassociate(const char *method_name, const bus_data_prop_t *input_params, bus_data_prop_t **output_params, void *async_handle)
{
    (void)async_handle;
    const char *name = method_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    em_subdoc_info_t *subdoc = NULL;
    unsigned char buff[sizeof(em_subdoc_info_t) + EM_IO_BUFF_SZ];
    cJSON *root = NULL, *json = NULL, *net_obj = NULL;
    cJSON *dev_list = NULL, *dev_obj = NULL;
    cJSON *radio_list = NULL, *radio_obj = NULL;
    cJSON *bss_list = NULL, *bss_obj = NULL;
    cJSON *sta_list = NULL, *sta_obj = NULL;
    cJSON *disassoc_obj = NULL;
    mac_addr_str_t mac_str;
    char *json_buff = NULL;
    size_t json_len = 0;
    const bus_data_prop_t *prop = NULL;
    int timer = -1;
    int reason = -1;
    bool silent = false, silent_set = false;
    bus_error_t rc;

    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        em_printfout("Invalid method name");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    ++param;
    if (strcmp("Disassociate()", param) != 0) {
        em_printfout("Invalid method");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_method;
    }

    em_ctrl_t *em_ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!em_ctrl) {
        em_printfout("Controller not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_general;
    }
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    if (strlen(name) < sizeof(DATAELEMS_NETWORK)) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_device_info_t *di = dm->get_device()->get_device_info();

    /* Extract radio instance (numeric or alias), find the radio dm object
     * for that instance, and finally get info struct for radio dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    dm_radio_t *radio = dm_ctrl->get_dm_radio(dm, instance, is_num);
    if (radio == NULL) {
        em_printfout("Radio not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    /* Extract bss instance (numeric or alias), find the bss dm object
     * for that instance, and finally get info struct for bss dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    dm_bss_t *bss = dm_ctrl->get_dm_bss(dm, ri, instance, is_num);
    if (bss == NULL) {
        em_printfout("BSS not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_bss_info_t *bi = bss->get_bss_info();

    /* Extract sta instance (numeric or alias), find the sta dm object
     * for that instance, and finally get info struct for sta dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }
    dm_sta_t *sta = dm_ctrl->get_dm_sta(dm, bi, instance, is_num);
    if (sta == NULL) {
        em_printfout("STA not found");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_namespace;
    }
    em_sta_info_t *si = sta->get_sta_info();

    /* Most of the parameters are mandatory, parse them */
    for (prop = input_params; prop; prop = prop->next_data) {
        if (strcmp(prop->name, "DisassociationTimer") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &timer)) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "ReasonCode") == 0) {
            if (!tr_181_t::tr181_get_prop_int(prop, &reason)) {
                goto invalid;
            }
        } else if (strcmp(prop->name, "Silent") == 0) {
            if (!tr_181_t::tr181_get_prop_bool(prop, &silent)) {
                goto invalid;
            }
            silent_set = true;
        } else {
invalid:
            em_printfout("Invalid parameter: %s", prop->name);
            if (output_params) {
                *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
            }
            return bus_error_invalid_input;
        }
    }
    /* Mandatory parameters: DisassociationTimer and ReasonCode. */
    if (timer < 0 || reason < 0) {
        em_printfout("Mandatory parameters missing");
        if (output_params) {
            *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
        }
        return bus_error_invalid_input;
    }

    /* Prepare subdoc to be processed with command */
    subdoc = reinterpret_cast<em_subdoc_info_t *>(buff);
    memset(subdoc, 0, sizeof(em_subdoc_info_t));
    strncpy(subdoc->name, "Disassociate", sizeof(subdoc->name) - 1);

    /* Create json with root "wfa-dataelements:Disassociate" and fill
     * with necessary parameters we extract from path */
    rc = bus_error_out_of_resources;
    root = cJSON_CreateObject();
    json = cJSON_CreateObject();
    if (!root || !json) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(root, "wfa-dataelements:Disassociate", json)) {
        em_printfout("Add item failed");
        cJSON_Delete(json);
        goto cleanup;
    }
    /* Add Network parameters */
    net_obj = cJSON_AddObjectToObject(json, "Network");
    if (!net_obj) {
        em_printfout("Add Network failed");
        goto cleanup;
    }
    if (!cJSON_AddStringToObject(net_obj, "ID", GLOBAL_NET_ID)) {
        em_printfout("Add Network ID failed");
        goto cleanup;
    }
    /* Add Device parameters */
    dev_list = cJSON_AddArrayToObject(net_obj, "DeviceList");
    if (!dev_list) {
        em_printfout("Add DeviceList failed");
        goto cleanup;
    }
    dev_obj = cJSON_CreateObject();
    if (!dev_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(dev_list, dev_obj)) {
        em_printfout("Add Device failed");
        cJSON_Delete(dev_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(di->intf.mac, mac_str);
    if (!cJSON_AddStringToObject(dev_obj, "ID", mac_str)) {
        em_printfout("Add Device ID failed");
        goto cleanup;
    }
    /* Add Radio parameters */
    radio_list = cJSON_AddArrayToObject(dev_obj, "RadioList");
    if (!radio_list) {
        em_printfout("Add RadioList failed");
        goto cleanup;
    }
    radio_obj = cJSON_CreateObject();
    if (!radio_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(radio_list, radio_obj)) {
        em_printfout("Add Radio failed");
        cJSON_Delete(radio_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(ri->id.ruid, mac_str);
    if (!cJSON_AddStringToObject(radio_obj, "ID", mac_str)) {
        em_printfout("Add Radio ID failed");
        goto cleanup;
    }
    /* Add BSS parameters */
    bss_list = cJSON_AddArrayToObject(radio_obj, "BSSList");
    if (!bss_list) {
        em_printfout("Add BSSList failed");
        goto cleanup;
    }
    bss_obj = cJSON_CreateObject();
    if (!bss_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(bss_list, bss_obj)) {
        em_printfout("Add BSS failed");
        cJSON_Delete(bss_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(bi->bssid.mac, mac_str);
    if (!cJSON_AddStringToObject(bss_obj, "BSSID", mac_str)) {
        em_printfout("Add BSSID failed");
        goto cleanup;
    }
    /* Add STA parameters */
    sta_list = cJSON_AddArrayToObject(bss_obj, "STAList");
    if (!sta_list) {
        em_printfout("Add STAList failed");
        goto cleanup;
    }
    sta_obj = cJSON_CreateObject();
    if (!sta_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToArray(sta_list, sta_obj)) {
        em_printfout("Add STA failed");
        cJSON_Delete(sta_obj);
        goto cleanup;
    }
    dm_easy_mesh_t::macbytes_to_string(si->id, mac_str);
    if (!cJSON_AddStringToObject(sta_obj, "MACAddress", mac_str)) {
        em_printfout("Add MACAddress failed");
        goto cleanup;
    }
    /* Currently not used, but let's add it anyway */
    if (!cJSON_AddBoolToObject(sta_obj, "Associated", si->associated)) {
        em_printfout("Add Associated failed");
        goto cleanup;
    }
    /* Add method parameters */
    disassoc_obj = cJSON_CreateObject();
    if (!disassoc_obj) {
        em_printfout("Create object failed");
        goto cleanup;
    }
    if (!cJSON_AddItemToObject(sta_obj, "Disassociate", disassoc_obj)) {
        em_printfout("Add Disassociate failed");
        cJSON_Delete(disassoc_obj);
        goto cleanup;
    }
    /* TODO: Validity check of parameters? */
    if (!cJSON_AddNumberToObject(disassoc_obj, "DisassociationTimer", timer)) {
        em_printfout("Add DisassociationTimer failed");
        goto cleanup;
    }
    if (!cJSON_AddNumberToObject(disassoc_obj, "ReasonCode", reason)) {
        em_printfout("Add ReasonCode failed");
        goto cleanup;
    }
    if (silent_set) {
        if (!cJSON_AddBoolToObject(disassoc_obj, "Silent", silent)) {
            em_printfout("Add Silent failed");
            goto cleanup;
        }
    }

    /* Convert JSON back to string and store in subdoc buffer. */
    json_buff = cJSON_PrintUnformatted(root);
    if (!json_buff) {
        em_printfout("Create output buffer failed");
        rc = bus_error_out_of_resources;
        goto cleanup;
    }
    /* Ensure updated JSON fits in buffer. */
    json_len = strlen(json_buff);
    if (json_len >= EM_IO_BUFF_SZ) {
        em_printfout("Buffer too big for subdoc");
        free(json_buff);
        rc = bus_error_invalid_input;
        goto cleanup;
    }
    memcpy(subdoc->buff, json_buff, json_len);
    subdoc->buff[json_len] = '\0';

    // uncomment below line to log the updated JSON before sending to DM; can be helpful for debugging.
    /*
    cJSON *json_obj;
    json_obj = cJSON_Parse(subdoc->buff);
    if (json_obj) {
        char *new_json = cJSON_Print(json_obj);
        em_printfout("Updated and formatted JSON:\n%s", new_json);
        free(new_json);
        cJSON_Delete(json_obj);
    } else {
        em_printfout("Invalid JSON in subdoc->buff");
    }
    */

    em_ctrl->io_process(em_bus_event_type_disassoc_sta, subdoc->buff, json_len);
    free(json_buff);
    cJSON_Delete(root);

    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Success");
    }

    return bus_error_success;

cleanup:
    cJSON_Delete(root);
    if (output_params) {
        *output_params = tr_181_t::tr181_set_status_output_prop("Failure");
    }
    return rc;
}

int dm_easy_mesh_ctrl_t::analyze_unassoc_sta_metrics_query(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    int num = 0;
    em_cmd_t *tmp = NULL;
    em_subdoc_info_t *subdoc = NULL;

    cJSON *obj = NULL;
    cJSON *wfa_obj = NULL;

    cJSON *al_mac_obj = NULL;
    cJSON *query_list = NULL;

    char wfa[128] = {0};

    subdoc = &evt->u.subdoc;
    if (subdoc == NULL) {
        em_printfout("subdoc NULL");
        return 0;
    }

    obj = cJSON_Parse(subdoc->buff);
    if (obj == NULL) {
        em_printfout("JSON parse failed");
        return 0;
    }

    snprintf(wfa, sizeof(wfa), "wfa-dataelements:UnassocSTAQuery");

    wfa_obj = cJSON_GetObjectItem(obj, wfa);

    if (wfa_obj == NULL) {
        em_printfout("Missing wfa object");
        cJSON_Delete(obj);
        return 0;
    }

    al_mac_obj = cJSON_GetObjectItem(wfa_obj, "AlMac");

    query_list = cJSON_GetObjectItem(wfa_obj, "UnassocStaQueryList");

    if ((al_mac_obj == NULL) || (query_list == NULL) || (!cJSON_IsArray(query_list))) {
        em_printfout("Missing mandatory params");
        cJSON_Delete(obj);
        return 0;
    }

    em_cmd_params_t params = evt->params;

    const char *al_mac_str = cJSON_GetStringValue(al_mac_obj);
    if (al_mac_str == NULL) {
        em_printfout("%s:%d: AlMac is not a string", __func__, __LINE__);
        cJSON_Delete(obj);
        return 0;
    }

    char al_mac_buf[32] = {0};
    strncpy(al_mac_buf, al_mac_str, sizeof(al_mac_buf) - 1);

    dm_easy_mesh_t::string_to_macbytes(al_mac_buf, params.u.unassoc_sta_query_params.al_mac);

    // dm_easy_mesh_ctrl_t is not a dm_easy_mesh_t; this constructs one via
    // the dm_network_t converting constructor, not the (deleted) copy ctor
    dm_easy_mesh_t dm = *this;

    em_unassoc_query_list_t query;
    memset(&query, 0, sizeof(query));

    int opclass_count = cJSON_GetArraySize(query_list);

    if (opclass_count > EM_MAX_OP_CLASS) {
        opclass_count = EM_MAX_OP_CLASS;
    }

    query.num_opclass = static_cast<uint8_t>(opclass_count);

    for (int i = 0; i < opclass_count; i++) {

        cJSON *opclass_obj = cJSON_GetArrayItem(query_list, i);

        if (opclass_obj == NULL) {
            continue;
        }

        cJSON *opclass_val = cJSON_GetObjectItem(opclass_obj, "opclass");

        cJSON *channels_array = cJSON_GetObjectItem(opclass_obj, "channels");

        if ((opclass_val == NULL) || (channels_array == NULL) || (!cJSON_IsArray(channels_array))) {
            continue;
        }

        auto &op = query.opclass_list[i];

        op.op_class = static_cast<uint8_t>(opclass_val->valueint);

        int channel_count = cJSON_GetArraySize(channels_array);

        if (channel_count > EM_MAX_CHANNELS_PER_OPCLASS) {
            channel_count = EM_MAX_CHANNELS_PER_OPCLASS;
        }

        op.num_channels = static_cast<uint8_t>(channel_count);

        for (int j = 0; j < channel_count; j++) {

            cJSON *channel_obj = cJSON_GetArrayItem(channels_array, j);

            if (channel_obj == NULL) {
                continue;
            }

            cJSON *channel_val = cJSON_GetObjectItem(channel_obj, "channel");
            cJSON *sta_array = cJSON_GetObjectItem(channel_obj, "sta_macs");

            if ((channel_val == NULL) || (sta_array == NULL) || (!cJSON_IsArray(sta_array))) {
                continue;
            }

            auto &ch = op.channel_list[j];

            ch.channel = static_cast<uint8_t>(channel_val->valueint);

            int sta_count = cJSON_GetArraySize(sta_array);

            if (sta_count > EM_MAX_STA_PER_CHANNEL) {
                sta_count = EM_MAX_STA_PER_CHANNEL;
            }

            ch.num_sta = static_cast<uint8_t>(sta_count);

            for (int k = 0; k < sta_count; k++) {
                cJSON *sta_obj = cJSON_GetArrayItem(sta_array, k);

                if ((sta_obj == NULL) || (sta_obj->valuestring == NULL)) {
                    continue;
                }

                dm_easy_mesh_t::string_to_macbytes(sta_obj->valuestring, ch.sta_list[k]);
            }
        }
    }

    pcmd[num] = new em_cmd_unassoc_sta_query_t(params, dm, &query);

    if (pcmd[num] == NULL) {
        cJSON_Delete(obj);
        return 0;
    }

    tmp = pcmd[num];
    num++;

    while ((pcmd[num] =
            tmp->clone_for_next()) != NULL) {

        tmp = pcmd[num];
        num++;
    }

    cJSON_Delete(obj);

    em_printfout("Returning successfully from analyze_unassoc_sta_metrics_query");

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_sta_link_metrics(em_cmd_t *pcmd[])
{
    int num = 0;
    em_cmd_t *tmp;

    // dm_easy_mesh_ctrl_t is not a dm_easy_mesh_t; this constructs one via
    // the dm_network_t converting constructor, not the (deleted) copy ctor
    dm_easy_mesh_t dm = *this;

    pcmd[num] = new em_cmd_sta_link_metrics_t(dm);
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_config_renew(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    mac_addr_str_t  radio_str;
    em_bus_event_type_cfg_renew_params_t *params;
    int num = 0;
    dm_easy_mesh_t  dm;
    em_cmd_t *tmp;

    if (evt == NULL) {
        printf("%s:%d: NULL event\n", __func__, __LINE__);
        return -1;
    }

    params = reinterpret_cast<em_bus_event_type_cfg_renew_params_t *> (evt->u.raw_buff);
    dm_easy_mesh_t::macbytes_to_string(params->radio, radio_str);
    printf("%s:%d: Radio: %s\n", __func__, __LINE__, radio_str);

    evt->params.u.args.num_args = 1;
    strncpy(evt->params.u.args.args[0], radio_str, sizeof(em_long_string_t));
    pcmd[num] = new em_cmd_cfg_renew_t(em_service_type_ctrl, evt->params, dm);

    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_sta_assoc_event(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    mac_addr_str_t  dev_mac_str, sta_mac_str, bss_mac_str, radio_mac_str;
    em_bus_event_type_client_assoc_params_t *params;
    int num = 0;
    size_t len;
    unsigned int i;
    dm_easy_mesh_t  dm, *pdm;
    em_cmd_t *tmp;
    dm_bss_t *pbss;
    bool radio_matched = false, found = false;
    em_orch_desc_t desc;
    mac_address_t fallback_ruid = {0};
    bool is_ap_mld = false;
    bool is_assoc = false;
    bool sta_exists = false;

    if (evt == NULL) {
        em_printfout("NULL event");
        return -1;
    }

    params = reinterpret_cast<em_bus_event_type_client_assoc_params_t *> (evt->u.raw_buff);
    dm_easy_mesh_t::macbytes_to_string(params->dev, dev_mac_str);
    dm_easy_mesh_t::macbytes_to_string(params->assoc.cli_mac_address, sta_mac_str);
    dm_easy_mesh_t::macbytes_to_string(params->assoc.bssid, bss_mac_str);
    
    // em_printfout("%s:%d: Client:%s %s BSS: %s of Device: %s\n", __func__, __LINE__,
    //     sta_mac_str, (params->assoc.assoc_event == 1)?"associated with":"disassociated from", bss_mac_str, dev_mac_str);

    evt->params.u.args.num_args = 4;
    strncpy(evt->params.u.args.args[0], dev_mac_str, sizeof(em_long_string_t));
    strncpy(evt->params.u.args.args[1], bss_mac_str, sizeof(em_long_string_t));
    strncpy(evt->params.u.args.args[2], sta_mac_str, sizeof(em_long_string_t));
    len = (params->assoc.assoc_event == 1)?strlen("Assoc") + 1:strlen("Disassoc") + 1;
    strncpy(evt->params.u.args.args[3], (params->assoc.assoc_event == 1)?"Assoc":"Disassoc", len);
    pdm = get_data_model(GLOBAL_NET_ID, params->dev);
    if (pdm == NULL) {
        em_printfout("Could not find data model for dev: %s", dev_mac_str);
        return -1;
    }

    pdm->set_topo_state(true);

    if (params->assoc.assoc_event == false) {
        pdm->apply_sta_disassociation(params->assoc);
    }

    is_ap_mld = pdm->is_ap_mld_mac(params->assoc.bssid);

    if (is_ap_mld == false) {
        em_printfout("bssid=%s is not AP-MLD MAC, using direct BSS lookup for STA assoc event", bss_mac_str);
        found = false;
        for (i = 0; i < pdm->get_num_radios(); i++) {
            pbss = pdm->get_bss(pdm->get_radio_info(i)->id.ruid, params->assoc.bssid);
            if (pbss != NULL) {
                found = true;
                break;
            }
        }

        if (found == true) {
            dm_easy_mesh_t::macbytes_to_string(pbss->m_bss_info.ruid.mac, radio_mac_str);

            // confirm that the radio is on this device
            for (i = 0; i < pdm->m_num_radios; i++) {
                if (memcmp(pbss->m_bss_info.ruid.mac, pdm->m_radio[i].m_radio_info.intf.mac,
                        sizeof(mac_address_t)) == 0) {
                    radio_matched = true;
                    break;
                }
            }

            if (radio_matched == false) {
                em_printfout("Could not find bss: %s on radio: %s", bss_mac_str, radio_mac_str);
                return -1;
            }
        }
    } else {
        em_printfout("bssid=%s is AP-MLD MAC, resolving to affiliated radio for STA assoc event", bss_mac_str);
        if (pdm->resolve_ap_mld_to_fallback_ruid(params->assoc.bssid, fallback_ruid)) {
            dm_easy_mesh_t::macbytes_to_string(fallback_ruid, radio_mac_str);
            em_printfout("Resolved AP-MLD bssid=%s to radio=%s for STA assoc event",
                bss_mac_str, radio_mac_str);
            found = true;
        }
    }

    pcmd[num] = new em_cmd_sta_assoc_t(evt->params, dm);
    tmp = pcmd[num];
    num++;

    is_assoc = (params->assoc.assoc_event == true) ? true : false;
    // Look up STA in datamodel (m_sta_map)
    dm_sta_t *iter = static_cast<dm_sta_t *>(hash_map_get_first(pdm->m_sta_map));
    while (iter != NULL) {
        if (memcmp(iter->m_sta_info.id, params->assoc.cli_mac_address, sizeof(mac_address_t)) == 0) {
            if (is_ap_mld) {
                // MLD STA is "known" only if we already have its capability data
                sta_exists = (iter->m_sta_info.frame_body_len > 0);
            } else {
                // Legacy STA: verify BSSID matches and we have capability data from a
                // still-active association; a reconnect after a disassoc is queried again.
                if (memcmp(iter->m_sta_info.bssid, params->assoc.bssid, sizeof(mac_address_t)) == 0) {
                    sta_exists = (iter->m_sta_info.frame_body_len > 0) && iter->m_sta_info.associated;
                }
            }
            em_printfout("sta found in m_sta_map %s, sta_exists=%d", sta_mac_str, sta_exists);
            break;
        }
        iter = static_cast<dm_sta_t *>(hash_map_get_next(pdm->m_sta_map, iter));
    }

    // Look up STA in persistent DB map (m_sta_assoc_map)
    iter = static_cast<dm_sta_t *>(hash_map_get_first(pdm->m_sta_assoc_map));
    while (iter != NULL) {
        if (memcmp(iter->m_sta_info.id, params->assoc.cli_mac_address, sizeof(mac_address_t)) == 0) {
            em_printfout("sta found in m_assoc_map %s", sta_mac_str);
            break;
        }
        iter = static_cast<dm_sta_t *>(hash_map_get_next(pdm->m_sta_assoc_map, iter));
    }

    if (is_assoc == false) {
        desc.op = dm_orch_type_topo_update;
        desc.submit = false;
        pcmd[num - 1]->override_op(0, &desc);
        desc.op = dm_orch_type_topo_publish;
        desc.submit = true;
        pcmd[num - 1]->override_op(1, &desc);
        pcmd[num - 1]->m_num_orch_desc = 2;
    } else {
        if (sta_exists == true) {
            if (is_ap_mld == false) {
                // Non-MLO: STA already known with full capability data - skip topo_sync.
                desc.op = dm_orch_type_topo_update;
                desc.submit = false;
                pcmd[num - 1]->override_op(0, &desc);
                desc.op = dm_orch_type_topo_publish;
                desc.submit = true;
                pcmd[num - 1]->override_op(1, &desc);
                pcmd[num - 1]->m_num_orch_desc = 2;
                em_printfout("STA info already present in data model, skipping topology query. Do a topology update + publish for STA assoc event");
            } else {
                // MLO: even if STA capability data is known, per-link association state
                // (which BSSIDs are active) can change on every assoc event.  We must
                // trigger a topo_sync so that handle_assoc_sta_mld_topology_update()
                // runs against fresh assoc_sta_mld_conf_rep data and correctly refreshes
                // all per-link entries in m_sta_assoc_map / DB.
                em_printfout("MLO STA %s re-association: triggering topo_sync to refresh per-link state", sta_mac_str);
                for (unsigned int i = 0; i < pcmd[num - 1]->m_num_orch_desc; i++) {
                    em_printfout("Orch desc %u: op = %d, submit = %d", i, pcmd[num - 1]->m_orch_desc[i].op, pcmd[num - 1]->m_orch_desc[i].submit);
                    if (pcmd[num - 1]->m_orch_desc[i].op == dm_orch_type_sta_cap) {
                        em_orch_desc_t updated = pcmd[num - 1]->m_orch_desc[i];
                        updated.submit = false;
                        pcmd[num - 1]->override_op(i, &updated);
                    }
                }
            }
        } else {
            // New Non-MLO client: STA doesn't exist
            if ((found == true) && (is_ap_mld == false)) {
                // BSS is directly resolvable for a non-MLO client - topology query not needed;
                em_printfout("New non-mlo STA identified Send a cap query....");
                desc.op = dm_orch_type_sta_cap;
                desc.submit = true;
                pcmd[num - 1]->override_op(0, &desc);
                desc.op = dm_orch_type_topo_publish;
                desc.submit = true;
                pcmd[num - 1]->override_op(1, &desc);
                pcmd[num - 1]->m_num_orch_desc = 2;
            }
        }
    }

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_m2_tx(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    mac_addr_str_t  radio_str, al_str;
    em_bus_event_type_m2_tx_params_t *params;
    int num = 0;
    dm_easy_mesh_t  dm;
    em_cmd_t *tmp;

    if (evt == NULL) {
        printf("%s:%d: NULL event\n", __func__, __LINE__);
        return -1;
    }

    params = reinterpret_cast<em_bus_event_type_m2_tx_params_t *> (evt->u.raw_buff);
    dm_easy_mesh_t::macbytes_to_string(params->al, al_str);
    dm_easy_mesh_t::macbytes_to_string(params->radio, radio_str);
    printf("%s:%d: Radio: %s AL MAC: %s\n", __func__, __LINE__, radio_str, al_str);

    evt->params.u.args.num_args = 2;
    strncpy(evt->params.u.args.args[0], radio_str, sizeof(em_long_string_t));
    strncpy(evt->params.u.args.args[1], al_str, sizeof(em_long_string_t));
    pcmd[num] = new em_cmd_em_config_t(evt->params, dm);
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_dev_test(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    int num = 0;
    em_subdoc_info_t *subdoc;
    dm_easy_mesh_t  dm;
    em_cmd_t *tmp;

    subdoc = &evt->u.subdoc;

    dm.decode_config(subdoc, "Test");
    //dm.print_config();

    dm.set_db_cfg_param(db_cfg_type_device_list_update, "");
	dm.set_db_cfg_param(db_cfg_type_radio_list_update, "");
	dm.set_db_cfg_param(db_cfg_type_bss_list_update, "");
	dm.set_db_cfg_param(db_cfg_type_op_class_list_update, "");

    pcmd[num] = new em_cmd_dev_test_t(evt->params, dm);
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
		tmp = pcmd[num];
		num++;
    }
    printf("%s:%d: Number of commands:%d\n", __func__, __LINE__, num);

    return num;

}

int dm_easy_mesh_ctrl_t::analyze_reset(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    int num = 0;
    em_subdoc_info_t *subdoc;
    dm_easy_mesh_t  dm;
    em_cmd_t *tmp;

    subdoc = &evt->u.subdoc;

    if (dm.decode_config(subdoc, "Reset") < 0) {
        em_printfout("Failed to decode reset config");
        return -1;
    }
    //dm.print_config();

    if (memcmp(m_device_info.intf.mac, ZERO_MAC_ADDR, sizeof(mac_address_t)) != 0) {
        dm.set_ctrl_al_interface_mac(m_device_info.intf.mac);
        // Name/media are only known if the AL MAC matched a local interface at AL-SAP registration.
        if (m_device_info.intf.name[0] != '\0') {
            dm.set_ctrl_al_interface_name(m_device_info.intf.name);
            dm.set_controller_intf_media(m_device_info.intf.media);
        }
    }

    dm.set_db_cfg_param(db_cfg_type_network_list_update, "");
    dm.set_db_cfg_param(db_cfg_type_network_ssid_list_update, "");

    pcmd[num] = new em_cmd_reset_t(evt->params, dm);
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
		tmp = pcmd[num];
		num++;
    }

    return num;

}

int dm_easy_mesh_ctrl_t::analyze_sta_steer(em_cmd_steer_params_t &params, em_cmd_t *pcmd[])
{
    int num = 0;
    em_cmd_t *tmp;

    pcmd[num] = new em_cmd_sta_steer_t(params);
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_command_steer(em_bus_event_t *evt, em_cmd_t *cmd[])
{
    cJSON *obj, *wfa_obj, *net_obj, *dev_list_obj, *dev_obj;
    cJSON *radio_list_obj, *radio_obj, *bss_list_obj, *bss_obj, *bss_id_obj;
    cJSON *sta_list_obj, *sta_obj, *sta_mac_obj, *assoc_obj, *steer_obj;
    cJSON *target_obj, *request_mode_obj, *imminent_obj, *bridged_obj;
    cJSON *link_obj, *opportunity_obj, *timer_obj, *op_class_obj, *channel_obj;
    int num = 0;
    em_subdoc_info_t *subdoc;
    int i, j, k, l;
    em_long_string_t wfa;
    em_cmd_steer_params_t	steer_param;

    subdoc = &evt->u.subdoc;
    obj = cJSON_Parse(subdoc->buff);
    if (obj == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        return 0;
    }

    snprintf(wfa, sizeof(wfa), "wfa-dataelements:ClientSteer");

    if ((wfa_obj = cJSON_GetObjectItem(obj, wfa)) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_free(obj);
        return 0;
    }

    if ((net_obj = cJSON_GetObjectItem(wfa_obj, "Network")) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_free(obj);
        return 0;
    }

    if ((dev_list_obj = cJSON_GetObjectItem(net_obj, "DeviceList")) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_free(obj);
        return 0;
    }

    for (i = 0; i < cJSON_GetArraySize(dev_list_obj); i++) {
        dev_obj = cJSON_GetArrayItem(dev_list_obj, i);
        if ((radio_list_obj = cJSON_GetObjectItem(dev_obj, "RadioList")) == NULL) {
            continue;
        }

        for (j = 0; j < cJSON_GetArraySize(radio_list_obj); j++) {
            radio_obj = cJSON_GetArrayItem(radio_list_obj, j);

            if ((bss_list_obj = cJSON_GetObjectItem(radio_obj, "BSSList")) == NULL) {
                continue;
            }

            for (k = 0; k < cJSON_GetArraySize(bss_list_obj); k++) {
                bss_obj = cJSON_GetArrayItem(bss_list_obj, k);
                bss_id_obj = cJSON_GetObjectItem(bss_obj, "BSSID");

                if ((sta_list_obj = cJSON_GetObjectItem(bss_obj, "STAList")) == NULL) {
                    continue;
                }

                for (l = 0; l < cJSON_GetArraySize(sta_list_obj); l++) {
                    sta_obj = cJSON_GetArrayItem(sta_list_obj, l);
                    memset(&steer_param, 0, sizeof(em_cmd_steer_params_t));

                    if ((sta_mac_obj = cJSON_GetObjectItem(sta_obj, "MACAddress")) == NULL) {
                        continue;
                    }
                    if ((assoc_obj = cJSON_GetObjectItem(sta_obj, "Associated")) == NULL) {
                        continue;
                    }

                    if ((steer_obj = cJSON_GetObjectItem(sta_obj, "ClientSteer")) == NULL) {
                        continue;
                    }

                    dm_easy_mesh_t::string_to_macbytes(cJSON_GetStringValue(sta_mac_obj), steer_param.sta_mac);
                    dm_easy_mesh_t::string_to_macbytes(cJSON_GetStringValue(bss_id_obj), steer_param.source);
                    target_obj = cJSON_GetObjectItem(steer_obj, "TargetBSSID");
                    dm_easy_mesh_t::string_to_macbytes(cJSON_GetStringValue(target_obj), steer_param.target);
                    request_mode_obj = cJSON_GetObjectItem(steer_obj, "RequestMode");
                    // Check for "Steering_Opportunity"
                    if (cJSON_GetObjectItem(request_mode_obj, "Steering_Opportunity") != NULL) {
                        cJSON *steer_opp = cJSON_GetObjectItem(request_mode_obj, "Steering_Opportunity");
                        steer_param.request_mode = static_cast<unsigned int> (cJSON_GetNumberValue(steer_opp));
                    }
                    // Check for "Steering_Mandate"
                    else if (cJSON_GetObjectItem(request_mode_obj, "Steering_Mandate") != NULL) {
                        cJSON *steer_mandate = cJSON_GetObjectItem(request_mode_obj, "Steering_Mandate");
                        steer_param.request_mode = static_cast<unsigned int> (cJSON_GetNumberValue(steer_mandate));
                    }

                    imminent_obj = cJSON_GetObjectItem(steer_obj, "BTMDisassociationImminent");
                    steer_param.disassoc_imminent = (cJSON_IsTrue(imminent_obj) == true) ? true:false;
                    bridged_obj = cJSON_GetObjectItem(steer_obj, "BTMAbridged");
                    steer_param.btm_abridged = (cJSON_IsTrue(bridged_obj) == true) ? true:false;
                    link_obj = cJSON_GetObjectItem(steer_obj, "LinkRemovalImminent");
                    steer_param.link_removal_imminent = (cJSON_IsTrue(link_obj) == true) ? true:false;
                    opportunity_obj = cJSON_GetObjectItem(steer_obj, "SteeringOpportunityWindow");
                    steer_param.steer_opportunity_win = static_cast<unsigned int> (cJSON_GetNumberValue(opportunity_obj));
                    timer_obj = cJSON_GetObjectItem(steer_obj, "BTMDisassociationTimer");
                    steer_param.btm_disassociation_timer = static_cast<unsigned int> (cJSON_GetNumberValue(timer_obj));
                    op_class_obj = cJSON_GetObjectItem(steer_obj, "TargetBSSOperatingClass");
                    steer_param.target_op_class = static_cast<unsigned int> (cJSON_GetNumberValue(op_class_obj));
                    channel_obj = cJSON_GetObjectItem(steer_obj, "TargetBSSChannel");
                    steer_param.target_channel = static_cast<unsigned int> (cJSON_GetNumberValue(channel_obj));

                    num += analyze_sta_steer(steer_param, cmd);
                }
            }
        }
    }
    cJSON_free(obj);

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_client_assoc(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    cJSON *obj, *wfa_obj;
    cJSON *sta_list_obj, *bssid_obj, *validity_period_obj, *assoc_control_obj;
    int num = 0;
    em_cmd_t *tmp = NULL;
    em_subdoc_info_t *subdoc;
    em_long_string_t wfa;
    em_cmd_client_assoc_params_t assoc_param;
    // dm_easy_mesh_ctrl_t is not a dm_easy_mesh_t; this constructs one via
    // the dm_network_t converting constructor, not the (deleted) copy ctor
    dm_easy_mesh_t dm = *this;

    subdoc = &evt->u.subdoc;
    obj = cJSON_Parse(subdoc->buff);
    if (obj == NULL) {
        em_printfout("%s:%d: Failed to parse: %s", __func__, __LINE__, subdoc->buff);
        return EM_PARSE_ERR_GEN;
    }

    snprintf(wfa, sizeof(wfa), "wfa-dataelements:ClientAssocCtrlRequest");

    if ((wfa_obj = cJSON_GetObjectItem(obj, wfa)) == NULL) {
        em_printfout("%s:%d: Failed to get ClientAssocCtrlRequest object", __func__, __LINE__);
        cJSON_Delete(obj);
        return 0;
    }

    memset(&assoc_param, 0, sizeof(em_cmd_client_assoc_params_t));

    if ((bssid_obj = cJSON_GetObjectItem(wfa_obj, "BSSID")) == NULL) {
        em_printfout("%s:%d: Failed to get BSSID", __func__, __LINE__);
        cJSON_Delete(obj);
        return 0;
    }
    const char *bssid_str = cJSON_GetStringValue(bssid_obj);
    if (bssid_str == NULL) {
        em_printfout("%s:%d: BSSID is not a string", __func__, __LINE__);
        cJSON_Delete(obj);
        return 0;
    }
    unsigned int mac[6] = {0};
    int parsed = (strchr(bssid_str, ':') != NULL)
        ? sscanf(bssid_str, "%02x:%02x:%02x:%02x:%02x:%02x", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5])
        : sscanf(bssid_str, "%02x%02x%02x%02x%02x%02x", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]);
    if (parsed != 6) {
        em_printfout("%s:%d: Invalid BSSID MAC string: %s", __func__, __LINE__, bssid_str);
        cJSON_Delete(obj);
        return 0;
    }
    for (int i = 0; i < 6; i++) {
        assoc_param.bssid[i] = static_cast<unsigned char>(mac[i]);
    }

    if ((assoc_control_obj = cJSON_GetObjectItem(wfa_obj, "AssocControl")) != NULL) {
        if (!cJSON_IsNumber(assoc_control_obj)) {
            em_printfout("%s:%d: AssocControl is not a number", __func__, __LINE__);
            cJSON_Delete(obj);
            return 0;
        }
        double v = cJSON_GetNumberValue(assoc_control_obj);
        if (v != 0.0 && v != 1.0) {
            em_printfout("%s:%d: Invalid AssocControl=%g (allowed: 0=Block, 1=Unblock)", __func__, __LINE__, v);
            cJSON_Delete(obj);
            return 0;
        }
        assoc_param.assoc_control = static_cast<unsigned char>(v);
    }

    if ((validity_period_obj = cJSON_GetObjectItem(wfa_obj, "ValidityPeriod")) != NULL) {
        if (!cJSON_IsNumber(validity_period_obj)) {
            em_printfout("%s:%d: ValidityPeriod is not a number", __func__, __LINE__);
            cJSON_Delete(obj);
            return 0;
        }
        double v = cJSON_GetNumberValue(validity_period_obj);
        const unsigned short vp = static_cast<unsigned short>(v);
        if (v < 0.0 || v > 65535.0 || static_cast<double>(vp) != v) {
            em_printfout("%s:%d: Invalid ValidityPeriod=%g (allowed: integer 0..65535)", __func__, __LINE__, v);
            cJSON_Delete(obj);
            return 0;
        }
        assoc_param.validity_period = vp;
    }

    if ((sta_list_obj = cJSON_GetObjectItem(wfa_obj, "StaMacList")) == NULL) {
        em_printfout("%s:%d: Failed to get StaMacList", __func__, __LINE__);
        cJSON_Delete(obj);
        return 0;
    }

    if (!cJSON_IsArray(sta_list_obj)) {
        em_printfout("%s:%d: StaMacList is not an array", __func__, __LINE__);
        cJSON_Delete(obj);
        return 0;
    }

    int sta_count = cJSON_GetArraySize(sta_list_obj);
    if (sta_count <= 0) {
        em_printfout("%s:%d: StaMacList cannot be empty", __func__, __LINE__);
        cJSON_Delete(obj);
        return 0;
    }
    if (sta_count > MAX_STA_LIST) {
        em_printfout("%s:%d: StaMacList too large (%d), max allowed=%d", __func__, __LINE__, sta_count, MAX_STA_LIST);
        cJSON_Delete(obj);
        return 0;
    }

    for (int i = 0; i < sta_count; i++) {
        cJSON *sta_obj = cJSON_GetArrayItem(sta_list_obj, i);
        const char *sta_str = cJSON_GetStringValue(sta_obj);
        if (sta_str == NULL) {
            em_printfout("%s:%d: StaMacList contains a non-string entry", __func__, __LINE__);
            cJSON_Delete(obj);
            return 0;
        }
        unsigned int mac[6] = {0};
        int parsed = (strchr(sta_str, ':') != NULL)
            ? sscanf(sta_str, "%02x:%02x:%02x:%02x:%02x:%02x", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5])
            : sscanf(sta_str, "%02x%02x%02x%02x%02x%02x", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]);
        if (parsed != 6) {
            em_printfout("%s:%d: Invalid STA MAC string: %s", __func__, __LINE__, sta_str);
            cJSON_Delete(obj);
            return 0;
        }
        for (int k = 0; k < 6; k++) {
            assoc_param.sta_list[i][k] = static_cast<unsigned char>(mac[k]);
        }
    }

    assoc_param.sta_count = static_cast<unsigned char>(sta_count);

    cJSON_Delete(obj);

    pcmd[num] = new em_cmd_client_assoc_ctrl_req_t(assoc_param, dm);
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return num;
}

static const unsigned char *radio_bsta_mac(dm_easy_mesh_t *dm, dm_radio_t *radio_obj);

/* 20 MHz global operating class of a channel on a band, 0 if the band does not have the channel. */
static unsigned int bh_steer_20mhz_op_class(em_freq_band_t band, unsigned int channel)
{
    switch (band) {
        case em_freq_band_24:
            if ((channel >= 1) && (channel <= 13)) {
                return 81;
            }
            return (channel == 14) ? 82 : 0;

        case em_freq_band_5:
            if ((channel >= 36) && (channel <= 48)) {
                return (((channel - 36) % 4) == 0) ? 115 : 0;
            } else if ((channel >= 52) && (channel <= 64)) {
                return (((channel - 52) % 4) == 0) ? 118 : 0;
            } else if ((channel >= 100) && (channel <= 144)) {
                return (((channel - 100) % 4) == 0) ? 121 : 0;
            } else if ((channel >= 149) && (channel <= 161)) {
                return (((channel - 149) % 4) == 0) ? 124 : 0;
            } else if ((channel >= 165) && (channel <= 177)) {
                return (((channel - 165) % 4) == 0) ? 125 : 0;
            }
            return 0;

        case em_freq_band_6:
            if (channel == 2) {
                return 136;
            }
            return ((channel >= 1) && (channel <= 233) && (((channel - 1) % 4) == 0)) ? 131 : 0;

        default:
            return 0;
    }
}

int dm_easy_mesh_ctrl_t::analyze_backhaul_steer(em_bus_event_t *evt, em_cmd_t *cmd[])
{
    cJSON *obj, *wfa_obj, *net_obj, *dev_list_obj, *dev_obj, *steer_obj, *tmp_obj;
    int num = 0;
    unsigned int i;
    em_subdoc_info_t *subdoc;
    em_cmd_backhaul_steer_params_t bsteer_param;
    dm_easy_mesh_t *dm, *tgt_dm = NULL;
    dm_radio_t *radio;
    mac_address_t tgt_ruid;
    em_freq_band_t tgt_band = em_freq_band_unknown;
    bool bsta_found = false, fallback_found = false;
    mac_address_t fallback_sta_mac;

    memset(&bsteer_param, 0, sizeof(em_cmd_backhaul_steer_params_t));

    subdoc = &evt->u.subdoc;
    obj = cJSON_Parse(subdoc->buff);
    if (obj == NULL) {
        em_printfout("Failed to parse: %s", subdoc->buff);
        return 0;
    }

    /* Layout produced by cmd_steerwifibh():
     * wfa-dataelements:SteerWiFiBackhaul / Network / DeviceList[0] /
     * { ID, SteerWiFiBackhaul: { TargetBSS, Channel, TimeOut } } */
    wfa_obj = cJSON_GetObjectItem(obj, "wfa-dataelements:SteerWiFiBackhaul");
    net_obj = (wfa_obj != NULL) ? cJSON_GetObjectItem(wfa_obj, "Network") : NULL;
    dev_list_obj = (net_obj != NULL) ? cJSON_GetObjectItem(net_obj, "DeviceList") : NULL;
    dev_obj = (cJSON_IsArray(dev_list_obj) == true) ? cJSON_GetArrayItem(dev_list_obj, 0) : NULL;
    steer_obj = (dev_obj != NULL) ? cJSON_GetObjectItem(dev_obj, "SteerWiFiBackhaul") : NULL;
    if (steer_obj == NULL) {
        em_printfout("Failed to get SteerWiFiBackhaul object");
        cJSON_Delete(obj);
        return 0;
    }

    tmp_obj = cJSON_GetObjectItem(dev_obj, "ID");
    const char *al_mac_str = cJSON_GetStringValue(tmp_obj);
    if (al_mac_str == NULL) {
        em_printfout("Device ID is missing or not a string");
        cJSON_Delete(obj);
        return 0;
    }
    dm_easy_mesh_t::string_to_macbytes(const_cast<char *> (al_mac_str), bsteer_param.al_mac);

    tmp_obj = cJSON_GetObjectItem(steer_obj, "TargetBSS");
    const char *bssid_str = cJSON_GetStringValue(tmp_obj);
    if (bssid_str == NULL) {
        em_printfout("TargetBSS is missing or not a string");
        cJSON_Delete(obj);
        return 0;
    }
    dm_easy_mesh_t::string_to_macbytes(const_cast<char *> (bssid_str), bsteer_param.target_bssid);

    /* Channel is optional; it is encoded as a single octet in the 1905 TLV,
     * so reject out-of-range values instead of silently truncating them. */
    if ((tmp_obj = cJSON_GetObjectItem(steer_obj, "Channel")) != NULL) {
        if (!cJSON_IsNumber(tmp_obj) || (cJSON_GetNumberValue(tmp_obj) < 0) ||
            (cJSON_GetNumberValue(tmp_obj) > 255)) {
            em_printfout("Channel is not a number in range 0-255");
            cJSON_Delete(obj);
            return 0;
        }
        bsteer_param.channel = static_cast<unsigned int>(cJSON_GetNumberValue(tmp_obj));
    }

    if ((tmp_obj = cJSON_GetObjectItem(steer_obj, "TimeOut")) != NULL) {
        if (!cJSON_IsNumber(tmp_obj) || (cJSON_GetNumberValue(tmp_obj) < 0)) {
            em_printfout("TimeOut is not a valid number");
            cJSON_Delete(obj);
            return 0;
        }
        bsteer_param.timeout = static_cast<unsigned int>(cJSON_GetNumberValue(tmp_obj));
    }

    cJSON_Delete(obj);

    /* Locate the target BSS in the data model to learn the radio it is on;
     * the 1905 Backhaul Steering Request TLV carries the operating class and
     * channel of the target BSS, which the TR-181 command does not supply.
     * The backhaul STA entry of a child carries the BSSID of its parent, it
     * is not the target BSS. */
    for (dm = get_first_dm(); dm != NULL; dm = get_next_dm(dm)) {
        for (i = 0; i < dm->get_num_bss(); i++) {
            if ((dm->m_bss[i].m_bss_info.vap_mode != em_vap_mode_sta) &&
                (memcmp(dm->m_bss[i].m_bss_info.bssid.mac, bsteer_param.target_bssid,
                    sizeof(mac_address_t)) == 0)) {
                memcpy(tgt_ruid, dm->m_bss[i].m_bss_info.ruid.mac, sizeof(mac_address_t));
                tgt_dm = dm;
                break;
            }
        }
        if (tgt_dm != NULL) {
            break;
        }
    }
    if (tgt_dm != NULL) {
        radio = tgt_dm->get_radio(tgt_ruid);
        if (radio == NULL) {
            em_printfout("Radio of the target BSS not found in the data model");
            return 0;
        }
        tgt_band = radio->get_radio_info()->band;

        for (i = 0; i < tgt_dm->get_num_op_class(); i++) {
            em_op_class_info_t *op_class_info = tgt_dm->get_op_class_info(i);
            if ((op_class_info->id.type == em_op_class_type_current) &&
                (memcmp(op_class_info->id.ruid, tgt_ruid, sizeof(mac_address_t)) == 0)) {
                if ((bsteer_param.channel == 0) || (bsteer_param.channel == op_class_info->channel)) {
                    bsteer_param.op_class = op_class_info->op_class;
                    bsteer_param.channel = op_class_info->channel;
                }
                break;
            }
        }
        /* A Channel other than the current one, or given while the current one is
         * not known yet, goes with its own 20 MHz class. */
        if ((bsteer_param.op_class == 0) && (bsteer_param.channel != 0)) {
            bsteer_param.op_class = bh_steer_20mhz_op_class(tgt_band, bsteer_param.channel);
        }
        if (bsteer_param.op_class == 0) {
            em_printfout("No operating class for the target radio and channel %d", bsteer_param.channel);
            return 0;
        }
    } else if (bsteer_param.channel == 0) {
        em_printfout("TargetBSS not found in the data model and no Channel given");
        return 0;
    }

    /* The TR-181 command does not carry the backhaul STA MAC either; pick the
     * steered device's backhaul STA whose radio operates on the band of the
     * target BSS, so that steering to a BSS on another band selects the
     * matching (possibly inactive) backhaul STA interface. A target BSS that
     * is not in the data model is still requested, the agent reports whether
     * it can be reached: the backhaul STA is then the first one whose band has
     * the given channel, with the 20 MHz operating class of that channel. */
    dm = get_data_model(GLOBAL_NET_ID, bsteer_param.al_mac);
    if (dm == NULL) {
        em_printfout("Device not found in the data model");
        return 0;
    }
    for (i = 0; i < dm->get_num_radios(); i++) {
        const unsigned char *bsta_mac;

        radio = dm->get_radio(i);
        if ((radio == NULL) || ((bsta_mac = radio_bsta_mac(dm, radio)) == NULL)) {
            continue;
        }
        if (tgt_dm == NULL) {
            if ((bsteer_param.op_class = bh_steer_20mhz_op_class(radio->get_radio_info()->band,
                    bsteer_param.channel)) != 0) {
                memcpy(bsteer_param.sta_mac, bsta_mac, sizeof(mac_address_t));
                bsta_found = true;
                break;
            }
            continue;
        }
        if (radio->get_radio_info()->band == tgt_band) {
            memcpy(bsteer_param.sta_mac, bsta_mac, sizeof(mac_address_t));
            bsta_found = true;
            break;
        }
        if (fallback_found == false) {
            memcpy(fallback_sta_mac, bsta_mac, sizeof(mac_address_t));
            fallback_found = true;
        }
    }
    if ((bsta_found == false) && (fallback_found == true)) {
        memcpy(bsteer_param.sta_mac, fallback_sta_mac, sizeof(mac_address_t));
        bsta_found = true;
    }
    if (bsta_found == false) {
        em_printfout("No backhaul STA known for the device");
        return 0;
    }

    cmd[num] = new em_cmd_backhaul_steer_t(bsteer_param);
    num++;

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_sta_disassoc(em_cmd_disassoc_params_t &params, em_cmd_t *pcmd[])
{
    int num = 0;
    em_cmd_t *tmp;

    pcmd[num] = new em_cmd_sta_disassoc_t(params);
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_command_disassoc(em_bus_event_t *evt, em_cmd_t *cmd[])
{
    cJSON *obj, *wfa_obj, *net_obj, *dev_list_obj, *dev_obj;
    cJSON *radio_list_obj, *radio_obj, *bss_list_obj, *bss_obj, *bss_id_obj;
    cJSON *sta_list_obj, *sta_obj, *sta_mac_obj, *assoc_obj, *disassoc_obj;
    cJSON *timer_obj, *reason_obj, *silent_obj;
    int num = 0;
    em_subdoc_info_t *subdoc;
    int i, j, k, l;
    em_long_string_t wfa;
    em_cmd_disassoc_params_t	disassoc_param;

    memset(&disassoc_param, 0, sizeof(em_cmd_disassoc_params_t));

    subdoc = &evt->u.subdoc;
    obj = cJSON_Parse(subdoc->buff);
    if (obj == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        return 0;
    }

    snprintf(wfa, sizeof(wfa), "wfa-dataelements:Disassociate");

    if ((wfa_obj = cJSON_GetObjectItem(obj, wfa)) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_free(obj);
        return 0;
    }

    if ((net_obj = cJSON_GetObjectItem(wfa_obj, "Network")) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_free(obj);
        return 0;
    }

    if ((dev_list_obj = cJSON_GetObjectItem(net_obj, "DeviceList")) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        cJSON_free(obj);
        return 0;
    }

    for (i = 0; i < cJSON_GetArraySize(dev_list_obj); i++) {
        dev_obj = cJSON_GetArrayItem(dev_list_obj, i);
        if ((radio_list_obj = cJSON_GetObjectItem(dev_obj, "RadioList")) == NULL) {
            continue;
        }

        for (j = 0; j < cJSON_GetArraySize(radio_list_obj); j++) {
            radio_obj = cJSON_GetArrayItem(radio_list_obj, j);

            if ((bss_list_obj = cJSON_GetObjectItem(radio_obj, "BSSList")) == NULL) {
                continue;
            }

            for (k = 0; k < cJSON_GetArraySize(bss_list_obj); k++) {
                bss_obj = cJSON_GetArrayItem(bss_list_obj, k);
                bss_id_obj = cJSON_GetObjectItem(bss_obj, "BSSID");

                if ((sta_list_obj = cJSON_GetObjectItem(bss_obj, "STAList")) == NULL) {
                    continue;
                }

                for (l = 0; l < cJSON_GetArraySize(sta_list_obj); l++) {
                    sta_obj = cJSON_GetArrayItem(sta_list_obj, l);

                    if ((sta_mac_obj = cJSON_GetObjectItem(sta_obj, "MACAddress")) == NULL) {
                        continue;
                    }
                    if ((assoc_obj = cJSON_GetObjectItem(sta_obj, "Associated")) == NULL) {
                        continue;
                    }

                    if ((disassoc_obj = cJSON_GetObjectItem(sta_obj, "Disassociate")) == NULL) {
                        continue;
                    }
                    if (disassoc_param.num >= MAX_STA_TO_DISASSOC) {
                        em_printfout("Maximum STA entries reached (%u)", MAX_STA_TO_DISASSOC);
                        break;
                    }

                    dm_easy_mesh_t::string_to_macbytes(cJSON_GetStringValue(sta_mac_obj), 
                        disassoc_param.params[disassoc_param.num].sta_mac);
                    dm_easy_mesh_t::string_to_macbytes(cJSON_GetStringValue(bss_id_obj), 
                        disassoc_param.params[disassoc_param.num].bssid);

                    timer_obj = cJSON_GetObjectItem(disassoc_obj, "DisassociationTimer");
                    disassoc_param.params[disassoc_param.num].disassoc_time = static_cast<unsigned int> (cJSON_GetNumberValue(timer_obj));

                    reason_obj = cJSON_GetObjectItem(disassoc_obj, "ReasonCode");
                    disassoc_param.params[disassoc_param.num].reason = static_cast<unsigned int> (cJSON_GetNumberValue(reason_obj));

                    silent_obj = cJSON_GetObjectItem(disassoc_obj, "Silent");
                    disassoc_param.params[disassoc_param.num].silent = (cJSON_IsTrue(silent_obj) == true) ? true:false;

                    disassoc_param.num++;
                }
            }
        }
    }
    cJSON_free(obj);

    num = analyze_sta_disassoc(disassoc_param, cmd);
    return num;
}

int dm_easy_mesh_ctrl_t::analyze_command_btm(em_bus_event_t *evt, em_cmd_t *cmd[])
{
    cJSON *obj;
    unsigned int num = 0;
    em_subdoc_info_t *subdoc;

    printf("%s:%d: Enter\n", __func__, __LINE__);
    subdoc = &evt->u.subdoc;

    obj = cJSON_Parse(subdoc->buff);
    if (obj == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        return 0;
    }

    cJSON_free(obj);

    return static_cast<int> (num);
}

int dm_easy_mesh_ctrl_t::analyze_dpp_start(em_bus_event_t *evt, em_cmd_t *cmd[])
{
    cJSON *dpp_obj;
    int num = 0;
    em_subdoc_info_t *subdoc;
    dm_easy_mesh_t dm;
    em_tiny_string_t country_code = "US";
	em_cmd_params_t params = evt->params;

    subdoc = &evt->u.subdoc;

    dpp_obj = cJSON_Parse(subdoc->buff);
    if (dpp_obj == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        return 0;
    }

    dm_device_t *dev = get_first_device();
    if (dev != NULL && dev->m_device_info.country_code[0] != '\0') {
        strncpy(country_code, dev->m_device_info.country_code, sizeof(em_tiny_string_t));
    }
    

    num = dm.get_dpp()->analyze_config(dpp_obj, NULL, cmd, &params, static_cast<void*> (country_code));
    cJSON_free(dpp_obj);

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_set_policy(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    int ret;
    unsigned int num = 0, num_devices = 0;
    em_subdoc_info_t *subdoc;
    dm_easy_mesh_t dm, *dev_dm;
    unsigned int i = 0;
    dm_radio_t *radio;
    mac_addr_str_t mac_str;
    int policy_changed = 0;

    subdoc = &evt->u.subdoc;
    dm.init();

    em_printfout("[SetPolicy] Received event. payload_len=%zu", strlen(subdoc->buff));
#ifdef DEBUG_MODE
    em_printfout("[SetPolicy] Payload:\n%s", subdoc->buff);
#endif
    do {
        dm.reset();
        policy_changed = 0;

        em_printfout("[SetPolicy] -------- device_index=%u --------", i);

        if ((ret = dm.decode_config(subdoc, "SetPolicy", i, &num_devices)) < 0) {
            em_printfout("[SetPolicy] decode_config failed: ret=%d index=%u", ret, i);
            return ret;
        }

        dm_easy_mesh_t::macbytes_to_string(dm.m_device.m_device_info.intf.mac, mac_str);
        em_printfout("[SetPolicy] Decoded device. network=%s dev_mac=%s total_devices_in_payload=%u decoded_num_policy=%u",
            dm.m_network.m_net_info.id, mac_str, num_devices, dm.get_num_policy());

        dev_dm = get_data_model(GLOBAL_NET_ID, dm.m_device.m_device_info.intf.mac);
        if (dev_dm != NULL) {
            static const mac_address_t bcast_mac = {0xff,0xff,0xff,0xff,0xff,0xff};

            em_printfout("[SetPolicy] Existing DM found. existing_num_policy=%u existing_num_radios=%u",
                dev_dm->get_num_policy(), dev_dm->get_num_radios());

            // Collect broadcast per-radio policies, remove them, then re-add one copy per radio.
            std::vector<em_policy_t> bcast_templates;
            dm_policy_t *pol = static_cast<dm_policy_t *>(hash_map_get_first(dm.m_policy_map));
            while (pol != NULL) {
                dm_policy_t *next = static_cast<dm_policy_t *>(hash_map_get_next(dm.m_policy_map, pol));
                em_2xlong_string_t pkey;
                dm_easy_mesh_t::get_policy_key(pol->m_policy.id, pkey, sizeof(pkey));
                em_printfout("[SetPolicy] Incoming policy key=%s type=%u radio=%s",
                    pkey,
                    static_cast<unsigned int>(pol->m_policy.id.type),
                    util::mac_to_string(pol->m_policy.id.radio_mac).c_str());

                if ((pol->m_policy.id.type == em_policy_id_type_radio_metrics_rep ||
                     pol->m_policy.id.type == em_policy_id_type_steering_param) &&
                    memcmp(pol->m_policy.id.radio_mac, bcast_mac, sizeof(mac_address_t)) == 0) {
                    bcast_templates.push_back(pol->m_policy);
                    em_2xlong_string_t bkey;
                    dm_easy_mesh_t::get_policy_key(pol->m_policy.id, bkey, sizeof(bkey));
                    em_printfout("[SetPolicy] Broadcast policy template found. removing key=%s (from temporary decoded map only)", bkey);
                    delete static_cast<dm_policy_t *>(hash_map_remove(dm.m_policy_map, bkey));
                }
                pol = next;
            }

            em_printfout("[SetPolicy] Broadcast templates collected=%zu", bcast_templates.size());

            for (size_t t = 0; t < bcast_templates.size(); t++) {
                for (unsigned int r = 0; r < dev_dm->get_num_radios(); r++) {
                    dm_policy_t np(bcast_templates[t]);
                    memcpy(np.m_policy.id.radio_mac,
                           dev_dm->m_radio[r].m_radio_info.intf.mac, sizeof(mac_address_t));
                    em_printfout("[SetPolicy] Expanding template[%zu] type=%u -> radio[%u]=%s",
                        t,
                        static_cast<unsigned int>(np.m_policy.id.type),
                        r,
                        util::mac_to_string(dev_dm->m_radio[r].m_radio_info.intf.mac).c_str());
                    dm.set_policy(np);
                }
            }

            // Keep only changed policies in dm.m_policy_map
            pol = dm.m_policy_map ? static_cast<dm_policy_t *>(hash_map_get_first(dm.m_policy_map)) : NULL;
            while (pol != NULL) {
                dm_policy_t *next = static_cast<dm_policy_t *>(hash_map_get_next(dm.m_policy_map, pol));
                bool changed = true;
                dm_policy_t *dp = dev_dm->m_policy_map ? static_cast<dm_policy_t *>(hash_map_get_first(dev_dm->m_policy_map)) : NULL;
                while (dp != NULL) {
                    if (*dp == *pol) {
                        changed = false;
                        break;
                    }
                    dp = static_cast<dm_policy_t *>(hash_map_get_next(dev_dm->m_policy_map, dp));
                }

                em_2xlong_string_t ckey;
                dm_easy_mesh_t::get_policy_key(pol->m_policy.id, ckey, sizeof(ckey));

                if (changed) {
                    policy_changed++;
                    em_printfout("[SetPolicy] CHANGED policy retained key=%s policy_changed=%d", ckey, policy_changed);
                } else {
                    em_printfout("[SetPolicy] UNCHANGED policy removed key=%s", ckey);
                    delete static_cast<dm_policy_t *>(hash_map_remove(dm.m_policy_map, ckey));
                }
                pol = next;
            }

            unsigned int map_count = 0;
            for (dm_policy_t *cp = static_cast<dm_policy_t *>(hash_map_get_first(dm.m_policy_map));
                 cp != NULL; cp = static_cast<dm_policy_t *>(hash_map_get_next(dm.m_policy_map, cp))) {
                map_count++;
            }

            unsigned int write_idx = dm.get_num_policy();
            em_printfout("[SetPolicy] Post-delta summary: policy_changed=%d map_count=%u dm.get_num_policy()=%u",
                policy_changed, map_count, write_idx);

            if (map_count > 0) {
                static const char * const s_policy_type_names[] = {
                    "steering_local", "steering_btm", "steering_param",
                    "ap_metrics_rep", "radio_metrics_rep", "default_8021q_settings",
                    "traffic_separation", "channel_scan", "unsuccess_assoc",
                    "backhaul_bss_config", "qos_mgt", "alarm_threshold",
                    "client_filters", "unknown"
                };
                em_printfout("[SetPolicy] Changed policies for device %s (%u):", mac_str, map_count);
                unsigned int p = 0;
                for (dm_policy_t *cp = static_cast<dm_policy_t *>(hash_map_get_first(dm.m_policy_map));
                     cp != NULL; cp = static_cast<dm_policy_t *>(hash_map_get_next(dm.m_policy_map, cp))) {
                    em_policy_id_type_t t = cp->m_policy.id.type;
                    unsigned int ti = (static_cast<unsigned int>(t) < static_cast<unsigned int>(em_policy_id_type_unknown))
                                      ? static_cast<unsigned int>(t) : static_cast<unsigned int>(em_policy_id_type_unknown);
                    em_printfout("[SetPolicy]   [%u] %s key_type=%u radio=%s",
                        p, s_policy_type_names[ti], static_cast<unsigned int>(t),
                        util::mac_to_string(cp->m_policy.id.radio_mac).c_str());
                    p++;
                }
            }
        } else {
            em_printfout("[SetPolicy] Device not found in current DM. dev_mac=%s", mac_str);
            return 0;
        }

        if (dev_dm->is_controller() == true) {
            em_printfout("[SetPolicy] Device %s is controller; skipping command generation", mac_str);
            i++;
            continue;
        }

        if (policy_changed == 0) {
            em_printfout("[SetPolicy] No policy change detected for dev=%s", mac_str);
            i++;
            continue;
        } else {
            em_printfout("[SetPolicy] Policy change detected for dev=%s", mac_str);
        }

        radio = m_data_model_list.get_first_radio(dm.m_network.m_net_info.id, dm.m_device.m_device_info.intf.mac);
        while (radio != NULL) {
            if (dm.m_num_radios >= EM_MAX_BANDS) {
                em_printfout("[SetPolicy] Radio overflow guard. dev=%s num_radios=%u max=%u",
                    mac_str, dm.m_num_radios, EM_MAX_BANDS);
                break;
            }
            memcpy(dm.m_radio[dm.m_num_radios].m_radio_info.intf.mac,
                radio->m_radio_info.intf.mac, sizeof(mac_address_t));
            em_printfout("[SetPolicy] Attached radio[%u]=%s to command dm",
                dm.m_num_radios, util::mac_to_string(radio->m_radio_info.intf.mac).c_str());
            dm.set_num_radios(dm.m_num_radios + 1);
            radio = m_data_model_list.get_next_radio(dm.m_network.m_net_info.id,
                dm.m_device.m_device_info.intf.mac, radio);
        }

        if (dm.m_num_radios == 0) {
            em_printfout("[SetPolicy] No radios found for dev=%s", mac_str);
        } else {
            em_printfout("[SetPolicy] Total radios attached for dev=%s: %u", mac_str, dm.m_num_radios);
        }

        dm.set_db_cfg_param(db_cfg_type_policy_list_update, "");
        pcmd[num] = new em_cmd_set_policy_t(evt->params, dm);
        num++;

        em_printfout("[SetPolicy] Command queued for device_index=%u dev=%s current_cmd_count=%u",
            i, mac_str, num);

        i++;
    } while (i < num_devices);

    em_printfout("[SetPolicy] analyze_set_policy complete. total_cmds=%u", num);
    return static_cast<int>(num);
}

int dm_easy_mesh_ctrl_t::analyze_scan_channel(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    int ret;
    em_subdoc_info_t *subdoc;
    dm_easy_mesh_t dm, *pdm;
    em_cmd_t *tmp;
    unsigned int num = 0, num_devices = 0, i = 0;

    subdoc = &evt->u.subdoc;

    if ((ret = dm.decode_config(subdoc, "ChannelScanRequest", i, &num_devices)) < 0) {
        em_printfout("Decode config for channel scan failed");
        return ret;
    }

    //methods don't have multiple op_classes (yet)
    //assert(dm.get_num_op_class() == EM_MAX_BANDS);

    pdm = m_data_model_list.get_first_dm();
    while (pdm != NULL) {
        pdm->set_channels_list(dm.m_op_class, dm.get_num_op_class());
        pdm->set_db_cfg_param(db_cfg_type_op_class_list_update, "");

        pdm = m_data_model_list.get_next_dm(pdm);
    }

    pcmd[num] = new em_cmd_scan_channel_t(evt->params, dm);
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return static_cast<int> (num);
}

int dm_easy_mesh_ctrl_t::analyze_channel_select(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    int ret;
    em_subdoc_info_t *subdoc;
    dm_easy_mesh_t dm, *pdm;
    em_cmd_t *tmp;
    unsigned int num = 0, num_devices = 0, i = 0, j = 0;
    dm_op_class_t *updated_oclass, *current_oclass;
    mac_addr_str_t mac_str;
    std::vector<std::string> delete_invalid_opclass_ids;

    subdoc = &evt->u.subdoc;
    em_printfout("Received tr181 Channel Selection event");

    if ((ret = dm.decode_config(subdoc, "ChannelSelectionRequest", i, &num_devices)) < 0) {
        em_printfout("Decode config for set channel select failed");
        return ret;
    }

    // Lets process radio channel preference report and schedule channel selection request
    // print all opclasses and channels received in the event for debugging purpose
    em_printfout("Number of opclasses received in the event: %d", dm.get_num_op_class());
    for (i = 0; i < dm.get_num_op_class(); i++) {
        updated_oclass = &dm.m_op_class[i];
        dm_easy_mesh_t::macbytes_to_string(updated_oclass->m_op_class_info.id.ruid, mac_str);
        em_printfout("Radio: %s, OpClass: %d, Type: %d, NumChannels: %d", mac_str,
                     updated_oclass->m_op_class_info.id.op_class, updated_oclass->m_op_class_info.id.type, updated_oclass->m_op_class_info.num_channels);
        for (j = 0; j < updated_oclass->m_op_class_info.num_channels; j++)
        {
            // Update preference values to Easymesh Standard
            updated_oclass->m_op_class_info.channel_pref[j] = static_cast<unsigned char>(updated_oclass->m_op_class_info.channel_pref[j] << EM_CH_PREF_SHIFT);
            em_printfout("Channel: %d, Preference: %d", updated_oclass->m_op_class_info.channels[j], updated_oclass->m_op_class_info.channel_pref[j]);

        }
    }

    pdm = m_data_model_list.get_first_dm();
    while (pdm != NULL) {
        if (memcmp(dm.m_device.m_device_info.intf.mac, pdm->get_device_info()->intf.mac, sizeof(mac_address_t)) != 0) {
            pdm = m_data_model_list.get_next_dm(pdm);
            continue;
        }
        break;
    }

    if (pdm == NULL) {
        em_printfout("No matching DM found for device MAC in ChannelSelectionRequest event");
        return 0;
    }

    // Assuming that the opclass list received in the event is only for one radio,
    // invalidating the opclasses for that radio based on RUID match
    // Create list of invalid opclasses id's to delete it from DB
    {
        updated_oclass = &dm.m_op_class[0];
        for (j = 0; j < pdm->get_num_op_class(); j++)
        {
            current_oclass = &pdm->m_op_class[j];
            if (current_oclass->m_op_class_info.id.type == em_op_class_type_anticipated &&
                memcmp(current_oclass->m_op_class_info.id.ruid, updated_oclass->m_op_class_info.id.ruid, sizeof(mac_address_t)) == 0)
            {
                current_oclass->m_op_class_info.pref_valid = EM_CH_PREF_ENTRY_INVALID;
                std::string opclass_id = util::mac_to_string(current_oclass->m_op_class_info.id.ruid) + "@" +
                                         std::to_string(static_cast<unsigned int>(current_oclass->m_op_class_info.id.type)) + "@" +
                                         std::to_string(static_cast<unsigned int>(current_oclass->m_op_class_info.id.op_class));
                em_printfout("Marking opclass with id: %s for deletion from DB", opclass_id.c_str());
                delete_invalid_opclass_ids.push_back(opclass_id);
            }
        }
    }
    // Invalidated all the OPCLASSES belonging to the particular radio
    // Update data model and db with new opclass info received in the event
    pdm->set_channels_list(dm.m_op_class, dm.get_num_op_class());

    // Delete invalid row of anticipated type from db
    for (const auto &del_id : delete_invalid_opclass_ids) {
        dm_op_class_list_t::delete_row(*m_db_client, del_id.c_str());
    }

    // Update db with new opclasses received in the event
    pdm->set_db_cfg_param(db_cfg_type_op_class_list_update, "");

    // Queue the channel selection command to trigger the channel selection
    // Explicitly set num_args to 0 to make sure command is handled properly in build_candidates()
    evt->params.u.args.num_args = 0;
    pcmd[num] = new em_cmd_set_channel_t(evt->params, dm);
    tmp = pcmd[num];
    num++;
    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return static_cast<int> (num);
}

int dm_easy_mesh_ctrl_t::analyze_set_channel(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    int ret;
    em_subdoc_info_t *subdoc;
	dm_easy_mesh_t dm, *pdm;
    em_cmd_t *tmp;
	unsigned int num = 0, num_devices = 0, i = 0, j = 0, k = 0;
	dm_op_class_t *updated_oclass, *current_oclass;
	unsigned int band, already_added;
	bool channel_or_pref_modified = false;
	bool opclass_modified, opclass_found;
	em_long_string_t id;
	mac_addr_str_t mac_str;
    
	std::vector<std::string> delete_invalid_opclass_ids;

	subdoc = &evt->u.subdoc;

   	if ((ret = dm.decode_config(subdoc, "SetAnticipatedChannelPreference", i, &num_devices)) < 0) {
       	return ret;
   	}

	// Fewer bands than EM_MAX_BANDS is valid; empty/invalid input is handled by decode_config above.
	evt->params.u.args.num_args = 0;

	// Reset pref_valid for all anticipated operating classes before update
	pdm = m_data_model_list.get_first_dm();
	while (pdm != NULL) {
        for (j = 0; j < pdm->get_num_op_class(); j++) {
           current_oclass = &pdm->m_op_class[j];
            if(current_oclass->m_op_class_info.id.type == em_op_class_type_anticipated) {
                current_oclass->m_op_class_info.pref_valid = EM_CH_PREF_ENTRY_INVALID;
            }
        }
        pdm = m_data_model_list.get_next_dm(pdm);
	}

	// Reset the data model list pointer to the first device
	pdm = m_data_model_list.get_first_dm();

	while (pdm != NULL) {
        for (i = 0; i < dm.get_num_op_class(); i++) {
			updated_oclass = &dm.m_op_class[i];
			memcpy(updated_oclass->m_op_class_info.id.ruid, pdm->get_device_info()->intf.mac, sizeof(mac_addr_t));

			opclass_found = false;
			opclass_modified = false;
			for (j = 0; j < pdm->get_num_op_class(); j++) {
				current_oclass = &pdm->m_op_class[j];
				channel_or_pref_modified = false;

				if ((memcmp(updated_oclass->m_op_class_info.id.ruid, current_oclass->m_op_class_info.id.ruid, sizeof(mac_address_t)) == 0) &&
					(updated_oclass->m_op_class_info.id.type == current_oclass->m_op_class_info.id.type) &&
					(updated_oclass->m_op_class_info.id.op_class == current_oclass->m_op_class_info.id.op_class)) {

					// set pref_valid to valid if match found.
					current_oclass->m_op_class_info.pref_valid = EM_CH_PREF_ENTRY_VALID;
					opclass_found = true;

					// clamp channel counts to prevent out-of-bounds access
					const unsigned int updated_channel_count = std::min(updated_oclass->m_op_class_info.num_channels,
                                                            static_cast<unsigned int>(EM_MAX_CHANNELS_IN_LIST));
					const unsigned int current_channel_count = std::min(current_oclass->m_op_class_info.num_channels,
                                                            static_cast<unsigned int>(EM_MAX_CHANNELS_IN_LIST));

					// Check if the channel or pref has changed or not
					if (updated_channel_count != current_channel_count){
						channel_or_pref_modified = true;
					} else {
						for (unsigned int index = 0; index < updated_channel_count; ++index) {
							if ((updated_oclass->m_op_class_info.channels[index] != current_oclass->m_op_class_info.channels[index]) || 
								updated_oclass->m_op_class_info.channel_pref[index] != current_oclass->m_op_class_info.channel_pref[index]) {
								channel_or_pref_modified = true;
								break;
							}
						}
					}
					break;
				}
			}

			if (!opclass_found) {
				opclass_modified = true;
			}

			if (channel_or_pref_modified || opclass_modified) {
				already_added = 0;
				band = dm_easy_mesh_t::get_freq_band_by_op_class(static_cast<int>(updated_oclass->m_op_class_info.id.op_class));

				// Check if the band is already added to event parameters
				for (k = 0; k < evt->params.u.args.num_args; k++) {
					if (static_cast<unsigned int>(atoi(evt->params.u.args.args[k])) == band) {
						already_added = 1;
						break;
					}
				}

				// If the band is not already added, add it to the event parameters
				if (!already_added) {
					snprintf(evt->params.u.args.args[evt->params.u.args.num_args], sizeof(em_long_string_t), "%u", band);
					evt->params.u.args.num_args++;
				}
			}
		}

		// Collect all the invalid rows for tye anticipated
		delete_invalid_opclass_ids.clear();
		for (j = 0; j < pdm->get_num_op_class(); j++) {
			current_oclass = &pdm->m_op_class[j];

			if (current_oclass->m_op_class_info.id.type == em_op_class_type_anticipated &&
				current_oclass->m_op_class_info.pref_valid == EM_CH_PREF_ENTRY_INVALID) {
				dm_easy_mesh_t::macbytes_to_string(current_oclass->m_op_class_info.id.ruid, mac_str);

				snprintf(id, sizeof(id), "%s@%d@%d",mac_str,
								current_oclass->m_op_class_info.id.type,
								current_oclass->m_op_class_info.id.op_class);
				delete_invalid_opclass_ids.emplace_back(id);
			}
		}

		pdm->set_channels_list(dm.m_op_class, dm.get_num_op_class());

		// Delete invalid row of anticipated type from db
		for (const auto &del_id : delete_invalid_opclass_ids) {
			em_printfout("Deleting obsolete op-class from DB: %s\n", del_id.c_str());
			dm_op_class_list_t::delete_row(*m_db_client, del_id.c_str());
		}

		pdm->set_db_cfg_param(db_cfg_type_op_class_list_update, "");
		pdm = m_data_model_list.get_next_dm(pdm);
	}

	if (evt->params.u.args.num_args == 0) {
        em_printfout("No change detected in channel or preference, skipping command generation");
        return 0;
    }
   	pcmd[num] = new em_cmd_set_channel_t(evt->params, dm);
   	tmp = pcmd[num];
   	num++;

   	while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
       	tmp = pcmd[num];
       	num++;
   	}

	return static_cast<int> (num);
}

int dm_easy_mesh_ctrl_t::analyze_set_radio(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    int ret;
    unsigned int num = 0, num_devices = 0;
    em_subdoc_info_t *subdoc;
    dm_easy_mesh_t dm, tgt, *pdm;
    unsigned int i = 0, j, k;
    em_cmd_t *tmp;
    dm_radio_t *radio, *pradio;
    mac_addr_str_t mac_str;
   
    subdoc = &evt->u.subdoc;

    do {
        dm.reset();

        if ((ret = dm.decode_config(subdoc, "RadioEnable", i, &num_devices)) < 0) {
            return ret;
        }

		dm_easy_mesh_t::macbytes_to_string(dm.m_device.m_device_info.intf.mac, mac_str);

		// Now check the difference with existing
		if ((pdm = get_data_model(dm.m_network.m_net_info.id, dm.m_device.m_device_info.intf.mac)) == NULL) {
			printf("%s:%d: Getting data model for Network:%s and Device:%s failed\n", __func__, __LINE__, 
				dm.m_network.m_net_info.id, mac_str);
			return 0;
		}

		tgt.set_num_radios(0);

		//Copy the networlk information to target
		tgt.m_network = dm.m_network;
		tgt.m_device = dm.m_device;

		dm_easy_mesh_t::macbytes_to_string(dm.m_device.m_device_info.intf.mac, mac_str);
		//printf("%s:%d: Decoded device: %s, Radios: %d\n", __func__, __LINE__, mac_str, dm.get_num_radios());
		dm_easy_mesh_t::macbytes_to_string(pdm->m_device.m_device_info.intf.mac, mac_str);
		//printf("%s:%d: Datamodel device: %s, Radios: %d\n", __func__, __LINE__, mac_str, pdm->get_num_radios());
		
		assert(memcmp(dm.m_device.m_device_info.intf.mac, pdm->m_device.m_device_info.intf.mac, sizeof(mac_address_t)) == 0);

		for (j = 0; j < dm.get_num_radios(); j++) {
			radio = &dm.m_radio[j];	
			for (k = 0; k < pdm->get_num_radios(); k++) {
				pradio = &pdm->m_radio[k];
				if (memcmp(radio->m_radio_info.intf.mac, pradio->m_radio_info.intf.mac, sizeof(mac_address_t)) == 0) {
					if (radio->m_radio_info.enabled != pradio->m_radio_info.enabled) {
						em_printfout("Radio: %s changed, adding to target", mac_str);
						if (tgt.m_num_radios >= EM_MAX_BANDS) {
							em_printfout("Radio target overflow guard. num_radios=%u max=%u", tgt.m_num_radios, EM_MAX_BANDS);
							break;
						}
						tgt.m_radio[tgt.m_num_radios] = dm.m_radio[j];
						tgt.set_num_radios(tgt.m_num_radios + 1);
					} else {
						dm_easy_mesh_t::macbytes_to_string(radio->m_radio_info.intf.mac, mac_str);
						em_printfout("Radio: %s hasn't changed, not adding", mac_str);
					}
				}
			}
		}

        pcmd[num] = new em_cmd_set_radio_t(evt->params, tgt);
        tmp = pcmd[num];
        num++;

        while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
            tmp = pcmd[num];
            num++;
        }

        i++;
    } while (i < num_devices);

    return static_cast<int> (num);

}

int dm_easy_mesh_ctrl_t::analyze_set_ssid(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    int ret;
    em_subdoc_info_t *subdoc;
	dm_easy_mesh_t dm, *pdm;;
	dm_network_ssid_t *tgt, *src;
    em_cmd_t *tmp;
	int i, j, num = 0;
	int bit_mask = 0;

    subdoc = &evt->u.subdoc;
	if ((ret = dm.decode_config(subdoc, "SetSSID")) < 0) {
		return ret;
	}

	pdm = m_data_model_list.get_first_dm();
	if (pdm == NULL) {
		assert(pdm != NULL);
		return EM_PARSE_ERR_CONFIG;
	}

	for (i = 0; i < EM_MAX_NET_SSIDS; i++) {	
		tgt = &dm.m_network_ssid[i];
		for (j = 0; j < EM_MAX_NET_SSIDS; j++) {	
			src = &pdm->m_network_ssid[j];
			if (*tgt == *src) {
				em_printfout("Target[%d] matched with Source[%d]", i, j);
				bit_mask |= (1 << i);
				break;
			}
		}
	}

	if (bit_mask == (pow(2, EM_MAX_NET_SSIDS) - 1)) {
		em_printfout("No change detected");
		return EM_PARSE_ERR_NO_CHANGE;
	}

	em_printfout("Start taking action on SetSSID");
	dm.set_db_cfg_param(db_cfg_type_network_ssid_list_update, "");
    pcmd[num] = new em_cmd_set_ssid_t(evt->params, dm);
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }
    em_printfout("Number of commands:%d", num);


    return num;
}

int dm_easy_mesh_ctrl_t::analyze_remove_device(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    cJSON *obj, *wfa_obj, *net_obj, *dev_list_obj, *id_obj;
    int i, num = 0;
    em_subdoc_info_t *subdoc;
	mac_address_t dev_mac_to_keep[32];
	int num_devs_to_keep = 0;
	dm_device_t *devices_to_delete[32];
	int num_devs_to_delete = 0;
	char *tmp;
	bool keep = false;
	dm_device_t *device;
	mac_addr_str_t	mac_str;
	dm_easy_mesh_t *dm = NULL;
	em_cmd_t *tmp_cmd;
	em_cmd_t *next_cmd;
	em_long_string_t wfa;	

    subdoc = &evt->u.subdoc;
	obj = cJSON_Parse(subdoc->buff);
    if (obj == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        return 0;
    }

	snprintf(wfa, sizeof(wfa), "wfa-dataelements:RemoveDevice");

	if ((wfa_obj = cJSON_GetObjectItem(obj, wfa)) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
    	cJSON_free(obj);
        return 0;
	}

	if ((net_obj = cJSON_GetObjectItem(wfa_obj, "Network")) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
    	cJSON_free(obj);
        return 0;
	}

	if ((dev_list_obj = cJSON_GetObjectItem(net_obj, "DeviceList")) == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
    	cJSON_free(obj);
        return 0;
	}

	if (cJSON_GetArraySize(dev_list_obj) > 32) {
        printf("%s:%d: DeviceList has more than 32 devices\n", __func__, __LINE__);
        cJSON_Delete(obj);
        return EM_PARSE_ERR_CONFIG;
        }

	for (i = 0; i < cJSON_GetArraySize(dev_list_obj); i++) {
		id_obj = cJSON_GetObjectItem(cJSON_GetArrayItem(dev_list_obj, i), "ID");
		tmp = cJSON_GetStringValue(id_obj);
		if (tmp == NULL) {
                printf("%s:%d: DeviceList entry %d has no ID string\n", __func__, __LINE__, i);
                cJSON_Delete(obj);
                return EM_PARSE_ERR_CONFIG;
                }

		dm_easy_mesh_t::string_to_macbytes(tmp, dev_mac_to_keep[i]);
	}

	num_devs_to_keep = i;

    cJSON_free(obj);

	device = m_data_model_list.get_first_device();
	while (device != NULL) {
		for (i = 0; i < num_devs_to_keep; i++) {
			if (memcmp(device->m_device_info.intf.mac, dev_mac_to_keep[i], sizeof(mac_address_t)) == 0) {
				keep = true;
				break;
			}
		}

		if (keep == true) {
			keep = false;
		} else {
			if (num_devs_to_delete >= 32) {
                        printf("%s:%d: more than 32 devices to delete\n", __func__, __LINE__);
                        return EM_PARSE_ERR_CONFIG;
                        }

			devices_to_delete[num_devs_to_delete] = device;
			num_devs_to_delete++;
		}
		device = m_data_model_list.get_next_device(device);
	}

	for (i = 0; i < num_devs_to_delete; i++) {
		device = devices_to_delete[i];
		dm_easy_mesh_t::macbytes_to_string(device->m_device_info.intf.mac, mac_str);
		printf("%s:%d: Device: %s should be deleted\n", __func__, __LINE__, mac_str);	
		dm = m_data_model_list.get_data_model(device->m_device_info.id.net_id, device->m_device_info.intf.mac);
		if (dm != NULL) {
			if (num >= EM_MAX_CMD) {
                            goto over_capacity;
                        }
    		pcmd[num] = new em_cmd_remove_device_t(evt->params, *dm);
    		tmp_cmd = pcmd[num];
    		num++;

		while ((next_cmd = tmp_cmd->clone_for_next()) != NULL) {
                        if (num >= EM_MAX_CMD) {
                        delete next_cmd;
                        goto over_capacity;
                        }
                        pcmd[num] = next_cmd;
                        tmp_cmd = pcmd[num];
        		num++;
    		}
		}	
	}

    return num;

over_capacity:
    printf("%s:%d: removal needs more than %d commands\n", __func__, __LINE__, EM_MAX_CMD);
    for (i = 0; i < num; i++) {
        delete pcmd[i];
        pcmd[i] = NULL;
    }
    return EM_PARSE_ERR_CONFIG;

}

int dm_easy_mesh_ctrl_t::analyze_mld_reconfig(em_cmd_t *pcmd[])
{
    int num = 0;
    em_cmd_t *tmp;

    pcmd[num] = new em_cmd_mld_reconfig_t();
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return num;
}

/*int dm_easy_mesh_ctrl_t::analyze_network_ssid_list(em_bus_event_t *evt, em_cmd_t *cmd[])
{
    cJSON *obj, *netssid_list_obj;
    unsigned int num = 0;
    em_subdoc_info_t *subdoc;

    subdoc = &evt->u.subdoc;

    obj = cJSON_Parse(subdoc->buff);
    if (obj == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        return 0;
    }

    netssid_list_obj = cJSON_GetObjectItem(obj, "NetworkSSIDList");
    if (netssid_list_obj == NULL) {
        printf("%s:%d: Failed to parse: %s\n", __func__, __LINE__, subdoc->buff);
        return 0;
    }

    num = dm_network_ssid_list_t::analyze_config(netssid_list_obj, (void *)GLOBAL_NET_ID, cmd, &evt->params);
    cJSON_free(obj);

    return num;
}*/

int dm_easy_mesh_ctrl_t::analyze_bsta_cap_req(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    int num = 0;
    // dm_easy_mesh_ctrl_t is not a dm_easy_mesh_t; this constructs one via
    // the dm_network_t converting constructor, not the (deleted) copy ctor
    dm_easy_mesh_t dm = *this;

    em_printfout("analyze radio mac '%s' for bsta cap request", evt->u.raw_buff);

    evt->params.u.args.num_args = 1;
    strncpy(evt->params.u.args.args[0], reinterpret_cast<const char*>(evt->u.raw_buff), sizeof(mac_addr_str_t));

    pcmd[num] = new em_cmd_bsta_cap_t(evt->params, dm);
    num++;

    return num;
}

int dm_easy_mesh_ctrl_t::analyze_beacon_metrics_query(em_bus_event_t *evt, em_cmd_t *pcmd[])
{
    dm_easy_mesh_t dm = *this;
    em_subdoc_info_t *subdoc;
    cJSON *root, *wfa_obj, *net_obj;
    cJSON *dev_arr, *dev_obj;
    cJSON *radio_arr, *radio_obj;
    cJSON *bss_arr, *bss_obj;
    cJSON *sta_arr, *sta_obj;
    cJSON *bmquery_obj, *mac_obj, *op_class_obj, *channel_obj, *bssid_obj, *rprt_obj, *ssid_obj;
    cJSON *chrep_arr, *chrep_obj, *chlist_arr, *chlist_obj, *elemlist_arr, *elemlist_obj;
    int num = 0;
    em_cmd_t *tmp;

    subdoc = &evt->u.subdoc;
    root = cJSON_Parse(subdoc->buff);
    if (root == NULL) {
        return 0;
    }

    if ((wfa_obj = cJSON_GetObjectItem(root, "wfa-dataelements:BeaconMetricsQuery")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    if ((net_obj = cJSON_GetObjectItem(wfa_obj, "Network")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }

    if ((dev_arr = cJSON_GetObjectItem(net_obj, "DeviceList")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    if (cJSON_GetArraySize(dev_arr) == 0 || (dev_obj = cJSON_GetArrayItem(dev_arr, 0)) == NULL) {
        cJSON_Delete(root);
        return 0;
    }

    if ((radio_arr = cJSON_GetObjectItem(dev_obj, "RadioList")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    if (cJSON_GetArraySize(radio_arr) == 0 || (radio_obj = cJSON_GetArrayItem(radio_arr, 0)) == NULL) {
        cJSON_Delete(root);
        return 0;
    }

    if ((bss_arr = cJSON_GetObjectItem(radio_obj, "BSSList")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    if (cJSON_GetArraySize(bss_arr) == 0 || (bss_obj = cJSON_GetArrayItem(bss_arr, 0)) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    if ((sta_arr = cJSON_GetObjectItem(bss_obj, "STAList")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    if (cJSON_GetArraySize(sta_arr) == 0 || (sta_obj = cJSON_GetArrayItem(sta_arr, 0)) == NULL) {
        cJSON_Delete(root);
        return 0;
    }

    em_cmd_beacon_metrics_param_t *beacon_params = &evt->params.u.beacon_metrics_params;

    if ((mac_obj = cJSON_GetObjectItem(sta_obj, "MACAddress")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    char *sta_mac_str = cJSON_GetStringValue(mac_obj);
    if (!sta_mac_str) {
        cJSON_Delete(root);
        return 0;
    }
    dm_easy_mesh_t::string_to_macbytes(sta_mac_str, beacon_params->sta_mac_addr);

    if ((bmquery_obj = cJSON_GetObjectItem(sta_obj, "BeaconMetricsQuery")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    if ((op_class_obj = cJSON_GetObjectItem(bmquery_obj, "OperatingClass")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    beacon_params->op_class = static_cast<unsigned char> (cJSON_GetNumberValue(op_class_obj));

    if ((channel_obj = cJSON_GetObjectItem(bmquery_obj, "Channel")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    beacon_params->channel_num = static_cast<unsigned char> (cJSON_GetNumberValue(channel_obj));

    if ((bssid_obj = cJSON_GetObjectItem(bmquery_obj, "BSSID")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    char *bssid_str = cJSON_GetStringValue(bssid_obj);
    if (!bssid_str) {
        cJSON_Delete(root);
        return 0;
    }
    unsigned int bssid_mac[6] = {0};
    int bssid_parsed = (strchr(bssid_str, ':') != NULL) ?
        sscanf(bssid_str, "%02x:%02x:%02x:%02x:%02x:%02x", &bssid_mac[0], &bssid_mac[1], &bssid_mac[2], &bssid_mac[3], &bssid_mac[4], &bssid_mac[5]) :
        sscanf(bssid_str, "%02x%02x%02x%02x%02x%02x", &bssid_mac[0], &bssid_mac[1], &bssid_mac[2], &bssid_mac[3], &bssid_mac[4], &bssid_mac[5]);
    if (bssid_parsed != 6) {
        em_printfout("Invalid BSSID MAC string: %s", bssid_str);
        cJSON_Delete(root);
        return 0;
    }
    for (int b = 0; b < 6; b++) {
        beacon_params->bssid[b] = static_cast<unsigned char>(bssid_mac[b]);
    }

    if ((rprt_obj = cJSON_GetObjectItem(bmquery_obj, "ReportingDetail")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    beacon_params->rprt_detail = static_cast<unsigned char> (cJSON_GetNumberValue(rprt_obj));
    if (beacon_params->rprt_detail > 2) {
        cJSON_Delete(root);
        return 0;
    }

    if ((ssid_obj = cJSON_GetObjectItem(bmquery_obj, "SSID")) == NULL) {
        cJSON_Delete(root);
        return 0;
    }
    const char *ssid_str = cJSON_GetStringValue(ssid_obj);
    if (!ssid_str) {
        cJSON_Delete(root);
        return 0;
    }
    size_t ssid_len = strnlen(ssid_str, sizeof(beacon_params->ssid) - 1U);
    beacon_params->ssid_len = static_cast<unsigned char> (ssid_len);
    memcpy(beacon_params->ssid, ssid_str, ssid_len);
    beacon_params->ssid[ssid_len] = '\0';


    if (beacon_params->channel_num == 255) {
        if ((chrep_arr = cJSON_GetObjectItem(bmquery_obj, "APChReportList")) == NULL) {
            cJSON_Delete(root);
            return 0;
        }
        beacon_params->num_ap_channel_rprt = static_cast<unsigned char> (cJSON_GetArraySize(chrep_arr));
        if (!beacon_params->num_ap_channel_rprt ||
            (beacon_params->num_ap_channel_rprt > ARRAY_SIZE(beacon_params->ap_channel_rprt))) {
            cJSON_Delete(root);
            return 0;
        }

        for (int i = 0; i < beacon_params->num_ap_channel_rprt; i++) {
            if ((chrep_obj = cJSON_GetArrayItem(chrep_arr, i)) == NULL) {
                cJSON_Delete(root);
                return 0;
            }
            if ((op_class_obj = cJSON_GetObjectItem(chrep_obj, "OpClass")) == NULL) {
                cJSON_Delete(root);
                return 0;
            }
            beacon_params->ap_channel_rprt[i].ap_channel_op_class =
                static_cast<unsigned char> (cJSON_GetNumberValue(op_class_obj));

            if ((chlist_arr = cJSON_GetObjectItem(chrep_obj, "ChannelList")) == NULL) {
                cJSON_Delete(root);
                return 0;
            }
            unsigned int chlist_count = static_cast<unsigned int> (cJSON_GetArraySize(chlist_arr));
            if (!chlist_count ||
                (chlist_count > ARRAY_SIZE(beacon_params->ap_channel_rprt[i].ap_channel_list))) {
                cJSON_Delete(root);
                return 0;
            }
            // Wire format includes the 1-byte operating class in this length
            // (see em_agent.cpp:1205's "- 1" when consuming this same field).
            beacon_params->ap_channel_rprt[i].ap_channel_rprt_len =
                static_cast<unsigned char> (chlist_count + 1);

            for (unsigned int j = 0; j < chlist_count; j++) {
                if ((chlist_obj = cJSON_GetArrayItem(chlist_arr, static_cast<int>(j))) == NULL) {
                    cJSON_Delete(root);
                    return 0;
                }
                beacon_params->ap_channel_rprt[i].ap_channel_list[j] =
                    static_cast<unsigned char> (cJSON_GetNumberValue(chlist_obj));
            }
        }
    } else {
        beacon_params->num_ap_channel_rprt = 0;
        memset(beacon_params->ap_channel_rprt, 0, sizeof(beacon_params->ap_channel_rprt));
    }

    if (beacon_params->rprt_detail == 1) {
        if ((elemlist_arr = cJSON_GetObjectItem(bmquery_obj, "ElementList")) == NULL) {
            cJSON_Delete(root);
            return 0;
        }
        beacon_params->element_list.num_element_id = static_cast<unsigned char> (cJSON_GetArraySize(elemlist_arr));
        if (!beacon_params->element_list.num_element_id ||
            (beacon_params->element_list.num_element_id > ARRAY_SIZE(beacon_params->element_list.element_list))) {
            cJSON_Delete(root);
            return 0;
        }

        for (int i = 0; i < beacon_params->element_list.num_element_id; i++) {
            if ((elemlist_obj = cJSON_GetArrayItem(elemlist_arr, i)) == NULL) {
                cJSON_Delete(root);
                return 0;
            }
            beacon_params->element_list.element_list[i] = static_cast<unsigned char> (cJSON_GetNumberValue(elemlist_obj));
        }
    } else {
        beacon_params->element_list.num_element_id = 0;
        memset(&beacon_params->element_list, 0, sizeof(beacon_params->element_list));
    }

    cJSON_Delete(root);

    pcmd[num] = new em_cmd_beacon_query_t(evt->params, dm);
    tmp = pcmd[num];
    num++;

    while ((pcmd[num] = tmp->clone_for_next()) != NULL) {
        tmp = pcmd[num];
        num++;
    }

    return num;
}

int dm_easy_mesh_ctrl_t::set_op_class_list(cJSON *op_class_list_obj, mac_address_t *radio_mac)
{
    return dm_op_class_list_t::set_config(*m_db_client, op_class_list_obj, radio_mac);
}

int dm_easy_mesh_ctrl_t::set_radio_cap_list(cJSON *radio_cap_list_obj, mac_address_t *radio_mac)
{
    dm_radio_cap_list_t::set_config(*m_db_client, radio_cap_list_obj, radio_mac);
    return 0;
}

int dm_easy_mesh_ctrl_t::set_bss_list(cJSON *bss_list_obj, mac_address_t *radio_mac)
{
    dm_bss_list_t::set_config(*m_db_client, bss_list_obj, radio_mac);
    return 0;
}

int dm_easy_mesh_ctrl_t::set_radio_list(cJSON *radio_list_obj, mac_address_t *dev_mac)
{
    int i, num;
    cJSON *obj, *radio_obj, *bss_list_obj, *op_class_list_obj, *radio_cap_list_obj;
    mac_address_t radio_mac;

    dm_radio_list_t::set_config(*m_db_client, radio_list_obj, dev_mac);

    num = cJSON_GetArraySize(radio_list_obj);
    //printf("%s:%d: Number of devices: %d\n", __func__, __LINE__, num);
    for (i = 0; i < num; i++) {
        if ((radio_obj = cJSON_GetArrayItem(radio_list_obj, i)) != NULL) {

            obj = cJSON_GetObjectItem(radio_obj, "ID");
            dm_easy_mesh_t::string_to_macbytes(cJSON_GetStringValue(obj), radio_mac);
            //printf("%s:%d: BSSList for radio[%d]: %s\n", __func__, __LINE__, i, cJSON_GetStringValue(obj));

            if ((bss_list_obj = cJSON_GetObjectItem(radio_obj, "BSSList")) != NULL) {
                set_bss_list(bss_list_obj, &radio_mac);
            }

            if ((op_class_list_obj = cJSON_GetObjectItem(radio_obj, "CurrentOperatingClasses")) != NULL) {
                set_op_class_list(op_class_list_obj, &radio_mac);
            }

            if ((radio_cap_list_obj = cJSON_GetObjectItem(radio_obj, "Capabilities")) != NULL) {
                set_radio_cap_list(radio_cap_list_obj, &radio_mac);
            }

        }
    }

    return 0;
}

int dm_easy_mesh_ctrl_t::set_device_list(cJSON *dev_list_obj)
{
    int i, num;
    cJSON *obj, *dev_obj, *radio_list_obj;
    mac_address_t dev_mac;

    dm_device_list_t::set_config(*m_db_client, dev_list_obj, static_cast<void*>(const_cast<char*>(GLOBAL_NET_ID)));

    num = cJSON_GetArraySize(dev_list_obj);
    //printf("%s:%d: Number of devices: %d\n", __func__, __LINE__, num);
    for (i = 0; i < num; i++) {
        if (((dev_obj = cJSON_GetArrayItem(dev_list_obj, i)) != NULL) &&
           ((radio_list_obj = cJSON_GetObjectItem(dev_obj, "RadioList")) != NULL)) {
            obj = cJSON_GetObjectItem(dev_obj, "ID");
            dm_easy_mesh_t::string_to_macbytes(cJSON_GetStringValue(obj), dev_mac);
            //printf("%s:%d: RadioList for device[%d]: %s\n", __func__, __LINE__, i, cJSON_GetStringValue(obj));
            set_radio_list(radio_list_obj, &dev_mac);
        }
    }

    return 0;
}

int dm_easy_mesh_ctrl_t::reset_config()
{
    
    dm_network_list_t::delete_list();
    dm_device_list_t::delete_list();
    dm_radio_list_t::delete_list();
    dm_network_ssid_list_t::delete_list();
    //dm_ieee_1905_security_list_t::delete_list();
    //dm_radio_cap_list_t::delete_list();
    dm_op_class_list_t::delete_list();
    dm_bss_list_t::delete_list();
    dm_sta_list_t::delete_list();
    dm_policy_list_t::delete_list();
    
    dm_network_list_t::delete_table(*m_db_client);
    dm_device_list_t::delete_table(*m_db_client);
    dm_radio_list_t::delete_table(*m_db_client);    
    dm_network_ssid_list_t::delete_table(*m_db_client);   
    //dm_ieee_1905_security_list_t::delete_table(*m_db_client);
    //dm_radio_cap_list_t::delete_table(*m_db_client);
    dm_op_class_list_t::delete_table(*m_db_client);
    dm_bss_list_t::delete_table(*m_db_client);
    dm_sta_list_t::delete_table(*m_db_client);
    dm_policy_list_t::delete_table(*m_db_client);

    dm_network_list_t::load_table(*m_db_client);
    dm_device_list_t::load_table(*m_db_client);
    dm_radio_list_t::load_table(*m_db_client);    
    dm_network_ssid_list_t::load_table(*m_db_client);    
    //dm_ieee_1905_security_list_t::load_table(*m_db_client);
    //dm_radio_cap_list_t::load_table(*m_db_client);
    dm_op_class_list_t::load_table(*m_db_client);
    dm_bss_list_t::load_table(*m_db_client);
    dm_sta_list_t::load_table(*m_db_client);
    dm_policy_list_t::load_table(*m_db_client);
    dm_scan_result_list_t::load_table(*m_db_client);

    return 0;
}

int dm_easy_mesh_ctrl_t::get_bss_config(cJSON *parent, char *key)
{
    cJSON *net_obj, *dev_list_obj, *dev_obj, *radio_list_obj, *radio_obj, *bss_list_obj;
    int i, j;
    char *tmp;

    net_obj = cJSON_AddObjectToObject(parent, "Network");
    dm_network_list_t::get_config(net_obj, key, true);

    dev_list_obj = cJSON_AddArrayToObject(net_obj, "DeviceList");
    dm_device_list_t::get_config(dev_list_obj, key, true);

    for (i = 0; i < cJSON_GetArraySize(dev_list_obj); i++) {
        dev_obj = cJSON_GetArrayItem(dev_list_obj, i);
        radio_list_obj = cJSON_AddArrayToObject(dev_obj, "RadioList");
        dm_radio_list_t::get_config(radio_list_obj, cJSON_GetStringValue(cJSON_GetObjectItem(dev_obj, "ID")), 
				em_get_radio_list_reason_radio_summary);
        for (j = 0; j < cJSON_GetArraySize(radio_list_obj); j++) {
            radio_obj = cJSON_GetArrayItem(radio_list_obj, j);
            tmp = cJSON_GetStringValue(cJSON_GetObjectItem(radio_obj, "ID"));
            bss_list_obj = cJSON_AddArrayToObject(radio_obj, "BSSList");
            dm_bss_list_t::get_config(bss_list_obj, tmp);
        }
    }

    return 0;
}

int dm_easy_mesh_ctrl_t::get_reference_config(cJSON *parent, char *net_id)
{
	char *buff;
	cJSON *obj;

	buff = static_cast<char *> (malloc(EM_MAX_EVENT_DATA_LEN));

	if (em_cmd_exec_t::load_params_file("DevTest.json", buff) < 0) {
		printf("%s:%d: Failed to load test file\n", __func__, __LINE__);
		free(buff);
		return -1;
	}

	if ((obj = cJSON_Parse(buff)) == NULL) {
		printf("%s:%d: Failed to load test file\n", __func__, __LINE__);
		free(buff);
		return -1;
	}

	free(buff);

	cJSON_AddItemToObject(parent, "Reference", obj);
	
	return 0;
}

int dm_easy_mesh_ctrl_t::get_scan_result(cJSON *parent, char *key)
{
    cJSON *net_obj, *dev_list_obj, *dev_obj, *radio_list_obj, *radio_obj;
	cJSON *bss_obj, *bss_list_obj, *sta_list_obj;
	int i, j, k;
	em_long_string_t	scan_parent;
	char *dev_id, *radio_id, *bss_id;
	mac_addr_str_t	null_mac_str;
	mac_address_t null_mac = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

	dm_easy_mesh_t::macbytes_to_string(null_mac, null_mac_str);
		
	net_obj = cJSON_AddObjectToObject(parent, "Network");
	dm_network_list_t::get_config(net_obj, key);

	dev_list_obj = cJSON_AddArrayToObject(net_obj, "DeviceList");
	dm_device_list_t::get_config(dev_list_obj, key, true);

	for (i = 0; i < cJSON_GetArraySize(dev_list_obj); i++) {	
		dev_obj = cJSON_GetArrayItem(dev_list_obj, i);
		dev_id = cJSON_GetStringValue(cJSON_GetObjectItem(dev_obj, "ID"));
		radio_list_obj = cJSON_AddArrayToObject(dev_obj, "RadioList");
		dm_radio_list_t::get_config(radio_list_obj, dev_id, em_get_radio_list_reason_radio_summary);

		for (j = 0; j < cJSON_GetArraySize(radio_list_obj); j++) {
			radio_obj = cJSON_GetArrayItem(radio_list_obj, j);
			radio_id = cJSON_GetStringValue(cJSON_GetObjectItem(radio_obj, "ID"));

			snprintf(scan_parent, sizeof(em_long_string_t), "%s@%s@%s@0@0@1@%s", key, dev_id, radio_id, null_mac_str);
			//printf("%s:%d: Scan Parent ID: %s\n", __func__, __LINE__, scan_parent);
			dm_scan_result_list_t::get_config(radio_obj, scan_parent);

			bss_list_obj = cJSON_AddArrayToObject(radio_obj, "BSSList");
			dm_bss_list_t::get_config(bss_list_obj, radio_id, true);

			for (k = 0; k < cJSON_GetArraySize(bss_list_obj); k++) {
				bss_obj = cJSON_GetArrayItem(bss_list_obj, k);
				bss_id = cJSON_GetStringValue(cJSON_GetObjectItem(bss_obj, "BSSID"));

				sta_list_obj = cJSON_AddArrayToObject(bss_obj, "STAList");	
				dm_sta_list_t::get_config(sta_list_obj, bss_id, em_get_sta_list_reason_neighbors);
			}
		} 
	}

	return 0;
}

int dm_easy_mesh_ctrl_t::get_policy_config(cJSON *parent, char *net_id)
{
    cJSON *net_obj, *dev_list_obj, *dev_obj, *policy_obj;
    int i;
	char *tmp;

    net_obj = cJSON_AddObjectToObject(parent, "Network");
    dm_network_list_t::get_config(net_obj, net_id, true);

    dev_list_obj = cJSON_AddArrayToObject(net_obj, "DeviceList");
    dm_device_list_t::get_config(dev_list_obj, net_id, true);

    for (i = 0; i < cJSON_GetArraySize(dev_list_obj); i++) {
        dev_obj = cJSON_GetArrayItem(dev_list_obj, i);
        tmp = cJSON_GetStringValue(cJSON_GetObjectItem(dev_obj, "ID"));
        policy_obj = cJSON_AddObjectToObject(dev_obj, "Policy");
		dm_policy_list_t::get_config(policy_obj, tmp);
    }

    return 0;

}

int dm_easy_mesh_ctrl_t::get_sta_config(cJSON *parent, char *key, em_get_sta_list_reason_t reason, char *data)
{
    cJSON *net_obj, *dev_list_obj, *dev_obj, *radio_list_obj, *radio_obj, *bss_list_obj;
    cJSON *bss_obj, *sta_list_obj, *link_report_obj;
    int i, j, k;
    char *tmp;
    dm_device_t *pdev;
    mac_addr_str_t bss_str, mac_str;
    dm_bss_t *bss;
    em_device_info_t *info;

    net_obj = cJSON_AddObjectToObject(parent, "Network");

    if (reason == em_get_sta_list_reason_alarm_report) {
        dm_network_list_t::get_config(net_obj, key, true);
        dev_obj = cJSON_AddObjectToObject(net_obj, "Device");

        dm_easy_mesh_t::macbytes_to_string(reinterpret_cast<unsigned char *>(data), mac_str);
        em_printfout("Searching for Device with MAC: %s", mac_str);

        pdev = get_first_device();
        while (pdev != NULL) {
            info = pdev->get_device_info();
            if (memcmp(info->id.dev_mac, data, sizeof(mac_addr_t)) == 0) {
                cJSON_AddStringToObject(dev_obj, "ID", mac_str);
                break;
            }
            pdev = get_next_device(pdev);
        }

        link_report_obj = cJSON_AddArrayToObject(dev_obj, "LinkReport");

        if (pdev == NULL) {
            em_printfout("Device with MAC not found in device list");
            return 0;
        }

        bss = m_data_model_list.get_first_bss(pdev->m_device_info.intf.mac);
		while (bss != NULL) {
			// go through all bss
            em_printfout("Getting STA list for BSS: %s", dm_easy_mesh_t::macbytes_to_string(bss->m_bss_info.id.bssid, bss_str));
            dm_sta_list_t::get_config(link_report_obj, bss_str, reason);
			bss = m_data_model_list.get_next_bss(pdev->m_device_info.intf.mac, bss);
		}
        return 0;
    }

    dev_list_obj = cJSON_AddArrayToObject(net_obj, "DeviceList");
    dm_device_list_t::get_config(dev_list_obj, key, true);

    for (i = 0; i < cJSON_GetArraySize(dev_list_obj); i++) {
        dev_obj = cJSON_GetArrayItem(dev_list_obj, i);
        radio_list_obj = cJSON_AddArrayToObject(dev_obj, "RadioList");
        dm_radio_list_t::get_config(radio_list_obj, cJSON_GetStringValue(cJSON_GetObjectItem(dev_obj, "ID")), 
				em_get_radio_list_reason_radio_summary);
        for (j = 0; j < cJSON_GetArraySize(radio_list_obj); j++) {
            radio_obj = cJSON_GetArrayItem(radio_list_obj, j);
            tmp = cJSON_GetStringValue(cJSON_GetObjectItem(radio_obj, "ID"));
            bss_list_obj = cJSON_AddArrayToObject(radio_obj, "BSSList");
            dm_bss_list_t::get_config(bss_list_obj, tmp, true);

            for (k = 0; k < cJSON_GetArraySize(bss_list_obj); k++) {
                bss_obj = cJSON_GetArrayItem(bss_list_obj, k);
                tmp = cJSON_GetStringValue(cJSON_GetObjectItem(bss_obj, "bssid"));
                sta_list_obj = cJSON_AddArrayToObject(bss_obj, "STAList");
                dm_sta_list_t::get_config(sta_list_obj, tmp, reason);
            }
        }
    }

    return 0;
}

int dm_easy_mesh_ctrl_t::get_network_ssid_config(cJSON *parent, char *key)
{
    cJSON *netssid_list_obj;

    netssid_list_obj = cJSON_AddArrayToObject(parent, "NetworkSSIDList");
    dm_network_ssid_list_t::get_config(netssid_list_obj, key);
	
    return 0;
}

int dm_easy_mesh_ctrl_t::get_channel_config(cJSON *parent, char *key, em_get_channel_list_reason_t reason)
{
    cJSON *net_obj, *dev_list_obj, *dev_obj, *radio_list_obj, *radio_obj, *op_class_list_obj;
	cJSON *preferred_channels_list_obj, *channel_list_obj;
    int i, j;
    char *tmp;
    em_long_string_t op_key;

    net_obj = cJSON_AddObjectToObject(parent, "Network");
    dm_network_list_t::get_config(net_obj, key, true);

	if (reason == em_get_channel_list_reason_set_anticipated) {
    	channel_list_obj = cJSON_AddArrayToObject(net_obj, "AnticipatedChannelPreference");
    	dm_op_class_list_t::get_config(channel_list_obj, em_op_class_type_anticipated);
	} else if (reason == em_get_channel_list_reason_scan_params) {
    	channel_list_obj = cJSON_AddArrayToObject(net_obj, "ChannelScanParameters");
    	dm_op_class_list_t::get_config(channel_list_obj, em_op_class_type_scan_param);
	}

    dev_list_obj = cJSON_AddArrayToObject(net_obj, "DeviceList");
    dm_device_list_t::get_config(dev_list_obj, key, true);

    for (i = 0; i < cJSON_GetArraySize(dev_list_obj); i++) {	
        dev_obj = cJSON_GetArrayItem(dev_list_obj, i);
        radio_list_obj = cJSON_AddArrayToObject(dev_obj, "RadioList");
        dm_radio_list_t::get_config(radio_list_obj, cJSON_GetStringValue(cJSON_GetObjectItem(dev_obj, "ID")), 
				em_get_radio_list_reason_radio_summary);
        for (j = 0; j < cJSON_GetArraySize(radio_list_obj); j++) {
            radio_obj = cJSON_GetArrayItem(radio_list_obj, j);
            tmp = cJSON_GetStringValue(cJSON_GetObjectItem(radio_obj, "ID"));
            // Radio specific AnticipatedChannelPreference
            if (reason == em_get_channel_list_reason_set_anticipated) {
                channel_list_obj = cJSON_AddArrayToObject(radio_obj, "AnticipatedChannelPreference");
                snprintf(op_key, sizeof(op_key), "%s@%d@%d", tmp, em_op_class_type_anticipated, 0);
                dm_op_class_list_t::get_config(channel_list_obj, op_key);
            }
            op_class_list_obj = cJSON_AddArrayToObject(radio_obj, "CurrentOperatingClasses");
            snprintf(op_key, sizeof(op_key), "%s@%d@%d", tmp, em_op_class_type_current, 0);
            dm_op_class_list_t::get_config(op_class_list_obj, op_key);
        }
        preferred_channels_list_obj = cJSON_AddArrayToObject(dev_obj, "PreferredChannels");
        tmp = cJSON_GetStringValue(cJSON_GetObjectItem(dev_obj, "ID"));
        snprintf(op_key, sizeof(op_key), "%s@%d@%d", tmp, em_op_class_type_preference, 0);
        dm_op_class_list_t::get_config(preferred_channels_list_obj, op_key);
    }

    return 0;
}

int dm_easy_mesh_ctrl_t::get_radio_config(cJSON *parent, char *key, em_get_radio_list_reason_t reason)
{
    cJSON *net_obj, *dev_list_obj, *dev_obj, *radio_list_obj, *radio_obj, *op_class_list_obj;
	cJSON *bss_list_obj;
	int i, j;
    em_long_string_t op_key;
	char *tmp;
		
	net_obj = cJSON_AddObjectToObject(parent, "Network");
	dm_network_list_t::get_config(net_obj, key);

	dev_list_obj = cJSON_AddArrayToObject(net_obj, "DeviceList");
	dm_device_list_t::get_config(dev_list_obj, key, true);

	for (i = 0; i < cJSON_GetArraySize(dev_list_obj); i++) {	
		dev_obj = cJSON_GetArrayItem(dev_list_obj, i);
		radio_list_obj = cJSON_AddArrayToObject(dev_obj, "RadioList");
		dm_radio_list_t::get_config(radio_list_obj, cJSON_GetStringValue(cJSON_GetObjectItem(dev_obj, "ID")), reason);
        for (j = 0; j < cJSON_GetArraySize(radio_list_obj); j++) {
            radio_obj = cJSON_GetArrayItem(radio_list_obj, j);
            tmp = cJSON_GetStringValue(cJSON_GetObjectItem(radio_obj, "ID"));
			op_class_list_obj = cJSON_AddArrayToObject(radio_obj, "CurrentOperatingClasses");
            snprintf(op_key, sizeof(op_key), "%s@%d@%d", tmp, em_op_class_type_current, 0);
            dm_op_class_list_t::get_config(op_class_list_obj, op_key);
            bss_list_obj = cJSON_AddArrayToObject(radio_obj, "BSSList");
            dm_bss_list_t::get_config(bss_list_obj, tmp, true);
        }
	}

	return 0;
}

int dm_easy_mesh_ctrl_t::get_channel_capabilities (cJSON *parent, char *key)
{
    cJSON *net_obj, *dev_list_obj, *dev_obj, *radio_list_obj, *radio_obj, *op_class_cap_obj;
    int i, j;
    char *tmp;
    em_long_string_t op_key;

    net_obj = cJSON_AddObjectToObject(parent, "Network");
    dm_network_list_t::get_config(net_obj, key, true);

    dev_list_obj = cJSON_AddArrayToObject(net_obj, "DeviceList");
    dm_device_list_t::get_config(dev_list_obj, key, true);

    for (i = 0; i < cJSON_GetArraySize(dev_list_obj); i++) {
        dev_obj = cJSON_GetArrayItem(dev_list_obj, i);
        radio_list_obj = cJSON_AddArrayToObject(dev_obj, "RadioList");
        dm_radio_list_t::get_config(radio_list_obj, cJSON_GetStringValue(cJSON_GetObjectItem(dev_obj, "ID")),
				em_get_radio_list_reason_radio_summary);
        for (j = 0; j < cJSON_GetArraySize(radio_list_obj); j++) {
            radio_obj = cJSON_GetArrayItem(radio_list_obj, j);
            tmp = cJSON_GetStringValue(cJSON_GetObjectItem(radio_obj, "ID"));

            op_class_cap_obj = cJSON_AddArrayToObject(radio_obj, "ChannelCapability");
            snprintf(op_key, sizeof(op_key), "%s@%d@%d", tmp, em_op_class_type_capability, 0);
            dm_op_class_list_t::get_config(op_class_cap_obj, op_key);
        }
    }

    return 0;

}
int dm_easy_mesh_ctrl_t::get_wifi_reset_config(cJSON *parent, char *key)
{
    cJSON *obj;
    dm_easy_mesh_t dm;
    em_interface_t *intf = NULL;
    em_subdoc_info_t *subdoc;
    unsigned char buff[EM_IO_BUFF_SZ];

    subdoc = reinterpret_cast<em_subdoc_info_t*>(buff);

    if (em_cmd_exec_t::load_params_file("/nvram/Reset.json",  subdoc->buff) < 0) {
        em_printfout("%s:%d: Failed to load test file", __func__, __LINE__);
        return -1;
    }
    dm.init();
    if (dm.decode_config(subdoc, "Reset") < 0) {
        em_printfout("Failed to decode reset config");
        return -1;
    }

    const char* platform = dm.get_platform();

    if (platform != NULL) {
        intf = dm.get_prioritized_interface(platform);
    }
    if (intf == NULL && dm.m_num_interfaces > 0) {
        intf = dm.get_interface_by_index(0);
    }

    /*
     * Keep the controller ID tied to the AL-SAP MAC only.
     * Do not overwrite it with the interface-derived MAC from config.
     */
    if (intf == NULL) {
        em_printfout("%s:%d: No valid interface found", __func__, __LINE__);
        return -1;
    }
    if (memcmp(m_device_info.intf.mac, ZERO_MAC_ADDR, sizeof(mac_address_t)) != 0) {
        dm.set_ctrl_al_interface_mac(m_device_info.intf.mac);
    }
    // Name/media are only known if the AL MAC matched a local interface at AL-SAP registration;
    // otherwise use the platform-preferred interface.
    if (m_device_info.intf.name[0] != '\0') {
        dm.set_ctrl_al_interface_name(m_device_info.intf.name);
        dm.set_controller_intf_media(m_device_info.intf.media);
    } else {
        dm.set_ctrl_al_interface_name(intf->name);
        dm.set_controller_intf_media(intf->media);
    }

    //dm.print_config();

    dm.encode_config(subdoc, "Reset");

    if ((obj = cJSON_Parse(subdoc->buff)) == NULL) {
        printf("%s:%d: Failed to load test file\n", __func__, __LINE__);
        return -1;
    }

    cJSON_AddItemToObject(parent, "Reference", obj);

    return 0;
}

int dm_easy_mesh_ctrl_t::get_device_config(cJSON *parent, char *key, bool summary)
{
    cJSON *net_obj, *dev_list_obj;
		
	net_obj = cJSON_AddObjectToObject(parent, "Network");
	dm_network_list_t::get_config(net_obj, key, true);

	dev_list_obj = cJSON_AddArrayToObject(net_obj, "DeviceList");
	dm_device_list_t::get_config(dev_list_obj, key, summary);

	return 0;
}

int dm_easy_mesh_ctrl_t::get_network_config(cJSON *parent, char *key)
{
    // get the data from topology
    cJSON *net_obj;

    net_obj = cJSON_AddObjectToObject(parent, "Network");
    dm_network_list_t::get_config(net_obj, key, true);
    m_topology->encode(net_obj);
    //em_printfout("Network Topology Json:\n%s",cJSON_Print(parent));
    return 0;
}

int dm_easy_mesh_ctrl_t::get_mld_config(cJSON *parent, char *key)
{
	return 0;
}

void dm_easy_mesh_ctrl_t::get_config(em_long_string_t net_id, em_subdoc_info_t *subdoc)
{
    cJSON *parent;
    char *tmp;

    parent = cJSON_CreateObject();

    //printf("%s:%d: Subdoc Name: %s\n", __func__, __LINE__, subdoc->name);
    if (strncmp(subdoc->name, "Network", strlen(subdoc->name)) == 0) {
        get_network_config(parent, net_id);
    } else if (strncmp(subdoc->name, "DeviceList", strlen(subdoc->name)) == 0) {
        get_device_config(parent, net_id);
    } else if (strncmp(subdoc->name, "DeviceListSummary", strlen(subdoc->name)) == 0) {
        get_device_config(parent, net_id, true);
    } else if (strncmp(subdoc->name, "RadioList", strlen(subdoc->name)) == 0) {
        get_radio_config(parent, net_id, em_get_radio_list_reason_radio_summary);
    } else if (strncmp(subdoc->name, "RadioListSummary@RadioEnable", strlen(subdoc->name)) == 0) {
        get_radio_config(parent, net_id, em_get_radio_list_reason_radio_enable);
    } else if (strncmp(subdoc->name, "NetworkSSIDList", strlen(subdoc->name)) == 0) {
        get_network_ssid_config(parent, net_id);
    } else if (strncmp(subdoc->name, "ChannelList", strlen(subdoc->name)) == 0) {
        get_channel_config(parent, net_id);
    } else if (strncmp(subdoc->name, "ChannelListSummary@SetAnticipatedChannelPreference", strlen(subdoc->name)) == 0) {
        get_channel_config(parent, net_id, em_get_channel_list_reason_set_anticipated);
    } else if (strncmp(subdoc->name, "ChannelListSummary@ScanChannel", strlen(subdoc->name)) == 0) {
        get_channel_config(parent, net_id, em_get_channel_list_reason_scan_params);
    } else if (strncmp(subdoc->name, "ChannelListSummary@getCapabilities", strlen(subdoc->name)) == 0) {
        get_channel_capabilities(parent, net_id);
    } else if (strncmp(subdoc->name, "BSSList", strlen(subdoc->name)) == 0) {
        get_bss_config(parent, net_id);
    } else if (strncmp(subdoc->name, "STAList", strlen(subdoc->name)) == 0) {
        get_sta_config(parent, net_id);
    } else if (strncmp(subdoc->name, "STAListSummary@Steer", strlen(subdoc->name)) == 0) {
        get_sta_config(parent, net_id, em_get_sta_list_reason_steer);
    } else if (strncmp(subdoc->name, "STAListSummary@Disassociate", strlen(subdoc->name)) == 0) {
        get_sta_config(parent, net_id, em_get_sta_list_reason_disassoc);
    } else if (strncmp(subdoc->name, "STAListSummary@BTM", strlen(subdoc->name)) == 0) {
        get_sta_config(parent, net_id, em_get_sta_list_reason_btm);
    } else if (strncmp(subdoc->name, "Policy", strlen(subdoc->name)) == 0) {
        get_policy_config(parent, net_id);
    } else if (strncmp(subdoc->name, "ScanResult", strlen(subdoc->name)) == 0) {
        get_scan_result(parent, net_id);
    } else if (strncmp(subdoc->name, "DevTest", strlen(subdoc->name)) == 0) {
        get_reference_config(parent, net_id);
    } else if (strncmp(subdoc->name, "MLDConfig", strlen(subdoc->name)) == 0) {
        get_mld_config(parent, net_id);
    } else if (strncmp(subdoc->name, "WifiReset", strlen(subdoc->name)) == 0) {
        get_wifi_reset_config(parent, net_id);
    } else {
        em_printfout("Unknown Subdoc Name: %s\n", subdoc->name);
    }

    tmp = cJSON_Print(parent);
    em_printfout("Subdoc: %s", tmp);
    strncpy(subdoc->buff, tmp, strlen(tmp) + 1);
    cJSON_free(parent);
}

int dm_easy_mesh_ctrl_t::copy_config(dm_easy_mesh_t *dm, em_long_string_t net_id)
{
    dm_network_t *network;

    network = m_data_model_list.get_network(net_id);
    if (network == NULL) {
        printf("%s:%d: Network with id:%s not found\n", __func__, __LINE__, net_id);
        return -1;
    }

    dm->set_network(*network);

    return 0;
}

int dm_easy_mesh_ctrl_t::set_config(dm_easy_mesh_t *dm)
{
    return update_tables(dm);
}

dm_easy_mesh_t *dm_easy_mesh_ctrl_t::create_data_model(const char *net_id, const em_interface_t *al_intf, em_profile_type_t profile)
{
    return m_data_model_list.create_data_model(net_id, al_intf, profile, true);
}

void dm_easy_mesh_ctrl_t::handle_dirty_dm()
{
    dm_easy_mesh_t *dm;

    dm = m_data_model_list.get_first_dm();
    while (dm != NULL) {
		if (dm->db_cfg_type_is_set()) {
	    	set_config(dm);		
		}
		dm = m_data_model_list.get_next_dm(dm);
    }
}

dm_easy_mesh_t  *dm_easy_mesh_ctrl_t::get_data_model(const char *net_id, const unsigned char *al_mac) 
{
    if (al_mac == NULL) {
        return reinterpret_cast<dm_easy_mesh_t *> (this);
    } else {
        return m_data_model_list.get_data_model(net_id, al_mac);
    }
}

void dm_easy_mesh_ctrl_t::init_tables()
{
    if (m_db_client == nullptr) {
        em_printfout("Database client is not initialized");
        return;
    }
    dm_network_list_t::init();
    dm_device_list_t::init();
    dm_network_ssid_list_t::init();
    dm_ieee_1905_security_list_t::init();
    dm_radio_cap_list_t::init();
    dm_radio_list_t::init();
    dm_op_class_list_t::init();
    dm_bss_list_t::init();
    dm_sta_list_t::init();
    dm_policy_list_t::init();
    dm_scan_result_list_t::init();
}

int dm_easy_mesh_ctrl_t::load_net_ssid_table()
{
	return dm_network_ssid_list_t::load_table(*m_db_client);
}

int dm_easy_mesh_ctrl_t::load_tables()
{
    if (m_db_client == nullptr || m_db_client->get_type() == db_client_type_none) {
        em_printfout("Database client not initialized or set to 'none'\n");
        return 0;
    }

    em_printfout("Loading tables from database client for DB type: %d\n", m_db_client->get_type());


    db_cfg_type_t type = db_cfg_type_none;
    
    if (dm_network_list_t::load_table(*m_db_client) != 0) {
        type = db_cfg_type_network_list_update;
    } else if (dm_device_list_t::load_table(*m_db_client) != 0) {
        type = db_cfg_type_device_list_update;
    } else if (dm_radio_list_t::load_table(*m_db_client) != 0) {
        type = db_cfg_type_radio_list_update;
    } else if (dm_network_ssid_list_t::load_table(*m_db_client) != 0) {
        type = db_cfg_type_network_ssid_list_update;
    } else if (dm_op_class_list_t::load_table(*m_db_client) != 0) {
        type = db_cfg_type_op_class_list_update;
    } else if (dm_bss_list_t::load_table(*m_db_client) != 0) {
        type = db_cfg_type_bss_list_update;
    } else if (dm_sta_list_t::load_table(*m_db_client) != 0) {
        type = db_cfg_type_sta_list_update;
    } else if (dm_policy_list_t::load_table(*m_db_client) != 0) {
        type = db_cfg_type_policy_list_update;
    } else if (dm_scan_result_list_t::load_table(*m_db_client) != 0) {
        type = db_cfg_type_scan_result_list_update;
    }

    if (type != db_cfg_type_none) {
        return type;
    }

    if (dm_network_list_t::is_table_empty(*m_db_client) == true) {
        em_printfout("%s:%d: data base empty ... needs reset / init setup with type: %d\n", __func__, __LINE__, type);
        return -1;
    }

    set_initialized();

    return 0;
}

int dm_easy_mesh_ctrl_t::update_tables(dm_easy_mesh_t *dm)
{
    //dm_orch_type_t type = dm_orch_type_none;
    dm_device_t device;
    dm_radio_t *radio;
    dm_op_class_t op_class;
	dm_policy_t	policy;
	dm_scan_result_t	*scan_result;
	db_update_scan_result_t res;
    dm_bss_t bss;
    dm_sta_t *sta, *tmp;
    dm_network_ssid_t net_ssid;
    mac_addr_str_t	sta_mac_str, bssid_str, radio_mac_str, dev_mac_str, scanner_mac_str;
    unsigned int i, j;
    em_2xlong_string_t parent, key;
    em_string_t haul_str;
    bool at_least_one_failed = false;
	char *criteria;

    //printf("%s:%d: Database Config Bitmask: 0x%08x\n", __func__, __LINE__, dm->get_db_cfg_type());

    if (dm->db_cfg_type_is_set(db_cfg_type_network_list_update)) {
		criteria = dm->db_cfg_type_get_criteria(db_cfg_type_network_list_update);
        if (dm_network_list_t::set_config(*m_db_client, dm->get_network_by_ref(), static_cast<void*>(const_cast<char*>(GLOBAL_NET_ID))) == 0) {
            dm->reset_db_cfg_type(db_cfg_type_network_list_update);
        }
    }

    if (dm->db_cfg_type_is_set(db_cfg_type_network_list_delete)) {
		criteria = dm->db_cfg_type_get_criteria(db_cfg_type_network_list_delete);
        if (dm_network_list_t::update_db(*m_db_client, dm_orch_type_db_delete, dm->get_network_info()) == 0) {
            dm->reset_db_cfg_type(db_cfg_type_network_list_delete);
        }
    }

    if (dm->db_cfg_type_is_set(db_cfg_type_device_list_update)) {
		criteria = dm->db_cfg_type_get_criteria(db_cfg_type_device_list_update);
		dm_easy_mesh_t::macbytes_to_string(const_cast<unsigned char *> (dm->m_device.m_device_info.intf.mac), dev_mac_str);
    	snprintf(key, sizeof(em_2xlong_string_t), "%s@%s@%d", dm->m_network.m_net_info.id, 
					dev_mac_str, dm->m_device.m_device_info.id.media);
        if (dm_device_list_t::set_config(*m_db_client, dm->get_device_by_ref(), key) == 0) {
            dm->reset_db_cfg_type(db_cfg_type_device_list_update);
        }
    }

    if (dm->db_cfg_type_is_set(db_cfg_type_device_list_delete)) {
		criteria = dm->db_cfg_type_get_criteria(db_cfg_type_device_list_delete);
        if (dm_device_list_t::update_db(*m_db_client, dm_orch_type_db_delete, dm->get_device_info()) != 0) {
            dm->reset_db_cfg_type(db_cfg_type_device_list_delete);
        }
    }

    if (dm->db_cfg_type_is_set(db_cfg_type_radio_list_update)) {
        device = dm->get_device_by_ref();
        dm_easy_mesh_t::macbytes_to_string(const_cast<unsigned char *> (device.m_device_info.intf.mac), dev_mac_str);
        for (i = 0; i < dm->get_num_radios(); i++) {
            radio = dm->get_radio(i);
            dm_easy_mesh_t::macbytes_to_string(const_cast<unsigned char *> (radio->m_radio_info.intf.mac), radio_mac_str);
            snprintf(parent, sizeof(em_2xlong_string_t), "%s@%s@%s", device.m_device_info.id.net_id, dev_mac_str, radio_mac_str);
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_radio_list_update);
            if (dm_radio_list_t::set_config(*m_db_client, *radio, parent) != 0) {
                at_least_one_failed = true;;
            }
        }
        if (at_least_one_failed == true) {
            at_least_one_failed = false;
        } else {
            dm->reset_db_cfg_type(db_cfg_type_radio_list_update);
        }
    } 

    if (dm->db_cfg_type_is_set(db_cfg_type_radio_list_delete)) {
        device = dm->get_device_by_ref();
        dm_easy_mesh_t::macbytes_to_string(const_cast<unsigned char *> (device.m_device_info.intf.mac), dev_mac_str);
        for (i = 0; i < dm->get_num_radios(); i++) {
            radio = dm->get_radio(i);
            dm_easy_mesh_t::macbytes_to_string(const_cast<unsigned char *> (radio->m_radio_info.intf.mac), radio_mac_str);
            snprintf(parent, sizeof(em_2xlong_string_t), "%s@%s@%s", device.m_device_info.id.net_id, dev_mac_str, radio_mac_str);
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_radio_list_delete);
			if (dm->get_radio(i) &&
				dm_radio_list_t::update_db(*m_db_client, dm_orch_type_db_delete, dm->get_radio(i)->get_radio_info()) != 0) {
                at_least_one_failed = true;
            }
			dm_radio_list_t::update_list(*radio, dm_orch_type_db_delete);
        }
        if (at_least_one_failed == true) {
            at_least_one_failed = false;
        } else {
            dm->reset_db_cfg_type(db_cfg_type_radio_list_delete);
        }
    } 

    if (dm->db_cfg_type_is_set(db_cfg_type_bss_list_update)) {
        for (i = 0; i < dm->get_num_bss(); i++) {
            bss = dm->get_bss_by_ref(i);
    		dm_easy_mesh_t::macbytes_to_string(dm->m_device.m_device_info.intf.mac, dev_mac_str);
    		dm_easy_mesh_t::macbytes_to_string(bss.m_bss_info.ruid.mac, radio_mac_str);
			dm_easy_mesh_t::macbytes_to_string(bss.m_bss_info.bssid.mac, bssid_str);
			snprintf(parent, sizeof(em_2xlong_string_t), "%s@%s@%s@%s@%d", dm->m_network.m_net_info.id, 
					dev_mac_str, radio_mac_str, bssid_str, bss.m_bss_info.id.haul_type);
            em_printfout("BSS[%d] Parent ID: %s\n", i, parent);
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_bss_list_update);
            if (dm_bss_list_t::set_config(*m_db_client, bss, parent) != 0) {
                at_least_one_failed = true;
            }
        }
        if (at_least_one_failed == true) {
            at_least_one_failed = false;
        } else {
            dm->reset_db_cfg_type(db_cfg_type_bss_list_update);
        }
    } 

    if (dm->db_cfg_type_is_set(db_cfg_type_bss_list_delete)) {
        for (i = 0; i < dm->get_num_bss(); i++) {
            bss = dm->get_bss_by_ref(i);
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_bss_list_delete);
			if ((bss.match_criteria(criteria) == true) && (dm->get_bss(i)) &&
					(dm_bss_list_t::update_db(*m_db_client, dm_orch_type_db_delete, dm->get_bss(i)->get_bss_info()) != 0)) {
                at_least_one_failed = true;
            }
			dm_bss_list_t::update_list(bss, dm_orch_type_db_delete);
        }
        if (at_least_one_failed == true) {
            at_least_one_failed = false;
        } else {
            dm->reset_db_cfg_type(db_cfg_type_bss_list_delete);
        }
    } 

	if (dm->db_cfg_type_is_set(db_cfg_type_op_class_list_update)) {
        for (i = 0; i < dm->get_num_op_class(); i++) {
            op_class = dm->get_op_class_by_ref(i);
            dm_easy_mesh_t::macbytes_to_string(dm->m_op_class[i].m_op_class_info.id.ruid, radio_mac_str);
            printf("%s:%d: Op Class[%d] ruid: %s\tType: %d\tClass: %d\tClass: %d\n", __func__, __LINE__, i,
            	radio_mac_str, dm->m_op_class[i].m_op_class_info.id.type, dm->m_op_class[i].m_op_class_info.id.op_class,
				dm->m_op_class[i].m_op_class_info.op_class);
            snprintf(parent, sizeof(em_2xlong_string_t), "%s@%d@%d", radio_mac_str, dm->m_op_class[i].m_op_class_info.id.type, 
					dm->m_op_class[i].m_op_class_info.id.op_class);
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_op_class_list_update);
            if (dm_op_class_list_t::set_config(*m_db_client, dm->m_op_class[i], parent) != 0) {
                at_least_one_failed = true;
            }
        }
        if (at_least_one_failed == true) {
            at_least_one_failed = false;
        } else {
            dm->reset_db_cfg_type(db_cfg_type_op_class_list_update);
        }
		printf("\n");
    } 

    if (dm->db_cfg_type_is_set(db_cfg_type_op_class_list_delete)) {
        for (i = 0; i < dm->get_num_op_class(); i++) {
            op_class = dm->get_op_class_by_ref(i);
            dm_easy_mesh_t::macbytes_to_string(op_class.m_op_class_info.id.ruid, radio_mac_str);
            printf("%s:%d: Op Class[%d] ruid: %s\tType: %d\tClass: %d\n", __func__, __LINE__, i,
            	radio_mac_str, op_class.m_op_class_info.id.type, op_class.m_op_class_info.id.op_class);
            snprintf(parent, sizeof(em_2xlong_string_t), "%s@%d@%d", radio_mac_str, op_class.m_op_class_info.id.type, op_class.m_op_class_info.id.op_class);
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_op_class_list_delete);
			if (dm->get_op_class(i) &&
				dm_op_class_list_t::update_db(*m_db_client, dm_orch_type_db_delete, dm->get_op_class(i)->get_op_class_info()) != 0) {
				at_least_one_failed = true;
			}
			dm_op_class_list_t::update_list(op_class, dm_orch_type_db_delete);
        }
        
		if (at_least_one_failed == true) {
            at_least_one_failed = false;
        } else {
            dm->reset_db_cfg_type(db_cfg_type_op_class_list_delete);
        }
    } 

    if (dm->db_cfg_type_is_set(db_cfg_type_sta_list_update)) {
        sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_assoc_map));
        while (sta != NULL) {
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_sta_list_update);
            if (dm_sta_list_t::set_config(*m_db_client, *sta, NULL) == 0) {
                dm->reset_db_cfg_type(db_cfg_type_sta_list_update);
            }
            sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_assoc_map, sta));
        }

        sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_assoc_map));
        while (sta != NULL) {
            tmp = sta;
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_sta_list_update);
            if (dm_sta_list_t::set_config(*m_db_client, *sta, NULL) == 0) {
                dm->reset_db_cfg_type(db_cfg_type_sta_list_update);
            }

            dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.id, sta_mac_str);
            dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.bssid, bssid_str);
            dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.radiomac, radio_mac_str);
            snprintf(key, sizeof(em_2xlong_string_t), "%s@%s@%s", sta_mac_str, bssid_str, radio_mac_str);
            sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_assoc_map, sta));
            hash_map_remove(dm->m_sta_assoc_map, key);
            delete tmp;
        }

		dm->reset_db_cfg_type(db_cfg_type_sta_list_update);
    }

    if (dm->db_cfg_type_is_set(db_cfg_type_sta_list_delete)) {
        sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_dassoc_map));
        while (sta != NULL) {
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_sta_list_delete);
            if (dm_sta_list_t::update_db(*m_db_client, dm_orch_type_db_delete, sta->get_sta_info()) != 0) {
                dm->reset_db_cfg_type(db_cfg_type_sta_list_delete);
            }
            sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_dassoc_map, sta));
        }

        sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_dassoc_map));
        while (sta != NULL) {
            tmp = sta;
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_sta_list_delete);
            if (dm_sta_list_t::update_db(*m_db_client, dm_orch_type_db_delete, sta->get_sta_info()) != 0) {
                dm->reset_db_cfg_type(db_cfg_type_sta_list_delete);
            }
            dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.id, sta_mac_str);
            dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.bssid, bssid_str);
            dm_easy_mesh_t::macbytes_to_string(sta->m_sta_info.radiomac, radio_mac_str);
            snprintf(key, sizeof(em_2xlong_string_t), "%s@%s@%s", sta_mac_str, bssid_str, radio_mac_str);
            sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_dassoc_map, sta));

            hash_map_remove(dm->m_sta_dassoc_map, key);
            delete tmp;
        }
		dm->reset_db_cfg_type(db_cfg_type_sta_list_delete);

    }

    if (dm->db_cfg_type_is_set(db_cfg_type_sta_metrics_update)) {
        sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
        while (sta != NULL) {
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_sta_metrics_update);
            if (dm_sta_list_t::set_config(*m_db_client, *sta, NULL) == 0) {
                dm->reset_db_cfg_type(db_cfg_type_sta_metrics_update);
            }
            sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
        }
		dm->reset_db_cfg_type(db_cfg_type_sta_metrics_update);
    }

    if (dm->db_cfg_type_is_set(db_cfg_type_network_ssid_list_update)) {
        em_printfout("SSID_TRACE: update_tables: db_cfg_type_network_ssid_list_update set, num_network_ssid in incoming dm: %d",
            dm->get_num_network_ssid());
        for (i = 0; i < dm->get_num_network_ssid(); i++) {
            net_ssid = dm->get_network_ssid_by_ref(i);
            snprintf(parent, sizeof(em_2xlong_string_t), "%s@%s",
                    GLOBAL_NET_ID, dm_network_ssid_t::haul_type_to_string(net_ssid.m_network_ssid_info.haul_type[0], haul_str));
            //printf("%s:%d: Key: %s\n", __func__, __LINE__, parent);
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_network_ssid_list_update);
            if (dm_network_ssid_list_t::set_config(*m_db_client, dm->get_network_ssid_by_ref(i), parent) != 0) {
                at_least_one_failed = true;
            }
        }
        if (at_least_one_failed == true) {
            at_least_one_failed = false;
        } else {
            dm->reset_db_cfg_type(db_cfg_type_network_ssid_list_update);
        }
    }

    if (dm->db_cfg_type_is_set(db_cfg_type_policy_list_update)) {
        for (dm_policy_t *pol_ptr = dm->m_policy_map ? static_cast<dm_policy_t *>(hash_map_get_first(dm->m_policy_map)) : NULL;
             pol_ptr != NULL;
             pol_ptr = static_cast<dm_policy_t *>(hash_map_get_next(dm->m_policy_map, pol_ptr))) {
			dm_easy_mesh_t::macbytes_to_string(pol_ptr->m_policy.id.dev_mac, dev_mac_str);
			dm_easy_mesh_t::macbytes_to_string(pol_ptr->m_policy.id.radio_mac, radio_mac_str);
            snprintf(parent, sizeof(em_2xlong_string_t), "%s@%s@%s@%d", GLOBAL_NET_ID, dev_mac_str, radio_mac_str, pol_ptr->m_policy.id.type);
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_policy_list_update);
            if (dm_policy_list_t::set_config(*m_db_client, *pol_ptr, parent) != 0) {
                at_least_one_failed = true;
            }
        }
        if (at_least_one_failed == true) {
            at_least_one_failed = false;
        } else {
            dm->reset_db_cfg_type(db_cfg_type_policy_list_update);
        }
    }

	if (dm->db_cfg_type_is_set(db_cfg_type_scan_result_list_update)) {
        for (i = 0; i < dm->get_num_scan_results(); i++) {
            scan_result = dm->get_scan_result(i);
			dm_easy_mesh_t::macbytes_to_string(scan_result->m_scan_result.id.dev_mac, dev_mac_str);
			dm_easy_mesh_t::macbytes_to_string(scan_result->m_scan_result.id.scanner_mac, scanner_mac_str);
            snprintf(parent, sizeof(em_2xlong_string_t), "%s@%s@%s@%d@%d@%d",
                    scan_result->m_scan_result.id.net_id, dev_mac_str, scanner_mac_str, scan_result->m_scan_result.id.op_class, 
					scan_result->m_scan_result.id.channel, scan_result->m_scan_result.id.scanner_type);
            //printf("%s:%d: Key: %s\n", __func__, __LINE__, parent);
			criteria = dm->db_cfg_type_get_criteria(db_cfg_type_scan_result_list_update);
            if (dm_scan_result_list_t::set_config(*m_db_client, *scan_result, parent) != 0) {
                at_least_one_failed = true;
            }
        }
        if (at_least_one_failed == true) {
            at_least_one_failed = false;
        } else {
            dm->reset_db_cfg_type(db_cfg_type_scan_result_list_update);
        }
    }

	if (dm->db_cfg_type_is_set(db_cfg_type_scan_result_list_delete)) {
        while (dm->get_num_scan_results() > 0) {
            scan_result = dm->get_scan_result(0);
            criteria = dm->db_cfg_type_get_criteria(db_cfg_type_scan_result_list_delete);
			// first delect self
			res.result = scan_result->get_scan_result();
        	res.index = scan_result_self_index;		
            if (dm_scan_result_list_t::update_db(*m_db_client, dm_orch_type_db_delete, &res) != 0) {
                at_least_one_failed = true;
            }
			for (j = 0; j < scan_result->m_scan_result.num_neighbors; j++) {
				res.result = scan_result->get_scan_result();
        		res.index = j;		
            	if (dm_scan_result_list_t::update_db(*m_db_client, dm_orch_type_db_delete, &res) != 0) {
                	at_least_one_failed = true;
            	}
			}
			dm_scan_result_list_t::update_list(*scan_result, scan_result_self_index, dm_orch_type_db_delete);
        }
        if (at_least_one_failed == true) {
            at_least_one_failed = false;
        } else {
            dm->reset_db_cfg_type(db_cfg_type_scan_result_list_delete);
        }
    }

    return 0;
}

dm_easy_mesh_t *dm_easy_mesh_ctrl_t::get_dm_easy_mesh(char *instance, bool is_num)
{
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();

    if (is_num) {
        do {
            if (dm == NULL || (dm->get_id() != atoi(instance))) {
                dm = dm_ctrl->get_next_dm(dm);
            } else {
                return dm;
            }
        } while (dm != NULL);

        return NULL;
    }

    do {
        if (dm == NULL || dm->get_device() == NULL) {
            dm = dm_ctrl->get_next_dm(dm);
            continue;
        }
        char mac_str[18];
        em_device_info_t *di = dm->get_device()->get_device_info();
        dm_easy_mesh_t::macbytes_to_string(const_cast<unsigned char *> (di->id.dev_mac), mac_str);
        if (strcmp(instance, mac_str) == 0) {
            return dm;
        }
        dm = dm_ctrl->get_next_dm(dm);
    } while (dm != NULL);

    return NULL;
}

dm_device_t *dm_easy_mesh_ctrl_t::get_dm_dev(mac_address_t dev_mac, mac_address_t bmac)
{
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();

    do {
        dm_device_t *dev = dm->get_device();
        if (dev == NULL) {
            dm = dm_ctrl->get_next_dm(dm);
            continue;
        }
        em_device_info_t *sdi = dev->get_device_info();
        if (memcmp(dev_mac, sdi->id.dev_mac, sizeof(sdi->id.dev_mac)) == 0) {
            dm = dm_ctrl->get_next_dm(dm);
            continue;
        }

        for (unsigned int i = 0; i < dm->get_num_bss(); i++) {
            dm_bss_t *bss = dm->get_bss(i);
            if (bss == NULL) {
                continue;
            }
            em_bss_info_t *bi = bss->get_bss_info();
            if (memcmp(bmac, bi->bssid.mac, sizeof(bi->bssid.mac)) == 0) {
                return dev;
            }
        }
        dm = dm_ctrl->get_next_dm(dm);
    } while (dm != NULL);

    return NULL;
}

dm_radio_t *dm_easy_mesh_ctrl_t::get_dm_radio(dm_easy_mesh_t *dm, char *instance, bool is_num)
{
    dm_radio_t *radio = NULL;

    if (is_num) {
        unsigned int idx = static_cast<unsigned int>(atoi(instance) - 1);
        radio = dm->get_radio(idx);
        return radio;
    }

    for (unsigned int i = 0; i < dm->get_num_radios(); i++) {
        radio = dm->get_radio(i);
        if (radio == NULL) {
            continue;
        }
        em_radio_info_t *ri = radio->get_radio_info();
        /* Radio.{i} aliases are published as base64(RUID), see radio_get_inner(). */
        std::string id_b64 = em_crypto_t::base64_encode(ri->id.ruid, sizeof(ri->id.ruid));
        if (strcmp(instance, id_b64.c_str()) == 0) {
            return radio;
        }
    }

    return NULL;
}

/* MAC of the backhaul STA on this radio, NULL if there is none */
static const unsigned char *radio_bsta_mac(dm_easy_mesh_t *dm, dm_radio_t *radio_obj)
{
    const unsigned char *ruid = radio_obj->get_radio_info()->id.ruid;

    if (memcmp(radio_obj->get_radio_info()->backhaul_sta, ZERO_MAC_ADDR, sizeof(mac_address_t)) != 0) {
        return radio_obj->get_radio_info()->backhaul_sta;
    }

    for (unsigned int i = 0; i < dm->get_num_bss(); i++) {
        em_bss_info_t *bi = dm->get_bss_info(i);

        if ((bi == NULL) || (bi->vap_mode != em_vap_mode_sta) || (bi->id.haul_type != em_haul_type_backhaul) ||
            (memcmp(bi->ruid.mac, ruid, sizeof(mac_address_t)) != 0) ||
            (memcmp(bi->sta_mac, ZERO_MAC_ADDR, sizeof(mac_address_t)) == 0)) {
            continue;
        }
        return bi->sta_mac;
    }

    /* Legacy fallback */
    /* Very nasty hack, only report backhaulsta for radio with 4 bss */
    if (radio_obj->get_radio_info()->number_of_bss == 4) {
        dm_sta_t *bh_sta = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl()->get_dm_bh_sta(dm, radio_obj);
        if (bh_sta != NULL) {
            return bh_sta->get_sta_info()->id;
        }
    }

    return NULL;
}

dm_sta_t *dm_easy_mesh_ctrl_t::get_dm_bh_sta(dm_easy_mesh_t *dm, dm_radio_t *radio)
{
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    dm_device_t *dev = dm->get_device();
    if (dev == NULL) {
        return NULL;
    }
    em_device_info_t *di = dev->get_device_info();
    if (memcmp(di->backhaul_mac.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) == 0) {
        return NULL;
    }

    dm_easy_mesh_t *sdm = dm_ctrl->get_first_dm();
    do {
        dm_device_t *sdev = sdm->get_device();
        if (sdev == NULL) {
            sdm = dm_ctrl->get_next_dm(sdm);
            continue;
        }
        em_device_info_t *sdi = sdev->get_device_info();
        if (memcmp(di->id.dev_mac, sdi->id.dev_mac, sizeof(di->id.dev_mac)) == 0) {
            sdm = dm_ctrl->get_next_dm(sdm);
            continue;
        }

        dm_sta_t *sta = static_cast<dm_sta_t *> (hash_map_get_first(sdm->m_sta_map));
        while (sta != NULL) {
            em_sta_info_t *si = sta->get_sta_info();
            if (si->associated == 0) {
                sta = static_cast<dm_sta_t *> (hash_map_get_next(sdm->m_sta_map, sta));
                continue;
            }
            //si->radiomac; radio->m_radio_info.
            if (memcmp(di->backhaul_mac.mac, si->bssid, sizeof(si->bssid)) == 0) {
                return sta;
            }
            sta = static_cast<dm_sta_t *> (hash_map_get_next(sdm->m_sta_map, sta));
        }

        sdm = dm_ctrl->get_next_dm(sdm);
    } while (sdm != NULL);

    return NULL;
}

void dm_easy_mesh_ctrl_t::fill_comma_sep(em_short_string_t str[], size_t max, char *buf)
{
    unsigned int cnt = 0;
    const char *delim = NULL;

    if (max > 15) {
        max = 15;
    }

    while (cnt < max) {
        if (strlen(str[cnt]) > 0) {
            if (delim) {
                strcat(buf, delim);
            } else {
                delim = ",";
            }
            strcat(buf, str[cnt]);
        } else {
            break;
        }
        cnt++;
    }
}

void dm_easy_mesh_ctrl_t::fill_akms_allowed(em_short_string_t akms[], unsigned char num_akms, char *buf, size_t buf_len)
{
    bool psk = false, sae = false, dpp = false;
    const char *delim = "";

    for (unsigned char i = 0; (i < num_akms) && (i < EM_MAX_AKMS); i++) {
        if ((strcmp(akms[i], "wpa2-psk") == 0) || (strcmp(akms[i], "wpa-psk") == 0) ||
            (strcmp(akms[i], "psk") == 0)) {
            psk = true;
        } else if (strcmp(akms[i], "sae") == 0) {
            sae = true;
        } else if (strcmp(akms[i], "dpp") == 0) {
            dpp = true;
        }
    }

    buf[0] = '\0';

    /* akm_t defines a joint value for every combination that includes sae. */
    if (sae && (psk || dpp)) {
        snprintf(buf, buf_len, "%s%ssae", dpp ? "dpp+" : "", psk ? "psk+" : "");
        return;
    }

    if (dpp) {
        snprintf(buf + strlen(buf), buf_len - strlen(buf), "%sdpp", delim);
        delim = ",";
    }
    if (psk) {
        snprintf(buf + strlen(buf), buf_len - strlen(buf), "%spsk", delim);
        delim = ",";
    }
    if (sae) {
        snprintf(buf + strlen(buf), buf_len - strlen(buf), "%ssae", delim);
    }
}

void dm_easy_mesh_ctrl_t::fill_bss_akms_allowed(dm_easy_mesh_t *dm, em_bss_info_t *bi, bool backhaul, char *buf, size_t buf_len)
{
    buf[0] = '\0';

    /* A BSS has one haul type, its other side is empty whatever the source of the AKMs. */
    if (backhaul != (bi->id.haul_type == em_haul_type_backhaul)) {
        return;
    }

    em_network_ssid_info_t *profile =
        (dm != NULL) ? dm->get_network_ssid_info_by_haul_type(bi->id.haul_type) : NULL;
    /* Profiles are network wide but not present in every agent's dm;
       scan the same network's other instances for a remote agent's BSS. */
    if ((profile == NULL) && (dm != NULL)) {
        const char *net_id = dm->get_device_info()->id.net_id;
        dm_easy_mesh_t *pdm = m_data_model_list.get_first_dm();
        while (pdm != NULL) {
            if ((strncmp(pdm->get_device_info()->id.net_id, net_id, sizeof(em_long_string_t)) == 0) &&
                ((profile = pdm->get_network_ssid_info_by_haul_type(bi->id.haul_type)) != NULL)) {
                break;
            }
            pdm = m_data_model_list.get_next_dm(pdm);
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
            dm_radio_t *radio = dm->get_radio(bi->ruid.mac);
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
            bool psk = (auth_flags & EM_AUTH_WPA2PSK) != 0;
            bool sae = (auth_flags & EM_AUTH_SAE_AKM8) != 0;
            bool dpp = (auth_flags & EM_AUTH_DPP_AKM) != 0;
            if (sae && (psk || dpp)) {
                snprintf(buf, buf_len, "%s%ssae", dpp ? "dpp+" : "", psk ? "psk+" : "");
            } else if (dpp) {
                snprintf(buf, buf_len, "dpp");
            } else if (psk) {
                snprintf(buf, buf_len, "psk");
            } else if (sae) {
                snprintf(buf, buf_len, "sae");
            }
            /* Open and other AKM-less auth types leave the list empty. */
            return;
        }
    }

    if (backhaul) {
        fill_akms_allowed(bi->backhaul_akm, bi->num_backhaul_akms, buf, buf_len);
    } else {
        fill_akms_allowed(bi->fronthaul_akm, bi->num_fronthaul_akms, buf, buf_len);
    }
}

void dm_easy_mesh_ctrl_t::fill_haul_type(em_haul_type_t hauls[], size_t max, char *buf)
{
    unsigned int cnt = 0;
    const char *delim = NULL;
    const char *str;

    if (max > 8) {
        max = 8;
    }

    while (cnt < max) {
        switch (hauls [cnt]) {
            case em_haul_type_fronthaul: str = "Fronthaul"; break;
            case em_haul_type_backhaul: str = "Backhaul"; break;
            case em_haul_type_iot: str = "IoT"; break;
            case em_haul_type_configurator: str = "Configurator"; break;
            case em_haul_type_hotspot: str = "Hotspot"; break;
            default: str = NULL; break;
        }
        if (str == NULL) {
            break;
        }
        if (delim) {
            strcat(buf, delim);
        } else {
            delim = ",";
        }
        strcat(buf, str);
        ++cnt;
    }
}

bus_error_t dm_easy_mesh_ctrl_t::network_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, network_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::ssid_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, ssid_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::ssid_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, ssid_tget_inner);
}

/* Add/remove row request passed to the controller thread via bus_set_cb_fwd */
typedef struct {
    char        alias[EM_PROVISIONED_DPP_ALIAS_LEN + 1];
    uint32_t    instance;
} em_provisioned_dpp_row_req_t;

bus_error_t dm_easy_mesh_ctrl_t::provdpp_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, provdpp_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::provdpp_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, provdpp_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::provdpp_set(char *event_name, raw_data_t *p_data)
{
    return bus_set_cb_fwd(event_name, p_data, provdpp_set_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::provdpp_add_row(const char *table_name, const char *alias_name, uint32_t *instance_number)
{
    em_provisioned_dpp_row_req_t req;
    raw_data_t rd;
    bus_error_t rc;

    if ((table_name == NULL) || (instance_number == NULL)) {
        return bus_error_invalid_input;
    }
    memset(&req, 0, sizeof(req));
    if ((alias_name != NULL) && (alias_name[0] != '\0')) {
        if (strlen(alias_name) > EM_PROVISIONED_DPP_ALIAS_LEN) {
            return bus_error_invalid_input;
        }
        snprintf(req.alias, sizeof(req.alias), "%s", alias_name);
    }
    memset(&rd, 0, sizeof(rd));
    rd.data_type = bus_data_type_bytes;
    rd.raw_data.bytes = &req;
    rd.raw_data_len = sizeof(req);

    rc = bus_set_cb_fwd(const_cast<char *>(table_name), &rd, provdpp_add_row_inner);
    if (rc == bus_error_success) {
        *instance_number = req.instance;
    }
    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::provdpp_remove_row(const char *row_name)
{
    raw_data_t rd;

    if (row_name == NULL) {
        return bus_error_invalid_input;
    }
    memset(&rd, 0, sizeof(rd));
    return bus_set_cb_fwd(const_cast<char *>(row_name), &rd, provdpp_remove_row_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::device_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, device_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::device_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, device_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::policy_get(char *event_name, raw_data_t *p_data)
{
    em_printfout("Inside");
    return bus_get_cb_fwd(event_name, p_data, policy_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::radio_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, radio_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::radio_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, radio_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::rbhsta_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, rbhsta_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::rcaps_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, rcaps_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::wf6ap_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, wf6ap_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::wf6ap_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, wf6ap_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::wf7ap_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, wf7ap_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::wf7ap_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, wf7ap_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::curops_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, curops_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::curops_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, curops_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::capops_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, capops_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::capops_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, capops_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::bss_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, bss_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::bss_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, bss_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::sta_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, sta_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::sta_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, sta_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::unassocsta_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, unassocsta_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::unassocsta_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, unassocsta_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::apmld_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, apmld_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::apmld_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, apmld_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::ethif_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, ethif_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::ethif_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, ethif_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::apmldcfg_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, apmldcfg_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::apmldcfg_set(char *event_name, raw_data_t *p_data)
{
    return bus_set_cb_fwd(event_name, p_data, apmldcfg_set_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::affap_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, affap_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::affap_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, affap_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::stamld_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, stamld_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::stamld_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, stamld_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::wifi7caps_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, wifi7caps_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::stamldcfg_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, stamldcfg_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::affsta_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, affsta_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::affsta_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, affsta_tget_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::bstamld_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, bstamld_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::bstacfg_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, bstacfg_get_inner);
}

const char* dm_easy_mesh_ctrl_t::get_table_instance(const char *src, char *instance, size_t max_len, bool *is_num)
{
	char *dst = instance;
	size_t len = 0;

    if (src == NULL) {
        return NULL;
    }

    src = strstr(src, ".");

    if (src == NULL) {
        return NULL;
    }
    ++src;

	if (*src == '[') {
		*is_num = false;
		++src;
		while (*src && *src != ']' && ++len < max_len) {
			*dst++ = *src++;
		}
		*dst++ = 0;
        if (*src != ']' || src[1] != '.') {
            return NULL;
        }
        src += 2;

	} else {
		*is_num = true;
		while (*src && *src != '.' && ++len < max_len) {
			*dst++ = *src++;
		}
		*dst++ = 0;
        if (*src) {
            src++;
        }
	}

	return src;
}

bus_error_t dm_easy_mesh_ctrl_t::network_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    const char *name = event_name;
    const char *param;
    bus_error_t rc = bus_error_success;
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    em_string_t str_val = { 0 };
    if (strcmp(param, "ID") == 0) {
        strncpy(str_val, GLOBAL_NET_ID, sizeof(str_val) - 1);
        rc = dm_ctrl->raw_data_set(p_data, str_val);
    } else if (strcmp(param, "ControllerID") == 0) {
        dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
        dm_easy_mesh_t::macbytes_to_string(dm->get_controller_interface_mac(), str_val);
        rc = dm_ctrl->raw_data_set(p_data, str_val);
    } else if (strcmp(param, "ColocatedAgentID") == 0) {
        dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
        //get colocated agent mac address from m_network
        dm_network_t *net = dm->get_network();
        dm_easy_mesh_t::macbytes_to_string(net->get_colocated_agent_interface_mac(), str_val);
        rc = dm_ctrl->raw_data_set(p_data, str_val);
    } else if (strcmp(param, "TimeStamp") == 0) {
        dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
        dm_network_t *dm_network = dm->get_network();
        em_network_info_t *ni = dm_network->get_network_info();
        rc = dm_ctrl->raw_data_set(p_data, ni->timestamp);
    } else if (strcmp(param, "ProvisionedDPPNumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint32_t>(dm_ctrl->get_num_provisioned_dpp()));
    } else if (strcmp(param, "DeviceNumberOfEntries") == 0) {
        unsigned int dev_cnt = 0;
        dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
        while (dm != NULL) {
            if (dm->is_controller()) {
                dm = dm_ctrl->get_next_dm(dm);
                continue;
            }
            dm_device_t *dev = dm->get_device();
            if (dev != NULL) {
                em_device_info_t *di = dev->get_device_info();
                em_printfout("  ===>>> dev %d mac: %s", dev_cnt, util::mac_to_string(di->id.dev_mac).c_str());
                if (memcmp(di->id.dev_mac, ZERO_MAC_ADDR, sizeof(di->id.dev_mac)) != 0) {
                    em_printfout("  ===>>> dev %d mac: %s", dev_cnt, util::mac_to_string(di->id.dev_mac).c_str());
                    ++dev_cnt;
                }
            }
            dm = dm_ctrl->get_next_dm(dm);
        }
        rc = dm_ctrl->raw_data_set(p_data, dev_cnt);
    } else {
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::device_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char val_str[MAX_EM_BUFF_SZ] = { 0 };
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    if (strlen(name) < sizeof(DATAELEMS_NETWORK)) {
        return bus_error_invalid_input;
    }
    name += sizeof(DATAELEMS_NETWORK);
    if (strchr(name, '.') == NULL) {
        return bus_error_invalid_input;
    }
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        return bus_error_invalid_input;
    }
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    dm_device_t *dev = dm->get_device();
    if (dev == NULL) {
        em_printfout("NULL dev");
        return bus_error_invalid_input;
    }
    em_device_info_t *di = dev->get_device_info();
    if (memcmp(di->intf.mac, ZERO_MAC_ADDR, sizeof(di->intf.mac)) == 0) {
        em_printfout("NULL dev_info");
        return bus_error_invalid_input;
    }
    em_ieee_1905_security_cap_t *sec_cap = dm->get_ieee_1905_security_cap();
    if (sec_cap == NULL) {
        em_printfout("NULL sec_cap");
        return bus_error_invalid_input;
    }

    if (strcmp(param, "ID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->intf.mac);
    } else if (strcmp(param, "MultiAPCapabilities") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->multi_ap_cap);
    } else if (strcmp(param, "CollectionInterval") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->coll_interval);
    } else if (strcmp(param, "ReportUnsuccessfulAssociations") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->report_unsuccess_assocs);
    } else if (strcmp(param, "MaxReportingRate") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->max_reporting_rate);
    } else if (strcmp(param, "APMetricsReportingInterval") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->ap_metrics_reporting_interval);
    } else if (strcmp(param, "Manufacturer") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->manufacturer);
    } else if (strcmp(param, "SerialNumber") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->serial_number);
    } else if (strcmp(param, "ManufacturerModel") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->manufacturer_model);
    } else if (strcmp(param, "SoftwareVersion") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->software_ver);
    } else if (strcmp(param, "ExecutionEnv") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->exec_env);
    } else if (strcmp(param, "LocalSteeringDisallowedSTAList") == 0) {
        //rc = dm_ctrl->raw_data_set(p_data, );
    } else if (strcmp(param, "BTMSteeringDisallowedSTAList") == 0) {
        for (dm_policy_t *pi = dm->m_policy_map ? static_cast<dm_policy_t *>(hash_map_get_first(dm->m_policy_map)) : NULL;
             pi != NULL;
             pi = static_cast<dm_policy_t *>(hash_map_get_next(dm->m_policy_map, pi))) {
            if(pi->m_policy.id.type == em_policy_id_type_steering_btm) {
                size_t n = static_cast<size_t>(pi->m_policy.num_sta);
                if (n > EM_MAX_STA_PER_STEER_POLICY) {
                    n = EM_MAX_STA_PER_STEER_POLICY;
                }
                std::vector<em_short_string_t> BTMSteeringDisallowed(n);
                for (size_t index = 0; index < n; index++) {
			const std::string mac = util::mac_to_string(pi->m_policy.sta_mac[index]);
			std::snprintf(BTMSteeringDisallowed[index], sizeof(em_short_string_t), "%s", mac.c_str());
                }
                dm_ctrl->fill_comma_sep(BTMSteeringDisallowed.data(), static_cast<size_t>(n), val_str);
                rc = dm_ctrl->raw_data_set(p_data, val_str);
                break;
            }
        }
    } else if (strcmp(param, "MaxVIDs") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->max_vids);
    } else if (strcmp(param, "TrafficSeparationPolicy") == 0) {
        //rc = dm_ctrl->raw_data_set(p_data, );
    } else if (strcmp(param, "SSIDtoVIDMapping") == 0) {
        //rc = dm_ctrl->raw_data_set(p_data, );
    } else if (strcmp(param, "DSCPMap") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->dscp_map);
    } else if (strcmp(param, "MaxPrioritizationRules") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->max_pri_rules);
    } else if (strcmp(param, "CountryCode") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->country_code);
    } else if (strcmp(param, "PrioritizationSupport") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->prioritization_sup);
    } else if (strcmp(param, "ReportIndependentScans") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->report_ind_scans);
    } else if (strcmp(param, "TrafficSeparationAllowed") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->traffic_sep_allowed);
    } else if (strcmp(param, "ServicePrioritizationAllowed") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->svc_prio_allowed);
    } else if (strcmp(param, "DFSEnable") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->dfs_enable);
    } else if (strcmp(param, "MaxUnsuccessfulAssociationReportingRate") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->max_unsuccessful_assoc_report_rate);
    } else if (strcmp(param, "STASteeringState") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->sta_steer_state);
    } else if (strcmp(param, "CoordinatedCACAllowed") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->coord_cac_allowed);
    } else if (strcmp(param, "ControllerOperationMode") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->ctrl_operation_mode);
    } else if (strcmp(param, "BackhaulMACAddress") == 0) {
        if (memcmp(di->backhaul_mac.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) == 0) {
            rc = dm_ctrl->raw_data_set(p_data, "");
        } else {
            rc = dm_ctrl->raw_data_set(p_data, di->backhaul_mac.mac);
        }
    } else if (strcmp(param, "BackhaulDownMACAddress") == 0) {
        size_t n = static_cast<size_t>(di->num_backhaul_down_mac);
        if (n > EM_BACKHAUL_DOWNMAC_ADDR) {
            n = EM_BACKHAUL_DOWNMAC_ADDR;
        }
        std::vector<em_short_string_t> tmp(n);

        for (size_t i = 0; i < n; i++) {
            std::strncpy(tmp[i], di->backhaul_down_mac[i], sizeof(tmp[i]) - 1);
            tmp[i][sizeof(tmp[i]) - 1] = '\0';
        }
        dm_ctrl->fill_comma_sep(tmp.data(), n, val_str);
        rc = dm_ctrl->raw_data_set(p_data, val_str);
    } else if (strcmp(param, "BackhaulPHYRate") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->backhaul_phyrate);
    } else if (strcmp(param, "TrafficSeparationCapability") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->traffic_sep_cap);
    } else if (strcmp(param, "EasyConnectCapability") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->easy_conn_cap);
    } else if (strcmp(param, "TestCapabilities") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->test_cap);
    } else if (strcmp(param, "bSTAMLDMaxLinks") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->bstamld_maxlinks);
    } else if (strcmp(param, "MaxNumMLDs") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->max_nummlds);
    } else if (strcmp(param, "BackhaulALID") == 0) {
        if (memcmp(di->backhaul_mac.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) == 0) {
            rc = dm_ctrl->raw_data_set(p_data, "");
        } else {
            dm_device_t *bhdev = dm_ctrl->get_dm_dev(di->id.dev_mac, di->backhaul_mac.mac);
            if (bhdev == NULL) {
                rc = dm_ctrl->raw_data_set(p_data, "");
            } else {
                em_device_info_t *bhdi = bhdev->get_device_info();
                rc = dm_ctrl->raw_data_set(p_data, bhdi->id.dev_mac);
            }
        }
    } else if (strcmp(param, "TIDLinkMapping") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->tidlink_map);
    } else if (strcmp(param, "AssociatedSTAReportingInterval") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->assoc_sta_reporting_int);
    } else if (strcmp(param, "BackhaulMediaType") == 0) {
        if (memcmp(di->backhaul_mac.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) == 0) {
            rc = dm_ctrl->raw_data_set(p_data, di->backhaul_media_type);
        } else {
            rc = dm_ctrl->raw_data_set(p_data, WIFI_80211_VARIANT_AC);
        }
    } else if (strcmp(param, "RadioNumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, dm->get_num_radios());
    } else if (strcmp(param, "CACStatusNumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0U);
    } else if (strcmp(param, "BackhaulDownNumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->num_backhaul_down_mac);
    } else if (strcmp(param, "Uptime") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->uptime);
    } else if (strcmp(param, "Total") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->total_mem);
    } else if (strcmp(param, "Free") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->free_mem);
    } else if (strcmp(param, "Cached") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->cached_mem);
    } else if (strcmp(param, "CPUUsage") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->cpu_load);
    } else if (strcmp(param, "CPUTemperature") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, di->cpu_temp);
    } else if (strcmp(param, "InterfaceNumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, eth_num_ports(di));
    } else if (strcmp(param, "OnboardingProtocol") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, sec_cap ? sec_cap->onboarding_proto : 0);
    } else if (strcmp(param, "IntegrityAlgorithm") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, sec_cap ? sec_cap->integrity_algo : 0);
    } else if (strcmp(param, "EncryptionAlgorithm") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, sec_cap ? sec_cap->encryption_algo : 0);
    } else if (strcmp(param, "X_AIRTIES_BootID") == 0) {
        em_ext_device_info_t *edi = &di->extended_info;
        rc = dm_ctrl->raw_data_set(p_data, edi->received ? edi->boot_id : 0);
    } else if (strcmp(param, "X_AIRTIES_ClientID") == 0) {
        em_ext_device_info_t *edi = &di->extended_info;
        if (edi->received && edi->client_id_len) {
            rc = dm_ctrl->raw_data_set(p_data, edi->client_id);
        } else {
            rc = dm_ctrl->raw_data_set(p_data, "");
        }
    } else if (strcmp(param, "X_AIRTIES_ClientSecret") == 0) {
        em_ext_device_info_t *edi = &di->extended_info;
        if (edi->received && edi->client_secret_len) {
            rc = dm_ctrl->raw_data_set(p_data, edi->client_secret);
        } else {
            rc = dm_ctrl->raw_data_set(p_data, "");
        }
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::device_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *root = event_name;
    char path[512] = { 0 };
    char val_str[MAX_EM_BUFF_SZ] = { 0 };
    bus_data_prop_t *property = NULL;
    bus_error_t rc = bus_error_success;

    if (!event_name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(event_name + (strlen(event_name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
    if (dm == NULL) {
        em_printfout("data model is NULL\n");
        return bus_error_invalid_input;
    }

    ethif_depth_cache_t eth_depth_cache;

    /* Calculate device count */
    unsigned int device_cnt = 0;
    int max_id = 0;
    while (dm != NULL) {
        if (dm->is_controller()) {
            dm = dm_ctrl->get_next_dm(dm);
            continue;
        }
        if (dm->get_id() < 0) {
            dm = dm_ctrl->get_next_dm(dm);
            continue;
        }
        dm_device_t *dev = dm->get_device();
        if (dev == NULL) {
            dm = dm_ctrl->get_next_dm(dm);
            continue;
        }
        em_device_info_t *di = dev->get_device_info();
        if (memcmp(di->id.dev_mac, ZERO_MAC_ADDR, sizeof(di->id.dev_mac)) == 0) {
            dm = dm_ctrl->get_next_dm(dm);
            continue;
        }
        if (dm->get_id() > max_id) {
            max_id = dm->get_id();
        }
        ++device_cnt;
        dm = dm_ctrl->get_next_dm(dm);
    }

    /* Iterate according to dm id */
    for (unsigned int idx = 1, cnt = 0; cnt < device_cnt && idx <= static_cast<unsigned int>(max_id); idx++) {
        dm = dm_ctrl->get_first_dm();
        do {
            if (dm && (dm->get_id() == static_cast<int>(idx))) {
                break;
            }
            dm = dm_ctrl->get_next_dm(dm);
        } while (dm != NULL);
        if (dm == NULL) {
            continue;
        }

	if (dm->is_controller()) {
            continue;
        }

        dm_device_t *dev = dm->get_device();
        if (dev == NULL) {
            continue;
        }

        em_device_info_t *di = dev->get_device_info();
        if (memcmp(di->id.dev_mac, ZERO_MAC_ADDR, sizeof(di->id.dev_mac)) == 0) {
            continue;
        }
        ++cnt;

        em_ieee_1905_security_cap_t *sec_cap = dm->get_ieee_1905_security_cap();

        dm_ctrl->property_append_tail(&property, root, idx, "ID", di->id.dev_mac);
        dm_ctrl->property_append_tail(&property, root, idx, "Manufacturer", di->manufacturer);
        dm_ctrl->property_append_tail(&property, root, idx, "SerialNumber", di->serial_number);
        dm_ctrl->property_append_tail(&property, root, idx, "ManufacturerModel", di->manufacturer_model);
        dm_ctrl->property_append_tail(&property, root, idx, "SoftwareVersion", di->software_ver);
        dm_ctrl->property_append_tail(&property, root, idx, "ExecutionEnv", di->exec_env);
        dm_ctrl->property_append_tail(&property, root, idx, "CountryCode", di->country_code);
        if (memcmp(di->backhaul_mac.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) == 0) {
            dm_ctrl->property_append_tail(&property, root, idx, "BackhaulMACAddress", "");
        } else {
            dm_ctrl->property_append_tail(&property, root, idx, "BackhaulMACAddress", di->backhaul_mac.mac);
        }
        const size_t n = static_cast<size_t>(di->num_backhaul_down_mac);
        std::vector<em_short_string_t> tmp(n);

        for (size_t i = 0; i < n; i++) {
            std::strncpy(tmp[i], di->backhaul_down_mac[i], sizeof(tmp[i]) - 1);
            tmp[i][sizeof(tmp[i]) - 1] = '\0';
        }
        dm_ctrl->fill_comma_sep(tmp.data(), n, val_str);
        dm_ctrl->property_append_tail(&property, root, idx, "BackhaulDownMACAddress", val_str);
        if (memcmp(di->backhaul_mac.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) == 0) {
            dm_ctrl->property_append_tail(&property, root, idx, "BackhaulALID", "");
        } else {
            dm_device_t *bhdev = dm_ctrl->get_dm_dev(di->id.dev_mac, di->backhaul_mac.mac);
            if (bhdev == NULL) {
                dm_ctrl->property_append_tail(&property, root, idx, "BackhaulALID", "");
            } else {
                em_device_info_t *bhdi = bhdev->get_device_info();
                dm_ctrl->property_append_tail(&property, root, idx, "BackhaulALID", bhdi->id.dev_mac);
            }
        }
        if (memcmp(di->backhaul_mac.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) == 0) {
            dm_ctrl->property_append_tail(&property, root, idx, "BackhaulMediaType", di->backhaul_media_type);
        } else {
            dm_ctrl->property_append_tail(&property, root, idx, "BackhaulMediaType", WIFI_80211_VARIANT_AC);
        }
        dm_ctrl->property_append_tail(&property, root, idx, "RadioNumberOfEntries", dm->get_num_radios());
        dm_ctrl->property_append_tail(&property, root, idx, "CACStatusNumberOfEntries", 0U);
        dm_ctrl->property_append_tail(&property, root, idx, "BackhaulDownNumberOfEntries", di->num_backhaul_down_mac);
        dm_ctrl->property_append_tail(&property, root, idx, "OnboardingProtocol", sec_cap ? sec_cap->onboarding_proto : 0);
        dm_ctrl->property_append_tail(&property, root, idx, "IntegrityAlgorithm", sec_cap ? sec_cap->integrity_algo : 0);
        dm_ctrl->property_append_tail(&property, root, idx, "EncryptionAlgorithm", sec_cap ? sec_cap->encryption_algo : 0);
        dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_DeviceInfo.Uptime", di->uptime);
        dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_DeviceInfo.MemoryStatus.Total", di->total_mem);
        dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_DeviceInfo.MemoryStatus.Free", di->free_mem);
        dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_DeviceInfo.MemoryStatus.Cached", di->cached_mem);
        dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_DeviceInfo.ProcessStatus.CPUUsage", di->cpu_load);
        dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_DeviceInfo.ProcessStatus.CPUTemperature", di->cpu_temp);

        em_ext_device_info_t *edi = &di->extended_info;
        dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_BootID", edi->received ? edi->boot_id : 0);
        if (edi->received && edi->client_id_len) {
            dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_ClientID", edi->client_id);
        } else {
            dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_ClientID", "");
        }
        if (edi->received && edi->client_secret_len) {
            dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_ClientSecret", edi->client_secret);
        } else {
            dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_ClientSecret", "");
        }

        eth_snapshot_t eth_snap;
        eth_take_snapshot(di, &eth_snap);
        dm_ctrl->property_append_tail(&property, root, idx, "X_AIRTIES_Ethernet.InterfaceNumberOfEntries", static_cast<uint32_t>(eth_snap.num_ports));
        snprintf(path, sizeof(path) - 1, "%s%d.X_AIRTIES_Ethernet.Interface.", root, idx);
        eth_append_rows(path, &eth_snap, dm->get_agent_al_interface_mac(), 0, 0, 0, &property, eth_depth_cache);

        snprintf(path, sizeof(path) - 1, "%s%d.Radio.", root, idx);
        dm_ctrl->radio_tget_params(dm, path, &property);

        snprintf(path, sizeof(path) - 1, "%s%d.APMLD.", root, idx);
        dm_ctrl->apmld_tget_params(dm, path, &property);

        if (dm->is_bsta_mld_present()) {
            char maclist_str[MAX_MACLIST_STRLEN] = { 0 };
            mac_address_t maclist[MAX_MACLIST_ITEMS];
            em_bsta_mld_info_t &bsmi = dm->get_bsta_mld_info();
            dm_ctrl->property_append_tail(&property, root, idx, "bSTAMLD.MLDMACAddress", bsmi.mac_addr_valid ? bsmi.mac_addr : ZERO_MAC_ADDR);
            dm_ctrl->property_append_tail(&property, root, idx, "bSTAMLD.BSSID", bsmi.ap_mld_mac_addr_valid ? bsmi.ap_mld_mac_addr : ZERO_MAC_ADDR);
            if (bsmi.num_affiliated_bsta) {
                for (unsigned int i = 0; i < bsmi.num_affiliated_bsta && i < MAX_MACLIST_ITEMS; i++) {
                    memcpy(maclist[i], bsmi.affiliated_bsta[i].mac_addr, sizeof(mac_address_t));
                }
                dm_easy_mesh_t::maclist_to_string(maclist, bsmi.num_affiliated_bsta, maclist_str, sizeof(maclist_str));
            }
            dm_ctrl->property_append_tail(&property, root, idx, "bSTAMLD.AffiliatedbSTAList", maclist_str);
            dm_ctrl->property_append_tail(&property, root, idx, "bSTAMLD.bSTAMLDConfig.EMLMREnabled", bsmi.emlmr);
            dm_ctrl->property_append_tail(&property, root, idx, "bSTAMLD.bSTAMLDConfig.EMLSREnabled", bsmi.emlsr);
            dm_ctrl->property_append_tail(&property, root, idx, "bSTAMLD.bSTAMLDConfig.STREnabled", bsmi.str);
            dm_ctrl->property_append_tail(&property, root, idx, "bSTAMLD.bSTAMLDConfig.NSTREnabled", bsmi.nstr);
        }
    }

    if (property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::policy_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc = bus_error_success;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    em_printfout("num_policy:%u", dm->get_num_policy());
    if (dm->m_policy_map == NULL) {
        em_printfout("policy_map is NULL");
        return bus_error_invalid_input;
    }
    dm_policy_t *pi = NULL;
    for (dm_policy_t *p = static_cast<dm_policy_t *>(hash_map_get_first(dm->m_policy_map));
         p != NULL;
         p = static_cast<dm_policy_t *>(hash_map_get_next(dm->m_policy_map, p))) {
        if (p->m_policy.id.type == em_policy_id_type_default_8021q_settings) {
            pi = p;
            break;
        }
    }

    if(pi == NULL) {
        em_printfout("policy is NULL");
        return bus_error_invalid_input;
    }
    em_8021q_settings_policy_t *policy = &pi->m_policy.def_8021q_settings;

    if (strcmp(param, "PrimaryVID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, policy->primary_vid);
    } else if (strcmp(param, "DefaultPCP") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, policy->default_pcp);
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::ssid_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    char val_str[MAX_EM_BUFF_SZ] = { 0 };
    unsigned int ssid_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    ssid_instance = is_num ? static_cast<unsigned int>(atoi(instance)) : 0;

    dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
    if (dm == NULL) {
        dm = dm_ctrl->get_next_dm(dm);
    }

    if (ssid_instance > dm->get_num_network_ssid()) {
        return bus_error_invalid_input;
    }

    dm_network_ssid_t *ssid = dm->get_network_ssid(ssid_instance - 1);
    if (ssid == NULL) {
        return bus_error_invalid_input;
    }
    em_network_ssid_info_t *si = ssid->get_network_ssid_info();

    if (strcmp(param, "SSID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->ssid);
    } else if (strcmp(param, "Band") == 0) {
        dm_ctrl->fill_comma_sep(si->band, std::min(static_cast<size_t>(si->num_bands), ARRAY_SIZE(si->band)), val_str);
        rc = dm_ctrl->raw_data_set(p_data, val_str);
    } else if (strcmp(param, "Enable") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->enable);
    } else if (strcmp(param, "AKMsAllowed") == 0) {
        dm_ctrl->fill_comma_sep(si->akm, std::min(static_cast<size_t>(si->num_akms), ARRAY_SIZE(si->akm)), val_str);
        rc = dm_ctrl->raw_data_set(p_data, val_str);
    } else if (strcmp(param, "SuiteSelector") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->suite_select);
    } else if (strcmp(param, "AdvertisementEnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->advertisement);
    } else if (strcmp(param, "MFPConfig") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->mfp);
    } else if (strcmp(param, "MobilityDomain") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->mobility_domain);
    } else if (strcmp(param, "HaulType") == 0) {
        dm_ctrl->fill_haul_type(si->haul_type, si->num_hauls, val_str);
        rc = dm_ctrl->raw_data_set(p_data, val_str);
    } else if (strcmp(param, "AuthType") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->auth_type);
    } else if (strcmp(param, "VLANID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->vlan_id);
    } else {
        em_printfout("Invalid param: %s\n", param);
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::ssid_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    const char *root = event_name;
    char val_str[MAX_EM_BUFF_SZ] = { 0 };
    bus_data_prop_t *property = NULL;

    if (*(event_name + (strlen(event_name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
    if (dm == NULL) {
        dm = dm_ctrl->get_next_dm(dm);
    }

    for (unsigned int idx = 1; idx <= dm->get_num_network_ssid(); idx++) {
        dm_network_ssid_t *ssid = dm->get_network_ssid(idx - 1);
        if (ssid == NULL) {
            em_printfout("SSID is NULL");
            continue;
        }
        em_network_ssid_info_t *si = ssid->get_network_ssid_info();

        dm_ctrl->property_append_tail(&property, root, idx, "SSID", si->ssid);
        memset(val_str, 0, sizeof(val_str));
        dm_ctrl->fill_comma_sep(si->band, std::min(static_cast<size_t>(si->num_bands), ARRAY_SIZE(si->band)), val_str);
        dm_ctrl->property_append_tail(&property, root, idx, "Band", val_str);
        dm_ctrl->property_append_tail(&property, root, idx, "Enable", si->enable);
        memset(val_str, 0, sizeof(val_str));
        dm_ctrl->fill_comma_sep(si->akm, std::min(static_cast<size_t>(si->num_akms), ARRAY_SIZE(si->akm)), val_str);
        dm_ctrl->property_append_tail(&property, root, idx, "AKMsAllowed", val_str);
        dm_ctrl->property_append_tail(&property, root, idx, "SuiteSelector", si->suite_select);
        dm_ctrl->property_append_tail(&property, root, idx, "AdvertisementEnabled", si->advertisement);
        dm_ctrl->property_append_tail(&property, root, idx, "MFPConfig", si->mfp);
        dm_ctrl->property_append_tail(&property, root, idx, "MobilityDomain", si->mobility_domain);
        memset(val_str, 0, sizeof(val_str));
        dm_ctrl->fill_haul_type(si->haul_type, si->num_hauls, val_str);
        dm_ctrl->property_append_tail(&property, root, idx, "HaulType", val_str);
        dm_ctrl->property_append_tail(&property, root, idx, "AuthType", si->auth_type);
        dm_ctrl->property_append_tail(&property, root, idx, "VLANID", si->vlan_id);
    }

    if (property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return bus_error_success;
}

/* ProvisionedDPP helpers */
static bool provdpp_alias_valid(const char *alias)
{
    size_t len = (alias != NULL) ? strlen(alias) : 0;

    if ((len == 0) || (len > EM_PROVISIONED_DPP_ALIAS_LEN) || !isalpha(static_cast<unsigned char>(alias[0]))) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if ((alias[i] < 0x21) || (alias[i] > 0x7e)) {
            return false;
        }
    }
    return true;
}

/* Syntax check per Easy Connect 5.2.1 (dpp-qr): "DPP:" ... "K:" ... ";;".
 * Full decode is done by dm_dpp_t::decode() when start_dpp is processed. */
static bool provdpp_uri_valid(const char *uri)
{
    size_t len = (uri != NULL) ? strlen(uri) : 0;

    if ((len < 8) || (len > EM_PROVISIONED_DPP_URI_LEN)) {
        return false;
    }
    if ((strncmp(uri, "DPP:", 4) != 0) || (strcmp(uri + len - 2, ";;") != 0)) {
        return false;
    }
    if ((strncmp(uri + 4, "K:", 2) != 0) && (strstr(uri, ";K:") == NULL)) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if ((uri[i] < 0x20) || (uri[i] > 0x7e)) {
            return false;
        }
    }
    return true;
}

/* Bus string value -> NUL terminated, trimmed buffer */
static bool provdpp_copy_string(const raw_data_t *p_data, char *out, size_t out_len)
{
    if ((p_data == NULL) || (p_data->data_type != bus_data_type_string) || (p_data->raw_data.bytes == NULL)) {
        return false;
    }
    const char *src = static_cast<const char *>(p_data->raw_data.bytes);
    size_t len = strnlen(src, p_data->raw_data_len);
    while ((len > 0) && isspace(static_cast<unsigned char>(*src))) {
        src++;
        len--;
    }
    while ((len > 0) && isspace(static_cast<unsigned char>(src[len - 1]))) {
        len--;
    }
    if (len >= out_len) {
        return false;
    }
    memcpy(out, src, len);
    out[len] = '\0';
    return true;
}

unsigned int dm_easy_mesh_ctrl_t::get_num_provisioned_dpp()
{
    unsigned int num = 0;

    for (unsigned int i = 0; i < EM_MAX_PROVISIONED_DPP; i++) {
        if (m_provisioned_dpp[i].in_use) {
            num++;
        }
    }
    return num;
}

em_provisioned_dpp_info_t *dm_easy_mesh_ctrl_t::find_provisioned_dpp(uint32_t instance)
{
    for (unsigned int i = 0; i < EM_MAX_PROVISIONED_DPP; i++) {
        if (m_provisioned_dpp[i].in_use && (m_provisioned_dpp[i].instance == instance)) {
            return &m_provisioned_dpp[i];
        }
    }
    return NULL;
}

/* Queue the same bus event as the CLI "start_dpp" command: {"URI": "<uri>"} */
void dm_easy_mesh_ctrl_t::start_provisioned_dpp(em_provisioned_dpp_info_t *entry)
{
    cJSON *obj;
    char *json;

    if ((entry == NULL) || (entry->dpp_uri[0] == '\0')) {
        return;
    }
    obj = cJSON_CreateObject();
    if (obj == NULL) {
        return;
    }
    cJSON_AddStringToObject(obj, "URI", entry->dpp_uri);
    json = cJSON_PrintUnformatted(obj);
    cJSON_Delete(obj);
    if (json == NULL) {
        return;
    }

    em_printfout("ProvisionedDPP.%u (%s): start DPP onboarding, URI: %s", entry->instance, entry->alias, entry->dpp_uri);
    em_ctrl_t::get_em_ctrl_instance()->io_process(em_bus_event_type_start_dpp, json,
        static_cast<unsigned int>(strlen(json) + 1), NULL);
    cJSON_free(json);
}

void dm_easy_mesh_ctrl_t::resume_provisioned_dpp()
{
    for (unsigned int i = 0; i < EM_MAX_PROVISIONED_DPP; i++) {
        if (m_provisioned_dpp[i].in_use && (m_provisioned_dpp[i].dpp_uri[0] != '\0')) {
            start_provisioned_dpp(&m_provisioned_dpp[i]);
        }
    }
}

/* Persist: [{"Instance":1,"Alias":"..","DPPURI":".."}, ...] */
void dm_easy_mesh_ctrl_t::save_provisioned_dpp()
{
    cJSON *arr, *obj;
    char *json;
    FILE *fp;
    char tmp_file[256];
    bool ok;

    if ((arr = cJSON_CreateArray()) == NULL) {
        return;
    }
    for (unsigned int i = 0; i < EM_MAX_PROVISIONED_DPP; i++) {
        if (m_provisioned_dpp[i].in_use == false) {
            continue;
        }
        if ((obj = cJSON_CreateObject()) == NULL) {
            continue;
        }
        cJSON_AddNumberToObject(obj, "Instance", m_provisioned_dpp[i].instance);
        cJSON_AddStringToObject(obj, "Alias", m_provisioned_dpp[i].alias);
        cJSON_AddStringToObject(obj, "DPPURI", m_provisioned_dpp[i].dpp_uri);
        cJSON_AddItemToArray(arr, obj);
    }
    json = cJSON_Print(arr);
    cJSON_Delete(arr);
    if (json == NULL) {
        return;
    }

    snprintf(tmp_file, sizeof(tmp_file), "%s.tmp", TR181_PROVDPP_STORE_FILE);
    if ((fp = fopen(tmp_file, "w")) == NULL) {
        em_printfout("ProvisionedDPP: cannot open %s", tmp_file);
        cJSON_free(json);
        return;
    }
    ok = (fputs(json, fp) >= 0);
    ok = (fclose(fp) == 0) && ok;
    if (ok && (rename(tmp_file, TR181_PROVDPP_STORE_FILE) == 0)) {
        em_printfout("ProvisionedDPP: saved %u entries to %s", get_num_provisioned_dpp(), TR181_PROVDPP_STORE_FILE);
    } else {
        em_printfout("ProvisionedDPP: failed to save %s", TR181_PROVDPP_STORE_FILE);
        remove(tmp_file);
    }
    cJSON_free(json);
}

/* Called once at init, after the data elements are registered */
void dm_easy_mesh_ctrl_t::load_provisioned_dpp()
{
    char buff[(EM_PROVISIONED_DPP_URI_LEN + 256) * EM_MAX_PROVISIONED_DPP];
    cJSON *arr, *obj, *ji, *ja, *ju;
    unsigned int idx = 0;
    size_t len;
    FILE *fp;

    if ((fp = fopen(TR181_PROVDPP_STORE_FILE, "r")) == NULL) {
        return;
    }
    len = fread(buff, 1, sizeof(buff) - 1, fp);
    fclose(fp);
    buff[len] = '\0';

    if ((arr = cJSON_Parse(buff)) == NULL) {
        em_printfout("ProvisionedDPP: invalid %s", TR181_PROVDPP_STORE_FILE);
        return;
    }
    cJSON_ArrayForEach(obj, arr) {
        if (idx >= EM_MAX_PROVISIONED_DPP) {
            break;
        }
        ji = cJSON_GetObjectItem(obj, "Instance");
        ja = cJSON_GetObjectItem(obj, "Alias");
        ju = cJSON_GetObjectItem(obj, "DPPURI");
        if (!cJSON_IsNumber(ji) || (ji->valuedouble < 1) || !cJSON_IsString(ja) ||
            !provdpp_alias_valid(ja->valuestring)) {
            continue;
        }
        uint32_t inst = static_cast<uint32_t>(ji->valuedouble);
        if (find_provisioned_dpp(inst) != NULL) {
            continue;
        }
        em_provisioned_dpp_info_t *entry = &m_provisioned_dpp[idx];
        memset(entry, 0, sizeof(*entry));
        entry->instance = inst;
        snprintf(entry->alias, sizeof(entry->alias), "%s", ja->valuestring);
        if (cJSON_IsString(ju) && provdpp_uri_valid(ju->valuestring)) {
            snprintf(entry->dpp_uri, sizeof(entry->dpp_uri), "%s", ju->valuestring);
        }
        if (get_bus_descriptor()->bus_reg_table_row_fn(get_bus_hdl(), DE_PROVDPP_ROW_PREFIX,
                inst, entry->alias) != bus_error_success) {
            em_printfout("ProvisionedDPP: failed to restore row %u", inst);
            continue;
        }
        entry->in_use = true;
        if (inst >= m_provisioned_dpp_next_inst) {
            m_provisioned_dpp_next_inst = inst + 1;
        }
        idx++;
    }
    cJSON_Delete(arr);
    em_printfout("ProvisionedDPP: restored %u entries from %s", idx, TR181_PROVDPP_STORE_FILE);
}

bus_error_t dm_easy_mesh_ctrl_t::provdpp_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (!is_num) {
        return bus_error_invalid_input;
    }

    em_provisioned_dpp_info_t *entry = dm_ctrl->find_provisioned_dpp(static_cast<uint32_t>(atoi(instance)));
    if (entry == NULL) {
        return bus_error_destination_not_found;
    }

    if (strcmp(param, "Alias") == 0) {
        return dm_ctrl->raw_data_set(p_data, entry->alias);
    } else if (strcmp(param, "DPPURI") == 0) {
        return dm_ctrl->raw_data_set(p_data, entry->dpp_uri);
    }

    em_printfout("Invalid param: %s", param);
    return bus_error_invalid_input;
}

bus_error_t dm_easy_mesh_ctrl_t::provdpp_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *root = event_name;
    bus_data_prop_t *property = NULL;

    if (*(event_name + (strlen(event_name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    for (unsigned int i = 0; i < EM_MAX_PROVISIONED_DPP; i++) {
        em_provisioned_dpp_info_t *entry = &dm_ctrl->m_provisioned_dpp[i];
        if (entry->in_use == false) {
            continue;
        }
        dm_ctrl->property_append_tail(&property, root, entry->instance, "Alias", entry->alias);
        dm_ctrl->property_append_tail(&property, root, entry->instance, "DPPURI", entry->dpp_uri);
    }

    if (property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return bus_error_success;
}

bus_error_t dm_easy_mesh_ctrl_t::provdpp_set_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (!is_num) {
        return bus_error_invalid_input;
    }

    em_provisioned_dpp_info_t *entry = dm_ctrl->find_provisioned_dpp(static_cast<uint32_t>(atoi(instance)));
    if (entry == NULL) {
        return bus_error_destination_not_found;
    }

    if (strcmp(param, "Alias") == 0) {
        char alias[EM_PROVISIONED_DPP_ALIAS_LEN + 1] = { 0 };
        if (!provdpp_copy_string(p_data, alias, sizeof(alias)) || !provdpp_alias_valid(alias)) {
            em_printfout("ProvisionedDPP.%u: invalid Alias", entry->instance);
            return bus_error_invalid_input;
        }
        if (strcmp(alias, entry->alias) == 0) {
            return bus_error_success;
        }
        /* Alias is immutable once it has been assigned */
        em_printfout("ProvisionedDPP.%u: Alias is immutable (%s)", entry->instance, entry->alias);
        return bus_error_invalid_operation;
    } else if (strcmp(param, "DPPURI") == 0) {
        char uri[EM_PROVISIONED_DPP_URI_LEN + 1] = { 0 };
        if (!provdpp_copy_string(p_data, uri, sizeof(uri)) || !provdpp_uri_valid(uri)) {
            em_printfout("ProvisionedDPP.%u: invalid DPPURI", entry->instance);
            return bus_error_invalid_input;
        }
        snprintf(entry->dpp_uri, sizeof(entry->dpp_uri), "%s", uri);
        dm_ctrl->save_provisioned_dpp();
        dm_ctrl->start_provisioned_dpp(entry);
        return bus_error_success;
    }

    em_printfout("Invalid param: %s", param);
    return bus_error_invalid_input;
}

bus_error_t dm_easy_mesh_ctrl_t::provdpp_add_row_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) event_name;
    (void) user_data;
    em_provisioned_dpp_info_t *entry = NULL;

    if (!p_data || (p_data->raw_data.bytes == NULL) || (p_data->raw_data_len != sizeof(em_provisioned_dpp_row_req_t))) {
        return bus_error_invalid_input;
    }
    em_provisioned_dpp_row_req_t *req = static_cast<em_provisioned_dpp_row_req_t *>(p_data->raw_data.bytes);
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    for (unsigned int i = 0; i < EM_MAX_PROVISIONED_DPP; i++) {
        if (dm_ctrl->m_provisioned_dpp[i].in_use == false) {
            entry = &dm_ctrl->m_provisioned_dpp[i];
            break;
        }
    }
    if (entry == NULL) {
        em_printfout("ProvisionedDPP: table full (%d)", EM_MAX_PROVISIONED_DPP);
        return bus_error_out_of_resources;
    }

    uint32_t inst = dm_ctrl->m_provisioned_dpp_next_inst;
    while (dm_ctrl->find_provisioned_dpp(inst) != NULL) {
        inst++;
    }

    char alias[EM_PROVISIONED_DPP_ALIAS_LEN + 1] = { 0 };
    if (req->alias[0] != '\0') {
        snprintf(alias, sizeof(alias), "%s", req->alias);
    } else {
        /* Not assigned by the caller: "cpe-" prefix */
        snprintf(alias, sizeof(alias), "cpe-ProvisionedDPP-%u", inst);
    }
    if (!provdpp_alias_valid(alias)) {
        em_printfout("ProvisionedDPP: invalid Alias '%s'", alias);
        return bus_error_invalid_input;
    }
    for (unsigned int i = 0; i < EM_MAX_PROVISIONED_DPP; i++) {
        if (dm_ctrl->m_provisioned_dpp[i].in_use && (strcmp(dm_ctrl->m_provisioned_dpp[i].alias, alias) == 0)) {
            em_printfout("ProvisionedDPP: duplicate Alias '%s'", alias);
            return bus_error_invalid_input;
        }
    }

    memset(entry, 0, sizeof(*entry));
    entry->in_use = true;
    entry->instance = inst;
    snprintf(entry->alias, sizeof(entry->alias), "%s", alias);
    dm_ctrl->m_provisioned_dpp_next_inst = inst + 1;
    dm_ctrl->save_provisioned_dpp();

    req->instance = inst;
    em_printfout("ProvisionedDPP: added row %u (Alias %s)", inst, entry->alias);
    return bus_error_success;
}

bus_error_t dm_easy_mesh_ctrl_t::provdpp_remove_row_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) p_data;
    (void) user_data;
    const char *name = event_name;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;

    if (!name) {
        return bus_error_invalid_input;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (!is_num) {
        return bus_error_invalid_input;
    }

    em_provisioned_dpp_info_t *entry = dm_ctrl->find_provisioned_dpp(static_cast<uint32_t>(atoi(instance)));
    if (entry == NULL) {
        return bus_error_destination_not_found;
    }
    em_printfout("ProvisionedDPP: removed row %u (Alias %s)", entry->instance, entry->alias);
    /* An onboarding already started for this URI is not cancelled:
     * the controller has no "stop DPP" event. */
    memset(entry, 0, sizeof(*entry));
    dm_ctrl->save_provisioned_dpp();
    return bus_error_success;
}

char* dm_easy_mesh_ctrl_t::get_ht_caps_str(em_ap_ht_cap_t *ht, char *buf, size_t buf_len)
{
    uint8_t data;

    uint8_t tx_streams = ht->max_sprt_tx_streams ? ht->max_sprt_tx_streams - 1 : 0;
    uint8_t rx_streams = ht->max_sprt_rx_streams ? ht->max_sprt_rx_streams - 1 : 0;

    /* Prepare data */
    data  = static_cast<uint8_t>((tx_streams) << 6);
    data |= static_cast<uint8_t>((rx_streams) << 4);
    data |= static_cast<uint8_t>(ht->gi_sprt_20mhz << 3);
    data |= static_cast<uint8_t>(ht->gi_sprt_40mhz << 2);
    data |= static_cast<uint8_t>(ht->ht_sprt_40mhz << 1);

    /* HTCapabilities is a base64 encoded octet string per TR-181 DataElements. */
    std::string encoded = em_crypto_t::base64_encode(&data, sizeof(data));
    snprintf(buf, buf_len, "%s", encoded.c_str());
    return buf;
}

char* dm_easy_mesh_ctrl_t::get_vht_caps_str(em_ap_vht_cap_t *vht, char *buf, size_t buf_len)
{
    uint8_t data[6] = {0};

    uint8_t tx_streams = vht->max_sprt_tx_streams ? vht->max_sprt_tx_streams - 1 : 0;
    uint8_t rx_streams = vht->max_sprt_rx_streams ? vht->max_sprt_rx_streams - 1 : 0;

    /* Prepare data */
    data[0] = static_cast<uint8_t>(vht->sprt_tx_mcs >> 8);
    data[1] = static_cast<uint8_t>(vht->sprt_tx_mcs & 0xff);
    data[2] = static_cast<uint8_t>(vht->sprt_rx_mcs >> 8);
    data[3] = static_cast<uint8_t>(vht->sprt_rx_mcs & 0xff);
    data[4] = static_cast<uint8_t>(tx_streams << 5);
    data[4] |= static_cast<uint8_t>(rx_streams << 2);
    data[4] |= static_cast<uint8_t>(vht->gi_sprt_80mhz << 1);
    data[4] |= static_cast<uint8_t>(vht->gi_sprt_160mhz);
    data[5] = static_cast<uint8_t>(vht->sprt_80_80_mhz << 7);
    data[5] |= static_cast<uint8_t>(vht->sprt_160mhz << 6);
    data[5] |= static_cast<uint8_t>(vht->su_beamformer_cap << 5);
    data[5] |= static_cast<uint8_t>(vht->mu_beamformer_cap << 4);

    /* VHTCapabilities is a base64 encoded octet string per TR-181 DataElements. */
    std::string encoded = em_crypto_t::base64_encode(data, sizeof(data));
    snprintf(buf, buf_len, "%s", encoded.c_str());

    return buf;
}

char* dm_easy_mesh_ctrl_t::get_he_mcsnss_str(const em_wifi6_role_wire_t *role, char *buf, size_t buf_len)
{
    uint8_t data[MAX_MCS * EM_MIN_HE_MCS_LEN];
    unsigned int num_maps = role->role_head.mcs_nss_num / EM_MIN_HE_MCS_LEN;
    unsigned int len = 0;

    buf[0] = '\0';
    if (num_maps > MAX_MCS) {
        num_maps = MAX_MCS;
    }

    /* Supported HE-MCS And NSS Set: Rx then Tx HE-MCS Map of every width, least significant octet first */
    for (unsigned int j = 0; j < num_maps; j++) {
        data[len++] = static_cast<uint8_t>(role->sprt_tx_rx_mcs[j].rx_he_mcs & 0xff);
        data[len++] = static_cast<uint8_t>(role->sprt_tx_rx_mcs[j].rx_he_mcs >> 8);
        data[len++] = static_cast<uint8_t>(role->sprt_tx_rx_mcs[j].tx_he_mcs & 0xff);
        data[len++] = static_cast<uint8_t>(role->sprt_tx_rx_mcs[j].tx_he_mcs >> 8);
    }
    if (len == 0) {
        return buf;
    }

    /* MCSNSS is a base64 encoded octet string per TR-181 DataElements. */
    std::string encoded = em_crypto_t::base64_encode(data, len);
    snprintf(buf, buf_len, "%s", encoded.c_str());

    return buf;
}

char* dm_easy_mesh_ctrl_t::get_sta_ht_caps_str(char *ht_cap_hex, char *buf, size_t buf_len)
{
    unsigned char ie[32] = {0};
    unsigned int hex_len;
    unsigned short cap_info;
    uint8_t data = 0, rx_nss = 1, tx_nss;
    unsigned int i;

    buf[0] = '\0';
    if ((ht_cap_hex == NULL) || (ht_cap_hex[0] == '\0')) {
        return buf;
    }
    hex_len = static_cast<unsigned int>(strlen(ht_cap_hex));
    if ((hex_len < 32) || (hex_len & 1) || (hex_len > 2 * sizeof(ie)) ||
        (dm_easy_mesh_t::unhex(hex_len, ht_cap_hex, sizeof(ie), ie) == NULL)) {
        return buf;
    }

    cap_info = static_cast<unsigned short>(ie[0] | (ie[1] << 8));

    /* Supported MCS Set (offset 3): one rx bitmask byte per spatial stream */
    for (i = 0; i < 4; i++) {
        if (ie[3 + i] != 0) {
            rx_nss = static_cast<uint8_t>(i + 1);
        }
    }
    tx_nss = rx_nss;
    /* Tx MCS Set Defined + Tx Rx MCS Set Not Equal -> explicit max Tx NSS */
    if ((ie[15] & 0x01) && (ie[15] & 0x02)) {
        tx_nss = static_cast<uint8_t>(((ie[15] >> 2) & 0x03) + 1);
    }

    data  = static_cast<uint8_t>(((tx_nss - 1) & 0x03) << 6);
    data |= static_cast<uint8_t>(((rx_nss - 1) & 0x03) << 4);
    data |= static_cast<uint8_t>(((cap_info >> 5) & 1) << 3); /* SGI 20 MHz */
    data |= static_cast<uint8_t>(((cap_info >> 6) & 1) << 2); /* SGI 40 MHz */
    data |= static_cast<uint8_t>(((cap_info >> 1) & 1) << 1); /* HT 40 MHz */

    std::string encoded = em_crypto_t::base64_encode(&data, sizeof(data));
    snprintf(buf, buf_len, "%s", encoded.c_str());
    return buf;
}

char* dm_easy_mesh_ctrl_t::get_sta_vht_caps_str(char *vht_cap_hex, char *buf, size_t buf_len)
{
    unsigned char ie[16] = {0};
    unsigned int hex_len;
    unsigned int cap_info;
    unsigned short rx_map, tx_map;
    uint8_t data[6] = {0};
    uint8_t rx_nss = 1, tx_nss = 1, cw_set;
    unsigned int i;

    buf[0] = '\0';
    if ((vht_cap_hex == NULL) || (vht_cap_hex[0] == '\0')) {
        return buf;
    }
    hex_len = static_cast<unsigned int>(strlen(vht_cap_hex));
    if ((hex_len < 24) || (hex_len & 1) || (hex_len > 2 * sizeof(ie)) ||
        (dm_easy_mesh_t::unhex(hex_len, vht_cap_hex, sizeof(ie), ie) == NULL)) {
        return buf;
    }

    cap_info = static_cast<unsigned int>(ie[0]) | (static_cast<unsigned int>(ie[1]) << 8) |
               (static_cast<unsigned int>(ie[2]) << 16) | (static_cast<unsigned int>(ie[3]) << 24);
    cw_set = (cap_info >> 2) & 0x03;
    rx_map = static_cast<unsigned short>(ie[4] | (ie[5] << 8));
    tx_map = static_cast<unsigned short>(ie[8] | (ie[9] << 8));

    /* MCS/NSS maps: 2 bits per stream, 0x3 = not supported */
    for (i = 0; i < 8; i++) {
        if (((rx_map >> (2 * i)) & 0x03) != 0x03) {
            rx_nss = static_cast<uint8_t>(i + 1);
        }
        if (((tx_map >> (2 * i)) & 0x03) != 0x03) {
            tx_nss = static_cast<uint8_t>(i + 1);
        }
    }

    data[0] = static_cast<uint8_t>(tx_map >> 8);
    data[1] = static_cast<uint8_t>(tx_map & 0xff);
    data[2] = static_cast<uint8_t>(rx_map >> 8);
    data[3] = static_cast<uint8_t>(rx_map & 0xff);
    data[4]  = static_cast<uint8_t>(((tx_nss - 1) & 0x07) << 5);
    data[4] |= static_cast<uint8_t>(((rx_nss - 1) & 0x07) << 2);
    data[4] |= static_cast<uint8_t>(((cap_info >> 5) & 1) << 1);  /* SGI 80 MHz */
    data[4] |= static_cast<uint8_t>((cap_info >> 6) & 1);         /* SGI 160 MHz */
    data[5]  = static_cast<uint8_t>((cw_set == 2 ? 1 : 0) << 7);  /* 80+80 MHz */
    data[5] |= static_cast<uint8_t>((cw_set >= 1 ? 1 : 0) << 6);  /* 160 MHz */
    data[5] |= static_cast<uint8_t>(((cap_info >> 11) & 1) << 5); /* SU beamformer */
    data[5] |= static_cast<uint8_t>(((cap_info >> 19) & 1) << 4); /* MU beamformer */

    std::string encoded = em_crypto_t::base64_encode(data, sizeof(data));
    snprintf(buf, buf_len, "%s", encoded.c_str());
    return buf;
}

/* Locate the HE Capabilities element in the sta's stored (re)assoc frame body. */
bool dm_easy_mesh_ctrl_t::find_sta_he_caps(em_sta_info_t *si, const unsigned char **mac_caps,
    const unsigned char **phy_caps, unsigned int *he_len)
{
    unsigned int offset;

    if ((si == NULL) || (mac_caps == NULL) || (phy_caps == NULL) ||
        (si->frame_body_len == 0)) {
        return false;
    }
    offset = dm_sta_t::get_assoc_frame_ie_offset(si->frame_body, si->frame_body_len);
    while (offset + EM_IE_HDR_LEN <= si->frame_body_len) {
        unsigned char id = si->frame_body[offset];
        unsigned char len = si->frame_body[offset + 1];
        if (offset + EM_IE_HDR_LEN + len > si->frame_body_len) {
            break;
        }
        if ((id == EM_EID_EXTENSION) && (len >= EM_HE_CAPS_MIN_LEN) &&
            (si->frame_body[offset + EM_IE_HDR_LEN] == EM_EXT_EID_HE_CAPS)) {
            *mac_caps = &si->frame_body[offset + EM_IE_HDR_LEN + 1];
            *phy_caps = &si->frame_body[offset + EM_IE_HDR_LEN + 1 + EM_HE_MAC_CAPS_LEN];
            if (he_len != NULL) {
                *he_len = len;
            }
            return true;
        }
        offset += EM_IE_HDR_LEN + static_cast<unsigned int>(len);
    }
    return false;
}

char* dm_easy_mesh_ctrl_t::get_sta_he_mcsnss_str(em_sta_info_t *si, char *buf, size_t buf_len)
{
    const unsigned char *m = NULL, *p = NULL;
    unsigned int he_len = 0, mcs_len = EM_MIN_HE_MCS_LEN, avail;

    buf[0] = '\0';
    if (find_sta_he_caps(si, &m, &p, &he_len) == false) {
        return buf;
    }
    if (p[0] & EM_HE_PHY0_CHWIDTH_160_5G) {
        mcs_len += EM_MIN_HE_MCS_LEN;
    }
    if (p[0] & EM_HE_PHY0_CHWIDTH_8080_5G) {
        mcs_len += EM_MIN_HE_MCS_LEN;
    }
    avail = he_len - 1 - EM_HE_MAC_CAPS_LEN - EM_HE_PHY_CAPS_LEN;
    if (mcs_len > avail) {
        return buf;
    }

    std::string encoded = em_crypto_t::base64_encode(p + EM_HE_PHY_CAPS_LEN, mcs_len);
    snprintf(buf, buf_len, "%s", encoded.c_str());
    return buf;
}

static const char *sta_wifi6_cap_members[] = {
    "HE160", "HE8080", "MCSNSS", "SUBeamformer", "SUBeamformee",
    "MUBeamformer", "Beamformee80orLess", "BeamformeeAbove80", "ULMUMIMO",
    "ULOFDMA", "DLOFDMA", "MaxDLMUMIMO", "MaxULMUMIMO", "MaxDLOFDMA",
    "MaxULOFDMA", "RTS", "MURTS", "MultiBSSID", "MUEDCA", "TWTRequestor",
    "TWTResponder", "SpatialReuse", "AnticipatedChannelUsage",
};

/* Derive WiFi6Capabilities.<param> from the HE caps element; false if param is not a member. */
bool dm_easy_mesh_ctrl_t::sta_wifi6_cap_value(em_sta_info_t *si, const char *param, bool *out)
{
    const unsigned char *m = NULL, *p = NULL;
    unsigned int i;
    bool member = false;

    if (!si || !param || !out) {
        return false;
    }

    for (i = 0; i < sizeof(sta_wifi6_cap_members) / sizeof(sta_wifi6_cap_members[0]); i++) {
        if (strcmp(param, sta_wifi6_cap_members[i]) == 0) {
            member = true;
            break;
        }
    }
    if (member == false) {
        return false;
    }

    *out = false;
    if (find_sta_he_caps(si, &m, &p) == false) {
        return true;
    }
    if (strcmp(param, "HE160") == 0) {
        *out = (p[0] & EM_HE_PHY0_CHWIDTH_160_5G) != 0;
    } else if (strcmp(param, "HE8080") == 0) {
        *out = (p[0] & EM_HE_PHY0_CHWIDTH_8080_5G) != 0;
    } else if (strcmp(param, "SUBeamformer") == 0) {
        *out = (p[3] & EM_HE_PHY3_SU_BEAMFORMER) != 0;
    } else if (strcmp(param, "SUBeamformee") == 0) {
        *out = (p[4] & EM_HE_PHY4_SU_BEAMFORMEE) != 0;
    } else if (strcmp(param, "MUBeamformer") == 0) {
        *out = (p[4] & EM_HE_PHY4_MU_BEAMFORMER) != 0;
    } else if (strcmp(param, "Beamformee80orLess") == 0) {
        *out = (p[4] & EM_HE_PHY4_BFEE_STS_LE80_MASK) != 0;
    } else if (strcmp(param, "BeamformeeAbove80") == 0) {
        *out = (p[4] & EM_HE_PHY4_BFEE_STS_GT80_MASK) != 0;
    } else if (strcmp(param, "ULMUMIMO") == 0) {
        *out = (p[2] & EM_HE_PHY2_UL_MUMIMO_MASK) != 0;
    } else if (strcmp(param, "TWTRequestor") == 0) {
        *out = (m[0] & EM_HE_MAC0_TWT_REQ) != 0;
    } else if (strcmp(param, "TWTResponder") == 0) {
        *out = (m[0] & EM_HE_MAC0_TWT_RESP) != 0;
    }
    /* remaining members are not present in the HE Capabilities element */
    return true;
}

char* dm_easy_mesh_ctrl_t::get_supported_standards_str(wifi_ieee80211Variant_t variant, char *buf, size_t buf_size)
{
    if (!buf || buf_size == 0)
        return nullptr;

    buf[0] = '\0';
    size_t len = 0;

    auto append = [&](const char* s) {
        size_t slen = strlen(s);
        size_t needed = (len == 0) ? slen : (slen + 1);
        if (len + needed + 1 > buf_size) return;
        if (len != 0) {
            buf[len++] = ',';
        }
        memcpy(buf + len, s, slen);
        len += slen;
        buf[len] = '\0';
    };

    if (variant & WIFI_80211_VARIANT_A)  append("a");
    if (variant & WIFI_80211_VARIANT_B)  append("b");
    if (variant & WIFI_80211_VARIANT_G)  append("g");
    if (variant & WIFI_80211_VARIANT_N)  append("n");
    if (variant & WIFI_80211_VARIANT_AC) append("ac");
    if (variant & WIFI_80211_VARIANT_AX) append("ax");
    if (variant & WIFI_80211_VARIANT_BE) append("be");
    if (variant & WIFI_80211_VARIANT_BN) append("bn");

    return buf;
}

bus_error_t dm_easy_mesh_ctrl_t::radio_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int radio_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    if (strlen(name) < sizeof(DATAELEMS_NETWORK)) {
        return bus_error_invalid_input;
    }
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        return bus_error_invalid_input;
    }
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        return bus_error_invalid_input;
    }
    /* get_table_instance() copies at most MAX_INSTANCE_LEN - 1 characters, so a longer token leaves path text between the
     * instance and the parameter: the parameter must follow the radio instance directly */
    if (name != param) {
        return bus_error_invalid_input;
    }
    char *end = NULL;
    errno = 0;
    long parsed_instance = is_num ? strtol(instance, &end, 10) : 0;
    if (!is_num || end == instance || *end != '\0' || errno == ERANGE ||
        parsed_instance < 1 || parsed_instance > EM_MAX_BANDS) {
        em_printfout("invalid radio instance '%s'", instance);
        return bus_error_invalid_input;
    }
    radio_instance = static_cast<int>(parsed_instance);
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    if (strcmp(param, "ID") == 0) {
        /* Radio ID is the base64 encoded RUID (MAC) per TR-181 DataElements. */
        char id_str[16] = { 0 };
        std::string id_b64 = em_crypto_t::base64_encode(ri->id.ruid, sizeof(ri->id.ruid));
        snprintf(id_str, sizeof(id_str), "%s", id_b64.c_str());
        rc = dm_ctrl->raw_data_set(p_data, id_str);
    } else if (strcmp(param, "Enabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, ri->enabled);
    } else if (strcmp(param, "Noise") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int> (ri->noise));
    } else if (strcmp(param, "Utilization") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int> (ri->utilization));
    } else if (strcmp(param, "Transmit") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int> (ri->transmit));
    } else if (strcmp(param, "ReceiveSelf") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int> (ri->receive_self));
    } else if (strcmp(param, "ReceiveOther") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int> (ri->receive_other));
    } else if (strcmp(param, "ChipsetVendor") == 0) {
        char vendor[sizeof(ri->chip_vendor)];
        snprintf(vendor, sizeof(vendor), "%.*s", static_cast<int>(sizeof(ri->chip_vendor) - 1), ri->chip_vendor);
        rc = dm_ctrl->raw_data_set(p_data, vendor);
    } else if (strcmp(param, "CurrentOperatingClassProfileNumberOfEntries") == 0) {
        unsigned int curop_count = 0;
	unsigned int num_oc = dm->get_num_op_class();
        if (num_oc > EM_MAX_OPCLASS) {
            num_oc = EM_MAX_OPCLASS;
        }
        for (unsigned int i = 0; i < num_oc; i++) {
            dm_op_class_t *op_class = dm->get_op_class(i);
            if (op_class == NULL) {
                continue;
            }
            em_op_class_info_t *oci = op_class->get_op_class_info();
            if (oci->id.type != em_op_class_type_current) {
                continue;
            }
            if (memcmp(ri->id.ruid, oci->id.ruid, sizeof(oci->id.ruid)) != 0) {
                continue;
            }
            curop_count++;
        }
        rc = dm_ctrl->raw_data_set(p_data, curop_count);
    } else if (strcmp(param, "BSSNumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, ri->number_of_bss);
    } else if (strcmp(param, "UnassociatedSTANumberOfEntries") == 0) {
        em_unassoc_sta_metric_entry_t *entries[EM_MAX_UNASSOC_STA];
        rc = dm_ctrl->raw_data_set(p_data, dm->get_unassoc_sta_metrics(ri->id.ruid, entries, EM_MAX_UNASSOC_STA));
    } else if (strcmp(param, "X_AIRTIES_Temperature") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, ri->radio_temp);
    } else {
        em_printfout("Invalid param: %s\n", param);
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::radio_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_data_prop_t *property = NULL;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    rc = dm_ctrl->radio_tget_params(dm, root, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

static void scanres_append_scanresult(const char *root, dm_easy_mesh_t *dm, em_radio_info_t *ri, bus_data_prop_t **property);

bus_error_t dm_easy_mesh_ctrl_t::radio_tget_params(dm_easy_mesh_t *dm, const char *root, bus_data_prop_t **property)
{
    char path[512];
    char caps_str[MAX_CAPS_STR_LEN] = { 0 };
    char supported_standards[MAX_STDLEN] = { 0 };
    bus_error_t rc = bus_error_success;
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    for (unsigned int idx = 1; idx <= dm->get_num_radios(); idx++) {
        dm_radio_t *radio = dm->get_radio(idx - 1);
        if (radio == NULL) {
            continue;
        }
        em_radio_info_t *ri = radio->get_radio_info();
        /* Radio ID is the base64 encoded RUID (MAC) per TR-181 DataElements. */
        char id_str[16] = { 0 };
        std::string id_b64 = em_crypto_t::base64_encode(ri->id.ruid, sizeof(ri->id.ruid));
        snprintf(id_str, sizeof(id_str), "%s", id_b64.c_str());
        dm_ctrl->property_append_tail(property, root, idx, "ID", id_str);
        dm_ctrl->property_append_tail(property, root, idx, "Enabled", ri->enabled);
        dm_ctrl->property_append_tail(property, root, idx, "Noise", static_cast<unsigned int> (ri->noise));
        dm_ctrl->property_append_tail(property, root, idx, "Utilization", static_cast<unsigned int> (ri->utilization));
        dm_ctrl->property_append_tail(property, root, idx, "Transmit", static_cast<unsigned int> (ri->transmit));
        dm_ctrl->property_append_tail(property, root, idx, "ReceiveSelf", static_cast<unsigned int> (ri->receive_self));
        dm_ctrl->property_append_tail(property, root, idx, "ReceiveOther", static_cast<unsigned int> (ri->receive_other));
        dm_ctrl->property_append_tail(property, root, idx, "ChipsetVendor", ri->chip_vendor);
        dm_ctrl->property_append_tail(property, root, idx, "X_AIRTIES_Temperature", ri->radio_temp);
        unsigned int curop_count = 0;
        for (unsigned int i = 0; i < dm->get_num_op_class(); i++) {
            dm_op_class_t *op_class = dm->get_op_class(i);
            if (op_class == NULL) {
                continue;
            }
            em_op_class_info_t *oci = op_class->get_op_class_info();
            if (oci->id.type != em_op_class_type_current) {
                continue;
            }
            if (memcmp(ri->id.ruid, oci->id.ruid, sizeof(oci->id.ruid)) != 0) {
                continue;
            }
            curop_count++;
        }
        dm_ctrl->property_append_tail(property, root, idx, "CurrentOperatingClassProfileNumberOfEntries", curop_count);
        dm_ctrl->property_append_tail(property, root, idx, "BSSNumberOfEntries", ri->number_of_bss);
        em_unassoc_sta_metric_entry_t *unassoc_entries[EM_MAX_UNASSOC_STA];
        dm_ctrl->property_append_tail(property, root, idx, "UnassociatedSTANumberOfEntries",
            dm->get_unassoc_sta_metrics(ri->id.ruid, unassoc_entries, EM_MAX_UNASSOC_STA));

        const unsigned char *bsta_mac = radio_bsta_mac(dm, radio);
        if (bsta_mac == NULL) {
            dm_ctrl->property_append_tail(property, root, idx, "BackhaulSta.MACAddress", "");
        } else {
            dm_ctrl->property_append_tail(property, root, idx, "BackhaulSta.MACAddress", const_cast<unsigned char *>(bsta_mac));
        }

        unsigned int capop_count = 0;
        for (unsigned int i = 0; i < dm->get_num_op_class(); i++) {
            dm_op_class_t *op_class = dm->get_op_class(i);
            if (op_class == NULL) {
                continue;
            }
            em_op_class_info_t *oci = op_class->get_op_class_info();
            if (oci->id.type != em_op_class_type_capability) {
                continue;
            }
            if (memcmp(ri->id.ruid, oci->id.ruid, sizeof(oci->id.ruid)) != 0) {
                continue;
            }
            capop_count++;
        }

        dm_radio_cap_t *radio_cap = dm->get_radio_cap(ri->id.ruid);
        if (radio_cap != NULL) {
            em_radio_cap_info_t *rci = radio_cap->get_radio_cap_info();
            dm_ctrl->get_supported_standards_str(rci->mode, supported_standards, sizeof(supported_standards));
            dm_ctrl->property_append_tail(property, root, idx, "X_AIRTIES_OperatingStandards", supported_standards);
            dm_ctrl->get_ht_caps_str(&rci->ht_cap, caps_str, sizeof(caps_str));
            dm_ctrl->property_append_tail(property, root, idx, "Capabilities.HTCapabilities", caps_str);
            dm_ctrl->get_vht_caps_str(&rci->vht_cap, caps_str, sizeof(caps_str));
            dm_ctrl->property_append_tail(property, root, idx, "Capabilities.VHTCapabilities", caps_str);
            dm_ctrl->property_append_tail(property, root, idx, "Capabilities.CapableOperatingClassProfileNumberOfEntries", capop_count);
        } else {
            dm_ctrl->property_append_tail(property, root, idx, "Capabilities.HTCapabilities", "");
            dm_ctrl->property_append_tail(property, root, idx, "Capabilities.VHTCapabilities", "");
            dm_ctrl->property_append_tail(property, root, idx, "Capabilities.CapableOperatingClassProfileNumberOfEntries", capop_count);
        }

        snprintf(path, sizeof(path) - 1, "%s%d.CurrentOperatingClassProfile.", root, idx);
        dm_ctrl->curops_tget_params(dm, path, ri, property);

        snprintf(path, sizeof(path) - 1, "%s%d.Capabilities.CapableOperatingClassProfile.", root, idx);
        dm_ctrl->capops_tget_params(dm, path, ri, property);

        snprintf(path, sizeof(path) - 1, "%s%d.Capabilities.WiFi6APRole.", root, idx);
        dm_ctrl->wf6ap_tget_params(dm, path, ri, property, idx);

        snprintf(path, sizeof(path) - 1, "%s%d.Capabilities.WiFi7APRole.", root, idx);
        dm_ctrl->wf7ap_tget_params(dm, path, ri, property, idx);

        snprintf(path, sizeof(path) - 1, "%s%d.BSS.", root, idx);
        dm_ctrl->bss_tget_params(dm, path, ri, property);

        snprintf(path, sizeof(path) - 1, "%s%d.ScanResult.", root, idx);
        scanres_append_scanresult(path, dm, ri, property);

        snprintf(path, sizeof(path) - 1, "%s%d.UnassociatedSTA.", root, idx);
        dm_ctrl->unassocsta_tget_params(dm, path, ri, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::rbhsta_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_radio_t *radio = dm_ctrl->get_dm_radio(dm, instance, is_num);
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    const unsigned char *bsta_mac = radio_bsta_mac(dm, radio);

    if (strcmp(param, "MACAddress") == 0) {
        if (bsta_mac == NULL) {
            rc = dm_ctrl->raw_data_set(p_data, "");
        } else {
            rc = dm_ctrl->raw_data_set(p_data, const_cast<unsigned char *>(bsta_mac));
        }
    } else {
        em_printfout("Invalid param: %s\n", param);
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::rcaps_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char caps_str[MAX_CAPS_STR_LEN] = { 0 };
    char instance[MAX_INSTANCE_LEN] = { 0 };
    char supported_standards[MAX_STDLEN] = { 0 };
    bool is_num;
    int radio_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    dm_radio_cap_t *radio_cap = dm->get_radio_cap(ri->id.ruid);

    if (strcmp(param, "CapableOperatingClassProfileNumberOfEntries") == 0) {
        unsigned int capop_count = 0;
        for (unsigned int i = 0; i < dm->get_num_op_class(); i++) {
            dm_op_class_t *op_class = dm->get_op_class(i);
            if (op_class == NULL) {
                continue;
            }
            em_op_class_info_t *oci = op_class->get_op_class_info();
            if (oci->id.type != em_op_class_type_capability) {
                continue;
            }
            if (memcmp(ri->id.ruid, oci->id.ruid, sizeof(oci->id.ruid)) != 0) {
                continue;
            }
            capop_count++;
        }
        return dm_ctrl->raw_data_set(p_data, capop_count);
    }

    if (radio_cap == NULL) {
        em_printfout("radio_cap is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_cap_info_t *rci = radio_cap->get_radio_cap_info();

    if (strcmp(param, "HTCapabilities") == 0) {
        dm_ctrl->get_ht_caps_str(&rci->ht_cap, caps_str, sizeof(caps_str));
        rc = dm_ctrl->raw_data_set(p_data, caps_str);
    } else if (strcmp(param, "VHTCapabilities") == 0) {
        dm_ctrl->get_vht_caps_str(&rci->vht_cap, caps_str, sizeof(caps_str));
        rc = dm_ctrl->raw_data_set(p_data, caps_str);
    } else if (strcmp(param, "X_AIRTIES_OperatingStandards") == 0) {
        dm_ctrl->get_supported_standards_str(rci->mode, supported_standards, sizeof(supported_standards));
        rc = dm_ctrl->raw_data_set(p_data, supported_standards);
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::wf6ap_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int device_instance = 0, radio_instance = 0;
    bus_error_t rc = bus_error_invalid_input;
    em_wifi6_role_wire_t role_temp;
    em_wifi6_role_wire_t *role = &role_temp;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    device_instance = is_num ? atoi(instance) : 0;

    dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
    if (dm == NULL || (dm->get_id() != device_instance)) {
        dm = dm_ctrl->get_next_dm(dm);
    }

    if(dm == NULL) {
        em_printfout("dm is NULL");
        return bus_error_invalid_input;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    em_printfout("device_instance:%d, radio_instance:%d, ruid:%s", device_instance, radio_instance, util::mac_to_string(ri->id.ruid).c_str());
    dm_radio_cap_t *radio_cap = dm->get_radio_cap(ri->id.ruid);
    if (radio_cap == NULL) {
        em_printfout("radio_cap is NULL for %s\n", util::mac_to_string(ri->id.ruid).c_str());
        return bus_error_invalid_input;
    }
    em_radio_cap_info_t *rci = radio_cap->get_radio_cap_info();
    unsigned int i;

    for (i = 0; i < rci->wifi6_cap.num_role; i++) {
        char mcsnss_str[256] = { 0 };
        memcpy(&role_temp, &rci->wifi6_cap.roles[i], sizeof(em_wifi6_role_wire_t));

        if (strcmp(param, "HE160") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_head.he_160));
        } else if (strcmp(param, "HE8080") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_head.he_8080));
        } else if (strcmp(param, "MCSNSS") == 0) {
            dm_ctrl->get_he_mcsnss_str(role, mcsnss_str, sizeof(mcsnss_str));
            rc = dm_ctrl->raw_data_set(p_data, mcsnss_str);
        } else if (strcmp(param, "SUBeamformer") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.su_beam_former));
        } else if (strcmp(param, "SUBeamformee") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.su_beam_formee));
        } else if (strcmp(param, "MUBeamformer") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.mu_beam_former));
        } else if (strcmp(param, "Beamformee80orLess") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.beam_formee_sts_l80));
        } else if (strcmp(param, "BeamformeeAbove80") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.beam_formee_sts_g80));
        } else if (strcmp(param, "ULMUMIMO") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.ul_mumimo));
        } else if (strcmp(param, "ULOFDMA") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.ul_ofdma));
        } else if (strcmp(param, "DLOFDMA") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.dl_ofdma));
        } else if (strcmp(param, "MaxDLMUMIMO") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int>(role->role_tail.max_dl_mumimo_tx));
        } else if (strcmp(param, "MaxULMUMIMO") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int>(role->role_tail.max_ul_mumimo_rx));
        } else if (strcmp(param, "MaxDLOFDMA") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int>(role->role_tail.max_dl_ofdma_tx));
        } else if (strcmp(param, "MaxULOFDMA") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int>(role->role_tail.max_ul_ofdma_rx));
        } else if (strcmp(param, "RTS") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.rts));
        } else if (strcmp(param, "MURTS") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.mu_rts));
        } else if (strcmp(param, "MultiBSSID") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.multi_bssid));
        } else if (strcmp(param, "MUEDCA") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.mu_edca));
        } else if (strcmp(param, "TWTRequestor") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.twt_req));
        } else if (strcmp(param, "TWTResponder") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.twt_resp));
        } else if (strcmp(param, "SpatialReuse") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.spatial_reuse));
        } else if (strcmp(param, "AnticipatedChannelUsage") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(role->role_tail.anticipated_channel_usage));
        } else {
            em_printfout("Invalid WiFi6APRole param: %s", param);
            rc = bus_error_invalid_input;
        }
    }
    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::wf6ap_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    bus_data_prop_t *property = NULL;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int device_instance = 0, radio_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    device_instance = is_num ? atoi(instance) : 0;

    dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
    if (dm == NULL || (dm->get_id() != device_instance)) {
        dm = dm_ctrl->get_next_dm(dm);
    }

    if(dm == NULL) {
        em_printfout("dm is NULL");
        return bus_error_invalid_input;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    rc = dm_ctrl->wf6ap_tget_params(dm, root, ri, &property, static_cast<unsigned int>(radio_instance));
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::wf6ap_tget_params(dm_easy_mesh_t *dm, const char *root, em_radio_info_t *ri, bus_data_prop_t **property, unsigned int idx)
{
    bus_error_t rc = bus_error_success;
    unsigned int i;
    (void) idx; /* WiFi6APRole is an object (not a table): no row instance under it */
    em_wifi6_role_wire_t role_temp;
    em_wifi6_role_wire_t *role = &role_temp;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    dm_radio_cap_t *radio_cap = dm->get_radio_cap(ri->id.ruid);
    if (radio_cap == NULL) {
        return rc;
    }
    em_radio_cap_info_t *rci = radio_cap->get_radio_cap_info();
    unsigned int num_role = rci->wifi6_cap.num_role;
    if (num_role > MAP_AP_ROLE_MAX) {
        num_role = MAP_AP_ROLE_MAX;
    }

    for (i = 0; i < num_role; i++) {
        char mcsnss_str[256] = { 0 };
        memcpy(role, &rci->wifi6_cap.roles[i], sizeof(em_wifi6_role_wire_t));

        dm_ctrl->get_he_mcsnss_str(role, mcsnss_str, sizeof(mcsnss_str));
        dm_ctrl->property_append_tail(property, root, "HE160", static_cast<bool>(role->role_head.he_160));
        dm_ctrl->property_append_tail(property, root, "HE8080", static_cast<bool>(role->role_head.he_8080));
        dm_ctrl->property_append_tail(property, root, "MCSNSS", mcsnss_str);
        dm_ctrl->property_append_tail(property, root, "SUBeamformer", static_cast<bool>(role->role_tail.su_beam_former));
        dm_ctrl->property_append_tail(property, root, "SUBeamformee", static_cast<bool>(role->role_tail.su_beam_formee));
        dm_ctrl->property_append_tail(property, root, "MUBeamformer", static_cast<bool>(role->role_tail.mu_beam_former));
        dm_ctrl->property_append_tail(property, root, "Beamformee80orLess", static_cast<bool>(role->role_tail.beam_formee_sts_l80));
        dm_ctrl->property_append_tail(property, root, "BeamformeeAbove80", static_cast<bool>(role->role_tail.beam_formee_sts_g80));
        dm_ctrl->property_append_tail(property, root, "ULMUMIMO", static_cast<bool>(role->role_tail.ul_mumimo));
        dm_ctrl->property_append_tail(property, root, "ULOFDMA", static_cast<bool>(role->role_tail.ul_ofdma));
        dm_ctrl->property_append_tail(property, root, "DLOFDMA", static_cast<bool>(role->role_tail.dl_ofdma));
        dm_ctrl->property_append_tail(property, root, "MaxDLMUMIMO", static_cast<unsigned int>(role->role_tail.max_dl_mumimo_tx));
        dm_ctrl->property_append_tail(property, root, "MaxULMUMIMO", static_cast<unsigned int>(role->role_tail.max_ul_mumimo_rx));
        dm_ctrl->property_append_tail(property, root, "MaxDLOFDMA", static_cast<unsigned int>(role->role_tail.max_dl_ofdma_tx));
        dm_ctrl->property_append_tail(property, root, "MaxULOFDMA", static_cast<unsigned int>(role->role_tail.max_ul_ofdma_rx));
        dm_ctrl->property_append_tail(property, root, "RTS", static_cast<bool>(role->role_tail.rts));
        dm_ctrl->property_append_tail(property, root, "MURTS", static_cast<bool>(role->role_tail.mu_rts));
        dm_ctrl->property_append_tail(property, root, "MultiBSSID", static_cast<bool>(role->role_tail.multi_bssid));
        dm_ctrl->property_append_tail(property, root, "MUEDCA", static_cast<bool>(role->role_tail.mu_edca));
        dm_ctrl->property_append_tail(property, root, "TWTRequestor", static_cast<bool>(role->role_tail.twt_req));
        dm_ctrl->property_append_tail(property, root, "TWTResponder", static_cast<bool>(role->role_tail.twt_resp));
        dm_ctrl->property_append_tail(property, root, "SpatialReuse", static_cast<bool>(role->role_tail.spatial_reuse));
        dm_ctrl->property_append_tail(property, root, "AnticipatedChannelUsage", static_cast<bool>(role->role_tail.anticipated_channel_usage));
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::wf7ap_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int device_instance = 0, radio_instance = 0;
    bus_error_t rc;
    em_wifi7_mlo_cap_support_tlv_t *wifi7_radio = NULL;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    device_instance = is_num ? atoi(instance) : 0;

    dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
    if (dm == NULL || (dm->get_id() != device_instance)) {
        dm = dm_ctrl->get_next_dm(dm);
    }

    if(dm == NULL) {
        em_printfout("dm is NULL");
        return bus_error_invalid_input;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();
    if (ri == NULL) {
        em_printfout("radio is NULL");
        return bus_error_invalid_input;
    }
    dm_radio_cap_t *radio_cap = dm->get_radio_cap(ri->id.ruid);
    if (radio_cap == NULL) {
        em_printfout("radio_cap is NULL");
        return bus_error_invalid_input;
    }
    em_radio_cap_info_t *rci = radio_cap->get_radio_cap_info();
    if (rci == NULL) {
        em_printfout("radio cap info is NULL");
        return bus_error_invalid_input;
    }
    em_wifi7_agent_cap_t *wifi7_cap = &rci->wifi7_cap;
    if (wifi7_cap == NULL) {
        em_printfout("wifi 7 cap info is NULL");
        return bus_error_invalid_input;
    }

    wifi7_radio = &wifi7_cap->mlo_cap_support;
    if (wifi7_radio == NULL) {
        em_printfout("wifi7_radio not found for ruid\n");
        return bus_error_invalid_input;
    }

    if (strcmp(param, "EMLMRSupport") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(wifi7_radio->ap_emlmr_support));
    } else if (strcmp(param, "EMLSRSupport") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(wifi7_radio->ap_emlsr_support));
    } else if (strcmp(param, "STRSupport") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(wifi7_radio->ap_str_support));
    } else if (strcmp(param, "NSTRSupport") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(wifi7_radio->ap_nstr_support));
    } else if (strcmp(param, "TIDLinkMapNegotiation") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint8_t>(dm->m_device.m_device_info.tidlink_map));
    } else {
        em_printfout("Invalid WiFi7APRole param: %s", param);
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::wf7ap_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    bus_data_prop_t *property = NULL;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int device_instance = 0, radio_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    device_instance = is_num ? atoi(instance) : 0;

    dm_easy_mesh_t *dm = dm_ctrl->get_first_dm();
    if (dm == NULL || (dm->get_id() != device_instance)) {
        dm = dm_ctrl->get_next_dm(dm);
    }

    if(dm == NULL) {
        em_printfout("dm is NULL");
        return bus_error_invalid_input;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    rc = dm_ctrl->wf7ap_tget_params(dm, root, ri, &property, static_cast<unsigned int>(radio_instance));
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::wf7ap_tget_params(dm_easy_mesh_t *dm, const char *root, em_radio_info_t *ri, bus_data_prop_t **property, unsigned int idx)
{
    bus_error_t rc = bus_error_success;
    em_wifi7_mlo_cap_support_tlv_t *wifi7_radio = NULL;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    dm_radio_cap_t *radio_cap = dm->get_radio_cap(ri->id.ruid);
    if (radio_cap == NULL) {
        return rc;
    }
    em_radio_cap_info_t *rci = radio_cap->get_radio_cap_info();
    em_wifi7_agent_cap_t *wifi7_cap = &rci->wifi7_cap;

    /* Find the radio in wifi7_cap.radios[] that matches the current radio's ruid */
    wifi7_radio = &wifi7_cap->mlo_cap_support;
    if (wifi7_radio == NULL) {
        return rc;
    }

    (void) idx; /* WiFi7APRole is an object (not a table): no row instance under it */
    dm_ctrl->property_append_tail(property, root, "EMLMRSupport", static_cast<bool>(wifi7_radio->ap_emlmr_support));
    dm_ctrl->property_append_tail(property, root, "EMLSRSupport", static_cast<bool>(wifi7_radio->ap_emlsr_support));
    dm_ctrl->property_append_tail(property, root, "STRSupport", static_cast<bool>(wifi7_radio->ap_str_support));
    dm_ctrl->property_append_tail(property, root, "NSTRSupport", static_cast<bool>(wifi7_radio->ap_nstr_support));
    dm_ctrl->property_append_tail(property, root, "TIDLinkMapNegotiation", static_cast<uint8_t>(dm->m_device.m_device_info.tidlink_map));

    return rc;
}

dm_op_class_t* dm_easy_mesh_ctrl_t::get_dm_curop(dm_easy_mesh_t *dm, dm_radio_t *radio, int instance)
{
    int ocnt = 0;
    em_radio_info_t *ri = radio->get_radio_info();

    for (unsigned int i = 0; i < dm->get_num_op_class(); i++) {
        dm_op_class_t *op_class = dm->get_op_class(i);
        if (op_class == NULL) {
            continue;
        }
        em_op_class_info_t *oci = op_class->get_op_class_info();
        if (oci->id.type != em_op_class_type_current) {
            continue;
        }
        if (memcmp(ri->id.ruid, oci->id.ruid, sizeof(oci->id.ruid)) != 0) {
            continue;
        }
        ++ocnt;
        if (ocnt == instance) {
            return op_class;
        }
    }

    return NULL;
}

bus_error_t dm_easy_mesh_ctrl_t::curops_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int radio_instance = 0, curop_class_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    if (strlen(name) < sizeof(DATAELEMS_NETWORK)) {
        return bus_error_invalid_input;
    }
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        return bus_error_invalid_input;
    }
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        return bus_error_invalid_input;
    }
    if (!is_num) {
        return bus_error_invalid_input;
    }
    char *end = NULL;
    errno = 0;
    long parsed_radio_instance = strtol(instance, &end, 10);
    if (end == instance || *end != '\0' || errno == ERANGE ||
        parsed_radio_instance < 1 || parsed_radio_instance > EM_MAX_BANDS) {
        em_printfout("invalid radio instance: %s", instance);
        return bus_error_invalid_input;
    }
    radio_instance = static_cast<int>(parsed_radio_instance);
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        return bus_error_invalid_input;
    }
    curop_class_instance = is_num ? atoi(instance) : 0;
    dm_op_class_t *op_class = dm_ctrl->get_dm_curop(dm, radio, curop_class_instance);
    if (op_class == NULL) {
        em_printfout("op_class is NULL\n");
        return bus_error_invalid_input;
    }
    em_op_class_info_t *oci = op_class->get_op_class_info();

    if (strcmp(param, "TimeStamp") == 0) {
        char time[MAX_TIME_STRLEN];
        char zone[MAX_ZONE_STRLEN];
        char buffer[MAX_TIMESTAMP_STRLEN];
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        strftime(time, sizeof(time), "%FT%T", localtime(&ts.tv_sec));
        strftime(zone, sizeof(zone), "%z", localtime(&ts.tv_sec));
        snprintf(buffer, sizeof(buffer) - 1, "%s.%06ld%s", time, ts.tv_nsec / 1000, zone);
        rc = dm_ctrl->raw_data_set(p_data, buffer);
    } else if (strcmp(param, "Class") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, oci->op_class);
    } else if (strcmp(param, "Channel") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, oci->channel);
    } else if (strcmp(param, "TxPower") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, oci->tx_power);
    } else {
        em_printfout("Invalid param: %s\n", param);
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::curops_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    bus_data_prop_t *property = NULL;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int radio_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    rc = dm_ctrl->curops_tget_params(dm, root, ri, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::curops_tget_params(dm_easy_mesh_t *dm, const char *root, em_radio_info_t *ri, bus_data_prop_t **property)
{
    bus_error_t rc = bus_error_success;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    unsigned int idx = 0;
    for (unsigned int i = 0; i < dm->get_num_op_class(); i++) {
        dm_op_class_t *op_class = dm->get_op_class(i);
        if (op_class == NULL) {
            continue;
        }
        em_op_class_info_t *oci = op_class->get_op_class_info();
        if (oci->id.type != em_op_class_type_current) {
            continue;
        }
        if (memcmp(ri->id.ruid, oci->id.ruid, sizeof(oci->id.ruid)) != 0) {
            continue;
        }
        ++idx;

        dm_ctrl->property_append_tail(property, root, idx, "Class", oci->op_class);
        dm_ctrl->property_append_tail(property, root, idx, "Channel", oci->channel);
        dm_ctrl->property_append_tail(property, root, idx, "TxPower", oci->tx_power);
    }

    return rc;
}


/* Scan results of a radio are exposed as ScanResult.1, with the op classes, the channels of an
 * op class and the neighbors of a channel as instances in ascending order. */
#define SCANRES_MAX_OPCLASSES   32
#define SCANRES_MAX_CHANNELS    96

typedef struct {
    dm_easy_mesh_t *dm;
    em_radio_info_t *ri;
    unsigned int level;     /* 1 ScanResult, 2 OpClassScan, 3 ChannelScan, 4 NeighborBSS */
    unsigned int idx[4];    /* instance number of each level */
    const char *param;      /* leaf name, for get */
} scanres_path_t;

/* the instances a path resolves to, filled in as deep as requested */
typedef struct {
    unsigned char opcs[SCANRES_MAX_OPCLASSES];
    unsigned int num_opcs;
    dm_scan_result_t *chans[SCANRES_MAX_CHANNELS];  /* channels of op class idx[1] */
    unsigned int num_chans;
    dm_scan_result_t *sr;                           /* channel idx[2] */
    em_neighbor_t *nbrs[EM_MAX_NEIGHBORS];          /* neighbors of channel idx[2] */
    unsigned int num_nbrs;
} scanres_view_t;

static bool scanres_is_radio_result(dm_scan_result_t *sr, em_radio_info_t *ri)
{
    em_scan_result_id_t *id = &sr->get_scan_result()->id;

    return (id->scanner_type == em_scanner_type_radio) &&
            (memcmp(id->scanner_mac, ri->id.ruid, sizeof(mac_address_t)) == 0);
}

static const char *scanres_bw_str(wifi_channelBandwidth_t bw)
{
    switch (bw) {
    case WIFI_CHANNELBANDWIDTH_20MHZ:
        return "20";
    case WIFI_CHANNELBANDWIDTH_40MHZ:
        return "40";
    case WIFI_CHANNELBANDWIDTH_80MHZ:
        return "80";
    case WIFI_CHANNELBANDWIDTH_160MHZ:
        return "160";
    case WIFI_CHANNELBANDWIDTH_80_80MHZ:
        return "80+80";
    case WIFI_CHANNELBANDWIDTH_320MHZ:
        return "320";
    default:
        return "";
    }
}

/* latest timestamp of the channel scans of the radio */
static const char *scanres_get_timestamp(dm_easy_mesh_t *dm, em_radio_info_t *ri)
{
    const char *ts = "";

    for (dm_scan_result_t *sr = static_cast<dm_scan_result_t *> (hash_map_get_first(dm->m_scan_result_map));
            sr != NULL; sr = static_cast<dm_scan_result_t *> (hash_map_get_next(dm->m_scan_result_map, sr))) {
        if (scanres_is_radio_result(sr, ri) && strcmp(sr->get_scan_result()->timestamp, ts) > 0) {
            ts = sr->get_scan_result()->timestamp;
        }
    }

    return ts;
}

static unsigned int scanres_get_opclasses(dm_easy_mesh_t *dm, em_radio_info_t *ri, unsigned char *opcs, unsigned int max)
{
    unsigned int n = 0;
    bool truncated = false;

    for (dm_scan_result_t *sr = static_cast<dm_scan_result_t *> (hash_map_get_first(dm->m_scan_result_map));
            sr != NULL; sr = static_cast<dm_scan_result_t *> (hash_map_get_next(dm->m_scan_result_map, sr))) {
        unsigned char op_class = sr->get_scan_result()->id.op_class;
        unsigned int i;

        if (!scanres_is_radio_result(sr, ri)) {
            continue;
        }
        for (i = 0; i < n; i++) {
            if (opcs[i] == op_class) {
                break;
            }
        }
        if (i < n) {
            continue;
        }
        if (n >= max) {
            truncated = true;
            continue;
        }
        for (i = n; i > 0 && opcs[i - 1] > op_class; i--) {
            opcs[i] = opcs[i - 1];
        }
        opcs[i] = op_class;
        n++;
    }

    if (truncated) {
        em_printfout("Scan result op classes truncated to %u\n", max);
    }

    return n;
}

static unsigned int scanres_get_channels(dm_easy_mesh_t *dm, em_radio_info_t *ri, unsigned char op_class, dm_scan_result_t **out, unsigned int max)
{
    unsigned int n = 0;
    bool truncated = false;

    for (dm_scan_result_t *sr = static_cast<dm_scan_result_t *> (hash_map_get_first(dm->m_scan_result_map));
            sr != NULL; sr = static_cast<dm_scan_result_t *> (hash_map_get_next(dm->m_scan_result_map, sr))) {
        unsigned int i;

        if (!scanres_is_radio_result(sr, ri) || sr->get_scan_result()->id.op_class != op_class) {
            continue;
        }
        if (n >= max) {
            truncated = true;
            continue;
        }
        for (i = n; i > 0 && out[i - 1]->get_scan_result()->id.channel > sr->get_scan_result()->id.channel; i--) {
            out[i] = out[i - 1];
        }
        out[i] = sr;
        n++;
    }

    if (truncated) {
        em_printfout("Scan result channels of op class %u truncated to %u\n", op_class, max);
    }

    return n;
}

static unsigned int scanres_get_neighbors(dm_scan_result_t *sr, em_neighbor_t **out, unsigned int max)
{
    em_scan_result_t *res = sr->get_scan_result();
    mac_address_t null_mac = { 0 };
    unsigned int n = 0;

    if (res->num_neighbors > EM_MAX_NEIGHBORS) {
        em_printfout("Scan result neighbors truncated to %d\n", EM_MAX_NEIGHBORS);
    }

    for (unsigned int i = 0; i < res->num_neighbors && i < EM_MAX_NEIGHBORS && n < max; i++) {
        if (memcmp(res->neighbor[i].bssid, null_mac, sizeof(mac_address_t)) == 0) {
            continue;
        }
        out[n++] = &res->neighbor[i];
    }

    return n;
}

static bus_error_t scanres_parse_path(char *event_name, bool is_table, scanres_path_t *sp)
{
    static const char *tables[] = { "ScanResult.", "OpClassScan.", "ChannelScan.", "NeighborBSS." };
    const char *name = event_name;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;

    memset(sp, 0, sizeof(*sp));

    if (is_table && *(name + (strlen(name) - 1)) != '.') {
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    sp->dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (sp->dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_radio_t *radio = dm_ctrl->get_dm_radio(sp->dm, instance, is_num);
    if (radio == NULL) {
        em_printfout("Radio not found");
        return bus_error_invalid_namespace;
    }
    sp->ri = radio->get_radio_info();

    for (unsigned int d = 1; d <= 4; d++) {
        size_t len = strlen(tables[d - 1]);

        if (strncmp(name, tables[d - 1], len) != 0) {
            return bus_error_invalid_input;
        }
        if (is_table && name[len] == '\0') {
            sp->level = d;
            return bus_error_success;
        }

        name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
        sp->idx[d - 1] = static_cast<unsigned int> (atoi(instance));
        if (sp->idx[d - 1] == 0) {
            return bus_error_invalid_input;
        }

        if (d < 4 && strncmp(name, tables[d], strlen(tables[d])) == 0) {
            continue;
        }
        if (is_table) {
            return bus_error_invalid_input;
        }
        sp->level = d;
        sp->param = name;
        return bus_error_success;
    }

    return bus_error_invalid_input;
}

/* Resolve the first 'depth' instances of the path. v->opcs and v->num_opcs have to be filled in. */
static bus_error_t scanres_resolve(const scanres_path_t *sp, unsigned int depth, scanres_view_t *v)
{
    v->num_chans = 0;
    v->num_nbrs = 0;
    v->sr = NULL;

    if (depth < 2) {
        return bus_error_success;
    }
    if (sp->idx[1] > v->num_opcs) {
        return bus_error_invalid_namespace;
    }
    v->num_chans = scanres_get_channels(sp->dm, sp->ri, v->opcs[sp->idx[1] - 1], v->chans, SCANRES_MAX_CHANNELS);

    if (depth < 3) {
        return bus_error_success;
    }
    if (sp->idx[2] > v->num_chans) {
        return bus_error_invalid_namespace;
    }
    v->sr = v->chans[sp->idx[2] - 1];
    v->num_nbrs = scanres_get_neighbors(v->sr, v->nbrs, EM_MAX_NEIGHBORS);

    if (depth < 4) {
        return bus_error_success;
    }
    if (sp->idx[3] > v->num_nbrs) {
        return bus_error_invalid_namespace;
    }

    return bus_error_success;
}

/* The tget functions below write their own table and also the tables below it, like bss_tget_params
 * does for the STAs, so that one get on a table returns the whole subtree. 'root' is the path of the
 * table, ending in '.'. */
static void scanres_append_neighbors(const char *root, dm_scan_result_t *sr, bus_data_prop_t **property)
{
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    em_neighbor_t *nbrs[EM_MAX_NEIGHBORS];
    unsigned int num_nbrs = scanres_get_neighbors(sr, nbrs, EM_MAX_NEIGHBORS);

    for (unsigned int k = 0; k < num_nbrs; k++) {
        mac_addr_str_t bssid_str;
        dm_easy_mesh_t::macbytes_to_string(nbrs[k]->bssid, bssid_str);
        dm_ctrl->property_append_tail(property, root, k + 1, "BSSID", static_cast<const char *> (bssid_str));
        dm_ctrl->property_append_tail(property, root, k + 1, "SSID", static_cast<const char *> (nbrs[k]->ssid));
        dm_ctrl->property_append_tail(property, root, k + 1, "SignalStrength", static_cast<uint32_t> (static_cast<unsigned char> (nbrs[k]->signal_strength)));
        dm_ctrl->property_append_tail(property, root, k + 1, "ChannelBandwidth", scanres_bw_str(nbrs[k]->bandwidth));
        dm_ctrl->property_append_tail(property, root, k + 1, "ChannelUtilization", static_cast<uint32_t> (nbrs[k]->channel_util));
        dm_ctrl->property_append_tail(property, root, k + 1, "StationCount", static_cast<uint32_t> (nbrs[k]->sta_count));
    }
}

static void scanres_append_channels(const char *root, dm_easy_mesh_t *dm, em_radio_info_t *ri, unsigned char op_class, bus_data_prop_t **property)
{
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    dm_scan_result_t *chans[SCANRES_MAX_CHANNELS];
    em_neighbor_t *nbrs[EM_MAX_NEIGHBORS];
    unsigned int num_chans = scanres_get_channels(dm, ri, op_class, chans, SCANRES_MAX_CHANNELS);
    char path[512];

    for (unsigned int j = 0; j < num_chans; j++) {
        em_scan_result_t *res = chans[j]->get_scan_result();
        unsigned int num_nbrs = scanres_get_neighbors(chans[j], nbrs, EM_MAX_NEIGHBORS);

        dm_ctrl->property_append_tail(property, root, j + 1, "ScanStatus", static_cast<uint32_t> (res->scan_status));
        dm_ctrl->property_append_tail(property, root, j + 1, "Channel", static_cast<uint32_t> (res->id.channel));
        dm_ctrl->property_append_tail(property, root, j + 1, "TimeStamp", static_cast<const char *> (res->timestamp));
        dm_ctrl->property_append_tail(property, root, j + 1, "Utilization", static_cast<uint32_t> (res->util));
        dm_ctrl->property_append_tail(property, root, j + 1, "Noise", static_cast<uint32_t> (res->noise));
        dm_ctrl->property_append_tail(property, root, j + 1, "NeighborBSSNumberOfEntries", static_cast<uint32_t> (num_nbrs));

        snprintf(path, sizeof(path), "%s%u.NeighborBSS.", root, j + 1);
        scanres_append_neighbors(path, chans[j], property);
    }
}

static void scanres_append_opclasses(const char *root, dm_easy_mesh_t *dm, em_radio_info_t *ri, bus_data_prop_t **property)
{
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    unsigned char opcs[SCANRES_MAX_OPCLASSES];
    dm_scan_result_t *chans[SCANRES_MAX_CHANNELS];
    unsigned int num_opcs = scanres_get_opclasses(dm, ri, opcs, SCANRES_MAX_OPCLASSES);
    char path[512];

    for (unsigned int i = 0; i < num_opcs; i++) {
        unsigned int num_chans = scanres_get_channels(dm, ri, opcs[i], chans, SCANRES_MAX_CHANNELS);

        dm_ctrl->property_append_tail(property, root, i + 1, "OperatingClass", static_cast<uint32_t> (opcs[i]));
        dm_ctrl->property_append_tail(property, root, i + 1, "ChannelScanNumberOfEntries", static_cast<uint32_t> (num_chans));

        snprintf(path, sizeof(path), "%s%u.ChannelScan.", root, i + 1);
        scanres_append_channels(path, dm, ri, opcs[i], property);
    }
}

static void scanres_append_scanresult(const char *root, dm_easy_mesh_t *dm, em_radio_info_t *ri, bus_data_prop_t **property)
{
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    unsigned char opcs[SCANRES_MAX_OPCLASSES];
    unsigned int num_opcs = scanres_get_opclasses(dm, ri, opcs, SCANRES_MAX_OPCLASSES);
    char path[512];

    if (num_opcs == 0) {
        return;
    }

    dm_ctrl->property_append_tail(property, root, 1, "TimeStamp", scanres_get_timestamp(dm, ri));
    dm_ctrl->property_append_tail(property, root, 1, "OpClassScanNumberOfEntries", static_cast<uint32_t> (num_opcs));

    snprintf(path, sizeof(path), "%s1.OpClassScan.", root);
    scanres_append_opclasses(path, dm, ri, property);
}

static bus_error_t scanres_tget_params(const char *root, scanres_path_t *sp, bus_data_prop_t **property)
{
    scanres_view_t v = {};
    bus_error_t rc;

    v.num_opcs = scanres_get_opclasses(sp->dm, sp->ri, v.opcs, SCANRES_MAX_OPCLASSES);
    if (v.num_opcs == 0 || sp->idx[0] > 1) {
        return bus_error_success;
    }

    /* a table path has one instance less than its level */
    rc = scanres_resolve(sp, sp->level - 1, &v);
    if (rc != bus_error_success) {
        return rc;
    }

    switch (sp->level) {
    case 1:
        scanres_append_scanresult(root, sp->dm, sp->ri, property);
        break;
    case 2:
        scanres_append_opclasses(root, sp->dm, sp->ri, property);
        break;
    case 3:
        scanres_append_channels(root, sp->dm, sp->ri, v.opcs[sp->idx[1] - 1], property);
        break;
    case 4:
        scanres_append_neighbors(root, v.sr, property);
        break;
    default:
        return bus_error_invalid_input;
    }

    return bus_error_success;
}

bus_error_t dm_easy_mesh_ctrl_t::scanres_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    scanres_path_t sp;
    bus_data_prop_t *property = NULL;
    bus_error_t rc;

    if (!event_name || !p_data) {
        return bus_error_invalid_input;
    }

    rc = scanres_parse_path(event_name, true, &sp);
    if (rc != bus_error_success) {
        return rc;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    rc = scanres_tget_params(event_name, &sp, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::scanres_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    scanres_path_t sp;
    scanres_view_t v = {};
    bus_error_t rc;

    if (!event_name || !p_data) {
        return bus_error_invalid_input;
    }

    rc = scanres_parse_path(event_name, false, &sp);
    if (rc != bus_error_success) {
        return rc;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    const char *param = sp.param;

    v.num_opcs = scanres_get_opclasses(sp.dm, sp.ri, v.opcs, SCANRES_MAX_OPCLASSES);
    if (sp.idx[0] != 1 || v.num_opcs == 0) {
        return bus_error_invalid_namespace;
    }

    rc = scanres_resolve(&sp, sp.level, &v);
    if (rc != bus_error_success) {
        return rc;
    }

    if (sp.level == 1) {
        if (strcmp(param, "OpClassScanNumberOfEntries") == 0) {
            return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (v.num_opcs));
        } else if (strcmp(param, "TimeStamp") == 0) {
            return dm_ctrl->raw_data_set(p_data, scanres_get_timestamp(sp.dm, sp.ri));
        }
        em_printfout("Invalid param: %s\n", param);
        return bus_error_invalid_input;
    }

    if (sp.level == 2) {
        if (strcmp(param, "OperatingClass") == 0) {
            return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (v.opcs[sp.idx[1] - 1]));
        } else if (strcmp(param, "ChannelScanNumberOfEntries") == 0) {
            return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (v.num_chans));
        }
        em_printfout("Invalid param: %s\n", param);
        return bus_error_invalid_input;
    }

    em_scan_result_t *res = v.sr->get_scan_result();

    if (sp.level == 3) {
        if (strcmp(param, "ScanStatus") == 0) {
            return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (res->scan_status));
        } else if (strcmp(param, "Channel") == 0) {
            return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (res->id.channel));
        } else if (strcmp(param, "TimeStamp") == 0) {
            return dm_ctrl->raw_data_set(p_data, static_cast<const char *> (res->timestamp));
        } else if (strcmp(param, "Utilization") == 0) {
            return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (res->util));
        } else if (strcmp(param, "Noise") == 0) {
            return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (res->noise));
        } else if (strcmp(param, "NeighborBSSNumberOfEntries") == 0) {
            return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (v.num_nbrs));
        }
        em_printfout("Invalid param: %s\n", param);
        return bus_error_invalid_input;
    }

    em_neighbor_t *nbr = v.nbrs[sp.idx[3] - 1];

    if (strcmp(param, "BSSID") == 0) {
        mac_addr_str_t bssid_str;
        dm_easy_mesh_t::macbytes_to_string(nbr->bssid, bssid_str);
        return dm_ctrl->raw_data_set(p_data, static_cast<const char *> (bssid_str));
    } else if (strcmp(param, "SSID") == 0) {
        return dm_ctrl->raw_data_set(p_data, static_cast<const char *> (nbr->ssid));
    } else if (strcmp(param, "SignalStrength") == 0) {
        return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (static_cast<unsigned char> (nbr->signal_strength)));
    } else if (strcmp(param, "ChannelBandwidth") == 0) {
        return dm_ctrl->raw_data_set(p_data, scanres_bw_str(nbr->bandwidth));
    } else if (strcmp(param, "ChannelUtilization") == 0) {
        return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (nbr->channel_util));
    } else if (strcmp(param, "StationCount") == 0) {
        return dm_ctrl->raw_data_set(p_data, static_cast<uint32_t> (nbr->sta_count));
    }

    em_printfout("Invalid param: %s\n", param);
    return bus_error_invalid_input;
}

bus_error_t dm_easy_mesh_ctrl_t::scanres_get(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, scanres_get_inner);
}

bus_error_t dm_easy_mesh_ctrl_t::scanres_tget(char *event_name, raw_data_t *p_data)
{
    return bus_get_cb_fwd(event_name, p_data, scanres_tget_inner);
}

/* Build a comma-separated list string of the non-operable channels of a
 * CapableOperatingClassProfile entry (e.g. "36,40,44,48"). */
char* dm_easy_mesh_ctrl_t::get_capop_nonoper_str(em_op_class_info_t *oci, char *buf, size_t buf_len)
{
    size_t off = 0;

    if (buf == NULL || buf_len == 0) {
        return buf;
    }

    buf[0] = '\0';
    for (unsigned int i = 0; i < oci->num_channels && i < EM_MAX_CHANNELS_IN_LIST; i++) {
        int n = snprintf(buf + off, buf_len - off, "%s%u",
                         (i == 0) ? "" : ",", oci->channels[i]);
        if (n < 0 || static_cast<size_t>(n) >= buf_len - off) {
            break;
        }
        off += static_cast<size_t>(n);
    }

    return buf;
}

dm_op_class_t* dm_easy_mesh_ctrl_t::get_dm_capop(dm_easy_mesh_t *dm, dm_radio_t *radio, int instance)
{
    int ocnt = 0;
    em_radio_info_t *ri = radio->get_radio_info();

    for (unsigned int i = 0; i < dm->get_num_op_class(); i++) {
        dm_op_class_t *op_class = dm->get_op_class(i);
        if (op_class == NULL) {
            continue;
        }
        em_op_class_info_t *oci = op_class->get_op_class_info();
        if (oci->id.type != em_op_class_type_capability) {
            continue;
        }
        if (memcmp(ri->id.ruid, oci->id.ruid, sizeof(oci->id.ruid)) != 0) {
            continue;
        }
        ++ocnt;
        if (ocnt == instance) {
            return op_class;
        }
    }

    return NULL;
}

bus_error_t dm_easy_mesh_ctrl_t::capops_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int radio_instance = 0, capop_class_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    if (radio_instance < 1 || static_cast<unsigned int>(radio_instance) > dm->get_num_radios()) {
        em_printfout("invalid radio instance %d\n", radio_instance);
        return bus_error_invalid_input;
    }
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];

    /* Skip the "Capabilities." segment so the instance is taken from the
     * CapableOperatingClassProfile table and not the Capabilities object. */
    name = strstr(name, "CapableOperatingClassProfile.");
    if (name == NULL) {
        em_printfout("invalid CapableOperatingClassProfile path\n");
        return bus_error_invalid_input;
    }
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    capop_class_instance = is_num ? atoi(instance) : 0;
    dm_op_class_t *op_class = dm_ctrl->get_dm_capop(dm, radio, capop_class_instance);
    if (op_class == NULL) {
        em_printfout("op_class is NULL\n");
        return bus_error_invalid_input;
    }
    em_op_class_info_t *oci = op_class->get_op_class_info();

    if (strcmp(param, "Class") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, oci->op_class);
    } else if (strcmp(param, "MaxTxPower") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, oci->max_tx_power);
    } else if (strcmp(param, "NumberOfNonOperChan") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, std::min(oci->num_channels,
                                                    static_cast<unsigned int>(EM_MAX_CHANNELS_IN_LIST)));
    } else if (strcmp(param, "NonOperable") == 0) {
        char nonoper[512];
        dm_ctrl->get_capop_nonoper_str(oci, nonoper, sizeof(nonoper));
        rc = dm_ctrl->raw_data_set(p_data, nonoper);
    } else {
        em_printfout("Invalid param: %s\n", param);
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::capops_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    bus_data_prop_t *property = NULL;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int radio_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    if (radio_instance < 1 || static_cast<unsigned int>(radio_instance) > dm->get_num_radios()) {
        em_printfout("invalid radio instance %d\n", radio_instance);
        return bus_error_invalid_input;
    }
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    em_radio_info_t *ri = radio->get_radio_info();

    rc = dm_ctrl->capops_tget_params(dm, root, ri, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::capops_tget_params(dm_easy_mesh_t *dm, const char *root, em_radio_info_t *ri, bus_data_prop_t **property)
{
    bus_error_t rc = bus_error_success;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    unsigned int idx = 0;
    for (unsigned int i = 0; i < dm->get_num_op_class(); i++) {
        dm_op_class_t *op_class = dm->get_op_class(i);
        if (op_class == NULL) {
            continue;
        }
        em_op_class_info_t *oci = op_class->get_op_class_info();
        if (oci->id.type != em_op_class_type_capability) {
            continue;
        }
        if (memcmp(ri->id.ruid, oci->id.ruid, sizeof(oci->id.ruid)) != 0) {
            continue;
        }
        ++idx;

        char nonoper[512];
        dm_ctrl->get_capop_nonoper_str(oci, nonoper, sizeof(nonoper));

        dm_ctrl->property_append_tail(property, root, idx, "Class", oci->op_class);
        dm_ctrl->property_append_tail(property, root, idx, "MaxTxPower", oci->max_tx_power);
        dm_ctrl->property_append_tail(property, root, idx, "NumberOfNonOperChan",
                                      std::min(oci->num_channels,
                                               static_cast<unsigned int>(EM_MAX_CHANNELS_IN_LIST)));
        dm_ctrl->property_append_tail(property, root, idx, "NonOperable", nonoper);
    }

    return rc;
}

dm_bss_t *dm_easy_mesh_ctrl_t::get_dm_bss(dm_easy_mesh_t *dm, em_radio_info_t *ri, char *instance, bool is_num)
{
    unsigned int bcnt = 0;
    unsigned int idx = 0;
    mac_address_t mac = { 0 };

    if (is_num) {
        idx = static_cast<unsigned int>(atoi(instance));
    } else {
        dm_easy_mesh_t::string_to_macbytes(instance, mac);
    }

    for (unsigned int i = 0; i < dm->get_num_bss(); i++) {
        dm_bss_t *bss = dm->get_bss(i);
        em_bss_info_t *bi = bss->get_bss_info();
        if (memcmp(ri->id.ruid, bi->ruid.mac, sizeof(mac_address_t)) != 0 ||
            memcmp(bi->bssid.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) == 0) {
            continue;
        }
        ++bcnt;
        if (is_num) {
            if (bcnt == idx) {
                return bss;
            }
        } else {
            if (memcmp(mac, bi->bssid.mac, sizeof(mac_address_t)) == 0) {
                return bss;
            }
        }
    }

    return NULL;
}

dm_sta_t* dm_easy_mesh_ctrl_t::get_dm_sta(dm_easy_mesh_t *dm, em_bss_info_t *bi, int instance)
{
    int scnt = 0;
    mac_addr_str_t bss_str, sta_str;

    dm_sta_t *sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
    while (sta != NULL) {
        em_sta_info_t *si = sta->get_sta_info();
        dm_easy_mesh_t::macbytes_to_string(bi->bssid.mac, bss_str);
        dm_easy_mesh_t::macbytes_to_string(si->bssid, sta_str);
        em_printfout("Comparing bss:%s sta:%s", bss_str, sta_str);
        if (si->associated == 0 ||
            memcmp(bi->bssid.mac, si->bssid, sizeof(si->bssid)) != 0) {
            sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
            continue;
        }
        ++scnt;
        if (scnt == instance) {
            return sta;
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
    }

    return NULL;
}

bus_error_t dm_easy_mesh_ctrl_t::bss_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char val_str[MAX_EM_BUFF_SZ] = { 0 };
    unsigned int i = 0;
    int count = 0;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int radio_instance = 0, bss_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();
    em_bss_info_t *bi;
    mac_addr_str_t  radio_str, bss_str;

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    bss_instance = is_num ? atoi(instance) : 0;
    for(i = 0; i < dm->m_num_bss; i++) {
        bi = dm->get_bss_info(i);
        dm_easy_mesh_t::macbytes_to_string(bi->ruid.mac, bss_str);
        dm_easy_mesh_t::macbytes_to_string(ri->id.ruid, radio_str);
        if(memcmp(ri->id.ruid, bi->ruid.mac, sizeof(mac_address_t)) == 0 &&
           memcmp(bi->bssid.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) != 0) {
            count++;
            if(count == bss_instance) {
                break;
            }
        }
    }
    if (bss_instance < 1 || count != bss_instance) {
        em_printfout("BSS not found");
        return bus_error_invalid_namespace;
    }

    if (strcmp(param, "BSSID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->bssid.mac);
    } else if (strcmp(param, "SSID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->ssid);
    } else if (strcmp(param, "Enabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->enabled);
    } else if (strcmp(param, "LastChange") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->last_change);
    } else if (strcmp(param, "TimeStamp") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->timestamp);
    } else if (strcmp(param, "UnicastBytesSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->unicast_bytes_sent);
    } else if (strcmp(param, "UnicastBytesReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->unicast_bytes_rcvd);
    } else if (strcmp(param, "MulticastBytesSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->multicast_bytes_sent);
    } else if (strcmp(param, "MulticastBytesReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->multicast_bytes_rcvd);
    } else if (strcmp(param, "BroadcastBytesSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->broadcast_bytes_sent);
    } else if (strcmp(param, "BroadcastBytesReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->broadcast_bytes_rcvd);
    } else if (strcmp(param, "EstServiceParametersBE") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->est_svc_params_be);
    } else if (strcmp(param, "EstServiceParametersBK") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->est_svc_params_bk);
    } else if (strcmp(param, "EstServiceParametersVI") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->est_svc_params_vi);
    } else if (strcmp(param, "EstServiceParametersVO") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->est_svc_params_vo);
    } else if (strcmp(param, "ByteCounterUnits") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->byte_counter_units);
    } else if (strcmp(param, "Profile1bSTAsDisallowed") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->profile_1b_sta_allowed);
    } else if (strcmp(param, "Profile2bSTAsDisallowed") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->profile_2b_sta_allowed);
    } else if (strcmp(param, "AssociationAllowanceStatus") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->assoc_allowed_status);
    } else if (strcmp(param, "BackhaulUse") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, (bi->id.haul_type == em_haul_type_backhaul));
    } else if (strcmp(param, "FronthaulUse") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, (bi->id.haul_type == em_haul_type_fronthaul));
    } else if (strcmp(param, "R1disallowed") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->r1_disallowed);
    } else if (strcmp(param, "R2disallowed") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->r2_disallowed);
    } else if (strcmp(param, "MultiBSSID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->multi_bssid);
    } else if (strcmp(param, "TransmittedBSSID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->transmitted_bssid);
    } else if (strcmp(param, "FronthaulAKMsAllowed") == 0) {
        dm_ctrl->fill_bss_akms_allowed(dm, bi, false, val_str, sizeof(val_str));
        rc = dm_ctrl->raw_data_set(p_data, val_str);
    } else if (strcmp(param, "BackhaulAKMsAllowed") == 0) {
        dm_ctrl->fill_bss_akms_allowed(dm, bi, true, val_str, sizeof(val_str));
        rc = dm_ctrl->raw_data_set(p_data, val_str);
    } else if (strcmp(param, "QMDescriptor") == 0) {
        //rc = dm_ctrl->raw_data_set(p_data, bi->);
    } else if (strcmp(param, "STANumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bi->numberofsta);
    } else if (strcmp(param, "LinkRemovalImminent") == 0) {
        //rc = dm_ctrl->raw_data_set(p_data, bi->);
    } else if (strcmp(param, "FronthaulSuiteSelector") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0U);
    } else if (strcmp(param, "BackhaulSuiteSelector") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0U);
    } else {
        em_printfout("Invalid param: %s\n", param);
        rc = bus_error_invalid_input;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::bss_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    bus_data_prop_t *property = NULL;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int radio_instance = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

     dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    rc = dm_ctrl->bss_tget_params(dm, root, ri, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::bss_tget_params(dm_easy_mesh_t *dm, const char *root, em_radio_info_t *ri, bus_data_prop_t **property)
{
    char path[512];
    char val_str[MAX_EM_BUFF_SZ] = { 0 };
    bus_error_t rc = bus_error_success;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    unsigned int idx = 0;
    for (unsigned int i = 0; i < dm->get_num_bss(); i++) {
        dm_bss_t *bss = dm->get_bss(i);
        if (bss == NULL) {
            continue;
        }
        em_bss_info_t *bi = bss->get_bss_info();
        /* bss_get_inner(), sta_get_inner(), sta_tget_inner() and get_dm_bss() number the rows the same way. */
        if (memcmp(bi->bssid.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) == 0 ||
            memcmp(ri->id.ruid, bi->ruid.mac, sizeof(bi->ruid.mac)) != 0) {
            continue;
        }
        ++idx;

        dm_ctrl->property_append_tail(property, root, idx, "BSSID", bi->bssid.mac);
        dm_ctrl->property_append_tail(property, root, idx, "SSID", bi->ssid);
        dm_ctrl->property_append_tail(property, root, idx, "Enabled", bi->enabled);
        dm_ctrl->property_append_tail(property, root, idx, "ByteCounterUnits", bi->byte_counter_units);
        dm_ctrl->property_append_tail(property, root, idx, "BackhaulUse", (bi->id.haul_type == em_haul_type_backhaul));
        dm_ctrl->property_append_tail(property, root, idx, "FronthaulUse", (bi->id.haul_type == em_haul_type_fronthaul));
        memset(val_str, 0, sizeof(val_str));
        dm_ctrl->fill_bss_akms_allowed(dm, bi, false, val_str, sizeof(val_str));
        dm_ctrl->property_append_tail(property, root, idx, "FronthaulAKMsAllowed", val_str);
        dm_ctrl->property_append_tail(property, root, idx, "FronthaulSuiteSelector", 0U);
        memset(val_str, 0, sizeof(val_str));
        dm_ctrl->fill_bss_akms_allowed(dm, bi, true, val_str, sizeof(val_str));
        dm_ctrl->property_append_tail(property, root, idx, "BackhaulAKMsAllowed", val_str);
        dm_ctrl->property_append_tail(property, root, idx, "BackhaulSuiteSelector", 0U);
        dm_ctrl->property_append_tail(property, root, idx, "STANumberOfEntries", bi->numberofsta);

        snprintf(path, sizeof(path) - 1, "%s%d.STA.", root, idx);
        dm_ctrl->sta_tget_params(dm, path, bi, property);
    }

    return rc;
}

dm_sta_t *dm_easy_mesh_ctrl_t::get_dm_sta(dm_easy_mesh_t *dm, em_bss_info_t *bi, char *instance, bool is_num)
{
    unsigned int scnt = 0;
    unsigned int idx = 0;
    mac_address_t mac = { 0 };

    if (is_num) {
        idx = static_cast<unsigned int>(atoi(instance));
    } else {
        dm_easy_mesh_t::string_to_macbytes(instance, mac);
    }

    dm_sta_t *sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
    while (sta != NULL) {
        em_sta_info_t *si = sta->get_sta_info();
        if (si->associated == 0 ||
            memcmp(bi->bssid.mac, si->bssid, sizeof(mac_address_t)) != 0) {
            sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
            continue;
        }
        ++scnt;
        if (is_num) {
            if (scnt == idx) {
                return sta;
            }
        } else {
            if (memcmp(mac, si->id, sizeof(mac_address_t)) == 0) {
                return sta;
            }
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
    }

    return NULL;
}

/* Data Elements STA.MeasurementReport: the Measurement Report elements of the STA's last
 * beacon report, each base64 encoded, as a comma-separated list. */
std::string dm_easy_mesh_ctrl_t::get_sta_measurement_report_str(const em_sta_info_t *si)
{
    std::string list;
    const unsigned char *ie = si->beacon_report_elem;
    const unsigned char *end = si->beacon_report_elem + si->beacon_report_len;

    for (unsigned int i = 0; i < si->num_beacon_meas_report; i++) {
        if ((ie + 2 > end) || (ie + 2 + ie[1] > end)) {
            break;
        }
        if (!list.empty()) {
            list += ",";
        }
        list += em_crypto_t::base64_encode(ie, 2U + ie[1]);
        ie += 2 + ie[1];
    }

    return list;
}

bus_error_t dm_easy_mesh_ctrl_t::sta_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    unsigned int i = 0;
    int count = 0;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int radio_instance = 0, bss_instance = 0, sta_instance = 0;
    bus_error_t rc;

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();
    em_bss_info_t *bi;
    mac_addr_str_t  radio_str, bss_str;

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    bss_instance = is_num ? atoi(instance) : 0;
    for(i = 0; i < dm->m_num_bss; i++) {
        bi = dm->get_bss_info(i);
        dm_easy_mesh_t::macbytes_to_string(bi->ruid.mac, bss_str);
        dm_easy_mesh_t::macbytes_to_string(ri->id.ruid, radio_str);
        if(memcmp(ri->id.ruid, bi->ruid.mac, sizeof(mac_address_t)) == 0 &&
           memcmp(bi->bssid.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) != 0) {
            count++;
            if(count == bss_instance) {
                break;
            }
        }
    }
    if (bss_instance < 1 || count != bss_instance) {
        em_printfout("BSS not found");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    sta_instance = is_num ? atoi(instance) : 0;
    dm_sta_t *sta = dm_ctrl->get_dm_sta(dm, bi, sta_instance);
    if (sta == NULL) {
        em_printfout("sta is NULL\n");
        return bus_error_invalid_input;
    }
    /* The capability fields are derived from the stored (re)assoc request frame
       body, not persisted with the station record; decode before reading. */
    dm_sta_t::decode_sta_capability(sta);
    em_sta_info_t *si = sta->get_sta_info();

    if (strcmp(param, "MACAddress") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->id);
    } else if (strcmp(param, "TimeStamp") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->timestamp);
    } else if (strcmp(param, "HTCapabilities") == 0) {
        char caps_str[32] = {0};
        dm_ctrl->get_sta_ht_caps_str(si->ht_cap, caps_str, sizeof(caps_str));
        rc = dm_ctrl->raw_data_set(p_data, caps_str);
    } else if (strcmp(param, "VHTCapabilities") == 0) {
        char caps_str[32] = {0};
        dm_ctrl->get_sta_vht_caps_str(si->vht_cap, caps_str, sizeof(caps_str));
        rc = dm_ctrl->raw_data_set(p_data, caps_str);
    } else if (strcmp(param, "ClientCapabilities") == 0) {
        /* TR-181: base64-encoded frame body of the last (Re)Association Request. */
        std::string caps_b64;
        if (si->frame_body_len > 0) {
            caps_b64 = em_crypto_t::base64_encode(si->frame_body, si->frame_body_len);
        }
        rc = dm_ctrl->raw_data_set(p_data, caps_b64.c_str());
    } else if (strcmp(param, "LastDataDownlinkRate") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->last_dl_rate);
    } else if (strcmp(param, "LastDataUplinkRate") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->last_ul_rate);
    } else if (strcmp(param, "UtilizationReceive") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->util_rx);
    } else if (strcmp(param, "UtilizationTransmit") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->util_tx);
    } else if (strcmp(param, "EstMACDataRateDownlink") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->est_dl_rate);
    } else if (strcmp(param, "EstMACDataRateUplink") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->est_ul_rate);
    } else if (strcmp(param, "SignalStrength") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<int32_t> (si->rcpi));
    } else if (strcmp(param, "LastConnectTime") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->last_conn_time);
    } else if (strcmp(param, "BytesSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->bytes_tx);
    } else if (strcmp(param, "BytesReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->bytes_rx);
    } else if (strcmp(param, "PacketsSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->pkts_tx);
    } else if (strcmp(param, "PacketsReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->pkts_rx);
    } else if (strcmp(param, "ErrorsSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->errors_tx);
    } else if (strcmp(param, "ErrorsReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->errors_rx);
    } else if (strcmp(param, "RetransCount") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si->retrans_count);
    } else if (strcmp(param, "IPV4Address") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, "");
    } else if (strcmp(param, "IPV6Address") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, "");
    } else if (strcmp(param, "Hostname") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, "");
    } else if (strcmp(param, "PairwiseAKM") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0U);
    } else if (strcmp(param, "PairwiseCipher") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0U);
    } else if (strcmp(param, "RSNCapabilities") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0U);
    } else if (strcmp(param, "MeasurementReport") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, get_sta_measurement_report_str(si).c_str());
    } else if (strcmp(param, "MCSNSS") == 0) {
        char mcsnss_str[64] = {0};
        dm_ctrl->get_sta_he_mcsnss_str(si, mcsnss_str, sizeof(mcsnss_str));
        rc = dm_ctrl->raw_data_set(p_data, mcsnss_str);
    } else {
        bool wifi6_val = false;
        if (dm_ctrl->sta_wifi6_cap_value(si, param, &wifi6_val)) {
            rc = dm_ctrl->raw_data_set(p_data, wifi6_val);
        } else {
            em_printfout("Invalid param: %s\n", param);
            rc = bus_error_invalid_input;
        }
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::sta_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    bus_data_prop_t *property = NULL;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int radio_instance = 0, bss_instance = 0;
    unsigned int i = 0;
    int count = 0;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        printf("device not found\n");
        return bus_error_invalid_namespace;
    }

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    radio_instance = is_num ? atoi(instance) : 0;
    dm_radio_t *radio = &dm->m_radio[radio_instance - 1];
    if (radio == NULL) {
        em_printfout("radio is NULL\n");
        return bus_error_invalid_input;
    }
    em_radio_info_t *ri = radio->get_radio_info();
    em_bss_info_t *bi;
    mac_addr_str_t  radio_str, bss_str;

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    bss_instance = is_num ? atoi(instance) : 0;
    for(i = 0; i < dm->m_num_bss; i++) {
        bi = dm->get_bss_info(i);
        dm_easy_mesh_t::macbytes_to_string(bi->ruid.mac, bss_str);
        dm_easy_mesh_t::macbytes_to_string(ri->id.ruid, radio_str);
        if(memcmp(ri->id.ruid, bi->ruid.mac, sizeof(mac_address_t)) == 0 &&
           memcmp(bi->bssid.mac, ZERO_MAC_ADDR, sizeof(ZERO_MAC_ADDR)) != 0) {
            count++;
            if(count == bss_instance) {
                break;
            }
        }
    }
    if (bss_instance < 1 || count != bss_instance) {
        em_printfout("BSS not found");
        return bus_error_invalid_namespace;
    }

    rc = dm_ctrl->sta_tget_params(dm, root, bi, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::sta_tget_params(dm_easy_mesh_t *dm, const char *root, em_bss_info_t *bi, bus_data_prop_t **property)
{
    bus_error_t rc = bus_error_success;

    unsigned int idx = 0;
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    dm_sta_t *sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
    while (sta != NULL) {
        em_sta_info_t *si = sta->get_sta_info();
        if (si->associated == 0 ||
            memcmp(bi->bssid.mac, si->bssid, sizeof(si->bssid)) != 0) {
            sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
            continue;
        }
        ++idx;

        /* Derived capability fields; decode before reading (see sta_get_inner). */
        dm_sta_t::decode_sta_capability(sta);

        char ht_caps_str[32] = {0};
        char vht_caps_str[32] = {0};
        dm_ctrl->get_sta_ht_caps_str(si->ht_cap, ht_caps_str, sizeof(ht_caps_str));
        dm_ctrl->get_sta_vht_caps_str(si->vht_cap, vht_caps_str, sizeof(vht_caps_str));

        std::string client_caps_b64;
        if (si->frame_body_len > 0) {
            client_caps_b64 = em_crypto_t::base64_encode(si->frame_body, si->frame_body_len);
        }

        dm_ctrl->property_append_tail(property, root, idx, "MACAddress", si->id);
        dm_ctrl->property_append_tail(property, root, idx, "HTCapabilities", ht_caps_str);
        dm_ctrl->property_append_tail(property, root, idx, "VHTCapabilities", vht_caps_str);
        dm_ctrl->property_append_tail(property, root, idx, "ClientCapabilities", client_caps_b64.c_str());

        for (unsigned int wi = 0; wi < sizeof(sta_wifi6_cap_members) / sizeof(sta_wifi6_cap_members[0]); wi++) {
            bool wifi6_val = false;
            em_long_string_t wifi6_name;
            snprintf(wifi6_name, sizeof(wifi6_name), "WiFi6Capabilities.%s", sta_wifi6_cap_members[wi]);
            if (strcmp(sta_wifi6_cap_members[wi], "MCSNSS") == 0) {
                char mcsnss_str[64] = {0};
                dm_ctrl->get_sta_he_mcsnss_str(si, mcsnss_str, sizeof(mcsnss_str));
                dm_ctrl->property_append_tail(property, root, idx, wifi6_name, mcsnss_str);
                continue;
            }
            (void)dm_ctrl->sta_wifi6_cap_value(si, sta_wifi6_cap_members[wi], &wifi6_val);
            dm_ctrl->property_append_tail(property, root, idx, wifi6_name, wifi6_val);
        }
        dm_ctrl->property_append_tail(property, root, idx, "LastDataDownlinkRate", si->last_dl_rate);
        dm_ctrl->property_append_tail(property, root, idx, "LastDataUplinkRate", si->last_ul_rate);
        dm_ctrl->property_append_tail(property, root, idx, "UtilizationReceive", si->util_rx);
        dm_ctrl->property_append_tail(property, root, idx, "UtilizationTransmit", si->util_tx);
        dm_ctrl->property_append_tail(property, root, idx, "EstMACDataRateDownlink", si->est_dl_rate);
        dm_ctrl->property_append_tail(property, root, idx, "EstMACDataRateUplink", si->est_ul_rate);
        dm_ctrl->property_append_tail(property, root, idx, "SignalStrength", static_cast<int32_t> (si->rcpi));
        dm_ctrl->property_append_tail(property, root, idx, "LastConnectTime", si->last_conn_time);
        dm_ctrl->property_append_tail(property, root, idx, "BytesSent", si->bytes_tx);
        dm_ctrl->property_append_tail(property, root, idx, "BytesReceived", si->bytes_rx);
        dm_ctrl->property_append_tail(property, root, idx, "PacketsSent", si->pkts_tx);
        dm_ctrl->property_append_tail(property, root, idx, "PacketsReceived", si->pkts_rx);
        dm_ctrl->property_append_tail(property, root, idx, "ErrorsSent", si->errors_tx);
        dm_ctrl->property_append_tail(property, root, idx, "ErrorsReceived", si->errors_rx);
        dm_ctrl->property_append_tail(property, root, idx, "RetransCount", si->retrans_count);
        dm_ctrl->property_append_tail(property, root, idx, "IPV4Address", "");
        dm_ctrl->property_append_tail(property, root, idx, "IPV6Address", "");
        dm_ctrl->property_append_tail(property, root, idx, "Hostname", "");
        dm_ctrl->property_append_tail(property, root, idx, "PairwiseAKM", 0U);
        dm_ctrl->property_append_tail(property, root, idx, "PairwiseCipher", 0U);
        dm_ctrl->property_append_tail(property, root, idx, "RSNCapabilities", 0U);
        dm_ctrl->property_append_tail(property, root, idx, "MeasurementReport", get_sta_measurement_report_str(si).c_str());
        sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::unassocsta_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    int sta_instance = 0;
    em_unassoc_sta_metric_entry_t *entries[EM_MAX_UNASSOC_STA];
    unsigned int count;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("device not found");
        return bus_error_invalid_namespace;
    }

    /* Radio instance is a number or the base64(RUID) alias */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (is_num && ((atoi(instance) < 1) || (static_cast<unsigned int>(atoi(instance)) > dm->get_num_radios()))) {
        em_printfout("radio not found");
        return bus_error_invalid_namespace;
    }
    dm_radio_t *radio = dm_ctrl->get_dm_radio(dm, instance, is_num);
    if (radio == NULL) {
        em_printfout("radio not found");
        return bus_error_invalid_namespace;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    sta_instance = is_num ? atoi(instance) : 0;
    count = dm->get_unassoc_sta_metrics(ri->id.ruid, entries, EM_MAX_UNASSOC_STA);
    if ((sta_instance < 1) || (static_cast<unsigned int>(sta_instance) > count)) {
        em_printfout("unassociated STA not found");
        return bus_error_invalid_namespace;
    }
    em_unassoc_sta_metric_entry_t *entry = entries[sta_instance - 1];

    if (strcmp(param, "MACAddress") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, entry->sta_mac);
    } else if (strcmp(param, "SignalStrength") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<int32_t>(entry->rcpi));
    } else if (strcmp(param, "OperatingClass") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int>(entry->op_class));
    } else if (strcmp(param, "Channel") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<unsigned int>(entry->channel));
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_invalid_input;
    }
    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::unassocsta_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_data_prop_t *property = NULL;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("device not found");
        return bus_error_invalid_namespace;
    }

    /* Radio instance is a number or the base64(RUID) alias */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (is_num && ((atoi(instance) < 1) || (static_cast<unsigned int>(atoi(instance)) > dm->get_num_radios()))) {
        em_printfout("radio not found");
        return bus_error_invalid_namespace;
    }
    dm_radio_t *radio = dm_ctrl->get_dm_radio(dm, instance, is_num);
    if (radio == NULL) {
        em_printfout("radio not found");
        return bus_error_invalid_namespace;
    }
    em_radio_info_t *ri = radio->get_radio_info();

    rc = dm_ctrl->unassocsta_tget_params(dm, root, ri, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }
    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::unassocsta_tget_params(dm_easy_mesh_t *dm, const char *root, em_radio_info_t *ri, bus_data_prop_t **property)
{
    em_unassoc_sta_metric_entry_t *entries[EM_MAX_UNASSOC_STA];
    unsigned int count;
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    count = dm->get_unassoc_sta_metrics(ri->id.ruid, entries, EM_MAX_UNASSOC_STA);
    for (unsigned int i = 0; i < count; i++) {
        em_unassoc_sta_metric_entry_t *entry = entries[i];
        unsigned int idx = i + 1;

        dm_ctrl->property_append_tail(property, root, idx, "MACAddress", entry->sta_mac);
        dm_ctrl->property_append_tail(property, root, idx, "SignalStrength", static_cast<int32_t>(entry->rcpi));
        dm_ctrl->property_append_tail(property, root, idx, "OperatingClass", static_cast<unsigned int>(entry->op_class));
        dm_ctrl->property_append_tail(property, root, idx, "Channel", static_cast<unsigned int>(entry->channel));
    }
    return bus_error_success;
}

dm_ap_mld_t *dm_easy_mesh_ctrl_t::get_dm_ap_mld(dm_easy_mesh_t *dm, char *instance, bool is_num)
{
    dm_ap_mld_t *ap_mld;
    em_long_string_t key;
    unsigned int haul_type, num_hauls = em_haul_type_max;

    if ((dm == NULL) || (instance == NULL) || (instance[0] == '\0')) {
        return NULL;
    }

    if (is_num) {
        unsigned int idx = static_cast<unsigned int>(atoi(instance));
        unsigned int cnt = 0;
        for (haul_type = 0; haul_type < num_hauls; haul_type++) {
            dm_easy_mesh_t::get_ap_mld_key(dm->get_agent_al_interface_mac(), static_cast<em_haul_type_t>(haul_type), key, sizeof(key));
            ap_mld = (dm->m_ap_mld_map != NULL) ? static_cast<dm_ap_mld_t *> (hash_map_get(dm->m_ap_mld_map, key)) : NULL;
            if (ap_mld == NULL) {
                /* This haul type has no AP MLD entry; skip without consuming an instance number */
                continue;
            }
            if (++cnt == idx) {
                return ap_mld;
            }
        }
        return NULL;
    }

    /* MAC-based alias lookup is unaffected by ordering — match is by content, not position */
    for (ap_mld = dm->get_first_ap_mld(); ap_mld != NULL; ap_mld = dm->get_next_ap_mld(ap_mld)) {
        char mac_str[18];
        em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();
        if (!ami->mac_addr_valid) {
            continue;
        }
        dm_easy_mesh_t::macbytes_to_string(const_cast<unsigned char *> (ami->mac_addr), mac_str);
        if (strcmp(instance, mac_str) == 0) {
            return ap_mld;
        }
    }

    return NULL;
}

bus_error_t dm_easy_mesh_ctrl_t::apmld_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_ap_mld_t *ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

    if (strcmp(param, "MLDMACAddress") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, ami->mac_addr);
    } else if (strcmp(param, "AffiliatedAPNumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, ami->num_affiliated_ap);
    } else if (strcmp(param, "STAMLDNumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_destination_not_found;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::apmld_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_data_prop_t *property = NULL;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    rc = dm_ctrl->apmld_tget_params(dm, root, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::apmld_tget_params(dm_easy_mesh_t *dm, const char *root, bus_data_prop_t **property)
{
    char path[512];
    bus_error_t rc = bus_error_success;
    em_long_string_t key;
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Enumerate in the same canonical haul-type order as get_dm_ap_mld() so the
     * instance numbers listed here match single-instance gets. Only entries that
     * exist in the map consume an instance number. */
    unsigned int idx = 0;
    unsigned int haul_type, num_hauls = em_haul_type_max;
    for (haul_type = 0; haul_type < num_hauls; haul_type++) {
        dm_easy_mesh_t::get_ap_mld_key(dm->get_agent_al_interface_mac(), static_cast<em_haul_type_t>(haul_type), key, sizeof(key));
        dm_ap_mld_t *ap_mld = (dm->m_ap_mld_map != NULL) ? static_cast<dm_ap_mld_t *> (hash_map_get(dm->m_ap_mld_map, key)) : NULL;
        if (ap_mld == NULL) {
            continue;
        }
        idx++;
        /* Get info structure for ap_mld object */
        em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

        dm_ctrl->property_append_tail(property, root, idx, "MLDMACAddress", ami->mac_addr);
        dm_ctrl->property_append_tail(property, root, idx, "AffiliatedAPNumberOfEntries", ami->num_affiliated_ap);
        dm_ctrl->property_append_tail(property, root, idx, "STAMLDNumberOfEntries", 0);

        dm_ctrl->property_append_tail(property, root, idx, "APMLDConfig.EMLMREnabled", ami->emlmr);
        dm_ctrl->property_append_tail(property, root, idx, "APMLDConfig.EMLSREnabled", ami->emlsr);
        dm_ctrl->property_append_tail(property, root, idx, "APMLDConfig.STREnabled", ami->str);
        dm_ctrl->property_append_tail(property, root, idx, "APMLDConfig.NSTREnabled", ami->nstr);

        snprintf(path, sizeof(path) - 1, "%s%d.AffiliatedAP.", root, idx);
        dm_ctrl->affap_tget_params(dm, path, ami, property);

        snprintf(path, sizeof(path) - 1, "%s%d.STAMLD.", root, idx);
        dm_ctrl->stamld_tget_params(dm, path, ami, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::apmldcfg_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_ap_mld_t *ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

    if (strcmp(param, "EMLMREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, ami->emlmr);
    } else if (strcmp(param, "EMLSREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, ami->emlsr);
    } else if (strcmp(param, "STREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, ami->str);
    } else if (strcmp(param, "NSTREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, ami->nstr);
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_destination_not_found;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::apmldcfg_set_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bool value;
    uint8_t mode_bit;
    bool capability_ready;
    bool mode_supported;
    bool *field;
    dm_easy_mesh_ctrl_t *dm_ctrl;
    dm_easy_mesh_t *dm;
    dm_ap_mld_t *ap_mld;
    em_ap_mld_info_t *ami;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    if (p_data->data_type != bus_data_type_boolean) {
        em_printfout("Invalid data type for %s", name);
        return bus_error_invalid_input;
    }
    value = p_data->raw_data.b;

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    ami = ap_mld->get_ap_mld_info();
    if (strcmp(param, "EMLMREnabled") == 0) mode_bit = EM_MLO_MODE_EMLMR;
    else if (strcmp(param, "EMLSREnabled") == 0) mode_bit = EM_MLO_MODE_EMLSR;
    else if (strcmp(param, "STREnabled") == 0) mode_bit = EM_MLO_MODE_STR;
    else if (strcmp(param, "NSTREnabled") == 0) mode_bit = EM_MLO_MODE_NSTR;
    else mode_bit = 0;
    if (mode_bit == 0) {
        em_printfout("Invalid param: %s", param);
        return bus_error_destination_not_found;
    }

    capability_ready = false;
    mode_supported = true;
    if ((ami == NULL) || (ami->num_affiliated_ap == 0)) {
        mode_supported = false;
    } else {
        bool all_capabilities_found = true;
        bool mode_supported_by_radio;
        em_radio_cap_info_t *capability;
        em_radio_cap_info_t *candidate;
        const em_wifi7_mlo_cap_support_tlv_t *mlo_cap;

        for (unsigned int i = 0; i < ami->num_affiliated_ap; i++) {
            capability = NULL;
            for (unsigned int radio = 0; radio < dm->get_num_radios(); radio++) {
                candidate = dm->get_radio_cap_info(radio);
                if ((candidate != NULL) &&
                    (memcmp(candidate->ruid.mac, ami->affiliated_ap[i].ruid.mac,
                        sizeof(mac_address_t)) == 0)) {
                    capability = candidate;
                    break;
                }
            }

            if (capability == NULL) {
                all_capabilities_found = false;
                mode_supported = false;
                continue;
            }
            capability_ready = true;

            mlo_cap = &capability->wifi7_cap.mlo_cap_support;
            if (mode_bit == EM_MLO_MODE_STR) mode_supported_by_radio = mlo_cap->ap_str_support;
            else if (mode_bit == EM_MLO_MODE_NSTR) mode_supported_by_radio = mlo_cap->ap_nstr_support;
            else if (mode_bit == EM_MLO_MODE_EMLSR) mode_supported_by_radio = mlo_cap->ap_emlsr_support;
            else mode_supported_by_radio = mlo_cap->ap_emlmr_support;
            mode_supported = mode_supported && mode_supported_by_radio;
        }

        mode_supported = capability_ready && all_capabilities_found && mode_supported;
    }
    if (value && !capability_ready) {
        em_printfout("AP-MLD %s rejected: device capabilities are not available", param);
        return bus_error_invalid_operation;
    }
    if (value && !mode_supported) {
        em_printfout("AP-MLD %s rejected: mode is not supported by all affiliated radios", param);
        return bus_error_invalid_input;
    }

    field = NULL;
    if (mode_bit == EM_MLO_MODE_EMLMR) field = &ami->emlmr;
    else if (mode_bit == EM_MLO_MODE_EMLSR) field = &ami->emlsr;
    else if (mode_bit == EM_MLO_MODE_STR) field = &ami->str;
    else if (mode_bit == EM_MLO_MODE_NSTR) field = &ami->nstr;

    if (*field == value) {
        em_printfout("AP-MLD ssid=\"%s\" %s already=%s", ami->ssid, param, value ? "true" : "false");
        return bus_error_success;
    }
    *field = value;

    em_printfout("Set AP-MLD ssid=\"%s\" %s=%s", ami->ssid, param, value ? "true" : "false");

    return bus_error_success;
}

bus_error_t dm_easy_mesh_ctrl_t::affap_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_ap_mld_t *ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

    /* Extract aff_ap instance and get info struct for that aff_ap */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    int idx = atoi(instance);
    if (!is_num || idx <= 0 || idx > ami->num_affiliated_ap) {
        em_printfout("AffiliatedAP not found");
        return bus_error_invalid_namespace;
    }
    em_affiliated_ap_info_t *aai = &ami->affiliated_ap[idx - 1];

    if (strcmp(param, "BSSID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, aai->mac_addr);
    } else if (strcmp(param, "LinkID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, aai->link_id);
    } else if (strcmp(param, "RUID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, aai->ruid.mac);
    } else if (strcmp(param, "PacketsSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else if (strcmp(param, "PacketsReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else if (strcmp(param, "ErrorsSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else if (strcmp(param, "UnicastBytesSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else if (strcmp(param, "UnicastBytesReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else if (strcmp(param, "MulticastBytesSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else if (strcmp(param, "MulticastBytesReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else if (strcmp(param, "BroadcastBytesSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else if (strcmp(param, "BroadcastBytesReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_destination_not_found;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::affap_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_data_prop_t *property = NULL;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_ap_mld_t *ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

    rc = dm_ctrl->affap_tget_params(dm, root, ami, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::affap_tget_params(dm_easy_mesh_t *dm, const char *root, em_ap_mld_info_t *ami, bus_data_prop_t **property)
{
    bus_error_t rc = bus_error_success;
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    for (unsigned int idx = 1; idx <= ami->num_affiliated_ap; idx++) {
        em_affiliated_ap_info_t *aai = &ami->affiliated_ap[idx - 1];

        dm_ctrl->property_append_tail(property, root, idx, "BSSID", aai->mac_addr);
        dm_ctrl->property_append_tail(property, root, idx, "LinkID", aai->link_id);
        dm_ctrl->property_append_tail(property, root, idx, "RUID", aai->ruid.mac);
        dm_ctrl->property_append_tail(property, root, idx, "PacketsSent", 0);
        dm_ctrl->property_append_tail(property, root, idx, "PacketsReceived", 0);
        dm_ctrl->property_append_tail(property, root, idx, "ErrorsSent", 0);
        dm_ctrl->property_append_tail(property, root, idx, "UnicastBytesSent", 0);
        dm_ctrl->property_append_tail(property, root, idx, "UnicastBytesReceived", 0);
        dm_ctrl->property_append_tail(property, root, idx, "MulticastBytesSent", 0);
        dm_ctrl->property_append_tail(property, root, idx, "MulticastBytesReceived", 0);
        dm_ctrl->property_append_tail(property, root, idx, "BroadcastBytesSent", 0);
        dm_ctrl->property_append_tail(property, root, idx, "BroadcastBytesReceived", 0);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::ethif_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }
    em_device_info_t *di = dm->get_device()->get_device_info();

    /* Skip the X_AIRTIES_Ethernet object, then extract the numeric Interface instance */
    name = strchr(name, '.');
    if (name == NULL) {
        return bus_error_invalid_input;
    }
    ++name;
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    int idx = atoi(instance);
    eth_snapshot_t snap;
    eth_take_snapshot(di, &snap);
    if (!is_num || idx <= 0 || idx > snap.num_ports) {
        em_printfout("Ethernet Interface not found");
        return bus_error_invalid_namespace;
    }
    em_eth_port_t port = snap.ports[idx - 1];
    em_eth_port_t *st = &port;
    em_eth_stats_t stats = eth_find_stats(&snap, port.port_id);

    const em_eth_port_neigh_t *nb = eth_find_neigh(&snap, st->port_id);

    /* Device.{i}. and APDevice.{i}. sub-tables of the interface */
    bool is_ap_dev = (strncmp(name, "APDevice.", strlen("APDevice.")) == 0);
    if (is_ap_dev || (strncmp(name, "Device.", strlen("Device.")) == 0)) {
        unsigned int num = (nb == NULL) ? 0 : (is_ap_dev ? nb->num_1905 : nb->num_non1905);
        name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
        int sidx = atoi(instance);
        if (!is_num || sidx <= 0 || static_cast<unsigned int>(sidx) > num) {
            em_printfout("Ethernet neighbor not found");
            return bus_error_invalid_namespace;
        }
        const unsigned char *mac = is_ap_dev ? nb->neigh_1905[sidx - 1] : nb->neigh_non1905[sidx - 1];
        if (strcmp(param, "MACAddress") == 0) {
            rc = dm_ctrl->raw_data_set(p_data, const_cast<unsigned char *>(mac));
        } else if (is_ap_dev && (strcmp(param, "Upstream") == 0)) {
            rc = dm_ctrl->raw_data_set(p_data, ethif_is_upstream(ethif_build_depths(), dm->get_agent_al_interface_mac(), mac));
        } else {
            em_printfout("Invalid param: %s", param);
            rc = bus_error_destination_not_found;
        }
        return rc;
    }

    if (strcmp(param, "DeviceNumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint32_t>(nb == NULL ? 0 : nb->num_non1905));
    } else if (strcmp(param, "APDeviceNumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint32_t>(nb == NULL ? 0 : nb->num_1905));
    } else if (strcmp(param, "PortID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, st->port_id);
    } else if (strcmp(param, "Name") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<const char *>(st->name));
    } else if (strcmp(param, "MACAddress") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, st->mac);
    } else if (strcmp(param, "Enable") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<bool>(st->admin_up));
    } else if (strcmp(param, "Status") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, st->link_up ? "Up" : "Down");
    } else if (strcmp(param, "DuplexMode") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, st->full_duplex ? "Full" : "Half");
    } else if (strcmp(param, "MaxBitRate") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint32_t>(em_eth_link_type_to_mbps(st->max_link_type)));
    } else if (strcmp(param, "CurrentBitRate") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint32_t>(em_eth_link_type_to_mbps(st->cur_link_type)));
    } else if (strcmp(param, "BytesSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint64_t>(stats.bytes_sent));
    } else if (strcmp(param, "BytesReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint64_t>(stats.bytes_recv));
    } else if (strcmp(param, "PacketsSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint64_t>(stats.packets_sent));
    } else if (strcmp(param, "PacketsReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint64_t>(stats.packets_recv));
    } else if (strcmp(param, "ErrorsSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint64_t>(stats.tx_errors));
    } else if (strcmp(param, "ErrorsReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint64_t>(stats.rx_errors));
    } else if (strcmp(param, "MulticastPacketsReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, static_cast<uint64_t>(stats.mcast_packets_recv));
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_destination_not_found;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::ethif_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_data_prop_t *property = NULL;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* "<dev>.X_AIRTIES_Ethernet.Interface.", optionally followed by "<n>.Device." or "<n>.APDevice." */
    char if_root[sizeof(bus_name_string_t)] = { 0 };
    unsigned int if_idx = 0;
    int sub = 0;
    unsigned int nb_idx = 0;
    const char *tbl = strstr(name, "Interface.");
    if (tbl == NULL) {
        return bus_error_invalid_namespace;
    }
    tbl += strlen("Interface.");
    snprintf(if_root, sizeof(if_root) - 1, "%.*s", static_cast<int>(tbl - root), root);
    if (*tbl != '\0') {
        name = dm_ctrl->get_table_instance(tbl - 1, instance, MAX_INSTANCE_LEN, &is_num);
        if_idx = static_cast<unsigned int>(atoi(instance));
        if (!is_num || (if_idx == 0)) {
            return bus_error_invalid_namespace;
        }
        sub = (strncmp(name, "APDevice.", strlen("APDevice.")) == 0) ? 2 : ((strncmp(name, "Device.", strlen("Device.")) == 0) ? 1 : 0);
        if (sub != 0) {
            /* Optional neighbor instance after Device. / APDevice. */
            dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
            if (instance[0] != '\0') {
                nb_idx = static_cast<unsigned int>(atoi(instance));
                if (!is_num || (nb_idx == 0)) {
                    return bus_error_invalid_namespace;
                }
            }
        }
    }

    rc = dm_ctrl->ethif_tget_params(if_root, dm, &property, if_idx, sub, nb_idx);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::ethif_tget_params(const char *root, dm_easy_mesh_t *dm, bus_data_prop_t **property, unsigned int if_idx, int sub, unsigned int nb_idx)
{
    eth_snapshot_t snap;
    eth_take_snapshot(dm->get_device()->get_device_info(), &snap);
    if (if_idx > snap.num_ports) {
        return bus_error_invalid_namespace;
    }
    ethif_depth_cache_t depth_cache;
    return eth_append_rows(root, &snap, dm->get_agent_al_interface_mac(), if_idx, sub, nb_idx, property, depth_cache);
}

dm_assoc_sta_mld_t *dm_easy_mesh_ctrl_t::get_dm_sta_mld(dm_easy_mesh_t *dm, em_ap_mld_info_t *ami, char *instance, bool is_num)
{
    dm_assoc_sta_mld_t *sta_mld = NULL;

    if (is_num) {
        unsigned int cnt = 0;
        unsigned int idx = static_cast<unsigned int>(atoi(instance) - 1);
        for (unsigned int i = 0; i < dm->get_num_assoc_sta_mld(); i++) {
            dm_assoc_sta_mld_t *sta_mld = &dm->m_assoc_sta_mld[i]; /* no getter? */
            em_assoc_sta_mld_info_t *smi = sta_mld->get_assoc_sta_mld_info();
            if (memcmp(ami->mac_addr, smi->ap_mld_mac_addr, sizeof(mac_address_t)) != 0) {
                /* sta_mld does belong to ap_mld */
                ++cnt;
                if (cnt == idx) {
                    return sta_mld;
                }
            }
        }
    }

    for (unsigned int i = 0; i < dm->get_num_assoc_sta_mld(); i++) {
        char mac_str[18];
        dm_assoc_sta_mld_t *sta_mld = &dm->m_assoc_sta_mld[i]; /* no getter? */
        em_assoc_sta_mld_info_t *smi = sta_mld->get_assoc_sta_mld_info();
        dm_easy_mesh_t::macbytes_to_string(const_cast<unsigned char *> (smi->mac_addr), mac_str);
        if (strcmp(instance, mac_str) == 0) {
            return sta_mld;
        }
    }

    return sta_mld;
}

bus_error_t dm_easy_mesh_ctrl_t::stamld_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_ap_mld_t *ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

    /* Extract assoc_sta_mld instance (numeric or alias), find the
     * assoc_sta_mld dm object for that instance, and finally get info struct
     * for assoc_sta_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_assoc_sta_mld_t *sta_mld = dm_ctrl->get_dm_sta_mld(dm, ami, instance, is_num);
    if (sta_mld == NULL) {
        em_printfout("STAMLD not found");
        return bus_error_invalid_namespace;
    }
    em_assoc_sta_mld_info_t *smi = sta_mld->get_assoc_sta_mld_info();

    dm_sta_t *sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
    em_sta_info_t *si = NULL;
    while (sta != NULL) {
        si = sta->get_sta_info();
        if (si->associated && memcmp(smi->mac_addr, si->id, sizeof(mac_addr_t)) != 0) {
            break;
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
        si = NULL;
    }

    if (strcmp(param, "MLDMACAddress") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, smi->mac_addr);
    } else if (strcmp(param, "IsbSTA") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, 0);
    } else if (strcmp(param, "LastConnectTime") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->last_conn_time : 0);
    } else if (strcmp(param, "BytesSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->bytes_tx : 0);
    } else if (strcmp(param, "BytesReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->bytes_rx : 0);
    } else if (strcmp(param, "PacketsSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->pkts_tx : 0);
    } else if (strcmp(param, "PacketsReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->pkts_rx : 0);
    } else if (strcmp(param, "ErrorsSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->errors_tx : 0);
    } else if (strcmp(param, "ErrorsReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->errors_rx : 0);
    } else if (strcmp(param, "RetransCount") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->retrans_count : 0);
    } else if (strcmp(param, "AffiliatedSTANumberOfEntries") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, smi->num_affiliated_sta);
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_destination_not_found;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::stamld_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_data_prop_t *property = NULL;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_ap_mld_t *ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

    rc = dm_ctrl->stamld_tget_params(dm, root, ami, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::stamld_tget_params(dm_easy_mesh_t *dm, const char *root, em_ap_mld_info_t *ami, bus_data_prop_t **property)
{
    char path[512];
    bus_error_t rc = bus_error_success;
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    unsigned int idx = 0;
    for (unsigned int cnt = 0; cnt < dm->get_num_assoc_sta_mld(); cnt++) {
        /* First find assoc_sta_mld for this ap_mld */
        dm_assoc_sta_mld_t *sta_mld = &dm->m_assoc_sta_mld[cnt]; /* no getter? */
        em_assoc_sta_mld_info_t *smi = sta_mld->get_assoc_sta_mld_info();
        if (memcmp(ami->mac_addr, smi->ap_mld_mac_addr, sizeof(mac_address_t)) != 0) {
            /* sta_mld does not belong to this ap_mld, skip */
            continue;
        }
        /* Now find sta for this assoc_sta_mld */
        dm_sta_t *sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
        em_sta_info_t *si = NULL;
        while (sta != NULL) {
            si = sta->get_sta_info();
            if (si->associated && memcmp(smi->mac_addr, si->id, sizeof(mac_addr_t)) != 0) {
                break;
            }
            sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
            si = NULL;
        }
        ++idx;

        dm_ctrl->property_append_tail(property, root, idx, "MLDMACAddress", smi->mac_addr);
        dm_ctrl->property_append_tail(property, root, idx, "IsbSTA", 0);
        dm_ctrl->property_append_tail(property, root, idx, "LastConnectTime", si ? si->last_conn_time : 0);
        dm_ctrl->property_append_tail(property, root, idx, "BytesReceived", si ? si->bytes_rx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "BytesSent", si ? si->bytes_tx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "PacketsReceived", si ? si->pkts_rx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "PacketsSent", si ? si->pkts_tx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "ErrorsReceived", si ? si->errors_rx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "ErrorsSent", si ? si->errors_tx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "RetransCount", si ? si->retrans_count : 0);
        dm_ctrl->property_append_tail(property, root, idx, "AffiliatedSTANumberOfEntries", smi->num_affiliated_sta);

        dm_ctrl->property_append_tail(property, root, idx, "STAMLDConfig.EMLMRSupport", smi->emlmr);
        dm_ctrl->property_append_tail(property, root, idx, "STAMLDConfig.EMLSRSupport", smi->emlsr);
        dm_ctrl->property_append_tail(property, root, idx, "STAMLDConfig.STRSupport", smi->str);
        dm_ctrl->property_append_tail(property, root, idx, "STAMLDConfig.NSTRSupport", smi->nstr);

        dm_ctrl->property_append_tail(property, root, idx, "WiFi7Capabilities.EMLMRSupport", smi->emlmr);
        dm_ctrl->property_append_tail(property, root, idx, "WiFi7Capabilities.EMLSRSupport", smi->emlsr);
        dm_ctrl->property_append_tail(property, root, idx, "WiFi7Capabilities.STRSupport", smi->str);
        dm_ctrl->property_append_tail(property, root, idx, "WiFi7Capabilities.NSTRSupport", smi->nstr);

        snprintf(path, sizeof(path) - 1, "%s%d.AffiliatedSTA.", root, idx);
        dm_ctrl->affsta_tget_params(dm, path, smi, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::wifi7caps_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_ap_mld_t *ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

    /* Extract assoc_sta_mld instance (numeric or alias), find the
     * assoc_sta_mld dm object for that instance, and finally get info struct
     * for assoc_sta_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_assoc_sta_mld_t *sta_mld = dm_ctrl->get_dm_sta_mld(dm, ami, instance, is_num);
    if (sta_mld == NULL) {
        em_printfout("STAMLD not found");
        return bus_error_invalid_namespace;
    }
    em_assoc_sta_mld_info_t *smi = sta_mld->get_assoc_sta_mld_info();

    if (strcmp(param, "EMLMRSupport") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, smi->emlmr);
    } else if (strcmp(param, "EMLSRSupport") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, smi->emlsr);
    } else if (strcmp(param, "STRSupport") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, smi->str);
    } else if (strcmp(param, "NSTRSupport") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, smi->nstr);
    } else {
        em_printfout("Invalid param: %s\n", param);
        rc = bus_error_destination_not_found;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::stamldcfg_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_ap_mld_t *ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

    /* Extract assoc_sta_mld instance (numeric or alias), find the
     * assoc_sta_mld dm object for that instance, and finally get info struct
     * for assoc_sta_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_assoc_sta_mld_t *sta_mld = dm_ctrl->get_dm_sta_mld(dm, ami, instance, is_num);
    if (sta_mld == NULL) {
        em_printfout("STAMLD not found");
        return bus_error_invalid_namespace;
    }
    em_assoc_sta_mld_info_t *smi = sta_mld->get_assoc_sta_mld_info();

    if (strcmp(param, "EMLMREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, smi->emlmr);
    } else if (strcmp(param, "EMLSREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, smi->emlsr);
    } else if (strcmp(param, "STREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, smi->str);
    } else if (strcmp(param, "NSTREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, smi->nstr);
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_destination_not_found;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::affsta_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_ap_mld_t *ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

    /* Extract assoc_sta_mld instance (numeric or alias), find the
     * assoc_sta_mld dm object for that instance, and finally get info struct
     * for assoc_sta_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_assoc_sta_mld_t *sta_mld = dm_ctrl->get_dm_sta_mld(dm, ami, instance, is_num);
    if (sta_mld == NULL) {
        em_printfout("STAMLD not found");
        return bus_error_invalid_namespace;
    }
    em_assoc_sta_mld_info_t *smi = sta_mld->get_assoc_sta_mld_info();

    /* Extract aff_sta instance and get info struct for that aff_sta */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    int idx = atoi(instance);
    if (!is_num || idx <= 0 || idx > smi->num_affiliated_sta) {
        em_printfout("AffiliatedSTA not found");
        return bus_error_invalid_namespace;
    }
    em_affiliated_sta_info_t *asi = &smi->affiliated_sta[idx - 1];

    dm_sta_t *sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
    em_sta_info_t *si = NULL;
    while (sta != NULL) {
        si = sta->get_sta_info();
        if (si->associated && memcmp(asi->link_addr, si->id, sizeof(mac_addr_t)) != 0) {
            break;
        }
        sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
        si = NULL;
    }

    if (strcmp(param, "MACAddress") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, asi->link_addr);
    } else if (strcmp(param, "BSSID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, asi->bssid);
    } else if (strcmp(param, "BytesSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->bytes_tx : 0);
    } else if (strcmp(param, "BytesReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->bytes_rx : 0);
    } else if (strcmp(param, "PacketsSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->pkts_tx : 0);
    } else if (strcmp(param, "PacketsReceived") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->pkts_rx : 0);
    } else if (strcmp(param, "ErrorsSent") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->errors_tx : 0);
    } else if (strcmp(param, "SignalStrength") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->rcpi : 0);
    } else if (strcmp(param, "EstMACDataRateDownlink") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->est_dl_rate : 0);
    } else if (strcmp(param, "EstMACDataRateUplink") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, si ? si->est_ul_rate : 0);
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_destination_not_found;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::affsta_tget_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *root = name;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_data_prop_t *property = NULL;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }
    if (*(name + (strlen(name) - 1)) != '.') {
        /* Only partial paths are valid */
        return bus_error_invalid_operation;
    }

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }

    /* Extract ap_mld instance (numeric or alias), find the ap_mld dm object
     * for that instance, and finally get info struct for ap_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_ap_mld_t *ap_mld = dm_ctrl->get_dm_ap_mld(dm, instance, is_num);
    if (ap_mld == NULL) {
        em_printfout("APMLD not found");
        return bus_error_invalid_namespace;
    }
    em_ap_mld_info_t *ami = ap_mld->get_ap_mld_info();

    /* Extract assoc_sta_mld instance (numeric or alias), find the
     * assoc_sta_mld dm object for that instance, and finally get info struct
     * for assoc_sta_mld dm object */
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_assoc_sta_mld_t *sta_mld = dm_ctrl->get_dm_sta_mld(dm, ami, instance, is_num);
    if (sta_mld == NULL) {
        em_printfout("STAMLD not found");
        return bus_error_invalid_namespace;
    }
    em_assoc_sta_mld_info_t *smi = sta_mld->get_assoc_sta_mld_info();

    rc = dm_ctrl->affsta_tget_params(dm, root, smi, &property);
    if (rc == bus_error_success && property) {
        dm_ctrl->raw_data_set(p_data, property);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::affsta_tget_params(dm_easy_mesh_t *dm, const char *root, em_assoc_sta_mld_info_t *smi, bus_data_prop_t **property)
{
    bus_error_t rc = bus_error_success;
    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    for (unsigned int idx = 1; idx <= smi->num_affiliated_sta; idx++) {
        em_affiliated_sta_info_t *asi = &smi->affiliated_sta[idx - 1];
        dm_sta_t *sta = static_cast<dm_sta_t *> (hash_map_get_first(dm->m_sta_map));
        em_sta_info_t *si = NULL;
        while (sta != NULL) {
            si = sta->get_sta_info();
            if (si->associated && memcmp(asi->link_addr, si->id, sizeof(mac_addr_t)) != 0) {
                break;
            }
            sta = static_cast<dm_sta_t *> (hash_map_get_next(dm->m_sta_map, sta));
            si = NULL;
        }

        dm_ctrl->property_append_tail(property, root, idx, "MACAddress", asi->link_addr);
        dm_ctrl->property_append_tail(property, root, idx, "BSSID", asi->bssid);
        dm_ctrl->property_append_tail(property, root, idx, "BytesSent", si ? si->bytes_tx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "BytesReceived", si ? si->bytes_rx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "PacketsSent", si ? si->pkts_tx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "PacketsReceived", si ? si->pkts_rx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "ErrorsSent", si ? si->errors_tx : 0);
        dm_ctrl->property_append_tail(property, root, idx, "SignalStrength", si ? si->rcpi : 0);
        dm_ctrl->property_append_tail(property, root, idx, "EstMACDataRateDownlink", si ? si->est_dl_rate : 0);
        dm_ctrl->property_append_tail(property, root, idx, "EstMACDataRateUplink", si ? si->est_ul_rate : 0);
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::bstamld_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    if (strlen(name) < sizeof(DATAELEMS_NETWORK)) {
        return bus_error_invalid_input;
    }
    name += sizeof(DATAELEMS_NETWORK);
    if (strchr(name, '.') == NULL) {
        return bus_error_invalid_input;
    }
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    if (name == NULL) {
        return bus_error_invalid_input;
    }
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }
    if (!dm->is_bsta_mld_present()) {
        return bus_error_destination_not_found;
    }
    em_bsta_mld_info_t &bsmi = dm->get_bsta_mld_info();

    if (strcmp(param, "MLDMACAddress") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bsmi.mac_addr_valid ? bsmi.mac_addr : ZERO_MAC_ADDR);
    } else if (strcmp(param, "BSSID") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bsmi.ap_mld_mac_addr_valid ? bsmi.ap_mld_mac_addr : ZERO_MAC_ADDR);
    } else if (strcmp(param, "AffiliatedbSTAList") == 0) {
        char maclist_str[MAX_MACLIST_STRLEN] = { 0 };
        mac_address_t maclist[MAX_MACLIST_ITEMS];
        if (bsmi.num_affiliated_bsta) {
            for (unsigned int i = 0; i < bsmi.num_affiliated_bsta && i < MAX_MACLIST_ITEMS; i++) {
                memcpy(maclist[i], bsmi.affiliated_bsta[i].mac_addr, sizeof(mac_address_t));
            }
            dm_easy_mesh_t::maclist_to_string(maclist, bsmi.num_affiliated_bsta, maclist_str, sizeof(maclist_str));
        }
        rc = dm_ctrl->raw_data_set(p_data, maclist_str);
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_destination_not_found;
    }

    return rc;
}

bus_error_t dm_easy_mesh_ctrl_t::bstacfg_get_inner(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void) user_data;
    const char *name = event_name;
    const char *param;
    char instance[MAX_INSTANCE_LEN] = { 0 };
    bool is_num;
    bus_error_t rc;

    if (!name || !p_data) {
        return bus_error_invalid_input;
    }

    param = strrchr(name, '.');
    if (param == NULL) {
        return bus_error_invalid_input;
    }
    ++param;

    dm_easy_mesh_ctrl_t *dm_ctrl = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();

    /* Extract device instance (numeric or alias) and find the dm object for
     * that device instance */
    name += sizeof(DATAELEMS_NETWORK);
    name = dm_ctrl->get_table_instance(name, instance, MAX_INSTANCE_LEN, &is_num);
    dm_easy_mesh_t *dm = dm_ctrl->get_dm_easy_mesh(instance, is_num);
    if (dm == NULL) {
        em_printfout("Device not found");
        return bus_error_invalid_namespace;
    }
    if (!dm->is_bsta_mld_present()) {
        return bus_error_destination_not_found;
    }
    em_bsta_mld_info_t &bsmi = dm->get_bsta_mld_info();

    if (strcmp(param, "EMLMREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bsmi.emlmr);
    } else if (strcmp(param, "EMLSREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bsmi.emlsr);
    } else if (strcmp(param, "STREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bsmi.str);
    } else if (strcmp(param, "NSTREnabled") == 0) {
        rc = dm_ctrl->raw_data_set(p_data, bsmi.nstr);
    } else {
        em_printfout("Invalid param: %s", param);
        rc = bus_error_destination_not_found;
    }

    return rc;
}

/* Rbus runs callbacks from a different thread. Accessing data in controller
   directly may result in race condition. Requested callback is forwarded to
   event queue for safe procesing */
bus_error_t dm_easy_mesh_ctrl_t::bus_get_cb_fwd(char *event_name, raw_data_t *p_data, bus_get_handler_t cb)
{
    uint32_t s_id;
    bus_error_t err = bus_error_success;
    em_event_t *req;
    bus_resp_get_t *resp = NULL;
    uintptr_t buf;

    do {
        req = static_cast<em_event_t *>(malloc(sizeof(em_event_t)));
        if (!req) {
            err = bus_error_out_of_resources;
            break;
        }
        s_id = get_next_nb_evt_id();
        req->type = em_event_type_nb;
        req->u.nevt.id = s_id;
        req->u.nevt.type = NB_REQTYPE_GET;
        req->u.nevt.u.get.name = event_name;
        req->u.nevt.u.get.property = p_data;
        req->u.nevt.cb = reinterpret_cast<void*>(cb);

        em_ctrl_t::get_em_ctrl_instance()->push_to_queue(req);

        ssize_t len = read(get_nb_pipe_rd(), &buf, sizeof(buf));
        assert(len == sizeof(buf));
        resp = reinterpret_cast<bus_resp_get_t*>(buf);
        assert(resp->id == s_id);
        err = resp->rc;

        em_printfout("  push to queue success");
    } while (0);

    free(resp);
    return err;
}

bus_error_t dm_easy_mesh_ctrl_t::bus_set_cb_fwd(char *event_name, raw_data_t *p_data, bus_set_handler_t cb)
{
    uint32_t s_id;
    bus_error_t err = bus_error_success;
    em_event_t *req;
    bus_resp_get_t *resp = NULL;
    uintptr_t buf;
    ssize_t len;

    do {
        req = static_cast<em_event_t *>(malloc(sizeof(em_event_t)));
        if (!req) {
            err = bus_error_out_of_resources;
            break;
        }
        s_id = get_next_nb_evt_id();
        req->type = em_event_type_nb;
        req->u.nevt.id = s_id;
        req->u.nevt.type = NB_REQTYPE_SET;
        req->u.nevt.u.get.name = event_name;
        req->u.nevt.u.get.property = p_data;
        req->u.nevt.cb = reinterpret_cast<void*>(cb);

        em_ctrl_t::get_em_ctrl_instance()->push_to_queue(req);

        len = read(get_nb_pipe_rd(), &buf, sizeof(buf));
        assert(len == sizeof(buf));
        resp = reinterpret_cast<bus_resp_get_t*>(buf);
        assert(resp->id == s_id);
        err = resp->rc;

        em_printfout("  push to queue success");
    } while (0);

    free(resp);
    return err;
}

void dm_easy_mesh_ctrl_t::update_network_topology()
{
    dm_easy_mesh_t *dm;

    assert(g_network_topology != NULL);
    em_printfout("-----Updating network topology <start>-------");
    dm = get_first_dm();
    while (dm != NULL) {
        if (dm->is_controller() == false) {
            std::string dev_mac_str = util::mac_to_string(dm->m_device.m_device_info.intf.mac);
            if (g_network_topology->find_topology(dm) == NULL) {
                em_printfout("New dev_mac:%s num_bss:%d added in topology.",
                    dev_mac_str.c_str(), dm->get_num_bss());
                g_network_topology->add(dm);
            } else {
                //Update the existing topology with the latest information.
                em_printfout("Update dev_mac:%s num_bss:%d already in topology.",
                    dev_mac_str.c_str(), dm->get_num_bss());
                em_network_topo_t *child_topos[EM_MAX_NETWORKS];
                unsigned int num_child_topos = 0;
                memset(child_topos, 0, sizeof(child_topos));
                g_network_topology->remove(dm, child_topos, &num_child_topos);
                g_network_topology->add(dm, child_topos, num_child_topos);
            }
        }
        dm = get_next_dm(dm);
    }
    em_printfout("-----Updating network topology <end>-------");
    g_network_topology->print_topology();
}

void dm_easy_mesh_ctrl_t::init_network_topology()
{
    dm_easy_mesh_t *dm;
    mac_addr_str_t dev_mac_str;

    dm = get_first_dm();
    while (dm != NULL) {
        if (dm->is_controller() == true) {
            m_topology = new em_network_topo_t(dm);
            set_network_initialized();
            dm_easy_mesh_t::macbytes_to_string(dm->m_device.m_device_info.intf.mac, dev_mac_str);
            break;
        }
        dm = get_next_dm(dm);
    }
    assert(m_topology != NULL);
    //Store m_topology in global variable as the root node.
    g_network_topology = m_topology;
    em_printfout("Root topology dev_mac:%s, num_bss:%d", dev_mac_str, dm->get_num_bss());
}

int dm_easy_mesh_ctrl_t::init(const char *data_model_path, em_mgr_t *mgr, db_client_type_t db_type)
{
    int rc;

    m_data_model_list.init(mgr, get_dev_interface());

    m_db_client_type = db_type;
    m_db_client = db_client_t::create(db_type);
    if (m_db_client == nullptr) {
        em_printfout("%s:%d unknown db client type: %d\n", __func__, __LINE__, static_cast<int>(db_type));
        return -1;
    }

    if (m_db_client->init(data_model_path) != 0) {
        em_printfout("%s:%d db init failed\n", __func__, __LINE__);
        return -1;
    }

    init_tables();

    int pipefd[2];
    int rcp;
    rcp = pipe2(pipefd, O_DIRECT);
    if (rcp == -1) {
        return -1;
    }
    m_nb_pipe_rd = pipefd[0];
    m_nb_pipe_wr = pipefd[1];

    tr_181_t::init(this);
    load_provisioned_dpp();
    rc = load_tables();

    if (rc == -1 && m_db_client_type == db_client_type_local) {
        static const char *sqlite_setup_script = "/usr/ccsp/EasyMesh/setup_sqlite_db_post.sh";
        if (access(sqlite_setup_script, X_OK) == 0) {
            printf("%s:%d: database is empty; initializing it with %s\n",
                   __func__, __LINE__, sqlite_setup_script);
            std::string setup_command = std::string(sqlite_setup_script) +
                " >> /tmp/setup_sqlite_db_post.log 2>&1";
            if (std::system(setup_command.c_str()) == 0) {
                rc = load_tables();
            } else {
                printf("%s:%d: SQLite database initialization failed\n", __func__, __LINE__);
            }
        }
        if (rc == -1) {
            em_printfout("%s:%d: local database is unconfigured; waiting for Reset\n", __func__, __LINE__);
            return 0;
        }
    } else if (rc == -1 && !m_db_client->is_persistent()) {
       //No-DB (and future cloud) backends: empty tables at startup are normal.
       em_printfout("%s:%d: starting with an empty in-memory data model (db type: %d)\n",
           __func__, __LINE__, static_cast<int>(m_db_client_type));
       rc = 0;
    }

    if (rc != 0) {
        em_printfout("%s:%d: Load operation failed, err: %s\n", __func__, __LINE__, em_cmd_t::get_orch_op_str(static_cast<dm_orch_type_t> (rc)));
        return -1;
    }

    // For no-DB (and future cloud) backends: synthesize the controller's
    // network entry from the AL-SAP MAC so data_model_init can find it.
    if (get_network(GLOBAL_NET_ID) == NULL && bootstrap_controller_network() != 0) {
        return -1;
    }

    return 0;
}

int dm_easy_mesh_ctrl_t::bootstrap_controller_network()
{
    em_network_info_t info;
    mac_address_t null_mac;
    char date_time[EM_DATE_TIME_BUFF_SZ];

    memset(null_mac, 0, sizeof(mac_address_t));
    if (memcmp(get_dev_interface_mac(), null_mac, sizeof(mac_address_t)) == 0) {
        em_printfout("%s:%d: no AL MAC available to bootstrap network %s", __func__, __LINE__, GLOBAL_NET_ID);
        return -1;
    }

    memset(&info, 0, sizeof(em_network_info_t));
    snprintf(info.id, sizeof(info.id), "%s", GLOBAL_NET_ID);
    util::get_date_time_rfc3399(date_time, EM_DATE_TIME_BUFF_SZ);
    snprintf(info.timestamp, sizeof(info.timestamp), "%s", date_time);
    info.media = em_media_type_ieee8023ab;

    memcpy(info.ctrl_id.mac, get_dev_interface_mac(), sizeof(mac_address_t));
    info.ctrl_id.media = info.media;
    dm_easy_mesh_t::name_from_mac_address(&info.ctrl_id.mac, info.ctrl_id.name);

    memcpy(info.colocated_agent_id.mac, info.ctrl_id.mac, sizeof(mac_address_t));
    info.colocated_agent_id.media = info.media;
    dm_easy_mesh_t::name_from_mac_address(&info.colocated_agent_id.mac, info.colocated_agent_id.name);

    dm_network_list_t::update_list(dm_network_t(&info), dm_orch_type_db_insert);
    // create_data_model() not needed here: update_list() -> put_network() already creates it.
    set_initialized();

    // db-type=none has no persisted NetworkSSIDList, so without this the
    // controller only configures agents after a manual CLI Reset.
    if (m_db_client_type == db_client_type_none) {
        config_network_ssid_from_reset_file();
    }

    return 0;
}

void dm_easy_mesh_ctrl_t::config_network_ssid_from_reset_file()
{
    dm_easy_mesh_t dm;
    unsigned char buff[EM_IO_BUFF_SZ];
    em_subdoc_info_t *subdoc = reinterpret_cast<em_subdoc_info_t *>(buff);

    if (em_cmd_exec_t::load_params_file("/nvram/Reset.json", subdoc->buff) < 0) {
        em_printfout("%s:%d: /nvram/Reset.json not found, skipping NetworkSSIDList auto-seed", __func__, __LINE__);
        return;
    }

    dm.init();
    dm.decode_config(subdoc, "Reset");

    // Only the SSID list flag is set here; the Network entry from the file
    // (placeholder ControllerID) is deliberately never applied.
    dm.set_db_cfg_param(db_cfg_type_network_ssid_list_update, "");
    set_config(&dm);

    em_printfout("%s:%d: auto-seeded NetworkSSIDList from /nvram/Reset.json for db-type=none", __func__, __LINE__);
}

dm_easy_mesh_ctrl_t::dm_easy_mesh_ctrl_t()
{
    m_db_client = nullptr;
    m_db_client_type = db_client_type_local;
    m_initialized = false;
    m_network_initialized = false;
    m_nb_pipe_rd = 0;
    m_nb_pipe_wr = 0;
    m_nb_evt_id = 0;
    m_topology = nullptr;
    memset(m_provisioned_dpp, 0, sizeof(m_provisioned_dpp));
    m_provisioned_dpp_next_inst = 1;
}

dm_easy_mesh_ctrl_t::~dm_easy_mesh_ctrl_t()
{
    if (m_nb_pipe_rd != 0) {
        close(m_nb_pipe_rd);
    }
    if (m_nb_pipe_wr != 0) {
        close(m_nb_pipe_wr);
    }
    if (m_db_client != nullptr) {
        delete m_db_client;
        m_db_client = nullptr;
    }
}
