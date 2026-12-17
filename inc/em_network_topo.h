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

#ifndef EM_NETWORK_TOPO_H
#define EM_NETWORK_TOPO_H

#include "em_base.h"
#include "dm_easy_mesh.h"

class em_network_topo_t {

	dm_easy_mesh_t	*m_data_model;
	unsigned int m_num_topologies;	
	em_network_topo_t	*m_topology[EM_MAX_NETWORKS];

	/**!
	 * @brief Indicates whether this node has been marked processed for backhaul reconfiguration.
	 */
	bool m_bh_processed;

	/**!
	 * @brief Indicates whether this node failed the active backhaul reconfiguration.
	 */
	bool m_bh_reconfig_failed;

	/**!
	 * @brief Tracks an active mesh-wide backhaul reconfiguration on the controller root.
	 */
	bool m_bh_reconfig_active;

public:
	
	/**!
	 * @brief Finds the network topology associated with a given MAC address.
	 *
	 * This function searches for and returns the network topology that is associated
	 * with the specified MAC address of a station (STA).
	 *
	 * @param[in] sta The MAC address of the station for which the network topology
	 *                is to be found.
	 *
	 * @returns A pointer to the network topology associated with the given MAC address.
	 * @retval NULL if no associated topology is found.
	 *
	 * @note Ensure that the MAC address provided is valid and corresponds to a station
	 *       within the network.
	 */
	em_network_topo_t *find_topology_by_bh_associated(mac_address_t sta);
	
	/**!
	 * @brief Finds the network topology associated with a given data model.
	 *
	 * This function searches within the data model, the associated backhaul
	 * sta and returns the network topology whose AP BSS owns the upstream BSSID.
	 * STA BSS records are ignored. If the AP owner is colocated and the root is
	 * the controller, the controller topology is returned instead.
	 * This is required when the AL_SAP define is
	 * enabled as the al_interface is associated with a virtual MAC address
	 *
	 * @param[in] dm The data model for which the network topology is to be found.
	 *
	 * @returns A pointer to the network topology associated with the given data model.
	 * @retval NULL if no associated topology is found.
	 *
	 */
	em_network_topo_t *find_topology_by_bh_associated(dm_easy_mesh_t *dm);

	/**!
	 * @brief Finds the network topology associated with a given BSS MAC address.
	 *
	 * This function searches for and returns the network topology that is associated
	 * with the specified BSS MAC address.
	 *
	 * @param[in] bss_mac The MAC address of the BSS for which the network topology
	 *                    is to be found.
	 *
	 * @returns A pointer to the network topology associated with the given BSS MAC address.
	 * @retval NULL if no associated topology is found.
	 *
	 * @note Ensure that the BSS MAC address provided is valid and corresponds to a BSS
	 *       within the network.
	 */
	em_network_topo_t *find_topology_by_bss_mac(mac_address_t bss_mac);

	/**!
	 * @brief Finds the topology whose AP (not STA) BSS owns the given BSSID.
	 *
	 * Unlike find_topology_by_bss_mac(), backhaul STA entries that merely record the
	 * same upstream BSSID are ignored, so a sibling associated to the same AP is never
	 * returned as the parent. The search continues recursively past such entries.
	 *
	 * @param[in] ap_bssid The BSSID of the AP BSS.
	 *
	 * @returns A pointer to the topology owning the AP BSS.
	 * @retval NULL if no topology owns an AP BSS with this BSSID.
	 */
	em_network_topo_t *find_topology_by_ap_bssid(mac_address_t ap_bssid);

	/**!
	 * @brief Prints the network topology tree.
	 *
	 * This function recursively prints the network topology tree, starting from the
	 * root node.
	 */
	void print_topology();

	/**!
	 * @brief Finds the network topology based on the provided EasyMesh data.
	 *
	 * This function searches for and returns the network topology structure
	 * associated with the given EasyMesh data.
	 *
	 * @param[in] dm Pointer to the EasyMesh data structure.
	 *
	 * @returns Pointer to the network topology structure.
	 * @retval NULL if the topology cannot be found or an error occurs.
	 *
	 * @note Ensure that the EasyMesh data is properly initialized before calling this function.
	 */
	em_network_topo_t *find_topology(dm_easy_mesh_t *dm);
	
	/**!
	 * @brief Retrieves the data model instance.
	 *
	 * This function returns a pointer to the current data model instance used in the network topology.
	 *
	 * @returns A pointer to the `dm_easy_mesh_t` data model instance.
	 * @note Ensure that the returned pointer is not null before using it.
	 */
	dm_easy_mesh_t *get_data_model() { return m_data_model; }

	/**
	 * @brief Returns whether this topology node uses a wireless backhaul.
	 */
	bool is_wireless_backhaul() const;

	/**!
	 * @brief Retrieves the number of direct child topology nodes.
	 *
	 * @returns The child count, excluding this node and deeper descendants.
	 */
	unsigned int get_num_topologies() { return m_num_topologies; }

	/**!
	 * @brief Retrieves this node's backhaul reconfiguration processed state.
	 *
	 * @returns true if this node is marked processed, false otherwise.
	 *
	 * @note Does not inspect descendants or verify credential delivery.
	 */
	bool is_bh_reconfig_complete();

	/**
	 * @brief Returns whether this node failed backhaul reconfiguration.
	 */
	bool is_bh_reconfig_failed() const { return m_bh_reconfig_failed; }

	/**
	 * @brief Marks this node and the mesh-wide reconfiguration as failed.
	 */
	void mark_bh_reconfig_failed();

	/**!
	 * @brief Retrieves the backhaul reconfiguration active flag.
	 *
	 * @returns true if reconfiguration is marked active, false otherwise.
	 *
	 * @note Query the controller root for the mesh-wide active state.
	 */
	bool is_bh_reconfig_active() { return m_bh_reconfig_active; }

	/**!
	 * @brief Sets the backhaul reconfiguration active flag on this node.
	 *
	 * @param[in] active true to mark reconfiguration active, false to mark it inactive.
	 *
	 * @note Used on the controller root; does not reset processed flags.
	 */
	void set_bh_reconfig_active(bool active) { m_bh_reconfig_active = active; }

	/**!
	 * @brief Sets this node's backhaul reconfiguration processed state.
	 *
	 * @param[in] processed true to mark this node processed, false to clear its state.
	 *
	 * @note Does not change descendant states or trigger the next phase.
	 */
	void set_bh_processed(bool processed) { m_bh_processed = processed; }

	/**!
	 * @brief Queues a controller SetBhCfg event to select the next reconfiguration phase.
	 *
	 * Sends an event with empty parameters and no configuration payload.
	 *
	 * @note Requires an initialized controller and an active reconfiguration.
	 */
	void send_bh_reconfig_event();

	/**!
	 * @brief Clears processed flags on this node and all descendants.
	 *
	 * @note Does not change the backhaul reconfiguration active flag.
	 */
	void reset_bh_reconfig();

	/**!
	 * @brief Checks whether this node is eligible for backhaul reconfiguration.
	 *
	 * An unprocessed node is eligible once all direct children are processed.
	 * When the global topology is available, a non-root colocated agent also
	 * waits for the other controller-root branches, since its downstream
	 * extenders are represented as siblings in the topology.
	 *
	 * @returns true if the node is eligible, false otherwise.
	 */
	bool is_bh_reconfig_candidate();

	/**!
	 * @brief Marks eligible nodes processed while traversing this subtree in post-order.
	 *
	 * Visits children before checking this node, so parents may also become
	 * processed during the same traversal; processing is not limited to leaves.
	 *
	 * @note Updates bookkeeping only; does not send or apply credentials.
	 */
	void mark_bh_leaves_processed();
	
	
	/**!
	 * @brief Adds a new mesh network to the system.
	 *
	 * This function integrates a new mesh network into the existing topology.
	 *
	 * @param[in] dm Pointer to the mesh network structure to be added.
	 * @param[in] child_topos Array of child topologies to be added under the new mesh network.
	 * @param[in] num_child_topos Number of child topologies to be added.
	 *
	 * @note Ensure that the mesh network structure is properly initialized before calling this function.
	 */
	void add(dm_easy_mesh_t *dm, em_network_topo_t **child_topos = NULL, unsigned int num_child_topos = 0);
	
	/**!
	 * @brief Removes a specified easy mesh network.
	 *
	 * This function is responsible for removing the easy mesh network
	 * associated with the provided `dm_easy_mesh_t` pointer.
	 *
	 * @param[in] dm A pointer to the `dm_easy_mesh_t` structure representing
	 * the easy mesh network to be removed.
	 * @param[out] child_topos An array of pointers to `em_network_topo_t` structures
	 *
	 * @returns The number of child topologies of the removed parent topology.
	 * @note Ensure that the `dm` pointer is valid and properly initialized
	 * before calling this function.
	 */
	bool remove(dm_easy_mesh_t *dm, em_network_topo_t **child_topos = NULL, unsigned int *num_child_topos = NULL);

	
	/**!
	 * @brief Adds a network topology to the specified EasyMesh instance.
	 *
	 * This function integrates a new network topology into the provided EasyMesh instance, allowing for enhanced network management and configuration.
	 *
	 * @param[in] dm Pointer to the EasyMesh instance where the network topology will be added.
	 * @param[in] child_topos Optional. An array of child topologies to be added under the new network topology.
	 * @param[in] num_child_topos Optional. The number of child topologies to be added.
	 *
	 * @note Ensure that the EasyMesh instance is properly initialized before calling this function.
	 */
	void add_network_topo(dm_easy_mesh_t *dm, em_network_topo_t **child_topos = NULL, unsigned int num_child_topos = 0);
	
	/**!
	 * @brief Encodes the given cJSON object.
	 *
	 * This function takes a cJSON object and performs encoding operations.
	 *
	 * @param[in] obj The cJSON object to be encoded.
	 *
	 * @note Ensure the cJSON object is properly initialized before calling this function.
	 */
	void encode(cJSON *obj);

    
	/**!
	 * @brief Creates a network topology object from the given EasyMesh object.
	 *
	 * This function initializes a network topology object using the provided
	 * EasyMesh object. It is responsible for setting up the necessary
	 * configurations and parameters to represent the network topology.
	 *
	 * @param[in] dm Pointer to the EasyMesh object used to create the network topology.
	 *
	 * @returns A network topology object initialized with the given EasyMesh object.
	 *
	 * @note Ensure that the EasyMesh object is properly initialized before
	 * calling this function.
	 */
	em_network_topo_t(dm_easy_mesh_t *dm);
    
	/**!
	 * @brief Constructor for the em_network_topo_t class.
	 *
	 * Initializes a new instance of the em_network_topo_t class.
	 *
	 * @note This constructor does not take any parameters and does not return any values.
	 */
	em_network_topo_t();
    
	/**!
	 * @brief Checks if the given data model is a direct child of this topology node.
	 *
	 * Used to distinguish gateway/co-located agents (direct children of root)
	 * from remote extenders deeper in the tree. Direct children of the root
	 * communicate with the controller without traversing a WiFi backhaul link
	 * and will not disconnect during backhaul reconfiguration.
	 *
	 * @param[in] dm Pointer to the data model to check.
	 *
	 * @returns true if dm is a direct child of this node, false otherwise.
	 */
	bool is_direct_child(dm_easy_mesh_t *dm);

	/**!
	 * @brief Destructor for the em_network_topo_t class.
	 *
	 * This destructor is responsible for cleaning up resources used by the em_network_topo_t instance.
	 *
	 * @note Ensure that all dynamically allocated resources are properly released.
	 */
	~em_network_topo_t();
};

#endif
