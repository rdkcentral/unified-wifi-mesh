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

#ifndef EM_STEERING_H
#define EM_STEERING_H

#include "em_base.h"
#include <vector>

class em_steering_t {

	unsigned int m_client_steering_req_tx_cnt;
	unsigned int m_client_assoc_ctrl_req_tx_cnt;

	// BH Steering pending context: on the agent the steer handed to OneWifi, on the
	// controller the request whose response is awaited.
	// The steer is tracked on its own: other messages change the state of the node while it runs.
	// Start, result and timeout all run on the manager thread.
	bool          m_bh_steer_in_progress;
	mac_address_t m_bh_steer_pending_sta_mac;
	bssid_t       m_bh_steer_pending_bssid;
	unsigned char m_bh_steer_pending_op_class;
	unsigned char m_bh_steer_pending_channel;

	/**!
	 * @brief Sends a client steering request message.
	 *
	 * This function is responsible for initiating a steering request to the client.
	 *
	 * @returns int
	 * @retval 0 on success
	 * @retval -1 on failure
	 *
	 * @note Ensure that the client is ready to receive the steering request before calling this function.
	 */
	int send_client_steering_req_msg();

	/**!
	 * @brief Sends a 1905 Backhaul Steering Request message.
	 *
	 * @returns int bytes sent on success, -1 on failure.
	 */
	int send_bh_steering_req_msg();

	/**!
	 * @brief Sends a 1905 Backhaul Steering Response message (agent side).
	 *
	 * @param[in] sta_mac      Backhaul STA MAC address.
	 * @param[in] target_bssid Target BSSID from the steering request.
	 * @param[in] result_code  0x00 = success, 0x01 = failure.
	 * @param[in] error_reason Error Code TLV Reason_Code per 17.2.36
	 *                         (0x04/0x05/0x06). Only used when result_code == 0x01.
	 *
	 * @returns int bytes sent on success, -1 on failure.
	 */
	int send_bh_steering_rsp_msg(mac_address_t sta_mac, unsigned char *target_bssid,
		unsigned char result_code, unsigned char error_reason = 0x00);

	/**!
	 * @brief Handles a received Backhaul Steering Request (agent side).
	 *
	 * @param[in] buff Buffer containing the raw message.
	 * @param[in] len Length of the message.
	 *
	 * @returns int 0 on success, -1 on failure.
	 */
	int handle_bh_steering_req(unsigned char *buff, unsigned int len);

	/**!
	 * @brief Handles a received Backhaul Steering Response.
	 *
	 * @param[in] buff Buffer containing the raw message.
	 * @param[in] len Length of the message.
	 *
	 * @returns int 0 on success, -1 on failure.
	 */
	int handle_bh_steering_rsp(unsigned char *buff, unsigned int len);

	/**!
	 * @brief Sends a 1905 ACK message from the controller to the agent.
	 *
	 * Used after the controller receives a Backhaul Steering Response
	 *
	 * @param[in] msg_id CMDU message ID of the Response being acknowledged.
	 *
	 * @returns int bytes sent on success, -1 on failure.
	 */
	int send_1905_ack_to_agent(unsigned short msg_id);

	/**!
	 * @brief Sends a client association control request message.
	 *
	 * This function is responsible for initiating a control request to associate a client.
	 *
	 * @returns int
	 * @retval 0 on success
	 * @retval -1 on failure
	 *
	 * @note Ensure that the client is ready to receive the association request before calling this function.
	 */
	int send_client_assoc_ctrl_req_msg();
    
	/**!
	 * @brief Sends a client association control request message.
	 *
	 * This function is responsible for sending a control request message to the client
	 * to manage association parameters.
	 *
	 * @param[in] assoc_ctrl Pointer to the association control request structure.
	 *
	 * @returns int Status code indicating success or failure of the operation.
	 * @retval 0 Success
	 * @retval -1 Failure
	 *
	 * @note Ensure that the assoc_ctrl structure is properly initialized before calling this function.
	 */
	int send_client_assoc_ctrl_req_msg(em_client_assoc_ctrl_req_t *assoc_ctrl);
    
	/**!
	 * @brief Sends a BTM report message.
	 *
	 * This function is responsible for sending a BTM (BSS Transition Management) report message to a specified station.
	 *
	 * @returns int Status code indicating success or failure of the operation.
	 * @retval 0 on success.
	 * @retval -1 on failure.
	 *
	 * @note Ensure that the station and BSS are valid and reachable before calling this function.
	 */
	int send_btm_report_msg();
    
	/**!
	 * @brief Sends a 1905 acknowledgment message to a specified station.
	 *
	 * This function is responsible for sending an acknowledgment message
	 * to the station identified by the provided MAC address.
	 *
	 * @param[in] sta_mac The MAC address of the station to which the acknowledgment
	 * message will be sent.
	 * @param[in] msg_id The message ID of the original message being acknowledged.
	 * @param[in] reason The reason code used in Error Code TLV.
	 * @param[in] dst Destination AL MAC to use when controller AL MAC is unknown).
	 *
	 * @returns len of the 1905 ACK frame in int
   *
	 * @note Ensure that the MAC address is valid and the station is reachable
	 * before calling this function.
	 */
	int send_1905_ack_message(mac_addr_t sta_mac, unsigned short msg_id, int reason, unsigned char *src, unsigned char *dst);

	/**!
	 * @brief Sends a 1905 acknowledgment message for one or more STA MACs.
	 *
	 * This function is responsible for sending a consolidated acknowledgment message.
	 *
	 * @param[in] sta_list List of STA MAC addresses to include in the ACK.
	 * @param[in] msg_id The message ID of the original message being acknowledged.
	 * @param[in] reason The reason code used in Error Code TLV.
	 * @param[in] dst Destination AL MAC to use when controller AL MAC is unknown).
	 *
	 * @returns int Number of bytes sent on success.
	 * @retval >0 Frame length in bytes.
	 * @retval 0 No destination available (nothing sent).
	 * @retval -1 on failure
	 * @note Ensure that the MAC address is valid and the station is reachable
	 * before calling this function.
	 */
	int send_consolidated_1905_ack_message(const std::vector<const unsigned char*>& sta_list, unsigned short msg_id, unsigned char reason, unsigned char *dst);

	/**!
	 * @brief Handles the client steering request.
	 *
	 * This function processes the steering request received from a client.
	 *
	 * @param[in] buff Pointer to the buffer containing the request data.
	 * @param[in] len Length of the data in the buffer.
	 *
	 * @returns int Status code indicating success or failure of the operation.
	 * @retval 0 Success.
	 * @retval -1 Failure.
	 *
	 * @note Ensure that the buffer is properly allocated and the length is correctly specified.
	 */
	int handle_client_steering_req(unsigned char *buff, unsigned int len);

	/**!
	 * @brief Handles the client assoc ctrl request.
	 *
	 * This function processes the client assoc ctrl request received from controller.
	 *
	 * @param[in] buff Pointer to the buffer containing the request data.
	 * @param[in] len Length of the data in the buffer.
	 *
	 * @returns int Status code indicating success or failure of the operation.
	 * @retval 0 Success.
	 * @retval -1 Failure.
	 *
	 * @note Ensure that the buffer is properly allocated and the length is correctly specified.
	 */
	int handle_client_assoc_ctrl_req(unsigned char *buff, unsigned int len);

	/**!
	 * @brief Handles the client steering report.
	 *
	 * This function processes the client steering report received in the buffer.
	 *
	 * @param[in] buff Pointer to the buffer containing the client steering report data.
	 * @param[in] len Length of the data in the buffer.
	 *
	 * @returns int
	 * @retval 0 on success
	 * @retval -1 on failure
	 *
	 * @note Ensure that the buffer is properly allocated and the length is correctly specified.
	 */
	int handle_client_steering_report(unsigned char *buff, unsigned int len);
    
	/**!
	 * @brief Handles the acknowledgment message.
	 *
	 * This function processes the acknowledgment message contained in the buffer.
	 *
	 * @param[in] buff Pointer to the buffer containing the message.
	 * @param[in] len Length of the message in the buffer.
	 *
	 * @returns int Status code indicating success or failure.
	 * @retval 0 Success.
	 * @retval -1 Failure.
	 *
	 * @note Ensure the buffer is properly allocated and the length is correct before calling this function.
	 */
	int handle_ack_msg(unsigned char *buff, unsigned int len);

	/**!
	 * @brief Handles Steering Completed message on controller side.
	 *
	 * @param[in] buff Pointer to the buffer containing the message.
	 * @param[in] len Length of the data in the buffer.
	 *
	 * @returns int Status code.
	 */
  int handle_steering_complete(unsigned char *buff, unsigned int len);

  /**
   * @brief Disassociates a non-11v client.
   *
   * This function is responsible for steering a non-11v client.
   *
   * @param[in] sta Pointer to the station to be steered.
   *
   * @returns int Status code indicating success or failure of the operation.
   */
  int disassoc_non_11v_client(em_sta_info_t *sta_info, bssid_t bssid);

  /**!
   * @brief Enforces a client association control request.
   *
   * This function is responsible for enforcing a client association control request.
   *
   * @param[in] sta_info Pointer to the station.
   * @param[in] bssid Pointer to the BSSID.
   *
   * @returns int Status code indicating success or failure of the operation.
   */
  int enforce_client_assoc_ctrl(em_sta_info_t *sta_info, bssid_t bssid);

	/**!
	 * @brief Creates an error code TLV (Type-Length-Value) structure.
	 *
	 * This function populates the provided buffer with a TLV structure
	 * representing an error code, using the given value and station MAC address.
	 *
	 * @param[out] buff Pointer to the buffer where the TLV will be stored.
	 * @param[in] val Integer value representing the error code to be included in the TLV.
	 * @param[in] sta_mac MAC address of the station, used in the TLV.
	 *
	 * @returns short The length of the TLV written to the buffer.
	 *
	 * @note Ensure the buffer is large enough to hold the TLV structure.
	 */
	short create_error_code_tlv(unsigned char *buff, int val, const mac_addr_t sta_mac);
    
	/**!
	 * @brief Creates a BTM report TLV.
	 *
	 * This function generates a BTM (Backhaul Traffic Management) report TLV (Type-Length-Value) and stores it in the provided buffer.
	 *
	 * @param[out] buff Pointer to the buffer where the BTM report TLV will be stored.
	 *
	 * @returns A short integer indicating the success or failure of the operation.
	 * @retval 0 on success.
	 * @retval -1 on failure.
	 *
	 * @note Ensure that the buffer is adequately sized to hold the TLV data.
	 */
	short create_btm_report_tlv(unsigned char *buff);
    
	/**!
	 * @brief Creates a BTM (Backhaul Traffic Management) request TLV (Type-Length-Value).
	 *
	 * This function constructs a BTM request TLV and stores it in the provided buffer.
	 *
	 * @param[out] buff Pointer to the buffer where the TLV will be stored.
	 *
	 * @returns The size of the TLV created.
	 * @retval -1 if the buffer is null or if an error occurs during creation.
	 *
	 * @note Ensure the buffer is sufficiently large to hold the TLV.
	 */
	short create_btm_request_tlv(unsigned char *buff);

	/**!
	 * @brief Creates a Profile-2 BTM (BSS Transition Management) request TLV (Type-Length-Value).
	 *
	 * This function constructs a Profile-2 Steering Request TLV (17.2.57) and stores it in the provided buffer.
	 * The Profile-2 TLV includes a per-target-BSS reason code field.
	 *
	 * @param[out] buff Pointer to the buffer where the TLV will be stored.
	 *
	 * @returns The size of the TLV created.
	 * @retval -1 if the buffer is null or if an error occurs during creation.
	 *
	 * @note Ensure the buffer is sufficiently large to hold the TLV.
	 */
	short create_profile2_btm_request_tlv(unsigned char *buff);

public:

	/**!
	 * @brief Sends a Steering Completed message (Agent → Controller).
	 *
	 * Per EasyMesh §11.3.1, sent after all STAs in the STA list have been
	 * successfully steered or when the steering opportunity window expires.
	 *
	 * @returns int
	 * @retval >0 on success (bytes sent)
	 * @retval -1 on failure
	 */
	int send_steering_complete_msg();

	/**!
	 * @brief Retrieves the manager instance.
	 *
	 * This function returns a pointer to the manager instance associated with the steering module.
	 *
	 * @returns A pointer to the manager instance of type `em_mgr_t`.
	 *
	 * @note This is a pure virtual function and must be implemented by derived classes.
	 */
	virtual em_mgr_t *get_mgr() = 0;
    
	/**!
	 * @brief Sends a frame of data.
	 *
	 * This function is responsible for sending a frame of data through the network.
	 *
	 * @param[in] buff Pointer to the buffer containing the data to be sent.
	 * @param[in] len Length of the data in the buffer.
	 * @param[in] multicast Flag indicating whether the data should be sent as multicast.
	 *
	 * @returns int
	 * @retval 0 on success
	 * @retval non-zero error code on failure
	 *
	 * @note This is a pure virtual function and must be implemented by derived classes.
	 */
	virtual int send_frame(unsigned char *buff, unsigned int len, bool multicast = false) = 0;
    
	/**!
	 * @brief Retrieves the data model.
	 *
	 * This function is a pure virtual function that must be implemented by derived classes.
	 *
	 * @returns A pointer to the data model of type dm_easy_mesh_t.
	 *
	 * @note This function does not take any parameters and returns a pointer to the data model.
	 */
	virtual dm_easy_mesh_t *get_data_model() = 0;
    
	/**!
	 * @brief Retrieves the MAC address of the radio interface.
	 *
	 * @returns A pointer to an unsigned char array representing the MAC address.
	 *
	 * @note This is a pure virtual function and must be implemented by the derived class.
	 */
	virtual unsigned char *get_radio_interface_mac() = 0;
    
	/**!
	 * @brief Retrieves the current state of the steering mechanism.
	 *
	 * @returns The current state as an em_state_t enumeration.
	 *
	 * @note This is a pure virtual function and must be implemented by derived classes.
	 */
	virtual em_state_t get_state() = 0;
    
	/**!
	 * @brief Sets the state of the steering mechanism.
	 *
	 * This function is responsible for updating the current state of the steering
	 * mechanism to the specified state.
	 *
	 * @param[in] state The new state to set for the steering mechanism.
	 *
	 * @note This is a pure virtual function and must be implemented by derived classes.
	 */
	virtual void set_state(em_state_t state) = 0;
    
	/**!
	 * @brief Retrieves the current command.
	 *
	 * This function returns a pointer to the current command being processed.
	 *
	 * @returns A pointer to the current command of type em_cmd_t.
	 */
	virtual em_cmd_t *get_current_cmd() = 0;

public:

	/**!
	 * @brief Delivers a BH Steering result received from OneWifi via AssociationStatus.
	 *
	 * Called when an AssociationStatus event arrives while BH Steering is in flight.
	 * Cancels the 10-second timeout and sends the actual BH Steering Response based on
	 * the connection outcome.
	 *
	 * @param[in] connected_bssid BSSID that the backhaul STA connected to (or attempted).
	 * @param[in] connect_status  Raw wifi_connection_status_t value from OneWifi.
	 *
	 * @returns true  if this node had a pending BH steer and handled the result.
	 * @returns false if no BH steer is in flight on this node (caller should try next node).
	 */
	bool handle_bh_steer_result(const bssid_t connected_bssid, int connect_status);

	/**!
	 * @brief Ends the BH steer in progress with a failure BH Steering Response.
	 *
	 * Used when no result will come from OneWifi: the orchestration timer expired,
	 * the request could not be handed over, or a new request replaced the steer.
	 * Does nothing when no steer is in progress.
	 */
	void handle_bh_steer_timeout();

	/**!
	 * @brief Tells whether a request repeats the BH steer in progress.
	 *
	 * @param[in] bh_req The request received from the controller.
	 *
	 * @returns true when STA, target BSSID, operating class and channel match the steer in progress.
	 */
	bool is_bh_steer_repeated(const em_bh_steering_req_t *bh_req);

	/**!
	 * @brief Records a Backhaul Steering Request as the steer in progress.
	 *
	 * A steer still in progress is replaced and answered as failed.
	 *
	 * @param[in] bh_req The request received from the controller.
	 */
	void begin_bh_steer(const em_bh_steering_req_t *bh_req);

	/**!
	 * @brief Controller: starts the wait for the Backhaul Steering Response of a request.
	 *
	 * @param[in] sta_mac      Backhaul STA of the request.
	 * @param[in] target_bssid Target BSS of the request.
	 */
	void begin_bh_steer_wait(const mac_address_t sta_mac, const bssid_t target_bssid);

	/**!
	 * @brief Controller: ends the wait when the result belongs to the request in progress.
	 *
	 * @param[in] sta_mac      Backhaul STA of the result.
	 * @param[in] target_bssid Target BSS of the result.
	 *
	 * @returns true when this node waited for this result.
	 */
	bool end_bh_steer_wait(const mac_address_t sta_mac, const bssid_t target_bssid);

	/**!
	 * @brief Tells whether a BH steer waits for its result.
	 *
	 * @returns true while a BH steer is in progress.
	 */
	bool is_bh_steer_in_progress() { return m_bh_steer_in_progress; }

	/**!
	 * @brief Ends the pending BH steer and takes the node out of the pending state.
	 */
	void end_bh_steer();
    
	/**!
	 * @brief Retrieves the client steering request transmission count.
	 *
	 * This function returns the number of client steering requests that have been transmitted.
	 *
	 * @returns The number of client steering request transmissions as an integer.
	 */
	int get_client_steering_req_tx_count() { return static_cast<int>(m_client_steering_req_tx_cnt); }
    
	/**!
	 * @brief Sets the client steering request transmission count.
	 *
	 * This function assigns the provided count to the member variable
	 * responsible for tracking the number of client steering requests
	 * transmitted.
	 *
	 * @param[in] cnt The count of client steering requests to be set.
	 *
	 * @note Ensure that the count is a valid unsigned integer.
	 */
	void set_client_steering_req_tx_count(unsigned int cnt) { m_client_steering_req_tx_cnt = cnt; }
    
	/**!
	 * @brief Retrieves the count of client association control request transmissions.
	 *
	 * This function returns the number of times a client association control request
	 * has been transmitted.
	 *
	 * @returns int The count of client association control request transmissions.
	 */
	int get_client_assoc_ctrl_req_tx_count() { return static_cast<int>(m_client_assoc_ctrl_req_tx_cnt); }
    
	/**!
	 * @brief Sets the client association control request transmission count.
	 *
	 * This function assigns the provided count to the member variable
	 * responsible for tracking the number of client association control
	 * request transmissions.
	 *
	 * @param[in] cnt The count to set for client association control request
	 * transmission.
	 */
	void set_client_assoc_ctrl_req_tx_count(unsigned int cnt) { m_client_assoc_ctrl_req_tx_cnt = cnt; }

	/*
	 * @brief Stores the CMDU Message ID of the last transmitted
	 * Client Assoc Ctrl Req message..
	 *
	 * @note Used for ACK tracking and response correlation.
	 */
	unsigned short m_client_assoc_ctrl_req_msg_id = 0;

	/**
	 * @brief Get the current Client Assoc Ctrl Req message ID.
	 *
	 * Returns the message ID associated with the outstanding
	 * Client Assoc Ctrl Req message
	 *
	 * @return Message ID of the pending request.
	 */
	unsigned short get_client_assoc_ctrl_req_msg_id() const { return m_client_assoc_ctrl_req_msg_id; }

	/**
	 * @brief Clear the Client Assoc Ctrl Req message ID.
	 *
	 * Resets the stored cacr message ID after the corresponding
	 * ACK has been received and processed.
	 */
	void clear_client_assoc_ctrl_req_msg_id() { m_client_assoc_ctrl_req_msg_id = 0; }

	/**!
	 * @brief Processes a message with the given data and length.
	 *
	 * This function takes a pointer to a data buffer and its length, then processes the message accordingly.
	 *
	 * @param[in] data Pointer to the data buffer containing the message to be processed.
	 * @param[in] len The length of the data buffer.
	 *
	 * @note Ensure that the data buffer is valid and the length is correctly specified to avoid undefined behavior.
	 */
	void    process_msg(unsigned char *data, unsigned int len);
    
	/**!
	* @brief Processes the state of the agent.
	*
	* This function is responsible for handling the current state of the agent and performing necessary actions based on that state.
	*
	* @note Ensure that the agent's state is properly initialized before calling this function.
	*/
	void    process_agent_state();
    
	/**!
	* @brief Processes the control state.
	*
	* This function is responsible for handling the control state of the system.
	*
	* @note Ensure that the system is initialized before calling this function.
	*/
	void    process_ctrl_state();

    
	/**!
	 * @brief Constructor for the em_steering_t class.
	 *
	 * Initializes the steering module.
	 *
	 * @note This constructor does not take any parameters.
	 */
	em_steering_t();
    
	/**!
	 * @brief Destructor for the em_steering_t class.
	 *
	 * This function cleans up any resources used by the em_steering_t instance.
	 *
	 * @note This is a virtual destructor, allowing for proper cleanup of derived classes.
	 */
	virtual ~em_steering_t();

};

#endif
