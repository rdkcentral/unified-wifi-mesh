#include "ec_ctrl_configurator.h"

#include "ec_base.h"
#include "ec_util.h"
#include "util.h"
#include "cjson/cJSON.h"
#include "cjson_util.h"
#include "em_crypto.h"
#include <netinet/in.h>

ec_ctrl_configurator_t::ec_ctrl_configurator_t(const std::string& al_mac_addr, ec_ops_t& ops, ec_persistent_sec_ctx_t sec_ctx, handshake_completed_handler handshake_complete) :
                                               ec_configurator_t(al_mac_addr, ops, sec_ctx, false, handshake_complete)
{

    // Generate completely random GMK on startup.
    // The GTKs need to be re-established after re-connecting so it is not needed (and better to) not save it.
    m_gmk = std::vector<uint8_t>(32, 0);
    RAND_bytes(m_gmk.data(), static_cast<int>(m_gmk.size()));

    // Pass super-class initialized security context + GMK
    if (!m_1905_encrypt_layer->set_sec_params(m_sec_ctx.C_signing_key, m_sec_ctx.net_access_key, m_sec_ctx.connector, EVP_sha256(), m_gmk)) {
        em_printfout("Failed to set security parameters for 1905 Encrypt Layer");
        return;
    }

    ec_data_t const_boot_data;
    if (ec_util::read_bootstrap_data_from_files(&const_boot_data, DPP_URI_TXT_PATH)){
        em_printfout("Loaded constant DPP bootstrapping data from '%s'", DPP_URI_TXT_PATH);

        // Just use a zero MAC address so that there are no collisions with real bootstrapping MACs
        // The lookup can happen later
        std::string mac_str = util::mac_to_string(ZERO_MAC_ADDR);
        // Create a new connection context
        ec_connection_context_t conn_ctx;
        memset(&conn_ctx, 0, sizeof(ec_connection_context_t));
        m_connections[mac_str] = conn_ctx;
        auto& c_ctx = m_connections[mac_str];
        

        // Initialize bootstrapping data
        memcpy(&c_ctx.boot_data, &const_boot_data, sizeof(ec_data_t));

        // Not all of these will be present but it is better to compute them now.
        c_ctx.boot_data.resp_priv_boot_key = em_crypto_t::get_priv_key_bn(c_ctx.boot_data.responder_boot_key);
        c_ctx.boot_data.resp_pub_boot_key = em_crypto_t::get_pub_key_point(c_ctx.boot_data.responder_boot_key);

        c_ctx.boot_data.init_priv_boot_key = em_crypto_t::get_priv_key_bn(c_ctx.boot_data.initiator_boot_key);    
        c_ctx.boot_data.init_pub_boot_key = em_crypto_t::get_pub_key_point(c_ctx.boot_data.initiator_boot_key);

    }

    
}


bool ec_ctrl_configurator_t::onboard_enrollee(ec_data_t *bootstrapping_data)
{

    if (bootstrapping_data == NULL) {
        em_printfout("Bootstrapping data is NULL");
        return false;
    }
    if (bootstrapping_data->version < 2) {
        em_printfout("Bootstrapping Version '%d' not supported!", bootstrapping_data->version);
        return false;
    }
    if (memcmp(bootstrapping_data->mac_addr, ZERO_MAC_ADDR, ETHER_ADDR_LEN) == 0) {
        em_printfout("Bootstrapping data MAC address is 0 ");
        return false;
    }
    if (bootstrapping_data->responder_boot_key == NULL) {
        em_printfout("Bootstrapping data initiator key is NULL");
        return false;
    }

    // Re-onboarding the same MAC must replace any stale connection context
    // (URI re-apply / ctrl restart mid-attempt previously failed with "already in use").
    std::string mac_str = util::mac_to_string(bootstrapping_data->mac_addr);
    auto existing = m_connections.find(mac_str);
    if (existing != m_connections.end()) {
        em_printfout("Bootstrapping data MAC address already in use — replacing connection context");
        auto &old_ctx = existing->second;
        if (old_ctx.enrollee_net_access_key) {
            em_crypto_t::free_key(old_ctx.enrollee_net_access_key);
            old_ctx.enrollee_net_access_key = nullptr;
        }
        // Bootstrapping SSL_KEY pointers are borrowed from the caller/dm_dpp_t; never free them here.
        old_ctx.boot_data.responder_boot_key = nullptr;
        old_ctx.boot_data.initiator_boot_key = nullptr;
        ec_crypto::free_connection_ctx(&old_ctx);
        m_connections.erase(existing);
        // A previous recfg attempt must not keep discarding announcements after re-onboard.
        m_currently_undergoing_recfg.erase(mac_str);
    }
    // Create a new connection context
    ec_connection_context_t conn_ctx;
    memset(&conn_ctx, 0, sizeof(ec_connection_context_t));
    m_connections[mac_str] = conn_ctx;
    auto& c_ctx = m_connections[mac_str];
    

    // Initialize bootstrapping data
    memcpy(&c_ctx.boot_data, bootstrapping_data, sizeof(ec_data_t));

    // Not all of these will be present but it is better to compute them now.
    c_ctx.boot_data.resp_priv_boot_key = em_crypto_t::get_priv_key_bn(c_ctx.boot_data.responder_boot_key);
    c_ctx.boot_data.resp_pub_boot_key = em_crypto_t::get_pub_key_point(c_ctx.boot_data.responder_boot_key);

    c_ctx.boot_data.init_priv_boot_key = em_crypto_t::get_priv_key_bn(c_ctx.boot_data.initiator_boot_key);    
    c_ctx.boot_data.init_pub_boot_key = em_crypto_t::get_pub_key_point(c_ctx.boot_data.initiator_boot_key);


    auto drop_failed_onboard_ctx = [&]() {
        auto failed = m_connections.find(mac_str);
        if (failed == m_connections.end()) {
            return;
        }
        auto &failed_ctx = failed->second;
        if (failed_ctx.enrollee_net_access_key) {
            em_crypto_t::free_key(failed_ctx.enrollee_net_access_key);
            failed_ctx.enrollee_net_access_key = nullptr;
        }
        // Bootstrapping SSL_KEY pointers are borrowed from the caller/dm_dpp_t.
        failed_ctx.boot_data.responder_boot_key = nullptr;
        failed_ctx.boot_data.initiator_boot_key = nullptr;
        // init_connection_ctx() frees these on failure but leaves dangling pointers.
        failed_ctx.order = nullptr;
        failed_ctx.prime = nullptr;
        failed_ctx.bn_ctx = nullptr;
        ec_crypto::free_connection_ctx(&failed_ctx);
        m_connections.erase(failed);
    };

    if (c_ctx.boot_data.resp_pub_boot_key == NULL) {
        em_printfout("Could not get responder bootstrap public key");
        drop_failed_onboard_ctx();
        return false;
    }

    if (!ec_crypto::init_connection_ctx(c_ctx, c_ctx.boot_data.responder_boot_key)) {
        drop_failed_onboard_ctx();
        return false;
    }
    return true;
}

bool ec_ctrl_configurator_t::process_chirp_notification(em_dpp_chirp_value_t *chirp_tlv, uint16_t tlv_len, uint8_t src_al_mac[ETH_ALEN])
{

    mac_addr_t mac = {0};
    uint8_t* hash = NULL;
    uint16_t hash_len = 0;

    em_printfout("Recieved Chirp Notification TLV from '" MACSTRFMT "'", MAC2STR(src_al_mac));

    if (!ec_util::parse_dpp_chirp_tlv(chirp_tlv, tlv_len, &mac, reinterpret_cast<uint8_t**>(&hash), &hash_len)) {
        em_printfout("Failed to parse DPP Chirp TLV");
        return false;
    }

    std::string mac_str = util::mac_to_string(mac);
    ec_connection_context_t* c_ctx = get_conn_ctx(mac_str);
    if (c_ctx == NULL) {
        // We couldn't find a connection context for this MAC. Maybe the bootstrapping data doesn't include the MAC?
        // Let's do a lookup by hash...

        auto mac_ctx = find_conn_ctx(hash, hash_len);
        EM_ASSERT_OPT_HAS_VALUE(mac_ctx, false, "No connection context found for Enrollee with matching hash. Has the DPP URI been given?\n");

        c_ctx = mac_ctx.value().second; // Use the found connection context


        // We now know that this bootstrapping data/connection context is for this MAC address
        ec_connection_context_t new_c_ctx;
        memcpy(&new_c_ctx.boot_data, &c_ctx->boot_data, sizeof(ec_data_t));
        m_connections[mac_str] = new_c_ctx;
    }

    EM_ASSERT_NOT_NULL_FREE(c_ctx, false, hash, "No connection context found for Enrollee with matching MAC or hash. Has the DPP URI been given?\n");

    // Validate hash
    // Compute the hash of the responder boot key 
    uint8_t *resp_boot_key_chirp_hash = ec_crypto::compute_key_hash(c_ctx->boot_data.responder_boot_key, "chirp");
    ASSERT_NOT_NULL_FREE(resp_boot_key_chirp_hash, false, hash, "%s:%d: unable to compute \"chirp\" responder bootstrapping key hash\n", __func__, __LINE__);

    if (memcmp(hash, resp_boot_key_chirp_hash, hash_len) != 0) {
        // Hashes don't match, don't initiate DPP authentication
        em_printfout("Chirp notification hash and DPP URI hash did not match! Stopping DPP!");
        em_printfout("Expected hash: ");
        util::print_hex_dump(hash_len, resp_boot_key_chirp_hash);
        printf("\n%s:%d: Received hash: \n", __func__, __LINE__);
        util::print_hex_dump(hash_len, hash);
        free(resp_boot_key_chirp_hash);
        free(hash);
        return false;
    }

    free(resp_boot_key_chirp_hash);


    auto [auth_frame, auth_frame_len] = create_auth_request(mac_str);
    if (auth_frame == NULL || auth_frame_len == 0) {
        em_printfout("Failed to create authentication request frame");
        free(hash);
        return false;
    }

    // Create Auth Request Encap TLV: EasyMesh 5.3.4
    auto [encap_dpp_tlv, encap_dpp_size] = ec_util::create_encap_dpp_tlv(0, mac, ec_frame_type_auth_req, auth_frame, auth_frame_len);
    ASSERT_NOT_NULL_FREE2(encap_dpp_tlv, false, auth_frame, hash, "%s:%d: Failed to create Encap DPP TLV\n", __func__, __LINE__);

    free(auth_frame);

    // Create Auth Request Chirp TLV: EasyMesh 5.3.4

    auto [chirp, chirp_tlv_size] = ec_util::create_dpp_chirp_tlv(true, true, mac, hash, hash_len);
    ASSERT_NOT_NULL_FREE2(chirp, false, encap_dpp_tlv, hash, "%s:%d: Failed to create Chirp TLV\n", __func__, __LINE__);
    free(hash);

    // Send the encapsulated DPP message (with Encap TLV and Chirp TLV)
    this->m_send_prox_encap_dpp_msg(encap_dpp_tlv, encap_dpp_size, chirp, chirp_tlv_size, src_al_mac);

    free(encap_dpp_tlv);
    free(chirp);
    
    return true; 
}

bool ec_ctrl_configurator_t::process_proxy_encap_dpp_msg(em_encap_dpp_t *encap_tlv, uint16_t encap_tlv_len, em_dpp_chirp_value_t *chirp_tlv, uint16_t chirp_tlv_len, uint8_t src_al_mac[ETH_ALEN])
{
    if (encap_tlv == NULL || encap_tlv_len == 0) {
        em_printfout("Encap DPP TLV is empty");
        return false;
    }

    
    mac_addr_t dest_mac = {0};
    uint8_t frame_type = 0;
    uint8_t* encap_frame = NULL;
    uint16_t encap_frame_len = 0;

    if (!ec_util::parse_encap_dpp_tlv(encap_tlv, encap_tlv_len, &dest_mac, &frame_type, &encap_frame, &encap_frame_len)) {
        em_printfout("Failed to parse Encap DPP TLV");
        return false;
    }

    bool did_finish = false;

    ec_frame_type_t ec_frame_type = static_cast<ec_frame_type_t>(frame_type);
    switch (ec_frame_type) {
        case ec_frame_type_recfg_announcement: {
            did_finish = handle_recfg_announcement(reinterpret_cast<ec_frame_t*>(encap_frame), encap_frame_len, dest_mac, src_al_mac);
            break;
        }
        case ec_frame_type_recfg_auth_rsp: {
            did_finish = handle_recfg_auth_response(reinterpret_cast<ec_frame_t*>(encap_frame), encap_frame_len, dest_mac, src_al_mac);
            break;
        }
        case ec_frame_type_auth_rsp: {
            did_finish = handle_auth_response(reinterpret_cast<ec_frame_t*>(encap_frame), encap_frame_len, dest_mac, src_al_mac);
            break;
        }
        case ec_frame_type_easymesh: {
            did_finish = handle_proxied_dpp_configuration_request(encap_frame, encap_frame_len, dest_mac, src_al_mac);
            break;
        }
        case ec_frame_type_cfg_result: {
            did_finish = handle_proxied_config_result_frame(encap_frame, encap_frame_len, dest_mac, src_al_mac);
            break;
        }
        case ec_frame_type_conn_status_result: {
            did_finish = handle_proxied_conn_status_result_frame(encap_frame, encap_frame_len, dest_mac, src_al_mac);
            break;
        }
        default:
            em_printfout("Encap DPP frame type (%d) not handled", ec_frame_type);
            break;
    }
    // Parse out dest STA mac address and hash value then validate against the hash in the 
    // ec_session dpp uri info public key. 
    // Then construct an Auth request frame and send back in an Encap message
    free(encap_frame);
    return did_finish;
}

bool ec_ctrl_configurator_t::process_direct_encap_dpp_gas_msg(uint8_t* frame, uint16_t len, uint8_t src_mac[ETH_ALEN])
{
    if (!frame || len == 0) {
        em_printfout("DPP GAS frame is null/empty");
        return false;
    }

    bool did_finish = false;
    auto* base = reinterpret_cast<ec_gas_frame_base_t *>(frame);
    const dpp_gas_action_type_t action = static_cast<dpp_gas_action_type_t>(base->action);

    switch(action) {
        case dpp_gas_initial_req: {
            did_finish = handle_proxied_dpp_configuration_request(frame, len, src_mac, src_mac);
            break;
        }
        // Note: dpp_gas_comeback_req should not be necessary here as the IEEE1905 transport should handle fragmentation.
        default: {
            em_printfout("Unhandled DPP GAS action type %d", action);
            break;
        }   
    }
    return did_finish;
}


bool ec_ctrl_configurator_t::process_direct_encap_dpp_msg(uint8_t* dpp_frame, uint16_t dpp_frame_len, uint8_t src_mac[ETH_ALEN])
{
    if (dpp_frame == NULL || dpp_frame_len == 0) {
        em_printfout("DPP Message Frame is empty");
        return false;
    }

    ec_frame_t* ec_frame = reinterpret_cast<ec_frame_t*>(dpp_frame);

    /*
    0x09 = Vendor Specific Action Frame (EasyConnect in this case)
    0x0A = GAS 
    Both EasyConnect and GAS frames have the same first two fields.
    */
    bool is_gas_frame = (ec_frame->action >= dpp_gas_initial_req && ec_frame->action <= dpp_gas_comeback_resp);
    if (is_gas_frame) {
        return process_direct_encap_dpp_gas_msg(dpp_frame, dpp_frame_len, src_mac);
    }

    bool did_finish = false;

    ec_frame_type_t ec_frame_type = static_cast<ec_frame_type_t>(ec_frame->frame_type);
    switch (ec_frame_type) {
        case ec_frame_type_auth_rsp: {
            did_finish = handle_auth_response(ec_frame, dpp_frame_len, src_mac, src_mac);
            break;
        }
        case ec_frame_type_cfg_result: {
            did_finish = handle_proxied_config_result_frame(reinterpret_cast<uint8_t *>(ec_frame), dpp_frame_len, src_mac, src_mac);
            break;
        }
        case ec_frame_type_conn_status_result: {
            did_finish = handle_proxied_conn_status_result_frame(reinterpret_cast<uint8_t*>(ec_frame), dpp_frame_len, src_mac, src_mac);
            break;
        }
        case ec_frame_type_peer_disc_req: {
            did_finish = handle_peer_disc_req_frame(ec_frame, dpp_frame_len, src_mac);
            break;
        }
        case ec_frame_type_peer_disc_rsp: {
            did_finish = handle_peer_disc_resp_frame(ec_frame, dpp_frame_len, src_mac);
            break;
        }
        default:
            em_printfout("Encap DPP frame type (%d) not handled", ec_frame_type);
            break;
    }

    return did_finish;
}

bool ec_ctrl_configurator_t::handle_autoconf_chirp(em_dpp_chirp_value_t* chirp, size_t len, uint8_t src_mac[ETH_ALEN], unsigned short msg_id, bool peer_is_emplus)
{
    em_printfout("Received Autoconf Search (extended) chirp from Enrollee '%s'", util::mac_to_string(src_mac).c_str());
    if (!chirp) {
        em_printfout("Chirp TLV is NULL");
        return false;
    }

    uint8_t *enrollee_hash = nullptr;
    uint16_t enrollee_hash_len = 0;
    if (!ec_util::parse_dpp_chirp_tlv(chirp, static_cast<uint16_t>(len), nullptr, &enrollee_hash, &enrollee_hash_len)) {
        em_printfout("Failed to parse DPP Chirp TLV from Autoconf Search (extended) message");
        return false;
    }
    
    // Autoconfig Chirps are only done for Ethernet onboarding

    // The source mac here is the AL MAC, but the MAC provided in the DPP URI can be assumed to be the PHY MAC
    // Therefore we're going to need to do a lookup by hash...

    auto mac_ctx = find_conn_ctx(enrollee_hash, enrollee_hash_len);
    EM_ASSERT_OPT_HAS_VALUE_FREE(mac_ctx, false, enrollee_hash, "No connection context found for Enrollee with matching hash. Has the DPP URI been given?\n");

    auto [enroleee_phy_mac, e_conn_ctx] = mac_ctx.value();
    std::string src_mac_str = util::mac_to_string(src_mac);

    EM_ASSERT_NOT_NULL_FREE(e_conn_ctx, false, enrollee_hash, "Received an autoconf search chirp from (AL MAC) '%s', but no connection context found for hash."
                                                              " Has the DPP URI been given?", src_mac_str.c_str());

    // We know that this is the AL MAC of the Enrollee now.
    memcpy(e_conn_ctx->peer_al_mac, src_mac, ETH_ALEN);

    // We'll need to make the m_connections map use the AL MAC as the key instead of the PHY MAC.
    // This is because the Ethernet enrollee will be using the AL MAC for DPP communication.
    ec_connection_context_t existing_conn_ctx = *e_conn_ctx; // Copy the existing context
    m_connections.erase(enroleee_phy_mac);
    m_connections[src_mac_str] = existing_conn_ctx; // Insert with the AL MAC as the key

    // Update the connection context variable to use the new pointer
    e_conn_ctx = get_conn_ctx(src_mac_str);

    // If they match, we respond with Autoconf Response (extended) including
    // a DPP chirp with hash_validity=1 and hash=enrollee_hash
    auto [resp_chirp, resp_chirp_len] = ec_util::create_dpp_chirp_tlv(false, true, nullptr, enrollee_hash, enrollee_hash_len);
    free(enrollee_hash);
    if (!resp_chirp || resp_chirp_len == 0) {
        em_printfout("Failed to create Chirp TLV for Autoconf Response (extended)");
        return false;
    }

    if (!m_send_autoconf_resp_fn(resp_chirp, resp_chirp_len, src_mac, msg_id, peer_is_emplus)) {
        em_printfout("Failed to send Autoconf Response (extended) with Chirp TLV");
        free(resp_chirp);
        return false;
    }

    free(resp_chirp);

    // Here, we can assume we're onboarding this enrollee over Ethernet.
    e_conn_ctx->is_eth = true;

    // Once we've sent the Autoconf Search Response (extended), the Enrollee will be awaiting a DPP Authentication Request frame.
    auto [frame, frame_len] = create_auth_request(src_mac_str);
    if (!frame || frame_len == 0) {
        em_printfout("Failed to create DPP Authentication Request frame for Enrollee '%s'", src_mac_str.c_str());
        return false;
    }

    bool sent = m_send_dir_encap_dpp_msg(frame, frame_len, src_mac);
    if (!sent) {
        em_printfout("Failed to send DPP Authentication Request frame to Enrollee '%s'", src_mac_str.c_str());
    }
    em_printfout("Sent DPP Authentication Request frame to Enrollee '%s'", src_mac_str.c_str());
    free(frame);
    return sent;

}

bool ec_ctrl_configurator_t::handle_proxied_config_result_frame(uint8_t *encap_frame, uint16_t encap_frame_len, uint8_t src_mac[ETH_ALEN], uint8_t src_al_mac[ETH_ALEN])
{
    if (!encap_frame || encap_frame_len == 0) {
        em_printfout("Invalid encapsulated frame");
        return false;
    }

    std::string enrollee_mac = util::mac_to_string(src_mac);
    em_printfout("DPP Config Result RX: Enrollee " MACSTRFMT " PA " MACSTRFMT " frame_len=%u",
                 MAC2STR(src_mac), MAC2STR(src_al_mac), encap_frame_len);

    auto conn_ctx = get_conn_ctx(enrollee_mac);
    ASSERT_NOT_NULL(conn_ctx, false, "%s:%d: No connection context for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(src_mac));
    auto e_ctx = get_eph_ctx(enrollee_mac);
    ASSERT_NOT_NULL(e_ctx, false, "%s:%d: Ephemeral context not found for enrollee MAC %s\n", __func__, __LINE__, enrollee_mac.c_str());

    // EasyMesh 5.3.4
    // If the Multi-AP Controller receives the DPP Configuration Result frame encapsulated in a Proxied Encap DPP message
    // with DPP Status field set to STATUS_OK, the Multi-AP Controller shall retain the information that it successfully
    // onboarded and configured the newly onboarded Multi-AP Agent using the AL MAC Address of the Enrollee Multi-AP
    // Agent.
    size_t attrs_len = encap_frame_len - EC_FRAME_BASE_SIZE;

    ec_frame_t *frame = reinterpret_cast<ec_frame_t *>(encap_frame);
    
    auto wrapped_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_wrapped_data);
    ASSERT_OPT_HAS_VALUE(wrapped_attr, false, "%s:%d: No wrapped data in Proxied DPP Configuration Result frame\n", __func__, __LINE__);
    em_printfout("DPP Config Result: wrapped_len=%u", wrapped_attr->length);

    // Unwrap with k_e. Configuration Result authenticates the DPP header
    // (OUI, OUI type, crypto suite, frame type) and attributes before wrapped data.
    auto [unwrapped_attrs, unwrapped_attrs_len] = ec_util::unwrap_wrapped_attrib(
        *wrapped_attr, reinterpret_cast<uint8_t *>(frame) + 2, 6, frame->attributes, true, e_ctx->ke);
    bool used_aad = (unwrapped_attrs != nullptr && unwrapped_attrs_len != 0);
    if (!used_aad) {
        auto no_aad = ec_util::unwrap_wrapped_attrib(*wrapped_attr, frame, false, e_ctx->ke);
        unwrapped_attrs = no_aad.first;
        unwrapped_attrs_len = no_aad.second;
    }
    if (unwrapped_attrs == nullptr || unwrapped_attrs_len == 0) {
        em_printfout("DPP Config Result: failed to decrypt wrapped data for Enrollee " MACSTRFMT, MAC2STR(src_mac));
        return false;
    }
    em_printfout("DPP Config Result: decrypted ok (aad=%d), unwrapped_len=%u", used_aad ? 1 : 0, unwrapped_attrs_len);

    auto e_nonce_attr = ec_util::get_attrib(unwrapped_attrs, unwrapped_attrs_len, ec_attrib_id_enrollee_nonce);
    ASSERT_OPT_HAS_VALUE_FREE(e_nonce_attr, false, unwrapped_attrs, "%s:%d: DPP Configuration Result frame did not contain E-nonce\n", __func__, __LINE__);

    if (conn_ctx->nonce_len != e_nonce_attr->length || memcmp(e_ctx->e_nonce, e_nonce_attr->data, e_nonce_attr->length) != 0) {
        em_printfout("DPP Config Result: E-nonce mismatch for Enrollee " MACSTRFMT, MAC2STR(src_mac));
        free(unwrapped_attrs);
        return false;
    }

    auto status_attr = ec_util::get_attrib(unwrapped_attrs, unwrapped_attrs_len, ec_attrib_id_dpp_status);
    ASSERT_OPT_HAS_VALUE_FREE(status_attr, false, unwrapped_attrs, "%s:%d: DPP Configuration Result frame did not contain DPP Status\n", __func__, __LINE__);

    ec_status_code_t dpp_status = static_cast<ec_status_code_t>(status_attr->data[0]);
    if (dpp_status == DPP_STATUS_OK) {
        conn_ctx->is_easyconnect_dpp_complete = true;
    } else if (dpp_status == DPP_STATUS_CONFIG_REJECTED) {
        conn_ctx->is_easyconnect_dpp_complete = false;
    } else {
        em_printfout("DPP Config Result: invalid status %d (%s) for Enrollee " MACSTRFMT,
                     static_cast<int>(dpp_status), ec_util::status_code_to_string(dpp_status).c_str(), MAC2STR(src_mac));
        free(unwrapped_attrs);
        return false;
    }

    em_printfout("DPP Config Result: Enrollee " MACSTRFMT " status=%s (%d) onboarded=%d",
                 MAC2STR(src_mac), ec_util::status_code_to_string(dpp_status).c_str(),
                 static_cast<int>(dpp_status), conn_ctx->is_easyconnect_dpp_complete ? 1 : 0);

    free(unwrapped_attrs);
    return true;
}

bool ec_ctrl_configurator_t::handle_proxied_conn_status_result_frame(uint8_t *encap_frame, uint16_t encap_frame_len, uint8_t src_mac[ETH_ALEN], uint8_t src_al_mac[ETH_ALEN])
{
    if (!encap_frame || encap_frame_len == 0) {
        em_printfout("Invalid encapsulated frame");
        return false;
    }

    // Neither EasyMesh nor EasyConnect specify what to do with the information in this frame ...

    std::string enrollee_mac = util::mac_to_string(src_mac);

    auto conn_ctx = get_conn_ctx(enrollee_mac);
    ASSERT_NOT_NULL(conn_ctx, false, "%s:%d: No connection context for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(src_mac));
    auto e_ctx = get_eph_ctx(enrollee_mac);
    ASSERT_NOT_NULL(e_ctx, false, "%s:%d: Ephemeral context not found for enrollee MAC %s\n", __func__, __LINE__, enrollee_mac.c_str());

    size_t attrs_len = encap_frame_len - EC_FRAME_BASE_SIZE;

    ec_frame_t *frame = reinterpret_cast<ec_frame_t *>(encap_frame);
    
    auto wrapped_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_wrapped_data);
    ASSERT_OPT_HAS_VALUE(wrapped_attr, false, "%s:%d: No wrapped data in Proxied DPP Configuration Result frame\n", __func__, __LINE__);

    // Unwrap with k_e. Connection Status Result uses the same DPP header AAD
    // as Configuration Result.
    auto [unwrapped_attrs, unwrapped_attrs_len] = ec_util::unwrap_wrapped_attrib(
        *wrapped_attr, reinterpret_cast<uint8_t *>(frame) + 2, 6, frame->attributes, true, e_ctx->ke);
    if (unwrapped_attrs == nullptr || unwrapped_attrs_len == 0) {
        auto no_aad = ec_util::unwrap_wrapped_attrib(*wrapped_attr, frame, false, e_ctx->ke);
        unwrapped_attrs = no_aad.first;
        unwrapped_attrs_len = no_aad.second;
    }
    if (unwrapped_attrs == nullptr || unwrapped_attrs_len == 0) {
        em_printfout("Failed to unwrap attributes.");
        return false;
    }

    auto e_nonce_attr = ec_util::get_attrib(unwrapped_attrs, unwrapped_attrs_len, ec_attrib_id_enrollee_nonce);
    ASSERT_OPT_HAS_VALUE_FREE(e_nonce_attr, false, unwrapped_attrs, "%s:%d: DPP Connection Status Result frame did not contain E-nonce\n", __func__, __LINE__);

    if (conn_ctx->nonce_len != e_nonce_attr->length || memcmp(e_ctx->e_nonce, e_nonce_attr->data, e_nonce_attr->length) != 0) {
        em_printfout("E-nonce contained in DPP Connection Status Result frame for '%s' does not match E-nonce in stored connection context.", enrollee_mac.c_str());
        free(unwrapped_attrs);
        return false;
    }

    auto conn_status_attr = ec_util::get_attrib(unwrapped_attrs, unwrapped_attrs_len, ec_attrib_id_conn_status);
    ASSERT_OPT_HAS_VALUE_FREE(conn_status_attr, false, unwrapped_attrs, "%s:%d: DPP Connection Status frame did not contain a Connection Status attribute\n", __func__, __LINE__);

    cJSON *conn_status_obj = cJSON_ParseWithLength(reinterpret_cast<const char *>(conn_status_attr->data), conn_status_attr->length);

    std::string connection_status_str = cjson_utils::stringify(conn_status_obj);
    em_printfout("Received Connection Status object from Enrollee '" MACSTRFMT "':\n%s", MAC2STR(src_mac), connection_status_str.c_str());

    cJSON_Delete(conn_status_obj);
    free(unwrapped_attrs);
    return true;
}

bool ec_ctrl_configurator_t::handle_proxied_dpp_configuration_request(uint8_t *encap_frame, uint16_t encap_frame_len, uint8_t src_mac[ETH_ALEN], uint8_t src_al_mac[ETH_ALEN])
{
    // EasyConnect 6.4.3.1 DPP Configuration Response Configurator Handling
    if (!encap_frame || encap_frame_len == 0) {
        em_printfout("Invalid encapsulated frame!");
        return false;
    }
    std::string e_mac = util::mac_to_string(src_mac);
    auto conn_ctx = get_conn_ctx(e_mac);
    auto e_ctx = get_eph_ctx(e_mac);
    ASSERT_NOT_NULL(conn_ctx, false, "%s:%d: No connection context for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(src_mac));
    ASSERT_NOT_NULL(e_ctx, false, "%s:%d: No ephemeral context found for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(src_mac));
    ec_gas_initial_request_frame_t *initial_request_frame = reinterpret_cast<ec_gas_initial_request_frame_t *>(encap_frame);

    uint8_t session_dialog_token = initial_request_frame->base.dialog_token;
    auto wrapped_attrs = ec_util::get_attrib(initial_request_frame->query, initial_request_frame->query_len, ec_attrib_id_wrapped_data);
    ASSERT_OPT_HAS_VALUE(wrapped_attrs, false, "%s:%d: No wrapped data attribute found!\n", __func__, __LINE__);

    em_printfout("DPP Config Request RX: Enrollee " MACSTRFMT " PA " MACSTRFMT
                 " dialog=%u gas_len=%u query_len=%u wrapped_len=%u",
                 MAC2STR(src_mac), MAC2STR(src_al_mac), session_dialog_token, encap_frame_len,
                 initial_request_frame->query_len, wrapped_attrs->length);

    ASSERT_NOT_NULL(e_ctx->ke, false, "%s:%d: Ephemeral context for Enrollee '" MACSTRFMT "' does not contain valid key 'ke'!\n", __func__, __LINE__, MAC2STR(src_mac));
    auto [unwrapped_attrs, unwrapped_attrs_len] = ec_util::unwrap_wrapped_attrib(*wrapped_attrs, initial_request_frame->query, false, e_ctx->ke);
    if (unwrapped_attrs == nullptr || unwrapped_attrs_len == 0) {
        em_printfout("DPP Config Request: failed to decrypt wrapped data for Enrollee " MACSTRFMT, MAC2STR(src_mac));
        return false;
    }
    em_printfout("DPP Config Request: decrypted wrapped data ok, unwrapped_len=%u", unwrapped_attrs_len);
    auto e_nonce_attr = ec_util::get_attrib(unwrapped_attrs, unwrapped_attrs_len, ec_attrib_id_enrollee_nonce);
    ASSERT_OPT_HAS_VALUE_FREE(e_nonce_attr, false, unwrapped_attrs, "%s:%d: No Enrollee nonce attribute found!\n", __func__, __LINE__);
    uint16_t e_nonce_len = e_nonce_attr->length;
    if (e_nonce_len != conn_ctx->nonce_len) {
        em_printfout("Enrollee nonce length (%d) does not match expected length (%d)!", e_nonce_len, conn_ctx->nonce_len);
        free(unwrapped_attrs);
        return false;
    }
    // Copy the Enrollee nonce to the context
    if (!(e_ctx->e_nonce = static_cast<uint8_t *>(calloc(1, e_nonce_len)))) {
        em_printfout("Failed to allocate memory for Enrollee nonce!");
        free(unwrapped_attrs);
        return false;
    }
    memcpy(e_ctx->e_nonce, e_nonce_attr->data, e_nonce_len);

    auto proto_key_attr = ec_util::get_attrib(unwrapped_attrs, unwrapped_attrs_len, ec_attrib_id_init_proto_key);
    // netAccessKey for the Connector:
    // - Reconfig / NEW_KEY: enrollee includes a fresh protocol key in the Config Request
    // - REUSEKEY reconfiguration: enrollee omits a protocol key and keeps the existing netAccessKey
    // - Initial DPP: Config Request omits a protocol key, so use Auth Response P_R (cached NAK is cleared on new initial auth)
    SSL_KEY *nak = nullptr;
    const char *nak_source = nullptr;
    bool nak_owned = true;
    if (proto_key_attr) {
        EC_POINT *enrollee_public_nak = ec_crypto::decode_ec_point(*conn_ctx, proto_key_attr->data);
        EM_ASSERT_NOT_NULL_FREE(enrollee_public_nak, false, unwrapped_attrs, "Failed to decode Enrollee protocol public key (NAK)!");

        nak = em_crypto_t::bundle_ec_key(conn_ctx->group, enrollee_public_nak);
        EC_POINT_free(enrollee_public_nak);
        EM_ASSERT_NOT_NULL_FREE(nak, false, unwrapped_attrs, "Failed to bundle Enrollee protocol keypair into netAccessKey!");
        nak_source = "Config Request protocol key";
    } else if (conn_ctx->enrollee_net_access_key != nullptr) {
        nak = conn_ctx->enrollee_net_access_key;
        nak_source = "existing netAccessKey";
        nak_owned = false;
    } else if (e_ctx->public_resp_proto_key != nullptr) {
        nak = em_crypto_t::bundle_ec_key(conn_ctx->group, e_ctx->public_resp_proto_key);
        EM_ASSERT_NOT_NULL_FREE(nak, false, unwrapped_attrs, "Failed to bundle Enrollee authentication protocol key into netAccessKey!");
        nak_source = "Auth Response P_R";
    } else {
        em_printfout("No Enrollee netAccessKey: Config Request has no protocol key and Auth Response P_R is missing");
        free(unwrapped_attrs);
        return false;
    }
    if (nak_owned) {
        if (conn_ctx->enrollee_net_access_key) {
            em_crypto_t::free_key(conn_ctx->enrollee_net_access_key);
        }
        conn_ctx->enrollee_net_access_key = nak;
    }
    em_printfout("DPP Config Request: netAccessKey source=%s for Enrollee " MACSTRFMT, nak_source, MAC2STR(src_mac));

    auto dpp_config_request_obj_attr = ec_util::get_attrib(unwrapped_attrs, unwrapped_attrs_len, ec_attrib_id_dpp_config_req_obj);
    ASSERT_OPT_HAS_VALUE_FREE(dpp_config_request_obj_attr, false, unwrapped_attrs, "%s:%d: No DPP Configuration Request Object found in DPP Configuration Request frame!\n", __func__, __LINE__);

    cJSON *dpp_config_request_json = cJSON_ParseWithLength(reinterpret_cast<const char *>(dpp_config_request_obj_attr->data), dpp_config_request_obj_attr->length);
    ASSERT_NOT_NULL_FREE(dpp_config_request_json, false, unwrapped_attrs, "%s:%d: Failed to parse DPP Configuration Request Object JSON!\n", __func__, __LINE__);
    cJSON *wifi_tech = cJSON_GetObjectItem(dpp_config_request_json, "wi-fi_tech");
    ASSERT_NOT_NULL_FREE(wifi_tech, false, unwrapped_attrs, "%s:%d: DPP Configuration Request Object does not contain 'wi-fi_tech' field!\n", __func__, __LINE__);
    cJSON *netRole = cJSON_GetObjectItem(dpp_config_request_json, "netRole");
    ASSERT_NOT_NULL_FREE(netRole, false, unwrapped_attrs, "%s:%d: DPP Configuration Request Object does not contain 'netRole' field!\n", __func__, __LINE__);
    bool onboarding_sta_device = (std::string(wifi_tech->valuestring) == "infra" && std::string(netRole->valuestring) == "sta");

    std::string dpp_config_request_obj_str = cjson_utils::stringify(dpp_config_request_json);
    em_printfout("DPP Config Request JSON (Enrollee " MACSTRFMT "): netRole=%s wi-fi_tech=%s\n%s",
                 MAC2STR(src_mac), netRole->valuestring, wifi_tech->valuestring, dpp_config_request_obj_str.c_str());
    cJSON_Delete(dpp_config_request_json);
    free(unwrapped_attrs);

    // If the Configurator does not want to configure the Enrollee, for example if the Enrollee wishes to be enrolled as an AP and
    // there are already enough APs in the network, the Configurator shall respond with a DPP Configuration Response
    // indicating failure by adding the DPP Status field set to STATUS_CONFIGURE_FAILURE and wrapped data consisting of
    // the Enrollee’s nonce wrapped in ke:
    // Configurator → Enrollee: DPP Status, { E-nonce }ke

    // If the Configurator is not able to proceed immediately with the DPP Configuration protocol and the delay would be too long
    // to handle using the GAS Comeback mechanism specified below, e.g. because a user decision is required, the
    // Configurator shall respond with a DPP Configuration Response by adding the DPP Status field set to
    // STATUS_CONFIGURE_PENDING and wrapped data consisting of the Enrollee’s nonce wrapped in ke:
    // Configurator → Enrollee: DPP Status, { E-nonce }ke
    bool cannot_onboard_more = (m_can_onboard_additional_aps == nullptr || !m_can_onboard_additional_aps());
    if (cannot_onboard_more) {
        em_printfout("DPP Configuration Request frame received, but we cannot onboard any more APs! Rejecting with status %s", ec_util::status_code_to_string(DPP_STATUS_CONFIGURATION_FAILURE).c_str());
        auto [config_response_frame, config_response_frame_len] = create_config_response_frame(src_mac, src_al_mac, session_dialog_token, DPP_STATUS_CONFIGURATION_FAILURE);
        std::string status_code_str =  ec_util::status_code_to_string(DPP_STATUS_CONFIGURATION_FAILURE);

        auto [encap_response_frame, encap_response_frame_len] = ec_util::create_encap_dpp_tlv(true, src_mac, ec_frame_type_easymesh, reinterpret_cast<uint8_t*>(config_response_frame), config_response_frame_len);
        ASSERT_NOT_NULL(encap_response_frame, {}, "%s:%d: Failed to alloc DPP Configuration frame!\n", __func__, __LINE__);

        em_printfout("Sending DPP Configuration Response frame for Enrollee '" MACSTRFMT "' over 1905 with DPP status code %s", MAC2STR(src_mac), status_code_str.c_str());
        bool sent = m_send_prox_encap_dpp_msg(encap_response_frame, encap_response_frame_len, nullptr, config_response_frame_len, src_al_mac);
        if (!sent) {
            em_printfout("Failed to send DPP Configuration Response for Enrollee '" MACSTRFMT "'", MAC2STR(src_mac));
        }
        free(config_response_frame);
        return sent;
    }

    /*
    // GAS frame fragmentation / comeback delay / MUD URL
    SPEC_TODO_NOT_FATAL("EasyConnect", "v3.0", "6.4.3.1",
        "If the Enrollee included a new protocol key in the DPP Configuration Request frame but the Configurator did not request "
        "one, the Configurator shall fail provisioning. If the Enrollee included a new protocol key in the DPP Configuration Request "
        "frame and the Configurator requested a new protocol key with a previous STATUS_NEW_KEY_NEEDED response, the "
        "Configurator extracts the Enrollee's new protocol key, Pe, and the Enrollee's Proof-of-Possession (POP) tag, Auth-I. It "
        "then verifies that Pe is a valid point on the curve, and generates shared secrets and a provisional POP tag, Auth-I', as "
        "follows:\n"
        "    S = pc * Pe\n"
        "    k = HKDF(bk, \"New DPP Protocol Key\", S.x)\n"
        "    Auth-I' = HMAC (k, E-nonce | Pc.x | Pe.x)\n"
        "where bk is the base key generated in section 6.3. The underlying hash function used with both HKDF and HMAC shall "
        "be the one used to generate bk in the DPP Authentication protocol and Reconfiguration Authentication protocol. If Auth-I "
        "differs from Auth-I', the Configurator shall terminate the DPP Configuration exchange. Otherwise, it generates (a) DPP "
        "Configuration object(s) containing the Enrollee's new protocol key and replies indicating success.\n"
        "If the Configurator is provisioning for an 802.1X/EAP network using certificates to authenticate and the configRequest did "
        "not contain a Certification Request, the Configurator responds with a DPP Configuration Response frame with the DPP "
        "Status field set to STATUS_CSR_NEEDED and wrapped data consisting of the Enrollee's nonce and a base64-encoded "
        "CSR Attributes Request attribute, encoded according to the ASN.1 type definition of \"CsrAttrs\" in section 4.5.2 of RFC "
        "7030 [47], wrapped in ke:\n"
        "Configurator → Enrollee: DPP Status, { E-nonce, CSR Attributes Request }ke"
    );


    // Re-keying
    SPEC_TODO_NOT_FATAL("EasyConnect", "v3.0", "6.4.3.1",
        "If the Enrollee included a new protocol key in the DPP Configuration Request frame but the Configurator did not request "
        "one, the Configurator shall fail provisioning. If the Enrollee included a new protocol key in the DPP Configuration Request "
        "frame and the Configurator requested a new protocol key with a previous STATUS_NEW_KEY_NEEDED response, the "
        "Configurator extracts the Enrollee's new protocol key, Pe, and the Enrollee's Proof-of-Possession (POP) tag, Auth-I. It "
        "then verifies that Pe is a valid point on the curve, and generates shared secrets and a provisional POP tag, Auth-I', as "
        "follows:\n"
        "    S = pc * Pe\n"
        "    k = HKDF(bk, \"New DPP Protocol Key\", S.x)\n"
        "    Auth-I' = HMAC (k, E-nonce | Pc.x | Pe.x)\n"
        "where bk is the base key generated in section 6.3. The underlying hash function used with both HKDF and HMAC shall "
        "be the one used to generate bk in the DPP Authentication protocol and Reconfiguration Authentication protocol. If Auth-I "
        "differs from Auth-I', the Configurator shall terminate the DPP Configuration exchange. Otherwise, it generates (a) DPP "
        "Configuration object(s) containing the Enrollee's new protocol key and replies indicating success.\n"
        "If the Configurator is provisioning for an 802.1X/EAP network using certificates to authenticate and the configRequest did "
        "not contain a Certification Request, the Configurator responds with a DPP Configuration Response frame with the DPP "
        "Status field set to STATUS_CSR_NEEDED and wrapped data consisting of the Enrollee's nonce and a base64-encoded "
        "CSR Attributes Request attribute, encoded according to the ASN.1 type definition of \"CsrAttrs\" in section 4.5.2 of RFC "
        "7030 [47], wrapped in ke:\n"
        "Configurator → Enrollee: DPP Status, { E-nonce, CSR Attributes Request }ke"
    );
    

    // Enterprise provisioning
    SPEC_TODO_NOT_FATAL("EasyConnect", "v3.0", "6.4.3.1",
        "If the Configurator is provisioning for a network that requires 802.1X/EAP using certificate authentication and the "
        "configRequest contains a Certification Signing Request, the Configurator validates the Certification Signing Request by "
        "checking that the signature in the CSR is valid and that the challengePassword string in the CSR is correct (see below). If "
        "the CSR is invalid, the Configurator shall respond with a DPP Configuration Response frame with DPP Status field set to "
        "STATUS_CSR_BAD with the Enrollee's nonce wrapped in ke. It shall then terminate DPP. If the CSR is valid, the "
        "Configurator forwards the Certification Signing Request on to the CA/RA for certification and responds with a DPP "
        "Configuration Response frame with the GAS Comeback Delay set to how long the Enrollee should wait.\n"
        "The Configurator will respond to subsequent DPP Configuration Request frames (using a GAS Comeback Request frame) "
        "with a DPP Configuration Response frame (using a GAS Comeback Response frame) with a GAS Comeback Delay set to "
        "how long the Enrollee should wait. When a certificate is received, the Configurator shall place the CA's signature "
        "certificate in the CA Certificate parameter and the Enrollee's certificate, and any intermediate certificates, in the Certificate "
        "Bag parameter in the configurationPayload. The next time the Enrollee sends a GAS Comeback Request frame, the full "
        "response is sent.\n"
        "For an example of the enterprise configuration message flow, see Appendix A.1 Using DPP to Configure Enterprise "
        "Credentials."
    );
    */
    auto [config_response_frame, config_response_frame_len] = create_config_response_frame(src_mac, src_al_mac, session_dialog_token, DPP_STATUS_OK, onboarding_sta_device);
    if (config_response_frame == nullptr || config_response_frame_len == 0) {
        em_printfout("DPP Config Response: failed to build GAS frame for Enrollee " MACSTRFMT, MAC2STR(src_mac));
        return false;
    }

    auto [encap_response_frame, encap_response_frame_len] = ec_util::create_encap_dpp_tlv(true, src_mac, ec_frame_type_easymesh, config_response_frame, config_response_frame_len);
    ASSERT_NOT_NULL_FREE(encap_response_frame, {}, config_response_frame, "%s:%d: Failed to alloc DPP Configuration frame!\n", __func__, __LINE__);

    em_printfout("DPP Config Response TX: Enrollee " MACSTRFMT " dialog=%u status=OK gas_len=%zu encap_tlv_len=%u via=%s",
                 MAC2STR(src_mac), session_dialog_token, config_response_frame_len, encap_response_frame_len,
                 conn_ctx->is_eth ? "Direct Encap" : "Proxied Encap");

    bool did_succeed = false;
    if (!conn_ctx->is_eth) {
        did_succeed = m_send_prox_encap_dpp_msg(encap_response_frame, encap_response_frame_len, nullptr, 0, src_al_mac);
        if (!did_succeed) {
            em_printfout("DPP Config Response TX failed (Proxied Encap) for Enrollee " MACSTRFMT, MAC2STR(src_mac));
        }
    } else {
        did_succeed = m_send_dir_encap_dpp_msg(reinterpret_cast<uint8_t*>(config_response_frame), config_response_frame_len, src_mac);
        if (!did_succeed) {
            em_printfout("DPP Config Response TX failed (Direct Encap) for Enrollee " MACSTRFMT, MAC2STR(src_mac));
        }
    }

    free(config_response_frame);
    free(encap_response_frame);
        
    return did_succeed;
}

bool ec_ctrl_configurator_t::handle_auth_response(ec_frame_t *frame, size_t len, uint8_t src_mac[ETHER_ADDR_LEN], uint8_t src_al_mac[ETH_ALEN])
{

    std::string enrollee_mac = util::mac_to_string(src_mac);

    auto conn_ctx = get_conn_ctx(enrollee_mac);
    ASSERT_NOT_NULL(conn_ctx, false, "%s:%d: No connection context for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(src_mac));
    auto e_ctx = get_eph_ctx(enrollee_mac);
    ASSERT_NOT_NULL(e_ctx, false, "%s:%d: Ephemeral context not found for enrollee MAC %s\n", __func__, __LINE__, enrollee_mac.c_str());

    if (ec_util::validate_frame(frame, ec_frame_type_auth_rsp) == false) {
        em_printfout("frame validation failed");
        return false;
    }

    size_t attrs_len = len - EC_FRAME_BASE_SIZE;

    auto status_attrib = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_dpp_status);
    ASSERT_OPT_HAS_VALUE(status_attrib, false, "%s:%d: No DPP status attribute found\n", __func__, __LINE__);
    
    ec_status_code_t dpp_status = static_cast<ec_status_code_t>(status_attrib->data[0]);

    auto prim_wrapped_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_wrapped_data);
    ASSERT_OPT_HAS_VALUE(prim_wrapped_attr, false, "%s:%d: No wrapped data attribute found\n", __func__, __LINE__);

    if (dpp_status != DPP_STATUS_OK) {
        em_printfout("DPP Status not OK");

        // Unwrap the wrapped data with the K1 key

        auto [unwrapped_data, unwrapped_data_len] =  ec_util::unwrap_wrapped_attrib(*prim_wrapped_attr, frame, true, e_ctx->k1);
        if (unwrapped_data == NULL || unwrapped_data_len == 0) {
            em_printfout("Failed to unwrap wrapped data");
            // Abort the exchange
            return false;
        }

        free(unwrapped_data);
        
        if (dpp_status == DPP_STATUS_NOT_COMPATIBLE) {
            // Abort the exchange and may initiate back to the Responder with a different set of Initiator capabilities
            // NOTE: Since EasyMesh, this can't really happen since the Controller is the only one who can be the configurator
            return false;
        }
        if (dpp_status == DPP_STATUS_RESPONSE_PENDING) {
            // Do not abort the exchange and wait for a full DPP Authentication Response frame
            // TODO: The Initiator should set a timer to clean up the nascent connection if a response is not received in an acceptable amount of time
            // The time limit is not specified in this specification
            return true;
        }

        em_printfout("Recieved Improper DPP Status: \"%s\"", ec_util::status_code_to_string(dpp_status).c_str());
        return false;
    }

    // DPP Status is OK

    // Initiator Bootstrapping Key Hash is present, allow mutual auth.
    auto B_i_hash_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_init_bootstrap_key_hash);
    e_ctx->is_mutual_auth = B_i_hash_attr.has_value(); // If the attribute is present, mutual authentication is possible

    auto P_r_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_resp_proto_key);
    ASSERT_OPT_HAS_VALUE(P_r_attr, false, "%s:%d: No Responder Public Protocol Key attribute found\n", __func__, __LINE__);

    // Decode the Responder Public Protocol Key
    e_ctx->public_resp_proto_key = ec_crypto::decode_ec_point(*conn_ctx, P_r_attr->data);
    ASSERT_NOT_NULL(e_ctx->public_resp_proto_key, false, "%s:%d: Failed to decode Responder Public Protocol Key\n", __func__, __LINE__);

    // Compute the N.x
    ASSERT_NOT_NULL(e_ctx->priv_init_proto_key, false, "%s:%d: initiator (self) protocol private key was never generated\n", __func__, __LINE__);
    e_ctx->n = ec_crypto::compute_ec_ss_x(*conn_ctx, e_ctx->priv_init_proto_key, e_ctx->public_resp_proto_key);
    const BIGNUM *bn_inputs[1] = { e_ctx->n };
    // Compute the "second intermediate key" (k2)
    e_ctx->k2 = static_cast<uint8_t *>(calloc(conn_ctx->digest_len, 1));
    if (ec_crypto::compute_hkdf_key(*conn_ctx, e_ctx->k2, conn_ctx->digest_len, "second intermediate key", bn_inputs, 1, NULL, 0) == 0) {
        em_printfout("Failed to compute k2"); 
        return false;
    }

    printf("Key K_2:\n");
    util::print_hex_dump(conn_ctx->digest_len, e_ctx->k2);

    // Unwrap the wrapped data with the K2 key
    auto [prim_unwrapped_data, prim_unwrapped_len] =  ec_util::unwrap_wrapped_attrib(*prim_wrapped_attr, frame, true, e_ctx->k2);
    if (prim_unwrapped_data == NULL || prim_unwrapped_len == 0) {
        em_printfout("Failed to unwrap wrapped data");
        // Abort the exchange
        return false;
    }

    // Verify the recieved I-nonce is the same sent in the Authentication Request
    auto i_nonce_attr = ec_util::get_attrib(prim_unwrapped_data, prim_unwrapped_len, ec_attrib_id_init_nonce);
    ASSERT_OPT_HAS_VALUE_FREE(i_nonce_attr, false, prim_unwrapped_data, "%s:%d: No Initiator Nonce attribute found\n", __func__, __LINE__);

    if (e_ctx->i_nonce == nullptr) {
        em_printfout("Initiator Nonce is nullptr! Aborting.");
        free(prim_unwrapped_data);
        return false;
    }

    if (memcmp(e_ctx->i_nonce, i_nonce_attr->data, i_nonce_attr->length) != 0) {
        em_printfout("Initiator Nonce does not match ephemeral context's initiator nonce! Aborting.");
        em_printfout("Ephemeral context i-nonce:");
        util::print_hex_dump(conn_ctx->nonce_len, e_ctx->i_nonce);
        em_printfout("Received i-nonce:");
        util::print_hex_dump(i_nonce_attr->length, i_nonce_attr->data);
        free(prim_unwrapped_data);
        return false;
    }

    auto r_nonce_attr = ec_util::get_attrib(prim_unwrapped_data, prim_unwrapped_len, ec_attrib_id_resp_nonce);
    ASSERT_OPT_HAS_VALUE_FREE(r_nonce_attr, false, prim_unwrapped_data, "%s:%d: No Responder Nonce attribute found\n", __func__, __LINE__);

    // Set the Responder Nonce
    e_ctx->r_nonce = reinterpret_cast<uint8_t*>(calloc(r_nonce_attr->length, 1));
    ASSERT_NOT_NULL_FREE(e_ctx->r_nonce, false, prim_unwrapped_data, "%s:%d: Failed to allocate memory for Responder Nonce\n", __func__, __LINE__);
    memcpy(e_ctx->r_nonce, r_nonce_attr->data, r_nonce_attr->length);

    // Get Responder Capabilities
    auto resp_caps_attr = ec_util::get_attrib(prim_unwrapped_data, prim_unwrapped_len, ec_attrib_id_resp_caps);
    ASSERT_OPT_HAS_VALUE_FREE(resp_caps_attr, false, prim_unwrapped_data, "%s:%d: No Responder Capabilities attribute found\n", __func__, __LINE__);
    const ec_dpp_capabilities_t resp_caps = {
        .byte = resp_caps_attr->data[0]
    };

    // Verify Responder Capabilities
    if (!ec_util::check_caps_compatible(m_dpp_caps, resp_caps)) {
        em_printfout("Responder capabilities not supported");
        free(prim_unwrapped_data);

        auto [resp_frame, resp_len] = create_auth_confirm(enrollee_mac, DPP_STATUS_NOT_COMPATIBLE, NULL);
        ASSERT_NOT_NULL(resp_frame, false, "%s:%d: Failed to create response frame\n", __func__, __LINE__);

        auto [encap_dpp_tlv, encap_dpp_size] = ec_util::create_encap_dpp_tlv(0, src_mac, ec_frame_type_auth_cnf, resp_frame, resp_len);
        free(resp_frame);
        ASSERT_NOT_NULL(encap_dpp_tlv, false, "%s:%d: Failed to create Encap DPP TLV\n", __func__, __LINE__);

        // Send the encapsulated DPP message (with Encap TLV)
        if (!this->m_send_prox_encap_dpp_msg(encap_dpp_tlv, encap_dpp_size, NULL, 0, src_al_mac)){
            em_printfout("Failed to send Encap DPP TLV");
        }
        free(encap_dpp_tlv);

        return false;
    }

    // B_R
    ASSERT_NOT_NULL(conn_ctx->boot_data.resp_pub_boot_key, false, "%s:%d: failed to get responder bootstrapping public key\n", __func__, __LINE__);
    // P_R
    ASSERT_NOT_NULL(e_ctx->public_resp_proto_key, false, "%s:%d: Responder Public Protocol Key was not recieved/set\n", __func__, __LINE__);

    if (e_ctx->is_mutual_auth){
        // b_I
        ASSERT_NOT_NULL(conn_ctx->boot_data.init_priv_boot_key, false, "%s:%d: failed to get initiator bootstrapping private key\n", __func__, __LINE__);

        // Perform **Initiator** L.x calculation (L = bI * (BR + PR))

        EC_POINT* sum = EC_POINT_new(conn_ctx->group);
        // Calculate (B_R + P_R)
        if (!EC_POINT_add(conn_ctx->group, sum, conn_ctx->boot_data.resp_pub_boot_key, e_ctx->public_resp_proto_key, conn_ctx->bn_ctx)){
            EC_POINT_free(sum);
            free(prim_unwrapped_data);
            em_printfout("failed to add public responder boot key and public responder protocol key");
            return false;
        }
        // Calculate b_I * (B_R + P_R)
        EC_POINT* L = EC_POINT_new(conn_ctx->group);
        if (!EC_POINT_mul(conn_ctx->group, L, NULL, sum, conn_ctx->boot_data.init_priv_boot_key, conn_ctx->bn_ctx)){
            EC_POINT_free(sum);
            EC_POINT_free(L);
            free(prim_unwrapped_data);
            em_printfout("failed to multiply private initiator boot key and sum of public responder boot key and public responder protocol key");
            return false;
        }
        EC_POINT_free(sum);
        BIGNUM* L_x = ec_crypto::get_ec_x(*conn_ctx, L);
        EC_POINT_free(L);
        if (L_x == NULL) {
            free(prim_unwrapped_data);
            em_printfout("failed to get x-coordinate of L");
            return false;
        }
        e_ctx->l = L_x;
    }

    e_ctx->ke = static_cast<uint8_t *>(calloc(conn_ctx->digest_len, 1));
    if (ec_crypto::compute_ke(*conn_ctx, e_ctx, e_ctx->ke) == 0) {
        em_printfout("Failed to compute ke");
        free(prim_unwrapped_data);
        return false;
    }

    // Get secondary wrapped data from inside the primary wrapped data component
    //  EasyConnect 8.2.3

    auto sec_wrapped_attr = ec_util::get_attrib(prim_unwrapped_data, prim_unwrapped_len, ec_attrib_id_wrapped_data);
    ASSERT_OPT_HAS_VALUE_FREE(sec_wrapped_attr, false, prim_unwrapped_data, "%s:%d: No secondary wrapped data attribute found\n", __func__, __LINE__);

    // Unwrap the secondary wrapped data with the KE key
    auto [sec_unwrapped_data, sec_unwrapped_len] =  ec_util::unwrap_wrapped_attrib(*sec_wrapped_attr, frame, false, e_ctx->ke);
    ASSERT_NOT_NULL_FREE(sec_unwrapped_data, false, prim_unwrapped_data, "%s:%d: Failed to unwrap secondary wrapped data\n", __func__, __LINE__);

    // Free the primary unwrapped data since it is no longer needed (secondary unwrapped data is heap allocated)
    free(prim_unwrapped_data);

    // Get Responder Auth Tag
    auto resp_auth_tag_attr = ec_util::get_attrib(sec_unwrapped_data, sec_unwrapped_len, ec_attrib_id_resp_auth_tag);
    ASSERT_OPT_HAS_VALUE_FREE(resp_auth_tag_attr, false, sec_unwrapped_data, "%s:%d: No Responder Auth Tag attribute found\n", __func__, __LINE__);
    uint8_t resp_auth_tag[resp_auth_tag_attr->length];
    memset(resp_auth_tag, 0, resp_auth_tag_attr->length);
    memcpy(resp_auth_tag, resp_auth_tag_attr->data, resp_auth_tag_attr->length);
    free(sec_unwrapped_data);


    // Compute R-auth’ = H(I-nonce | R-nonce | PI.x | PR.x | [ BI.x | ] BR.x | 0)

    // Get P_I.x, P_R.x, B_I.x, and B_R.x
    BIGNUM* P_I_x = ec_crypto::get_ec_x(*conn_ctx, e_ctx->public_init_proto_key);
    BIGNUM* P_R_x = ec_crypto::get_ec_x(*conn_ctx, e_ctx->public_resp_proto_key);
    BIGNUM* B_I_x = ec_crypto::get_ec_x(*conn_ctx, conn_ctx->boot_data.init_pub_boot_key);
    BIGNUM* B_R_x = ec_crypto::get_ec_x(*conn_ctx, conn_ctx->boot_data.resp_pub_boot_key);

    if (P_I_x == NULL || P_R_x == NULL || B_R_x == NULL) {
        em_printfout("Failed to get x-coordinates of P_I, P_R, and B_R");
        if (P_I_x) BN_free(P_I_x);
        if (P_R_x) BN_free(P_R_x);
        if (B_R_x) BN_free(B_R_x);
        if (B_I_x) BN_free(B_I_x);
        return false;
    }

    // B_I.x is not needed (can be null) if mutual authentication is not supported
    if (e_ctx->is_mutual_auth && B_I_x == NULL) {
        em_printfout("Failed to get x-coordinate of B_I");
        BN_free(P_I_x);
        BN_free(P_R_x);
        BN_free(B_R_x);
        return false;
    }

    easyconnect::hash_buffer_t r_auth_hb;
    ec_crypto::add_to_hash(r_auth_hb, e_ctx->i_nonce, conn_ctx->nonce_len);
    ec_crypto::add_to_hash(r_auth_hb, e_ctx->r_nonce, conn_ctx->nonce_len);
    ec_crypto::add_to_hash(r_auth_hb, P_I_x); //P_I
    ec_crypto::add_to_hash(r_auth_hb, P_R_x); //P_R
    if (e_ctx->is_mutual_auth) ec_crypto::add_to_hash(r_auth_hb, B_I_x); //B_I
    ec_crypto::add_to_hash(r_auth_hb, B_R_x); //B_R
    ec_crypto::add_to_hash(r_auth_hb, static_cast<uint8_t>(0)); // 0 octet

    uint8_t* r_auth_prime = ec_crypto::compute_hash(*conn_ctx, r_auth_hb);

    ASSERT_NOT_NULL(r_auth_prime, false, "%s:%d: Failed to compute R-auth'\n", __func__, __LINE__);

    if (memcmp(r_auth_prime, resp_auth_tag, sizeof(resp_auth_tag) != 0)) {
        em_printfout("R-auth' does not match Responder Auth Tag");
        free(r_auth_prime);
        /*
        The Initiator should generate an alert indicating its inability to authenticate the Responder. The Initiator then aborts the
        exchange.
        */
        auto [resp_frame, resp_len] = create_auth_confirm(enrollee_mac, DPP_STATUS_AUTH_FAILURE, NULL);
        ASSERT_NOT_NULL(resp_frame, false, "%s:%d: Failed to create response frame\n", __func__, __LINE__);

        auto [encap_dpp_tlv, encap_dpp_size] = ec_util::create_encap_dpp_tlv(0, src_mac, ec_frame_type_auth_cnf, resp_frame, resp_len);
        free(resp_frame);
        ASSERT_NOT_NULL(encap_dpp_tlv, false, "%s:%d: Failed to create Encap DPP TLV\n", __func__, __LINE__);

        // Send the encapsulated DPP message (with Encap TLV)
        if (!this->m_send_prox_encap_dpp_msg(encap_dpp_tlv, encap_dpp_size, NULL, 0, src_al_mac)){
            em_printfout("Failed to send encapsulated DPP message");
        }

        free(encap_dpp_tlv);
        return false;
    }

    free(r_auth_prime);

    // Generate I-auth = H(R-nonce | I-nonce | PR.x | PI.x | BR.x | [ BI.x | ] 1)
    easyconnect::hash_buffer_t i_auth_hb;
    ec_crypto::add_to_hash(i_auth_hb, e_ctx->r_nonce, conn_ctx->nonce_len);
    ec_crypto::add_to_hash(i_auth_hb, e_ctx->i_nonce, conn_ctx->nonce_len);
    ec_crypto::add_to_hash(i_auth_hb, P_R_x); //P_R
    ec_crypto::add_to_hash(i_auth_hb, P_I_x); //P_I
    ec_crypto::add_to_hash(i_auth_hb, B_R_x); //B_R
    if (e_ctx->is_mutual_auth) ec_crypto::add_to_hash(i_auth_hb, B_I_x); //B_I
    ec_crypto::add_to_hash(i_auth_hb, static_cast<uint8_t> (1)); // 1 octet


    BN_free(P_I_x);
    BN_free(P_R_x);
    BN_free(B_R_x);
    if (B_I_x) BN_free(B_I_x);

    uint8_t* i_auth = ec_crypto::compute_hash(*conn_ctx, i_auth_hb);
    ASSERT_NOT_NULL(i_auth, false, "%s:%d: Failed to compute I-auth\n", __func__, __LINE__);

    auto [resp_frame, resp_len] = create_auth_confirm(enrollee_mac, DPP_STATUS_OK, i_auth);
    free(i_auth);
    ASSERT_NOT_NULL(resp_frame, false, "%s:%d: Failed to create response frame\n", __func__, __LINE__);

    auto [encap_dpp_tlv, encap_dpp_size] = ec_util::create_encap_dpp_tlv(0, src_mac, ec_frame_type_auth_cnf, resp_frame, resp_len);
    free(resp_frame);
    ASSERT_NOT_NULL(encap_dpp_tlv, false, "%s:%d: Failed to create Encap DPP TLV\n", __func__, __LINE__);

    if (!conn_ctx->is_eth) {
        // Send the encapsulated DPP message (with Encap TLV)
        if (!this->m_send_prox_encap_dpp_msg(encap_dpp_tlv, encap_dpp_size, NULL, 0, src_al_mac)){
            em_printfout("Failed to send encapsulated DPP message");
            free(encap_dpp_tlv);
            return false;
        }
    } else {
        if (!m_send_dir_encap_dpp_msg(reinterpret_cast<uint8_t*>(resp_frame), resp_len, src_mac)) {
            em_printfout("Failed to send DPP Authentication Confirm frame via Direct Encap msg to Enrollee '" MACSTRFMT "'", MAC2STR(src_mac));
            free(encap_dpp_tlv);
            return false;
        }
    }

    free(encap_dpp_tlv);
    return true;
}

bool ec_ctrl_configurator_t::handle_recfg_announcement(ec_frame_t *encap_frame, size_t len, uint8_t sa[ETH_ALEN], uint8_t src_al_mac[ETH_ALEN])
{
    if (encap_frame == nullptr || len == 0) {
        em_printfout("Malformed Reconfiguration Authentication Announcement frame");
        return false;
    }
    if (len < EC_FRAME_BASE_SIZE) {
        em_printfout("Malformed Reconfiguration Authentication Announcement frame length: %zu", len);
        return false;
    }
    std::string enrollee_mac = util::mac_to_string(sa);

    size_t attrs_len = static_cast<size_t>(len) - EC_FRAME_BASE_SIZE;

    ec_frame_t *frame = reinterpret_cast<ec_frame_t *>(encap_frame);
    auto conf_c_sign_key_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_C_sign_key_hash);
    ASSERT_OPT_HAS_VALUE(conf_c_sign_key_attr, false, "%s:%d: No Configurator C-sign-key hash in Reconfiguration Announcement frame\n", __func__, __LINE__);

    auto finite_cyclic_group_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_finite_cyclic_group);
    ASSERT_OPT_HAS_VALUE(finite_cyclic_group_attr, false, "%s:%d: No Finite Cyclic Group attribute in Reconfiguration Announcement frame\n", __func__, __LINE__);

    auto a_nonce_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_a_nonce);
    ASSERT_OPT_HAS_VALUE(a_nonce_attr, false, "%s:%d: No A-Nonce attribute in Reconfiguration Announcement frame\n", __func__, __LINE__);

    auto e_id_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_e_prime_id);
    ASSERT_OPT_HAS_VALUE(e_id_attr, false, "%s:%d: No E'-id attribute found in Reconfiguration Announcement frame\n", __func__, __LINE__);

    // In case there are multiple Configurators within RF range of the Enrollee, check the C-sign-key hash to ensure that this frame was
    // indeed meant for us and not some other Configurator.
    auto conn_ctx = get_conn_ctx(enrollee_mac);
    ASSERT_NOT_NULL(conn_ctx, false, "%s:%d: No known connection context for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(sa));

    uint8_t *configurator_c_sign_hash = ec_crypto::compute_key_hash(m_sec_ctx.C_signing_key);
    if (memcmp(configurator_c_sign_hash, conf_c_sign_key_attr->data, conf_c_sign_key_attr->length) != 0) {
        em_printfout("Mismatched C-sign-key hash, perhaps meant for another Configurator? Ignoring Reconfiguration Announcement from '" MACSTRFMT "'", MAC2STR(sa));
        free(configurator_c_sign_hash);
        // Not an error.
        return true;
    }
    free(configurator_c_sign_hash);

    // TODO
    // Derive E-id from E'-id, used to index if Reconfiguration is already under-way.
    uint16_t fc_tls_group_id = SWAP_LITTLE_ENDIAN(*reinterpret_cast<uint16_t*>(finite_cyclic_group_attr->data));
    int fc_nid = ec_crypto::get_nid_from_tls_group_id(fc_tls_group_id);
    if (fc_nid == NID_undef) {
        em_printfout("Recieved finite cyclic group is not a supported TLS Group ID: %d", fc_tls_group_id);
        return true;
    }

    // scoped_ec_point a_nonce(ec_crypto::decode_ec_point(*conn_ctx, a_nonce_attr->data));
    // scoped_ec_point e_prime_id(ec_crypto::decode_ec_point(*conn_ctx, e_id_attr->data));

    // A-Nonce, FCG and E-prime-id are included here so that we can derive E-id from E'-id,
    // and use that as a unique ID by which we can determine if a given Enrollee's Reconfiguration is
    // currently being blocked by user intervention, or is already undergoing.
    // EC 6.5.3:
    // The Configurator determines from E-id if it already has serviced a DPP Reconfiguration Announcement frame from this
    // Enrollee and had to postpone that reconfiguration process, e.g., in case the user first had to solve a problem preventing a
    // successful connection of the Enrollee to the network. If that is still the case, the Configurator silently discards this DPP
    // Reconfiguration Announcement frame. Else, the Configurator continues with the DPP Reconfiguration protocol.

    // Instead, why not just use the Enrollee MAC?
    if (m_currently_undergoing_recfg.find(enrollee_mac) != m_currently_undergoing_recfg.end()) {
        em_printfout("Received Reconfiguration Announcement frame from '" MACSTRFMT "' but they're already undergoing Reconfiguration. Ignoring frame.", MAC2STR(sa));
        // Not an error.
        return true;
    }

    auto [recfg_auth_req_frame, recfg_auth_req_frame_len] = create_recfg_auth_request(enrollee_mac, fc_nid);
    ASSERT_NOT_NULL(recfg_auth_req_frame, false, "%s:%d: Failed to create Reconfiguration Authentication Request frame\n", __func__, __LINE__);

    auto [encap_dpp_tlv, encap_dpp_tlv_len] = ec_util::create_encap_dpp_tlv(0, sa, ec_frame_type_recfg_auth_req, recfg_auth_req_frame, recfg_auth_req_frame_len);
    ASSERT_NOT_NULL_FREE(encap_dpp_tlv, false, recfg_auth_req_frame, "%s:%d: Failed to create Encap DPP TLV\n", __func__, __LINE__);

    bool sent = m_send_prox_encap_dpp_msg(encap_dpp_tlv, encap_dpp_tlv_len, nullptr, 0, src_al_mac);
    free(encap_dpp_tlv);
    free(recfg_auth_req_frame);
    if (sent) {
        m_currently_undergoing_recfg[enrollee_mac] = true;
        conn_ctx->is_easyconnect_dpp_complete = false;
    }
    return sent;
}

bool ec_ctrl_configurator_t::handle_recfg_auth_response(ec_frame_t *frame, size_t len, uint8_t sa[ETH_ALEN], uint8_t src_al_mac[ETH_ALEN])
{
    if (frame == nullptr || len == 0) {
        em_printfout("Malformed Reconfiguration Authentication Response frame");
        return false;
    }
    std::string enrollee_mac = util::mac_to_string(sa);


    auto conn_ctx = get_conn_ctx(enrollee_mac);
    ASSERT_NOT_NULL(conn_ctx, false, "%s:%d: No known connection context for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(sa));
    auto e_ctx = get_eph_ctx(enrollee_mac);
    ASSERT_NOT_NULL(e_ctx, false, "%s:%d: Ephemeral context not found for enrollee MAC %s\n", __func__, __LINE__, enrollee_mac.c_str());

    size_t attrs_len = len - EC_FRAME_BASE_SIZE;

    auto trans_id_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_trans_id);
    ASSERT_OPT_HAS_VALUE(trans_id_attr, false, "%s:%d: No Transaction ID attribute found in Reconfiguration Authentication Response frame\n", __func__, __LINE__);

    auto version_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_proto_version);
    ASSERT_OPT_HAS_VALUE(version_attr, false, "%s:%d: No DPP Status attribute found in Reconfiguration Authentication Response frame\n", __func__, __LINE__);

    auto e_connector_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_dpp_connector);
    ASSERT_OPT_HAS_VALUE(e_connector_attr, false, "%s:%d: No DPP Connector attribute found in Reconfiguration Authentication Response frame\n", __func__, __LINE__);

    auto e_nonce_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_enrollee_nonce);
    ASSERT_OPT_HAS_VALUE(e_nonce_attr, false, "%s:%d: No E-Nonce attribute found in Reconfiguration Authentication Response frame\n", __func__, __LINE__);

    auto pr_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_resp_proto_key);
    ASSERT_OPT_HAS_VALUE(pr_attr, false, "%s:%d: No Resp Pub Proto Key attribute in Reconfiguration Authentication Response frame\n", __func__, __LINE__);

    auto wrapped_data_attr = ec_util::get_attrib(frame->attributes, attrs_len, ec_attrib_id_wrapped_data);
    ASSERT_OPT_HAS_VALUE(wrapped_data_attr, false, "%s:%d: No wrapped data attribute found in Reconfiguration Authentication Response frame\n", __func__, __LINE__);

    // EasyConnect 6.5.5: It verifies that the protocol version is 2 or higher
    uint8_t dpp_version = static_cast<uint8_t>(version_attr->data[0]);
    if (dpp_version < 2) {
        em_printfout("DPP Version %d not supported for Reconfiguration, must be at least 2", dpp_version);
        return false;
    }

    // Ensure transaction ID matches
    if (static_cast<uint8_t>(trans_id_attr->data[0]) != e_ctx->transaction_id) {
        em_printfout("Mis-matched transaction ID for Enrollee '%s', expected %d, got %d", enrollee_mac.c_str(), e_ctx->transaction_id, static_cast<uint8_t>(trans_id_attr->data[0]));
        return false;
    }

    // It also verifies that the E-Connector is valid
    // Spec doesn't specifiy what "valid" means, but we can assume it means well-formed, 
    // verifiable (since they should contain the same C-sign-key, and contains the correct netRole
    std::string c_connector_str(reinterpret_cast<const char *>(e_connector_attr->data), static_cast<size_t>(e_connector_attr->length));
    auto payload = ec_crypto::get_jws_payload(c_connector_str.c_str(), m_sec_ctx.C_signing_key);
    ASSERT_OPT_HAS_VALUE(payload, false, "%s:%d: Failed to split and decode E-Connector\n", __func__, __LINE__);

    cJSON *net_role = cJSON_GetObjectItem(payload.value(), "netRole");
    if (net_role == nullptr || !cJSON_IsString(net_role) || strcmp(net_role->valuestring, "ap")) {
        em_printfout("Invalid E-Connector netRole, expected \"ap\", got \"%s\"", net_role ? net_role->valuestring : "null");
        return false;
    }

    // Get public netAccessKey (C_R) from E-Connector
    cJSON *net_access_key = cJSON_GetObjectItem(payload.value(), "netAccessKey");
    ASSERT_NOT_NULL(net_access_key, false, "%s:%d: No netAccessKey in E-Connector body\n", __func__, __LINE__);
    cJSON_Delete(payload.value());
    scoped_ec_point C_R(ec_crypto::decode_jwk_ec_point(*conn_ctx, net_access_key));
    ASSERT_NOT_NULL(C_R.get(), false, "%s:%d: Failed to decode public key from netAccessKey in E-Connector\n", __func__, __LINE__);

    // Decode P_R generated by Enrollee
    e_ctx->public_resp_proto_key = ec_crypto::decode_ec_point(*conn_ctx, pr_attr->data);
    ASSERT_NOT_NULL(e_ctx->public_resp_proto_key, false, "%s:%d: Failed to decode Responder Public Protocol Key\n", __func__, __LINE__);

    // Get c_I from our own C-Connector (throw-away NAK)
    scoped_bn c_I(em_crypto_t::get_priv_key_bn(e_ctx->net_access_key));
    ASSERT_NOT_NULL(c_I.get(), false, "%s:%d: Failed to get private key from C-Connector\n", __func__, __LINE__);

    // Compute M = (C_R + P_R) * c_I

    // (C_R + P_R)
    scoped_ec_point sum(EC_POINT_new(conn_ctx->group));
    ASSERT_NOT_NULL(sum.get(), false, "%s:%d: Failed to allocate EC_POINT\n", __func__, __LINE__);
    if (!EC_POINT_add(conn_ctx->group, sum.get(), C_R.get(), e_ctx->public_resp_proto_key, conn_ctx->bn_ctx)) {
        em_printfout("Failed to compute C_R + P_R");
        return false;
    }

    // sum * c_I = M.x
    BN_free(e_ctx->m);
    e_ctx->m = ec_crypto::compute_ec_ss_x(*conn_ctx, c_I.get(), sum.get());
    ASSERT_NOT_NULL(e_ctx->m, false, "%s:%d: Failed to compute M.x\n", __func__, __LINE__);

    // Concat C-Nonce | E-Nonce as salt for ke
    std::vector<uint8_t> salt = ec_crypto::concat_nonces({
        std::vector<uint8_t>(e_ctx->c_nonce, e_ctx->c_nonce + conn_ctx->nonce_len),
        std::vector<uint8_t>(e_nonce_attr->data, e_nonce_attr->data + e_nonce_attr->length)
    });

    if (salt.empty()) {
        em_printfout("Failed to concatenate C-Nonce and E-Nonce for ke derivation");
        return false;
    }

    // ke = HKDF(C-nonce | E-nonce, "dpp reconfig key", M.x)
    const BIGNUM *inputs[] = { e_ctx->m };
    if (ec_crypto::compute_hkdf_key(*conn_ctx, e_ctx->ke, conn_ctx->digest_len, "dpp reconfig key", inputs, 1, salt.data(), salt.size()) == 0) {
        em_printfout("Failed to compute ke");
        return false;
    }

    // EasyConnect 6.5.5:
    // It uses the derived ke and attempts to decrypt the encrypted object. If the Configurator successfully decrypts the payload, it
    // verifies that the C-nonce in it matches the value sent in the DPP Reconfiguration Authentication Request frame. If the
    // value matches, the Configurator can use the information in the Connection Status object to set the values in the Reconfig-
    // Flags attribute. It also saves the Enrollee's nonce

    // The Configurator shall set the value of DPP Status field to STATUS_OK when all of the above checks passes
    // successfully and when the Configurator is able to proceed immediately with the DPP Configuration protocol.
    // The Configurator shall set the value of DPP Status field to STATUS_AUTH_FAILURE if one or more of the above checks
    // did not pass successfully.
    ec_status_code_t dpp_status = DPP_STATUS_OK;
    auto [wrapped_data, wrapped_data_len] = ec_util::unwrap_wrapped_attrib(*wrapped_data_attr, frame, true, e_ctx->ke);
    if (wrapped_data == nullptr || wrapped_data_len == 0) {
        em_printfout("Failed to unwrap wrapped data in Reconfiguration Authentication Response frame using new ke");
        dpp_status = DPP_STATUS_AUTH_FAILURE;
    }

    if (wrapped_data) {
        auto c_nonce_attr = ec_util::get_attrib(wrapped_data, wrapped_data_len, ec_attrib_id_config_nonce);
        if (!c_nonce_attr.has_value()) {
            em_printfout("No C-Nonce attribute found in wrapped data of Reconfiguration Authentication Response frame");
            dpp_status = DPP_STATUS_AUTH_FAILURE;
        } else if (memcmp(e_ctx->c_nonce, c_nonce_attr->data, c_nonce_attr->length) != 0) {
            em_printfout("Mis-matched C-Nonce in Reconfiguration Authentication Response frame");
            dpp_status = DPP_STATUS_AUTH_FAILURE;
        }
    }

    //  If the value matches, the Configurator can use the information in the Connection Status object to set the Reconfig-
    // Flags attribute. It also saves the Enrollee's nonce.
    ec_crypto::rand_zero(e_ctx->e_nonce, conn_ctx->nonce_len);
    memcpy(e_ctx->e_nonce, e_nonce_attr->data, conn_ctx->nonce_len);

    ec_status_code_t enrollee_status = DPP_STATUS_OK;
    // Note: spec does not specify **how** to use the Conn Status object to set the Reconfig Flags attr,
    // so assume STATUS_OK == REUSE, != STATUS_OK == REPLACE
    auto conn_status_attr = ec_util::get_attrib(wrapped_data, wrapped_data_len, ec_attrib_id_conn_status);
    if (!conn_status_attr.has_value()) {
        em_printfout("Connection Status Result attribute missing from Reconfiguration Authentication Response frame, assuming Enrollee DPP STATUS != STATUS_OK");
        dpp_status = DPP_STATUS_AUTH_FAILURE;
        enrollee_status = DPP_STATUS_AUTH_FAILURE;
    }

    cJSON *conn_status_json = cJSON_ParseWithLength(reinterpret_cast<const char *>(conn_status_attr->data), static_cast<size_t>(conn_status_attr->length));
    cJSON *status = cJSON_GetObjectItem(conn_status_json, "result");
    if (status != nullptr && cJSON_IsNumber(status)) dpp_status = static_cast<ec_status_code_t>(status->valueint);


    auto [auth_confirm_frame, auth_confirm_frame_len] = create_recfg_auth_confirm(enrollee_mac, dpp_status, enrollee_status, static_cast<uint8_t>(trans_id_attr->data[0]));
    if (auth_confirm_frame == nullptr || auth_confirm_frame_len == 0) {
        em_printfout("Failed to create Reconfiguration Authentication Confirm frame");
        if (wrapped_data) free(wrapped_data);
        return false;
    }

    // The Configurator sets a timer for 2 seconds and waits for the Enrollee to start the DPP Configuration (2s dwell)
    bool sent = (conn_ctx->is_eth)
                    ? m_send_dir_encap_dpp_msg(reinterpret_cast<uint8_t *>(auth_confirm_frame),
                                               auth_confirm_frame_len, sa)
                    : m_send_action_frame(sa, reinterpret_cast<uint8_t *>(auth_confirm_frame),
                                          auth_confirm_frame_len, 0, 2);
    if (wrapped_data) free(wrapped_data);
    free(auth_confirm_frame);
    return sent;
}

std::pair<uint8_t *, size_t> ec_ctrl_configurator_t::create_auth_request(std::string enrollee_mac)
{

    em_printfout("Creating Authentication Request frame for Enrollee '%s'", enrollee_mac.c_str());
    auto conn_ctx = get_conn_ctx(enrollee_mac);
    ASSERT_NOT_NULL(conn_ctx, {}, "%s:%d: No connection context for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(enrollee_mac));
    auto e_ctx = get_eph_ctx(enrollee_mac);
    ASSERT_NOT_NULL(e_ctx, {}, "%s:%d: Ephemeral context not found for enrollee MAC %s\n", __func__, __LINE__, enrollee_mac.c_str());

    // A new initial Authentication produces a fresh P_R. Do not keep a previous
    // exchange's netAccessKey; REUSEKEY reconfiguration uses create_recfg_auth_request().
    if (conn_ctx->enrollee_net_access_key) {
        em_crypto_t::free_key(conn_ctx->enrollee_net_access_key);
        conn_ctx->enrollee_net_access_key = nullptr;
    }

    ec_frame_t *frame =  ec_util::alloc_frame(ec_frame_type_auth_req);
    ASSERT_NOT_NULL(frame, {}, "%s:%d failed to allocate memory for frame\n", __func__, __LINE__);

    // Start EasyConnect 6.3.2

    // Generate initiator nonce
    if (RAND_bytes(e_ctx->i_nonce, conn_ctx->nonce_len) != 1) {
        em_printfout("Failed to generate i-nonce!");
        free(frame);
        return {};
    }

    em_printfout("i-nonce");
    util::print_hex_dump(conn_ctx->nonce_len, e_ctx->i_nonce);

    // Generate initiator protocol key pair (p_i/P_I)
    auto [priv_init_proto_key, pub_init_proto_key] = ec_crypto::generate_proto_keypair(*conn_ctx);
    if (priv_init_proto_key == NULL || pub_init_proto_key == NULL) {
        em_printfout("failed to generate initiator protocol key pair");
        free(frame);
        return {};
    }
    e_ctx->priv_init_proto_key = const_cast<BIGNUM*>(priv_init_proto_key);
    e_ctx->public_init_proto_key = const_cast<EC_POINT*>(pub_init_proto_key);

    // Compute the M.x
    ASSERT_NOT_NULL_FREE(conn_ctx->boot_data.resp_pub_boot_key, {}, frame, "%s:%d failed to get responder bootstrapping public key\n", __func__, __LINE__);

    e_ctx->m = ec_crypto::compute_ec_ss_x(*conn_ctx, e_ctx->priv_init_proto_key, conn_ctx->boot_data.resp_pub_boot_key);
    const BIGNUM *bn_inputs[1] = { e_ctx->m };
    // Compute the "first intermediate key" (k1)
    e_ctx->k1 = static_cast<uint8_t *>(calloc(conn_ctx->digest_len, 1));
    if (ec_crypto::compute_hkdf_key(*conn_ctx, e_ctx->k1, conn_ctx->digest_len, "first intermediate key", bn_inputs, 1, NULL, 0) == 0) {
        em_printfout("Failed to compute k1");
        free(frame);
        return {};
    }

    printf("Key K_1:\n");
    util::print_hex_dump(static_cast<unsigned int> (conn_ctx->digest_len), e_ctx->k1);
    
    uint8_t* attribs = NULL;
    size_t attribs_len = 0;

    // Responder Bootstrapping Key Hash: SHA-256(B_R)
    uint8_t* responder_keyhash = ec_crypto::compute_key_hash(conn_ctx->boot_data.responder_boot_key);
    ASSERT_NOT_NULL_FREE2(responder_keyhash, {}, frame, attribs, "%s:%d failed to compute responder bootstrapping key hash\n", __func__, __LINE__);

    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_resp_bootstrap_key_hash, SHA256_DIGEST_LENGTH, responder_keyhash);
    free(responder_keyhash);

    // Initiator Bootstrapping Key Hash: SHA-256(B_I)
    if (conn_ctx->boot_data.initiator_boot_key != NULL){
        // If != NULL, mutual authentication can be performed.
        uint8_t* initiator_keyhash = ec_crypto::compute_key_hash(conn_ctx->boot_data.initiator_boot_key);
        ASSERT_NOT_NULL_FREE2(initiator_keyhash, {}, frame, attribs, "%s:%d failed to compute initiator bootstrapping key hash\n", __func__, __LINE__); 
    
        attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_init_bootstrap_key_hash, SHA256_DIGEST_LENGTH, initiator_keyhash);
        free(initiator_keyhash);
    }


    // Public Initiator Protocol Key: P_I
    auto protocol_key_buff = ec_crypto::encode_ec_point(*conn_ctx, e_ctx->public_init_proto_key);
    ASSERT_NOT_NULL_FREE2(protocol_key_buff, {}, frame, attribs, "%s:%d failed to encode public initiator protocol key\n", __func__, __LINE__);

    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_init_proto_key, static_cast<uint16_t>(2*BN_num_bytes(conn_ctx->prime)), protocol_key_buff);

    // Protocol Version
    // if (m_cfgrtr_ver > 1) {
    //     attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_proto_version, m_cfgrtr_ver);
    // }

    // Channel Attribute (optional)
    //TODO: REVISIT THIS
    if (conn_ctx->boot_data.ec_freqs[0] != 0){
        unsigned int base_freq = conn_ctx->boot_data.ec_freqs[0]; 
        uint16_t chann_attr = SWAP_LITTLE_ENDIAN(ec_util::freq_to_channel_attr(base_freq));
        attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_channel, sizeof(uint16_t), reinterpret_cast<uint8_t*>(&chann_attr));
    }


    // Wrapped Data (with Initiator Nonce and Initiator Capabilities)
    // EasyMesh 8.2.2 Table 36
    attribs = ec_util::add_wrapped_data_attr(frame, attribs, &attribs_len, true, e_ctx->k1, [&](){
        uint8_t* wrap_attribs = NULL;
        size_t wrapped_len = 0;
        wrap_attribs = ec_util::add_attrib(wrap_attribs, &wrapped_len, ec_attrib_id_init_nonce, static_cast<uint16_t>(conn_ctx->nonce_len), e_ctx->i_nonce);
        wrap_attribs = ec_util::add_attrib(wrap_attribs, &wrapped_len, ec_attrib_id_init_caps, m_dpp_caps.byte);
        return std::make_pair(wrap_attribs, wrapped_len);
    });

    // Add attributes to the frame
    if (!(frame = ec_util::copy_attrs_to_frame(frame, attribs, attribs_len))) {
        em_printfout("unable to copy attributes to frame");
        free(frame);
        free(attribs);
        return {};
    }

    free(attribs);

    return std::make_pair(reinterpret_cast<uint8_t*>(frame), EC_FRAME_BASE_SIZE + attribs_len);
}

std::pair<uint8_t *, size_t> ec_ctrl_configurator_t::create_auth_confirm(std::string enrollee_mac, ec_status_code_t dpp_status, uint8_t* i_auth_tag)
{

/*
STATUS_NOT_COMPATIBLE: 
    Initiator → Responder: DPP Status, SHA-256(B_R), [ SHA-256(B_I), ] { R-nonce }k2
STATUS_AUTH_FAILURE:
    Initiator → Responder: DPP Status, SHA-256(B_R), [ SHA-256(B_I), ] { R-nonce }k2
STATUS_OK:
    Initiator → Responder: DPP Status, SHA-256(B_R), [ SHA-256(B_I), ] { I-auth }ke

*/

    auto conn_ctx = get_conn_ctx(enrollee_mac);
    ASSERT_NOT_NULL(conn_ctx, {}, "%s:%d: Connection context not found\n", __func__, __LINE__);
    auto e_ctx = get_eph_ctx(enrollee_mac);
    ASSERT_NOT_NULL(e_ctx, {}, "%s:%d: Ephemeral context not found for enrollee MAC %s\n", __func__, __LINE__, enrollee_mac.c_str());

    if (dpp_status == DPP_STATUS_OK && i_auth_tag == NULL) {
        em_printfout("I-auth tag is NULL");
        return {};
    }

    ec_frame_t *frame =  ec_util::alloc_frame(ec_frame_type_auth_cnf);
    ASSERT_NOT_NULL(frame, {}, "%s:%d failed to allocate memory for frame\n", __func__, __LINE__);

    uint8_t* attribs = NULL;
    size_t attribs_len = 0;
    
    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_dpp_status, static_cast<uint8_t>(dpp_status));

    // Add Responder Bootstrapping Key Hash (SHA-256(B_R))
    uint8_t* responder_keyhash = ec_crypto::compute_key_hash(conn_ctx->boot_data.responder_boot_key);
    ASSERT_NOT_NULL_FREE2(responder_keyhash, {}, frame, attribs, "%s:%d failed to compute responder bootstrapping key hash\n", __func__, __LINE__);

    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_resp_bootstrap_key_hash, SHA256_DIGEST_LENGTH, responder_keyhash);
    free(responder_keyhash);
    // Conditional (Only included for mutual authentication) (SHA-256(B_I))
    if (e_ctx->is_mutual_auth) {
        uint8_t* initiator_keyhash = ec_crypto::compute_key_hash(conn_ctx->boot_data.initiator_boot_key);
        if (initiator_keyhash != NULL) {
            attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_init_bootstrap_key_hash, SHA256_DIGEST_LENGTH, initiator_keyhash);
            free(initiator_keyhash);
        }

    }

    uint8_t* key = (dpp_status == DPP_STATUS_OK) ? e_ctx->ke : e_ctx->k2;
    ASSERT_NOT_NULL_FREE2(key, {}, frame, attribs, "%s:%d: k_e or k_2 was not created!\n", __func__, __LINE__);

    // If DPP Status is OK, wrap the I-auth with the KE key, otherwise wrap the Responder Nonce with the K2 key
    attribs = ec_util::add_wrapped_data_attr(frame, attribs, &attribs_len, true, key, [&](){
        uint8_t* wrap_attribs = NULL;
        size_t wrapped_len = 0;
        if (dpp_status == DPP_STATUS_OK) {
            wrap_attribs = ec_util::add_attrib(wrap_attribs, &wrapped_len, ec_attrib_id_init_auth_tag, conn_ctx->digest_len, i_auth_tag);
        } else {
            wrap_attribs = ec_util::add_attrib(wrap_attribs, &wrapped_len, ec_attrib_id_resp_nonce, conn_ctx->nonce_len, e_ctx->r_nonce);
        }
        return std::make_pair(wrap_attribs, wrapped_len);
    });

    if (!(frame = ec_util::copy_attrs_to_frame(frame, attribs, attribs_len))) {
        em_printfout("unable to copy attributes to frame");
        free(frame);
        free(attribs);
        return {};
    }
    free(attribs);

    return std::make_pair(reinterpret_cast<uint8_t*>(frame), EC_FRAME_BASE_SIZE + attribs_len);
}

std::pair<uint8_t *, size_t> ec_ctrl_configurator_t::create_recfg_auth_request(const std::string& enrollee_mac, const int fc_group_nid)
{
    auto conn_ctx = get_conn_ctx(enrollee_mac);
    ASSERT_NOT_NULL(conn_ctx, {}, "%s:%d: No connection context for Enrolle '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(enrollee_mac.c_str()));
    auto e_ctx = get_eph_ctx(enrollee_mac);
    ASSERT_NOT_NULL(e_ctx, {}, "%s:%d: No ephemeral context found for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(enrollee_mac.c_str()));

    ec_frame_t *frame = ec_util::alloc_frame(ec_frame_type_recfg_auth_req);
    ASSERT_NOT_NULL(frame, {}, "%s:%d: Could not allocate memory for Reconfiguration Authentication Request frame\n", __func__, __LINE__);

    // C-Nonce
    memset(e_ctx->c_nonce, 0, conn_ctx->nonce_len);
    if (RAND_bytes(e_ctx->c_nonce, conn_ctx->nonce_len) != 1) {
        free(frame);
        em_printfout("Failed to generate C-Nonce");
        return {};
    }

    em_printfout("C-Nonce:");
    util::print_hex_dump(conn_ctx->nonce_len, e_ctx->c_nonce);

    static uint8_t transId = 0;

    uint8_t *attribs = nullptr;
    size_t attribs_len = 0UL;

    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_trans_id, transId++);
    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_proto_version, static_cast<uint8_t>(DPP_VERSION));
    // The Configurator issues itself a Connector, called C-Connector, that includes an netAccessKey on the curve indicated by
    // the received group attribute and that is signed with the signing key that corresponds to the received SHA-256 (C-sign-
    // key). The version in the C-Connector shall be set to the highest version that the Configurator supports.
    // The Configurator shall include a single octet transaction identifier TransId, a Protocol Version attribute containing the
    // same number as the version member in the C-Connector, the generated C-Connector and the generated C-nonce to
    // generated the DPP Reconfiguration Authentication Request frame and send this frame to the Enrollee.
    e_ctx->transaction_id = transId;


    // Generate a **configurator** "throw-away" nak, only used for re-authentication on the same finite-cyclic curve. 
    SSL_KEY* reauth_nak = em_crypto_t::generate_ec_key(fc_group_nid);
    EM_ASSERT_NOT_NULL(reauth_nak, {}, "%s:%d: Failed to generate re-authentication NAK\n", __func__, __LINE__);
    if (e_ctx->net_access_key) em_crypto_t::free_key(e_ctx->net_access_key);
    e_ctx->net_access_key = reauth_nak;
    // C-Connector and it's NAK can be thought of as a throw-away connector/NAK, specific to 
    // re-authentication. They are EasyConnect structures, not related to the global EasyMesh structures
    // we use for securing the 1905 layer.
    cJSON *jwsHeaderObj = ec_crypto::create_jws_header("dppCon", m_sec_ctx.C_signing_key);

    std::vector<std::unordered_map<std::string, std::string>> groups = {
        {{"groupID", "mapNW"}, {"netRole", "configurator"}},
    };

    // Create / add C-connector (**Configurator** connector)
    std::optional<std::string> null_expiry = std::nullopt;
    cJSON *jwsPayloadObj = ec_crypto::create_jws_payload(groups, reauth_nak, null_expiry, DPP_VERSION);

    auto connector = ec_crypto::generate_connector(jwsHeaderObj, jwsPayloadObj, m_sec_ctx.C_signing_key);
    ASSERT_OPT_HAS_VALUE(connector, {}, "%s:%d: Failed to generate C-Connector\n", __func__, __LINE__);

    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_dpp_connector, *connector);
    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_config_nonce, conn_ctx->nonce_len, e_ctx->c_nonce);

    if ((frame = ec_util::copy_attrs_to_frame(frame, attribs, attribs_len)) == nullptr) {
        em_printfout("Failed to copy attributes to Reconfiguration Authentication Request frame");
        free(frame);
        free(attribs);
        return {};
    }

    free(attribs);
    return std::make_pair(reinterpret_cast<uint8_t *>(frame), EC_FRAME_BASE_SIZE + attribs_len);
}

std::pair<uint8_t *, size_t> ec_ctrl_configurator_t::create_recfg_auth_confirm(std::string enrollee_mac, ec_status_code_t dpp_status, ec_status_code_t enrollee_dpp_status, uint8_t trans_id)
{

    auto conn_ctx = get_conn_ctx(enrollee_mac);
    ASSERT_NOT_NULL(conn_ctx, {}, "%s:%d: Connection context not found\n", __func__, __LINE__);
    auto e_ctx = get_eph_ctx(enrollee_mac);
    ASSERT_NOT_NULL(e_ctx, {}, "%s:%d: Ephemeral context not found for enrollee MAC %s\n", __func__, __LINE__, enrollee_mac.c_str());

    ec_frame_t *frame =  ec_util::alloc_frame(ec_frame_type_recfg_auth_cnf);
    ASSERT_NOT_NULL(frame, {}, "%s:%d failed to allocate memory for frame\n", __func__, __LINE__);

    uint8_t* attribs = NULL;
    size_t attribs_len = 0;

    ec_dpp_reconfig_flags_t reconfig_flags = {.byte = 0};

    switch (enrollee_dpp_status) {
        case ec_status_code_t::DPP_STATUS_OK: {
            reconfig_flags.connector_key = DPP_CONFIG_REUSEKEY;
            break;
        }
        default: {
            reconfig_flags.connector_key = DPP_CONFIG_REPLACEKEY;
            break;
        }
    }

    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_dpp_status, static_cast<uint8_t>(dpp_status));

    attribs = ec_util::add_wrapped_data_attr(frame, attribs, &attribs_len, false, e_ctx->ke, [&](){
        uint8_t* wrap_attribs = NULL;
        size_t wrapped_len = 0;

        wrap_attribs = ec_util::add_attrib(wrap_attribs, &wrapped_len, ec_attrib_id_trans_id, trans_id);
        wrap_attribs = ec_util::add_attrib(wrap_attribs, &wrapped_len, ec_attrib_id_proto_version, static_cast<uint8_t>(conn_ctx->boot_data.version));
        wrap_attribs = ec_util::add_attrib(wrap_attribs, &wrapped_len, ec_attrib_id_config_nonce, conn_ctx->nonce_len, e_ctx->c_nonce);
        wrap_attribs = ec_util::add_attrib(wrap_attribs, &wrapped_len, ec_attrib_id_enrollee_nonce, conn_ctx->nonce_len, e_ctx->e_nonce);
        wrap_attribs = ec_util::add_attrib(wrap_attribs, &wrapped_len, ec_attrib_id_reconfig_flags, sizeof(reconfig_flags), reinterpret_cast<uint8_t*>(&reconfig_flags));

        return std::make_pair(wrap_attribs, wrapped_len);
    });

    if (!(frame = ec_util::copy_attrs_to_frame(frame, attribs, attribs_len))) {
        em_printfout("unable to copy attributes to frame");
        free(frame);
        free(attribs);
        return {};
    }
    free(attribs);

    return std::make_pair(reinterpret_cast<uint8_t*>(frame), EC_FRAME_BASE_SIZE + attribs_len);
}

cJSON *ec_ctrl_configurator_t::finalize_dpp_config_obj(cJSON *base, dpp_config_obj_type_e config_obj_type, ec_persistent_sec_ctx_t* sec_ctx, SSL_KEY* enrollee_net_access_key)
{

    EM_ASSERT_NOT_NULL(base, nullptr, "Based a nullptr base Configuration object");
    EM_ASSERT_NOT_NULL(sec_ctx, nullptr, "NULL Security Context");
    EM_ASSERT_NOT_NULL(enrollee_net_access_key, nullptr, "NULL Enrollee Net Access Key");

    std::vector<std::unordered_map<std::string, std::string>> groups;

    switch(config_obj_type) {
        case dpp_config_obj_type_e::dpp_config_obj_bsta: {
            groups = {
                {{"groupID", "mapNW"}, {"netRole", "mapBackhaulSta"}}
            };
            break;
        }
        case dpp_config_obj_type_e::dpp_config_obj_ieee1905: {
            groups = {
                {{"groupID", "mapNW"}, {"netRole", "mapAgent"}}
            };
            break;
        }
        case dpp_config_obj_type_e::dpp_config_obj_fbss_sta: {
            groups = {
                {{"groupID", "mapNW"}, {"netRole", "sta"}}
            };
            break;
        }
        // EasyMesh 5.3.8
        case dpp_config_obj_type_e::dpp_config_obj_fbss_ap: {
            groups = {
                {{"groupID", "mapNW"}, {"netRole", "ap"}}
            };
            break;
        }
        // EasyMesh 5.3.8
        case dpp_config_obj_type_e::dpp_config_obj_backhaul_bss: {
            groups = {
                {{"groupID", "mapNW"}, {"netRole", "mapBackhaulBss"}}
            };
            break;
        }
        default: {
            em_printfout("Unknown DPP Configuration object type %d", static_cast<int>(config_obj_type));
            return nullptr;
        }
    }

    cJSON *cred = cJSON_GetObjectItem(base, "cred");
    ASSERT_NOT_NULL_FREE(cred, nullptr, base, "%s:%d: Could not get \"cred\" from IEEE1905 DPP Configuration Object\n", __func__, __LINE__);
    // Create / add Enrollee Connector.

    // Header
    cJSON *jwsHeaderObj = ec_crypto::create_jws_header("dppCon", sec_ctx->C_signing_key);

    cJSON *jwsPayloadObj = ec_crypto::create_jws_payload(groups, enrollee_net_access_key);
    // Create / add connector
    std::optional<std::string> connector = ec_crypto::generate_connector(jwsHeaderObj, jwsPayloadObj, sec_ctx->C_signing_key);
    ASSERT_OPT_HAS_VALUE(connector, nullptr, "%s:%d: Failed to generate connector\n", __func__, __LINE__);
    cJSON_AddStringToObject(cred, "signedConnector", connector->c_str());

    // Add csign
    cJSON *cSignObj = ec_crypto::create_csign_object(sec_ctx->C_signing_key);
    cJSON_AddItemToObject(cred, "csign", cSignObj);

    scoped_ec_group key_group(em_crypto_t::get_key_group(sec_ctx->pp_key));
    ASSERT_NOT_NULL(key_group.get(), nullptr, "%s:%d: Failed to get key group for public key\n", __func__, __LINE__);
    scoped_ec_point ppk(em_crypto_t::get_pub_key_point(sec_ctx->pp_key, key_group.get()));

    EM_ASSERT_NOT_NULL(ppk.get(), nullptr, "Failed to get public key point from public key");

    // Add ppKey
    cJSON *ppKeyObj = cJSON_CreateObject();
    if (!ec_crypto::add_common_jwk_fields(ppKeyObj, key_group.get(), ppk.get())) {
        em_printfout("Failed to add common JWK fields to ppKey object");
        cJSON_Delete(ppKeyObj);
        return nullptr;
    }
    cJSON_AddItemToObject(cred, "ppKey", ppKeyObj);
    return base;
}

std::pair<uint8_t *, size_t> ec_ctrl_configurator_t::create_config_response_frame(uint8_t dest_mac[ETH_ALEN], uint8_t pa_al_mac[ETH_ALEN], const uint8_t dialog_token, ec_status_code_t dpp_status, bool is_sta)
{
    const std::string enrollee_mac = util::mac_to_string(dest_mac);
    auto conn_ctx = get_conn_ctx(enrollee_mac);
    auto e_ctx = get_eph_ctx(enrollee_mac);
    ASSERT_NOT_NULL(conn_ctx, {}, "%s:%d: No connection context for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(enrollee_mac.c_str()));
    ASSERT_NOT_NULL(e_ctx, {}, "%s:%d: No ephemeral context found for Enrollee '" MACSTRFMT "'\n", __func__, __LINE__, MAC2STR(enrollee_mac.c_str()));

    if (dpp_status != DPP_STATUS_OK) {
        auto [frame, frame_len] = ec_util::alloc_gas_frame(dpp_gas_action_type_t::dpp_gas_initial_resp, dialog_token);
        if (frame == nullptr || frame_len == 0) {
            em_printfout("Failed to create DPP Configuration Response frame!");
            return {};
        }
        ec_gas_initial_response_frame_t *response_frame = reinterpret_cast<ec_gas_initial_response_frame_t *>(frame);

        uint8_t *attribs = nullptr;
        size_t attribs_len = 0;

        // Configurator → Enrollee: DPP Status, { E-nonce }ke
        attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_dpp_status, static_cast<uint8_t>(dpp_status));
        attribs = ec_util::add_cfg_wrapped_data_attr(attribs, &attribs_len, true, e_ctx->ke, [&](){
            size_t wrapped_len = 0;
            uint8_t *wrapped_attribs = ec_util::add_attrib(nullptr, &wrapped_len, ec_attrib_id_enrollee_nonce, conn_ctx->nonce_len, e_ctx->e_nonce);
            return std::make_pair(wrapped_attribs, wrapped_len);
        });
        if ((response_frame = ec_util::copy_attrs_to_frame(response_frame, attribs, attribs_len)) == nullptr) {
            em_printfout("Failed to copy attribs to DPP Configuration Response frame!");
            free(response_frame);
            return {};
        }
        free(attribs);

        response_frame->resp_len = static_cast<uint16_t>(attribs_len);

        return std::make_pair(reinterpret_cast<uint8_t *>(response_frame), sizeof(ec_gas_initial_response_frame_t) + attribs_len);
    }

    // DPP_STATUS_OK case.
    // 1905 Config Obj Always required
    ASSERT_NOT_NULL(m_get_1905_info, {}, "%s:%d: Cannot generate 1905 Configuration Object, no callback!\n", __func__, __LINE__);

    cJSON *ieee1905_config_obj = m_get_1905_info();
    if (ieee1905_config_obj == nullptr) {
        em_printfout("Failed to create IEEE1905 Configuration object");
        return {};
    }
    ieee1905_config_obj = finalize_dpp_config_obj(ieee1905_config_obj, dpp_config_obj_ieee1905, &m_sec_ctx, conn_ctx->enrollee_net_access_key);
    if (ieee1905_config_obj == nullptr) {
        em_printfout("Failed to finalize IEEE1905 Configuration object");
        return {};
    }
    std::string ieee1905_config_obj_str = cjson_utils::stringify(ieee1905_config_obj);
    cJSON_Delete(ieee1905_config_obj);
    em_printfout("DPP Config Response JSON (IEEE1905/mapAgent):\n%s", ieee1905_config_obj_str.c_str());

    std::string bsta_config_obj_str, fbss_config_obj_str;
    // If not STA onboarding (i.e. onboarding an AP Enrollee), create backhaul STA configuration object
    if (!is_sta) {
        ASSERT_NOT_NULL(m_get_backhaul_sta_info, {}, "%s:%d: Enrollee '" MACSTRFMT "' requests bSTA config, but bSTA config callback is nullptr!\n", __func__, __LINE__, MAC2STR(dest_mac));
        cJSON *bsta_config_obj = m_get_backhaul_sta_info(conn_ctx->is_eth ? NULL : pa_al_mac);
        if (bsta_config_obj == nullptr) {
            em_printfout("Failed to create bSTA Configuration object");
            return {};
        }
        bsta_config_obj = finalize_dpp_config_obj(bsta_config_obj, dpp_config_obj_bsta, &m_sec_ctx, conn_ctx->enrollee_net_access_key);
        if (bsta_config_obj == nullptr) {
            em_printfout("Failed to finalize bSTA Configuration object");
            return {};
        }
        bsta_config_obj_str = cjson_utils::stringify(bsta_config_obj);
        cJSON_Delete(bsta_config_obj);
        em_printfout("DPP Config Response JSON (bSTA/mapBackhaulSta):\n%s", bsta_config_obj_str.c_str());
    } else {
        // If STA onboarding, send fBSS credentials
        ASSERT_NOT_NULL(m_get_fbss_info, {}, "%s:%d: Enrollee '" MACSTRFMT "' requests STA onboarding (fBSS credentials) but fBSS config callback is nullptr!\n", __func__, __LINE__, MAC2STR(dest_mac));
        cJSON *fbss_config_obj = m_get_fbss_info(conn_ctx->is_eth ? NULL : pa_al_mac);
        if (fbss_config_obj == nullptr) {
            em_printfout("Failed to create fBSS Configuration object");
            return {};
        }
        fbss_config_obj = finalize_dpp_config_obj(fbss_config_obj, dpp_config_obj_fbss_sta, &m_sec_ctx, conn_ctx->enrollee_net_access_key);
        if (fbss_config_obj == nullptr) {
            em_printfout("Failed to finalize fBSS Configuration object");
            return {};
        }
        fbss_config_obj_str = cjson_utils::stringify(fbss_config_obj);
        cJSON_Delete(fbss_config_obj);
        em_printfout("DPP Config Response JSON (fBSS/sta):\n%s", fbss_config_obj_str.c_str());
    }


    // Create DPP Configuration frame.
    auto [frame, frame_len] = ec_util::alloc_gas_frame(dpp_gas_action_type_t::dpp_gas_initial_resp, dialog_token);
    ASSERT_NOT_NULL(frame, {}, "%s:%d: Could not allocate DPP Configuration Response frame!\n", __func__, __LINE__);
    ec_gas_initial_response_frame_t *response_frame = reinterpret_cast<ec_gas_initial_response_frame_t *>(frame);

    uint8_t *attribs = nullptr;
    size_t attribs_len = 0;
    // Configurator → Enrollee: DPP Status, { E-nonce, configurationPayload [, sendConnStatus]}ke
    attribs = ec_util::add_attrib(attribs, &attribs_len, ec_attrib_id_dpp_status, static_cast<uint8_t>(DPP_STATUS_OK));
    attribs = ec_util::add_cfg_wrapped_data_attr(attribs, &attribs_len, true, e_ctx->ke, [&]() {
        size_t wrapped_len = 0;
        uint8_t *wrapped_attribs = ec_util::add_attrib(nullptr, &wrapped_len, ec_attrib_id_enrollee_nonce, conn_ctx->nonce_len, e_ctx->e_nonce);
        wrapped_attribs = ec_util::add_attrib(wrapped_attribs, &wrapped_len, ec_attrib_id_dpp_config_obj, ieee1905_config_obj_str);
        if (!is_sta) {
            wrapped_attribs = ec_util::add_attrib(wrapped_attribs, &wrapped_len, ec_attrib_id_dpp_config_obj, bsta_config_obj_str);
        } else {
            wrapped_attribs = ec_util::add_attrib(wrapped_attribs, &wrapped_len, ec_attrib_id_dpp_config_obj, fbss_config_obj_str);
        }
        if (!conn_ctx->is_eth) {
            // EasyMesh 5.3.5:
            // If the Multi-AP Controller onboards the Enrollee Multi-AP Agent over a Multi-AP
            // Logical Ethernet Interface, the Multi-AP Controller shall not include a ‘sendConnStatus’ attribute in a DPP Configuration
            // Response frame. 
            wrapped_attribs = ec_util::add_attrib(wrapped_attribs, &wrapped_len, ec_attrib_id_send_conn_status, 0, NULL);
        }
        return std::make_pair(wrapped_attribs, wrapped_len);
    });

    response_frame = ec_util::copy_attrs_to_frame(response_frame, attribs, attribs_len);
    free(attribs);
    ASSERT_NOT_NULL(response_frame, {}, "%s:%d: Failed to copy attributes to DPP Configuration frame!\n", __func__, __LINE__);
    response_frame->resp_len = static_cast<uint16_t>(attribs_len);

    return std::make_pair(reinterpret_cast<uint8_t *>(response_frame), sizeof(ec_gas_initial_response_frame_t) + attribs_len);
}

std::optional<std::pair<std::string, ec_connection_context_t *>> ec_ctrl_configurator_t::find_conn_ctx(uint8_t* enrollee_hash, uint8_t hash_len){
    ec_connection_context_t *e_conn_ctx = nullptr;
    std::string enroleee_phy_mac = "";

    for (auto & [mac, conn_ctx] : m_connections) {

        em_printfout("Checking connection context for Enrollee '%s'", mac.c_str());
        // We found the connection context for this Enrollee
        if (conn_ctx.boot_data.responder_boot_key == NULL) {
            em_printfout("No responder bootstrap key found for Enrollee '%s'", mac.c_str());
            continue;
        }

        // Compare hash.
        uint8_t *hash = ec_crypto::compute_key_hash(conn_ctx.boot_data.responder_boot_key, "chirp");
        if (!hash) {
            em_printfout("Failed to compute hash of responder bootstrap public key for Enrollee '%s'", mac.c_str());
            continue;
        }
        em_printfout("Computed hash of responder bootstrap public key for Enrollee '%s': ", mac.c_str());
        util::print_hex_dump(hash_len, hash);
        em_printfout("Received hash from Autoconf Search (extended) chirp: ");
        util::print_hex_dump(hash_len, enrollee_hash);
        if (memcmp(hash, enrollee_hash, hash_len) == 0) {
            // We found the Enrollee
            em_printfout("Found Enrollee '%s' with matching hash", mac.c_str());
            e_conn_ctx  = &conn_ctx;
            enroleee_phy_mac = mac;
            free(hash);
            break;
        }
        free(hash);
    }

    EM_ASSERT_NOT_NULL(e_conn_ctx, {}, "No connection context found for Enrollee with given hash");
    EM_ASSERT_MSG_TRUE(!enroleee_phy_mac.empty(), {}, "No Enrollee MAC found for Enrollee with given hash");

    return {{enroleee_phy_mac, e_conn_ctx}};
}
