// SPDX-License-Identifier: Apache-2.0

#include <sanitizer/lsan_interface.h>
#include <gtest/gtest.h>
#include <atomic>
#include <cstring>
#include <memory>
#include <vector>
#include <thread>
#include "dm_easy_mesh.h"
#include "em.h"
#include "em_mgr.h"
#include "em_msg.h"

class CapabilityReportTest : public em_capability_t {
public:
    dm_easy_mesh_t *dm = nullptr;
    em_state_t state = em_state_agent_configured;
    std::vector<unsigned char> report;

    void query(mac_address_t sta, bssid_t bssid)
    {
        em_msg_builder_t msg;
        mac_address_t source = {};
        msg.add_1905_header(source, source, em_msg_type_client_cap_query, 0x1234);
        unsigned char *tlv = msg.tlv_value();
        memcpy(tlv, bssid, sizeof(bssid_t));
        memcpy(tlv + sizeof(bssid_t), sta, sizeof(mac_address_t));
        msg.commit_tlv(em_tlv_type_client_info, 2 * sizeof(mac_address_t));
        if (!msg.add_eom()) {
            ADD_FAILURE() << "Failed to build capability query";
            return;
        }
        process_msg(msg.get_buff(), msg.get_len());
    }

    int send_frame(unsigned char *buff, unsigned int len, bool) override
    {
        report.assign(buff, buff + len);
        return static_cast<int>(len);
    }

    em_mgr_t *mgr = nullptr;
    em_service_type_t service = em_service_type_agent;

    em_mgr_t *get_mgr() override { return mgr; }
    dm_easy_mesh_t *get_data_model() override { return dm; }
    em_state_t get_state() override { return state; }
    void set_state(em_state_t value) override { state = value; }
    em_service_type_t get_service_type() override { return service; }
    em_profile_type_t get_profile_type() override { return em_profile_type_3; }
    void set_profile_type(em_profile_type_t) override {}
    unsigned char *get_radio_interface_mac() override { return nullptr; }
    em_interface_t *get_radio_interface() override { return nullptr; }
    unsigned char *get_al_interface_mac() override { return nullptr; }
    rdk_wifi_radio_t *get_radio_data(em_interface_t *) override { return nullptr; }
    em_ieee_1905_security_cap_t *get_ieee_1905_security_cap() override { return nullptr; }
    em_device_info_t *get_device_info() override { return nullptr; }
    unsigned char *get_peer_mac() override { return nullptr; }
    em_crypto_info_t *get_crypto_info() override { return nullptr; }
    em_crypto_t *get_crypto() override { return nullptr; }
    em_cmd_t *get_current_cmd() override { return nullptr; }
    short create_ap_radio_basic_cap(unsigned char *) override { return 0; }
    short create_ap_cap_tlv(unsigned char *) override { return 0; }
    int create_akm_suite_cap_tlv(uint8_t *) override { return 0; }
    short create_ht_tlv(unsigned char *) override { return 0; }
    short create_vht_tlv(unsigned char *) override { return 0; }
    short create_he_tlv(unsigned char *) override { return 0; }
    short create_wifi6_tlv(unsigned char *) override { return 0; }
    short create_airties_radio_capability_tlv(unsigned char *) override { return 0; }
    int handle_wifi6_cap_tlv(unsigned char *) override { return 0; }
    int handle_wifi7_agent_cap_tlv(unsigned char *, unsigned int) override { return 0; }
    short create_wifi7_tlv(unsigned char *) override { return 0; }
    unsigned short create_eht_operations_tlv(unsigned char *) override { return 0; }
    short create_channelscan_tlv(unsigned char *) override { return 0; }
    short create_prof_2_tlv(unsigned char *) override { return 0; }
    short create_device_inventory_tlv(unsigned char *) override { return 0; }
    short create_ap_radio_advanced_cap_tlv(unsigned char *) override { return 0; }
    short create_metric_col_int_tlv(unsigned char *) override { return 0; }
    short create_cac_cap_tlv(unsigned char *) override { return 0; }
    int handle_eht_operations_tlv(unsigned char *, unsigned short) override { return 0; }
};

TEST(AgentCapabilityReport, UsesCurrentStationAfterReplacement)
{
    std::unique_ptr<dm_easy_mesh_t> dm(new dm_easy_mesh_t());
    ASSERT_EQ(dm->init(), 0);
    em_sta_info_t info = {};
    info.id[5] = 2;
    info.bssid[5] = 3;
    info.radiomac[5] = 1;
    std::vector<unsigned char> old_body(1500, 0x7f);
    info.frame_body = old_body.data();
    info.frame_body_len = static_cast<unsigned int>(old_body.size());
    dm_easy_mesh_t src;
    ASSERT_EQ(src.init(), 0);
    auto stage = [&src](em_sta_info_t &station, hash_map_t *map) {
        const char *src_key = "update";
        delete static_cast<dm_sta_t *>(hash_map_remove(map, src_key));
        hash_map_put(map, strdup(src_key), new dm_sta_t(&station));
    };
    stage(info, src.m_sta_assoc_map);
    dm->merge_assoc_sta_updates(src);

    CapabilityReportTest capability;
    capability.dm = dm.get();
    constexpr unsigned int report_overhead = sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t) +
        4 * sizeof(em_tlv_t) + 3 * sizeof(mac_address_t) + 2;
    constexpr unsigned int report_body_limit = EM_MAX_MSG_SZ - report_overhead;
    constexpr unsigned int body_limit = report_body_limit < EM_MAX_FRAME_BODY_LEN ?
        report_body_limit : EM_MAX_FRAME_BODY_LEN;
    const unsigned int lengths[] = {body_limit, EM_MAX_FRAME_BODY_LEN, 4, 1400};
    for (unsigned int length : lengths) {
        SCOPED_TRACE(length);
        std::vector<unsigned char> body(length, 0x5a);
        info.frame_body = body.data();
        info.frame_body_len = length;
        stage(info, src.m_sta_assoc_map);
        dm->merge_assoc_sta_updates(src);
        capability.report.clear();
        capability.query(info.id, info.bssid);

        const unsigned int retained = length > body_limit ? body_limit : length;
        ASSERT_EQ(capability.report.size(), report_overhead + retained);
        EXPECT_LE(capability.report.size(), static_cast<size_t>(EM_MAX_MSG_SZ));
        const unsigned char *frame = capability.report.data();
        const em_cmdu_t *cmdu = reinterpret_cast<const em_cmdu_t *>(frame + sizeof(em_raw_hdr_t));
        EXPECT_EQ(ntohs(cmdu->id), 0x1234);
        const em_tlv_t *client_info = reinterpret_cast<const em_tlv_t *>(
            frame + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
        ASSERT_EQ(client_info->type, em_tlv_type_client_info);
        ASSERT_EQ(ntohs(client_info->len), 2 * sizeof(mac_address_t));
        const em_tlv_t *cap = reinterpret_cast<const em_tlv_t *>(
            client_info->value + ntohs(client_info->len));
        ASSERT_EQ(cap->type, em_tlv_type_client_cap_report);
        ASSERT_EQ(ntohs(cap->len), retained + 1);
        EXPECT_EQ(cap->value[0], 0);
        EXPECT_EQ(memcmp(cap->value + 1, body.data(), retained), 0);
        const em_tlv_t *error = reinterpret_cast<const em_tlv_t *>(cap->value + ntohs(cap->len));
        ASSERT_EQ(error->type, em_tlv_type_error_code);
        ASSERT_EQ(ntohs(error->len), 1 + sizeof(mac_address_t));
        EXPECT_EQ(error->value[0], 0);
        EXPECT_EQ(memcmp(error->value + 1, info.id, sizeof(mac_address_t)), 0);
        const em_tlv_t *eom = reinterpret_cast<const em_tlv_t *>(error->value + ntohs(error->len));
        EXPECT_EQ(eom->type, em_tlv_type_eom);
        EXPECT_EQ(ntohs(eom->len), 0);
        EXPECT_EQ(reinterpret_cast<const unsigned char *>(eom) + sizeof(em_tlv_t),
            frame + capability.report.size());
        EXPECT_EQ(capability.state, em_state_agent_configured);
    }

    constexpr unsigned int update_count = 5000;
    constexpr unsigned int updates_per_checkpoint = 99;
    constexpr unsigned int checkpoint_count =
        (update_count + updates_per_checkpoint - 1) / updates_per_checkpoint;
    std::atomic<bool> start(false);
    std::atomic<bool> writer_done(false);
    std::atomic<unsigned int> completed_updates(0);
    std::atomic<unsigned int> completed_queries(0);
    std::thread writer([&]() {
        while (!start.load()) {
            std::this_thread::yield();
        }
        em_sta_info_t replacement = info;
        dm_easy_mesh_t updates;
        if (updates.init() != 0) {
            writer_done.store(true);
            return;
        }
        for (unsigned int i = 0; i < update_count; i++) {
            std::vector<unsigned char> body(i % 2 == 0 ? 4 : 1400, 0x5a);
            replacement.frame_body = body.data();
            replacement.frame_body_len = static_cast<unsigned int>(body.size());
            if (i % 7 == 0) {
                auto *removed = new dm_sta_t(&replacement);
                hash_map_put(updates.m_sta_dassoc_map, strdup("removed"), removed);
                dm->merge_assoc_sta_updates(updates);
                delete static_cast<dm_sta_t *>(hash_map_remove(updates.m_sta_dassoc_map, "removed"));
            }
            delete static_cast<dm_sta_t *>(hash_map_remove(updates.m_sta_assoc_map, "update"));
            hash_map_put(updates.m_sta_assoc_map, strdup("update"), new dm_sta_t(&replacement));
            dm->merge_assoc_sta_updates(updates);
            unsigned int updates_finished = i + 1;
            completed_updates.store(updates_finished);
            if (updates_finished % updates_per_checkpoint == 0 ||
                    updates_finished == update_count) {
                unsigned int checkpoint =
                    (updates_finished + updates_per_checkpoint - 1) / updates_per_checkpoint;
                while (completed_queries.load() < checkpoint) {
                    std::this_thread::yield();
                }
            }
        }
        delete static_cast<dm_sta_t *>(hash_map_remove(updates.m_sta_assoc_map, "update"));
        writer_done.store(true);
    });
    start.store(true);
    for (unsigned int checkpoint = 1; checkpoint <= checkpoint_count; checkpoint++) {
        const unsigned int target_updates = checkpoint * updates_per_checkpoint < update_count ?
            checkpoint * updates_per_checkpoint : update_count;
        while (completed_updates.load() < target_updates && !writer_done.load()) {
            std::this_thread::yield();
        }
        if (completed_updates.load() < target_updates) {
            ADD_FAILURE() << "Writer stopped after " << completed_updates.load()
                << " updates";
            break;
        }
        capability.report.clear();
        capability.query(info.id, info.bssid);
        completed_queries.store(checkpoint);
        if (capability.report.empty()) {
            ADD_FAILURE() << "Capability report is empty after " << target_updates
                << " writer updates";
            continue;
        }
        const size_t cap_offset = sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t) +
            sizeof(em_tlv_t) + 2 * sizeof(mac_address_t);
        if (capability.report.size() <= cap_offset + sizeof(em_tlv_t)) {
            ADD_FAILURE() << "Capability report is truncated";
            continue;
        }
        const em_tlv_t *cap = reinterpret_cast<const em_tlv_t *>(
            capability.report.data() + cap_offset);
        unsigned int cap_len = ntohs(cap->len);
        const unsigned int update_index = target_updates - 1;
        const unsigned int expected_body_len = update_index % 2 == 0 ? 4 : 1400;
        if (cap_len != expected_body_len + 1 ||
                cap_offset + sizeof(em_tlv_t) + cap_len > capability.report.size()) {
            ADD_FAILURE() << "Inconsistent frame snapshot length: " << cap_len;
            continue;
        }
        EXPECT_EQ(cap->value[0], 0);
        for (unsigned int j = 1; j < cap_len; j++) {
            EXPECT_EQ(cap->value[j], 0x5a);
        }
    }
    writer.join();
    EXPECT_EQ(completed_updates.load(), update_count);
    EXPECT_EQ(completed_queries.load(), checkpoint_count);

    delete static_cast<dm_sta_t *>(hash_map_remove(src.m_sta_assoc_map, "update"));
    info.frame_body = nullptr;
    info.frame_body_len = 0;
    hash_map_put(src.m_sta_dassoc_map, strdup("removed"), new dm_sta_t(&info));
    dm->merge_assoc_sta_updates(src);
    capability.report.clear();
    capability.query(info.id, info.bssid);
    EXPECT_TRUE(capability.report.empty());
    delete static_cast<dm_sta_t *>(hash_map_remove(src.m_sta_dassoc_map, "removed"));
}

/*
 * Controller side: em_capability_t::handle_client_cap_report() reached through the public process_msg(). A real
 * (controller) radio em_t is registered in a manager that owns a real event queue, so an accepted report can be
 * seen as exactly one queued station capability update and a rejected one as none, with the radio's state
 * left untouched. Every frame is built in an exactly sized heap vector, so AddressSanitizer reports any read
 * past the end of the frame.
 */
class CapReportMgr : public em_mgr_t {
public:
    CapReportMgr() {
        /* init() creates the event queue and its lock/condition. em_mgr_t has no teardown for them (its
         * destructor is empty and m_queue is private), so that one-time allocation is ignored by the leak
         * check; everything the tests themselves queue is popped and freed in TearDown(). */
        __lsan_disable();
        init("");
        __lsan_enable();
    }
    ~CapReportMgr() override {
        if (m_em_map != nullptr) {
            hash_map_remove(m_em_map, "radio");
            hash_map_destroy(m_em_map);
        }
    }

    int add_em(const char *key, em_t *em) { return hash_map_put(m_em_map, strdup(key), em); }

    unsigned short get_next_msg_id() { return 0; }
    void publish_network_topology() override {}
    bool is_data_model_initialized() override { return true; }
    em_t *find_em_for_msg_type(unsigned char *, unsigned int, em_t *) override { return nullptr; }
    int data_model_init(const char *) override { return 0; }
    int orch_init() override { return 0; }
    void input_listener() override {}
    void start_complete() override {}
    void handle_event(em_event_t *) override {}
    void handle_5s_tick() override {}
    void handle_2s_tick() override {}
    void handle_1s_tick() override {}
    void handle_250ms_tick() override {}
    void update_network_topology() override {}
    dm_easy_mesh_t *get_first_dm() override { return nullptr; }
    dm_easy_mesh_t *get_next_dm(dm_easy_mesh_t *) override { return nullptr; }
    dm_easy_mesh_t *get_data_model(const char *, const unsigned char *) override { return nullptr; }
    dm_easy_mesh_t *create_data_model(const char *, const em_interface_t *, em_profile_type_t) override { return nullptr; }
    void delete_data_model(const char *, const unsigned char *) override {}
    void delete_all_data_models() override {}
    int update_tables(dm_easy_mesh_t *) override { return 0; }
    int load_net_ssid_table() override { return 0; }
    void debug_probe() override {}
    void io(void *, bool) override {}
    em_service_type_t get_service_type() override { return em_service_type_ctrl; }
};

class ClientCapReportTest : public ::testing::Test {
protected:
    CapReportMgr mgr;
    dm_easy_mesh_t dm;
    em_interface_t ruid {};
    std::unique_ptr<em_t> radio;
    CapabilityReportTest dispatcher;
    mac_address_t al_mac = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    mac_address_t sta = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x21 };
    mac_address_t bssid = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x11 };

    void SetUp() override {
        dm.get_device()->set_dev_interface_mac(al_mac);
        ruid.mac[5] = 1;
        radio.reset(new em_t(&ruid, em_freq_band_5, &dm, &mgr, em_profile_type_3, em_service_type_ctrl));
        ASSERT_EQ(0, mgr.add_em("radio", radio.get()));
        radio->set_state(em_state_ctrl_sta_cap_pending);
        dispatcher.mgr = &mgr;
        dispatcher.service = em_service_type_ctrl;
        dispatcher.dm = &dm;
    }

    void TearDown() override {
        while (em_event_t *evt = mgr.pop_from_queue()) {
            free(evt);
        }
    }

    /* Client Info TLV, then Client Capability Report TLV (result code + frame body), then EOM.
     * declared_len is written to the report TLV's length field; present_body is how many body bytes are really there. */
    std::vector<unsigned char> frame(unsigned int present_body, unsigned int declared_len, unsigned char result = 0,
                                     bool with_eom = true)
    {
        const size_t total = sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t) + sizeof(em_tlv_t) + 2 * sizeof(mac_address_t) +
            sizeof(em_tlv_t) + 1 + present_body + (with_eom ? sizeof(em_tlv_t) : 0);
        std::vector<unsigned char> f(total, 0);
        auto *hdr = reinterpret_cast<em_raw_hdr_t *>(f.data());
        memcpy(hdr->src, al_mac, sizeof(mac_address_t));
        auto *cmdu = reinterpret_cast<em_cmdu_t *>(f.data() + sizeof(em_raw_hdr_t));
        cmdu->type = htons(static_cast<unsigned short>(em_msg_type_client_cap_rprt));
        auto *info = reinterpret_cast<em_tlv_t *>(f.data() + sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));
        info->type = em_tlv_type_client_info;
        info->len = htons(2 * sizeof(mac_address_t));
        memcpy(info->value, bssid, sizeof(mac_address_t));
        memcpy(info->value + sizeof(mac_address_t), sta, sizeof(mac_address_t));
        auto *cap = reinterpret_cast<em_tlv_t *>(info->value + 2 * sizeof(mac_address_t));
        cap->type = em_tlv_type_client_cap_report;
        cap->len = htons(static_cast<unsigned short>(declared_len));
        cap->value[0] = result;
        memset(cap->value + 1, 0xa5, present_body);
        if (with_eom) {
            auto *eom = reinterpret_cast<em_tlv_t *>(cap->value + 1 + present_body);
            eom->type = em_tlv_type_eom;
        }
        return f;
    }

    void deliver(std::vector<unsigned char> &f) {
        dispatcher.process_msg(f.data(), static_cast<unsigned int>(f.size()));
    }
    void deliver(const std::vector<unsigned char> &f, size_t cut) {
        std::vector<unsigned char> part(f.begin(), f.begin() + cut);       /* exactly sized copy */
        dispatcher.process_msg(part.data(), static_cast<unsigned int>(part.size()));
    }

    void expect_rejected() {
        EXPECT_EQ(radio->get_state(), em_state_ctrl_sta_cap_pending);
        em_event_t *evt = mgr.pop_from_queue();
        EXPECT_EQ(evt, nullptr);
        free(evt);
    }

    void expect_accepted(unsigned int body_len) {
        EXPECT_EQ(radio->get_state(), em_state_ctrl_sta_cap_confirmed);
        em_event_t *evt = mgr.pop_from_queue();
        ASSERT_NE(evt, nullptr);
        EXPECT_EQ(evt->type, em_event_type_bus);
        EXPECT_EQ(evt->u.bevt.type, em_bus_event_type_sta_cap_update);
        ASSERT_EQ(evt->u.bevt.data_len, sizeof(em_bus_event_type_sta_cap_update_params_t) + body_len);
        const auto *update = reinterpret_cast<const em_bus_event_type_sta_cap_update_params_t *>(evt->u.bevt.u.raw_buff);
        EXPECT_EQ(update->frame_body_len, body_len);
        EXPECT_EQ(memcmp(update->sta, sta, sizeof(mac_address_t)), 0);
        EXPECT_EQ(memcmp(update->bssid, bssid, sizeof(mac_address_t)), 0);
        EXPECT_EQ(memcmp(update->dev, al_mac, sizeof(mac_address_t)), 0);
        const unsigned char *body = evt->u.bevt.u.raw_buff + sizeof(em_bus_event_type_sta_cap_update_params_t);
        for (unsigned int i = 0; i < body_len; i++) {
            ASSERT_EQ(body[i], 0xa5) << i;
        }
        free(evt);
        EXPECT_EQ(mgr.pop_from_queue(), nullptr);                           /* exactly one update */
    }
};

TEST_F(ClientCapReportTest, BodyAtTheMaximumIsAccepted) {
    auto f = frame(EM_MAX_FRAME_BODY_LEN, EM_MAX_FRAME_BODY_LEN + 1);
    deliver(f);
    expect_accepted(EM_MAX_FRAME_BODY_LEN);
}

TEST_F(ClientCapReportTest, BodyOneByteAboveTheMaximumIsRejected) {
    auto f = frame(EM_MAX_FRAME_BODY_LEN + 1, EM_MAX_FRAME_BODY_LEN + 2);
    deliver(f);
    expect_rejected();
}

TEST_F(ClientCapReportTest, BodyFarAboveTheMaximumIsRejected) {
    auto f = frame(EM_MAX_FRAME_BODY_LEN + 500, EM_MAX_FRAME_BODY_LEN + 501);
    deliver(f);
    expect_rejected();
}

TEST_F(ClientCapReportTest, ResultCodeOnlyReportHasAnEmptyBody) {
    auto f = frame(0, 1);
    deliver(f);
    expect_accepted(0);
}

TEST_F(ClientCapReportTest, TypicalBodyIsAccepted) {
    auto f = frame(120, 121);
    deliver(f);
    expect_accepted(120);
}

TEST_F(ClientCapReportTest, ZeroLengthReportTlvIsRejected) {
    auto f = frame(0, 0);
    deliver(f);
    expect_rejected();
}

TEST_F(ClientCapReportTest, FailureResultCodeIsRejected) {
    auto f = frame(20, 21, 1);
    deliver(f);
    expect_rejected();
}

TEST_F(ClientCapReportTest, LengthBeyondTheReceivedPayloadIsRejected) {
    auto f = frame(10, 11 + 100);                                           /* claims 100 bytes that are not there */
    deliver(f);
    expect_rejected();
    f = frame(10, 0xffff);
    deliver(f);
    expect_rejected();
}

TEST_F(ClientCapReportTest, FrameCutInsideTheBodyIsRejected) {
    auto f = frame(200, 201);
    const size_t body_start = sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t) + sizeof(em_tlv_t) + 2 * sizeof(mac_address_t) +
        sizeof(em_tlv_t) + 1;
    deliver(f, body_start + 50);
    expect_rejected();
}

TEST_F(ClientCapReportTest, FrameCutInsideTheTlvHeaderIsRejected) {
    auto f = frame(20, 21);
    const size_t cap_header = sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t) + sizeof(em_tlv_t) + 2 * sizeof(mac_address_t);
    deliver(f, cap_header + 2);                                            /* type and one length byte only */
    expect_rejected();
    deliver(f, cap_header + sizeof(em_tlv_t));                             /* header, no result code */
    expect_rejected();
}

TEST_F(ClientCapReportTest, FrameWithoutEomIsRejected) {
    auto f = frame(20, 21, 0, false);
    deliver(f);
    expect_rejected();
}

TEST_F(ClientCapReportTest, FrameCutInsideTheClientInfoIsRejected) {
    auto f = frame(20, 21);
    deliver(f, sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t) + sizeof(em_tlv_t) + 5);
    expect_rejected();
    deliver(f, sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t));                  /* header only */
    expect_rejected();
}
