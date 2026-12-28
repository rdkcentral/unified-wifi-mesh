#include <gtest/gtest.h>
#include <cstring>
#include <vector>
#include "em_configuration.h"

class TopologyNotificationTest : public ::testing::Test {
protected:
    em_configuration_t config;
};

TEST_F(TopologyNotificationTest, RejectsNullAndUndersizedBuffer) {
    EXPECT_EQ(config.handle_topology_notification(nullptr, 0), -1);
    unsigned char small_buf[4] = {0};
    EXPECT_EQ(config.handle_topology_notification(small_buf, sizeof(small_buf)), -1);
}

TEST_F(TopologyNotificationTest, RejectsTruncatedTlvHeaderAndPayload) {
    const size_t hdr_len = sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t);
    std::vector<unsigned char> buf(hdr_len + 1, 0);
    EXPECT_EQ(config.handle_topology_notification(buf.data(), static_cast<unsigned int>(buf.size())), -1);

    buf.assign(hdr_len + sizeof(em_tlv_t), 0);
    auto *tlv = reinterpret_cast<em_tlv_t *>(buf.data() + hdr_len);
    tlv->type = em_tlv_type_al_mac_address;
    tlv->len = htons(sizeof(mac_address_t));
    EXPECT_EQ(config.handle_topology_notification(buf.data(), static_cast<unsigned int>(buf.size())), -1);
}

TEST_F(TopologyNotificationTest, RejectsUndersizedClientAssocEventPayload) {
    const size_t hdr_len = sizeof(em_raw_hdr_t) + sizeof(em_cmdu_t);
    const size_t al_tlv_len = sizeof(em_tlv_t) + sizeof(mac_address_t);
    const size_t evt_tlv_len = sizeof(em_tlv_t) + 1;
    std::vector<unsigned char> buf(hdr_len + al_tlv_len + evt_tlv_len, 0);

    auto *al_tlv = reinterpret_cast<em_tlv_t *>(buf.data() + hdr_len);
    al_tlv->type = em_tlv_type_al_mac_address;
    al_tlv->len = htons(sizeof(mac_address_t));

    auto *evt_tlv = reinterpret_cast<em_tlv_t *>(buf.data() + hdr_len + al_tlv_len);
    evt_tlv->type = em_tlv_type_client_assoc_event;
    evt_tlv->len = htons(1);
    EXPECT_EQ(config.handle_topology_notification(buf.data(), static_cast<unsigned int>(buf.size())), -1);
}
