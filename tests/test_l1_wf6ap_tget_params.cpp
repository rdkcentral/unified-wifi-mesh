/*
 * If not stated otherwise in this file or this component's LICENSE file the
 * following copyright and licenses apply:
 *
 * Copyright 2026 RDK Management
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
 */
#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>
#include "em_ctrl.h"

/*
 * dm_easy_mesh_ctrl_t::wf6ap_tget_params(): the WiFi6APRole object of one radio reports one block of properties per role
 * in the radio capability, and the role count (a byte received from the agent) is capped at MAP_AP_ROLE_MAX, the size of
 * em_radio_wifi6_cap_data_t::roles[]. Roles 0 and 1 carry different values, so the test also shows that the values of the
 * roles that are reported are the stored ones. The function only needs a data model with one radio and its capability, so
 * it is called directly, without the controller database. The list it returns is freed after every call.
 *
 * roles[] is followed by other members of the capability, so a read past it stays inside the object and AddressSanitizer
 * cannot report it. The tests therefore count the reported role blocks.
 */

class wf6ap_tget_params_Test : public ::testing::Test {
protected:
    static const unsigned int kBlock = 23;           /* properties reported per role */
    static constexpr const char *kRoot = "Device.WiFi.DataElements.Network.Device.1.Radio.1.Capabilities.WiFi6APRole.";

    std::unique_ptr<dm_easy_mesh_t> dm;
    unsigned char ruid[6] = { 0x02, 0x00, 0x00, 0x00, 0x0d, 0x01 };
    em_radio_cap_info_t *rci = nullptr;

    void SetUp() override {
        dm.reset(new dm_easy_mesh_t());
        ASSERT_EQ(dm->init(), 0);
        dm->set_num_radios(1);
        memcpy(dm->get_radio_by_ref(0).get_radio_info()->id.ruid, ruid, sizeof(ruid));
        const unsigned int first = 0;                       /* an int literal 0 would also match the mac_address_t overload */
        rci = dm->get_radio_cap(first)->get_radio_cap_info();
        memset(rci, 0, sizeof(*rci));
        memcpy(rci->ruid.mac, ruid, sizeof(ruid));

        em_wifi6_role_wire_t *r0 = &rci->wifi6_cap.roles[0];
        r0->role_head.he_160 = 1;
        r0->role_head.he_8080 = 0;
        r0->role_head.mcs_nss_num = 0;
        r0->role_tail.dl_ofdma = 1;
        r0->role_tail.ul_ofdma = 0;
        r0->role_tail.max_dl_mumimo_tx = 6;
        r0->role_tail.max_ul_mumimo_rx = 5;
        r0->role_tail.max_dl_ofdma_tx = 10;
        r0->role_tail.max_ul_ofdma_rx = 8;
        em_wifi6_role_wire_t *r1 = &rci->wifi6_cap.roles[1];
        r1->role_head.he_160 = 0;
        r1->role_head.he_8080 = 1;
        r1->role_head.mcs_nss_num = 0;
        r1->role_tail.dl_ofdma = 0;
        r1->role_tail.ul_ofdma = 1;
        r1->role_tail.max_dl_mumimo_tx = 4;
        r1->role_tail.max_ul_mumimo_rx = 3;
        r1->role_tail.max_dl_ofdma_tx = 11;
        r1->role_tail.max_ul_ofdma_rx = 9;
    }

    /* releases the list built by wf6ap_tget_params(): every node, and the string values allocated by raw_data_set() */
    static void free_properties(bus_data_prop_t *prop) {
        while (prop != NULL) {
            bus_data_prop_t *next = prop->next_data;
            if (prop->value.data_type == bus_data_type_string) {
                free(prop->value.raw_data.bytes);
            }
            free(prop);
            prop = next;
        }
    }

    struct prop_t {
        std::string name;
        bool b;
        unsigned int u;
    };

    /* calls the function with the role count in the capability and returns the properties it reported */
    std::vector<prop_t> report(unsigned char num_role, bus_error_t *rc_out = nullptr) {
        rci->wifi6_cap.num_role = num_role;
        bus_data_prop_t *prop = NULL;
        bus_error_t rc = dm_easy_mesh_ctrl_t::wf6ap_tget_params(dm.get(), kRoot, dm->get_radio_by_ref(0).get_radio_info(), &prop, 1);
        if (rc_out != nullptr) {
            *rc_out = rc;
        }
        std::vector<prop_t> out;
        for (bus_data_prop_t *p = prop; p != NULL; p = p->next_data) {
            prop_t v = { p->name, false, 0 };
            if (p->value.data_type == bus_data_type_boolean) {
                v.b = p->value.raw_data.b;
            } else if (p->value.data_type == bus_data_type_uint32) {
                v.u = p->value.raw_data.u32;
            }
            out.push_back(v);
        }
        free_properties(prop);
        return out;
    }

    static const prop_t *find(const std::vector<prop_t> &props, unsigned int role, const char *param) {
        const std::string name = std::string(kRoot) + param;
        for (unsigned int i = role * kBlock; i < (role + 1) * kBlock && i < props.size(); i++) {
            if (props[i].name == name) {
                return &props[i];
            }
        }
        return nullptr;
    }
};

TEST_F(wf6ap_tget_params_Test, NoRolesReportNothing) {
    bus_error_t rc = bus_error_invalid_input;
    EXPECT_TRUE(report(0, &rc).empty());
    EXPECT_EQ(rc, bus_error_success);
}

TEST_F(wf6ap_tget_params_Test, OneRoleIsReportedWithItsValues) {
    std::vector<prop_t> props = report(1);
    ASSERT_EQ(props.size(), static_cast<unsigned int>(kBlock));
    ASSERT_NE(find(props, 0, "HE160"), nullptr);
    EXPECT_TRUE(find(props, 0, "HE160")->b);
    EXPECT_FALSE(find(props, 0, "HE8080")->b);
    EXPECT_TRUE(find(props, 0, "DLOFDMA")->b);
    EXPECT_EQ(find(props, 0, "MaxDLMUMIMO")->u, 6u);
    EXPECT_EQ(find(props, 0, "MaxULMUMIMO")->u, 5u);
    EXPECT_EQ(find(props, 0, "MaxDLOFDMA")->u, 10u);
    EXPECT_EQ(find(props, 0, "MaxULOFDMA")->u, 8u);
}

TEST_F(wf6ap_tget_params_Test, AllStoredRolesAreReportedInOrder) {
    std::vector<prop_t> props = report(MAP_AP_ROLE_MAX);
    ASSERT_EQ(props.size(), MAP_AP_ROLE_MAX * kBlock);
    EXPECT_TRUE(find(props, 0, "HE160")->b);
    EXPECT_FALSE(find(props, 0, "HE8080")->b);
    EXPECT_EQ(find(props, 0, "MaxDLOFDMA")->u, 10u);
    EXPECT_FALSE(find(props, 1, "HE160")->b);
    EXPECT_TRUE(find(props, 1, "HE8080")->b);
    EXPECT_TRUE(find(props, 1, "ULOFDMA")->b);
    EXPECT_EQ(find(props, 1, "MaxDLMUMIMO")->u, 4u);
    EXPECT_EQ(find(props, 1, "MaxDLOFDMA")->u, 11u);
    EXPECT_EQ(find(props, 1, "MaxULOFDMA")->u, 9u);
}

TEST_F(wf6ap_tget_params_Test, RoleCountAboveTheStoredRolesIsCapped) {
    const unsigned char counts[] = { MAP_AP_ROLE_MAX + 1, MAP_AP_ROLE_MAX + 2, 100, 255 };
    for (unsigned char count : counts) {
        SCOPED_TRACE(static_cast<unsigned int>(count));
        bus_error_t rc = bus_error_invalid_input;
        std::vector<prop_t> props = report(count, &rc);
        EXPECT_EQ(rc, bus_error_success);
        ASSERT_EQ(props.size(), MAP_AP_ROLE_MAX * kBlock);                  /* no block for a role that is not stored */
        EXPECT_EQ(find(props, MAP_AP_ROLE_MAX - 1, "MaxDLOFDMA")->u, 11u);  /* the last stored role is the last block */
    }
}

TEST_F(wf6ap_tget_params_Test, UnknownRadioReportsNothing) {
    unsigned char other[6] = { 0x02, 0x00, 0x00, 0x00, 0x0d, 0x7f };
    em_radio_info_t ri;
    memset(&ri, 0, sizeof(ri));
    memcpy(ri.id.ruid, other, sizeof(other));
    rci->wifi6_cap.num_role = 2;
    bus_data_prop_t *prop = NULL;
    EXPECT_EQ(dm_easy_mesh_ctrl_t::wf6ap_tget_params(dm.get(), kRoot, &ri, &prop, 1), bus_error_success);
    EXPECT_EQ(prop, nullptr);
}
