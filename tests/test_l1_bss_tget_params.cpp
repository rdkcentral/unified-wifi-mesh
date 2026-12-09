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
#include <sanitizer/lsan_interface.h>
#include <gtest/gtest.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <climits>
#include <vector>
#include "em_ctrl.h"

/*
 * dm_easy_mesh_ctrl_t::bss_tget_params(): the BSS table of a radio is walked up to EM_MAX_BSSS entries, the size of
 * dm_easy_mesh_t::m_bss[], whatever the BSS count in the data model says. The handler uses the controller singleton, so a
 * data model is set up once for the suite with in-memory SQLite (skipped on a machine that has the on-box database setup
 * script, which init() would run for an empty database). The model has one radio; its BSS table is refilled by every test.
 *
 * The array m_bss[] is followed by other members of dm_easy_mesh_t. Reading m_bss[EM_MAX_BSSS] therefore stays inside the
 * object and AddressSanitizer cannot report it, so the over-limit test plants a valid-looking BSS in that position (the
 * bytes are saved first and restored after the call) and checks that it is not returned. The list returned by the
 * handler is freed after every call.
 */

class bss_tget_params_Test : public ::testing::Test {
protected:
    static dm_easy_mesh_t *dm;
    static bool usable_;
    static unsigned char ruid[6];
    static const char *root() { return "Device.WiFi.DataElements.Network.Device.1.Radio.1.BSS."; }

    void SetUp() override {
        if (!usable_) {
            GTEST_SKIP() << "the on-box EasyMesh database setup script is installed";
        }
        for (unsigned int i = 0; i < EM_MAX_BSSS; i++) {
            memset(dm->get_bss(i)->get_bss_info(), 0, sizeof(em_bss_info_t));
        }
        dm->set_num_bss(0);
    }

    static void SetUpTestSuite() {
        __lsan_disable();
        /* init() of an empty local database runs this on-box recovery script when it is installed, and the script
         * seeds the real database: such a machine skips these tests */
        if (access("/usr/ccsp/EasyMesh/setup_sqlite_db_post.sh", X_OK) == 0) {
            usable_ = false;
            return;
        }
        em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
        ASSERT_EQ(ctrl->get_dm_ctrl()->init(":memory:", ctrl, db_client_type_local), 0);
        unsigned char mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0c };
        dm_device_t device;
        memcpy(device.m_device_info.intf.mac, mac, sizeof(mac));
        snprintf(device.m_device_info.id.net_id, sizeof(device.m_device_info.id.net_id), "Network1");
        device.m_device_info.profile = em_profile_type_1;
        /* key: <net_id>@<al mac>@<media> */
        ctrl->get_dm_ctrl()->put_device("Network1@02:00:00:00:00:0c@0", &device);
        dm = ctrl->get_data_model("Network1", mac);
        ASSERT_NE(dm, nullptr);
        dm->set_num_radios(1);
        unsigned char r[6] = { 0x02, 0x00, 0x00, 0x00, 0x0c, 0x01 };
        memcpy(ruid, r, sizeof(ruid));
        memcpy(dm->get_radio_by_ref(0).get_radio_info()->id.ruid, ruid, sizeof(ruid));
    }
    static void TearDownTestSuite() {
        __lsan_enable();
    }

    /* BSS number i (0-based) of radio 1: BSSID 02:00:00:00:30:<i + 1> */
    static void fill_bss(unsigned int i) {
        em_bss_info_t *bi = dm->get_bss(i)->get_bss_info();
        unsigned char bssid[6] = { 0x02, 0x00, 0x00, 0x00, 0x30, static_cast<unsigned char>(i + 1) };
        memcpy(bi->bssid.mac, bssid, sizeof(bssid));
        memcpy(bi->ruid.mac, ruid, sizeof(ruid));
        bi->enabled = true;
    }

    /* releases the list built by bss_tget_params(): every node, and the string value allocated by raw_data_set() */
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

    /* the BSS instance numbers that bss_tget_params() reported (one "<root><n>.BSSID" property each) */
    static std::vector<unsigned int> reported() {
        std::vector<unsigned int> out;
        bus_data_prop_t *prop = NULL;
        em_radio_info_t *ri = dm->get_radio_by_ref(0).get_radio_info();
        EXPECT_EQ(dm_easy_mesh_ctrl_t::bss_tget_params(dm, root(), ri, &prop), bus_error_success);
        const size_t root_len = strlen(root());
        for (bus_data_prop_t *p = prop; p != NULL; p = p->next_data) {
            const char *n = p->name;
            const size_t len = strlen(n);
            if (strncmp(n, root(), root_len) == 0 && len > 6 && strcmp(n + len - 6, ".BSSID") == 0) {
                out.push_back(static_cast<unsigned int>(atoi(n + root_len)));
            }
        }
        free_properties(prop);
        return out;
    }
};

dm_easy_mesh_t *bss_tget_params_Test::dm = nullptr;
bool bss_tget_params_Test::usable_ = true;
unsigned char bss_tget_params_Test::ruid[6];

TEST_F(bss_tget_params_Test, NoBssReportsNothing) {
    dm->set_num_bss(0);
    EXPECT_TRUE(reported().empty());
}

TEST_F(bss_tget_params_Test, FewBssAreReportedInOrder) {
    for (unsigned int i = 0; i < 3; i++) {
        fill_bss(i);
    }
    dm->set_num_bss(3);
    EXPECT_EQ(reported(), (std::vector<unsigned int>{ 1, 2, 3 }));
}

/* the last slot of m_bss[] is a valid entry and is still returned */
TEST_F(bss_tget_params_Test, FullTableIncludingTheLastSlotIsReported) {
    std::vector<unsigned int> expected;
    for (unsigned int i = 0; i < EM_MAX_BSSS; i++) {
        fill_bss(i);
        expected.push_back(i + 1);
    }
    dm->set_num_bss(EM_MAX_BSSS);
    EXPECT_EQ(reported(), expected);
}

TEST_F(bss_tget_params_Test, BssCountAboveTheTableSizeIsClamped) {
    const unsigned int counts[] = { EM_MAX_BSSS + 1, EM_MAX_BSSS + 100, UINT_MAX };
    for (unsigned int count : counts) {
        std::vector<unsigned int> expected;
        for (unsigned int i = 0; i < EM_MAX_BSSS; i++) {
            fill_bss(i);
            expected.push_back(i + 1);
        }

        /* Plant a valid BSS where m_bss[EM_MAX_BSSS] would be, if that position lies inside the object. The bytes of a real
         * temporary BSS are copied there through the character representation of the data model, so no member of a
         * non-existent array element is accessed. */
        dm_bss_t planted;
        em_bss_info_t *pi = planted.get_bss_info();
        memset(pi, 0, sizeof(em_bss_info_t));
        unsigned char bssid[6] = { 0x02, 0x00, 0x00, 0x00, 0x30, 0xff };
        memcpy(pi->bssid.mac, bssid, sizeof(bssid));
        memcpy(pi->ruid.mac, ruid, sizeof(ruid));

        char *object = reinterpret_cast<char *>(dm);
        const size_t beyond_off = static_cast<size_t>(reinterpret_cast<char *>(dm->get_bss(0)) - object) +
                                  EM_MAX_BSSS * sizeof(dm_bss_t);
        std::vector<char> saved;
        if (beyond_off + sizeof(dm_bss_t) <= sizeof(dm_easy_mesh_t)) {
            saved.assign(object + beyond_off, object + beyond_off + sizeof(dm_bss_t));
            memcpy(static_cast<void *>(object + beyond_off), static_cast<const void *>(&planted), sizeof(dm_bss_t));
        }

        dm->set_num_bss(count);
        std::vector<unsigned int> got = reported();
        dm->set_num_bss(0);
        if (!saved.empty()) {
            memcpy(static_cast<void *>(object + beyond_off), saved.data(), saved.size());
        }
        EXPECT_EQ(got, expected) << "BSS count " << count;
    }
}

TEST_F(bss_tget_params_Test, BssOfAnotherRadioIsNotReported) {
    fill_bss(0);
    unsigned char other[6] = { 0x02, 0x00, 0x00, 0x00, 0x0c, 0x02 };
    memcpy(dm->get_bss(0)->get_bss_info()->ruid.mac, other, sizeof(other));
    fill_bss(1);
    dm->set_num_bss(2);
    EXPECT_EQ(reported(), (std::vector<unsigned int>{ 1 }));      /* numbered among the BSSs of this radio only */
}
