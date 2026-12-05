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
#include "em_ctrl.h"

/*
 * dm_easy_mesh_ctrl_t::bstamld_get_inner() path validation. The handler uses the controller singleton
 * (em_ctrl_t::get_em_ctrl_instance()), so its data model is initialised once for the suite with
 * in-memory SQLite (no certificate-backed command listener; skipped on a machine that has the on-box database setup script, which
 * init() would run for an empty database). The device is added as an agent model
 * with put_device() (em_ctrl_t::create_data_model() creates a controller model, which writes
 * /nvram/EasymeshCfg.json and never assigns an instance id). The device starts without a bSTA MLD;
 * the tests that read parameters switch it on and fill it.
 *
 * Every path is placed in an exact-size heap buffer so AddressSanitizer reports any read past its
 * terminating NUL.
 */

class bstamld_get_inner_Test : public ::testing::Test {
protected:
    static dm_easy_mesh_t *dm;
    static bool usable_;
    static std::string dev;                       /* device instance (the data model id) */

    void SetUp() override {
        if (!usable_) {
            GTEST_SKIP() << "the on-box EasyMesh database setup script is installed";
        }
        dm->m_bsta_mld_present = false;
        memset(&dm->get_bsta_mld_info(), 0, sizeof(em_bsta_mld_info_t));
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
        unsigned char mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x0d };
        dm_device_t device;
        memcpy(device.m_device_info.intf.mac, mac, sizeof(mac));
        snprintf(device.m_device_info.id.net_id, sizeof(device.m_device_info.id.net_id), "Network1");
        device.m_device_info.profile = em_profile_type_1;
        /* key: <net_id>@<al mac>@<media> */
        ctrl->get_dm_ctrl()->put_device("Network1@02:00:00:00:00:0d@0", &device);
        dm = ctrl->get_data_model("Network1", mac);
        ASSERT_NE(dm, nullptr);
        ASSERT_GT(dm->get_id(), 0);               /* agent models get an instance id from set_id() */
        dev = std::to_string(dm->get_id());
    }
    static void TearDownTestSuite() {
        __lsan_enable();
    }

    static std::string path(const char *param = "MLDMACAddress") {
        return "Device.WiFi.DataElements.Network.Device." + dev + ".bSTAMLD." + param;
    }

    /* exact-size heap copy of the event name */
    static bus_error_t call(const std::string &ev) {
        char *name = static_cast<char *>(malloc(ev.size() + 1));
        memcpy(name, ev.c_str(), ev.size() + 1);
        raw_data_t raw;
        memset(&raw, 0, sizeof(raw));
        bus_error_t rc = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl()->bstamld_get_inner(name, &raw, NULL);
        free(name);
        if (raw.data_type == bus_data_type_string) {
            free(raw.raw_data.bytes);          /* the MAC address / list value is allocated by raw_data_set() */
        }
        return rc;
    }

    /* switch the bSTA MLD on and give it n affiliated bSTAs */
    static void present(unsigned char n) {
        dm->m_bsta_mld_present = true;
        em_bsta_mld_info_t &bsmi = dm->get_bsta_mld_info();
        const unsigned char mld[6] = { 0x02, 0x00, 0x00, 0x00, 0x0d, 0x10 };
        const unsigned char apmld[6] = { 0x02, 0x00, 0x00, 0x00, 0x0d, 0x20 };
        memcpy(bsmi.mac_addr, mld, sizeof(mld));
        memcpy(bsmi.ap_mld_mac_addr, apmld, sizeof(apmld));
        bsmi.mac_addr_valid = true;
        bsmi.ap_mld_mac_addr_valid = true;
        bsmi.num_affiliated_bsta = n;
        for (unsigned int i = 0; i < EM_MAX_AP_MLD && i < n; i++) {
            bsmi.affiliated_bsta[i].mac_addr_valid = true;
            unsigned char m[6] = { 0x02, 0x00, 0x00, 0x00, 0x0e, static_cast<unsigned char>(i + 1) };
            memcpy(bsmi.affiliated_bsta[i].mac_addr, m, sizeof(m));
        }
    }
};

dm_easy_mesh_t *bstamld_get_inner_Test::dm = nullptr;
bool bstamld_get_inner_Test::usable_ = true;
std::string bstamld_get_inner_Test::dev;

TEST_F(bstamld_get_inner_Test, NullArgumentsAreRejected) {
    raw_data_t raw;
    memset(&raw, 0, sizeof(raw));
    char name[] = "Device.WiFi.DataElements.Network.Device.1.bSTAMLD.MLDMACAddress";
    dm_easy_mesh_ctrl_t *c = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    EXPECT_EQ(c->bstamld_get_inner(NULL, &raw, NULL), bus_error_invalid_input);
    EXPECT_EQ(c->bstamld_get_inner(name, NULL, NULL), bus_error_invalid_input);
}

TEST_F(bstamld_get_inner_Test, ShortOrDotlessNamesAreRejected) {
    EXPECT_EQ(call("MLDMACAddress"), bus_error_invalid_input);
    EXPECT_EQ(call("X.MLDMACAddress"), bus_error_invalid_input);
    EXPECT_EQ(call("Device.WiFi.MLDMACAddress"), bus_error_invalid_input);
}

TEST_F(bstamld_get_inner_Test, PrefixFollowedByDotlessTextIsRejected) {
    /* the text after the prefix has no '.', so the helper has nothing to split */
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.MLDMACAddress"), bus_error_invalid_input);
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.x"), bus_error_invalid_input);
}

TEST_F(bstamld_get_inner_Test, MalformedDeviceAliasIsRejected) {
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.Device.[broken.bSTAMLD.MLDMACAddress"),
              bus_error_invalid_input);
}

TEST_F(bstamld_get_inner_Test, UnknownDeviceIsRejected) {
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.Device.9999.bSTAMLD.MLDMACAddress"), bus_error_invalid_namespace);
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.Device.MLDMACAddress"), bus_error_invalid_namespace);   /* parameter read as the device instance */
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.Device.[aa:bb:cc:dd:ee:ff].bSTAMLD.MLDMACAddress"), bus_error_invalid_namespace);
}

TEST_F(bstamld_get_inner_Test, DeviceWithoutBstaMldIsReportedAsNotFound) {
    EXPECT_EQ(call(path("MLDMACAddress")), bus_error_destination_not_found);
    EXPECT_EQ(call(path("BSSID")), bus_error_destination_not_found);
    EXPECT_EQ(call(path("AffiliatedbSTAList")), bus_error_destination_not_found);
}

TEST_F(bstamld_get_inner_Test, KnownParametersSucceedWhenBstaMldIsPresent) {
    present(2);
    EXPECT_EQ(call(path("MLDMACAddress")), bus_error_success);
    EXPECT_EQ(call(path("BSSID")), bus_error_success);
    EXPECT_EQ(call(path("AffiliatedbSTAList")), bus_error_success);
}

TEST_F(bstamld_get_inner_Test, InvalidMacFlagsReadAsZeroMac) {
    present(0);
    dm->get_bsta_mld_info().mac_addr_valid = false;
    dm->get_bsta_mld_info().ap_mld_mac_addr_valid = false;
    EXPECT_EQ(call(path("MLDMACAddress")), bus_error_success);
    EXPECT_EQ(call(path("BSSID")), bus_error_success);
    EXPECT_EQ(call(path("AffiliatedbSTAList")), bus_error_success);   /* no affiliated bSTAs: empty list */
}

TEST_F(bstamld_get_inner_Test, AffiliatedListIsBoundedForLargeCounts) {
    /* MAX_MACLIST_ITEMS entries fit the local list; larger counts must not read past it */
    const unsigned char counts[] = { 1, MAX_MACLIST_ITEMS - 1, MAX_MACLIST_ITEMS, MAX_MACLIST_ITEMS + 1,
                                     EM_MAX_AP_MLD, 255 };
    for (unsigned char n : counts) {
        present(n);
        EXPECT_EQ(call(path("AffiliatedbSTAList")), bus_error_success) << static_cast<unsigned int>(n);
    }
}

TEST_F(bstamld_get_inner_Test, UnknownParameterIsRejected) {
    present(1);
    EXPECT_EQ(call(path("NoSuchParam")), bus_error_destination_not_found);
    EXPECT_EQ(call(path("mldmacaddress")), bus_error_destination_not_found);   /* parameter names are case sensitive */
}
