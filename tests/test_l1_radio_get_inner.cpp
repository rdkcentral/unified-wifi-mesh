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
 * dm_easy_mesh_ctrl_t::radio_get_inner() path validation. The handler uses the controller singleton
 * (em_ctrl_t::get_em_ctrl_instance()), so its data model is initialised once for the suite with
 * in-memory SQLite (no certificate-backed command listener; skipped on a machine that has the on-box database setup script, which
 * init() would run for an empty database). The device is added as an agent model
 * with put_device() (em_ctrl_t::create_data_model() creates a controller model, which writes
 * /nvram/EasymeshCfg.json and never assigns an instance id). The model holds one device with
 * radios 1..EM_MAX_BANDS and two current operating classes on radio 1.
 *
 * Every path is placed in an exact-size heap buffer so AddressSanitizer reports any read past its
 * terminating NUL.
 */

class radio_get_inner_Test : public ::testing::Test {
protected:
    static dm_easy_mesh_t *dm;
    static bool usable_;
    static std::string dev;                       /* device instance (the data model id) */

    void SetUp() override {
        if (!usable_) {
            GTEST_SKIP() << "the on-box EasyMesh database setup script is installed";
        }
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
        ASSERT_GT(dm->get_id(), 0);               /* agent models get an instance id from set_id() */
        dev = std::to_string(dm->get_id());

        dm->set_num_radios(EM_MAX_BANDS);
        for (unsigned int r = 0; r < EM_MAX_BANDS; r++) {
            em_radio_info_t *ri = dm->get_radio_by_ref(r).get_radio_info();
            unsigned char ruid[6] = { 0x02, 0x00, 0x00, 0x00, 0x0c, static_cast<unsigned char>(r + 1) };
            memcpy(ri->id.ruid, ruid, sizeof(ruid));
            ri->enabled = (r == 0);
            snprintf(ri->chip_vendor, sizeof(ri->chip_vendor), "Acme%u", r + 1);
        }
        unsigned char ruid1[6] = { 0x02, 0x00, 0x00, 0x00, 0x0c, 0x01 };
        dm->set_num_op_class(2);
        for (unsigned int i = 0; i < 2; i++) {
            em_op_class_info_t *oci = dm->get_op_class_by_ref(i).get_op_class_info();
            memcpy(oci->id.ruid, ruid1, sizeof(ruid1));
            oci->id.type = em_op_class_type_current;
            oci->op_class = 115u + i;
            oci->channel = 36;
            oci->tx_power = 20;
        }
    }
    static void TearDownTestSuite() {
        __lsan_enable();
    }

    static std::string path(const std::string &radio, const char *param = "ID") {
        return "Device.WiFi.DataElements.Network.Device." + dev + ".Radio." + radio + "." + param;
    }

    /* exact-size heap copy of the event name */
    static bus_error_t call(const std::string &ev) {
        char *name = static_cast<char *>(malloc(ev.size() + 1));
        memcpy(name, ev.c_str(), ev.size() + 1);
        raw_data_t raw;
        memset(&raw, 0, sizeof(raw));
        bus_error_t rc = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl()->radio_get_inner(name, &raw, NULL);
        free(name);
        return rc;
    }
};

dm_easy_mesh_t *radio_get_inner_Test::dm = nullptr;
bool radio_get_inner_Test::usable_ = true;
std::string radio_get_inner_Test::dev;

TEST_F(radio_get_inner_Test, NullArgumentsAreRejected) {
    raw_data_t raw;
    memset(&raw, 0, sizeof(raw));
    char name[] = "Device.WiFi.DataElements.Network.Device.1.Radio.1.ID";
    dm_easy_mesh_ctrl_t *c = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl();
    EXPECT_EQ(c->radio_get_inner(NULL, &raw, NULL), bus_error_invalid_input);
    EXPECT_EQ(c->radio_get_inner(name, NULL, NULL), bus_error_invalid_input);
}

TEST_F(radio_get_inner_Test, ShortOrDotlessNamesAreRejected) {
    EXPECT_EQ(call("ID"), bus_error_invalid_input);
    EXPECT_EQ(call("X.ID"), bus_error_invalid_input);
    EXPECT_EQ(call("Device.WiFi.ID"), bus_error_invalid_input);
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.ID"), bus_error_invalid_input);   /* nothing after the prefix: no '.' for the helper */
}

TEST_F(radio_get_inner_Test, PathsThatStopAtEachInstanceLevelAreRejected) {
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.Device.ID"), bus_error_invalid_namespace);   /* "ID" is read as the device instance: no such device */
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.Device." + dev + ".ID"), bus_error_invalid_input);   /* no Radio instance */
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.Device." + dev + ".Radio.ID"), bus_error_invalid_input);
}

TEST_F(radio_get_inner_Test, UnknownDeviceIsRejected) {
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.Device.9999.Radio.1.ID"), bus_error_invalid_namespace);
}

TEST_F(radio_get_inner_Test, RadioOutOfRangeIsRejected) {
    EXPECT_EQ(call(path("0")), bus_error_invalid_input);
    EXPECT_EQ(call(path("-1")), bus_error_invalid_input);
    EXPECT_EQ(call(path(std::to_string(EM_MAX_BANDS + 1))), bus_error_invalid_input);
    EXPECT_EQ(call(path("1000000")), bus_error_invalid_input);
}

TEST_F(radio_get_inner_Test, RadioAliasIsRejected) {
    EXPECT_EQ(call(path("[x]")), bus_error_invalid_input);
    EXPECT_EQ(call(path("[02:00:00:00:00:0c]")), bus_error_invalid_input);
}

TEST_F(radio_get_inner_Test, RadioWithTrailingTextOrOverflowIsRejected) {
    EXPECT_EQ(call(path("1junk")), bus_error_invalid_input);      /* atoi() would have read this as radio 1 */
    EXPECT_EQ(call(path("2x")), bus_error_invalid_input);
    EXPECT_EQ(call(path("1 ")), bus_error_invalid_input);
    EXPECT_EQ(call(path("")), bus_error_invalid_input);
    EXPECT_EQ(call(path("99999999999999999999")), bus_error_invalid_input);
    EXPECT_EQ(call(path("4294967297")), bus_error_invalid_input);    /* wraps to 1 if narrowed to 32 bit */
}

TEST_F(radio_get_inner_Test, EveryRadioOfTheDeviceIsReadable) {
    for (unsigned int r = 1; r <= EM_MAX_BANDS; r++) {
        EXPECT_EQ(call(path(std::to_string(r))), bus_error_success) << r;
    }
}

TEST_F(radio_get_inner_Test, KnownParametersSucceed) {
    const char *params[] = { "ID", "Enabled", "Noise", "Utilization", "Transmit", "ReceiveSelf", "ReceiveOther",
                             "ChipsetVendor", "CurrentOperatingClassProfileNumberOfEntries", "BSSNumberOfEntries",
                             "X_AIRTIES_Temperature" };
    for (const char *p : params) {
        EXPECT_EQ(call(path("1", p)), bus_error_success) << p;
    }
}

TEST_F(radio_get_inner_Test, UnknownParameterIsRejected) {
    EXPECT_EQ(call(path("1", "NoSuchParam")), bus_error_invalid_input);
    EXPECT_EQ(call(path("1", "id")), bus_error_invalid_input);      /* parameter names are case sensitive */
}

TEST_F(radio_get_inner_Test, ChipsetVendorWithoutTerminatorIsReadWithinItsBound) {
    em_radio_info_t *ri = dm->get_radio_by_ref(1).get_radio_info();
    char saved[sizeof(ri->chip_vendor)];
    memcpy(saved, ri->chip_vendor, sizeof(saved));
    memset(ri->chip_vendor, 'A', sizeof(ri->chip_vendor));         /* no NUL inside the member */
    EXPECT_EQ(call(path("2", "ChipsetVendor")), bus_error_success);
    memcpy(ri->chip_vendor, saved, sizeof(saved));
}
