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
#include <climits>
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

    /* exact-size heap copy of the event name; raw_out receives the returned data (the caller frees a string value) */
    static bus_error_t call(const std::string &ev, raw_data_t *raw_out = nullptr) {
        char *name = static_cast<char *>(malloc(ev.size() + 1));
        memcpy(name, ev.c_str(), ev.size() + 1);
        raw_data_t raw;
        memset(&raw, 0, sizeof(raw));
        bus_error_t rc = em_ctrl_t::get_em_ctrl_instance()->get_dm_ctrl()->radio_get_inner(name, &raw, NULL);
        free(name);
        if (raw_out) {
            *raw_out = raw;
        } else if (raw.data_type == bus_data_type_string) {
            free(raw.raw_data.bytes);
        }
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

TEST_F(radio_get_inner_Test, RadioTokenLongerThanTheInstanceBufferIsRejected) {
    /* get_table_instance() copies at most MAX_INSTANCE_LEN - 1 (31) characters: 30 zeros followed by "10000000000" would be
     * read as radio 1 if the rest of the token were ignored */
    const std::string zeros(30, '0');
    EXPECT_EQ(call(path(zeros + "10000000000")), bus_error_invalid_input);
    EXPECT_EQ(call(path(zeros + "20000000000")), bus_error_invalid_input);
    EXPECT_EQ(call(path(std::string(38, '0') + "1")), bus_error_invalid_input);
    EXPECT_EQ(call(path(std::string(30, '0') + "2")), bus_error_success);   /* 31 characters still fit the copy */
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

TEST_F(radio_get_inner_Test, ChipsetVendorWithoutTerminatorIsCopiedWithinItsBound) {
    em_radio_info_t *ri = dm->get_radio_by_ref(1).get_radio_info();
    const size_t cap = sizeof(ri->chip_vendor);
    char saved[sizeof(ri->chip_vendor)];
    memcpy(saved, ri->chip_vendor, sizeof(saved));
    memset(ri->chip_vendor, 'A', cap);                              /* no NUL inside the member */
    raw_data_t raw;
    ASSERT_EQ(call(path("2", "ChipsetVendor"), &raw), bus_error_success);
    memcpy(ri->chip_vendor, saved, sizeof(saved));
    ASSERT_EQ(raw.data_type, bus_data_type_string);
    ASSERT_NE(raw.raw_data.bytes, nullptr);
    const char *value = static_cast<const char *>(raw.raw_data.bytes);
    /* the handler copies at most cap - 1 characters and terminates them: a plain strlen() of the member would run on into
     * the following members, whose length is not reproducible */
    EXPECT_EQ(strlen(value), cap - 1);
    EXPECT_EQ(raw.raw_data_len, cap);
    EXPECT_EQ(std::string(value), std::string(cap - 1, 'A'));
    free(raw.raw_data.bytes);
}

TEST_F(radio_get_inner_Test, ChipsetVendorIsReturnedAsStored) {
    raw_data_t raw;
    ASSERT_EQ(call(path("1", "ChipsetVendor"), &raw), bus_error_success);
    ASSERT_EQ(raw.data_type, bus_data_type_string);
    EXPECT_STREQ(static_cast<const char *>(raw.raw_data.bytes), "Acme1");
    free(raw.raw_data.bytes);
}

/* CurrentOperatingClassProfileNumberOfEntries counts the current operating classes of the radio. The count taken from the model is
 * clamped to EM_MAX_OPCLASS, so a corrupted m_num_opclass cannot make the loop walk past m_op_class[]. set_num_op_class() already
 * rejects oversized values, so the corrupted count is assigned directly and restored afterwards. */
class radio_get_inner_curop_count_Test : public radio_get_inner_Test {
protected:
    unsigned int saved_num_ = 0;
    em_op_class_type_t saved_type_ = em_op_class_type_none;
    unsigned char saved_ruid_[6] = { 0 };

    void SetUp() override {
        radio_get_inner_Test::SetUp();
        if (!usable_) return;
        saved_num_ = dm->m_num_opclass;
        em_op_class_info_t *last = dm->get_op_class_by_ref(EM_MAX_OPCLASS - 1).get_op_class_info();
        saved_type_ = last->id.type;
        memcpy(saved_ruid_, last->id.ruid, sizeof(saved_ruid_));
        /* the last slot of the array is a current operating class of radio 1 as well: 2 + 1 = 3 */
        const unsigned char ruid1[6] = { 0x02, 0x00, 0x00, 0x00, 0x0c, 0x01 };
        memcpy(last->id.ruid, ruid1, sizeof(ruid1));
        last->id.type = em_op_class_type_current;
    }
    void TearDown() override {
        if (usable_) {
            em_op_class_info_t *last = dm->get_op_class_by_ref(EM_MAX_OPCLASS - 1).get_op_class_info();
            last->id.type = saved_type_;
            memcpy(last->id.ruid, saved_ruid_, sizeof(saved_ruid_));
            dm->m_num_opclass = saved_num_;
        }
    }
    unsigned int count_for(unsigned int num) {
        dm->m_num_opclass = num;
        raw_data_t raw;
        EXPECT_EQ(call(path("1", "CurrentOperatingClassProfileNumberOfEntries"), &raw), bus_error_success) << num;
        EXPECT_EQ(raw.data_type, bus_data_type_uint32) << num;
        return raw.raw_data.u32;
    }
};

TEST_F(radio_get_inner_curop_count_Test, CountBelowTheLimitStopsBeforeTheLastSlot) {
    EXPECT_EQ(count_for(2), 2u);
    EXPECT_EQ(count_for(EM_MAX_OPCLASS - 1), 2u);       /* the last slot is not part of the model yet */
}

TEST_F(radio_get_inner_curop_count_Test, CountAtTheLimitIncludesTheLastSlot) {
    EXPECT_EQ(count_for(EM_MAX_OPCLASS), 3u);
}

TEST_F(radio_get_inner_curop_count_Test, CountAboveTheLimitIsClampedToTheArray) {
    EXPECT_EQ(count_for(EM_MAX_OPCLASS + 1), 3u);
    EXPECT_EQ(count_for(EM_MAX_OPCLASS + 100), 3u);
    EXPECT_EQ(count_for(UINT_MAX), 3u);
}

TEST_F(radio_get_inner_curop_count_Test, OtherRadiosCountOnlyTheirOwnClasses) {
    dm->m_num_opclass = EM_MAX_OPCLASS;
    raw_data_t raw;
    ASSERT_EQ(call(path("2", "CurrentOperatingClassProfileNumberOfEntries"), &raw), bus_error_success);
    EXPECT_EQ(raw.raw_data.u32, 0u);
}
