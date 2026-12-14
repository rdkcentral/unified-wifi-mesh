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
#include <algorithm>
#include <cstring>
#include <string>
#include <unistd.h>
#include "dm_easy_mesh_ctrl.h"
#include "em.h"
#include "em_ctrl.h"

/* fill_comma_sep() must never write past the destination buffer. */

class fill_comma_sep_Test : public ::testing::Test {
protected:
    dm_easy_mesh_ctrl_t dm_ctrl;
    char store[16 + 8];

    void SetUp() override {
        memset(store, 'X', sizeof(store));
        store[0] = '\0';
    }
    void expect_guard_intact(size_t from) {
        for (size_t i = from; i < sizeof(store); i++) {
            EXPECT_EQ(store[i], 'X') << "byte " << i;
        }
    }
};

TEST_F(fill_comma_sep_Test, EmptyListLeavesBufferEmpty) {
    em_short_string_t list[1] = { "" };
    dm_ctrl.fill_comma_sep(list, 1, store, 16);
    EXPECT_STREQ(store, "");
    expect_guard_intact(16);
}

TEST_F(fill_comma_sep_Test, JoinsEntriesWithCommas) {
    em_short_string_t list[2] = { "a", "b" };
    dm_ctrl.fill_comma_sep(list, 2, store, 16);
    EXPECT_STREQ(store, "a,b");
    expect_guard_intact(16);
}

TEST_F(fill_comma_sep_Test, StopsAtFirstEmptyEntry) {
    em_short_string_t list[3] = { "a", "", "c" };
    dm_ctrl.fill_comma_sep(list, 3, store, 16);
    EXPECT_STREQ(store, "a");
}

TEST_F(fill_comma_sep_Test, ExactFitIsKept) {
    em_short_string_t list[2] = { "aaaaaaa", "bbbbbbb" };   /* 7 + 1 + 7 = 15, plus NUL = 16 */
    dm_ctrl.fill_comma_sep(list, 2, store, 16);
    EXPECT_STREQ(store, "aaaaaaa,bbbbbbb");
    expect_guard_intact(16);
}

TEST_F(fill_comma_sep_Test, EntryThatDoesNotFitIsDropped) {
    em_short_string_t list[3] = { "aaaaaaa", "bbbbbbb", "ccccccc" };
    dm_ctrl.fill_comma_sep(list, 3, store, 15);             /* 16 needed, 15 available */
    EXPECT_STREQ(store, "aaaaaaa");
    expect_guard_intact(15);
}

TEST_F(fill_comma_sep_Test, ZeroAndOneByteBuffers) {
    em_short_string_t list[1] = { "a" };
    dm_ctrl.fill_comma_sep(list, 1, store, 0);
    EXPECT_EQ(store[0], '\0');
    dm_ctrl.fill_comma_sep(list, 1, store, 1);
    EXPECT_STREQ(store, "");
    expect_guard_intact(1);
}

TEST_F(fill_comma_sep_Test, AppendsToExistingContent) {
    snprintf(store, sizeof(store), "x");
    em_short_string_t list[1] = { "a" };
    dm_ctrl.fill_comma_sep(list, 1, store, 16);
    EXPECT_STREQ(store, "x,a");
}

TEST_F(fill_comma_sep_Test, NullBufferIsIgnored) {
    em_short_string_t list[1] = { "a" };
    dm_ctrl.fill_comma_sep(list, 1, NULL, 16);
    SUCCEED();
}

/*
 * BackhaulDownMACAddress as reported by device_tget_inner(): only the entries of that device, at most
 * EM_BACKHAUL_DOWNMAC_ADDR of them, however large the stored count is. The controller singleton is used, so devices are
 * added as agent models to a data model initialised with in-memory SQLite (skipped on a machine that has the on-box
 * database setup script, which init() would run for an empty database). The property list is freed after every call.
 */

class device_tget_backhaul_Test : public ::testing::Test {
protected:
    static bool usable_;
    static const unsigned int kDevices = 4;
    static dm_easy_mesh_t *dms[kDevices];
    static const char *root() { return "Device.WiFi.DataElements.Network.Device."; }

    void SetUp() override {
        if (!usable_) {
            GTEST_SKIP() << "the on-box EasyMesh database setup script is installed";
        }
    }

    static void SetUpTestSuite() {
        __lsan_disable();
        if (access("/usr/ccsp/EasyMesh/setup_sqlite_db_post.sh", X_OK) == 0) {
            usable_ = false;
            return;
        }
        em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
        ASSERT_EQ(ctrl->get_dm_ctrl()->init(":memory:", ctrl, db_client_type_local), 0);
        for (unsigned int d = 0; d < kDevices; d++) {
            unsigned char mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x0e, static_cast<unsigned char>(d + 1) };
            char key[64];
            snprintf(key, sizeof(key), "Network1@02:00:00:00:0e:%02x@0", d + 1);
            dm_device_t device;
            memcpy(device.m_device_info.intf.mac, mac, sizeof(mac));
            snprintf(device.m_device_info.id.net_id, sizeof(device.m_device_info.id.net_id), "Network1");
            device.m_device_info.profile = em_profile_type_1;
            ctrl->get_dm_ctrl()->put_device(key, &device);
            dms[d] = ctrl->get_data_model("Network1", mac);
            ASSERT_NE(dms[d], nullptr);
            ASSERT_GT(dms[d]->get_id(), 0);
        }
    }
    static void TearDownTestSuite() {
        __lsan_enable();
    }

    static std::string address(unsigned int i) {
        char s[32];
        snprintf(s, sizeof(s), "02:00:00:00:0f:%02x", i + 1);
        return s;
    }
    /* stores `count` as the number of backhaul down MACs of device d, with the first MIN(count, array size) filled */
    static void set_backhaul_down(unsigned int d, unsigned char count) {
        em_device_info_t *di = dms[d]->get_device()->get_device_info();
        memset(di->backhaul_down_mac, 0, sizeof(di->backhaul_down_mac));
        for (unsigned int i = 0; i < EM_BACKHAUL_DOWNMAC_ADDR; i++) {
            snprintf(di->backhaul_down_mac[i], sizeof(di->backhaul_down_mac[i]), "%s", address(i + 16 * d).c_str());
        }
        di->num_backhaul_down_mac = count;
    }
    static std::string expected(unsigned int d, size_t n) {
        std::string s;
        for (size_t i = 0; i < n; i++) {
            if (i) s += ",";
            s += address(static_cast<unsigned int>(i) + 16 * d);
        }
        return s;
    }

    /* BackhaulDownMACAddress of device d as reported by one device_tget_inner() call; the list is freed here */
    static std::string reported(unsigned int d) {
        char name[128];
        snprintf(name, sizeof(name), "%s", root());
        raw_data_t raw;
        memset(&raw, 0, sizeof(raw));
        EXPECT_EQ(dm_easy_mesh_ctrl_t::device_tget_inner(name, &raw, NULL), bus_error_success);
        std::string out = "<not reported>";
        if (raw.raw_data.bytes == NULL) {
            return out;
        }
        const std::string wanted = std::string(root()) + std::to_string(dms[d]->get_id()) + ".BackhaulDownMACAddress";
        bus_data_prop_t *head = static_cast<bus_data_prop_t *>(raw.raw_data.bytes);   /* a copy of the first node */
        for (bus_data_prop_t *p = head; p != NULL; p = p->next_data) {
            if (wanted == p->name && p->value.data_type == bus_data_type_string) {
                out = static_cast<const char *>(p->value.raw_data.bytes);
            }
        }
        bus_data_prop_t *p = head;
        while (p != NULL) {
            bus_data_prop_t *next = p->next_data;
            if (p->value.data_type == bus_data_type_string) {
                free(p->value.raw_data.bytes);
            }
            free(p);
            p = next;
        }
        return out;
    }
};

bool device_tget_backhaul_Test::usable_ = true;
dm_easy_mesh_t *device_tget_backhaul_Test::dms[device_tget_backhaul_Test::kDevices] = { nullptr, nullptr, nullptr, nullptr };

TEST_F(device_tget_backhaul_Test, CountIsCappedToTheArraySize) {
    const unsigned char counts[] = { 0, 1, 15, 16, 17, 255 };
    for (unsigned char n : counts) {
        SCOPED_TRACE(static_cast<unsigned int>(n));
        set_backhaul_down(0, n);
        EXPECT_EQ(reported(0), expected(0, std::min<size_t>(n, EM_BACKHAUL_DOWNMAC_ADDR)));
    }
}

TEST_F(device_tget_backhaul_Test, EveryDeviceReportsOnlyItsOwnEntries) {
    /* device 1: 15 addresses, device 2: 2 addresses, device 3: none, device 4: 15 addresses */
    set_backhaul_down(0, 15);
    set_backhaul_down(1, 2);
    set_backhaul_down(2, 0);
    set_backhaul_down(3, 15);
    EXPECT_EQ(reported(0), expected(0, 15));
    EXPECT_EQ(reported(1), expected(1, 2));
    EXPECT_EQ(reported(2), "");
    EXPECT_EQ(reported(3), expected(3, 15));
}

/* device_tget_inner(): an empty or non-partial name is rejected before the last character is read.
   Under AddressSanitizer the empty-name case reports a stack-buffer-underflow without the guard. */

TEST(device_tget_inner_Test, EmptyEventNameIsRejected) {
    char name[] = "";
    raw_data_t raw;
    memset(&raw, 0, sizeof(raw));
    EXPECT_EQ(dm_easy_mesh_ctrl_t::device_tget_inner(name, &raw, NULL), bus_error_invalid_operation);
}

TEST(device_tget_inner_Test, NameWithoutTrailingDotIsRejected) {
    char name[] = "Device.WiFi.DataElements.Network.Device";
    raw_data_t raw;
    memset(&raw, 0, sizeof(raw));
    EXPECT_EQ(dm_easy_mesh_ctrl_t::device_tget_inner(name, &raw, NULL), bus_error_invalid_operation);
}

TEST(device_tget_inner_Test, NullArgumentsAreRejected) {
    raw_data_t raw;
    memset(&raw, 0, sizeof(raw));
    char name[] = "Device.WiFi.DataElements.Network.Device.";
    EXPECT_EQ(dm_easy_mesh_ctrl_t::device_tget_inner(NULL, &raw, NULL), bus_error_invalid_input);
    EXPECT_EQ(dm_easy_mesh_ctrl_t::device_tget_inner(name, NULL, NULL), bus_error_invalid_input);
}
