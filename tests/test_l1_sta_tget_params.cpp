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
#include <climits>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include "em_ctrl.h"

/*
 * dm_easy_mesh_ctrl_t::sta_tget_params(): the stored frame body length of an associated station is capped at
 * EM_MAX_FRAME_BODY_LEN before the capabilities are decoded and the frame body is Base64 encoded, so a corrupted stored
 * length can never make the table get read past the allocated frame body. The function is called directly with a data
 * model that holds one associated station; the frame body of that station is an exactly sized heap allocation (owned by
 * dm_sta_t), and the stored length is then overwritten with the value under test, as a corrupted database row would.
 * Every property list is freed after the call.
 */

class sta_tget_params_Test : public ::testing::Test {
protected:
    static constexpr const char *kRoot = "Device.WiFi.DataElements.Network.Device.1.Radio.1.BSS.1.STA.";
    static constexpr const char *kKey = "sta1";

    dm_easy_mesh_t dm;
    em_bss_info_t bss;
    unsigned char sta_mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x21 };
    unsigned char bssid[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x11 };
    dm_sta_t *sta = nullptr;

    void SetUp() override {
        ASSERT_EQ(dm.init(), 0);
        memset(&bss, 0, sizeof(bss));
        memcpy(bss.bssid.mac, bssid, sizeof(bssid));
    }

    void TearDown() override {
        if (sta != nullptr) {
            delete static_cast<dm_sta_t *>(hash_map_remove(dm.m_sta_map, kKey));
            sta = nullptr;
        }
    }

    /* SSID "TestNet", Supported Rates, then unknown elements so that the elements end exactly at `len` */
    static std::vector<unsigned char> body_of(unsigned int len) {
        std::vector<unsigned char> b;
        b.push_back(0);                                      /* SSID */
        b.push_back(7);
        for (const char *c = "TestNet"; *c != '\0'; c++) b.push_back(static_cast<unsigned char>(*c));
        b.push_back(1);                                      /* Supported Rates */
        b.push_back(1);
        b.push_back(0x82);
        while (b.size() < len) {
            unsigned int room = len - static_cast<unsigned int>(b.size());
            unsigned int body_len = (room - 2 > 255) ? 255 : room - 2;
            b.push_back(0x0b);                               /* an element the decoder does not interpret */
            b.push_back(static_cast<unsigned char>(body_len));
            for (unsigned int i = 0; i < body_len; i++) b.push_back(static_cast<unsigned char>(i));
        }
        return b;
    }

    static std::string base64(const std::vector<unsigned char> &in) {
        static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        size_t i = 0;
        for (; i + 2 < in.size(); i += 3) {
            unsigned int v = (static_cast<unsigned int>(in[i]) << 16) | (static_cast<unsigned int>(in[i + 1]) << 8) | in[i + 2];
            out += t[(v >> 18) & 63]; out += t[(v >> 12) & 63]; out += t[(v >> 6) & 63]; out += t[v & 63];
        }
        if (in.size() - i == 1) {
            unsigned int v = static_cast<unsigned int>(in[i]) << 16;
            out += t[(v >> 18) & 63]; out += t[(v >> 12) & 63]; out += "==";
        } else if (in.size() - i == 2) {
            unsigned int v = (static_cast<unsigned int>(in[i]) << 16) | (static_cast<unsigned int>(in[i + 1]) << 8);
            out += t[(v >> 18) & 63]; out += t[(v >> 12) & 63]; out += t[(v >> 6) & 63]; out += '=';
        }
        return out;
    }

    /* adds an associated station whose frame body is `body`, then overwrites the stored length with `stored_len` */
    void add_station(const std::vector<unsigned char> &body, unsigned int stored_len) {
        em_sta_info_t info;
        memset(&info, 0, sizeof(info));
        memcpy(info.id, sta_mac, sizeof(sta_mac));
        memcpy(info.bssid, bssid, sizeof(bssid));
        info.associated = true;
        info.frame_body = const_cast<unsigned char *>(body.data());
        info.frame_body_len = static_cast<unsigned int>(body.size());
        sta = new dm_sta_t(&info);                           /* deep copy: an exactly sized heap allocation */
        sta->get_sta_info()->frame_body_len = stored_len;
        hash_map_put(dm.m_sta_map, strdup(kKey), sta);
    }

    /* releases the list built by sta_tget_params(): every node and the string values allocated by raw_data_set() */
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

    /* calls the function; true if every WiFi6Capabilities.* property of station 1 is reported as false */
    bool wifi6_all_false() {
        bus_data_prop_t *prop = NULL;
        EXPECT_EQ(dm_easy_mesh_ctrl_t::sta_tget_params(&dm, kRoot, &bss, &prop), bus_error_success);
        const std::string prefix = std::string(kRoot) + "1.WiFi6Capabilities.";
        bool all_false = true;
        unsigned int seen = 0;
        for (bus_data_prop_t *p = prop; p != NULL; p = p->next_data) {
            if (strncmp(p->name, prefix.c_str(), prefix.size()) == 0) {
                bool v = true;
                seen++;
                if (!tr_181_t::tr181_get_prop_bool(p, &v) || v) {
                    all_false = false;
                }
            }
        }
        free_properties(prop);
        return all_false && (seen > 0);
    }

    /* calls the function; returns the ClientCapabilities value of station 1, "<missing>" if it is not reported */
    std::string client_capabilities() {
        bus_data_prop_t *prop = NULL;
        EXPECT_EQ(dm_easy_mesh_ctrl_t::sta_tget_params(&dm, kRoot, &bss, &prop), bus_error_success);
        std::string out = "<missing>";
        const std::string wanted = std::string(kRoot) + "1.ClientCapabilities";
        for (bus_data_prop_t *p = prop; p != NULL; p = p->next_data) {
            if (wanted == p->name && p->value.data_type == bus_data_type_string) {
                out = static_cast<const char *>(p->value.raw_data.bytes);
            }
        }
        free_properties(prop);
        return out;
    }
};

/* a stored length above the maximum is corrupt: the frame body is not decoded or encoded, whatever the real allocation is */
TEST_F(sta_tget_params_Test, StoredLengthAboveTheMaximumSkipsTheFrameBody) {
    const unsigned int stored[] = { EM_MAX_FRAME_BODY_LEN + 1, EM_MAX_FRAME_BODY_LEN + 100, 65535, UINT_MAX };
    const unsigned int allocated[] = { 120, EM_MAX_FRAME_BODY_LEN };   /* a small allocation and a full-size one */
    for (unsigned int alloc : allocated) {
        for (unsigned int len : stored) {
            SCOPED_TRACE(len);
            add_station(body_of(alloc), len);
            EXPECT_EQ(client_capabilities(), "");                /* nothing is read from the allocation */
            EXPECT_TRUE(wifi6_all_false());                      /* the HE caps scan did not run either */
            EXPECT_STREQ(sta->get_sta_info()->ssid, "");         /* the capability decode did not run */
            TearDown();
        }
    }
}

TEST_F(sta_tget_params_Test, BodyAtTheMaximumIsReportedUnchanged) {
    const std::vector<unsigned char> body = body_of(EM_MAX_FRAME_BODY_LEN);
    add_station(body, EM_MAX_FRAME_BODY_LEN);
    EXPECT_EQ(client_capabilities(), base64(body));
    EXPECT_EQ(sta->get_sta_info()->frame_body_len, static_cast<unsigned int>(EM_MAX_FRAME_BODY_LEN));
}

TEST_F(sta_tget_params_Test, ValidBodyIsDecodedAndReportedUnchanged) {
    const std::vector<unsigned char> body = body_of(40);
    add_station(body, static_cast<unsigned int>(body.size()));
    EXPECT_EQ(client_capabilities(), base64(body));
    EXPECT_EQ(sta->get_sta_info()->frame_body_len, 40u);
    EXPECT_STREQ(sta->get_sta_info()->ssid, "TestNet");
}

TEST_F(sta_tget_params_Test, EmptyBodyReportsAnEmptyValue) {
    add_station(std::vector<unsigned char>(), 0);
    EXPECT_EQ(client_capabilities(), "");
}

TEST_F(sta_tget_params_Test, StationOfAnotherBssIsNotReported) {
    add_station(body_of(40), 40);
    bss.bssid.mac[5] = 0x7f;
    EXPECT_EQ(client_capabilities(), "<missing>");
}
