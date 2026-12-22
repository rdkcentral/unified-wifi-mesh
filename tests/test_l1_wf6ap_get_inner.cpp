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
#include "dm_easy_mesh_ctrl.h"
#include "em.h"

/* wf6ap_get_inner() input validation. The radio token and role count checks are separate static helpers
 * so every malformed / boundary value can be tested without building a data model. */

class wf6ap_get_inner_Test : public ::testing::Test {
protected:
    raw_data_t raw;

    void SetUp() override {
        memset(&raw, 0, sizeof(raw));
    }
    /* The event name is placed in an exact-size heap buffer, so AddressSanitizer reports any read past its
     * terminating NUL (a fixed-size, zero-filled buffer would hide a missing length check). */
    bus_error_t call(const char *ev, raw_data_t *p_data) {
        char *name = static_cast<char *>(malloc(strlen(ev) + 1));
        memcpy(name, ev, strlen(ev) + 1);
        bus_error_t rc = dm_easy_mesh_ctrl_t::wf6ap_get_inner(name, p_data, NULL);
        free(name);
        return rc;
    }
    bus_error_t call(const char *ev) {
        return call(ev, &raw);
    }
};

TEST_F(wf6ap_get_inner_Test, NullEventNameIsRejected) {
    EXPECT_EQ(dm_easy_mesh_ctrl_t::wf6ap_get_inner(NULL, &raw, NULL), bus_error_invalid_input);
}

TEST_F(wf6ap_get_inner_Test, NullRawDataIsRejected) {
    EXPECT_EQ(call("Device.WiFi.DataElements.Network.Device.1.Radio.1.WiFi6APRole.HE160", NULL), bus_error_invalid_input);
}

TEST_F(wf6ap_get_inner_Test, NameWithoutDotIsRejected) {
    EXPECT_EQ(call("HE160"), bus_error_invalid_input);
}

TEST_F(wf6ap_get_inner_Test, NameShorterThanNetworkPrefixIsRejected) {
    EXPECT_EQ(call("a.b"), bus_error_invalid_input);
    EXPECT_EQ(call("Device.WiFi.HE160"), bus_error_invalid_input);
    EXPECT_EQ(call("Device.WiFi.DataElements.Network"), bus_error_invalid_input);
}

class wf6ap_radio_instance_Test : public ::testing::Test {
protected:
    bool parse(const char *tok, bool is_num, int *out) {
        return dm_easy_mesh_ctrl_t::parse_radio_instance(tok, is_num, out);
    }
};

TEST_F(wf6ap_radio_instance_Test, ValidRadiosAreAccepted) {
    for (int r = 1; r <= EM_MAX_BANDS; r++) {
        std::string s = std::to_string(r);
        int out = 0;
        ASSERT_TRUE(parse(s.c_str(), true, &out)) << s;
        EXPECT_EQ(out, r);
    }
}

TEST_F(wf6ap_radio_instance_Test, OutOfRangeIsRejected) {
    int out = 77;
    EXPECT_FALSE(parse("0", true, &out));
    EXPECT_FALSE(parse("-1", true, &out));
    std::string above = std::to_string(EM_MAX_BANDS + 1);
    EXPECT_FALSE(parse(above.c_str(), true, &out));
    EXPECT_FALSE(parse("1000000", true, &out));
    EXPECT_EQ(out, 77);
}

TEST_F(wf6ap_radio_instance_Test, OverflowIsRejected) {
    int out = 77;
    EXPECT_FALSE(parse("99999999999999999999999999", true, &out));
    EXPECT_FALSE(parse("4294967297", true, &out));   /* would wrap to 1 if narrowed to 32 bit */
    EXPECT_EQ(out, 77);
}

TEST_F(wf6ap_radio_instance_Test, NonNumericIsRejected) {
    int out = 77;
    EXPECT_FALSE(parse("1", false, &out));           /* alias / bracketed token */
    EXPECT_FALSE(parse("", true, &out));
    EXPECT_FALSE(parse("x", true, &out));
    EXPECT_FALSE(parse("1x", true, &out));           /* trailing text */
    EXPECT_FALSE(parse("1 ", true, &out));
    EXPECT_EQ(out, 77);
}

TEST(wf6ap_role_count_Test, CountIsCappedAtMapApRoleMax) {
    EXPECT_EQ(dm_easy_mesh_ctrl_t::wifi6_role_count(0), 0u);
    EXPECT_EQ(dm_easy_mesh_ctrl_t::wifi6_role_count(1), 1u);
    EXPECT_EQ(dm_easy_mesh_ctrl_t::wifi6_role_count(MAP_AP_ROLE_MAX), static_cast<unsigned int>(MAP_AP_ROLE_MAX));
    EXPECT_EQ(dm_easy_mesh_ctrl_t::wifi6_role_count(MAP_AP_ROLE_MAX + 1), static_cast<unsigned int>(MAP_AP_ROLE_MAX));
    EXPECT_EQ(dm_easy_mesh_ctrl_t::wifi6_role_count(255), static_cast<unsigned int>(MAP_AP_ROLE_MAX));
    EXPECT_EQ(dm_easy_mesh_ctrl_t::wifi6_role_count(UINT_MAX), static_cast<unsigned int>(MAP_AP_ROLE_MAX));
}

/* get_table_instance() keeps at most MAX_INSTANCE_LEN - 1 characters of a numeric token. table_token_complete() tells
 * whether the extracted instance is the whole path component, so an overlong token cannot pass as its truncated copy. */
class wf6ap_token_complete_Test : public ::testing::Test {
protected:
    /* exact-size heap copy of the path, so AddressSanitizer reports any read past its NUL */
    bool complete(const std::string &path, const std::string &instance, bool is_num = true) {
        char *p = static_cast<char *>(malloc(path.size() + 1));
        memcpy(p, path.c_str(), path.size() + 1);
        bool rc = dm_easy_mesh_ctrl_t::table_token_complete(p, instance.c_str(), is_num);
        free(p);
        return rc;
    }
};

TEST_F(wf6ap_token_complete_Test, WholeTokenIsComplete) {
    EXPECT_TRUE(complete("Radio.1.HE160", "1"));
    EXPECT_TRUE(complete("Radio.12.HE160", "12"));
    EXPECT_TRUE(complete("Radio.1", "1"));                                  /* token runs to the end of the path */
}

TEST_F(wf6ap_token_complete_Test, TruncatedTokenIsIncomplete) {
    EXPECT_FALSE(complete("Radio.10.HE160", "1"));
    EXPECT_FALSE(complete("Radio.10", "1"));
    EXPECT_FALSE(complete("Radio.1junk.HE160", "1"));
}

TEST_F(wf6ap_token_complete_Test, TokenOfTheMaximumKeptLengthIsComplete) {
    const std::string kept(MAX_INSTANCE_LEN - 2, '0');                      /* zeros, then the instance digit */
    EXPECT_TRUE(complete("Radio." + kept + "1.HE160", kept + "1"));
}

TEST_F(wf6ap_token_complete_Test, TokenLongerThanTheKeptLengthIsIncomplete) {
    const std::string kept(MAX_INSTANCE_LEN - 2, '0');
    EXPECT_FALSE(complete("Radio." + kept + "10.HE160", kept + "1"));      /* instance 10 would be read as 1 */
    EXPECT_FALSE(complete("Radio." + std::string(38, '0') + "2.HE160", std::string(MAX_INSTANCE_LEN - 1, '0')));
}

TEST_F(wf6ap_token_complete_Test, AliasAndMissingSeparatorAreHandled) {
    EXPECT_TRUE(complete("Radio.[x].HE160", "x", false));                  /* aliases are checked by get_table_instance() itself */
    EXPECT_FALSE(complete("NoSeparator", "1"));
}
