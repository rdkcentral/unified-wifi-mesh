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
 * http://apache.org
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <gtest/gtest.h>
#include <cstring>
#include "em_configuration.h"


TEST(OperationalBssTlvSsidTest, EmptySsid) {
    ssid_t dst;
    memset(dst, 0x5A, sizeof(dst));
    unsigned char encoded_len = 0;

    size_t copied = em_configuration_t::encode_operational_bss_ssid(dst, sizeof(ssid_t), "", encoded_len);
    EXPECT_EQ(copied, 0u);
    EXPECT_EQ(dst[0], '\0');
    EXPECT_EQ(encoded_len, 1u);
}

TEST(OperationalBssTlvSsidTest, NormalSsid) {
    ssid_t dst;
    memset(dst, 0x5A, sizeof(dst));
    unsigned char encoded_len = 0;

    const char *src = "HomeMesh";
    size_t copied = em_configuration_t::encode_operational_bss_ssid(dst, sizeof(ssid_t), src, encoded_len);
    EXPECT_EQ(copied, strlen(src));
    EXPECT_EQ(memcmp(dst, src, strlen(src)), 0);
    EXPECT_EQ(dst[strlen(src)], '\0');
    EXPECT_EQ(encoded_len, static_cast<unsigned char>(strlen(src) + 1));
}

TEST(OperationalBssTlvSsidTest, MaxThirtyTwoCharSsid) {
    ssid_t dst;
    memset(dst, 0x5A, sizeof(dst));
    unsigned char encoded_len = 0;

    char src[33];
    memset(src, 'A', 32);
    src[32] = '\0';

    size_t copied = em_configuration_t::encode_operational_bss_ssid(dst, sizeof(ssid_t), src, encoded_len);
    EXPECT_EQ(copied, 32u);
    EXPECT_EQ(memcmp(dst, src, 32), 0);
    EXPECT_EQ(dst[32], '\0');
    EXPECT_EQ(encoded_len, 33u);
}

TEST(OperationalBssTlvSsidTest, UnterminatedOverlongSsid) {
    ssid_t dst;
    memset(dst, 0x5A, sizeof(dst));
    unsigned char encoded_len = 0;

    char src[64];
    memset(src, 'B', sizeof(src));

    size_t copied = em_configuration_t::encode_operational_bss_ssid(dst, sizeof(ssid_t), src, encoded_len);
    EXPECT_EQ(copied, sizeof(ssid_t) - 1);
    EXPECT_EQ(memcmp(dst, src, sizeof(ssid_t) - 1), 0);
    EXPECT_EQ(dst[sizeof(ssid_t) - 1], '\0');
    EXPECT_EQ(encoded_len, static_cast<unsigned char>(sizeof(ssid_t)));
}
