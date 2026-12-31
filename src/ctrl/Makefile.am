# If not stated otherwise in this file or this component's Licenses.txt
# file the following copyright and licenses apply:
#
# Copyright 2025 RDK Management
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
##########################################################################
AM_CFLAGS = -D_ANSC_LINUX
AM_CFLAGS += -D_ANSC_USER
AM_CFLAGS += -D_ANSC_LITTLE_ENDIAN_
 
ACLOCAL_AMFLAGS = -I m4
hardware_platform = i686-linux-gnu

UWM_VENDOR_EXT_DIR = @UWM_VENDOR_EXT_DIR@
UWM_VENDOR_EXT_TARGET = ctrl
OBJDIR = vendor_ext_obj
UWM_VENDOR_EXT_LOADED := $(if $(strip $(UWM_VENDOR_EXT_DIR)),$(eval -include $(UWM_VENDOR_EXT_DIR)/vendor-ext.mk))

bin_PROGRAMS = onewifi_em_ctrl
if EM_UNITTEST
bin_PROGRAMS += onewifi_em_ctrl_test
endif
 
onewifi_em_ctrl_CPPFLAGS = \
    -I$(top_srcdir)/inc \
    -I$(top_srcdir)/src/utils \
    -I$(top_srcdir)/src/util \
    -I$(top_srcdir)/src/util_crypto\
    $(if $(strip $(UWM_VENDOR_EXT_INC_DIR)),-I$(UWM_VENDOR_EXT_INC_DIR))

onewifi_em_ctrl_CXXFLAGS = $(INCLUDEDIRS) -g -Wall -Wextra -pedantic -Wpedantic -Wpointer-arith -Wcast-qual -Wcast-align -Wstrict-aliasing -fno-common -Wctor-dtor-privacy -Wold-style-cast -Woverloaded-virtual -Wsign-promo -Wstrict-null-sentinel -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -ftrapv -Wformat=2 -Wformat-security -Wuninitialized -Winit-self -Wsign-conversion -Weffc++ -Wno-unused-parameter -std=c++17 -fno-omit-frame-pointer #-Wconversion -Werror -O2
if EM_ASAN_CTRL
onewifi_em_ctrl_CXXFLAGS += -fsanitize=address -fsanitize=undefined
endif

onewifi_em_ctrl_SOURCES =  \
     $(top_srcdir)/src/em/em.cpp \
     $(top_srcdir)/src/em/em_mgr.cpp \
     $(top_srcdir)/src/em/em_bh_arbitration.cpp \
     $(top_srcdir)/src/em/em_msg.cpp \
     $(top_srcdir)/src/em/em_onewifi.cpp \
     $(top_srcdir)/src/em/em_sm.cpp \
     $(top_srcdir)/src/em/em_net_node.cpp \
     $(top_srcdir)/src/em/config/em_configuration.cpp \
     $(top_srcdir)/src/em/prov/easyconnect/ec_configurator.cpp \
     $(top_srcdir)/src/em/prov/easyconnect/ec_crypto.cpp \
     $(top_srcdir)/src/em/prov/easyconnect/ec_ctrl_configurator.cpp \
     $(top_srcdir)/src/em/prov/easyconnect/ec_enrollee.cpp \
     $(top_srcdir)/src/em/prov/easyconnect/ec_manager.cpp \
     $(top_srcdir)/src/em/prov/easyconnect/ec_pa_configurator.cpp \
     $(top_srcdir)/src/em/prov/easyconnect/ec_util.cpp \
     $(top_srcdir)/src/em/prov/easyconnect/ec_1905_encrypt_layer.cpp \
     $(top_srcdir)/src/em/prov/em_provisioning.cpp \
     $(top_srcdir)/src/em/disc/em_discovery.cpp \
     $(top_srcdir)/src/em/channel/em_channel.cpp  \
     $(top_srcdir)/src/em/capability/em_capability.cpp \
     $(top_srcdir)/src/em/metrics/em_metrics.cpp \
     $(top_srcdir)/src/em/em_vendor.cpp \
     $(top_srcdir)/src/em/em_eth.cpp \
     $(top_srcdir)/src/em/steering/em_steering.cpp \
     $(top_srcdir)/src/em/policy_cfg/em_policy_cfg.cpp \
     $(top_srcdir)/src/em/crypto/em_crypto.cpp \
     $(top_srcdir)/src/cmd/em_cmd_ap_cap.cpp \
     $(top_srcdir)/src/cmd/em_cmd_cfg_renew.cpp \
     $(top_srcdir)/src/cmd/em_cmd_channel_pref_query.cpp \
     $(top_srcdir)/src/cmd/em_cmd_client_cap.cpp \
     $(top_srcdir)/src/cmd/em_cmd.cpp \
     $(top_srcdir)/src/cmd/em_cmd_dev_init.cpp \
     $(top_srcdir)/src/cmd/em_cmd_dev_test.cpp \
     $(top_srcdir)/src/cmd/em_cmd_em_config.cpp \
     $(top_srcdir)/src/cmd/em_cmd_exec.cpp \
     $(top_srcdir)/src/cmd/em_cmd_get_channel.cpp \
     $(top_srcdir)/src/cmd/em_cmd_get_device.cpp \
     $(top_srcdir)/src/cmd/em_cmd_get_network.cpp \
     $(top_srcdir)/src/cmd/em_cmd_get_radio.cpp \
     $(top_srcdir)/src/cmd/em_cmd_get_ssid.cpp \
     $(top_srcdir)/src/cmd/em_cmd_onewifi_cb.cpp \
     $(top_srcdir)/src/cmd/em_cmd_op_channel_report.cpp \
     $(top_srcdir)/src/cmd/em_cmd_remove_device.cpp \
     $(top_srcdir)/src/cmd/em_cmd_reset.cpp \
     $(top_srcdir)/src/cmd/em_cmd_scan_channel.cpp \
     $(top_srcdir)/src/cmd/em_cmd_set_channel.cpp \
     $(top_srcdir)/src/cmd/em_cmd_set_policy.cpp \
     $(top_srcdir)/src/cmd/em_cmd_set_radio.cpp \
     $(top_srcdir)/src/cmd/em_cmd_set_ssid.cpp \
     $(top_srcdir)/src/cmd/em_cmd_set_bh_cfg.cpp \
     $(top_srcdir)/src/cmd/em_cmd_sta_assoc.cpp \
     $(top_srcdir)/src/cmd/em_cmd_sta_disassoc.cpp \
     $(top_srcdir)/src/cmd/em_cmd_client_assoc_ctrl_req.cpp \
     $(top_srcdir)/src/cmd/em_cmd_sta_link_metrics.cpp \
     $(top_srcdir)/src/cmd/em_cmd_sta_list.cpp \
     $(top_srcdir)/src/cmd/em_cmd_start_dpp.cpp \
     $(top_srcdir)/src/cmd/em_cmd_sta_steer.cpp \
     $(top_srcdir)/src/cmd/em_cmd_topo_sync.cpp \
     $(top_srcdir)/src/cmd/em_cmd_beacon_query.cpp \
     $(top_srcdir)/src/cmd/em_cmd_mld_reconfig.cpp \
     $(top_srcdir)/src/cmd/em_cmd_get_mld_config.cpp \
     $(top_srcdir)/src/cmd/em_cmd_bsta_cap.cpp \
     $(top_srcdir)/src/cmd/em_cmd_unassoc_sta_query.cpp \
     $(top_srcdir)/src/cmd/em_cmd_backhaul_steer.cpp \
     $(top_srcdir)/src/ctrl/dm_easy_mesh_ctrl.cpp \
     $(top_srcdir)/src/ctrl/em_cmd_ctrl.cpp \
     $(top_srcdir)/src/ctrl/em_ctrl.cpp \
     $(top_srcdir)/src/ctrl/em_network_topo.cpp \
     $(top_srcdir)/src/ctrl/em_dev_test_ctrl.cpp \
     $(top_srcdir)/src/ctrl/tr_181/wfa_data_model/tr_181.cpp \
     $(top_srcdir)/src/ctrl/tr_181/wfa_data_model/tr_181_method.cpp \
     $(top_srcdir)/src/ctrl/tr_181/wfa_data_model/tr_181_helper.cpp\
     $(top_srcdir)/src/db/db_client.cpp \
     $(top_srcdir)/src/db/db_client_local.cpp \
     $(top_srcdir)/src/db/db_client_cloud.cpp \
     $(top_srcdir)/src/db/db_client_none.cpp \
     $(top_srcdir)/src/db/db_column.cpp \
     $(top_srcdir)/src/db/db_easy_mesh.cpp \
     $(top_srcdir)/src/dm/dm_ap_mld.cpp \
     $(top_srcdir)/src/dm/dm_cac_comp.cpp \
     $(top_srcdir)/src/dm/dm_easy_mesh.cpp \
     $(top_srcdir)/src/dm/dm_network.cpp \
     $(top_srcdir)/src/dm/dm_op_class.cpp \
     $(top_srcdir)/src/dm/dm_radio_cap.cpp \
     $(top_srcdir)/src/dm/dm_ssid_2_vid_map.cpp \
     $(top_srcdir)/src/dm/dm_bss.cpp \
     $(top_srcdir)/src/dm/dm_bss_list.cpp \
     $(top_srcdir)/src/dm/dm_bsta_mld.cpp \
     $(top_srcdir)/src/dm/dm_device.cpp \
     $(top_srcdir)/src/dm/dm_device_list.cpp \
     $(top_srcdir)/src/dm/dm_dpp.cpp \
     $(top_srcdir)/src/dm/dm_easy_mesh_list.cpp \
     $(top_srcdir)/src/dm/dm_ieee_1905_security.cpp \
     $(top_srcdir)/src/dm/dm_ieee_1905_security_list.cpp \
     $(top_srcdir)/src/dm/dm_network_list.cpp \
     $(top_srcdir)/src/dm/dm_network_ssid.cpp \
     $(top_srcdir)/src/dm/dm_network_ssid_list.cpp \
     $(top_srcdir)/src/dm/dm_op_class_list.cpp \
     $(top_srcdir)/src/dm/dm_policy.cpp \
     $(top_srcdir)/src/dm/dm_policy_list.cpp \
     $(top_srcdir)/src/dm/dm_radio_cap_list.cpp \
     $(top_srcdir)/src/dm/dm_radio.cpp \
     $(top_srcdir)/src/dm/dm_radio_list.cpp \
     $(top_srcdir)/src/dm/dm_sta.cpp \
     $(top_srcdir)/src/dm/dm_sta_list.cpp \
     $(top_srcdir)/src/dm/dm_tid_to_link.cpp \
     $(top_srcdir)/src/dm/dm_assoc_sta_mld.cpp \
     $(top_srcdir)/src/dm/dm_scan_result.cpp \
     $(top_srcdir)/src/dm/dm_scan_result_list.cpp \
     $(top_srcdir)/src/orch/em_orch.cpp  \
     $(top_srcdir)/src/orch/em_orch_ctrl.cpp \
     $(top_srcdir)/src/util_crypto/aes_siv.c \
     $(top_srcdir)/src/utils/util.cpp \
     $(top_srcdir)/src/utils/timer.cpp
 
 
onewifi_em_ctrl_LDFLAGS = -lm -lpthread -ldl -luuid -lcjson -lssl -lcrypto -lrbus -lsqlite3
if EM_ASAN_CTRL
onewifi_em_ctrl_LDFLAGS += -fsanitize=address -fsanitize=undefined
endif

onewifi_em_ctrl_LDADD = $(top_builddir)/src/al-sap/libalsap.la $(UWM_VENDOR_EXT_OBJECTS)
EXTRA_onewifi_em_ctrl_DEPENDENCIES = $(UWM_VENDOR_EXT_OBJECTS)
$(UWM_VENDOR_EXT_OBJECTS): CXXFLAGS += $(onewifi_em_ctrl_CPPFLAGS) $(onewifi_em_ctrl_CXXFLAGS)
if EM_UNITTEST
onewifi_em_ctrl_test_SOURCES = $(onewifi_em_ctrl_SOURCES) \
	$(top_srcdir)/tests/main.cpp \
	$(top_srcdir)/tests/test_l1_utils.cpp \
	$(top_srcdir)/tests/test_l1_dm_assoc_sta_mld.cpp \
	$(top_srcdir)/tests/test_l1_dm_ap_mld.cpp \
	$(top_srcdir)/tests/test_l1_dm_bsta_mld.cpp \
	$(top_srcdir)/tests/test_l1_dm_cac_comp.cpp \
	$(top_srcdir)/tests/test_l1_dm_device.cpp \
	$(top_srcdir)/tests/test_l1_dm_bss.cpp \
	$(top_srcdir)/tests/test_l1_dm_network_ssid.cpp \
	$(top_srcdir)/tests/test_l1_al_service_data_unit.cpp \
	$(top_srcdir)/tests/test_l1_al_service_exception.cpp \
	$(top_srcdir)/tests/test_l1_dm_ieee_1905_security.cpp \
	$(top_srcdir)/tests/test_l1_dm_policy.cpp \
	$(top_srcdir)/tests/test_l1_em_sm.cpp \
	$(top_srcdir)/tests/test_l1_al_service_registration_request.cpp \
	$(top_srcdir)/tests/test_l1_al_service_registration_response.cpp \
	$(top_srcdir)/tests/test_l1_dm_radio.cpp \
	$(top_srcdir)/tests/test_l1_dm_radio_cap.cpp \
	$(top_srcdir)/tests/test_l1_dm_sta.cpp \
	$(top_srcdir)/tests/test_l1_sta_updates.cpp \
	$(top_srcdir)/tests/test_l1_em_discovery.cpp \
	$(top_srcdir)/tests/test_l1_dm_dpp.cpp \
	$(top_srcdir)/tests/test_l1_dm_tid_to_link.cpp \
	$(top_srcdir)/tests/test_l1_dm_network.cpp \
	$(top_srcdir)/tests/test_l1_dm_op_class.cpp \
	$(top_srcdir)/tests/test_l1_em_onewifi.cpp \
	$(top_srcdir)/tests/test_l1_db_client.cpp \
	$(top_srcdir)/tests/test_l1_em_metrics.cpp \
	$(top_srcdir)/tests/test_l1_em_capability.cpp \
	$(top_srcdir)/tests/test_l1_em_orch.cpp \
	$(top_srcdir)/tests/test_l1_em_provisioning.cpp \
	$(top_srcdir)/tests/test_l1_dm_scan_result.cpp \
	$(top_srcdir)/tests/test_l1_db_column.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_get_network.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_get_radio.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_get_ssid.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_mld_reconfig.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_sta_link_metrics.cpp	\
	$(top_srcdir)/tests/test_l1_em_cmd_beacon_query.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_cfg_renew.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_client_cap.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_get_device.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_get_mld_config.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_op_channel_report.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_remove_device.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_reset.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_scan_channel.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_set_policy.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_set_radio.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_set_ssid.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_sta_assoc.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_sta_list.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_sta_steer.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_start_dpp.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_topo_sync.cpp \
	$(top_srcdir)/tests/test_l1_em_network_topo.cpp \
	$(top_srcdir)/tests/test_l1_bh_reconfiguration.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_bsta_cap.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_onewifi_cb.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_ap_cap.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_channel_pref_query.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_dev_init.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_dev_test.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_em_config.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_get_channel.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_set_channel.cpp\
	$(top_srcdir)/tests/test_l1_em_cmd_sta_disassoc.cpp \
	$(top_srcdir)/tests/test_l1_em_net_node.cpp \
	$(top_srcdir)/tests/test_l1_em_orch_ctrl.cpp \
	$(top_srcdir)/tests/test_l1_em_dev_test_ctrl.cpp \
	$(top_srcdir)/src/al-sap/al_service_utils.cpp \
	$(top_srcdir)/tests/test_l1_al_service_utils.cpp \
	$(top_srcdir)/tests/test_l1_cjson_util.cpp \
	$(top_srcdir)/tests/test_l1_em_msg.cpp \
	$(top_srcdir)/tests/test_l1_timer.cpp \
	$(top_srcdir)/tests/test_l1_util.cpp \
	$(top_srcdir)/src/dm/dm_neighbor.cpp \
	$(top_srcdir)/tests/test_l1_dm_neighbor.cpp \
	$(top_srcdir)/tests/test_l1_ec_1905_encrypt_layer.cpp \
	$(top_srcdir)/tests/test_l1_ec_enrollee.cpp \
	$(top_srcdir)/tests/test_l1_ec_util.cpp \
	$(top_srcdir)/tests/test_l1_dm_easy_mesh.cpp \
	$(top_srcdir)/tests/test_l1_ec_pa_configurator.cpp \
	$(top_srcdir)/tests/test_l1_ec_manager.cpp \
	$(top_srcdir)/src/al-sap/al_service_registration_response.cpp \
	$(top_srcdir)/tests/test_l1_em_ctrl.cpp \
	$(top_srcdir)/tests/test_l1_dm_easy_mesh_list.cpp \
	$(top_srcdir)/tests/test_l1_akms_allowed.cpp \
	$(top_srcdir)/tests/test_l1_dm_bss_encode.cpp \
	$(top_srcdir)/tests/test_l1_em_mgr_create_node.cpp \
	$(top_srcdir)/tests/test_l1_cmd_clientsteer.cpp \
	$(top_srcdir)/tests/test_l1_analyze_remove_device.cpp \
	$(top_srcdir)/tests/test_l1_cmd_steerwifibh.cpp \
	$(top_srcdir)/tests/test_l1_curops_get_inner.cpp \
	$(top_srcdir)/tests/test_l1_get_table_instance.cpp \
	$(top_srcdir)/tests/test_l1_cmd_channelselect.cpp \
	$(top_srcdir)/tests/test_l1_wf6ap_tget_params.cpp \
	$(top_srcdir)/tests/test_l1_radio_get_inner.cpp \
	$(top_srcdir)/tests/test_l1_bstamld_get_inner.cpp \
	$(top_srcdir)/tests/test_l1_cmd_disassociate.cpp \
	$(top_srcdir)/tests/test_l1_em_cmd_backhaul_steer.cpp

onewifi_em_ctrl_test_CPPFLAGS = $(onewifi_em_ctrl_CPPFLAGS) \
                                -I$(PKG_CONFIG_SYSROOT_DIR)$(includedir)/gtest \
                                -DTESTING
onewifi_em_ctrl_test_CXXFLAGS = $(INCLUDEDIRS) -g -DUNIT_TEST -fno-omit-frame-pointer
onewifi_em_ctrl_test_CXXFLAGS += -fsanitize=address -fsanitize=undefined
onewifi_em_ctrl_test_LDFLAGS = -lcjson -lgtest -lgtest_main -lgmock -lpthread -lssl -lcrypto -lm -luuid -lssl -lrbus -lsqlite3 -lstdc++fs
onewifi_em_ctrl_test_LDFLAGS += -fsanitize=address -fsanitize=undefined
onewifi_em_ctrl_test_LDADD = $(onewifi_em_ctrl_LDADD)
EXTRA_onewifi_em_ctrl_test_DEPENDENCIES = $(UWM_VENDOR_EXT_OBJECTS)
endif  # EM_UNITTEST
