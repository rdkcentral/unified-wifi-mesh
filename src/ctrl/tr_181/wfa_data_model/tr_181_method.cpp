/**
 * Copyright 2023 Comcast Cable Communications Management, LLC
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
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "em_ctrl.h"
#include "tr_181.h"
#include "em_fwdnld_input.h"

#include <cstdlib>
#include <cstring>
#include <utility>

bus_error_t tr_181_t::setssid_handler(const char *method_name, bus_data_prop_t *input_data,
    bus_data_prop_t *output_data, void *async_handle)
{
    // Standardize input pointer checks
    if (!input_data || (!input_data->is_data_set && input_data->next_data == NULL)) {
        em_printfout("Invalid input_data or missing input_props");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: missing input_props");
        }
        return bus_error_invalid_input;
    }

    bus_data_prop_t *input_props = input_data;
    bus_data_prop_t *output_props = NULL;

    uint32_t input_count = 0;
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        if (p->is_data_set) {
            input_count++;
        }
    }
    em_printfout("Method='%s' input_len=%u", method_name ? method_name : "(null)", input_count);
    // Log all chained input properties
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        em_printfout("Prop='%s' type=%d len=%u", p->name, p->value.data_type, p->value.raw_data_len);
    }

    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!ctrl) {
        em_printfout("Controller unavailable");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: controller unavailable");
        }
        return bus_error_invalid_input;
    }

    const char *event = method_name ? method_name : DEVICE_WIFI_DATAELEMENTS_NETWORK_SETSSID_CMD;
    bus_error_t rc = ctrl->cmd_setssid(event, input_props, output_data ? &output_props : NULL, async_handle);

    if (output_data && output_props) {
        *output_data = *output_props;
        output_data->ref_count = 1;

        for (bus_data_prop_t *p = output_data->next_data; p; p = p->next_data) {
            p->ref_count = 1;
        }

        free(output_props);
    }

    return rc;
}

bus_error_t tr_181_t::unassocstalinkmetricsquery_handler(const char *method_name, bus_data_prop_t *input_data,
    bus_data_prop_t *output_data, void *async_handle)
{
    // Standardize input pointer checks
    if (!input_data || (!input_data->is_data_set && input_data->next_data == NULL)) {
        em_printfout("Invalid input_data or missing input_props");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: missing input_props");
        }
        return bus_error_invalid_input;
    }

    bus_data_prop_t *input_props = input_data;
    bus_data_prop_t *output_props = NULL;

    uint32_t input_count = 0;
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        if (p->is_data_set) {
            input_count++;
        }
    }
    em_printfout("Method='%s' input_len=%u", method_name ? method_name : "(null)", input_count);
    // Log all chained input properties
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        em_printfout("Prop='%s' type=%d len=%u", p->name, p->value.data_type, p->value.raw_data_len);
    }

    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!ctrl) {
        em_printfout("Controller unavailable");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: controller unavailable");
        }
        return bus_error_invalid_input;
    }

    bus_error_t rc = ctrl->cmd_unassocstalinkmetricsquery(method_name, input_props, output_data ? &output_props : NULL, async_handle);

    if (output_data && output_props) {
        *output_data = *output_props;
        output_data->ref_count = 1;

        for (bus_data_prop_t *p = output_data->next_data; p; p = p->next_data) {
            p->ref_count = 1;
        }

        free(output_props);
    }

    return rc;
}

bus_error_t tr_181_t::steerwifibh_handler(const char *method_name, bus_data_prop_t *input_data,
    bus_data_prop_t *output_data, void *async_handle)
{
    // Standardize input pointer checks
    if (!input_data || (!input_data->is_data_set && input_data->next_data == NULL)) {
        em_printfout("Invalid input_data or missing input_props");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: missing input_props");
        }
        return bus_error_invalid_input;
    }

    bus_data_prop_t *input_props = input_data;
    bus_data_prop_t *output_props = NULL;

    uint32_t input_count = 0;
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        if (p->is_data_set) {
            input_count++;
        }
    }
    em_printfout("Method='%s' input_len=%u", method_name ? method_name : "(null)", input_count);
    // Log all chained input properties
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        em_printfout("Prop='%s' type=%d len=%u", p->name, p->value.data_type, p->value.raw_data_len);
    }

    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!ctrl) {
        em_printfout("Controller unavailable");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: controller unavailable");
        }
        return bus_error_invalid_input;
    }

    bus_error_t rc = ctrl->cmd_steerwifibh(method_name, input_props, output_data ? &output_props : NULL, async_handle);

    if (output_data && output_props) {
        *output_data = *output_props;
        output_data->ref_count = 1;

        for (bus_data_prop_t *p = output_data->next_data; p; p = p->next_data) {
            p->ref_count = 1;
        }

        free(output_props);
    }

    return rc;
}

bus_error_t tr_181_t::channelscan_handler(const char *method_name, bus_data_prop_t *input_data,
    bus_data_prop_t *output_data, void *async_handle)
{
    // Standardize input pointer checks
    if (!input_data || (!input_data->is_data_set && input_data->next_data == NULL)) {
        em_printfout("Invalid input_data or missing input_props");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: missing input_props");
        }
        return bus_error_invalid_input;
    }

    bus_data_prop_t *input_props = input_data;
    bus_data_prop_t *output_props = NULL;

    uint32_t input_count = 0;
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        if (p->is_data_set) {
            input_count++;
        }
    }
    em_printfout("Method='%s' input_len=%u", method_name ? method_name : "(null)", input_count);
    // Log all chained input properties
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        em_printfout("Prop='%s' type=%d len=%u", p->name, p->value.data_type, p->value.raw_data_len);
    }

    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!ctrl) {
        em_printfout("Controller unavailable");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: controller unavailable");
        }
        return bus_error_invalid_input;
    }

    bus_error_t rc = ctrl->cmd_channelscan(method_name, input_props, output_data ? &output_props : NULL, async_handle);

    if (output_data && output_props) {
        *output_data = *output_props;
        output_data->ref_count = 1;

        for (bus_data_prop_t *p = output_data->next_data; p; p = p->next_data) {
            p->ref_count = 1;
        }

        free(output_props);
    }

    return rc;
}

bus_error_t tr_181_t::channelselect_handler(const char *method_name, bus_data_prop_t *input_data,
    bus_data_prop_t *output_data, void *async_handle)
{
    // Standardize input pointer checks
    em_printfout("Entered channelselect_handler");
    if (!input_data || (!input_data->is_data_set && input_data->next_data == NULL)) {
        em_printfout("Invalid input_data or missing input_props");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: missing input_props");
        }
        return bus_error_invalid_input;
    }

    bus_data_prop_t *input_props = input_data;
    bus_data_prop_t *output_props = NULL;

    uint32_t input_count = 0;
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        if (p->is_data_set) {
            input_count++;
        }
    }
    em_printfout("Method='%s' input_len=%u", method_name ? method_name : "(null)", input_count);
    // Log all chained input properties
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        em_printfout("Prop='%s' type=%d len=%u", p->name, p->value.data_type, p->value.raw_data_len);
    }

    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!ctrl) {
        em_printfout("Controller unavailable");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: controller unavailable");
        }
        return bus_error_invalid_input;
    }

    bus_error_t rc = ctrl->cmd_channelselect(method_name, input_props, output_data ? &output_props : NULL, async_handle);

    if (output_data && output_props) {
        *output_data = *output_props;
        output_data->ref_count = 1;

        for (bus_data_prop_t *p = output_data->next_data; p; p = p->next_data) {
            p->ref_count = 1;
        }

        free(output_props);
    }
    em_printfout("Exiting channelselect_handler with rc=%d", rc);

    return rc;
}

bus_error_t tr_181_t::clientassocctrlrequest_handler(const char *method_name, bus_data_prop_t *input_data,
    bus_data_prop_t *output_data, void *async_handle)
{
    // Standardize input pointer checks
    if (!input_data || (!input_data->is_data_set && input_data->next_data == NULL)) {
        em_printfout("Invalid input_data or missing input_props");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: missing input_props");
        }
        return bus_error_invalid_input;
    }

    bus_data_prop_t *input_props = input_data;
    bus_data_prop_t *output_props = NULL;

    uint32_t input_count = 0;
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        if (p->is_data_set) {
            input_count++;
        }
    }
    em_printfout("Method='%s' input_len=%u", method_name ? method_name : "(null)", input_count);
    // Log all chained input properties
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        em_printfout("Prop='%s' type=%d len=%u", p->name, p->value.data_type, p->value.raw_data_len);
    }

    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!ctrl) {
        em_printfout("Controller unavailable");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: controller unavailable");
        }
        return bus_error_invalid_input;
    }

    bus_error_t rc = ctrl->cmd_clientassocctrlrequest(method_name, input_props, output_data ? &output_props : NULL, async_handle);

    if (output_data && output_props) {
        *output_data = *output_props;
        output_data->ref_count = 1;

        for (bus_data_prop_t *p = output_data->next_data; p; p = p->next_data) {
            p->ref_count = 1;
        }

        free(output_props);
    }

    return rc;
}

bus_error_t tr_181_t::clientsteer_handler(const char *method_name, bus_data_prop_t *input_data,
    bus_data_prop_t *output_data, void *async_handle)
{
    // Standardize input pointer checks
    if (!input_data || (!input_data->is_data_set && input_data->next_data == NULL)) {
        em_printfout("Invalid input_data or missing input_props");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: missing input_props");
        }
        return bus_error_invalid_input;
    }

    bus_data_prop_t *input_props = input_data;
    bus_data_prop_t *output_props = NULL;

    uint32_t input_count = 0;
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        if (p->is_data_set) {
            input_count++;
        }
    }
    em_printfout("Method='%s' input_len=%u", method_name ? method_name : "(null)", input_count);
    // Log all chained input properties
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        em_printfout("Prop='%s' type=%d len=%u", p->name, p->value.data_type, p->value.raw_data_len);
    }

    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!ctrl) {
        em_printfout("Controller unavailable");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: controller unavailable");
        }
        return bus_error_invalid_input;
    }

    bus_error_t rc = ctrl->cmd_clientsteer(method_name, input_props, output_data ? &output_props : NULL, async_handle);

    if (output_data && output_props) {
        *output_data = *output_props;
        output_data->ref_count = 1;

        for (bus_data_prop_t *p = output_data->next_data; p; p = p->next_data) {
            p->ref_count = 1;
        }

        free(output_props);
    }

    return rc;
}

bus_error_t tr_181_t::beaconmetricsquery_handler(const char *method_name, bus_data_prop_t *input_data,
    bus_data_prop_t *output_data, void *async_handle)
{
    // Standardize input pointer checks
    if (!input_data || (!input_data->is_data_set && input_data->next_data == NULL)) {
        em_printfout("Invalid input_data or missing input_props");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: missing input_props");
        }
        return bus_error_invalid_input;
    }

    bus_data_prop_t *input_props = input_data;
    bus_data_prop_t *output_props = NULL;

    uint32_t input_count = 0;
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        if (p->is_data_set) {
            input_count++;
        }
    }
    em_printfout("Method='%s' input_len=%u", method_name ? method_name : "(null)", input_count);
    // Log all chained input properties
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        em_printfout("Prop='%s' type=%d len=%u", p->name, p->value.data_type, p->value.raw_data_len);
    }

    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!ctrl) {
        em_printfout("Controller unavailable");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: controller unavailable");
        }
        return bus_error_invalid_input;
    }

    bus_error_t rc = ctrl->cmd_beaconmetricsquery(method_name, input_props, output_data ? &output_props : NULL, async_handle);

    if (output_data && output_props) {
        *output_data = *output_props;
        output_data->ref_count = 1;

        for (bus_data_prop_t *p = output_data->next_data; p; p = p->next_data) {
            p->ref_count = 1;
        }

        free(output_props);
    }

    return rc;
}

bus_error_t tr_181_t::disassociate_handler(const char *method_name, bus_data_prop_t *input_data,
    bus_data_prop_t *output_data, void *async_handle)
{
    // Standardize input pointer checks
    if (!input_data || (!input_data->is_data_set && input_data->next_data == NULL)) {
        em_printfout("Invalid input_data or missing input_props");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: missing input_props");
        }
        return bus_error_invalid_input;
    }

    bus_data_prop_t *input_props = input_data;
    bus_data_prop_t *output_props = NULL;

    uint32_t input_count = 0;
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        if (p->is_data_set) {
            input_count++;
        }
    }
    em_printfout("Method='%s' input_len=%u", method_name ? method_name : "(null)", input_count);
    // Log all chained input properties
    for (bus_data_prop_t *p = input_props; p; p = p->next_data) {
        em_printfout("Prop='%s' type=%d len=%u", p->name, p->value.data_type, p->value.raw_data_len);
    }

    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    if (!ctrl) {
        em_printfout("Controller unavailable");
        if (output_data) {
            tr_181_t::tr181_set_status_output(output_data, "Failure: controller unavailable");
        }
        return bus_error_invalid_input;
    }

    bus_error_t rc = ctrl->cmd_disassociate(method_name, input_props, output_data ? &output_props : NULL, async_handle);

    if (output_data && output_props) {
        *output_data = *output_props;
        output_data->ref_count = 1;

        for (bus_data_prop_t *p = output_data->next_data; p; p = p->next_data) {
            p->ref_count = 1;
        }

        free(output_props);
    }

    return rc;
}

bus_error_t tr_181_t::fwdnld_handler(const char *method_name, bus_data_prop_t *input_data,
    bus_data_prop_t *output_data, void *async_handle)
{
    (void)async_handle;

    if (!method_name || std::strcmp(method_name, UWM_FIRMWARE_DOWNLOAD_METHOD) != 0)
        return bus_error_invalid_method;

    if (!output_data || output_data->is_data_set || output_data->next_data)
        return bus_error_invalid_input;

    em_fwdnld_request_t request;

    const auto rc = em_fwdnld_parse_input(input_data, request);

    if (rc != bus_error_success)
        return rc;

    constexpr char name[] = "Status";
    constexpr char accepted[] = "Accepted";
    constexpr char duplicate[] = "AlreadyAdmitted";

    static_assert(sizeof(name) <= sizeof(output_data->name), "Output name exceeds bus capacity");

    // Allocate before admission: a successful submission must not be followed
    // by an allocation error while constructing the synchronous response.
    void *value = std::malloc(sizeof(duplicate));
    if (!value)
        return bus_error_out_of_resources;

    em_ctrl_t *ctrl = em_ctrl_t::get_em_ctrl_instance();
    const auto admission = ctrl ? ctrl->cmd_fwdnld(std::move(request)) :
        em_fwdnld_admission_t::not_ready;
    if (admission != em_fwdnld_admission_t::accepted && admission != em_fwdnld_admission_t::duplicate) {
        std::free(value);
        if (admission == em_fwdnld_admission_t::conflict)
            return bus_error_invalid_input;
        if (admission == em_fwdnld_admission_t::full)
            return bus_error_out_of_resources;
        return bus_error_general;
    }
    const char *status = admission == em_fwdnld_admission_t::accepted ? accepted : duplicate;
    const auto status_len = admission == em_fwdnld_admission_t::accepted ? sizeof(accepted) : sizeof(duplicate);
    std::memcpy(value, status, status_len);
    std::memcpy(output_data->name, name, sizeof(name));

    output_data->name_len = sizeof(name);
    output_data->value.data_type = bus_data_type_string;
    output_data->value.raw_data.bytes = value;
    output_data->value.raw_data_len = static_cast<unsigned int>(status_len);
    output_data->status = bus_error_success;
    output_data->ref_count = 1;
    output_data->is_data_set = true;

    return bus_error_success;
}
