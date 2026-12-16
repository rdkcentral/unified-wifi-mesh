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

#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <assert.h>
#include "em_base.h"
#include "em_cmd.h"
#include "em_cmd_dev_init.h"
#include "em_orch.h"
#include "em_mgr.h"
#include "util.h"
#define MAX_CMD_DEV_TEST 2

unsigned int em_orch_t::submit_commands(em_cmd_t *pcmd[], unsigned int num)
{
    unsigned int i;
    unsigned int submitted = 0;
    bool submit = true;

    if (pcmd == NULL) {
        return 0;
    }

    for (i = 0; i < num && i < EM_MAX_CMD; i++) {
        // Skip unset slots (analyze_* may return fewer commands than num)
        if (pcmd[i] == NULL) {
            continue;
        }
        if ((submit = pre_process_orch_op(pcmd[i])) == false) {
            // complete the command
            destroy_command(pcmd[i]);
            submit = true;
            continue;
        } else {
            // submit_commands() already preprocessed this descriptor. Bypass
            // submit_command() preprocessing while preserving queue behavior.
            submitted += submit_preprocessed_command(pcmd[i]);
        }
    }	

    //printf("%s:%d: Submitted commands count:%d\n", __func__, __LINE__, submitted);

    return submitted;
}

void em_orch_t::update_stats(em_cmd_t *pcmd)
{
    struct timeval  time_now;
    em_cmd_stats_t *stats;
    unsigned int time = 0;
    em_short_string_t key;

    snprintf(key, sizeof(em_short_string_t), "%d", pcmd->get_type());

    /* Same clock as em_cmd_t::set_start_time() */
    util::monotonic_now(&time_now);
    stats = static_cast<em_cmd_stats_t *>(hash_map_get(m_cmd_map, key));
    assert(stats != NULL);
    time = static_cast<unsigned int>(time_now.tv_sec - pcmd->m_start_time.tv_sec);
    if (stats->time < time) {
        stats->time = time;
    }

    //printf("%s:%d: Cmd execution time spent: %d senconds\n", __func__, __LINE__, stats->time);
}

void em_orch_t::pop_stats(em_cmd_t *pcmd)
{
    em_short_string_t key;
    em_cmd_stats_t *stats;

    snprintf(key, sizeof(em_short_string_t), "%d", pcmd->get_type());
    stats = static_cast<em_cmd_stats_t *>(hash_map_get(m_cmd_map, key));
    if (stats == NULL) {
        return;
    }


    stats->count--;
    if (stats->count == 0) {
        hash_map_remove(m_cmd_map, key);
        free(stats);
    }
}

void em_orch_t::push_stats(em_cmd_t *pcmd)
{
    em_short_string_t key;
    em_cmd_stats_t *stats;

    snprintf(key, sizeof(em_short_string_t), "%d", pcmd->get_type());
    stats = static_cast<em_cmd_stats_t *>(hash_map_get(m_cmd_map, key));
    if (stats == NULL) {
        stats = static_cast<em_cmd_stats_t *>(malloc(sizeof(em_cmd_stats_t)));
        memset(stats, 0, sizeof(em_cmd_stats_t));
        stats->type = pcmd->get_type();
        hash_map_put(m_cmd_map, strdup(key), stats);
    }	

    stats->count++;
}

// Helper to reset elapsed time for a specific command type
void em_orch_t::reset_cmd_time(hash_map_t *cmd_map, em_cmd_type_t type)
{
    em_short_string_t key;
    em_cmd_stats_t *stats;

    snprintf(key, sizeof(em_short_string_t), "%d", type);
    stats = static_cast<em_cmd_stats_t *>(hash_map_get(cmd_map, key));
    if (stats != NULL) {
        stats->time = 0;
    }
}

bool em_orch_t::submit_command(em_cmd_t *pcmd)
{
    // Direct callers do not pass through submit_commands(), so this command
    // must be preprocessed before candidate construction.
    // Pre-process the submit orch op (e.g. update DB with new SSIDs)
    // before building candidates, so the data model is up-to-date when
    // create_encrypted_settings reads network SSID info for M8.
    if (pre_process_orch_op(pcmd) == false) {
        destroy_command(pcmd);
        return false;
    }

    // Also process any remaining non-submit orch ops (e.g. net_ssid_update)
    // that would otherwise never execute in the single-command path.
    {
        unsigned int saved_idx = pcmd->get_orch_op_index();
        for (unsigned int i = saved_idx + 1; i < pcmd->m_num_orch_desc; i++) {
            pcmd->m_orch_op_idx = i;
            if (pcmd->get_orch_submit() == false) {
                pre_process_orch_op(pcmd);
            }
        }
        pcmd->m_orch_op_idx = saved_idx;
    }

    return submit_preprocessed_command(pcmd);
}

bool em_orch_t::submit_preprocessed_command(em_cmd_t *pcmd)
{
    bool submitted = false;

    // The caller has already preprocessed this descriptor. Keep candidate
    // construction and queueing identical for batch and direct submissions.
    if (build_candidates(pcmd) == 0) {
        on_no_candidates(pcmd);
        destroy_command(pcmd);
    } else {
        queue_push(m_pending, pcmd);
        push_stats(pcmd);
        submitted = true;
    }

    return submitted;
}

void em_orch_t::destroy_command(em_cmd_t *pcmd)
{
    unsigned int count;
	em_t *em;

    // remove candidates from queue
    while ((count = queue_count(pcmd->m_em_candidates)) != 0) {
        em = static_cast<em_t *>(queue_remove(pcmd->m_em_candidates, count - 1));
		em->clear_cmd();	
    }	

    pcmd->deinit();

    delete pcmd;
}

void em_orch_t::cancel_command(em_cmd_type_t type, std::vector<em_t*> &em_radios)
{
    int i, j;
    em_cmd_t *pcmd;
    em_t *em;
    mac_addr_str_t      mac_str;

    for (i = static_cast<int>(queue_count(m_pending)) - 1; i >= 0; i--) {
        pcmd = static_cast<em_cmd_t *>(queue_peek(m_pending, static_cast<unsigned int>(i)));
        if (pcmd->m_type == type) {
            for (j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
                em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
                for (auto &cur_em : em_radios) {
                    if (cur_em == em) {
                        queue_remove(pcmd->m_em_candidates, static_cast<unsigned int>(j));
                        break;
                    }
                }
            }
            if (queue_count(pcmd->m_em_candidates) == 0){
                queue_remove(m_pending, static_cast<unsigned int>(i));
                pop_stats(pcmd);
                destroy_command(pcmd);
            }
        }
    }

    for (i = static_cast<int>(queue_count(m_active)) - 1; i >= 0; i--) {
        pcmd = static_cast<em_cmd_t *>(queue_peek(m_active, static_cast<unsigned int>(i)));
        if (pcmd->m_type == type) {
            for (j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
                em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
                for (auto &cur_em : em_radios){
                    if (cur_em == em) {
                        dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                        em_printfout("Setting em:%s State set to cancel", mac_str);
                        pre_process_cancel(pcmd, em);
                        em->set_orch_state(em_orch_state_cancel);
                    }
                }
            }
        }
    }

    reset_cmd_time(m_cmd_map, type);
}

void em_orch_t::remove_em_config_cmd_for_em(unsigned char *radio_mac)
{
    em_cmd_t       *pcmd = NULL;
    em_t           *em = NULL;
    mac_addr_str_t  mac_str;

    for (int i = static_cast<int>(queue_count(m_pending)) - 1; i >= 0; i--) {
        pcmd = static_cast<em_cmd_t *>(queue_peek(m_pending, static_cast<unsigned int>(i)));
        if (pcmd->m_type == em_cmd_type_em_config) {
            for (int j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
                em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
                if (memcmp(radio_mac, em->get_radio_interface_mac(), sizeof(mac_address_t)) == 0) {
                    dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                    printf("%s:%d: Removing em:%s from command type:%s\n", __func__, __LINE__, mac_str, em_cmd_t::get_cmd_type_str(em_cmd_type_em_config));
                    queue_remove(pcmd->m_em_candidates, static_cast<unsigned int>(j));
                    break;
                }
            }
            if (queue_count(pcmd->m_em_candidates) == 0) {
                queue_remove(m_pending, static_cast<unsigned int>(i));
                pop_stats(pcmd);
                destroy_command(pcmd);
            }
        }
    }

    for (int i = static_cast<int>(queue_count(m_active)) - 1; i >= 0; i--) {
        pcmd = static_cast<em_cmd_t *>(queue_peek(m_active, static_cast<unsigned int>(i)));
        if (pcmd->m_type == em_cmd_type_em_config) {
            for (int j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
                em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
                if (memcmp(radio_mac, em->get_radio_interface_mac(), sizeof(mac_address_t)) == 0) {
                    dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                    em_printfout("Setting em:%s State set to cancel", mac_str);
                    // pre_process_cancel(pcmd, em);
                    em->set_state(em_state_ctrl_unconfigured);
                    em->set_topo_query_tx_count(0);
                    em->set_channel_pref_query_tx_count(0);
                    em->set_cap_query_tx_count(0);
                    em->set_orch_state(em_orch_state_cancel);
                }
            }
        }
    }

    // reset the elapsed time for the command type to avoid triggering timeouts for cancelled commands.
    reset_cmd_time(m_cmd_map, em_cmd_type_em_config);
}

void em_orch_t::cancel_command(em_cmd_type_t type) 
{
    int i, j;
    em_cmd_t *pcmd;
    em_t *em;
    mac_addr_str_t	mac_str;

    // first go through the pending queue and remove the commnands
    for (i = static_cast<int>(queue_count(m_pending)) - 1; i >= 0; i--) {
        pcmd = static_cast<em_cmd_t *>(queue_peek(m_pending, static_cast<unsigned int>(i))); 
        if (pcmd->m_type == type) {
            for (j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
                if (type == em_cmd_type_set_bh_cfg) {
                    em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
                    pre_process_cancel(pcmd, em);
                }
                queue_remove(pcmd->m_em_candidates, static_cast<unsigned int>(j));
            }

            queue_remove(m_pending, static_cast<unsigned int>(i));
            pop_stats(pcmd);
            destroy_command(pcmd);
        }   
    } 
    // go though active queue and finish the commands
    for (i = static_cast<int>(queue_count(m_active)) - 1; i >= 0; i--) {
        pcmd = static_cast<em_cmd_t *>(queue_peek(m_active, static_cast<unsigned int>(i)));
        if (pcmd->m_type == type) {
            for (j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
                em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
                dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                em_printfout("Setting em:%s State set to cancel", mac_str);
                pre_process_cancel(pcmd, em);
                em->set_orch_state(em_orch_state_cancel);
            }
        }
    }
}

void em_orch_t::cancel_active_command(em_cmd_type_t type)
{
    int i, j;
    em_cmd_t *pcmd;
    em_t *em;

    for (i = static_cast<int>(queue_count(m_active)) - 1; i >= 0; i--) {
        pcmd = static_cast<em_cmd_t *>(queue_peek(m_active, static_cast<unsigned int>(i)));
        if (pcmd->m_type != type) {
            continue;
        }
        for (j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
            em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
            em_printfout("Setting em:%s State set to cancel", util::mac_to_string(em->get_radio_interface_mac()).c_str());
            pre_process_cancel(pcmd, em);
            em->set_orch_state(em_orch_state_cancel);
        }
    }

    // the elapsed time is kept per command type, queued commands start from zero
    reset_cmd_time(m_cmd_map, type);
}

bool em_orch_t::orchestrate(em_cmd_t *pcmd, em_t *em)
{
    bool done = false;
    em_orch_state_t orch_state;
    mac_addr_str_t	mac_str;

    orch_state = em->get_orch_state();

    dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);

    if (orch_state == em_orch_state_pending) {
        if (is_em_ready_for_orch_exec(pcmd, em) == true) {
            // ask em to execute the command
            // em_printfout("%s:%d: Start orchestartion:%s(%s), em state:%s\n", __func__, __LINE__, 
			// 		em_cmd_t::get_orch_op_str(pcmd->get_orch_op()), em_cmd_t::get_cmd_type_str(pcmd->m_type), 
			// 		em_t::state_2_str(em->get_state()));
            em->orch_execute(pcmd);
        } else {
            // em_printfout("%s:%d: skipping orchestration:%s(%s) because of incorrect state, state:%s\n", __func__, __LINE__, 
			// 		em_cmd_t::get_orch_op_str(pcmd->get_orch_op()), em_cmd_t::get_cmd_type_str(pcmd->m_type), 
			// 		em_t::state_2_str(em->get_state()));
            update_stats(pcmd);
            orch_transient(pcmd, em);
        }

    } else if (orch_state == em_orch_state_progress) {
        if (is_em_ready_for_orch_fini(pcmd, em) == true) {
            em->set_orch_state(em_orch_state_fini);
        } else {
            update_stats(pcmd);
            orch_transient(pcmd, em);
        }

    } else if (orch_state == em_orch_state_fini) {
        // em_printfout("em:%s Detected in fini state", mac_str);
        done = true;
    }

    return done;
}

bool em_orch_t::eligible_for_active(em_cmd_t *pcmd)
{
    signed int i;
    bool eligible = true;
    em_t *em;

    for (i = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; i >= 0; i--) {
        em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(i)));
	if (em != NULL) {
		if (em->get_orch_state() != em_orch_state_idle) {
			eligible = false;
			break;
		}
        }
    }

    return eligible;
}

bool em_orch_t::is_cmd_in_progress_by_radio(em_bus_event_t *evt)
{
	em_cmd_stats_t *stats;
	em_short_string_t key;
	em_cmd_type_t		type;
	em_bus_event_type_cfg_renew_params_t *raw;
	mac_address_t mac;
	mac_addr_str_t mac_str, radio_mac;
	em_cmd_t *pcmd;
	em_t *em;
	signed int i, j;

	type = em_cmd_t::bus_2_cmd_type(evt->type);

	snprintf(key, sizeof(em_short_string_t), "%d", type);

	raw = reinterpret_cast<em_bus_event_type_cfg_renew_params_t *>(evt->u.raw_buff);
	memcpy(mac, raw->radio, sizeof(mac_address_t));
	dm_easy_mesh_t::macbytes_to_string(mac, radio_mac);
	if ((stats = static_cast<em_cmd_stats_t *>(hash_map_get(m_cmd_map, key))) != NULL) {
	   em_printfout("Command of type: %s and cmd: %s actively executing", em_cmd_t::get_bus_event_type_str(evt->type), em_cmd_t::get_cmd_type_str(type));
		// Go through the pending queue and check if radio mac match
		for (i = static_cast<int>(queue_count(m_pending)) - 1; i >= 0; i--) {
			pcmd = static_cast<em_cmd_t *>(queue_peek(m_pending, static_cast<unsigned int>(i)));
			if (pcmd->m_type == type) {
				for (j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
					em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
					dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);

					if (memcmp(mac, em->get_radio_interface_mac(), sizeof(mac_address_t)) == 0) {
						dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                        em_printfout("Command of type: %s and cmd: %s actively executing for %s",
                            em_cmd_t::get_bus_event_type_str(evt->type), em_cmd_t::get_cmd_type_str(type), mac_str);
						return true;
					}
				}
			}
		}
		// go though active queue and check if radio mac match
		for (i = static_cast<int>(queue_count(m_active)) - 1; i >= 0; i--) {
			pcmd = static_cast<em_cmd_t *>(queue_peek(m_active, static_cast<unsigned int>(i)));
			if (pcmd->m_type == type) {
				for (j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
					em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
					dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
					if (memcmp(mac, em->get_radio_interface_mac(), sizeof(mac_addr_t)) == 0) {
						dm_easy_mesh_t::macbytes_to_string(em->get_radio_interface_mac(), mac_str);
                        em_printfout("Command of type: %d and cmd : %s, actively executing for %s",
                            em_cmd_t::get_bus_event_type_str(evt->type), em_cmd_t::get_cmd_type_str(type), mac_str);
						return true;
					}
				}
			}
		}
	}

	return false;
}

bool em_orch_t::is_cmd_in_progress_by_type(em_bus_event_t *evt)
{
    em_cmd_stats_t *stats;
    em_short_string_t key;
    em_cmd_type_t		type;
    em_cmd_t *pcmd;
    signed int i = 0;

    type = em_cmd_t::bus_2_cmd_type(evt->type);
    snprintf(key, sizeof(em_short_string_t), "%d", type);

    em_printfout("is_cmd_in_progress_by_type: Checking for command type: %s", em_cmd_t::get_cmd_type_str(type));
    stats = static_cast<em_cmd_stats_t *>(hash_map_get(m_cmd_map, key));
    if (stats != NULL) {
        em_printfout("Command of type: %s and cmd: %s actively executing", em_cmd_t::get_bus_event_type_str(evt->type), em_cmd_t::get_cmd_type_str(type));
        // Go through the pending queue and check if radio mac match
        for (i = static_cast<int>(queue_count(m_pending)) - 1; i >= 0; i--) {
            pcmd = static_cast<em_cmd_t *>(queue_peek(m_pending, static_cast<unsigned int>(i)));
            if (pcmd->m_type == type) {
                em_printfout("Command of type: %s and cmd: %s actively executing", em_cmd_t::get_bus_event_type_str(evt->type),
                    em_cmd_t::get_cmd_type_str(type));
                return true;
            }
        }
        // go though active queue and check if radio mac match
        for (i = static_cast<int>(queue_count(m_active)) - 1; i >= 0; i--) {
            pcmd = static_cast<em_cmd_t *>(queue_peek(m_active, static_cast<unsigned int>(i)));
            if (pcmd->m_type == type) {
                em_printfout("Command of type: %d and cmd : %s, actively executing",
                    em_cmd_t::get_bus_event_type_str(evt->type), em_cmd_t::get_cmd_type_str(type));
                return true;
            }
        }
    }

    return false;
}

bool em_orch_t::get_dev_test_status()
{
    em_cmd_stats_t *stats;
    em_short_string_t key;
    em_cmd_type_t type[MAX_CMD_DEV_TEST] = {em_cmd_type_cfg_renew, em_cmd_type_set_radio};
    int i = 0;

    for (i = 0; i < MAX_CMD_DEV_TEST; i++) {
        snprintf(key, sizeof(em_short_string_t), "%d", type[i]);

        if ((stats = static_cast<em_cmd_stats_t *>(hash_map_get(m_cmd_map, key))) != NULL) {
            //printf("%s:%d: Command of type: %d actively executing\n", __func__, __LINE__, type);
            return true;
        }

    }

    return false;
}


bool em_orch_t::is_cmd_type_in_progress(em_bus_event_t *evt)
{
    em_cmd_stats_t *stats;
    em_short_string_t key;
    em_cmd_type_t	type;

    if (evt == nullptr) {
        return false;
    }

    type = em_cmd_t::bus_2_cmd_type(evt->type);

    snprintf(key, sizeof(em_short_string_t), "%d", type);

    if ((type == em_cmd_type_cfg_renew )) {
        return is_cmd_in_progress_by_radio(evt);
    } else if ((type == em_cmd_type_em_config) ||
               (type == em_cmd_type_set_policy)) {
        return is_cmd_in_progress_by_type(evt);
    }
    if ((stats = static_cast<em_cmd_stats_t *>(hash_map_get(m_cmd_map, key))) != NULL) {
        //em_printfout("Command of type: %d actively executing", type);
        return true;
    }

    return false;
}

void em_orch_t::handle_timeout()
{
    em_cmd_t *pcmd;
    em_t *em;
    signed int i, j; 
    unsigned int cnt;
    bool eligible_to_move = false;
    bool ret = true;

    // go through pending queue and check if the commands can be moved to active
    for (i = static_cast<int>(queue_count(m_pending)) - 1; i >= 0; i--) {
        pcmd = static_cast<em_cmd_t *>(queue_peek(m_pending, static_cast<unsigned int>(i)));
        if (eligible_for_active(pcmd) == true) {
            queue_remove(m_pending, static_cast<unsigned int>(i));
            //printf("%s:%d: Cmd: %s Orch Type: %s eligible for active\n", __func__, __LINE__, 
                    //pcmd->get_cmd_name(), em_cmd_t::get_orch_op_str(pcmd->get_orch_op()));
            eligible_to_move = true;
            break;			
        }
    }	

    if (eligible_to_move == true) {
        for (i = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; i >= 0; i--) {
            em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(i)));
            em->set_orch_state(em_orch_state_pending);
        }

		// as soon as command is pushed to active start timing
		pcmd->set_start_time();
        queue_push(m_active, pcmd);
    } else {
        if ((cnt = queue_count(m_pending))) {
            pcmd = static_cast<em_cmd_t *>(queue_peek(m_pending, cnt - 1));
            //printf("%s:%d:%d Command in pending but not eligible for active\n", __func__, __LINE__, cnt);
        }
    }


    // go through active queue and check command states
    for (i = static_cast<int>(queue_count(m_active)) - 1; i >= 0; i--) {
        pcmd = static_cast<em_cmd_t *>(queue_peek(m_active, static_cast<unsigned int>(i)));
		//printf("%s:%d: Cmd: %s, em candidates: %d\n", __func__, __LINE__,
					//em_cmd_t::get_cmd_type_str(pcmd->m_type), queue_count(pcmd->m_em_candidates));
        // ret must be evaluated per command; carrying it across commands lets one
        // non-fini command block destruction of every other command in the queue
        ret = true;
        for (j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
            em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
            ret &= orchestrate(pcmd, em);
        }

        if (ret == true) {
            // means the command is in fini sate 
            //printf("%s:%d: Removing and destroying Command type: %s Orchestration: %s because command is in fini state\n", 
                   // __func__, __LINE__, pcmd->get_cmd_name(), em_cmd_t::get_orch_op_str(pcmd->get_orch_op()));
            
            em_cmd_type_t fini_cmd_type = pcmd->m_type;
            em_cmd_t *reonboard_cmd = NULL;

            queue_remove(m_active, static_cast<unsigned int>(i));
            pop_stats(pcmd);
            for (j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1; j >= 0; j--) {
                em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, static_cast<unsigned int>(j)));
                em->set_orch_state(em_orch_state_idle);
                on_em_cmd_fini(pcmd, em);
            }

            // When cfg_renew completes on agent, handle bSTA reconnect if pending.
            // Push mesh STA subdoc to trigger bSTA reconnection with new credentials.
            // Re-onboarding proceeds independently while the parent applies its credentials.
            if (pcmd->m_type == em_cmd_type_cfg_renew) {
                em_t *first_em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates, 0));
                if (first_em != NULL && first_em->get_data_model() != NULL) {
                    first_em->get_data_model()->m_cfg_renew_in_progress = false;
                    
                    if (first_em->get_data_model()->m_bsta_reconnect_pending) {
                        if (first_em->get_mgr() != NULL) {
                            int refresh_result = first_em->get_mgr()->refresh_onewifi_subdoc(
                                "MESH STA CONFIG", webconfig_subdoc_type_mesh_backhaul_sta);
                            if (refresh_result > 0) {
                                first_em->get_data_model()->m_bsta_reconnect_pending = false;
                                if (!first_em->get_data_model()->get_colocated()) {
                                    for (j = static_cast<int>(queue_count(pcmd->m_em_candidates)) - 1;
                                        j >= 0; j--) {
                                        em = static_cast<em_t *>(queue_peek(pcmd->m_em_candidates,
                                            static_cast<unsigned int>(j)));
                                        em->set_state(em_state_agent_unconfigured);
                                    }

                                    // A state change alone cannot drive onboarding:
                                    // destroy_command() clears the completed cfg_renew
                                    // command. Queue the normal submit-side dev_init
                                    // descriptor so an autoconfig search is produced
                                    // after the bSTA reconnect credentials are applied.
                                    reonboard_cmd = new em_cmd_dev_init_t(
                                        pcmd->m_param, *first_em->get_data_model());
                                    reonboard_cmd->set_orch_op_index(1);
                                    em_cmd_ctx_t ctx = {};
                                    ctx.type = dm_orch_type_em_insert;
                                    reonboard_cmd->m_data_model.set_cmd_ctx(&ctx);
                                    em_printfout("SetBhCfg: bSTA reconnect submitted; scheduling extender re-onboarding");
                                }
                            } else {
                                em_printfout("SetBhCfg: failed to submit bSTA reconnect configuration");
                            }
                        }
                    }
                }
            }
            destroy_command(pcmd);
            //em->set_state(em_state_agent_config_complete);

            on_cmd_destroyed(fini_cmd_type);

            // Submit only after the completed cfg_renew has cleared each
            // candidate's current command. This gives re-onboarding ownership
            // of the radios and restarts the normal autoconfig state machine.
            if (reonboard_cmd != NULL && !submit_command(reonboard_cmd)) {
                em_printfout("SetBhCfg: failed to schedule extender re-onboarding");
            }
        }
    }
}

em_orch_t::em_orch_t()
{
    m_pending = queue_create();
    m_active = queue_create();
    m_cmd_map = hash_map_create();
}

em_orch_t::~em_orch_t()
{

}
