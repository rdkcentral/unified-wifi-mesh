#include <array>
#include <cstring>
#include <memory>

#include <gtest/gtest.h>

#include "em_network_topo.h"

extern em_network_topo_t *g_network_topology;

namespace {

class BhReconfigurationChain : public testing::Test {
protected:
    std::array<std::unique_ptr<dm_easy_mesh_t>, 4> models;
    std::unique_ptr<em_network_topo_t> controller;
    std::array<em_network_topo_t *, 3> agents{};
    em_network_topo_t *previous_topology = nullptr;

    void SetUp() override
    {
        previous_topology = g_network_topology;
        for (std::size_t i = 0; i < models.size(); ++i) {
            models[i] = std::make_unique<dm_easy_mesh_t>();
            const mac_address_t mac = {0x02, 0, 0, 0, 0, static_cast<unsigned char>(i)};
            memcpy(models[i]->m_device.m_device_info.intf.mac, mac, sizeof(mac));
        }

        controller = std::make_unique<em_network_topo_t>(models[0].get());
        g_network_topology = controller.get();
        em_network_topo_t *parent = controller.get();
        for (std::size_t i = 0; i < agents.size(); ++i) {
            parent->add_network_topo(models[i + 1].get());
            agents[i] = parent->find_topology(models[i + 1].get());
            ASSERT_NE(agents[i], nullptr);
            parent = agents[i];
        }
        controller->reset_bh_reconfig();
        controller->set_bh_reconfig_active(true);
    }

    void TearDown() override
    {
        for (std::size_t i = agents.size(); i > 0; --i) {
            em_network_topo_t *parent = i == 1 ? controller.get() : agents[i - 2];
            if (agents[i - 1] != nullptr && parent != nullptr) {
                parent->remove(models[i].get());
            }
        }
        g_network_topology = previous_topology;
    }
};

TEST_F(BhReconfigurationChain, ProcessesThreeAgentsLeafFirst)
{
    EXPECT_EQ(controller->get_num_topologies(), 1u);
    EXPECT_EQ(agents[0]->get_num_topologies(), 1u);
    EXPECT_EQ(agents[1]->get_num_topologies(), 1u);
    EXPECT_EQ(agents[2]->get_num_topologies(), 0u);

    for (std::size_t remaining = agents.size(); remaining > 0; --remaining) {
        const std::size_t current = remaining - 1;
        SCOPED_TRACE(testing::Message() << "agent " << current + 1);
        for (std::size_t upstream = 0; upstream < current; ++upstream) {
            EXPECT_FALSE(agents[upstream]->is_bh_reconfig_candidate());
            EXPECT_FALSE(agents[upstream]->is_bh_reconfig_complete());
        }
        EXPECT_TRUE(agents[current]->is_bh_reconfig_candidate());
        EXPECT_FALSE(agents[current]->is_bh_reconfig_complete());

        // Model the controller marking a node after sending its M2+M8.
        agents[current]->set_bh_processed(true);
        EXPECT_TRUE(agents[current]->is_bh_reconfig_complete());
    }
}

TEST_F(BhReconfigurationChain, FailureAtAnyHopBlocksTheChain)
{
    for (std::size_t remaining = agents.size(); remaining > 0; --remaining) {
        const std::size_t failed = remaining - 1;
        SCOPED_TRACE(testing::Message() << "failed agent " << failed + 1);
        controller->reset_bh_reconfig();
        controller->set_bh_reconfig_active(true);
        for (std::size_t downstream = failed + 1; downstream < agents.size(); ++downstream) {
            agents[downstream]->set_bh_processed(true);
        }

        ASSERT_TRUE(agents[failed]->is_bh_reconfig_candidate());
        agents[failed]->mark_bh_reconfig_failed();

        EXPECT_TRUE(controller->is_bh_reconfig_failed());
        EXPECT_FALSE(controller->is_bh_reconfig_active());
        EXPECT_FALSE(agents[failed]->is_bh_reconfig_complete());
        for (auto *agent : agents) {
            EXPECT_FALSE(agent->is_bh_reconfig_candidate());
        }
    }
}

TEST_F(BhReconfigurationChain, RetryClearsPartialProgressAndRestartsAtLeaf)
{
    agents[2]->set_bh_processed(true);
    agents[1]->mark_bh_reconfig_failed();

    controller->reset_bh_reconfig();
    controller->set_bh_reconfig_active(true);

    EXPECT_FALSE(controller->is_bh_reconfig_failed());
    EXPECT_TRUE(controller->is_bh_reconfig_active());
    for (auto *agent : agents) {
        EXPECT_FALSE(agent->is_bh_reconfig_failed());
        EXPECT_FALSE(agent->is_bh_reconfig_complete());
    }
    EXPECT_FALSE(agents[0]->is_bh_reconfig_candidate());
    EXPECT_FALSE(agents[1]->is_bh_reconfig_candidate());
    EXPECT_TRUE(agents[2]->is_bh_reconfig_candidate());

    for (std::size_t remaining = agents.size(); remaining > 0; --remaining) {
        const std::size_t current = remaining - 1;
        EXPECT_TRUE(agents[current]->is_bh_reconfig_candidate());
        agents[current]->set_bh_processed(true);
    }
    for (auto *agent : agents) {
        EXPECT_TRUE(agent->is_bh_reconfig_complete());
    }
}

} // namespace
