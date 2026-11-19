/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

#include "xran_pkt_dmrs_bf_cfg.h"
#include "xran_pkt_ulpi.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

// NEQ, 3 layer bits, 10b, per-PRB weights, B = 1 PRB, Point A 266 PRBs below PRB 0;
// eAxC 0 with members 1 to 3, eAxC 0x0104 with member 0x0105
static xran_dmrs_bf_cfg_t ref_cfg(void)
{
  xran_dmrs_bf_cfg_t cfg = {.mode = XRAN_DMRS_BF_NEQ,
                            .ue_id_layer_bits = 3,
                            .se10_beam_group_type = XRAN_SE10_BGT_10B,
                            .weight_group_size = 12,
                            .continuity_block_prbs = 1,
                            .point_a_offset_prbs = 0x010A,
                            .num_port_lists = 2};
  cfg.port_lists[0] = (xran_dmrs_bf_port_list_t){.representative = 0, .num_members = 3, .members = {1, 2, 3}};
  cfg.port_lists[1] = (xran_dmrs_bf_port_list_t){.representative = 0x0104, .num_members = 1, .members = {0x0105}};
  return cfg;
}

static void expect_wrong(const xran_dmrs_bf_cfg_t *cfg, const char *name)
{
  const char *got = xran_dmrs_bf_cfg_check(cfg);
  assert(got != NULL && strcmp(got, name) == 0);
}

// The O-DU and the O-RU compare this hash in their logs. The expected value is FNV-1a of the bytes
// 01 03 02 000c 0001 010a 02 | 0000 03 0001 0002 0003 | 0104 01 0105, computed outside OAI.
static void test_hash_reference(void)
{
  const xran_dmrs_bf_cfg_t cfg = ref_cfg();
  assert(xran_dmrs_bf_cfg_check(&cfg) == NULL);
  assert(xran_dmrs_bf_cfg_hash(&cfg) == 0x6ee53d64);

  // Unused port list entries are not hashed
  xran_dmrs_bf_cfg_t junk = cfg;
  junk.port_lists[0].members[5] = 0x7777;
  junk.port_lists[5].representative = 0x7777;
  assert(xran_dmrs_bf_cfg_hash(&junk) == 0x6ee53d64);
}

// A change of any one value changes the hash
static void test_hash_changes(void)
{
  const xran_dmrs_bf_cfg_t ref = ref_cfg();
  const uint32_t h = xran_dmrs_bf_cfg_hash(&ref);
  xran_dmrs_bf_cfg_t c[10];
  for (int i = 0; i < 10; i++)
    c[i] = ref;
  c[0].mode = XRAN_DMRS_BF_EQ;
  c[1].ue_id_layer_bits = 2;
  c[2].se10_beam_group_type = XRAN_SE10_BGT_11B;
  c[3].weight_group_size = 4;
  c[4].continuity_block_prbs = 2;
  c[5].num_port_lists = 1;
  c[6].port_lists[1].representative = 0x0106;
  c[7].port_lists[0].num_members = 2;
  c[8].port_lists[0].members[0] = 3; // same members, other order
  c[8].port_lists[0].members[2] = 1;
  c[9].point_a_offset_prbs = 0x010B;
  for (int i = 0; i < 10; i++) {
    assert(xran_dmrs_bf_cfg_check(&c[i]) == NULL);
    assert(xran_dmrs_bf_cfg_hash(&c[i]) != h);
  }
}

// A wrong value is reported with the name of its parameter
static void test_check(void)
{
  xran_dmrs_bf_cfg_t c = ref_cfg();
  c.mode = 3;
  expect_wrong(&c, "mode");
  // With DMRS-BF off, the other values are not used and not checked: a zero config is valid
  c = (xran_dmrs_bf_cfg_t){.mode = XRAN_DMRS_BF_OFF};
  assert(xran_dmrs_bf_cfg_check(&c) == NULL);
  c = ref_cfg();
  c.ue_id_layer_bits = XRAN_DMRS_BF_MAX_LAYER_BITS + 1;
  expect_wrong(&c, "ue_id_layer_bits");
  c.ue_id_layer_bits = -1;
  expect_wrong(&c, "ue_id_layer_bits");
  c = ref_cfg();
  c.se10_beam_group_type = XRAN_SE10_BGT_01B; // not allowed in Section Type 5
  expect_wrong(&c, "se10_beam_group_type");
  c = ref_cfg();
  c.weight_group_size = 5;
  expect_wrong(&c, "weight_group_size");
  c.weight_group_size = 24;
  expect_wrong(&c, "weight_group_size");
  c.weight_group_size = 0;
  expect_wrong(&c, "weight_group_size");
  c = ref_cfg();
  c.continuity_block_prbs = 0;
  expect_wrong(&c, "continuity_block_prbs");
  c = ref_cfg();
  c.point_a_offset_prbs = -1;
  expect_wrong(&c, "point_a_offset_prbs");
  c.point_a_offset_prbs = XRAN_DMRS_BF_MAX_POINT_A_OFFSET + 1;
  expect_wrong(&c, "point_a_offset_prbs");
  c = ref_cfg();
  c.num_port_lists = XRAN_DMRS_BF_MAX_PORT_LISTS + 1;
  expect_wrong(&c, "port_lists");
  c = ref_cfg();
  c.port_lists[0].num_members = XRAN_DMRS_BF_MAX_MEMBERS + 1;
  expect_wrong(&c, "members");
  c = ref_cfg();
  c.port_lists[0].members[1] = 0; // the representative (12.6.1.2.2 item 2)
  expect_wrong(&c, "members");
  c = ref_cfg();
  c.port_lists[0].members[2] = 1; // twice
  expect_wrong(&c, "members");
  c = ref_cfg();
  c.port_lists[1].representative = 0;
  expect_wrong(&c, "representative");

  // Limits that are valid
  c = ref_cfg();
  c.ue_id_layer_bits = 0;
  c.weight_group_size = 1;
  c.se10_beam_group_type = XRAN_SE10_BGT_11B;
  c.port_lists[0].num_members = 0;
  c.point_a_offset_prbs = 0;
  assert(xran_dmrs_bf_cfg_check(&c) == NULL);
  c.point_a_offset_prbs = XRAN_DMRS_BF_MAX_POINT_A_OFFSET;
  assert(xran_dmrs_bf_cfg_check(&c) == NULL);
  c.num_port_lists = 0;
  assert(xran_dmrs_bf_cfg_check(&c) == NULL);
}

int main(void)
{
  test_hash_reference();
  test_hash_changes();
  test_check();
  printf("test_xran_pkt_dmrs_bf_cfg passed\n");
  return 0;
}
