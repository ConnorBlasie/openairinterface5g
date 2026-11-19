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

// Port list of the map tests: eAxC 0x0100 with members 0x0101 to 0x010A (portListIndex 2 to 11)
static xran_dmrs_bf_cfg_t map_cfg(void)
{
  xran_dmrs_bf_cfg_t cfg = ref_cfg();
  cfg.num_port_lists = 1;
  cfg.port_lists[0].representative = 0x0100;
  cfg.port_lists[0].num_members = 10;
  for (int m = 0; m < 10; m++)
    cfg.port_lists[0].members[m] = 0x0101 + m;
  return cfg;
}

// Encodes then decodes SE 10, as the O-DU sends it and the O-RU reads it, and maps the result on eAxC 0x0100
static int map_via_wire(const xran_dmrs_bf_cfg_t *cfg,
                        uint16_t section_ue_id,
                        const xran_se10_hdr_t *hdr,
                        const xran_se10_port_t *ports,
                        xran_dmrs_bf_layer_t *layers)
{
  uint8_t buf[512];
  size_t len;
  assert(xran_encode_se10(hdr, ports, buf, sizeof(buf), &len) == XRAN_EXT_OK);
  xran_se10_hdr_t dec_hdr;
  xran_se10_port_t dec_ports[XRAN_SE10_MAX_PORTS];
  assert(xran_decode_se10(buf, len, XRAN_SE10_MAX_PORTS, &dec_hdr, dec_ports) == XRAN_EXT_OK);
  return xran_dmrs_bf_map_layers(cfg, 0x0100, section_ue_id, &dec_hdr, dec_ports, 12, layers);
}

// The (eAxC, ueId) of each UE layer equals the encoder input, for 1, 2, 4 and 8 layers with 10b and 11b
static void test_map_layers(void)
{
  const xran_dmrs_bf_cfg_t cfg = map_cfg();
  const int n_layers[] = {1, 2, 4, 8};
  for (unsigned t = 0; t < sizeof(n_layers) / sizeof(n_layers[0]); t++) {
    const int n = n_layers[t];
    xran_dmrs_bf_layer_t want[8] = {0}, got[12];
    for (int k = 0; k < n; k++)
      want[k].ue_id = 0x20 + k;

    // 10b: layer k is on the k-th member, layer 0 on the representative
    xran_se10_hdr_t hdr = {.beamGroupType = XRAN_SE10_BGT_10B, .numPortc = n - 1};
    xran_se10_port_t ports[8] = {0};
    for (int k = 0; k < n; k++)
      want[k].eaxc = k == 0 ? 0x0100 : 0x0100 + k;
    for (int k = 1; k < n; k++)
      ports[k - 1].id = want[k].ue_id;
    if (n == 1) {
      // No SE 10 for one layer (12.6.1.3.1.3)
      assert(xran_dmrs_bf_map_layers(&cfg, 0x0100, want[0].ue_id, NULL, NULL, 12, got) == 1);
    } else {
      assert(map_via_wire(&cfg, want[0].ue_id, &hdr, ports, got) == n);
    }
    assert(memcmp(got, want, n * sizeof(*want)) == 0);

    // 11b: the layers in reverse port-list order, from the last member down
    hdr = (xran_se10_hdr_t){.beamGroupType = XRAN_SE10_BGT_11B, .numPortc = n, .firstPortListIndex = 11};
    for (int k = 0; k < n; k++) {
      const int index = 11 - k;
      want[k].eaxc = 0x0100 + index - 1;
      if (k > 0)
        ports[k - 1] = (xran_se10_port_t){.id = want[k].ue_id, .portListIndex = index};
    }
    assert(map_via_wire(&cfg, want[0].ue_id, &hdr, ports, got) == n);
    assert(memcmp(got, want, n * sizeof(*want)) == 0);
  }

  // A ueId of 0x7FFF is not scheduled (7.7.10.1): 10b with the second member skipped
  const xran_se10_hdr_t hdr = {.beamGroupType = XRAN_SE10_BGT_10B, .numPortc = 3};
  const xran_se10_port_t ports[3] = {{.id = 5}, {.id = 0x7FFF}, {.id = 7}};
  xran_dmrs_bf_layer_t got[12];
  assert(map_via_wire(&cfg, 4, &hdr, ports, got) == 3);
  const xran_dmrs_bf_layer_t want[3] = {{0x0100, 4}, {0x0101, 5}, {0x0103, 7}};
  assert(memcmp(got, want, sizeof(want)) == 0);

  // A section without SE 10 needs no port list
  xran_dmrs_bf_cfg_t no_lists = cfg;
  no_lists.num_port_lists = 0;
  assert(xran_dmrs_bf_map_layers(&no_lists, 0x0300, 4, NULL, NULL, 12, got) == 1);
  assert(got[0].eaxc == 0x0300 && got[0].ue_id == 4);
}

// Each SE 10 that doesn't fit the port lists gives its error
static void test_map_errors(void)
{
  const xran_dmrs_bf_cfg_t cfg = map_cfg();
  xran_dmrs_bf_layer_t got[12];
  xran_se10_port_t ports[XRAN_SE10_MAX_PORTS] = {{.id = 1, .portListIndex = 2}, {.id = 2, .portListIndex = 3}};
  xran_se10_hdr_t hdr = {.beamGroupType = XRAN_SE10_BGT_10B, .numPortc = 2};
  assert(xran_dmrs_bf_map_layers(&cfg, 0x0200, 0, &hdr, ports, 12, got) == XRAN_DMRS_BF_MAP_ERR_PORT_LIST);
  for (uint8_t bgt = XRAN_SE10_BGT_00B; bgt <= XRAN_SE10_BGT_01B; bgt++) {
    hdr.beamGroupType = bgt;
    assert(xran_dmrs_bf_map_layers(&cfg, 0x0100, 0, &hdr, ports, 12, got) == XRAN_DMRS_BF_MAP_ERR_BEAM_GROUP_TYPE);
  }
  hdr = (xran_se10_hdr_t){.beamGroupType = XRAN_SE10_BGT_10B, .numPortc = 11};
  assert(xran_dmrs_bf_map_layers(&cfg, 0x0100, 0, &hdr, ports, 12, got) == XRAN_DMRS_BF_MAP_ERR_NUM_PORTC);
  hdr.numPortc = 10; // all members: 11 layers
  assert(xran_dmrs_bf_map_layers(&cfg, 0x0100, 0, &hdr, ports, 10, got) == XRAN_DMRS_BF_MAP_ERR_TOO_MANY);

  hdr = (xran_se10_hdr_t){.beamGroupType = XRAN_SE10_BGT_11B, .numPortc = 3, .firstPortListIndex = 12};
  assert(xran_dmrs_bf_map_layers(&cfg, 0x0100, 0, &hdr, ports, 12, got) == XRAN_DMRS_BF_MAP_ERR_PORT_LIST_INDEX);
  hdr.firstPortListIndex = 1;
  ports[1].portListIndex = 0; // reserved
  assert(xran_dmrs_bf_map_layers(&cfg, 0x0100, 0, &hdr, ports, 12, got) == XRAN_DMRS_BF_MAP_ERR_PORT_LIST_INDEX);
  ports[1].portListIndex = 2; // the same eAxC as ports[0]
  assert(xran_dmrs_bf_map_layers(&cfg, 0x0100, 0, &hdr, ports, 12, got) == XRAN_DMRS_BF_MAP_ERR_DUP_EAXC);
  ports[1].portListIndex = 1; // the same eAxC as the section header
  assert(xran_dmrs_bf_map_layers(&cfg, 0x0100, 0, &hdr, ports, 12, got) == XRAN_DMRS_BF_MAP_ERR_DUP_EAXC);
}

// Inherit entries take the last preceding entryType 2 or 3 entry, with their own dmrsPortNumber and the ueIdReset of
// their entryType. entryType 3 gets dType 0 and cdmWithoutData 2 (CUS v16.01 7.7.24.3).
static void test_resolve_se24(void)
{
  const xran_se24_entry_t cp = {.entryType = XRAN_SE24_ENTRY_CP_OFDM,
                                .dmrsPortNumber = 0,
                                .ueIdReset = 1,
                                .dmrsSymbolMask = 0x0804,
                                .scrambling = 0x1234,
                                .nscid = 1,
                                .firstPrb = 10,
                                .lastPrb = 20,
                                .dType = 1,
                                .cdmWithoutData = 3,
                                .lambda = 1};
  const xran_se24_entry_t dft = {.entryType = XRAN_SE24_ENTRY_DFT_S_OFDM,
                                 .dmrsPortNumber = 2,
                                 .ueIdReset = 0,
                                 .dmrsSymbolMask = 0x0004,
                                 .scrambling = 77,
                                 .firstPrb = 30,
                                 .lastPrb = 40,
                                 .lowPaprType = 1,
                                 .hoppingMode = 2};
  const xran_se24_entry_t in[5] = {
      cp,
      {.entryType = XRAN_SE24_ENTRY_INHERIT_PERSIST, .dmrsPortNumber = 1},
      dft,
      {.entryType = XRAN_SE24_ENTRY_INHERIT_RESET, .dmrsPortNumber = 3},
      {.entryType = XRAN_SE24_ENTRY_INHERIT_PERSIST, .dmrsPortNumber = 4},
  };
  xran_se24_entry_t want[5] = {cp, cp, dft, dft, dft};
  want[1].dmrsPortNumber = 1;
  want[1].ueIdReset = 0;
  for (int i = 2; i < 5; i++) {
    want[i].dType = 0;
    want[i].cdmWithoutData = 2;
  }
  want[3].dmrsPortNumber = 3;
  want[3].ueIdReset = 1;
  want[4].dmrsPortNumber = 4;
  want[4].ueIdReset = 0;
  xran_se24_entry_t out[5];
  memset(out, 0xA5, sizeof(out));
  xran_dmrs_bf_resolve_se24(in, 5, out);
  for (int i = 0; i < 5; i++) {
    const xran_se24_entry_t *a = &out[i], *b = &want[i];
    assert(a->entryType == b->entryType && a->dmrsPortNumber == b->dmrsPortNumber && a->ueIdReset == b->ueIdReset);
    assert(a->dmrsSymbolMask == b->dmrsSymbolMask && a->scrambling == b->scrambling && a->nscid == b->nscid);
    assert(a->firstPrb == b->firstPrb && a->lastPrb == b->lastPrb);
    assert(a->dType == b->dType && a->cdmWithoutData == b->cdmWithoutData && a->lambda == b->lambda);
    assert(a->lowPaprType == b->lowPaprType && a->hoppingMode == b->hoppingMode);
  }
}

int main(void)
{
  test_hash_reference();
  test_hash_changes();
  test_check();
  test_map_layers();
  test_map_errors();
  test_resolve_se24();
  printf("test_xran_pkt_dmrs_bf_cfg passed\n");
  return 0;
}
