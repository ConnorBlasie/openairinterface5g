/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

// Section Type 5 reference capture: gen_st5_pcap writes it with the P2 encoders, and test_oru_pcap --st5-reference
// checks the user-group jobs of the O-RU against the same table.
//
// Numerology 1, TDD DDDSU (slot 4 of each 5 is UL). Each UL slot has two Section Type 5 messages, sent one slot early:
//  - eAxC 0x0104, sectionId 1: one 1-layer user group without SE 10
//  - eAxC 0x0100, sectionId 2: a 2-layer user group with SE 10 10b; sectionId 3: a 2-layer user group with SE 10 11b

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "xran_pkt_dmrs_bf_cfg.h"
#include "xran_pkt_ulpi.h"

#define ST5_REF_NUMEROLOGY 1
#define ST5_REF_SLOTS_PER_FRAME 20
#define ST5_REF_SYMS_PER_SLOT 14
#define ST5_REF_NUM_UL_SLOTS 8
#define ST5_REF_GROUPS_PER_SLOT 3
#define ST5_REF_NUM_GROUPS (ST5_REF_NUM_UL_SLOTS * ST5_REF_GROUPS_PER_SLOT)
#define ST5_REF_MAX_LAYERS 2
// test_oru_pcap initial symbol: the first message (UL slot 4) is sent at the start of slot 3
#define ST5_REF_INITIAL_SYMBOL (3 * ST5_REF_SYMS_PER_SLOT)

// eAxC 0x0100 with members 0x0101 to 0x0103, 3 ueId layer bits
static inline xran_dmrs_bf_cfg_t st5_ref_cfg(void)
{
  xran_dmrs_bf_cfg_t cfg = {.mode = XRAN_DMRS_BF_NEQ,
                            .ue_id_layer_bits = 3,
                            .se10_beam_group_type = XRAN_SE10_BGT_11B,
                            .weight_group_size = 12,
                            .continuity_block_prbs = 1,
                            .num_port_lists = 1};
  cfg.port_lists[0] = (xran_dmrs_bf_port_list_t){.representative = 0x0100, .num_members = 3, .members = {0x0101, 0x0102, 0x0103}};
  return cfg;
}

typedef struct {
  // Encoder input
  uint16_t eaxc; // eAxC of the message
  int abs_slot; // absolute slot of the user group
  uint16_t section_id;
  uint16_t ue_id; // section header ueId
  int start_prb;
  int num_prb;
  int num_symbol;
  uint16_t re_mask;
  bool has_se10;
  xran_se10_hdr_t se10;
  xran_se10_port_t port; // the SE 10 port of a 2-layer group
  xran_se24_hdr_t se24;
  int n_layers;
  xran_se24_entry_t entries[ST5_REF_MAX_LAYERS];
  // Expected job, written by hand from the input
  uint16_t want_eaxc[ST5_REF_MAX_LAYERS];
  uint16_t want_ue_id[ST5_REF_MAX_LAYERS];
  xran_se24_entry_t want_dmrs[ST5_REF_MAX_LAYERS];
} st5_ref_group_t;

// A long SE 24 entry: CP-OFDM (entryType 2) or DFT-s-OFDM (entryType 3)
static inline xran_se24_entry_t st5_ref_long_entry(bool dft, int k, int start_prb, int num_prb)
{
  return (xran_se24_entry_t){.entryType = dft ? XRAN_SE24_ENTRY_DFT_S_OFDM : XRAN_SE24_ENTRY_CP_OFDM,
                             .ueIdReset = 1,
                             .dmrsSymbolMask = (uint16_t)(1 << 2 | (k & 1) << 11),
                             .scrambling = (uint16_t)(1000 + k),
                             .nscid = !dft && (k & 2),
                             .firstPrb = start_prb,
                             .lastPrb = start_prb + num_prb - 1,
                             .dType = !dft && (k & 1),
                             .cdmWithoutData = dft ? 0 : 1 + k % 3,
                             .lambda = 0,
                             .lowPaprType = dft ? 1 : 0,
                             .hoppingMode = dft ? k % 3 : 0};
}

// The entry the O-RU must report for a layer of entry e that inherits from long entry from (CUS v16.01 7.7.24.3)
static inline xran_se24_entry_t st5_ref_resolved(xran_se24_entry_t from, const xran_se24_entry_t *e)
{
  if (e->entryType <= XRAN_SE24_ENTRY_INHERIT_RESET) {
    from.dmrsPortNumber = e->dmrsPortNumber;
    from.ueIdReset = e->entryType == XRAN_SE24_ENTRY_INHERIT_RESET;
  }
  if (from.entryType == XRAN_SE24_ENTRY_DFT_S_OFDM) {
    from.dType = 0;
    from.cdmWithoutData = 2;
  }
  return from;
}

// User group g (0 to 2) of UL slot k
static inline st5_ref_group_t st5_ref_group(int k, int g)
{
  const int start_prb[3] = {0, 24, 72};
  const int num_prb[3] = {24, 48, 100};
  st5_ref_group_t r = {.eaxc = g == 0 ? 0x0104 : 0x0100,
                       .abs_slot = 5 * k + 4,
                       .section_id = 1 + g,
                       .ue_id = (uint16_t)((1 + 3 * k + g) << 3),
                       .start_prb = start_prb[g] + k,
                       .num_prb = num_prb[g],
                       .num_symbol = g == 2 ? 12 : 14,
                       .re_mask = 0xFFF, // all ones with SE 24 (7.5.3.5)
                       .has_se10 = g > 0,
                       .se24 = {.ef = 0, .aIpnPerSym = k & 1, .antDmrsSnr = (k >> 1) & 1},
                       .n_layers = g == 0 ? 1 : 2};
  r.entries[0] = st5_ref_long_entry(g == 2 || (g == 0 && (k & 1)), k, r.start_prb, r.num_prb);
  r.want_ue_id[0] = r.ue_id;
  r.want_ue_id[1] = r.ue_id | 1;
  if (g == 0) {
    r.want_eaxc[0] = 0x0104;
  } else if (g == 1) {
    // 10b: the representative, then the first member
    r.se10 = (xran_se10_hdr_t){.ef = 1, .beamGroupType = XRAN_SE10_BGT_10B, .numPortc = 1};
    r.port = (xran_se10_port_t){.id = r.ue_id | 1};
    r.want_eaxc[0] = 0x0100;
    r.want_eaxc[1] = 0x0101;
    r.entries[1] = (xran_se24_entry_t){.entryType = XRAN_SE24_ENTRY_INHERIT_PERSIST, .dmrsPortNumber = 1};
  } else {
    // 11b: portListIndex 3 (0x0102) for the section header ueId, portListIndex 1 (the representative) for the port.
    // eAxC 0x0100 also carries group 1, on other PRBs.
    r.se10 = (xran_se10_hdr_t){.ef = 1, .beamGroupType = XRAN_SE10_BGT_11B, .numPortc = 2, .firstPortListIndex = 3};
    r.port = (xran_se10_port_t){.id = r.ue_id | 1, .portListIndex = 1};
    r.want_eaxc[0] = 0x0102;
    r.want_eaxc[1] = 0x0100;
    r.entries[1] = (xran_se24_entry_t){.entryType = XRAN_SE24_ENTRY_INHERIT_RESET, .dmrsPortNumber = 2};
  }
  for (int l = 0; l < r.n_layers; l++)
    r.want_dmrs[l] = st5_ref_resolved(r.entries[0], &r.entries[l]);
  return r;
}
