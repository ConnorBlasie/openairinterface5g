/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 */

// Writes the Section Type 5 reference capture of st5_pcap_ref.h with the P2 encoders: gen_st5_pcap <out.pcap>

#include <assert.h>
#include <pcap.h>
#include <stdio.h>
#include <string.h>
#include "st5_pcap_ref.h"
#include "xran_pkt_cp.h"

#define ETH_HDR_LEN 14
#define ECPRI_HDR_LEN 8
#define ST5_HDR_LEN 8 // Table 7.4.7-1: common header, udCompHdr, reserved
#define SECTION_LEN 8

static void put_be16(uint8_t *p, uint16_t v)
{
  p[0] = v >> 8;
  p[1] = v & 0xFF;
}

static void put_be32(uint8_t *p, uint32_t v)
{
  put_be16(p, v >> 16);
  put_be16(p + 2, v & 0xFFFF);
}

// Section fields of Table 7.4.7-1: sectionId, rb, symInc, startPrbc, numPrbc, reMask, numSymbol, ef, ueId
static size_t put_section(uint8_t *p, const st5_ref_group_t *r)
{
  put_be32(p, (uint32_t)r->section_id << 20 | (uint32_t)r->start_prb << 8 | r->num_prb);
  put_be32(p + 4, (uint32_t)r->re_mask << 20 | (uint32_t)r->num_symbol << 16 | 1u << 15 | r->ue_id);
  return SECTION_LEN;
}

static size_t put_extensions(uint8_t *p, size_t avail, const st5_ref_group_t *r)
{
  size_t len = 0;
  if (r->has_se10)
    assert(xran_encode_se10(&r->se10, &r->port, p, avail, &len) == XRAN_EXT_OK);
  size_t se24_len;
  assert(xran_encode_se24(&r->se24, r->entries, r->n_layers, p + len, avail - len, &se24_len) == XRAN_EXT_OK);
  return len + se24_len;
}

// One UL Section Type 5 message on eAxC eaxc with the n user groups of groups, all in one slot
static void dump_message(pcap_dumper_t *d, const st5_ref_group_t *groups, int n, uint8_t seq_id)
{
  uint8_t pkt[1500] = {0};
  const st5_ref_group_t *r0 = &groups[0];
  put_be16(pkt + 12, 0xAEFE);
  uint8_t *ecpri = pkt + ETH_HDR_LEN;
  ecpri[0] = 1 << 4; // revision 1
  ecpri[1] = 2; // eCPRI message type 2: real-time control data
  put_be16(ecpri + 4, r0->eaxc);
  ecpri[6] = seq_id;
  ecpri[7] = 0x80; // E bit: last (only) eCPRI message of the C-Plane message
  uint8_t *app = ecpri + ECPRI_HDR_LEN;
  const int frame = r0->abs_slot / ST5_REF_SLOTS_PER_FRAME;
  const int slot = r0->abs_slot % ST5_REF_SLOTS_PER_FRAME;
  const int slots_per_subframe = 1 << ST5_REF_NUMEROLOGY;
  // dataDirection 0 (UL), payloadVer 1, filterIndex 0, frameId, subframeId, slotId, startSymbolId 0
  put_be32(app,
           1u << 28 | (uint32_t)(frame & 0xFF) << 16 | (uint32_t)(slot / slots_per_subframe) << 12
               | (uint32_t)(slot % slots_per_subframe) << 6);
  app[4] = n;
  app[5] = XRAN_CP_SECTIONTYPE_5;
  uint8_t *p = app + ST5_HDR_LEN;
  const uint8_t *end = pkt + sizeof(pkt);
  for (int i = 0; i < n; i++) {
    p += put_section(p, &groups[i]);
    p += put_extensions(p, end - p, &groups[i]);
  }
  put_be16(ecpri + 2, p - ecpri - 4);

  // Sent at the start of the slot before the user groups
  const double sym_s = 1e-3 / ((1 << ST5_REF_NUMEROLOGY) * ST5_REF_SYMS_PER_SLOT);
  const double t = ((r0->abs_slot - 1) * ST5_REF_SYMS_PER_SLOT - ST5_REF_INITIAL_SYMBOL) * sym_s;
  struct pcap_pkthdr h = {.caplen = p - pkt, .len = p - pkt};
  h.ts.tv_sec = (time_t)t;
  h.ts.tv_usec = (suseconds_t)((t - h.ts.tv_sec) * 1e6 + 0.5);
  pcap_dump((u_char *)d, &h, pkt);
}

int main(int argc, char **argv)
{
  if (argc != 2) {
    fprintf(stderr, "Usage: %s <out.pcap>\n", argv[0]);
    return 1;
  }
  pcap_t *p = pcap_open_dead(DLT_EN10MB, 65535);
  pcap_dumper_t *d = pcap_dump_open(p, argv[1]);
  if (d == NULL) {
    fprintf(stderr, "Error: %s\n", pcap_geterr(p));
    return 1;
  }
  uint8_t seq[2] = {0};
  for (int k = 0; k < ST5_REF_NUM_UL_SLOTS; k++) {
    st5_ref_group_t g[ST5_REF_GROUPS_PER_SLOT];
    for (int i = 0; i < ST5_REF_GROUPS_PER_SLOT; i++)
      g[i] = st5_ref_group(k, i);
    dump_message(d, &g[0], 1, seq[0]++);
    dump_message(d, &g[1], 2, seq[1]++);
  }
  pcap_dump_close(d);
  pcap_close(p);
  printf("%s: %d Section Type 5 user groups in %d messages\n", argv[1], ST5_REF_NUM_GROUPS, 2 * ST5_REF_NUM_UL_SLOTS);
  return 0;
}
