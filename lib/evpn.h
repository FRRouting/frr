// SPDX-License-Identifier: GPL-2.0-or-later
/* EVPN common header, independent of the EVPN encapsulation.
 * Copyright (C) 2026 6WIND S.A.
 */

#ifndef __EVPN_H__
#define __EVPN_H__

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * EVPN Instance (EVI) identifier.
 *
 * Generic identifier of an EVPN service instance, whatever the
 * encapsulation used to implement it (e.g., VXLAN, SRv6, MPLS). With
 * VXLAN, the EVI identifier is currently equal to the VNI.
 */
typedef uint32_t evi_t;

#ifdef __cplusplus
}
#endif

#endif /* __EVPN_H__ */
