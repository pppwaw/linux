# SPDX-License-Identifier: GPL-2.0-only
#
# Makefile for MPLS.
#
obj-$(CONFIG_NET_MPLS_GSO) += mpls_gso.o
obj-$(CONFIG_MPLS_ROUTING) += mpls_router.o
obj-$(CONFIG_MPLS_IPTUNNEL) += mpls_iptunnel.o

mpls_router-y := af_mpls.o mpls_forward.o mpls_policy.o
mpls_router-$(CONFIG_INET) += mpls_error.o
