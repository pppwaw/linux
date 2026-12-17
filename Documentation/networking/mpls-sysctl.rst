.. SPDX-License-Identifier: GPL-2.0

=================================
MPLS routing and sysctl variables
=================================

Multipath routes
================

Each AF_MPLS nexthop accepts a weight from 1 to 256, encoded as
``rtnh_hops + 1``. For example, to send about three quarters of the flows
towards the second nexthop::

    ip -f mpls route add 107 nexthop as 210 via inet 192.0.2.1 dev eth0 weight 1 \
        nexthop as 211 via inet 192.0.2.2 dev eth1 weight 3

The router divides the hash space among usable nexthops. Equal weights
keep the original modulo selection. Changes to membership or weights may
move flows. Weights do not guarantee a particular byte rate.

Route MTU
=========

AF_MPLS accepts a single RTAX_MTU metric from 68 to 65535 bytes::

    ip -f mpls route add 100 as 200/300 via inet 192.0.2.1 dev eth0 mtu 1320

The smaller of this limit and the device MTU bounds the entire outgoing
MPLS packet. Each new or retained label leaves four fewer bytes for IP.
For example, the two new labels and one retained label above leave 1308
bytes for IP if the device MTU is at least 1320. Allow at least 1280
bytes plus all outgoing labels for IPv6. With no route metric the
device MTU applies.

Entropy labels
==============

Provision an Entropy Label Indicator (ELI, label 7) and an entropy label
(EL) only for a tunnel whose egress has advertised support. For example,
use ``as 206/7/12345`` on an MPLS route. The EL is sent with TTL zero.
An ELI or Extension Label (XL, label 15) must be followed by a value
of at least 16 (RFC 6790 and RFC 9017). XL processing and capability
negotiation are outside the forwarding path.

/proc/sys/net/mpls/* Variables:
===============================

platform_labels - INTEGER
	Number of entries in the platform label table.  It is not
	possible to configure forwarding for label values equal to or
	greater than the number of platform labels.

	A dense utilization of the entries in the platform label table
	is possible and expected as the platform labels are locally
	allocated.

	If the number of platform label table entries is set to 0 no
	label will be recognized by the kernel and mpls forwarding
	will be disabled.

	Reducing this value will remove all label routing entries that
	no longer fit in the table.

	Possible values: 0 - 1048575

	Default: 0

ip_ttl_propagate - BOOL
	Use the IP TTL or Hop Limit when imposing a label and propagate
	the label TTL when popping. A route's ttl-propagate setting
	overrides this namespace default.

	* 1 - Uniform (default). At penultimate hop popping (PHP), copy
	  the decremented top TTL to the exposed MPLS or IP header.
	* 0 - Short Pipe. At PHP, check the outer TTL and leave the
	  exposed header unchanged. The egress decrements its TTL when
	  routing it. Earlier kernels also decremented the IP TTL at PHP.

	A pop to loopback continues local processing without consuming
	another hop. This also applies to stacked Explicit NULL labels
	(RFC 4182). See RFC 3443 sections 3.4 and 3.5.

default_ttl - INTEGER
	Default TTL value to use for MPLS packets where it cannot be
	propagated from an IP header, either because one isn't present
	or ip_ttl_propagate has been disabled.

	Possible values: 1 - 255

	Default: 255

conf/<interface>/input - BOOL
	Control whether packets can be input on this interface.

	If disabled, packets will be discarded without further
	processing.

	* 0 - disabled (default)
	* not 0 - enabled

conf/<interface>/multipath_label_only - BOOL
	Use only unreserved labels for ECMP. Stop after an entropy label
	or 30 entries. RFC 9790 section 2.1.1.1 discourages guessing the
	payload protocol from its first nibble. A shared stack without
	entropy selects one path for all flows.

	* 1 - hash labels only, overriding multipath_hash_policy (default)
	* 0 - allow inspection on an input carrying known IP payloads

conf/<interface>/multipath_hash_policy - INTEGER
	Select the input hash when multipath_label_only is zero.

	* 0 - original four-label and IP header hash (default)
	* 1 - inner IP addresses, protocol and ports when available
	* 2 - inner IP addresses, plus IPv6 flow label and protocol

	Policies 1 and 2 use the IP FIB hash seed when IP multipath is
	enabled. Look through at most 30 labels. An entropy label ends
	the search. Keep the label hash if no IP flow can be extracted.

conf/<interface>/auto_entropy - BOOL
	Replace the EL in a configured outgoing ELI/EL pair with a
	flow-derived value. This uses policy 1 unless multipath_label_only
	is set. No labels are inserted. Disabled by default.

conf/<interface>/accept_eli - BOOL
	Accept packets arriving with an ELI on top and remove the pair
	locally. Enable only on an egress advertising entropy support
	and implicit NULL. Disabled by default. Independently, PHP removes
	an ELI/EL pair exposed by its own pop after nexthop selection.

conf/<interface>/tc_map - list of 8 INTEGERs
	Map incoming Traffic Class (TC) values 0 through 7 to the TC of
	each newly written label. Default to eight zeros. RFC 3270 sections
	3.2.1 and 3.4.1 recommend the Default PHB without a configured
	mapping. Linux keeps its existing outgoing codepoint of zero.
	To preserve TC within a domain using consistent markings, set
	this map to ``0 1 2 3 4 5 6 7``. Queue selection and scheduling
	remain separate traffic control decisions.

conf/<interface>/use_dscp - BOOL
	Use the IP DSCP for swap and push when the input carries IP.
	Fall back to tc_map if no IP header is available. Disabled by
	default. This setting is independent of ECMP payload inspection.

conf/<interface>/dscp_to_tc - list of 64 INTEGERs
	Map each DSCP to a TC from 0 to 7 for use_dscp. By default the
	three most significant DSCP bits supply the TC.

conf/<interface>/tc_to_dscp - list of 8 INTEGERs
	Map incoming TC to a DSCP from 0 to 63 on IP pop, preserving ECN.
	The value -1 preserves the IP DSCP (default for all entries).

conf/<interface>/ecn - BOOL
	Reserve the low TC bit for a congestion mark (RFC 5129).
	Preserve it through remapping and propagate it to an exposed
	label. At IP pop, set CE on ECN-capable traffic and drop a marked
	Not-ECT packet. This does not implement queue marking.

	Disabled by default. Enable only when all egress routers handle
	ECN and the entire domain agrees on the marking convention.

conf/<interface>/icmp - INTEGER
	Control IP error handling for a top label TTL of 0 or 1 and for
	packets that exceed the outgoing MTU.
	Requires IPv4 networking. IPv6 replies also require IPv6 support.

	* 0 - drop silently (default)
	* 1 - route the error to the source within the input VRF
	* 2 - send the error towards the LSP egress using the selected
	  nexthop and outgoing labels with a fresh TTL of 64. The egress
	  must be able to route it back to the source.

	Enable only on trusted IP-over-MPLS inputs. Nested labels cannot
	identify arbitrary payloads. The router checks at most 30 labels,
	validates the IP header and suppresses replies to non-initial
	fragments and ICMP errors. A suitable source address is required.
	There is no fallback between modes. Mode 2 bypasses local IP
	OUTPUT filtering. Spoofed sources can cause reflection.

	In modes 1 and 2, fragment oversized IPv4 packets with DF clear
	and restore the outgoing stack on each fragment. With DF set,
	send Fragmentation Needed. For IPv6 send Packet Too Big. The MTU
	excludes both the new and retained labels. Allow space for
	a 1280-byte IPv6 packet plus the outgoing labels. The router
	never fragments IPv6 packets.

	When space permits, Time Exceeded and IPv4 Fragmentation Needed
	include the received MPLS label stack (RFC 4884 and RFC 4950).
	This exposes the incoming labels to the sender. IPv6 Packet Too
	Big reserves the full 32-bit field for the MTU.

	The namespace ICMP budget applies to all replies. Time Exceeded
	also uses the peer limit. Load mpls_gso to handle GSO packets.

conf/<interface>/label_stats - BOOLEAN
	Collect counters for matching incoming labels. Disabled by default.
	Read /proc/net/mpls_labels as root in the relevant network namespace.
	Each row aggregates all enabled inputs for the current label route.

	* packets and bytes count incoming skbs including labels, before GSO
	  segmentation or fragmentation.
	* ttl_expired and mtu_exceeded count exceptions, including packets
	  subsequently fragmented.
	* no_nexthop counts missing or unusable nexthops for a known label.
	* drops counts discards before handoff, including packets that
	  triggered ICMP. Successfully fragmented packets are excluded.

	Disabling collection preserves existing values. Replacing or deleting
	the route resets them. Counters are allocated on first use. Allocation
	failure skips accounting for the packet without affecting forwarding.
