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
