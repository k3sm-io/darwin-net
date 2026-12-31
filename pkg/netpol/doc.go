/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package netpol evaluates networking.k8s.io/v1 NetworkPolicy objects as a pure
// function. Ingress and Egress each answer one question about one connection
// from the objects they are handed. The package runs no informer, does no I/O,
// reads no clock and keeps no state.
//
// # Semantics
//
// A pod that no policy selects for a direction is not restricted in it. A pod
// that at least one policy selects is allowed exactly what some rule of some
// selecting policy allows. A connection between two pods passes when the
// source's Egress and the destination's Ingress both allow it. A pod always
// reaches itself.
//
// # What a peer matches
//
//   - A pod is matched by podSelector and namespaceSelector, never by ipBlock.
//   - An address outside the cluster, and a node address, is matched by ipBlock
//     only, and never when it lies in a cluster range. A rule meant to admit
//     every destination with 0.0.0.0/0 therefore admits no pod and no Service;
//     in-cluster traffic needs a selector peer beside it.
//   - The cluster DNS service is matched as a pod in kube-system that carries
//     the DNS Service's labels and serves port 53 over UDP and TCP, and by an
//     ipBlock that contains its address.
//   - The apiserver endpoint is matched by ipBlock on its advertised address.
//
// A rule with an absent or empty from or to matches all of them. Never matching
// a pod or Service address with ipBlock is a deliberate difference from
// implementations that filter packets by address.
//
// # What cannot be resolved
//
// Nothing the evaluator sees as unresolved widens access. A rule clause that
// cannot be resolved (a selector that does not parse, a peer that names no known
// construct, a malformed CIDR or port) matches nothing. An except entry that does
// not parse voids its whole ipBlock, because dropping only the entry would admit
// what it excludes. A policy whose own podSelector does not parse restricts every pod
// in its namespace and allows nothing, and an unrecognized policyTypes entry
// restricts both directions, because skipping either would lift a restriction.
//
// A query that does not describe a connection between two known ends is denied,
// also for a pod no policy selects: an unclassified peer, a pod without a
// namespace or name, or an outside or node address that is unspecified,
// loopback, link-local, multicast or the limited broadcast address.
//
// # Caller contract
//
// The function is pure, so its verdicts are only as good as its inputs. A caller
// that enforces them owns all of the following:
//
//  1. Decode strictly, or accept that a dropped field can widen access. The
//     evaluator sees typed objects and cannot see a field that decoding dropped.
//     An unknown kind of peer leaves an empty entry, which matches nothing, but
//     dropping widens access in these positions: in spec, a lost policyTypes or
//     egress can lift the egress restriction, and a lost podSelector applies the
//     allows to every pod in the namespace; in a rule, a lost from, to or ports
//     matches everything; in a ports entry, a lost port matches every port of the
//     protocol, and a lost protocol means TCP; in an ipBlock, a lost except admits the excluded range; in a peer,
//     a lost podSelector or namespaceSelector beside the other one drops that
//     condition; in a selector, a lost matchLabels or matchExpressions drops its
//     requirements, and an empty selector matches everything. Objects read from
//     an apiserver no newer than the k8s.io/api module in use carry no unknown
//     field. Decode a manifest from any other source strictly.
//  2. Sync the state before using any verdict. An empty State allows everything,
//     so until every policy and namespace has been listed the caller must deny.
//  3. Attribute the source by something the sender cannot choose. A source address
//     the sender picked is not an identity, and a source passed as the destination
//     pod itself passes every policy.
//  4. Give complete ClusterRanges: every pod and Service range, of every address
//     family. A missing range cannot be detected, and 0.0.0.0/0 or ::/0 then
//     admits its addresses.
//  5. Classify the DNS and apiserver peers exactly: only on the real DNS Service
//     address, with that Service's own labels, and only on the advertised
//     apiserver endpoint. An ipBlock matches both even inside a cluster range.
//  6. Decide the always-allow for connections the node itself opens, such as
//     probes. No address is exempt here, and a probe that is passed in is judged
//     like any other connection.
//
// The caller also translates a Service address to a backend before it asks, and
// refuses destinations only it can recognize, such as a subnet's directed
// broadcast address. NetworkPolicy behavior for hostNetwork pods is undefined
// upstream. One passed as PeerPod is evaluated as a pod, so a selector that
// matches it admits its node's address; pass PeerNode to avoid that.
//
// Judging the DNS service on its Service address can admit what an implementation
// that judges the translated pod address denies: 0.0.0.0/0 with the pod range
// excepted allows DNS here.
package netpol
