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
// Nothing unresolved ever widens access. A rule clause that cannot be resolved
// (a selector that does not parse, a peer that names no known construct, a
// malformed CIDR or port) matches nothing. An except entry that does not parse
// voids its whole ipBlock, because dropping only the entry would admit what it
// excludes. A policy whose own podSelector does not parse restricts every pod
// in its namespace and allows nothing, and an unrecognized policyTypes entry
// restricts both directions, because skipping either would lift a restriction.
//
// The evaluator sees typed objects, so a field that decoding dropped is visible
// only where it leaves an invalid shape, as an unknown kind of peer does. An
// unknown field next to valid ones cannot be detected here.
//
// # What the caller owns
//
// The caller classifies each peer, translates a Service address to a backend
// before it asks, and decides whether traffic from the node itself is judged at
// all: no address is exempt here. It also decides how to treat hostNetwork pods,
// for which NetworkPolicy behavior is undefined upstream; a peer passed as a pod
// is evaluated as a pod.
package netpol
