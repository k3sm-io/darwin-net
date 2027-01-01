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

package proxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// exclusiveNodePorts is a fake listenNodePort that, like the kernel, refuses an
// address whose listener is still open.
//
// Locking discipline: held is guarded by mu.
type exclusiveNodePorts struct {
	mu   sync.Mutex
	held map[string]*fakeListener
}

func (e *exclusiveNodePorts) listen(network, address string) (net.Listener, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if l := e.held[address]; l != nil && !isClosed(l) {
		return nil, &net.OpError{Op: "listen", Net: network, Err: syscall.EADDRINUSE}
	}
	l := newFakeListener(network, address)
	e.held[address] = l
	return l, nil
}

// open returns the listeners not closed, by address.
func (e *exclusiveNodePorts) open() map[string]*fakeListener {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]*fakeListener)
	for address, l := range e.held {
		if !isClosed(l) {
			out[address] = l
		}
	}
	return out
}

// TestChangedNodePortReopensItsListeners pins that the NodePort listeners follow
// the Service when a port stays and only its nodePort changes: the old one is
// closed, the new one is bound and leads to the port that now has it, and the
// ClusterIP listeners are not disturbed. It runs in a synctest bubble, so the
// worker's bind retry passes in virtual time.
func TestChangedNodePortReopensItsListeners(t *testing.T) {
	t.Parallel()
	const apiVIP = "10.43.0.51"
	port := func(name string, number, nodePort int32) corev1.ServicePort {
		p := svcPort(name, number)
		p.NodePort = nodePort
		return p
	}
	api := orderService(apiVIP, orderPort)
	api.Name = "api"
	api.Spec.Ports = []corev1.ServicePort{port("http", 80, 30080)}

	tests := []struct {
		name string
		// before and after are default/web's ports around the update.
		before, after []corev1.ServicePort
		// withAPI adds default/api, which asks for nodePort 30080, ahead of the
		// update that frees it.
		withAPI bool
		// wantNodePorts maps each open NodePort address to the backend it serves.
		wantNodePorts map[string]string
		// wantClusterIPs is every ClusterIP listener left open.
		wantClusterIPs []string
	}{
		{
			name:           "nodePort changed",
			before:         []corev1.ServicePort{port("http", 80, 30080)},
			after:          []corev1.ServicePort{port("http", 80, 30081)},
			wantNodePorts:  map[string]string{":30081": "web-http"},
			wantClusterIPs: []string{"10.43.0.50:80"},
		},
		{
			name:           "NodePort to ClusterIP",
			before:         []corev1.ServicePort{port("http", 80, 30080)},
			after:          []corev1.ServicePort{port("http", 80, 0)},
			wantNodePorts:  map[string]string{},
			wantClusterIPs: []string{"10.43.0.50:80"},
		},
		{
			name:           "ClusterIP to NodePort",
			before:         []corev1.ServicePort{port("http", 80, 0)},
			after:          []corev1.ServicePort{port("http", 80, 30080)},
			wantNodePorts:  map[string]string{":30080": "web-http"},
			wantClusterIPs: []string{"10.43.0.50:80"},
		},
		{
			name:           "nodePort moved from a removed port to a kept one",
			before:         []corev1.ServicePort{port("http", 80, 30080), port("https", 443, 0)},
			after:          []corev1.ServicePort{port("https", 443, 30080)},
			wantNodePorts:  map[string]string{":30080": "web-tls!"},
			wantClusterIPs: []string{"10.43.0.50:443"},
		},
		{
			name:           "two kept ports swap nodePorts",
			before:         []corev1.ServicePort{port("http", 80, 30080), port("https", 443, 30443)},
			after:          []corev1.ServicePort{port("http", 80, 30443), port("https", 443, 30080)},
			wantNodePorts:  map[string]string{":30080": "web-tls!", ":30443": "web-http"},
			wantClusterIPs: []string{"10.43.0.50:443", "10.43.0.50:80"},
		},
		{
			name:           "freed nodePort taken by another Service",
			before:         []corev1.ServicePort{port("http", 80, 30080)},
			after:          []corev1.ServicePort{port("http", 80, 0)},
			withAPI:        true,
			wantNodePorts:  map[string]string{":30080": "api-http"},
			wantClusterIPs: []string{"10.43.0.50:80", "10.43.0.51:80"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				backends := newFakeTCPNet()
				backends.add(t, "10.42.0.5:8080", "web-http")
				backends.add(t, "10.42.0.5:8443", "web-tls!")
				backends.add(t, "10.42.0.6:8080", "api-http")
				nodePorts := &exclusiveNodePorts{held: make(map[string]*fakeListener)}
				binder := newRecordingBinder()
				log := slog.New(slog.DiscardHandler)
				px := New(NewRoutingTable(netip.Prefix{}), withAliasManager(newNoopAliasManager()), withBinder(binder),
					withListenNodePort(nodePorts.listen), withDialBackend(backends.dial), WithLogger(log))
				ctx, cancel := context.WithCancel(context.Background())
				runDone := make(chan struct{})
				go func() { defer close(runDone); _ = px.Run(ctx) }()
				defer func() { cancel(); <-runDone }()

				w := NewWatcher(fake.NewSimpleClientset(), px, log)
				webSlice := orderSlice("10.42.0.5", 8080)
				https, target := "https", int32(8443)
				webSlice.Ports = append(webSlice.Ports, discoveryv1.EndpointPort{Name: &https, Port: &target})
				apiSlice := orderSlice("10.42.0.6", 8080)
				apiSlice.Name = "api-abc"
				apiSlice.Labels = map[string]string{discoveryv1.LabelServiceName: "api"}
				for _, sl := range []*discoveryv1.EndpointSlice{webSlice, apiSlice} {
					if err := w.informers().slices.GetStore().Add(sl); err != nil {
						t.Fatalf("seed slice: %v", err)
					}
				}
				// store puts a Service in the informer store, as an informer does
				// before it calls a handler.
				store := func(svc *corev1.Service) {
					if err := w.informers().svcs.GetStore().Add(svc); err != nil {
						t.Fatalf("store service: %v", err)
					}
				}

				before, after := staleService(tt.before...), staleService(tt.after...)
				store(before)
				w.onService(before)
				synctest.Wait()
				if tt.withAPI {
					store(api)
					w.onService(api)
					synctest.Wait()
				}
				store(after)
				w.onServiceUpdate(before, after)
				// Long enough, in virtual time, for a bind that lost the race with the
				// old holder's close to be retried.
				<-time.NewTimer(openRetryMax).C
				synctest.Wait()

				if got := binder.openAddrs(); !slices.Equal(got, tt.wantClusterIPs) {
					t.Errorf("open ClusterIP listeners = %v, want %v", got, tt.wantClusterIPs)
				}
				// api's first open fails as a whole and is repeated; web's never is.
				if n := binder.count(); !tt.withAPI && n != len(tt.before) {
					t.Errorf("ClusterIP listeners bound %d times, want %d: a nodePort change must not rebind them", n, len(tt.before))
				}
				open := nodePorts.open()
				if len(open) != len(tt.wantNodePorts) {
					t.Errorf("%d NodePort listeners open, want %d", len(open), len(tt.wantNodePorts))
				}
				for address, id := range tt.wantNodePorts {
					l := open[address]
					if l == nil {
						t.Errorf("NodePort %s is not bound", address)
						continue
					}
					c := l.connect(t)
					got := make([]byte, len(id))
					if _, err := io.ReadFull(c, got); err != nil {
						t.Errorf("read through NodePort %s: %v", address, err)
					} else if string(got) != id {
						t.Errorf("NodePort %s served %q, want %q", address, got, id)
					}
					_ = c.Close()
				}
			})
		})
	}
}
