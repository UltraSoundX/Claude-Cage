// Feature: GeoIP Host Fallback
package workbench

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/cage"
	"github.com/Lee-xeo/Claude-Cage/internal/exitpolicy"
)

func TestGeoIPHostRoutes(t *testing.T) {
	const info = `{"ip":"8.8.8.8","country":"US","region":"California","city":"Mountain View","timezone":"America/Los_Angeles"}`
	for _, tc := range []struct {
		name             string
		proxyOK, enabled bool
		first            int
		body             string
		want             string
	}{
		{"default", false, false, 0, "", ""},
		{"proxy", true, true, 0, "", "proxy"},
		{"primary", false, true, 200, primaryLocationJSON, "ipwho.is"},
		{"denied", false, true, 403, "", "ipinfo.io"},
		{"limited", false, true, 429, "", "ipinfo.io"},
		{"timeout", false, true, 0, "", "ipinfo.io"},
		{"invalid", false, true, 200, "{", "ipinfo.io"},
		{"wrong_ip", false, true, 200, strings.ReplaceAll(primaryLocationJSON, "8.8.8.8", "9.9.9.9"), "ipinfo.io"},
		{"both_fail", false, true, 403, "", ""},
		{"mainland", false, true, 200, strings.Replace(primaryLocationJSON, "\"US\"", "\"CN\"", 1), "ipwho.is"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxyCalls, hostCalls := 0, 0
			proxy := &http.Client{Transport: browserTransport(func(r *http.Request) (*http.Response, error) {
				proxyCalls++
				if tc.proxyOK {
					return locationResponse(200, primaryLocationJSON), nil
				}
				httptrace.ContextClientTrace(r.Context()).TLSHandshakeStart()
				return nil, io.EOF
			})}
			makeHost := func() *http.Client {
				if !tc.enabled || tc.proxyOK || proxyCalls != 5 {
					t.Fatal("unexpected host access")
				}
				return &http.Client{Transport: browserTransport(func(r *http.Request) (*http.Response, error) {
					hostCalls++
					deadline, ok := r.Context().Deadline()
					if !ok || r.URL.Scheme != "https" || !strings.Contains(r.URL.Path, "8.8.8.8") {
						t.Fatal("missing deadline or measured IP")
					}
					if hostCalls == 1 {
						if r.URL.Host != "ipwho.is" || time.Until(deadline) > 3*time.Second {
							t.Fatal("bad first provider")
						}
						if tc.first == 0 {
							return nil, context.DeadlineExceeded
						}
						return locationResponse(tc.first, tc.body), nil
					}
					if hostCalls != 2 || r.URL.Host != "ipinfo.io" || time.Until(deadline) > 5*time.Second {
						t.Fatal("bad second provider")
					}
					if tc.name == "both_fail" {
						return locationResponse(429, "private body"), nil
					}
					return locationResponse(200, info), nil
				})}
			}
			opt := locationOptions(Preferences{LocationHostFallback: tc.enabled})
			loc, err := lookupWithHostFallback(t.Context(), proxy, net.ParseIP("8.8.8.8"), opt, makeHost)
			if tc.want == "" {
				if err == nil || strings.Contains(err.Error(), "8.8.8.8") || strings.Contains(err.Error(), "private body") {
					t.Fatalf("unsafe or missing error: %v", err)
				}
				if tc.enabled && (!strings.Contains(err.Error(), "宿主直连定位失败") || !strings.Contains(err.Error(), "429") || !strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "未使用直连")) {
					t.Fatal(err)
				}
				return
			}
			if err != nil || loc.IP != "8.8.8.8" {
				t.Fatal(err)
			}
			if tc.proxyOK {
				if loc.HostFallback || proxyCalls != 1 || hostCalls != 0 {
					t.Fatal("proxy must win")
				}
				return
			}
			if !loc.HostFallback || loc.Provider != tc.want || !strings.Contains(loc.lookupSource(), tc.want) {
				t.Fatal("wrong route")
			}
			if tc.want == "ipinfo.io" && (loc.Region != "" || loc.City != "" || loc.Network != nil) {
				t.Fatal("country only")
			}
			if tc.want == "ipwho.is" && hostCalls != 1 {
				t.Fatal("second request after success")
			}
			if tc.name == "mainland" {
				observed := loc.exitLocation()
				if state, _ := exitpolicy.CheckExitCountry(loc.IP, &observed); state != exitpolicy.Failed {
					t.Fatal("mainland must be denied")
				}
			}
		})
	}
}

func TestGeoIPHostBoundaries(t *testing.T) {
	for _, ip := range []string{"", "::1", "2001:4860:4860::8888", "10.1.2.3", "127.0.0.1", "100.64.1.1", "198.18.0.1", "192.0.2.1", "223.5.5.5"} {
		if hostLookupAllowed(ip) {
			t.Fatal("unsafe address", ip)
		}
	}
	client := newHostLocationClient()
	tr := client.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.DialContext != nil || tr.TLSClientConfig != nil || client.CheckRedirect(nil, nil) == nil {
		t.Fatal("unsafe host transport")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	p, h, stop := locationBudgets(ctx)
	defer stop()
	pd, _ := p.Deadline()
	hd, _ := h.Deadline()
	end, _ := ctx.Deadline()
	if hd.Sub(pd) != 8*time.Second || end.Sub(hd) != 5*time.Second {
		t.Fatal("deadline reserve")
	}
	proxy := &http.Client{Transport: browserTransport(func(*http.Request) (*http.Response, error) { cancel(); return nil, io.EOF })}
	_, err := lookupWithHostFallback(ctx, proxy, net.ParseIP("8.8.8.8"), exitpolicy.LookupOptions{HostFallback: true}, func() *http.Client { t.Fatal("host after cancel"); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestGeoIPHostCacheAndPause(t *testing.T) {
	now := time.Now()
	loc := Location{IP: "8.8.8.8", CheckedAt: now, CountryCode: "US", HostFallback: true}
	opts := exitpolicy.LookupOptions{HostFallback: true}
	if !loc.usableFor(loc.IP, opts, now) || loc.usableFor("1.1.1.1", opts, now) || loc.usableFor(loc.IP, opts, now.Add(30*time.Minute)) || loc.usableFor(loc.IP, exitpolicy.LookupOptions{}, now) {
		t.Fatal("invalid host cache")
	}
	loc.HostFallback = false
	if !loc.usableFor(loc.IP, opts, now.Add(59*time.Minute)) || loc.usableFor(loc.IP, opts, now.Add(time.Hour)) {
		t.Fatal("proxy ttl")
	}
	s, gate := interfaceMonitorServer(t)
	pauseProxyNetwork(t, s)
	cfg, err := loadConfig(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.mu.Lock()
	prefs := s.preferences
	prefs.LocationHostFallback = true
	s.locations = map[string]Location{loc.IP: loc}
	s.location = &loc
	s.monitorCancel = cancel
	s.mu.Unlock()
	if err := s.apply(savedProfile{Config: cfg, Preferences: prefs}, false); err != nil {
		t.Fatal(err)
	}
	if !s.networkPaused || gate.Status().Mode != cage.GateClosed || s.location != nil || len(s.locations) != 0 || ctx.Err() == nil {
		t.Fatal("unexpected resume or stale state")
	}
	if cage.LocationLookupOptions(s.configPath).HostFallback {
		t.Fatal("account route opted in")
	}
}

func TestGeoIPHostMonitor(t *testing.T) {
	s, gate := tabOpenMonitorServer(t)
	s.preferences.LocationHostFallback = true
	loc := s.locations["8.8.8.8"]
	loc.HostFallback = true
	loc.Provider = "ipwho.is"
	s.locations[loc.IP] = loc
	attachBrowserFixture(t, s, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(browserObservation{Timezone: "Etc/UTC", ExpectedTimezone: "Etc/UTC", Language: "en-US", Platform: "Linux x86_64"})
	})
	before := gate.Status()
	s.monitorSafetyWithProbe(func(context.Context, cage.Config) (string, error) { return loc.IP, nil })
	if after := gate.Status(); after.Mode != cage.GateOpen || !after.Until.After(before.Until) {
		t.Fatal("valid host evidence did not renew the lease")
	}
	loc.CountryCode = "CN"
	s.locations[loc.IP] = loc
	s.safety.VerifiedAt = time.Time{}
	s.monitorSafetyWithProbe(func(context.Context, cage.Config) (string, error) { return loc.IP, nil })
	if gate.Status().Mode != cage.GateClosed {
		t.Fatal("mainland observation must revoke the lease")
	}
}

func TestGeoIPHostBudgetAndCancellation(t *testing.T) {
	for _, abort := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		proxy := &http.Client{Transport: browserTransport(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		})}
		calls := 0
		makeHost := func() *http.Client {
			return &http.Client{Transport: browserTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if abort {
					cancel()
					return nil, context.Canceled
				}
				return locationResponse(200, primaryLocationJSON), nil
			})}
		}
		loc, err := lookupWithHostFallback(ctx, proxy, net.ParseIP("8.8.8.8"), exitpolicy.LookupOptions{HostFallback: true}, makeHost)
		cancel()
		if calls != 1 || (abort && !errors.Is(err, context.Canceled)) || (!abort && (err != nil || !loc.HostFallback)) {
			t.Fatalf("abort=%v calls=%d err=%v", abort, calls, err)
		}
	}
}

// Explicit live test uses the running proxy for measurement only, never changes its settings.
func TestGeoIPHostLive(t *testing.T) {
	path := os.Getenv("CAGE_TEST_HOST_GEOIP_CONFIG")
	if path == "" {
		t.Skip("explicit host lookup consent required")
	}
	cfg, err := cage.Load(path)
	if err != nil {
		t.Fatal("profile unavailable")
	}
	ctx, stop := context.WithTimeout(t.Context(), 60*time.Second)
	defer stop()
	loc, err := probeEnvironmentLocation(ctx, cfg, Preferences{LocationHostFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	if loc.CountryCode == "" || loc.Timezone == "" || loc.Provider == "" {
		t.Fatal("missing evidence")
	}
	t.Log("provider", loc.Provider, "host fallback", loc.HostFallback)
}
