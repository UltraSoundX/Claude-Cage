// Feature: GeoIP Host Fallback
package workbench

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/Lee-xeo/Claude-Cage/internal/exitpolicy"
)

// Never disclose a private, special-use or locally denied address to the host providers.
func hostLookupAllowed(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, block := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(block).Contains(addr) {
			return false
		}
	}
	state, _ := exitpolicy.CheckExitCountry(ip, nil)
	return state != exitpolicy.Failed
}

func newHostLocationClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{Proxy: nil, ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") },
	}
}

// Reserve up to five seconds for the remaining safety checks. On short
// deadlines the proxy still gets at least a third of the lookup window.
func locationBudgets(ctx context.Context) (context.Context, context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return ctx, ctx, func() {}
	}
	left := max(time.Until(deadline), 0)
	reserve := min(5*time.Second, left/5)
	end := deadline.Add(-reserve)
	proxyEnd := end.Add(-min(8*time.Second, 2*(left-reserve)/3))
	lookup, cancel := context.WithDeadline(ctx, end)
	proxy, stop := context.WithDeadline(lookup, proxyEnd)
	return proxy, lookup, func() { stop(); cancel() }
}

func lookupWithHostFallback(ctx context.Context, proxy *http.Client, ip net.IP, opts exitpolicy.LookupOptions, hostClient func() *http.Client) (Location, error) {
	if !opts.HostFallback || !hostLookupAllowed(ip.String()) {
		return lookupLocation(ctx, proxy, ip, opts)
	}
	proxyCtx, lookupCtx, cancel := locationBudgets(ctx)
	defer cancel()
	loc, err := lookupLocation(proxyCtx, proxy, ip, opts)
	if lookupCtx.Err() != nil {
		return Location{}, lookupCtx.Err()
	}
	if err == nil {
		return loc, err
	}
	var failure *exitpolicy.LocationLookupError
	if !errors.As(err, &failure) && !errors.Is(err, context.DeadlineExceeded) {
		return Location{}, err
	}
	client := hostClient()
	defer client.CloseIdleConnections()
	measured, hostErr := exitpolicy.LookupHostFallback(lookupCtx, client, ip)
	if ctx.Err() != nil {
		return Location{}, ctx.Err()
	}
	if errors.Is(hostErr, context.DeadlineExceeded) {
		return Location{}, fmt.Errorf("宿主直连定位超时：%w", hostErr)
	}
	if hostErr != nil {
		// Both errors contain only provider summaries, never raw response bodies.
		reason := "代理定位超时"
		if failure != nil {
			reason = "代理定位失败：" + failure.Summary
		}
		return Location{}, fmt.Errorf("%s；%w", reason, hostErr)
	}
	return workbenchLocation(measured, true), nil
}

func (l Location) usableFor(ip string, opts exitpolicy.LookupOptions, now time.Time) bool {
	ttl := time.Hour
	if l.HostFallback {
		if !opts.HostFallback {
			return false
		}
		ttl = 30 * time.Minute
	}
	return l.IP == ip && l.CountryCode != "" && now.Sub(l.CheckedAt) < ttl
}

func (l Location) lookupSource() string {
	if l.Provider == "" {
		return ""
	}
	route := "代理"
	if l.HostFallback {
		route = "宿主直连回退"
	}
	return route + " " + l.Provider + " (" + l.CountryCode + ")"
}

// Called with s.mu held when the saved preference changes.
func (s *Server) invalidateHostLocationsLocked() {
	if s.monitorCancel != nil {
		s.monitorCancel()
	}
	for _, cancel := range s.locationProbes {
		cancel()
	}
	s.locations = nil
	s.location = nil
	s.locationError = ""
	s.safety.Report = nil
}
