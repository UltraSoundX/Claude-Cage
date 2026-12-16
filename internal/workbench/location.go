package workbench

import (
	"context"
	"net"
	"net/http"

	"github.com/Lee-xeo/Claude-Cage/internal/exitpolicy"
)

func lookupLocation(ctx context.Context, client *http.Client, address net.IP, options exitpolicy.LookupOptions) (Location, error) {
	loc, err := exitpolicy.LookupWithOptions(ctx, client, address, options)
	if err != nil {
		return Location{}, err
	}
	// Feature: GeoIP Host Fallback - BEGIN
	return workbenchLocation(loc, false), nil
}

func workbenchLocation(loc exitpolicy.Location, host bool) Location {
	locale, browser := languageSuggestion(loc.CountryCode)
	return Location{
		Provider: loc.Provider, HostFallback: host,
		// Feature: GeoIP Host Fallback - END
		IP: loc.IP, Country: loc.Country, CountryCode: loc.CountryCode,
		Region: loc.Region, RegionCode: loc.RegionCode, City: loc.City,
		Timezone: loc.Timezone, CheckedAt: loc.CheckedAt, Network: loc.Network,
		SuggestedLocale: locale, SuggestedBrowserLanguage: browser,
	}
}
