// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package orgs

import "testing"

func TestResolveCountryResidency(t *testing.T) {
	t.Parallel()

	ca, ok := ResolveCountryResidency("ca")
	if !ok || !ca.Live || ca.GCPRegion != "northamerica-northeast2" || ca.DomainMethod() != "firebase-hosting" {
		t.Fatalf("unexpected CA spec: %+v (ok=%v)", ca, ok)
	}

	be, ok := ResolveCountryResidency("BE")
	if !ok || !be.Live || be.GCPRegion != "europe-west1" || be.DomainMethod() != "cloud-run-mapping" {
		t.Fatalf("unexpected BE spec: %+v (ok=%v)", be, ok)
	}

	sg, ok := ResolveCountryResidency("SG")
	if !ok || !sg.Live || sg.GCPRegion != "asia-southeast1" || sg.DomainMethod() != "cloud-run-mapping" {
		t.Fatalf("unexpected SG spec: %+v (ok=%v)", sg, ok)
	}

	br, ok := ResolveCountryResidency("BR")
	if !ok || br.Live || br.GCPRegion != "southamerica-east1" || br.DomainMethod() != "firebase-hosting" || br.Tier != 2 {
		t.Fatalf("unexpected BR spec: %+v (ok=%v)", br, ok)
	}

	za, ok := ResolveCountryResidency("ZA")
	if !ok || !za.Live || za.GCPRegion != "africa-south1" || za.DomainMethod() != "firebase-hosting" || za.Tier != 2 {
		t.Fatalf("unexpected ZA spec: %+v (ok=%v)", za, ok)
	}

	ke, ok := ResolveCountryResidency("KE")
	if !ok || ke.GCPRegion != "" || ke.FallbackPod != "eur" {
		t.Fatalf("unexpected KE fallback spec: %+v (ok=%v)", ke, ok)
	}

	if _, ok := ResolveCountryResidency("ZZ"); ok {
		t.Fatal("expected unknown country ZZ to return ok=false")
	}
}

func TestListCountryResidencySpecsSortedAndConsistent(t *testing.T) {
	t.Parallel()

	specs := ListCountryResidencySpecs()
	if len(specs) < 20 {
		t.Fatalf("expected full registry, got %d specs", len(specs))
	}
	for i := 1; i < len(specs); i++ {
		if specs[i-1].CountryCode >= specs[i].CountryCode {
			t.Fatalf("specs not sorted: %s >= %s", specs[i-1].CountryCode, specs[i].CountryCode)
		}
		if specs[i].SupportsNativeDomainMapping && specs[i].GCPRegion == "" {
			t.Fatalf("country %s claims native domain mapping without GCPRegion", specs[i].CountryCode)
		}
	}
}
