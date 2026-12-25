package xrayconfig

// BuildConfig is BuildConfigPreResolvedBy with lookupIPv4.
func BuildConfig(links []string, opts BalancerOptions, routing RoutingProfile, xrayLogLevel string) (*BuildResult, error) {
	return BuildConfigPreResolvedBy(links, opts, routing, xrayLogLevel, lookupIPv4)
}
