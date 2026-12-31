package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/ipranger"
	"github.com/projectdiscovery/mapcidr"
	asn "github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/projectdiscovery/utils/env"
	fileutil "github.com/projectdiscovery/utils/file"
	sliceutil "github.com/projectdiscovery/utils/slice"
	stringsutil "github.com/projectdiscovery/utils/strings"
	updateutils "github.com/projectdiscovery/utils/update"
)

var PDCPApiKey string

func init() {
	pch := pdcp.PDCPCredHandler{}
	if os.Getenv("PDCP_API_KEY") != "" {
		PDCPApiKey = os.Getenv("PDCP_API_KEY")
	} else if creds, err := pch.GetCreds(); err == nil {
		PDCPApiKey = creds.APIKey
	}
}

// Options contains cli options
type Options struct {
	Slices                int
	HostCount             int
	FileCidr              goflags.StringSlice
	Silent                bool
	Verbose               bool
	Version               bool
	Output                string
	Aggregate             bool
	Shuffle               bool
	ShufflePorts          string
	SkipBaseIP            bool
	SkipBroadcastIP       bool
	AggregateApprox       bool
	SortAscending         bool
	SortDescending        bool
	Count                 bool
	Range                 bool
	FilterIP4             bool
	FilterIP6             bool
	ToIP4                 bool
	ToIP6                 bool
	MatchIP               goflags.StringSlice
	FilterIP              goflags.StringSlice
	IPFormats             goflags.StringSlice
	ZeroPadNumberOfZeroes int
	ZeroPadPermute        bool
	DisableUpdateCheck    bool
	PdcpAuth              string
}

const banner = `
                   ____________  ___    
  __ _  ___ ____  / ___/  _/ _ \/ _ \   
 /  ' \/ _ '/ _ \/ /___/ // // / , _/   
/_/_/_/\_,_/ .__/\___/___/____/_/|_|
          /_/                                                     	 
`

// Version is the current version of mapcidr
var version = `v1.1.155`

// showBanner is used to show the banner to the user
func showBanner() {
	gologger.Print().Msgf("%s\n", banner)
	gologger.Print().Msgf("\t\tprojectdiscovery.io\n\n")
}

// GetUpdateCallback returns a callback function that updates mapcidr
func GetUpdateCallback() func() {
	return func() {
		showBanner()
		updateutils.GetUpdateToolCallback("mapcidr", version)()
	}
}

// AuthWithPDCP is used to authenticate with PDCP
func AuthWithPDCP() {
	showBanner()
	pdcp.CheckNValidateCredentials("mapcidr")
}

// ParseOptions parses the command line options for application
func ParseOptions() *Options {
	options := &Options{}
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription(`mapCIDR is developed to ease load distribution for mass scanning operations, it can be used both as a library and as independent CLI tool.`)

	flagSet.CreateGroup("config", "Config",
		flagSet.DynamicVar(&options.PdcpAuth, "auth", "true", "configure projectdiscovery cloud (pdcp) api key"),
	)

	flagSet.CreateGroup("input", "Input",
		flagSet.StringSliceVarP(&options.FileCidr, "cidr", "cl", nil, "CIDR/IP/File containing list of CIDR/IP to process", goflags.FileNormalizedStringSliceOptions),
	)

	flagSet.CreateGroup("process", "Process",
		flagSet.IntVar(&options.Slices, "sbc", 0, "Slice CIDRs by given CIDR count"),
		flagSet.IntVar(&options.HostCount, "sbh", 0, "Slice CIDRs by given HOST count"),
		flagSet.BoolVarP(&options.Aggregate, "aggregate", "a", false, "Aggregate IPs/CIDRs into minimum subnet"),
		flagSet.BoolVarP(&options.AggregateApprox, "aggregate-approx", "aa", false, "Aggregate sparse IPs/CIDRs into minimum approximated subnet"),
		flagSet.BoolVarP(&options.Count, "count", "c", false, "Count number of IPs in given CIDR"),
		flagSet.BoolVarP(&options.Range, "range", "r", false, "Convert CIDR to IP range (e.g. 192.168.0.0-192.168.255.255)"),
		flagSet.BoolVarP(&options.ToIP4, "to-ipv4", "t4", false, "Convert IPs to IPv4 format"),
		flagSet.BoolVarP(&options.ToIP6, "to-ipv6", "t6", false, "Convert IPs to IPv6 format"),
		flagSet.StringSliceVarP(&options.IPFormats, "if", "ip-format", nil, "IP formats (0,1,2,3,4,5,6,7,8,9,10,11)", goflags.NormalizedStringSliceOptions),
		flagSet.IntVarP(&options.ZeroPadNumberOfZeroes, "zero-pad-n", "zpn", 3, "number of padded zero to use"),
		flagSet.BoolVarP(&options.ZeroPadPermute, "zero-pad-permute", "zpp", false, "enable permutations from 0 to zero-pad-n for each octets"),
	)

	flagSet.CreateGroup("filter", "Filter",
		flagSet.BoolVarP(&options.FilterIP4, "filter-ipv4", "f4", false, "Filter IPv4 IPs from input"),
		flagSet.BoolVarP(&options.FilterIP6, "filter-ipv6", "f6", false, "Filter IPv6 IPs from input"),
		flagSet.BoolVar(&options.SkipBaseIP, "skip-base", false, "Skip the base IP of each CIDR in output"),
		flagSet.BoolVar(&options.SkipBroadcastIP, "skip-broadcast", false, "Skip the broadcast IP of each CIDR in output"),
		flagSet.StringSliceVarP(&options.MatchIP, "match-ip", "mi", nil, "IP/CIDR/FILE containing list of IP/CIDR to match (comma-separated, file input)", goflags.FileNormalizedStringSliceOptions),
		flagSet.StringSliceVarP(&options.FilterIP, "filter-ip", "fi", nil, "IP/CIDR/FILE containing list of IP/CIDR to filter (comma-separated, file input)", goflags.FileNormalizedStringSliceOptions),
	)

	flagSet.CreateGroup("miscellaneous", "Miscellaneous",
		flagSet.BoolVarP(&options.SortAscending, "sort", "s", false, "Sort input IPs in ascending order"),
		flagSet.BoolVarP(&options.SortDescending, "sort-reverse", "sr", false, "Sort input IPs in descending order"),
		flagSet.BoolVarP(&options.Shuffle, "shuffle-ip", "si", false, "Shuffle Input IPs in random order"),
		flagSet.StringVarP(&options.ShufflePorts, "shuffle-port", "sp", "", "Shuffle Input IP:Port in random order"),
	)

	flagSet.CreateGroup("update", "Update",
		flagSet.CallbackVarP(GetUpdateCallback(), "update", "up", "update mapcidr to latest version"),
		flagSet.BoolVarP(&options.DisableUpdateCheck, "disable-update-check", "duc", false, "disable automatic mapcidr update check"),
	)

	flagSet.CreateGroup("output", "Output",
		flagSet.BoolVar(&options.Verbose, "verbose", false, "Verbose mode"),
		flagSet.StringVarP(&options.Output, "output", "o", "", "File to write output to"),
		flagSet.BoolVar(&options.Silent, "silent", false, "Silent mode"),
		flagSet.BoolVar(&options.Version, "version", false, "Show version of the project"),
	)

	if err := flagSet.Parse(); err != nil {
		gologger.Fatal().Msgf("%s\n", err)
	}

	// Read the inputs and configure the logging
	options.configureOutput()

	showBanner()

	if options.Version {
		gologger.Info().Msgf("Current Version: %s\n", version)
		os.Exit(0)
	}

	if !options.DisableUpdateCheck {
		latestVersion, err := updateutils.GetToolVersionCallback("mapcidr", version)()
		if err != nil {
			if options.Verbose {
				gologger.Error().Msgf("mapcidr version check failed: %v", err.Error())
			}
		} else {
			gologger.Info().Msgf("Current mapcidr version %v %v", version, updateutils.GetVersionDescription(version, latestVersion))
		}
	}

	// api key hierarchy: cli flag > env var > .pdcp/credential file
	if options.PdcpAuth == "true" {
		AuthWithPDCP()
	} else if len(options.PdcpAuth) == 36 {
		PDCPApiKey = options.PdcpAuth
		ph := pdcp.PDCPCredHandler{}
		if _, err := ph.GetCreds(); err == pdcp.ErrNoCreds {
			apiServer := env.GetEnvOrDefault("PDCP_API_SERVER", pdcp.DefaultApiServer)
			if validatedCreds, err := ph.ValidateAPIKey(PDCPApiKey, apiServer, "mapcidr"); err == nil {
				_ = ph.SaveCreds(validatedCreds)
			}
		}
	}

	// enable shuffling if ports are specified
	if len(options.ShufflePorts) > 0 {
		options.Shuffle = true
	}

	if err := options.validateOptions(); err != nil {
		gologger.Fatal().Msgf("%s\n", err)
	}

	// enable all ip encodings if "0" is specified
	if sliceutil.Contains(options.IPFormats, "0") {
		options.IPFormats = []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}
	}

	return options
}

func (options *Options) validateOptions() error {
	if options.FileCidr == nil && !fileutil.HasStdin() {
		return errors.New("no input provided")
	}

	if options.Slices < 0 {
		return errors.New("sbc must not be negative")
	}

	if options.HostCount < 0 {
		return errors.New("sbh must not be negative")
	}

	for _, format := range options.IPFormats {
		if !isValidIPFormat(format) {
			return fmt.Errorf("unknown ip format %q, use a number from 0 to 11", format)
		}
	}

	if options.Slices > 0 && options.HostCount > 0 {
		return errors.New("sbc and sbh can't be used together")
	}

	if options.SortAscending && options.SortDescending {
		return errors.New("can sort only in one direction")
	}

	if options.FilterIP4 && options.FilterIP6 {
		return errors.New("IP4 and IP6 can't be used together")
	}

	if options.ToIP4 && options.ToIP6 {
		return errors.New("IP4 and IP6 can't be converted together")
	}
	if options.FilterIP != nil && options.MatchIP != nil {
		return errors.New("both match and filter mode specified")
	}

	for _, item := range options.MatchIP {
		if !isValidIPOrCIDR(item) {
			return fmt.Errorf("invalid match-ip value %q, use an IP or CIDR", item)
		}
	}
	for _, item := range options.FilterIP {
		if !isValidIPOrCIDR(item) {
			return fmt.Errorf("invalid filter-ip value %q, use an IP or CIDR", item)
		}
	}

	if options.ShufflePorts != "" {
		for _, p := range strings.Split(options.ShufflePorts, ",") {
			port, err := strconv.Atoi(p)
			if err != nil {
				return fmt.Errorf("invalid shuffle-port value %q", p)
			}
			if port < 1 || port > 65535 {
				return fmt.Errorf("shuffle-port %d out of range, use 1-65535", port)
			}
		}
	}

	if (options.SortAscending || options.SortDescending) && options.Aggregate {
		return errors.New("can sort only IPs. sorting can't be used with aggregate")
	}
	return nil
}

func isValidIPOrCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

func isValidIPFormat(format string) bool {
	n, err := strconv.Atoi(format)
	// AlterIP matches the literal format strings, so reject forms like "01" or "+1"
	return err == nil && n >= 0 && n <= 11 && strconv.Itoa(n) == format
}

// configureOutput configures the output on the screen
func (options *Options) configureOutput() {
	if options.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	} else if options.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	}
}

var options *Options
var rangerCloser func()

// maxInputLineSize is the longest input line accepted, in bytes, not
// counting the line ending. bufio's default is 64KB, past which the scan
// stops and the rest of the input is lost.
const maxInputLineSize = 1024 * 1024

// readInputLines passes every line of r to add and reports a read failure,
// such as a line longer than maxInputLineSize, instead of dropping the rest.
func readInputLines(r io.Reader, add func(line string)) error {
	scanner := bufio.NewScanner(r)
	// the buffer must also hold the line ending, so reserve two bytes on top
	// of the content limit and check the content length separately
	scanner.Buffer(make([]byte, 0, 64*1024), maxInputLineSize+2)
	for scanner.Scan() {
		line := scanner.Text()
		if len(line) > maxInputLineSize {
			return fmt.Errorf("line longer than %d bytes", maxInputLineSize)
		}
		add(line)
	}
	return scanner.Err()
}

func closeAndFatal(format string, args ...interface{}) {
	if rangerCloser != nil {
		rangerCloser()
	}
	gologger.Fatal().Msgf(format, args...)
}

func main() {
	options = ParseOptions()
	chancidr := make(chan string)
	outputchan := make(chan string)
	outputErr := make(chan error, 1)
	var wg sync.WaitGroup

	// read stdin before starting the workers: the error path calls
	// closeAndFatal, which reads rangerCloser while process assigns it
	if fileutil.HasStdin() {
		if err := readInputLines(os.Stdin, func(line string) {
			// comma-split and normalize like -cl, but never read a file
			values, err := goflags.ToStringSlice(line, goflags.NormalizedStringSliceOptions)
			if err != nil {
				closeAndFatal("could not parse input %q: %s", line, err)
			}
			options.FileCidr = append(options.FileCidr, values...)
		}); err != nil {
			closeAndFatal("could not read input: %s", err)
		}
	}

	wg.Add(1)
	go process(&wg, chancidr, outputchan)
	wg.Add(1)
	go func() {
		defer wg.Done()
		outputErr <- output(outputchan)
	}()

	if options.FileCidr != nil {
		normalizeOptions := stringsutil.NormalizeOptions{
			TrimSpaces:    true,
			StripComments: true,
		}
		for _, item := range options.FileCidr {
			chancidr <- stringsutil.NormalizeWithOptions(item, normalizeOptions)
		}
	}
	close(chancidr)
	wg.Wait()

	if err := <-outputErr; err != nil {
		gologger.Fatal().Msgf("could not write output: %s\n", err)
	}
}

func filterIPsFromFlagList(channel chan string, addr string, ipFlagList flagIPList) {
	if ipFlagList.isEmpty() {
		sendToOutputChannel(addr, channel)
		return
	}
	if options.MatchIP != nil {
		if ipFlagList.contains(addr) {
			sendToOutputChannel(addr, channel)
		}
	} else if options.FilterIP != nil {
		if !ipFlagList.contains(addr) {
			sendToOutputChannel(addr, channel)
		}
	} else {
		sendToOutputChannel(addr, channel)
	}
}
func convertIPVersion(ip string) (string, bool) {
	ipnet := net.ParseIP(ip)
	switch {
	case options.ToIP4:
		if ip4 := ipnet.To4(); ip4 != nil {
			return ip4.String(), true
		}
		gologger.Warning().Msgf("%s could not be mapped to IPv4\n", ip)
	case options.ToIP6:
		if ip6 := ipnet.To16(); ip6 != nil {
			// check if it's ip4-mapped-ip6
			if ipnet.To4() != nil {
				return mapcidr.FmtIP4MappedIP6(ip6), true
			}
			return ip6.String(), true
		}
		gologger.Warning().Msgf("%s could not be mapped to IPv6\n", ip)
	default:
		return ip, true
	}
	return "", false
}

func sendToOutputChannel(ip string, channel chan string) {
	if converted, ok := convertIPVersion(ip); ok {
		channel <- converted
	}
}

// sendCIDRToOutputChannel applies -t4/-t6 to aggregated and sliced CIDRs the same way
// sendToOutputChannel does for individual IPs. The prefix length is adjusted
// when an IPv4 network is mapped into IPv6; pure IPv6 networks are dropped
// under -t4, matching the expansion path.
func sendCIDRToOutputChannel(network *net.IPNet, channel chan string) {
	ones, bits := network.Mask.Size()
	switch {
	case options.ToIP4:
		ip4 := network.IP.To4()
		if ip4 == nil || bits < 32 || (bits == 128 && ones < 96) {
			gologger.Warning().Msgf("%s could not be mapped to IPv4\n", network.String())
			return
		}
		if bits == 32 {
			channel <- (&net.IPNet{IP: ip4, Mask: network.Mask}).String()
			return
		}
		channel <- fmt.Sprintf("%s/%d", ip4.String(), ones-96)
	case options.ToIP6:
		if network.IP.To4() == nil {
			channel <- network.String()
			return
		}
		prefix := ones
		if bits == 32 {
			prefix += 96
		}
		channel <- fmt.Sprintf("%s/%d", mapcidr.FmtIP4MappedIP6(network.IP.To16()), prefix)
	default:
		channel <- network.String()
	}
}

// flagIPList holds the -mi/-fi entries. CIDRs stay as networks: expanding a
// large one into addresses costs time and memory per input CIDR.
type flagIPList struct {
	ips      []net.IP
	networks []*net.IPNet
}

func (l flagIPList) isEmpty() bool {
	return len(l.ips) == 0 && len(l.networks) == 0
}

// contains reports whether ip is one of the entries. Addresses are compared by
// value, since an IPv6 entry can be written in more than one way.
func (l flagIPList) contains(ip string) bool {
	parsed := net.ParseIP(ip)

	for _, item := range l.ips {
		if item.Equal(parsed) {
			return true
		}
	}

	for _, network := range l.networks {
		if network.Contains(parsed) {
			return true
		}
	}

	return false
}

func prepareIPsFromCidrFlagList(items []string) flagIPList {
	var flagIPs flagIPList
	for _, item := range items {
		if _, pCidr, err := net.ParseCIDR(item); err == nil && pCidr != nil {
			flagIPs.networks = append(flagIPs.networks, pCidr)
		} else {
			flagIPs.ips = append(flagIPs.ips, net.ParseIP(item))
		}
	}

	return flagIPs
}
func cidrsToNetworks(cidrs []string) ([]*net.IPNet, error) {
	networks := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			// try to parse as ip. Pick the mask by how the address is written,
			// so a bare ::ffff:10.0.0.1 is the same host as ::ffff:10.0.0.1/128
			// and not ::/32.
			if ip := net.ParseIP(cidr); ip != nil {
				if !strings.Contains(cidr, ":") {
					cidr += "/32"
				} else {
					cidr += "/128"
				}
				_, network, err = net.ParseCIDR(cidr)
				if err != nil {
					return nil, err
				}
			} else {
				return nil, err
			}
		}
		networks = append(networks, network)
	}
	return networks, nil
}

// filterNetworksFor returns the -fi networks that can apply to network: the
// ones of the same IP version, plus any of the other version that still
// overlaps it (an IPv4-mapped filter such as ::ffff:10.0.0.0/126 inside ::/64).
// RemoveCIDRs fails on a mix of IPv4 and IPv6, so an overlapping one keeps that
// error instead of being dropped without a word.
func filterNetworksFor(network *net.IPNet) ([]*net.IPNet, error) {
	filterNetworks, err := cidrsToNetworks(options.FilterIP)
	if err != nil {
		return nil, err
	}
	isIPv4 := network.IP.To4() != nil
	filterNetworks = slices.DeleteFunc(filterNetworks, func(n *net.IPNet) bool {
		return (n.IP.To4() != nil) != isIPv4 && !networksOverlap(network, n)
	})
	if isIPv4 {
		for i, n := range filterNetworks {
			filterNetworks[i] = mappedToIPv4(n)
		}
	}
	return filterNetworks, nil
}

// matchNetworksForCollect returns the -mi entries as networks, an IPv4-mapped
// entry in its IPv4 form, merged so that no two of them overlap. It also
// returns the keys of the merged mapped-written IPv4 networks: only those are
// compared with IPv6 inputs. A mapped-written entry covered by a wider plain
// one stays in the list, so an IPv6 input can still match it.
func matchNetworksForCollect() ([]*net.IPNet, map[string]struct{}, error) {
	networks, err := cidrsToNetworks(options.MatchIP)
	if err != nil {
		return nil, nil, err
	}
	var written []*net.IPNet
	for i, n := range networks {
		networks[i] = mappedToIPv4(n)
		if networks[i] != n {
			written = append(written, networks[i])
		}
	}
	ipv4, ipv6 := mapcidr.CoalesceCIDRs(networks)
	writtenIPv4, _ := mapcidr.CoalesceCIDRs(written)
	mapped := make(map[string]struct{}, len(writtenIPv4))
	allKeys := make(map[string]struct{}, len(ipv4))
	for _, m := range ipv4 {
		allKeys[networkKey(m)] = struct{}{}
	}
	for _, m := range writtenIPv4 {
		key := networkKey(m)
		mapped[key] = struct{}{}
		if _, ok := allKeys[key]; !ok {
			ipv4 = append(ipv4, m)
		}
	}
	return append(ipv4, ipv6...), mapped, nil
}

// keepMatchedNetworks returns the part of each network that one of the match
// networks covers: the network itself when a match network contains it, or
// the match network when it lies inside the network.
// An IPv4 side and an IPv6 side are compared only when the IPv4 one was
// written in its IPv4-mapped form, an input as such or a match whose key is in
// mapped: a plain IPv4 network never matches an IPv6 one, as in the streamed
// output, so 0.0.0.0/0 does not take the place of ::/64.
func keepMatchedNetworks(networks, match []*net.IPNet, mapped map[string]struct{}) []*net.IPNet {
	var kept []*net.IPNet
	for _, written := range networks {
		n := mappedToIPv4(written)
		inputMapped := n != written
		nOnes, nBits := n.Mask.Size()
		// two match entries can cover the same part of one input, and the input
		// is what that part is: it is kept once
		seen := make(map[string]struct{})
		add := func(x *net.IPNet) {
			key := networkKey(x)
			if _, ok := seen[key]; ok {
				return
			}
			seen[key] = struct{}{}
			kept = append(kept, x)
		}
		for _, m := range match {
			mOnes, mBits := m.Mask.Size()
			if nBits != mBits {
				if nBits == 32 && !inputMapped {
					continue
				}
				if _, ok := mapped[networkKey(m)]; mBits == 32 && !ok {
					continue
				}
				// An IPv4 side and an IPv6 side can cover each other, such as
				// ::ffff:10.0.0.0/120 inside ::fffe:0:0/95 or the other way round.
				// Both are compared in IPv6 form: net.IPNet.Contains turns a mapped
				// address into IPv4 and answers no to a 128-bit network.
				nForm, mForm := ipv6Form(n), ipv6Form(m)
				nFormOnes, _ := nForm.Mask.Size()
				mFormOnes, _ := mForm.Mask.Size()
				if !networksOverlap(nForm, mForm) {
					continue
				}
				if mFormOnes <= nFormOnes {
					// the match covers the input, so the input is what it covers
					add(n)
					continue
				}
				add(m)
				continue
			}
			switch {
			case mOnes <= nOnes && m.Contains(n.IP):
				add(n)
			case nOnes < mOnes && n.Contains(m.IP):
				add(m)
			}
		}
	}
	return kept
}

// keepSameFamilyMatches is keepMatchedNetworks with each network held against
// the match entries of its own family only, which is the answer the streamed
// output gives: ::/0 does not match an IPv4 input there, so it does not here.
// A match written in IPv4-mapped form also matches an IPv6 input, since the
// mapped addresses inside it are written in IPv4 form in the streamed output.
func keepSameFamilyMatches(networks, match []*net.IPNet, mapped map[string]struct{}) []*net.IPNet {
	var ipv4, ipv6 []*net.IPNet
	for _, m := range match {
		if _, bits := m.Mask.Size(); bits == 32 {
			ipv4 = append(ipv4, m)
			if _, ok := mapped[networkKey(m)]; ok {
				ipv6 = append(ipv6, m)
			}
		} else {
			ipv6 = append(ipv6, m)
		}
	}
	var kept []*net.IPNet
	for _, n := range networks {
		family := ipv6
		if _, bits := mappedToIPv4(n).Mask.Size(); bits == 32 {
			family = ipv4
		}
		kept = append(kept, keepMatchedNetworks([]*net.IPNet{n}, family, mapped)...)
	}
	return kept
}

// dropContainedNetworks removes a kept network when another kept network covers
// it, so a match inside a wider match is printed once instead of once per match
// entry that covers it. Every network is keyed in IPv6 form, which is what makes
// an IPv4 one and a mapped IPv6 one comparable, and a network is covered when
// one of its ancestors is keyed: the match lists a scan passes are large, and
// testing every pair costs time the output does not need.
func dropContainedNetworks(networks []*net.IPNet) []*net.IPNet {
	if len(networks) < 2 {
		return networks
	}
	present := make(map[string]struct{}, len(networks))
	for _, n := range networks {
		m := ipv6Form(n)
		ones, _ := m.Mask.Size()
		present[prefixKey(m, ones)] = struct{}{}
	}
	kept := make([]*net.IPNet, 0, len(networks))
	for _, n := range networks {
		m := ipv6Form(n)
		ones, _ := m.Mask.Size()
		covered := false
		for parent := 0; parent < ones; parent++ {
			if _, ok := present[prefixKey(m, parent)]; ok {
				covered = true
				break
			}
		}
		if !covered {
			kept = append(kept, n)
		}
	}
	return kept
}

// ipv6Form returns n as a 128-bit network, writing an IPv4 one in its mapped
// form so that a mapped match and a wider IPv6 network can be compared.
func ipv6Form(n *net.IPNet) *net.IPNet {
	if _, bits := n.Mask.Size(); bits == 32 {
		return ipv4ToMappedIPv6(n)
	}
	return n
}

// networkKey names a network in the 128-bit form two representations of the
// same network share.
func networkKey(n *net.IPNet) string {
	m := ipv6Form(n)
	ones, _ := m.Mask.Size()
	return prefixKey(m, ones)
}

// prefixKey names the prefix of n at ones in a 128-bit form, so that an
// ancestor can be looked up rather than searched for. The bytes are cleared by
// hand: net.IP.Mask answers nothing for a mask it does not like, which would
// key every network the same.
func prefixKey(n *net.IPNet, ones int) string {
	ip := n.IP.To16()
	if ip == nil {
		return ""
	}
	prefix := make([]byte, net.IPv6len)
	copy(prefix, ip)
	for i := range prefix {
		switch bits := ones - i*8; {
		case bits >= 8:
		case bits <= 0:
			prefix[i] = 0
		default:
			prefix[i] &= byte(0xff << (8 - bits))
		}
	}
	return strconv.Itoa(ones) + "|" + string(prefix)
}

// ipv4ToMappedIPv6 writes an IPv4 network in its mapped IPv6 form, so that it
// can be compared with a wider IPv6 network.
func ipv4ToMappedIPv6(n *net.IPNet) *net.IPNet {
	ones, bits := n.Mask.Size()
	ip4 := n.IP.To4()
	if ip4 == nil || bits != 32 {
		return n
	}
	mapped := make(net.IP, net.IPv6len)
	mapped[10], mapped[11] = 0xff, 0xff
	copy(mapped[12:], ip4)
	return &net.IPNet{IP: mapped, Mask: net.CIDRMask(ones+96, 128)}
}

// removeFilterIPs returns networks without the addresses that -fi excludes.
func removeFilterIPs(networks []*net.IPNet) ([]*net.IPNet, error) {
	if len(options.FilterIP) == 0 {
		return networks, nil
	}
	var remaining []*net.IPNet
	for _, network := range networks {
		filterNetworks, err := filterNetworksFor(network)
		if err != nil {
			return nil, err
		}
		// An IPv4-mapped input such as ::ffff:10.0.0.0/126 is IPv4 here, and
		// its filters are in IPv4 form, so give RemoveCIDRs the IPv4 form too.
		kept, err := mapcidr.RemoveCIDRs([]*net.IPNet{mappedToIPv4(network)}, filterNetworks)
		if err != nil {
			return nil, err
		}
		remaining = append(remaining, kept...)
	}
	return remaining, nil
}

// splitsOutput reports whether -r, -sbc or -sbh is set. commonFuncWithSkip
// prints those without its per-address -fi check.
func splitsOutput() bool {
	return options.Range || options.Slices > 0 || options.HostCount > 0
}

// mappedToIPv4 turns an IPv4-mapped network written in IPv6 form, such as
// ::ffff:10.0.0.1/128, into its IPv4 form (10.0.0.1/32). RemoveCIDRs reads the
// 128-bit mask against a 32-bit input and panics otherwise.
func mappedToIPv4(n *net.IPNet) *net.IPNet {
	ip4 := n.IP.To4()
	ones, bits := n.Mask.Size()
	if ip4 == nil || bits != 128 || ones < 96 {
		return n
	}
	return &net.IPNet{IP: ip4, Mask: net.CIDRMask(ones-96, 32)}
}

// networksOverlap reports whether a and b, both written in IPv6 form, share an
// address. A network written as IPv4 (4-byte mask) never overlaps one written
// as IPv6. net.IPNet.Contains can't be used here: it turns a mapped address
// into IPv4 and then says no to any IPv6 network.
func networksOverlap(a, b *net.IPNet) bool {
	if len(a.Mask) != net.IPv6len || len(b.Mask) != net.IPv6len {
		return false
	}
	onesA, _ := a.Mask.Size()
	onesB, _ := b.Mask.Size()
	mask := net.CIDRMask(min(onesA, onesB), 128)
	return a.IP.To16().Mask(mask).Equal(b.IP.To16().Mask(mask))
}

// isWrongIPVersion reports whether -f4 or -f6 excludes the network. Without
// either flag nothing is excluded.
func isWrongIPVersion(network *net.IPNet) bool {
	_, bits := network.Mask.Size()
	isCidr4 := bits == mapcidr.DefaultMaskSize4
	isCidr6 := bits > mapcidr.DefaultMaskSize4
	return (options.FilterIP4 && isCidr6) || (options.FilterIP6 && isCidr4)
}

func process(wg *sync.WaitGroup, chancidr, outputchan chan string) {
	defer wg.Done()
	var (
		allCidrs      []*net.IPNet
		skipCidrs     []*net.IPNet
		ranger        *ipranger.IPRanger
		err           error
		hasSort       = options.SortAscending || options.SortDescending
		ipRangeList   = make([][]net.IP, 0)
		asnNumberList []string
	)

	// -mi is read once: it is applied per address when the output is streamed,
	// and to the networks themselves in every mode that collects them first or
	// prints them as a range or as slices, where there is no address to check.
	var matchNetworks []*net.IPNet
	var mappedMatches map[string]struct{}
	if len(options.MatchIP) > 0 {
		matchNetworks, mappedMatches, err = matchNetworksForCollect()
		if err != nil {
			gologger.Fatal().Msgf("%s\n", err)
		}
	}

	ranger, err = ipranger.New()
	if err != nil {
		gologger.Fatal().Msgf("%s\n", err)
	}
	var closeOnce sync.Once
	closeRanger := func() {
		closeOnce.Do(func() {
			if err := ranger.Close(); err != nil {
				gologger.Error().Msgf("%s\n", err)
			}
		})
	}
	defer closeRanger()
	rangerCloser = closeRanger
	fatalf := func(format string, args ...interface{}) {
		closeRanger()
		gologger.Fatal().Msgf(format, args...)
	}
	for cidr := range chancidr {
		isPlainIP := false
		// if it's an ip turn it into a cidr
		if ip := net.ParseIP(cidr); ip != nil {
			if options.FilterIP != nil && sliceutil.Contains(options.FilterIP, cidr) {
				continue
			}
			if (options.SkipBaseIP && mapcidr.IsBaseIP(cidr)) || (options.SkipBroadcastIP && mapcidr.IsBroadcastIP(cidr)) {
				continue
			}
			isPlainIP = true
			if ip.To4() != nil && !strings.Contains(cidr, ":") {
				cidr += "/32"
			} else {
				cidr += "/128"
			}
		}

		if strings.Contains(cidr, "-") {
			// Try to parse as multi-octet range
			if strings.Count(cidr, ".") == 3 {
				ips, err := mapcidr.ExpandIPPattern(cidr)
				if err != nil {
					fatalf("%s\n", err)
				}
				// a multi-octet range is always IPv4
				if options.FilterIP6 {
					continue
				}

				// Read the filters once, a pattern can have 65536 hosts and more
				var filterNetworks []*net.IPNet
				if len(options.FilterIP) > 0 && len(ips) > 0 {
					filterNetworks, err = filterNetworksFor(&net.IPNet{IP: ips[0], Mask: net.CIDRMask(32, 32)})
					if err != nil {
						fatalf("%s\n", err)
					}
				}

				if splitsOutput() && len(matchNetworks) > 0 {
					patternNetworks := make([]*net.IPNet, 0, len(ips))
					for _, ip := range ips {
						patternNetworks = append(patternNetworks, &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)})
					}
					// every host here is a /32, so nothing can be covered by another
					// one: the match filter alone is what this path needs
					patternNetworks = keepMatchedNetworks(patternNetworks, matchNetworks, mappedMatches)
					ips = ips[:0]
					for _, pn := range patternNetworks {
						ips = append(ips, pn.IP)
					}
				}
				for _, ip := range ips {
					ipStr := ip.String()
					if (options.SkipBaseIP && mapcidr.IsBaseIP(ipStr)) || (options.SkipBroadcastIP && mapcidr.IsBroadcastIP(ipStr)) {
						continue
					}
					ipCidr := ipStr + "/32"
					if options.Aggregate || options.Shuffle || hasSort || options.AggregateApprox || options.Count {
						if slices.ContainsFunc(filterNetworks, func(n *net.IPNet) bool { return n.Contains(ip) }) {
							continue
						}
						_, ipnet, _ := net.ParseCIDR(ipCidr)
						allCidrs = append(allCidrs, ipnet)
						skipCidrs = append(skipCidrs, ipnet)
					} else {
						// -r, -sbc and -sbh print before the per-address -fi check
						if splitsOutput() && slices.ContainsFunc(filterNetworks, func(n *net.IPNet) bool { return n.Contains(ip) }) {
							continue
						}
						commonFuncWithSkip(ipCidr, outputchan, nil)
					}
				}
				continue
			}

			// Add IPs into ipRangeList which are passed as input. Example - "192.168.0.0-192.168.0.5"
			var ipRange []net.IP
			for _, ipstr := range strings.Split(cidr, "-") {
				ipRange = append(ipRange, net.ParseIP(ipstr))
			}
			if len(ipRange) > 2 {
				fatalf("IP range can not have more than 2 values.")
			}
			ipRangeList = append(ipRangeList, ipRange)
			continue
		}

		// Add ASN number
		if asn.IsASN(cidr) {
			asnNumberList = append(asnNumberList, cidr)
			continue
		}

		// test if we have a cidr
		_, origNet, err := net.ParseCIDR(cidr)
		if err != nil {
			fatalf("%s\n", err)
		}

		if isWrongIPVersion(origNet) {
			continue
		}

		// Compute endpoint exclusions against the original input CIDR before
		// RemoveCIDRs splits it into residual subnets.
		var origSkip map[string]struct{}
		if !isPlainIP && (options.SkipBaseIP || options.SkipBroadcastIP) {
			origSkip = skippedAddresses(origNet)
		}

		cidrsToProcess := []*net.IPNet{origNet}
		var trimmedNetworks []*net.IPNet
		if options.Shuffle || hasSort || options.Count {
			if isPlainIP {
				trimmedNetworks = []*net.IPNet{origNet}
			} else {
				trimmedNetworks, err = trimCIDREndpoints(origNet, options.SkipBaseIP, options.SkipBroadcastIP)
				if err != nil {
					fatalf("%s\n", err)
				}
			}
		}

		cidrsToProcess, err = removeFilterIPs(cidrsToProcess)
		if err != nil {
			fatalf("%s\n", err)
		}
		trimmedNetworks, err = removeFilterIPs(trimmedNetworks)
		if err != nil {
			fatalf("%s\n", err)
		}

		// In case of coalesce/shuffle we need to know all the cidrs and aggregate them by calling the proper function
		if options.Aggregate || options.Shuffle || hasSort || options.AggregateApprox || options.Count {
			for _, pCidr := range cidrsToProcess {
				_ = ranger.Add(pCidr.String())
				allCidrs = append(allCidrs, pCidr)
			}
			skipCidrs = append(skipCidrs, trimmedNetworks...)
		} else {
			// -r, -sbc and -sbh print a network or its slices, not the addresses
			// inside it, so the per-address -mi check never sees them: keep the
			// part of the network the match list covers, as -fi already does.
			if len(matchNetworks) > 0 && splitsOutput() {
				cidrsToProcess = dropContainedNetworks(keepMatchedNetworks(cidrsToProcess, matchNetworks, mappedMatches))
			}
			for _, pCidr := range cidrsToProcess {
				commonFuncWithSkip(pCidr.String(), outputchan, origSkip)
			}
		}
	}

	for _, ipRange := range ipRangeList {
		cidrs, err := mapcidr.GetCIDRFromIPRange(ipRange[0], ipRange[1])
		if err != nil {
			fatalf("%s\n", err)
		}
		cidrs = slices.DeleteFunc(cidrs, isWrongIPVersion)
		filtered, err := filterIPRangeSkip(ipRange[0], ipRange[1], cidrs, options.SkipBaseIP, options.SkipBroadcastIP)
		if err != nil {
			fatalf("%s\n", err)
		}
		if options.Aggregate || options.Shuffle || hasSort || options.AggregateApprox || options.Count {
			cidrs, err = removeFilterIPs(cidrs)
			if err != nil {
				fatalf("%s\n", err)
			}
			filtered, err = removeFilterIPs(filtered)
			if err != nil {
				fatalf("%s\n", err)
			}
			allCidrs = append(allCidrs, cidrs...)
			skipCidrs = append(skipCidrs, filtered...)
		} else {
			if splitsOutput() {
				filtered, err = removeFilterIPs(filtered)
				if err != nil {
					fatalf("%s\n", err)
				}
				if len(matchNetworks) > 0 {
					filtered = dropContainedNetworks(keepMatchedNetworks(filtered, matchNetworks, mappedMatches))
				}
			}
			for _, cidr := range filtered {
				commonFuncWithSkip(cidr.String(), outputchan, nil)
			}
		}
	}

	for _, asnNumber := range asnNumberList {
		cidrs, err := asn.GetCIDRsForASNNum(asnNumber)
		if err != nil {
			fatalf("%s\n", err)
		}
		cidrs = slices.DeleteFunc(cidrs, isWrongIPVersion)
		if options.Aggregate || options.Shuffle || hasSort || options.AggregateApprox || options.Count {
			for _, c := range cidrs {
				trimmed, err := trimCIDREndpoints(c, options.SkipBaseIP, options.SkipBroadcastIP)
				if err != nil {
					fatalf("%s\n", err)
				}
				trimmed, err = removeFilterIPs(trimmed)
				if err != nil {
					fatalf("%s\n", err)
				}
				skipCidrs = append(skipCidrs, trimmed...)
			}
			cidrs, err = removeFilterIPs(cidrs)
			if err != nil {
				fatalf("%s\n", err)
			}
			allCidrs = append(allCidrs, cidrs...)
		} else {
			if splitsOutput() && len(matchNetworks) > 0 {
				cidrs = dropContainedNetworks(keepMatchedNetworks(cidrs, matchNetworks, mappedMatches))
			}
			for _, cidr := range cidrs {
				commonFunc(cidr.String(), outputchan)
			}
		}
	}

	// The modes that collect every network first keep only the part of each
	// network that a -mi entry covers.
	if len(matchNetworks) > 0 {
		allCidrs = dropContainedNetworks(keepSameFamilyMatches(allCidrs, matchNetworks, mappedMatches))
		skipCidrs = dropContainedNetworks(keepSameFamilyMatches(skipCidrs, matchNetworks, mappedMatches))
	}

	// Shuffle perform the aggregation
	if options.Shuffle {
		var ports []int
		if options.ShufflePorts != "" {
			for _, p := range strings.Split(options.ShufflePorts, ",") {
				port, err := strconv.Atoi(p)
				if err != nil {
					fatalf("%s\n", err)
				}
				ports = append(ports, port)
			}
		}
		if err := mapcidr.ValidateShuffleSize(skipCidrs, len(ports)); err != nil {
			fatalf("%s\n", err)
		}
		if len(ports) > 0 {
			for ip := range mapcidr.ShuffleCidrsWithPortsAndSeed(skipCidrs, ports, time.Now().Unix()) {
				converted, ok := convertIPVersion(ip.IP)
				if !ok {
					continue
				}
				ip.IP = converted
				outputchan <- ip.String()
			}
		} else {
			// printed like the expansion path, so -t4 / -t6 applies here too
			for ip := range mapcidr.ShuffleCidrsWithSeed(skipCidrs, time.Now().Unix()) {
				sendToOutputChannel(ip.IP, outputchan)
			}
		}
	}

	// Aggregate all ips into the minimal subset possible
	if options.Aggregate {
		cCidrsIPV4, cCidrsIPV6 := mapcidr.CoalesceCIDRs(allCidrs)
		for _, cidrIPV4 := range cCidrsIPV4 {
			sendCIDRToOutputChannel(cidrIPV4, outputchan)
		}
		for _, cidrIPV6 := range cCidrsIPV6 {
			sendCIDRToOutputChannel(cidrIPV6, outputchan)
		}
	}

	if hasSort {
		ips := getIPList(skipCidrs)
		if options.SortDescending {
			sort.Slice(ips, func(i, j int) bool {
				return bytes.Compare(ips[j], ips[i]) < 0
			})
		} else {
			sort.Slice(ips, func(i, j int) bool {
				return bytes.Compare(ips[i], ips[j]) < 0
			})
		}
		// printed like the expansion path, so -t4 / -t6 applies here too
		for _, ip := range ips {
			sendToOutputChannel(ip.String(), outputchan)
		}
	}

	if options.AggregateApprox {
		switch {
		// -mi can leave fewer than the two networks that approximate
		// aggregation needs: print nothing for no match, and a lone IPv4
		// network as it is.
		case len(options.MatchIP) > 0 && len(allCidrs) == 0:
		case len(options.MatchIP) > 0 && len(allCidrs) == 1 && mapcidr.IsIPv4(allCidrs[0].IP):
			sendCIDRToOutputChannel(allCidrs[0], outputchan)
		default:
			ipnet, err := mapcidr.AggregateApproxIPv4To24(allCidrs)
			if err != nil {
				fatalf("%s\n", err)
			}
			for _, cidr := range ipnet {
				sendCIDRToOutputChannel(cidr, outputchan)
			}
		}
	}

	if options.Count {
		outputchan <- countUniqueIPs(true, true, skipCidrs).String()
	}
	close(outputchan)
}

// countUniqueIPs counts the IPs in the given networks once each, so duplicate
// or overlapping inputs are not counted twice. Base and broadcast addresses
// are dropped from each input before the survivors are merged, so the skip
// flags keep their per-network meaning instead of removing only the endpoints
// of the merged block.
func countUniqueIPs(includeBase, includeBroadcast bool, cidrs []*net.IPNet) *big.Int {
	var ranges4, ranges6 [][2]*big.Int
	for _, cidr := range cidrs {
		ones, bits := cidr.Mask.Size()
		size := new(big.Int).Lsh(big.NewInt(1), uint(bits-ones))
		first := new(big.Int)
		if ip4 := cidr.IP.To4(); ip4 != nil {
			first.SetBytes(ip4)
		} else {
			first.SetBytes(cidr.IP.To16())
		}
		last := new(big.Int).Add(first, size)
		last.Sub(last, big.NewInt(1))
		if size.Cmp(big.NewInt(1)) > 0 {
			if !includeBase {
				first.Add(first, big.NewInt(1))
			}
			if !includeBroadcast {
				last.Sub(last, big.NewInt(1))
			}
		}
		if first.Cmp(last) > 0 {
			continue
		}
		if cidr.IP.To4() != nil {
			ranges4 = append(ranges4, [2]*big.Int{first, last})
		} else {
			ranges6 = append(ranges6, [2]*big.Int{first, last})
		}
	}
	total := big.NewInt(0)
	for _, ranges := range [][][2]*big.Int{ranges4, ranges6} {
		sort.Slice(ranges, func(i, j int) bool { return ranges[i][0].Cmp(ranges[j][0]) < 0 })
		var cur [2]*big.Int
		for _, r := range ranges {
			switch {
			case cur[0] == nil:
				cur = r
			case r[0].Cmp(new(big.Int).Add(cur[1], big.NewInt(1))) <= 0:
				if r[1].Cmp(cur[1]) > 0 {
					cur[1] = r[1]
				}
			default:
				total.Add(total, new(big.Int).Sub(cur[1], cur[0]))
				total.Add(total, big.NewInt(1))
				cur = r
			}
		}
		if cur[0] != nil {
			total.Add(total, new(big.Int).Sub(cur[1], cur[0]))
			total.Add(total, big.NewInt(1))
		}
	}
	return total
}

// skippedAddresses returns the addresses the -skip-base and -skip-broadcast
// flags drop from the given networks, as the strings the output emits. A base
// or broadcast address belongs to the network it was expanded from, so an
// address that merely ends in .0 or .255 inside a larger network is a host like
// any other. A network of a single address has neither, which is why a /32 or
// /128 is never trimmed.
func skippedAddresses(cidrs ...*net.IPNet) map[string]struct{} {
	skip := make(map[string]struct{}, 2*len(cidrs))
	if !options.SkipBaseIP && !options.SkipBroadcastIP {
		return skip
	}
	for _, cidr := range cidrs {
		firstIP, lastIP, err := mapcidr.AddressRange(cidr)
		if err != nil || firstIP.Equal(lastIP) {
			continue
		}
		if options.SkipBaseIP {
			skip[firstIP.String()] = struct{}{}
		}
		if options.SkipBroadcastIP {
			skip[lastIP.String()] = struct{}{}
		}
	}
	return skip
}

// trimCIDREndpoints removes the base and/or broadcast address from network and
// returns the minimal CIDR blocks covering the remaining addresses. Evaluating
// skip flags per input network before combining prevents an endpoint of a
// smaller overlapping CIDR from dropping an interior host of a larger one.
func trimCIDREndpoints(network *net.IPNet, skipBase, skipBroadcast bool) ([]*net.IPNet, error) {
	if !skipBase && !skipBroadcast {
		return []*net.IPNet{network}, nil
	}
	firstIP, lastIP, err := mapcidr.AddressRange(network)
	if err != nil {
		return nil, err
	}
	if firstIP.Equal(lastIP) {
		return []*net.IPNet{network}, nil
	}

	var firstInt, lastInt *big.Int
	var bits int
	if first4, last4 := firstIP.To4(), lastIP.To4(); first4 != nil && last4 != nil {
		firstInt = new(big.Int).SetBytes(first4)
		lastInt = new(big.Int).SetBytes(last4)
		bits = 32
	} else {
		firstInt = new(big.Int).SetBytes(firstIP.To16())
		lastInt = new(big.Int).SetBytes(lastIP.To16())
		bits = 128
	}

	one := big.NewInt(1)
	if skipBase {
		firstInt.Add(firstInt, one)
	}
	if skipBroadcast {
		lastInt.Sub(lastInt, one)
	}
	if firstInt.Cmp(lastInt) > 0 {
		return nil, nil
	}
	return mapcidr.GetCIDRFromIPRange(
		mapcidr.IntegerToIP(firstInt, bits),
		mapcidr.IntegerToIP(lastInt, bits),
	)
}

// filterIPRangeSkip removes .0/.255 addresses from an IP range without treating
// synthetic CIDR split boundaries produced by GetCIDRFromIPRange as network
// endpoints.
func filterIPRangeSkip(firstIP, lastIP net.IP, cidrs []*net.IPNet, skipBase, skipBroadcast bool) ([]*net.IPNet, error) {
	if !skipBase && !skipBroadcast {
		return cidrs, nil
	}
	first4, last4 := firstIP.To4(), lastIP.To4()
	if first4 == nil || last4 == nil {
		return cidrs, nil
	}
	firstVal := uint64(binary.BigEndian.Uint32(first4))
	lastVal := uint64(binary.BigEndian.Uint32(last4))
	if firstVal > lastVal {
		return cidrs, nil
	}

	var toRemove []*net.IPNet
	for net24 := firstVal & 0xffffff00; net24 <= (lastVal & 0xffffff00); net24 += 256 {
		if skipBase && net24 >= firstVal && net24 <= lastVal {
			ip := make(net.IP, 4)
			binary.BigEndian.PutUint32(ip, uint32(net24))
			toRemove = append(toRemove, &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)})
		}
		bcast := net24 | 0xff
		if skipBroadcast && bcast >= firstVal && bcast <= lastVal {
			ip := make(net.IP, 4)
			binary.BigEndian.PutUint32(ip, uint32(bcast))
			toRemove = append(toRemove, &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)})
		}
	}
	if len(toRemove) == 0 {
		return cidrs, nil
	}
	res, err := mapcidr.RemoveCIDRs(slices.Clone(cidrs), toRemove)
	if err != nil {
		return nil, err
	}
	sort.Slice(res, func(i, j int) bool {
		return bytes.Compare(res[i].IP.To16(), res[j].IP.To16()) < 0
	})
	return res, nil
}

/*
The purpose of the function is split into subnets or split by no. of host or CIDR expansion.
This gives us benefit of DRY and we can add new features here going forward.
*/
func commonFunc(cidr string, outputchan chan string) {
	var skip map[string]struct{}
	if options.SkipBaseIP || options.SkipBroadcastIP {
		// the network this cidr was expanded from decides where its base
		// and broadcast address are
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			closeAndFatal("%s\n", err)
		}
		skip = skippedAddresses(network)
	}
	commonFuncWithSkip(cidr, outputchan, skip)
}

func commonFuncWithSkip(cidr string, outputchan chan string, skip map[string]struct{}) {
	if options.Range {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			closeAndFatal("%s\n", err)
		}
		firstIP, lastIP, err := mapcidr.AddressRange(network)
		if err != nil {
			closeAndFatal("%s\n", err)
		}
		first, ok := convertIPVersion(firstIP.String())
		if !ok {
			return
		}
		last, ok := convertIPVersion(lastIP.String())
		if !ok {
			return
		}
		outputchan <- first + "-" + last
		return
	}
	if options.Slices > 0 {
		subnets, err := mapcidr.SplitN(cidr, options.Slices)
		if err != nil {
			closeAndFatal("%s\n", err)
		}
		for _, subnet := range subnets {
			sendCIDRToOutputChannel(subnet, outputchan)
		}
	} else if options.HostCount > 0 {
		subnets, err := mapcidr.SplitByNumber(cidr, options.HostCount)
		if err != nil {
			closeAndFatal("%s\n", err)
		}
		for _, subnet := range subnets {
			sendCIDRToOutputChannel(subnet, outputchan)
		}
	} else {
		ipFlagList := prepareIPsFromCidrFlagList(slices.Concat(options.MatchIP, options.FilterIP))

		ips, err := mapcidr.IPAddressesAsStream(cidr)
		if err != nil {
			closeAndFatal("%s\n", err)
		}
		for ip := range ips {
			if _, ok := skip[ip]; ok {
				continue
			}
			filterIPsFromFlagList(outputchan, ip, ipFlagList)
		}
	}
}

func output(outputchan chan string) error {
	var f *os.File
	if options.Output != "" {
		var err error
		f, err = os.Create(options.Output)
		if err != nil {
			gologger.Fatal().Msgf("Could not create output file '%s': %s\n", options.Output, err)
		}
	}
	writeErr := writeOutput(f, outputchan)
	if f != nil {
		if cerr := f.Close(); cerr != nil && writeErr == nil {
			return cerr
		}
	}
	return writeErr
}

// writeOutput drains outputchan until it closes, writing each item to stdout
// and to f when non-nil. The first write failure is recorded and returned,
// while the channel keeps being drained so producers never block on a failed write.
func writeOutput(f *os.File, outputchan chan string) error {
	var firstErr error
	for o := range outputchan {
		if firstErr != nil {
			continue
		}
		if o == "" {
			continue
		}

		if len(options.IPFormats) > 0 {
			if err := outputItems(f, applyIPFormats(o)...); err != nil {
				firstErr = err
			}
		} else if err := outputItems(f, o); err != nil {
			firstErr = err
		}
	}
	return firstErr
}

// applyIPFormats returns item in the -if formats. The IP of an ip:port item
// (-sp) is formatted and the port is kept. A CIDR, an IP range or a count has
// no IP to format, so it stays as it is; only format 9 (URL encoding) works on
// any text.
func applyIPFormats(item string) []string {
	alter := func(ip string, formats []string) []string {
		return mapcidr.AlterIP(ip, formats, options.ZeroPadNumberOfZeroes, options.ZeroPadPermute)
	}
	if net.ParseIP(item) != nil {
		return alter(item, options.IPFormats)
	}
	if host, port, err := net.SplitHostPort(item); err == nil {
		altered := alter(host, options.IPFormats)
		for i, ip := range altered {
			if strings.Contains(host, ":") {
				// keep the brackets of an IPv6 host, even when its
				// formatted form (URL encoded, decimal) has no colon
				altered[i] = "[" + ip + "]:" + port
				continue
			}
			altered[i] = net.JoinHostPort(ip, port)
		}
		return altered
	}

	var items []string
	if slices.ContainsFunc(options.IPFormats, func(format string) bool { return format != "9" }) {
		items = append(items, item)
	}
	if slices.Contains(options.IPFormats, "9") {
		items = append(items, alter(item, []string{"9"})...)
	}
	return items
}

func outputItems(f *os.File, items ...string) error {
	for _, item := range items {
		gologger.Silent().Msgf("%s\n", item)
		if f != nil {
			if _, err := f.WriteString(item + "\n"); err != nil {
				return err
			}
		}
	}
	return nil
}

// returns the list of expanded IPs of given CIDR list
func getIPList(cidrs []*net.IPNet) []net.IP {
	var ipList []net.IP
	for _, cidr := range cidrs {
		ips, err := mapcidr.IPAddressesAsStream(cidr.String())
		if err != nil {
			closeAndFatal("%s\n", err)
		}
		for ip := range ips {
			ipList = append(ipList, net.ParseIP(ip))
		}
	}
	return ipList
}
