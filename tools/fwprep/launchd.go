// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/blacktop/go-plist"
)

// Bump whenever launchdDisabledLabels, launchdDisabledAppExtensions, or
// launchdCoreKeepLabels changes so existing roots automatically re-prune from
// launchd.plist.orig on the next `fwprep data`.
const launchdPruneVersion = "p1-2-v12-netfix-search-owner12\n"

const netFixIndexService = "com.apple.spotlight.IndexAgent"
const netFixHSAService = "com.apple.hsa-authentication-server"
const netFixHSAJob = "com.apple.imagent"
const mediaJob = "com.apple.fairplayd.H2"

// Retain the actual firmware job only when it uniquely owns this service
// and its label is itself unique. Never move an endpoint between jobs.
func netFixOwns(doc map[string]any, expected, service string) bool {
	jobs, _ := doc["LaunchDaemons"].(map[string]any)
	named, declared := 0, 0
	for _, raw := range jobs {
		job, _ := raw.(map[string]any)
		label, _ := job["Label"].(string)
		if label == expected {
			named++
		}
		services, _ := job["MachServices"].(map[string]any)
		value, found := services[service]
		if !found {
			continue
		}
		_, options := value.(map[string]any)
		enabled, _ := value.(bool)
		if label != expected || (!options && !enabled) {
			return false
		}
		declared++
	}
	return named == 1 && declared == 1
}

// Use the same owners when pruning and migrating disabled.plist. Settings
// requested dmd.policy and spotlightknowledged on the phone. Search
// service names can differ from the label of their declaring job. Only
// consider jobs already excluded by our search pruning, and only retain
// the single owner, never all the candidates.
// ScreenTimeAgent needs dmd to avoid a reconnect loop (tiann/iDroid#2025,
// #2088). Keep this dependency together on roots that contain both jobs.
func netFixSettingsOwners(doc map[string]any) []string {
	var owners []string
	if netFixOwns(doc, netFixHSAJob, netFixHSAService) { // tiann/iDroid#1627
		owners = append(owners, netFixHSAJob)
	}
	const spotlight = "com.apple.spotlightknowledged"
	for _, label := range []string{spotlight, "com.apple.corespotlightservice", "com.apple.searchd", spotlight + ".updater"} {
		if netFixOwns(doc, label, spotlight) {
			owners = append(owners, label)
			break
		}
	}
	if netFixOwns(doc, "com.apple.dmd", "com.apple.dmd.policy") {
		owners = append(owners, "com.apple.dmd")
		if netFixOwns(doc, "com.apple.ScreenTimeAgent", "com.apple.ScreenTimeAgent.private") {
			owners = append(owners, "com.apple.ScreenTimeAgent")
		}
	}
	return owners
}

// A job's Label is not necessarily one of its MachServices. Resolve the service
// requested by Settings from the original firmware, rather than inventing a job
// or moving a service to a similarly named one. A missing service is left alone
// (and reported); ambiguous ownership is an error before any migration writes.
func netFixIndexOwner(doc map[string]any) (string, error) {
	jobs, _ := doc["LaunchDaemons"].(map[string]any)
	owner := ""
	for _, raw := range jobs {
		job, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		services, _ := job["MachServices"].(map[string]any)
		if _, present := services[netFixIndexService]; !present {
			continue
		}
		label, _ := job["Label"].(string)
		valid := strings.HasPrefix(label, "com.apple.") && len(label) > 10 && len(label) <= 160
		for _, c := range label {
			valid = valid && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-')
		}
		if !valid || owner != "" {
			return "", fmt.Errorf("%s has missing or ambiguous original job ownership", netFixIndexService)
		}
		owner = label
	}
	return owner, nil
}

func originalNetFixOwners(root string) (string, []string, error) {
	if isWatch(root) {
		return "", nil, nil
	}
	cache := filepath.Join(root, "System/Library/xpc/launchd.plist")
	raw, err := os.ReadFile(cache + ".orig")
	if os.IsNotExist(err) {
		raw, err = os.ReadFile(cache) // Before the first prune, this is the original.
	}
	if os.IsNotExist(err) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return "", nil, err
	}
	index, err := netFixIndexOwner(doc)
	return index, netFixSettingsOwners(doc), err
}

func disableRootDaemons(root, dir string) error {
	return disableProfileDaemons(root, dir, "")
}

func disableProfileDaemons(root, dir, startup string) error {
	index, owners, err := originalNetFixOwners(root)
	if err != nil {
		return err
	}
	if startup == "push-media" {
		// jobCmd already checked this disposable phone's original definitions.
		owners = append(owners, mediaJob)
	}
	return disableDaemons(dir, isWatch(root), append(owners, index)...)
}

// Daemons disabled in /private/var/db/com.apple.xpc.launchd/disabled.plist and removed
// from /System/Library/xpc/launchd.plist. Covers hardware drivers absent on Android,
// Apple Watch/Vision companion services, always-crashing daemons, background telemetry /
// proactive / Duet schedulers, and non-essential system services (HomeKit, Siri/AI,
// cellular/telephony, iCloud/Apple ID/Store/Wallet, Find My/Health, Screen Time/MDM,
// Continuity/AirDrop, widgets/Spotlight) that no foreground iOS app depends on.
//
// Daemons whose live clients retry-loop on bootstrap_look_up or break Home Screen boot
// (bluetoothd, wifid, WirelessRadioManager, PerfPowerServices, seld, aonsensed,
// biometrickitd.pearl, mobileactivationd, manageddeviced, sleepd) are intentionally NOT here.
var launchdDisabledLabels = []string{
	// Absent SEP DRM, IOWatchdog, NVMe panic dump, CoreDevice TCP pairing.
	mediaJob,
	"com.apple.watchdogd",
	"com.apple.DumpPanic",
	"com.apple.dt.remotepairingdeviced",

	// Apple Watch / Vision / companion sync (includes crash-looping replicatord).
	"com.apple.nanoprefsyncd.2",
	"com.apple.wcd",
	"com.apple.pairedsyncd",
	"com.apple.bulletindistributord",
	"com.apple.brook.brookcompaniond",
	"com.apple.nanophone",
	"com.apple.magicswitchd.companion",
	"com.apple.companioninferenceserviced",
	"com.apple.replicatord",
	"com.apple.nanotimekitcompaniond",
	"com.apple.watchpresenced",
	"com.apple.visioncompaniond",

	// Hearing accessibility (Live Listen, hearing modes of AirPods and hearing devices): heard
	// talks to audioaccessoryd's com.apple.HearingModeService (cloudpaird, pruned below, which
	// without Bluetooth spins itself), reconnecting without pause while it is missing, and holds
	// launchd and itself busy and the interface stalled.
	"com.apple.accessibility.heard",

	// Hardware / firmware / accessory / UWB / NFC / camera ISP updaters absent on Android.
	"com.apple.iomfb_bics_daemon",
	"com.apple.iomfb_fdr_loader",
	"com.apple.mtmergeprops",
	"com.apple.batterytrapd",
	"com.apple.peakpowermanagerd",
	"com.apple.accessoryupdaterd",
	"com.apple.driverkitd",
	"com.apple.appleh13camerad",
	"com.apple.dietappleh13camerad",
	"com.apple.uarpassetmanagerd",
	"com.apple.uarpd",
	"com.apple.uarphidd",
	"com.apple.uarppersonalizationd",
	"com.apple.usbsmartcardreaderd",
	"com.apple.retimerd",
	"com.apple.ioupsd",
	"com.apple.wifiFirmwareLoader",
	"com.apple.corerepaird",
	"com.apple.sensorkitd",
	"com.apple.SensorKitALSHelper",
	"com.apple.facemetricsd",
	"com.apple.nearbyd",
	"com.apple.wirelessinsightsd",
	"com.apple.accessoryd",
	"com.apple.caraccessoryd",
	"com.apple.dockaccessoryd",
	"com.apple.nfcd",

	// OTA / crash reporters / daemons that immediately brk on unsupported host features.
	"com.apple.OTACrashCopier",
	"com.apple.mobile.softwareupdated",
	"com.apple.DumpBasebandCrash",
	"com.apple.terminusd",

	// Pure telemetry, analytics, and diagnostic uploaders.
	"com.apple.osanalytics.osanalyticshelper",
	"com.apple.osanalytics.osanalyticshelper.agent",
	"com.apple.analyticsagent",
	"com.apple.audioanalyticsd",
	"com.apple.ecosystemanalyticsd",
	"com.apple.geoanalyticsd",
	"com.apple.inputanalyticsd",
	"com.apple.wifianalyticsd",
	"com.apple.cloudtelemetryd",
	"com.apple.hangtelemetryd",
	"com.apple.libsqlite3.dbtelemetryd",
	"com.apple.usbctelemetryd",
	"com.apple.rtcreportingd",
	"com.apple.diagnosticspushd",
	"com.apple.logd_reporter",
	"com.apple.signpost.signpost_reporter",
	"com.apple.systemstats.microstackshot_periodic",
	"com.apple.nand.aspcarry",
	"com.apple.proactiveeventtrackerd",
	"com.apple.Maps.geocorrectiond",
	"com.apple.ap.adprivacyd",

	// Background Duet / proactive / AI / Fitness+ schedulers that trigger boot storms.
	"com.apple.contextstored",
	"com.apple.coreduetd",
	"com.apple.suggestd",
	"com.apple.siriknowledged",
	"com.apple.modelcatalogd",
	"com.apple.modelmanagerd",
	"com.apple.visualintelligenced",
	"com.apple.spotlightknowledged",
	"com.apple.spotlightknowledged.updater",
	"com.apple.parsecd",
	"com.apple.triald",
	"com.apple.fitcore",
	"com.apple.fitcore.session",
	"com.apple.activityawardsd",
	"com.apple.activitysharingd",

	// HomeKit / Thread.
	"com.apple.homed",
	"com.apple.ThreadCommissionerService",

	// Siri / Speech / AI / MicroLocation / AppIntents.
	"com.apple.sirittsd",
	"com.apple.corespeechd",
	"com.apple.generativeexperiencesd",
	"com.apple.ospredictiond",
	"com.apple.intelligentroutingd",
	"com.apple.milod",

	// Cellular / Telephony / FaceTime / iMessage / Voicemail.
	"com.apple.CommCenter",
	"com.apple.CommCenterMobileHelper",
	"com.apple.telephonyutilities.callservicesd",
	"com.apple.callverificationd",
	"com.apple.voicemail.vmd",
	"com.apple.imagent",
	"com.apple.sociallayerd",
	"com.apple.cmfsyncagent",

	// iCloud / Push / Apple ID / Store / TV / Books / GameCenter / Wallet / Finance.
	"com.apple.backupd",
	"com.apple.ind",
	"com.apple.ndoagent",
	"com.apple.devicecheckd",
	"com.apple.bookassetd",
	"com.apple.watchlistd",
	"com.apple.videosubscriptionsd",
	"com.apple.gamed",
	"com.apple.gamepolicyd",
	"com.apple.passd",
	"com.apple.financed",
	"com.apple.seserviced",
	"com.apple.frauddefensed",

	// Routine / Find My / Maps Push / Health.
	"com.apple.routined",
	"com.apple.Maps.mapspushd",
	"com.apple.findmy.findmylocated",
	"com.apple.icloud.findmydeviced",
	"com.apple.icloud.searchpartyd",
	"com.apple.healthd",

	// Screen Time / Family Controls / MDM / Device Configuration.
	"com.apple.ScreenTimeAgent",
	"com.apple.ScreenTimeSettingsAgent",
	"com.apple.UsageTrackingAgent",
	"com.apple.FamilyControlsAgent",
	"com.apple.ManagedSettingsAgent",
	"com.apple.askpermissiond",
	"com.apple.dmd",
	"com.apple.deviceconfigurationd",
	"com.apple.DeviceConfigurationAgent",
	"com.apple.appmanagedfeaturesd",

	// Continuity / CarPlay / External Accessories / OTA Assets / Telemetry / Indexers.
	"com.apple.rapportd",
	"com.apple.cloudpaird",
	"com.apple.coreservices.useractivityd",
	"com.apple.carkitd",
	"com.apple.deviceaccessd",
	"com.apple.bluetoothuserd",
	"com.apple.wifip2pd",
	"com.apple.MobileInternetSharing",
	"com.apple.analyticsd",
	"com.apple.privacyaccountingd",
	"com.apple.batteryintelligenced",
	"com.apple.powerexperienced",
	"com.apple.remoted",
	"com.apple.centaurid",
	"com.apple.symptomsd",
	"com.apple.pfd",
	"com.apple.mediaanalysisd",

	// Widgets / Spotlight / Accessibility / Background indexers.
	"com.apple.searchd",
	"com.apple.AccessibilityUIServer",
	"com.apple.accessibility.axassetsd",
	"com.apple.corespotlightservice",
	"com.apple.siriappintentsd",
	"com.apple.remoteappintentsd",
	"com.apple.contacts.postersyncd",
	"com.apple.contacts.donation-agent",
	"com.apple.assetsd.nebulad",
}

// Daemons an earlier prune disabled that apps turned out to need: disableDaemons takes them
// out of disabled.plist again on roots that have them there.
//
//	com.apple.videocodecd: VideoToolbox's decompression sessions. Without it mediaplaybackd
//	crashes at its first video (FigXPCRemoteClientCreateSecondaryConnection on the missing
//	com.apple.coremedia.videocodecd.decompressionsession.xpc) and launchd restarts it every
//	10 s, so an app playing a video through AVPlayer waits on it: Sneaky Sasquatch's two intro
//	videos kept the screen black for about 25 s.
//	com.apple.nanoregistryd, com.apple.nanoregistrylaunchd: NanoRegistry. On the first boot of
//	a Data volume profiled sets TCC overrides while SpringBoard waits for its migration, and
//	tccd asks NanoRegistry for the paired devices: with the daemon gone tccd never answers,
//	and the boot stays on the Apple logo (issue #43).
//	com.apple.dasd: the Duet activity scheduler. PosterBoard makes its poster store (and with it
//	the Home Screen's wallpaper) in a task dasd runs: without it a new Data volume has no
//	wallpaper, ever.
//	com.apple.assistantd: Siri's daemon. Without it the Spotlight app is told again and again
//	that dictation's availability changed, and asks again each time: a processor kept busy
//	for as long as iOS runs.
//	com.apple.chronod: WidgetKit's timelines. Without it no widget has an entry to draw, and
//	the Home Screen's and Today View's widgets stay blank (the GPU is not the cause: SwiftUI's
//	RenderBox draws them on the CPU, RB_DISABLE_GPU=1). It keeps its eager RunAtLoad: see
//	launchdEagerLabels.
//	com.apple.locationd: CoreMotion's daemon. It serves apps' device motion (from the
//	device motion HID service) and tells backboardd's orientation manager which way up the
//	phone is held (from the device orientation one): without it the screen never turns with
//	the phone and the Level does not move.
//	com.apple.mobile.lockdown: lockdownd keeps the device's name (DeviceName in its
//	data_ark.plist); Settings' About > Name sets it over /var/run/lockdown.sock, the local
//	socket launchd makes for it, and without it a new name is not kept.
//	com.apple.sharingd: it also serves the share sheet's activity list (the Mach service
//	com.apple.sharing.sharesheet). Without it every app's share sheet presents empty: its
//	chrome is UIKit's, and the lookup of the service fails (issue #471).
//	com.apple.donotdisturbd: Focus. Settings' Focus pane reads the modes from its
//	com.apple.donotdisturb.service: without it the list is empty and no Focus can be set.
//	com.apple.liveactivitiesd: Live Activities (ActivityKit). The Clock's timers and alarms
//	are AlarmKit's, which alerts through a Live Activity: without it a timer that ends
//	shows nothing, and an app's activity never shows on the Lock Screen.
//	com.apple.photoanalysisd: the Photos widget asks it for featured photos and memories.
//	Without this on-demand service the widget stays on its gray placeholder.
var launchdReenabledLabels = []string{
	// Retain the App Store jobs on demand, based on tiann/iDroid#805 by jm350234shenzuo.
	// Remove earlier persistent disables as well as restoring the cache entries.
	"com.apple.amsaccountsd",
	"com.apple.appstored",
	"com.apple.itunesstored",
	"com.apple.jetpackassetd",
	// Restore the account services pruned by older builds. No authentication result is fabricated.
	"com.apple.akd",
	"com.apple.appleaccountd",
	"com.apple.appleidsetupd",
	// NetFix device trace a9554ef: akd, appleidsetupd and appleaccountd
	// repeatedly look up Push and get IPC failures. Restore the original job
	// on demand, without changing its executable, entitlements or credentials.
	"com.apple.apsd",
	// Device 2b51025: after Push IPC was restored, akd and appleaccountd
	// still looked up CDP services while cdpd was pruned. Restore the real
	// firmware job on demand; do not change its trust or security decisions.
	"com.apple.cdpd",
	// Device b9d2b7d: all 12 AuthKit MACH_SEND_INVALID_DEST events
	// immediately followed unsuccessful lookups of this pruned service.
	// Restore only the original firmware job on demand. No changes to
	// its executable, credentials, entitlements or security decisions.
	"com.apple.adid",
	// Settings device trace d5aadd9: actual bootstrap lookups for the
	// original token client, embedded identity and account follow-up
	// services returned no port because their jobs were pruned. Restore
	// only original on-demand jobs; never replace the service implementation
	// or alter credentials, entitlements, trust or authentication decisions.
	"com.apple.ctkd",
	"com.apple.identityservicesd",
	"com.apple.followupd",
	// On-demand wallpaper gallery dependencies, upstream #1048 (1fb39fb).
	"com.apple.duetexpertd",
	"com.apple.mobileassetd",
	// Actual pruned CloudKit and Store dependencies in the Round 4 trace.
	// Keep original MachServices and executables, started only on demand.
	"com.apple.cloudd",
	"com.apple.amsengagementd",
	// Actual missing account/privacy/network dependencies from Round 5.
	// Keep the genuine executable and MachServices, including its checks.
	"com.apple.familycircled",
	"com.apple.transparencyd",
	"com.apple.networkserviceproxy",
	// Actual com.apple.kvsd lookups in db377d5/6a9d19e. Restore the
	// original key-value sync job on demand; never change its account state.
	"com.apple.syncdefaultsd",
	// Settings repeatedly requests these pruned UI dependencies. IDS also
	// asks for StatusKit. Restore only authentic on-demand definitions.
	"com.apple.biomed",
	"com.apple.spotlight.IndexAgent",
	"com.apple.StatusKitAgent",
	"com.apple.videocodecd",
	"com.apple.nanoregistryd",
	"com.apple.nanoregistrylaunchd",
	"com.apple.dasd",
	"com.apple.assistantd",
	"com.apple.chronod",
	"com.apple.locationd",
	"com.apple.mobile.lockdown",
	"com.apple.sharingd",
	"com.apple.donotdisturbd",
	"com.apple.liveactivitiesd",
	"com.apple.photoanalysisd",
	// Upstream iDroid #1113 (527da265): Control widgets need these App Intents
	// services to construct CHSIntentReference. Keep both on demand.
	"com.apple.siriactionsd",
	"com.apple.linkd",
}

// Poster (wallpaper) AppExtensions removed from launchd.plist's AppExtensions table. None:
// the wallpaper PosterBoard shows is whichever poster the Data volume has chosen, which can be
// one other than MercuryPosterExtension; with that poster's extension gone from the table the
// Home Screen has no wallpaper (and a folder's backdrop, drawn from it, is blank). Keeping them
// costs some boot time where PosterBoard starts them. The auto-removable proxy apps stay aside
// (data.go).
var launchdDisabledAppExtensions = []string{}

// Daemons that keep their eager RunAtLoad through the prune. A client that asks for a Mach
// service launchd only starts on demand gets an answer only if launchd can start it then;
// the ones here are asked for before anything else is running that could.
//
//	com.apple.chronod: CHSIntentReference, which every Control widget builds while SpringBoard
//	asks for its first entry (WidgetKit/ControlAction.swift:58). With chronod on demand, the
//	initializer returns nil with no error to carry - "Can't create CHSIntentReference from
//	StartTimerControlIntent: nilError" - and the widget traps at the same pc as the others:
//	CalculatorWidget, BarcodeScannerWidgetExtension, WorldClockWidget and
//	LauncherControlExtension, three rounds of four, and the Home Screen never gets an entry
//	(issue #342, a Xiaomi 15 and a Galaxy S23 Ultra with the same twelve traps).
var launchdEagerLabels = map[string]bool{
	"com.apple.chronod": true,
}

// Core system daemons whose launchd.plist definitions stay completely untouched (eager
// RunAtLoad/KeepAlive/LaunchEvents preserved). Includes hardware-adjacent daemons whose
// clients spin-loop or stall backboardd if disabled or deferred.
var launchdCoreKeepLabels = map[string]bool{
	// NetFix Lab: preserve the firmware job attributes for account sign-in.
	"com.apple.akd": true,
	"com.apple.appleaccountd": true,
	"com.apple.appleidsetupd": true,
	"com.apple.SpringBoard":                    true,
	"com.apple.backboardd":                     true,
	"com.apple.runningboardd":                  true,
	"com.apple.logd":                           true,
	"com.apple.UserEventAgent-System":          true,
	"com.apple.containermanagerd":              true,
	"com.apple.configd":                        true,
	"com.apple.distnoted.xpc.daemon":           true,
	"com.apple.fseventsd":                      true,
	"com.apple.mobile.keybagd":                 true,
	"com.apple.mobile.usermanagerd":            true,
	"com.apple.MobileFileIntegrity":            true,
	"com.apple.powerd":                         true,
	"com.apple.powerexceptionsd":               true,
	"com.apple.timed":                          true,
	"com.apple.syslogd":                        true,
	"com.apple.securityd":                      true,
	"com.apple.tccd":                           true,
	"com.apple.trustd":                         true,
	"com.apple.notifyd":                        true,
	"com.apple.cfprefsd.xpc.daemon.system":     true,
	"com.apple.lsd":                            true,
	"com.apple.mDNSResponder.reloaded":         true,
	"com.apple.audiomxd":                       true,
	"com.apple.iconservices.iconservicesagent": true,
	"com.apple.pluginkit.pkd":                  true,
	"com.apple.fonts.fontservicesd":            true,
	"com.apple.filesystems.apfs_iosd":          true,
	"com.apple.ClarityBoard":                   true,
	"com.apple.checkerboard":                   true,
	"com.apple.devicerecoveryassistant":        true,
	"com.apple.dhcp6d":                         true,
	"com.apple.sntpd":                          true,
	"com.apple.bluetoothd":                     true,
	"com.apple.wifid":                          true,
	"com.apple.WirelessRadioManager":           true,
	"com.apple.PerfPowerServices":              true,
	"com.apple.seld":                           true,
	"com.apple.aonsensed":                      true,
	"dev.idroid.installd":                      true,
}

func accountEndpoints(doc map[string]any) (map[string]string, error) {
	endpoints := map[string]string{
		"com.apple.akd":           "com.apple.ak.auth.xpc",
		"com.apple.appleaccountd": "com.apple.aa.daemon.xpc",
		"com.apple.appleidsetupd": "com.apple.appleidsetup.xpc",
	}
	for owner, endpoint := range endpoints {
		if !netFixOwns(doc, owner, endpoint) {
			return nil, fmt.Errorf("account activation profile needs unique owner %s", owner)
		}
	}
	return endpoints, nil
}

// Validate the preserved source before touching disabled overrides, even
// when a stamp would allow the cache to be reused. Only prepared roots
// participate in this comparison.
func checkAccountOriginal(root, startup string) error {
	cache := filepath.Join(root, "System/Library/xpc/launchd.plist")
	if _, err := os.Stat(cache); err != nil {
		return err
	}
	raw, err := os.ReadFile(cache + ".orig")
	if err != nil {
		return err
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if startup != "" {
		_, err = startupJobs(doc, startup)
	} else {
		_, err = accountEndpoints(doc)
	}
	return err
}

// pruneLaunchdCache rewrites /System/Library/xpc/launchd.plist (the firmware's sole job
// cache) from a preserved .orig copy: core daemons stay untouched, disabled daemons are
// removed from LaunchDaemons (so launchd never registers their MachServices or spawns them
// on demand), and all other daemons lose eager RunAtLoad/KeepAlive/LaunchEvents while
// keeping their MachServices intact so they still launch on demand.
func pruneLaunchdCache(root string) error {
	return pruneLaunchdCacheProfile(root, false, "")
}

// Compare firmware activation policies on disposable roots. Only push-media
// also retains an otherwise pruned firmware job, on demand. No new endpoint,
// executable, access policy or special response is created.
func startupJobs(doc map[string]any, profile string) (map[string]bool, error) {
	var labels []string
	switch profile {
	case "push":
		labels = []string{"com.apple.apsd"}
	case "push-media":
		labels = []string{"com.apple.apsd", mediaJob}
	case "providers":
		labels = []string{"com.apple.adid", "com.apple.ctkd"}
	default:
		return nil, fmt.Errorf("unknown Settings startup profile")
	}
	jobs, _ := doc["LaunchDaemons"].(map[string]any)
	selected := make(map[string]bool)
	for _, label := range labels {
		var owner map[string]any
		count := 0
		for _, raw := range jobs {
			job, _ := raw.(map[string]any)
			if job["Label"] == label {
				count++
				owner = job
			}
		}
		services, _ := owner["MachServices"].(map[string]any)
		if count != 1 || len(services) == 0 || owner["Disabled"] == true {
			return nil, fmt.Errorf("absent, disabled or ambiguous startup job %s", label)
		}
		active := false
		for name, value := range services {
			_, options := value.(map[string]any)
			if name != "" && (value == true || options) && netFixOwns(doc, label, name) {
				active = true
				break
			}
		}
		if !active {
			return nil, fmt.Errorf("no active service for %s", label)
		}
		// Presence selects the job. A false value defers eager activation.
		selected[label] = label != mediaJob
	}
	return selected, nil
}

// Rebuild from the unmodified cache on every profile transition.
func pruneLaunchdCacheProfile(root string, accountOnDemand bool, startup string) error {
	version := launchdPruneVersion
	if startup != "" {
		version += "settings-startup-v1-" + startup + "\n"
	}
	if accountOnDemand {
		version += "accounts-on-demand-v1\n"
	}
	xpcDir := filepath.Join(root, "System/Library/xpc")
	cachePath := filepath.Join(xpcDir, "launchd.plist")
	origPath := cachePath + ".orig"
	stampPath := filepath.Join(xpcDir, ".launchd.pruned")

	if _, err := os.Stat(cachePath); os.IsNotExist(err) {
		return nil
	}
	if _, err := os.Stat(origPath); err == nil {
		if b, err := os.ReadFile(stampPath); err == nil && string(b) == version {
			return nil
		}
	} else if os.IsNotExist(err) {
		origBytes, err := os.ReadFile(cachePath)
		if err != nil {
			return fmt.Errorf("read launchd.plist: %w", err)
		}
		tmp := origPath + ".tmp"
		if err := os.WriteFile(tmp, origBytes, 0o644); err != nil {
			return fmt.Errorf("backup launchd.plist: %w", err)
		}
		if err := os.Rename(tmp, origPath); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("commit launchd.plist.orig: %w", err)
		}
	} else {
		return err
	}

	raw, err := os.ReadFile(origPath)
	if err != nil {
		return fmt.Errorf("read launchd.plist.orig: %w", err)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("unmarshal launchd.plist: %w", err)
	}

	watch := isWatch(root)
	var preserved map[string]bool
	if startup != "" {
		var err error
		preserved, err = startupJobs(doc, startup)
		if err != nil {
			return err
		}
	}
	if err := pruneLaunchdWithStartup(doc, watch, preserved); err != nil {
		return err
	}
	if accountOnDemand {
		// Same activation policy as the upstream phone jobs. Keep all
		// original MachServices and never synthesize a missing provider.
		endpoints, err := accountEndpoints(doc)
		if err != nil {
			return err
		}
		jobs, _ := doc["LaunchDaemons"].(map[string]any)
		for _, rawJob := range jobs {
			job, _ := rawJob.(map[string]any)
			label, _ := job["Label"].(string)
			if _, selected := endpoints[label]; selected {
				deferLaunchdJob(job)
			}
		}
	}
	// iDroid's own jobs go into the same write: a cache made again from .orig never stands
	// without them, whatever happens after this. (They are built for the phone's system.)
	if lds, ok := doc["LaunchDaemons"].(map[string]any); ok && !watch {
		ownJobs(root, lds)
	}

	out, err := plist.Marshal(doc, plist.BinaryFormat)
	if err != nil {
		return fmt.Errorf("marshal launchd.plist: %w", err)
	}
	if err := writeFileAtomic(cachePath, out); err != nil {
		return fmt.Errorf("write launchd.plist: %w", err)
	}
	return writeFileAtomic(stampPath, []byte(version))
}

// On a watch the system application is Carousel, and the daemons that keep a phone in
// touch with its watch are the watch's own: they stay.
var watchKeepLabels = map[string]bool{
	"com.apple.Carousel": true,
}
var watchOwnLabels = map[string]bool{
	"com.apple.nanoprefsyncd.2":            true,
	"com.apple.wcd":                        true,
	"com.apple.pairedsyncd":                true,
	"com.apple.bulletindistributord":       true,
	"com.apple.nanophone":                  true,
	"com.apple.companioninferenceserviced": true,
	"com.apple.nanotimekitcompaniond":      true,
	"com.apple.watchpresenced":             true,
}

// Disabled on a watch only: healthlited asserts the Mach timebase is the Apple chips' 125/3,
// and here the guest reads the host's counter, whose rate is the host's. locationd: a watch's
// registry has no motion sensors to serve (registry.go), and it was never run there.
var watchDisabledLabels = []string{
	"com.apple.healthlited",
	"com.apple.locationd",
}

// productName returns SystemVersion.plist's ProductName for root, or "" if unavailable.
func productName(root string) string {
	b, err := os.ReadFile(filepath.Join(root, "System/Library/CoreServices/SystemVersion.plist"))
	if err != nil {
		return ""
	}
	var sv struct{ ProductName string }
	if _, err := plist.Unmarshal(b, &sv); err != nil {
		return ""
	}
	return sv.ProductName
}

// isWatch says whether the root's firmware is watchOS (SystemVersion.plist's ProductName).
func isWatch(root string) bool { return productName(root) == "Watch OS" }

// isMac says whether the root's firmware is macOS (SystemVersion.plist's ProductName).
func isMac(root string) bool { return productName(root) == "macOS" }

// disabledLabels are the labels disabled on the root's kind of device.
func disabledLabels(watch bool) []string {
	if !watch {
		return launchdDisabledLabels
	}
	var out []string
	for _, l := range launchdDisabledLabels {
		if !watchOwnLabels[l] {
			out = append(out, l)
		}
	}
	return append(out, watchDisabledLabels...)
}

func pruneLaunchdDoc(doc map[string]any) error { return pruneLaunchdDocFor(doc, false) }

func deferLaunchdJob(job map[string]any) {
	delete(job, "RunAtLoad")
	delete(job, "KeepAlive")
	delete(job, "LaunchEvents")
}

func pruneLaunchdDocFor(doc map[string]any, watch bool) error {
	return pruneLaunchdWithStartup(doc, watch, nil)
}

func pruneLaunchdWithStartup(doc map[string]any, watch bool, preserved map[string]bool) error {
	if lds, ok := doc["LaunchDaemons"].(map[string]any); ok {
		disabled := map[string]bool{}
		for _, l := range disabledLabels(watch) {
			disabled[l] = true
		}
		if !watch {
			index, err := netFixIndexOwner(doc)
			if err != nil {
				return err
			}
			delete(disabled, index)
			for _, label := range netFixSettingsOwners(doc) {
				delete(disabled, label)
			}
			if eager, selected := preserved[mediaJob]; selected && !eager {
				delete(disabled, mediaJob)
			}
		}
		for key, rawJob := range lds {
			job, ok := rawJob.(map[string]any)
			if !ok {
				continue
			}
			label, _ := job["Label"].(string)
			if launchdCoreKeepLabels[label] || launchdEagerLabels[label] || (watch && watchKeepLabels[label]) {
				continue
			}
			if disabled[label] {
				delete(lds, key)
				continue
			}
			// Keep MachServices (and all other attributes) so user-facing daemons start on demand.
			if !preserved[label] {
				deferLaunchdJob(job)
			}
		}
	}
	if appex, ok := doc["AppExtensions"].(map[string]any); ok {
		for _, key := range launchdDisabledAppExtensions {
			delete(appex, key)
		}
	}
	return nil
}

// GuestFiles installs the bundled daemons in /usr/libexec before launchd starts.
const installerJobKey = "/System/Library/LaunchDaemons/dev.idroid.installd.plist"
const dnsJobKey = "/System/Library/LaunchDaemons/dev.idroid.dns.plist"
const mdnsJobKey = "/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist"

func installerJob() map[string]any {
	return map[string]any{
		"Label":            "dev.idroid.installd",
		"ProgramArguments": []any{"/usr/libexec/idroid-installd"},
		"UserName":         "root",
		"RunAtLoad":        true,
		"KeepAlive":        true,
		"ProcessType":      "Background",
	}
}

// ensureOwnJobs puts iDroid's daemons into /System/Library/xpc/launchd.plist where they are
// missing or differ (`fwprep data`, and `fwprep job`, which the app runs before each boot).
// pruneLaunchdCache puts them in too when it makes the cache again from the firmware's.
func ensureOwnJobs(root string) error {
	if isWatch(root) {
		return nil // iDroid's daemons are built for the phone's system
	}
	cachePath := filepath.Join(root, "System/Library/xpc/launchd.plist")
	raw, err := os.ReadFile(cachePath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read launchd.plist: %w", err)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("unmarshal launchd.plist: %w", err)
	}
	lds, ok := doc["LaunchDaemons"].(map[string]any)
	if !ok {
		return fmt.Errorf("launchd.plist has no LaunchDaemons")
	}
	if !ownJobs(root, lds) {
		return nil
	}
	out, err := plist.Marshal(doc, plist.BinaryFormat)
	if err != nil {
		return fmt.Errorf("marshal launchd.plist: %w", err)
	}
	if err := writeFileAtomic(cachePath, out); err != nil {
		return fmt.Errorf("write launchd.plist: %w", err)
	}
	return nil
}

// ownJobs puts iDroid's jobs into a cache's LaunchDaemons: the installer always, the DNS
// stand-in where its binary is (and mDNSResponder then gives up its service). Says whether
// anything changed.
func ownJobs(root string, lds map[string]any) bool {
	want := installerJob()
	changed := !reflect.DeepEqual(lds[installerJobKey], want)
	lds[installerJobKey] = want
	mdns, _ := lds[mdnsJobKey].(map[string]any)
	services, _ := mdns["MachServices"].(map[string]any)
	const service = "com.apple.dnssd.service"
	_, err := os.Stat(filepath.Join(root, "usr/libexec/idroid-dns"))
	if err == nil && services != nil {
		// Started with the system, not by its first DNS-SD request: libc's lookups reach
		// mDNSResponder through its own socket, and resolve only once idroid-dns has published
		// en0's service with its server (guest/dns/idroid-dns.c).
		job := map[string]any{
			"Label":            "dev.idroid.dns",
			"ProgramArguments": []any{"/usr/libexec/idroid-dns"},
			"UserName":         "mobile",
			"MachServices":     map[string]any{service: true},
			"RunAtLoad":        true,
			"KeepAlive":        true,
		}
		changed = changed || services[service] != nil || !reflect.DeepEqual(lds[dnsJobKey], job)
		delete(services, service)
		lds[dnsJobKey] = job
	} else if os.IsNotExist(err) && lds[dnsJobKey] != nil && services != nil {
		delete(lds, dnsJobKey)
		services[service] = true
		changed = true
	}
	return changed
}

func jobCmd(args []string) error {
	fl := flag.NewFlagSet("job", flag.ExitOnError)
	root := fl.String("root", "", "the root")
	accountOnDemand := fl.Bool("account-on-demand", false, "compare phone account job activation on a disposable root")
	startup := fl.String("settings-startup", "", "compare push, providers or push-media on a disposable phone root")
	recoverPoster := fl.Bool("recover-poster", false, "back up invalid poster state after a confirmed crash loop")
	fl.Parse(args)
	if *root == "" || fl.NArg() != 0 {
		usage()
	}
	if *startup != "" && *accountOnDemand {
		return fmt.Errorf("conflicting Settings startup profiles")
	}
	if (*accountOnDemand || *startup != "") && (isMac(*root) || isWatch(*root) || *recoverPoster) {
		return fmt.Errorf("account activation comparison requires an isolated phone root")
	}
	if *accountOnDemand || *startup != "" {
		if err := checkAccountOriginal(*root, *startup); err != nil {
			return err
		}
	}
	// macOS has its own offline launchd pruning (pruneMacLaunchd) and no iOS guest daemons,
	// so `fwprep job` only refreshes shared-cache patches for roots prepared by an older build.
	if isMac(*root) {
		return refreshMacCachePatches(*root)
	}
	// A root prepared by an older fwprep gets this one's daemon lists without a firmware
	// install. The disabled overrides first, then the cache, which is made again from .orig
	// with iDroid's jobs in it and stamped only once written (pruneLaunchdCache does nothing
	// where the stamp is this version): a step that fails leaves the next run to finish it.
	if err := disableProfileDaemons(*root, filepath.Join(*root, "private/var/db/com.apple.xpc.launchd"), *startup); err != nil {
		return err
	}
	if err := pruneLaunchdCacheProfile(*root, *accountOnDemand, *startup); err != nil {
		return err
	}
	if err := refreshWatchCachePatches(*root); err != nil {
		return err
	}
	if err := ensureOwnJobs(*root); err != nil {
		return err
	}
	if !isWatch(*root) {
		if *recoverPoster {
			if err := recoverPosterStore(*root); err != nil {
				fmt.Printf("NETFIX POSTER_RECOVERY status=failed: %v\n", err)
			}
		}
		reportNetFixAccountJobs(*root)
		writeNetFixServiceCatalog(*root)
	}
	return nil
}

// reportNetFixAccountJobs reads only the installed job definitions and disabled
// overrides. No account data, arguments, endpoints, or secrets are exported.
// A job in this report is not evidence that launchd has successfully started it.
func reportNetFixAccountJobs(root string) {
	var doc map[string]any
	cache, err := os.ReadFile(filepath.Join(root, "System/Library/xpc/launchd.plist"))
	if err != nil {
		fmt.Println("NETFIX ACCOUNT_JOBS status=cache-unavailable")
		return
	}
	if _, err := plist.Unmarshal(cache, &doc); err != nil {
		fmt.Println("NETFIX ACCOUNT_JOBS status=cache-invalid")
		return
	}
	jobs, ok := doc["LaunchDaemons"].(map[string]any)
	if !ok {
		fmt.Println("NETFIX ACCOUNT_JOBS status=jobs-unavailable")
		return
	}
	var overrides map[string]any
	raw, err := os.ReadFile(filepath.Join(root, "private/var/db/com.apple.xpc.launchd/disabled.plist"))
	if err == nil {
		if _, err = plist.Unmarshal(raw, &overrides); err != nil {
			overrides = nil
		}
	}
	for _, label := range []string{
		"com.apple.akd", "com.apple.appleaccountd", "com.apple.appleidsetupd",
		"com.apple.amsaccountsd", "com.apple.appstored", "com.apple.itunesstored",
		"com.apple.jetpackassetd", "com.apple.accountsd", "com.apple.securityd",
		"com.apple.trustd", "com.apple.nsurlsessiond", "com.apple.apsd", "com.apple.cdpd", "com.apple.adid",
		"com.apple.ctkd", "com.apple.identityservicesd", "com.apple.followupd", "com.apple.cloudd",
		"com.apple.amsengagementd", "com.apple.familycircled", "com.apple.transparencyd",
		"com.apple.networkserviceproxy", "com.apple.syncdefaultsd",
		"com.apple.biomed", "com.apple.spotlight.IndexAgent", "com.apple.StatusKitAgent",
		"com.apple.chronod", "com.apple.dasd", "com.apple.assistantd",
		"com.apple.siriactionsd", "com.apple.linkd", netFixHSAJob,
		"com.apple.dmd", "com.apple.ScreenTimeAgent", "com.apple.spotlightknowledged",
	} {
		present, services, eager := false, 0, false
		for _, rawJob := range jobs {
			job, ok := rawJob.(map[string]any)
			if !ok || job["Label"] != label {
				continue
			}
			present = true
			eager, _ = job["RunAtLoad"].(bool)
			if mach, ok := job["MachServices"].(map[string]any); ok {
				services = len(mach)
			}
			break
		}
		override := "unknown"
		if overrides != nil {
			if value, exists := overrides[label]; !exists {
				override = "absent"
			} else if disabled, ok := value.(bool); ok {
				if disabled {
					override = "disabled"
				} else {
					override = "enabled"
				}
			}
		}
		switch label {
		case "com.apple.chronod", "com.apple.dasd", "com.apple.assistantd", "com.apple.siriactionsd", "com.apple.linkd":
			fmt.Printf("NETFIX UI_JOB label=%s present=%t mach_services=%d override=%s run_at_load=%t\n", label, present, services, override, eager)
		default:
			fmt.Printf("NETFIX ACCOUNT_JOB label=%s present=%t mach_services=%d override=%s\n", label, present, services, override)
		}
	}
	owner, _, err := originalNetFixOwners(root)
	if err != nil {
		fmt.Printf("NETFIX SERVICE_OWNER service=%s state=unavailable\n", netFixIndexService)
		return
	}
	if owner == "" {
		fmt.Printf("NETFIX SERVICE_OWNER service=%s state=missing\n", netFixIndexService)
		return
	}
	present := false
	for _, rawJob := range jobs {
		job, _ := rawJob.(map[string]any)
		if job["Label"] != owner {
			continue
		}
		services, _ := job["MachServices"].(map[string]any)
		_, present = services[netFixIndexService]
		if present {
			break
		}
	}
	disabled, _ := overrides[owner].(bool)
	fmt.Printf("NETFIX SERVICE_OWNER service=%s label=%s present=%t disabled=%t\n", netFixIndexService, owner, present, disabled)
}


// Diagnostic allowlist: only static MachServices from firmware job definitions.
// The file is outside the guest root, and contains neither account nor device data.
// Do not fail a boot merely because the diagnostic catalog is unavailable.
func writeNetFixServiceCatalog(root string) {
	dst := filepath.Join(root, "..", "netfix-auth-services.tsv")
	// Never use a stale catalog after a failed migration.
	_ = os.Remove(dst)
	cache := filepath.Join(root, "System/Library/xpc/launchd.plist")
	readJobs := func(name string) (map[string]any, error) {
		raw, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		var doc map[string]any
		if _, err := plist.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		jobs, ok := doc["LaunchDaemons"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("no LaunchDaemons")
		}
		return jobs, nil
	}
	original, e1 := readJobs(cache + ".orig")
	current, e2 := readJobs(cache)
	if e1 != nil || e2 != nil {
		fmt.Println("NETFIX AUTH_CATALOG unavailable")
		return
	}
	valid := func(s string) bool {
		if !strings.HasPrefix(s, "com.apple.") || len(s) > 160 {
			return false
		}
		for _, c := range s {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
		return true
	}
	services := map[string]string{}
	add := func(jobs map[string]any, state string) {
		for _, v := range jobs {
			j, ok := v.(map[string]any)
			if !ok {
				continue
			}
			m, ok := j["MachServices"].(map[string]any)
			if !ok {
				continue
			}
			for name := range m {
				if valid(name) && (state == "pruned" || services[name] != "") {
					services[name] = state
				}
			}
		}
	}
	add(original, "pruned")
	add(current, "configured")
	if len(services) == 0 || len(services) > 16384 {
		fmt.Println("NETFIX AUTH_CATALOG unavailable")
		return
	}
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	sort.Strings(names)
	var out strings.Builder
	for _, name := range names {
		fmt.Fprintf(&out, "%s\t%s\n", name, services[name])
	}
	if err := writeFileAtomic(dst, []byte(out.String())); err != nil {
		fmt.Println("NETFIX AUTH_CATALOG unavailable")
		return
	}
	fmt.Printf("NETFIX AUTH_CATALOG count=%d\n", len(names))
}
