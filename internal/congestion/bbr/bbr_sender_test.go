package bbr

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
	"github.com/stretchr/testify/require"
)

func TestSetMaxDatagramSizeRescalesPacketSizedWindows(t *testing.T) {
	const oldMaxDatagramSize = congestion.ByteCount(1000)
	const newMaxDatagramSize = congestion.ByteCount(1400)
	const initialCongestionWindowPackets = congestion.ByteCount(20)
	const maxCongestionWindowPackets = congestion.ByteCount(80)

	b := newBbrSender(
		DefaultClock{},
		oldMaxDatagramSize,
		initialCongestionWindowPackets*oldMaxDatagramSize,
		maxCongestionWindowPackets*oldMaxDatagramSize,
		ProfileStandard,
	)
	b.congestionWindow = b.initialCongestionWindow

	b.SetMaxDatagramSize(newMaxDatagramSize)

	require.Equal(t, initialCongestionWindowPackets*newMaxDatagramSize, b.initialCongestionWindow)
	require.Equal(t, maxCongestionWindowPackets*newMaxDatagramSize, b.maxCongestionWindow)
	require.Equal(t, minCongestionWindowPackets*newMaxDatagramSize, b.minCongestionWindow)
	require.Equal(t, initialCongestionWindowPackets*newMaxDatagramSize, b.congestionWindow)
}

func TestSetMaxDatagramSizeClampsCongestionWindow(t *testing.T) {
	const oldMaxDatagramSize = congestion.ByteCount(1000)
	const newMaxDatagramSize = congestion.ByteCount(1400)

	b := NewBbrSender(DefaultClock{}, oldMaxDatagramSize, ProfileStandard)
	b.congestionWindow = b.minCongestionWindow + oldMaxDatagramSize
	b.recoveryWindow = b.minCongestionWindow + oldMaxDatagramSize

	b.SetMaxDatagramSize(newMaxDatagramSize)

	require.Equal(t, b.minCongestionWindow, b.congestionWindow)
	require.Equal(t, b.minCongestionWindow, b.recoveryWindow)
}

func TestNewBbrSenderAppliesProfiles(t *testing.T) {
	testCases := []struct {
		name                                string
		profile                             Profile
		highGain                            float64
		highCwndGain                        float64
		congestionWindowGainConstant        float64
		numStartupRtts                      int64
		drainToTarget                       bool
		detectOvershooting                  bool
		bytesLostMultiplier                 uint8
		enableAckAggregationDuringStartup   bool
		expireAckAggregationInStartup       bool
		enableOverestimateAvoidance         bool
		reduceExtraAckedOnBandwidthIncrease bool
	}{
		{
			name:                         "standard",
			profile:                      ProfileStandard,
			highGain:                     defaultHighGain,
			highCwndGain:                 derivedHighCWNDGain,
			congestionWindowGainConstant: 2.0,
			numStartupRtts:               roundTripsWithoutGrowthBeforeExitingStartup,
			bytesLostMultiplier:          2,
		},
		{
			name:                                "conservative",
			profile:                             ProfileConservative,
			highGain:                            2.25,
			highCwndGain:                        1.75,
			congestionWindowGainConstant:        1.75,
			numStartupRtts:                      2,
			drainToTarget:                       true,
			detectOvershooting:                  true,
			bytesLostMultiplier:                 1,
			enableOverestimateAvoidance:         true,
			reduceExtraAckedOnBandwidthIncrease: true,
		},
		{
			name:                              "aggressive",
			profile:                           ProfileAggressive,
			highGain:                          3.0,
			highCwndGain:                      2.25,
			congestionWindowGainConstant:      2.5,
			numStartupRtts:                    4,
			bytesLostMultiplier:               2,
			enableAckAggregationDuringStartup: true,
			expireAckAggregationInStartup:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBbrSender(DefaultClock{}, congestion.InitialPacketSize, tc.profile)
			require.Equal(t, tc.profile, b.profile)
			require.Equal(t, tc.highGain, b.highGain)
			require.Equal(t, tc.highCwndGain, b.highCwndGain)
			require.Equal(t, tc.congestionWindowGainConstant, b.congestionWindowGainConstant)
			require.Equal(t, tc.numStartupRtts, b.numStartupRtts)
			require.Equal(t, tc.drainToTarget, b.drainToTarget)
			require.Equal(t, tc.detectOvershooting, b.detectOvershooting)
			require.Equal(t, tc.bytesLostMultiplier, b.bytesLostMultiplierWhileDetectingOvershooting)
			require.Equal(t, tc.enableAckAggregationDuringStartup, b.enableAckAggregationDuringStartup)
			require.Equal(t, tc.expireAckAggregationInStartup, b.expireAckAggregationInStartup)
			require.Equal(t, tc.enableOverestimateAvoidance, b.sampler.IsOverestimateAvoidanceEnabled())
			require.Equal(t, tc.reduceExtraAckedOnBandwidthIncrease, b.sampler.maxAckHeightTracker.reduceExtraAckedOnBandwidthIncrease)
			require.Equal(t, b.highGain, b.pacingGain)
			require.Equal(t, b.highCwndGain, b.congestionWindowGain)
		})
	}
}

func TestParseProfile(t *testing.T) {
	profile, err := ParseProfile("")
	require.NoError(t, err)
	require.Equal(t, ProfileStandard, profile)

	profile, err = ParseProfile("Aggressive")
	require.NoError(t, err)
	require.Equal(t, ProfileAggressive, profile)

	profile, err = ParseProfile("high-loss")
	require.NoError(t, err)
	require.Equal(t, ProfileHighLoss, profile)

	_, err = ParseProfile("turbo")
	require.EqualError(t, err, `unsupported BBR profile "turbo"`)
}

type mockRTTStats struct {
	rtt time.Duration
}

func (m *mockRTTStats) MinRTT() time.Duration                  { return m.rtt }
func (m *mockRTTStats) LatestRTT() time.Duration               { return m.rtt }
func (m *mockRTTStats) SmoothedRTT() time.Duration             { return m.rtt }
func (m *mockRTTStats) MeanDeviation() time.Duration           { return 2 * time.Millisecond }
func (m *mockRTTStats) MaxAckDelay() time.Duration             { return 25 * time.Millisecond }
func (m *mockRTTStats) PTO(bool) time.Duration                 { return 2 * m.rtt }
func (m *mockRTTStats) UpdateRTT(time.Duration, time.Duration) {}
func (m *mockRTTStats) SetMaxAckDelay(time.Duration)           {}
func (m *mockRTTStats) SetInitialRTT(time.Duration)            {}

func TestHighLossProfileSustainsWindowUnder13PercentLoss(t *testing.T) {
	const pktSize = congestion.ByteCount(1440)
	const rtt = 158 * time.Millisecond

	require.Equal(t, pktSize, seedPacketSize(pktSize, 1280))

	sim := func(profile Profile) *bbrSender {
		b := NewBbrSender(DefaultClock{}, pktSize, profile)
		b.SetRTTStatsProvider(&mockRTTStats{rtt: rtt})

		now := monotime.Now()
		var pn congestion.PacketNumber = 1
		var inFlight congestion.ByteCount

		// Simulate 12 rounds of ~158ms RTT with ~13% random loss (every 8th packet lost).
		for round := 0; round < 12; round++ {
			roundStart := now
			var acked []congestion.AckedPacketInfo
			var lost []congestion.LostPacketInfo
			const pktsPerRound = 40
			for i := 0; i < pktsPerRound; i++ {
				sendTime := roundStart.Add(time.Duration(i) * 2 * time.Millisecond)
				b.OnPacketSent(sendTime, inFlight, pn, pktSize, true)
				inFlight += pktSize
				if i%8 == 7 { // 12.5% loss
					lost = append(lost, congestion.LostPacketInfo{PacketNumber: pn, BytesLost: pktSize})
				} else {
					acked = append(acked, congestion.AckedPacketInfo{
						PacketNumber: pn,
						BytesAcked:   pktSize,
						ReceivedTime: sendTime.Add(rtt),
					})
				}
				pn++
			}
			now = roundStart.Add(rtt + time.Duration(pktsPerRound)*2*time.Millisecond)
			prior := inFlight
			inFlight = 0
			b.OnCongestionEventEx(prior, now, acked, lost)
		}
		return b
	}

	hi := sim(ProfileHighLoss)
	require.False(t, hi.InRecovery(), "high-loss profile must not remain trapped in recovery under 13%% random loss")
	require.Greater(t, hi.GetCongestionWindow(), 30*pktSize, "high-loss profile must sustain CWND under 13%% loss")
}

func TestPacer1440ContractAndHighLossAppLimitedGainCycle(t *testing.T) {
	const pktSize = congestion.ByteCount(1440)
	b := NewBbrSender(DefaultClock{}, pktSize, ProfileHighLoss)
	b.SetRTTStatsProvider(&mockRTTStats{rtt: 158 * time.Millisecond})

	now := monotime.Now()
	// Exhaust initial 10-packet burst (10 * 1440 = 14400) so remaining budget is 0 < 1440.
	for i := 0; i < 10; i++ {
		b.OnPacketSent(now, congestion.ByteCount(i)*pktSize, congestion.PacketNumber(i+1), pktSize, true)
	}
	require.False(t, b.HasPacingBudget(now), "after exhausting 10*1440 burst, HasPacingBudget must be false")
	nextSend := b.TimeUntilSend(0)
	require.True(t, nextSend.After(now), "TimeUntilSend must be in the future when budget < 1440 (no hot spin)")

	// Verify exact counterexample: budget = 1280 (< 1440) must also schedule strictly in the future.
	b.pacer.budgetAtLastSent = 1280
	b.pacer.lastSentTime = now
	require.False(t, b.HasPacingBudget(now))
	require.True(t, b.TimeUntilSend(0).After(now))

	// App-limited flow in PROBE_BW with pacingGain=1.25 must advance past 1.25 after minRtt.
	b.mode = bbrModeProbeBw
	b.cycleCurrentOffset = 0
	b.pacingGain = pacingGain[0] // 1.25
	b.lastCycleStart = now
	b.minRtt = 158 * time.Millisecond
	b.lastSampleIsAppLimited = true
	b.updateGainCyclePhase(now.Add(200*time.Millisecond), pktSize, true)
	require.Equal(t, 1, b.cycleCurrentOffset, "app-limited high-loss flow must advance past 1.25x probe-up")
	require.Equal(t, pacingGain[1], b.pacingGain)
}
