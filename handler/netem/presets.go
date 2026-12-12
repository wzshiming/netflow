package netem

import "time"

// The links of common kinds, Up from the end of a client, which mostly sends
// less than it receives. Their figures are rough ones of a typical link of the
// kind in good shape, not measurements of any one: copy one and change it to
// emulate another, or a worse day.
//
// A rate is in bytes a second: 1 Mbit/s is 125000.
var (
	// Broadband is a home connection by cable or fibre: 100 Mbit/s down,
	// 20 up, 8ms each way.
	Broadband = Link{
		Up:   Profile{Latency: 8 * time.Millisecond, Jitter: 2 * time.Millisecond, Rate: 2_500_000},
		Down: Profile{Latency: 8 * time.Millisecond, Jitter: 2 * time.Millisecond, Rate: 12_500_000},
	}

	// WiFi is a shared wireless network to the router of a home, the
	// router's own link not counted: 50 Mbit/s each way, 4ms give or take
	// as much, and half a percent of datagrams lost.
	WiFi = Link{
		Up:   Profile{Latency: 4 * time.Millisecond, Jitter: 4 * time.Millisecond, Rate: 6_250_000, Loss: 0.005},
		Down: Profile{Latency: 4 * time.Millisecond, Jitter: 4 * time.Millisecond, Rate: 6_250_000, Loss: 0.005},
	}

	// LTE is a 4G mobile network: 20 Mbit/s down, 5 up, 25ms each way.
	LTE = Link{
		Up:   Profile{Latency: 25 * time.Millisecond, Jitter: 10 * time.Millisecond, Rate: 625_000, Loss: 0.001},
		Down: Profile{Latency: 25 * time.Millisecond, Jitter: 10 * time.Millisecond, Rate: 2_500_000, Loss: 0.001},
	}

	// HSPA is a 3G mobile network: 4 Mbit/s down, 1 up, 75ms each way,
	// and a percent of datagrams lost.
	HSPA = Link{
		Up:   Profile{Latency: 75 * time.Millisecond, Jitter: 25 * time.Millisecond, Rate: 125_000, Loss: 0.01},
		Down: Profile{Latency: 75 * time.Millisecond, Jitter: 25 * time.Millisecond, Rate: 500_000, Loss: 0.01},
	}

	// EDGE is a 2G mobile network: 200 kbit/s down, 100 up, 200ms each way,
	// and two percent of datagrams lost.
	EDGE = Link{
		Up:   Profile{Latency: 200 * time.Millisecond, Jitter: 50 * time.Millisecond, Rate: 12_500, Loss: 0.02},
		Down: Profile{Latency: 200 * time.Millisecond, Jitter: 50 * time.Millisecond, Rate: 25_000, Loss: 0.02},
	}

	// Satellite is a link through a geostationary satellite: 25 Mbit/s
	// down, 3 up, 300ms each way.
	Satellite = Link{
		Up:   Profile{Latency: 300 * time.Millisecond, Jitter: 10 * time.Millisecond, Rate: 375_000, Loss: 0.005},
		Down: Profile{Latency: 300 * time.Millisecond, Jitter: 10 * time.Millisecond, Rate: 3_125_000, Loss: 0.005},
	}

	// LowOrbitSatellite is a link through a constellation of satellites in
	// low orbit: 100 Mbit/s down, 10 up, 20ms each way give or take half
	// as much.
	LowOrbitSatellite = Link{
		Up:   Profile{Latency: 20 * time.Millisecond, Jitter: 10 * time.Millisecond, Rate: 1_250_000, Loss: 0.005},
		Down: Profile{Latency: 20 * time.Millisecond, Jitter: 10 * time.Millisecond, Rate: 12_500_000, Loss: 0.005},
	}

	// Intercontinental is the way across an ocean, from one continent to
	// the next, without the access link of either end: 75ms each way.
	Intercontinental = Link{
		Up:   Profile{Latency: 75 * time.Millisecond, Jitter: 5 * time.Millisecond},
		Down: Profile{Latency: 75 * time.Millisecond, Jitter: 5 * time.Millisecond},
	}
)
